use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use super::cpu::verify_candidate_cpu;
use super::cuda_ffi::{
    CudaContext, CudaDeviceBuffer, CudaDriver, CudaEvent, CudaFunction, CudaModule,
    CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
    CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR,
    CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT, CU_DEVICE_ATTRIBUTE_WARP_SIZE, CU_EVENT_DEFAULT,
    CU_TARGET_COMPUTE_86,
};
use super::ptx_sm86::{sha256d_ptx_cstr, SHA256D_KERNEL_NAME};
use super::types::{GpuDeviceInfo, MinerConfig, MinerError, WorkTemplate};

const BLOCK_DIM: u32 = 256;

#[derive(Clone, Debug, PartialEq)]
pub struct GpuBatchResult {
    pub candidate_nonces: Vec<u32>,
    pub raw_hit_count: u32,
    pub hashes_done: u64,
    pub elapsed_ms: f32,
    pub ghs: f64,
}

pub struct GpuMiner {
    ev_end: CudaEvent,
    ev_start: CudaEvent,
    d_hit_nonces: CudaDeviceBuffer,
    d_hit_count: CudaDeviceBuffer,
    func: CudaFunction,
    _module: CudaModule,
    ctx: CudaContext,
    _driver: CudaDriver,
    device_info: GpuDeviceInfo,
    max_hits: u32,
    batch_size: u32,
    min_batch: u32,
    max_batch: u32,
    target_ms: f32,
}

unsafe impl Send for GpuMiner {}

impl GpuMiner {
    pub fn new(config: &MinerConfig) -> Result<Self, MinerError> {
        if config.max_hits_per_batch == 0 {
            return Err(MinerError::InvalidConfig(
                "max_hits_per_batch must be >= 1".to_string(),
            ));
        }
        if config.min_gpu_batch_nonces < BLOCK_DIM {
            return Err(MinerError::InvalidConfig(format!(
                "min_gpu_batch_nonces must be >= {BLOCK_DIM}"
            )));
        }
        if config.initial_gpu_batch_nonces < config.min_gpu_batch_nonces
            || config.initial_gpu_batch_nonces > config.max_gpu_batch_nonces
        {
            return Err(MinerError::InvalidConfig(
                "initial_gpu_batch_nonces must lie in [min_gpu_batch_nonces, max_gpu_batch_nonces]"
                    .to_string(),
            ));
        }
        if !config.target_kernel_ms.is_finite() || config.target_kernel_ms <= 0.0 {
            return Err(MinerError::InvalidConfig(
                "target_kernel_ms must be finite and > 0".to_string(),
            ));
        }

        let driver = CudaDriver::init()?;
        let driver_version = driver.driver_version()?;
        if driver_version < 11010 {
            return Err(MinerError::CudaInit(format!(
                "CUDA driver version {driver_version} is below minimum 11010 (CUDA 11.1 for sm_86)"
            )));
        }

        let count = driver.device_count()?;
        if config.gpu_ordinal < 0 || config.gpu_ordinal >= count {
            return Err(MinerError::CudaInit(format!(
                "GPU ordinal {} out of range (detected {count} CUDA devices)",
                config.gpu_ordinal
            )));
        }

        let dev = driver.device(config.gpu_ordinal)?;
        let name = dev.name()?;
        let compute_major = dev.attribute(CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR)?;
        let compute_minor = dev.attribute(CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR)?;
        let multiprocessor_count = dev.attribute(CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT)?;
        let max_threads_per_sm =
            dev.attribute(CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR)?;
        let warp_size = dev.attribute(CU_DEVICE_ATTRIBUTE_WARP_SIZE)?;

        let ctx = CudaContext::create(&driver, config.gpu_ordinal)?;
        let target_opt = if compute_major == 8 && compute_minor == 6 {
            Some(CU_TARGET_COMPUTE_86)
        } else {
            None
        };
        let jit = CudaModule::load_ptx(&ctx, sha256d_ptx_cstr(), target_opt, None)?;
        let func = jit.module.function(SHA256D_KERNEL_NAME)?;

        let local_size_bytes = func.local_size_bytes()?;
        if local_size_bytes != 0 {
            return Err(MinerError::SpillDetected {
                local_bytes: local_size_bytes,
            });
        }

        let num_regs = func.num_regs()?;
        let max_active_blocks_per_sm = func.max_active_blocks_per_sm(BLOCK_DIM as i32, 0)?;
        let active_threads = (max_active_blocks_per_sm.max(0) as u32).saturating_mul(BLOCK_DIM);
        let max_sm_threads = max_threads_per_sm.max(1) as u32;
        let theoretical_occupancy_pct = ((active_threads * 100) / max_sm_threads).min(100);

        let d_hit_count = CudaDeviceBuffer::alloc(&ctx, std::mem::size_of::<u32>())?;
        let d_hit_nonces = CudaDeviceBuffer::alloc(
            &ctx,
            (config.max_hits_per_batch as usize) * std::mem::size_of::<u32>(),
        )?;
        let ev_start = CudaEvent::new(&ctx, CU_EVENT_DEFAULT)?;
        let ev_end = CudaEvent::new(&ctx, CU_EVENT_DEFAULT)?;

        let device_info = GpuDeviceInfo {
            ordinal: config.gpu_ordinal,
            name,
            driver_version,
            compute_major,
            compute_minor,
            multiprocessor_count,
            max_threads_per_sm,
            warp_size,
            num_regs,
            local_size_bytes,
            max_active_blocks_per_sm,
            theoretical_occupancy_pct,
        };

        Ok(Self {
            ev_end,
            ev_start,
            d_hit_nonces,
            d_hit_count,
            func,
            _module: jit.module,
            ctx,
            _driver: driver,
            device_info,
            max_hits: config.max_hits_per_batch,
            batch_size: config.initial_gpu_batch_nonces,
            min_batch: config.min_gpu_batch_nonces,
            max_batch: config.max_gpu_batch_nonces,
            target_ms: config.target_kernel_ms,
        })
    }

    pub fn bind_to_current_thread(&self) -> Result<(), MinerError> {
        self.ctx.make_current().map_err(Into::into)
    }

    pub fn device_info(&self) -> &GpuDeviceInfo {
        &self.device_info
    }

    pub fn current_batch_size(&self) -> u32 {
        self.batch_size
    }

    pub fn launch_batch(
        &mut self,
        template: &WorkTemplate,
        start_nonce: u32,
        num_nonces: u32,
    ) -> Result<GpuBatchResult, MinerError> {
        let max_from_start = (u32::MAX as u64 + 1) - (start_nonce as u64);
        let actual_nonces = (num_nonces as u64).min(max_from_start) as u32;
        if actual_nonces == 0 {
            return Ok(GpuBatchResult {
                candidate_nonces: Vec::new(),
                raw_hit_count: 0,
                hashes_done: 0,
                elapsed_ms: 0.0,
                ghs: 0.0,
            });
        }

        self.d_hit_count.memset_d32(0, 1)?;

        let inv = &template.invariants;
        let mid = &template.midstate;
        let tgt = &template.target_words_le;

        let mut u32_args: [u32; 31] = [
            inv.ce4,          // 0: p_ce4
            inv.ca4,          // 1: p_ca4
            inv.state_r3[0],  // 2: p_a3
            inv.state_r3[1],  // 3: p_b3
            inv.state_r3[2],  // 4: p_c3
            inv.state_r3[4],  // 5: p_e3
            inv.state_r3[5],  // 6: p_f3
            inv.state_r3[6],  // 7: p_g3
            inv.w16,          // 8: p_w16
            inv.w17,          // 9: p_w17
            inv.w18_const,    // 10: p_w18c
            inv.w19_const,    // 11: p_w19c
            mid[0],           // 12: p_mid0
            mid[1],           // 13: p_mid1
            mid[2],           // 14: p_mid2
            mid[3],           // 15: p_mid3
            mid[4],           // 16: p_mid4
            mid[5],           // 17: p_mid5
            mid[6],           // 18: p_mid6
            mid[7],           // 19: p_mid7
            tgt[0],           // 20: p_tgt0
            tgt[1],           // 21: p_tgt1
            tgt[2],           // 22: p_tgt2
            tgt[3],           // 23: p_tgt3
            tgt[4],           // 24: p_tgt4
            tgt[5],           // 25: p_tgt5
            tgt[6],           // 26: p_tgt6
            tgt[7],           // 27: p_tgt7
            start_nonce,      // 28: p_base_nonce
            actual_nonces,    // 29: p_count
            self.max_hits,    // 30 -> mapped to param index 32: p_max_hits
        ];
        let mut u64_args: [u64; 2] = [self.d_hit_nonces.ptr(), self.d_hit_count.ptr()];

        let u32_base = u32_args.as_mut_ptr();
        let u64_base = u64_args.as_mut_ptr();
        let mut kernel_params: [*mut c_void; 33] = [ptr::null_mut(); 33];
        unsafe {
            for (i, slot) in kernel_params.iter_mut().enumerate().take(30) {
                *slot = u32_base.add(i).cast::<c_void>();
            }
            kernel_params[30] = u64_base.cast::<c_void>();
            kernel_params[31] = u64_base.add(1).cast::<c_void>();
            kernel_params[32] = u32_base.add(30).cast::<c_void>();
        }

        let grid_dim = actual_nonces.div_ceil(BLOCK_DIM);

        self.ev_start.record_default_stream()?;
        unsafe {
            self.func.launch(
                (grid_dim, 1, 1),
                (BLOCK_DIM, 1, 1),
                0,
                ptr::null_mut(),
                &mut kernel_params,
            )?;
        }
        self.ev_end.record_default_stream()?;
        self.ev_end.synchronize()?;
        let elapsed_ms = CudaEvent::elapsed_ms(&self.ev_start, &self.ev_end)?;

        let mut raw_count_buf = [0u32; 1];
        self.d_hit_count.copy_to_host(&mut raw_count_buf)?;
        let raw_hit_count = raw_count_buf[0];

        let read_count = (raw_hit_count as usize).min(self.max_hits as usize);
        let mut candidate_nonces = Vec::new();
        if read_count > 0 {
            candidate_nonces.resize(read_count, 0u32);
            self.d_hit_nonces.copy_to_host(&mut candidate_nonces)?;
        }

        let ghs = if elapsed_ms > 0.0 {
            (actual_nonces as f64) / ((elapsed_ms as f64) * 1e6)
        } else {
            0.0
        };

        self.adapt_batch_size(elapsed_ms);

        Ok(GpuBatchResult {
            candidate_nonces,
            raw_hit_count,
            hashes_done: actual_nonces as u64,
            elapsed_ms,
            ghs,
        })
    }

    pub fn scan_range(
        &mut self,
        template: &WorkTemplate,
        start_nonce: u32,
        count: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<(Vec<u32>, u64, f64), MinerError> {
        let end = (start_nonce as u64)
            .saturating_add(count)
            .min(u32::MAX as u64 + 1);
        let mut cursor = start_nonce as u64;
        let mut verified = Vec::new();
        let mut total_hashes = 0u64;
        let mut total_ms = 0.0f64;

        while cursor < end {
            if let Some(flag) = cancel {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
            }
            let remaining = end - cursor;
            let chunk = remaining.min(self.batch_size as u64) as u32;
            let batch = self.launch_batch(template, cursor as u32, chunk)?;
            total_hashes += batch.hashes_done;
            total_ms += batch.elapsed_ms as f64;
            for nonce in batch.candidate_nonces {
                if verify_candidate_cpu(&template.header_template, nonce, &template.target_le)
                    .is_some()
                {
                    verified.push(nonce);
                } else {
                    return Err(MinerError::VerificationFailed { nonce });
                }
            }
            cursor += batch.hashes_done;
        }

        verified.sort_unstable();
        let avg_ghs = if total_ms > 0.0 {
            (total_hashes as f64) / (total_ms * 1e6)
        } else {
            0.0
        };
        Ok((verified, total_hashes, avg_ghs))
    }

    fn adapt_batch_size(&mut self, elapsed_ms: f32) {
        if elapsed_ms > 500.0 || elapsed_ms > self.target_ms * 2.5 {
            let halved = (self.batch_size / 2).max(self.min_batch);
            self.batch_size = (halved / BLOCK_DIM).max(1) * BLOCK_DIM;
        } else if elapsed_ms > 0.0 && elapsed_ms < self.target_ms * 0.4 {
            let doubled = self.batch_size.saturating_mul(2).min(self.max_batch);
            self.batch_size = (doubled / BLOCK_DIM).max(1) * BLOCK_DIM;
        }
    }
}
