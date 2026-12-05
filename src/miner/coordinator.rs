use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::math::u256::difficulty_to_target_le;

use super::cpu::{sha256d_from_invariants_fast, verify_candidate_cpu};
use super::gpu::GpuMiner;
use super::types::{
    GpuDeviceInfo, HashDevice, MinerConfig, MinerError, MinerStats, MiningJob, ShareCandidate,
    WorkTemplate,
};

const CPU_CHUNK_NONCES: u64 = 4_096;

/// Deterministically encodes a disjoint `extranonce2` byte vector for `worker_id`.
pub fn encode_worker_extranonce2(
    worker_id: usize,
    seq: u64,
    total_workers: usize,
    extranonce2_size: usize,
) -> Result<Vec<u8>, MinerError> {
    if extranonce2_size == 0 {
        return Err(MinerError::InvalidJob(
            "extranonce2_size must be >= 1".to_string(),
        ));
    }
    if total_workers == 0 || worker_id >= total_workers {
        return Err(MinerError::InvalidConfig(format!(
            "worker_id {worker_id} out of range for total_workers {total_workers}"
        )));
    }

    let mut out = vec![0u8; extranonce2_size];
    if extranonce2_size >= 2 && total_workers <= 255 {
        out[0] = worker_id as u8;
        let seq_bytes = seq.to_le_bytes();
        let copy_len = (extranonce2_size - 1).min(seq_bytes.len());
        out[1..1 + copy_len].copy_from_slice(&seq_bytes[..copy_len]);
    } else {
        let val = (seq as u128)
            .wrapping_mul(total_workers as u128)
            .wrapping_add(worker_id as u128);
        let val_bytes = val.to_le_bytes();
        let copy_len = extranonce2_size.min(val_bytes.len());
        out[..copy_len].copy_from_slice(&val_bytes[..copy_len]);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct Extranonce2Allocator {
    next_seq: Vec<AtomicU64>,
}

impl Extranonce2Allocator {
    pub fn new(total_workers: usize) -> Result<Self, MinerError> {
        if total_workers == 0 {
            return Err(MinerError::InvalidConfig(
                "total_workers must be >= 1".to_string(),
            ));
        }
        let next_seq = (0..total_workers).map(|_| AtomicU64::new(0)).collect();
        Ok(Self { next_seq })
    }

    pub fn total_workers(&self) -> usize {
        self.next_seq.len()
    }

    pub fn next_for_worker(
        &self,
        worker_id: usize,
        extranonce2_size: usize,
    ) -> Result<Vec<u8>, MinerError> {
        let total = self.next_seq.len();
        if worker_id >= total {
            return Err(MinerError::InvalidConfig(format!(
                "worker_id {worker_id} >= total_workers {total}"
            )));
        }
        let seq = self.next_seq[worker_id].fetch_add(1, Ordering::Relaxed);
        encode_worker_extranonce2(worker_id, seq, total, extranonce2_size)
    }
}

struct PreparedJob {
    job: MiningJob,
    target_le: [u8; 32],
    generation: u64,
}

struct RateTracker {
    last_hashes: u64,
    last_instant: Instant,
    ghs: f64,
}

impl RateTracker {
    fn new(current_hashes: u64) -> Self {
        Self {
            last_hashes: current_hashes,
            last_instant: Instant::now(),
            ghs: 0.0,
        }
    }

    fn reset(&mut self, current_hashes: u64) {
        self.last_hashes = current_hashes;
        self.last_instant = Instant::now();
        self.ghs = 0.0;
    }

    fn sample(&mut self, current_hashes: u64) -> f64 {
        let now = Instant::now();
        let dt = now.duration_since(self.last_instant).as_secs_f64();
        let dh = current_hashes.saturating_sub(self.last_hashes);
        if self.ghs == 0.0 {
            if dh == 0 {
                // Advance baseline while idle so pre-job wait time does not dilute the first sample.
                self.last_instant = now;
            } else if dt >= 0.002 {
                self.ghs = (dh as f64) / (dt * 1e9);
                self.last_hashes = current_hashes;
                self.last_instant = now;
            }
        } else if dt >= 0.1 {
            let instant_ghs = (dh as f64) / (dt * 1e9);
            self.ghs = self.ghs * 0.6 + instant_ghs * 0.4;
            self.last_hashes = current_hashes;
            self.last_instant = now;
        }
        self.ghs
    }
}

struct CoordinatorShared {
    config: MinerConfig,
    cpu_threads: usize,
    allocator: Extranonce2Allocator,
    active_job: RwLock<Option<Arc<PreparedJob>>>,
    job_generation: AtomicU64,
    share_tx: mpsc::Sender<ShareCandidate>,

    gpu_miner: Mutex<Option<GpuMiner>>,
    gpu_info: RwLock<Option<GpuDeviceInfo>>,
    gpu_last_error: Mutex<Option<String>>,

    gpu_stop: AtomicBool,
    cpu_stop: AtomicBool,
    gpu_running: AtomicBool,
    cpu_running: AtomicBool,

    gpu_hashes_total: AtomicU64,
    cpu_hashes_total: AtomicU64,
    gpu_last_batch_ms_bits: AtomicU64,
    gpu_batch_size: AtomicU64,
    gpu_hashrate_ghs_bits: AtomicU64,
    gpu_candidates_found: AtomicU64,
    gpu_candidates_verified: AtomicU64,
    gpu_false_positives: AtomicU64,
    cpu_candidates_found: AtomicU64,
    cpu_rate: Mutex<RateTracker>,
}

struct ThreadHandles {
    gpu_handle: Option<JoinHandle<()>>,
    cpu_handles: Vec<JoinHandle<()>>,
}

pub struct MiningCoordinator {
    shared: Arc<CoordinatorShared>,
    handles: Mutex<ThreadHandles>,
}

impl Drop for MiningCoordinator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl MiningCoordinator {
    pub fn new(config: MinerConfig) -> Result<(Self, mpsc::Receiver<ShareCandidate>), MinerError> {
        let cpu_threads = if config.cpu_threads == 0 {
            thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            config.cpu_threads
        }
        .max(1);

        let allocator = Extranonce2Allocator::new(1 + cpu_threads)?;
        let (share_tx, share_rx) = mpsc::channel();

        let (initial_gpu, initial_gpu_info) = if config.enable_gpu {
            let miner = GpuMiner::new(&config)?;
            let info = miner.device_info().clone();
            (Some(miner), Some(info))
        } else {
            (None, None)
        };

        let shared = Arc::new(CoordinatorShared {
            config,
            cpu_threads,
            allocator,
            active_job: RwLock::new(None),
            job_generation: AtomicU64::new(0),
            share_tx,
            gpu_miner: Mutex::new(initial_gpu),
            gpu_info: RwLock::new(initial_gpu_info),
            gpu_last_error: Mutex::new(None),
            gpu_stop: AtomicBool::new(true),
            cpu_stop: AtomicBool::new(true),
            gpu_running: AtomicBool::new(false),
            cpu_running: AtomicBool::new(false),
            gpu_hashes_total: AtomicU64::new(0),
            cpu_hashes_total: AtomicU64::new(0),
            gpu_last_batch_ms_bits: AtomicU64::new(0),
            gpu_batch_size: AtomicU64::new(0),
            gpu_hashrate_ghs_bits: AtomicU64::new(0),
            gpu_candidates_found: AtomicU64::new(0),
            gpu_candidates_verified: AtomicU64::new(0),
            gpu_false_positives: AtomicU64::new(0),
            cpu_candidates_found: AtomicU64::new(0),
            cpu_rate: Mutex::new(RateTracker::new(0)),
        });

        let handles = Mutex::new(ThreadHandles {
            gpu_handle: None,
            cpu_handles: Vec::new(),
        });

        Ok((Self { shared, handles }, share_rx))
    }

    pub fn update_job(&self, job: MiningJob) -> Result<(), MinerError> {
        if !job.audit_passed {
            return Err(MinerError::AuditFailed(format!(
                "refusing job '{}' because coinbase payout audit did not pass",
                job.job_id
            )));
        }
        if job.extranonce2_size == 0 {
            return Err(MinerError::InvalidJob(
                "extranonce2_size must be >= 1".to_string(),
            ));
        }
        if !job.share_difficulty.is_finite() || job.share_difficulty <= 0.0 {
            return Err(MinerError::InvalidJob(format!(
                "invalid share_difficulty {}",
                job.share_difficulty
            )));
        }

        let target_le = difficulty_to_target_le(job.share_difficulty);
        let gen = self.shared.job_generation.fetch_add(1, Ordering::AcqRel) + 1;
        let prepared = Arc::new(PreparedJob {
            job,
            target_le,
            generation: gen,
        });

        let mut guard = self
            .shared
            .active_job
            .write()
            .expect("active_job lock poisoned");
        *guard = Some(prepared);
        Ok(())
    }

    pub fn clear_job(&self) {
        self.shared.job_generation.fetch_add(1, Ordering::AcqRel);
        let mut guard = self
            .shared
            .active_job
            .write()
            .expect("active_job lock poisoned");
        *guard = None;
    }

    pub fn start(&self, gpu: bool, cpu: bool) -> Result<(), MinerError> {
        let mut handles = self.handles.lock().expect("handles lock poisoned");

        if gpu && handles.gpu_handle.is_none() {
            {
                let mut gm_guard = self
                    .shared
                    .gpu_miner
                    .lock()
                    .expect("gpu_miner lock poisoned");
                if gm_guard.is_none() {
                    let miner = GpuMiner::new(&self.shared.config)?;
                    let info = miner.device_info().clone();
                    *self
                        .shared
                        .gpu_info
                        .write()
                        .expect("gpu_info lock poisoned") = Some(info);
                    *gm_guard = Some(miner);
                }
            }

            self.shared.gpu_stop.store(false, Ordering::Release);
            self.shared.gpu_running.store(true, Ordering::Release);
            let shared = Arc::clone(&self.shared);
            handles.gpu_handle = Some(
                thread::Builder::new()
                    .name("miner-gpu-0".to_string())
                    .spawn(move || run_gpu_worker(shared))
                    .map_err(|e| MinerError::CudaRuntime(format!("spawn gpu thread: {e}")))?,
            );
        }

        if cpu && handles.cpu_handles.is_empty() {
            {
                let mut rate = self.shared.cpu_rate.lock().expect("cpu_rate lock poisoned");
                rate.reset(self.shared.cpu_hashes_total.load(Ordering::Relaxed));
            }
            self.shared.cpu_stop.store(false, Ordering::Release);
            self.shared.cpu_running.store(true, Ordering::Release);
            for tid in 0..self.shared.cpu_threads {
                let shared = Arc::clone(&self.shared);
                let worker_id = tid + 1;
                let h = thread::Builder::new()
                    .name(format!("miner-cpu-{tid}"))
                    .spawn(move || run_cpu_worker(shared, worker_id))
                    .map_err(|e| MinerError::InvalidConfig(format!("spawn cpu thread: {e}")))?;
                handles.cpu_handles.push(h);
            }
        }

        Ok(())
    }

    pub fn stop(&self, gpu: bool, cpu: bool) {
        let mut handles = self.handles.lock().expect("handles lock poisoned");

        if gpu {
            self.shared.gpu_stop.store(true, Ordering::Release);
            if let Some(h) = handles.gpu_handle.take() {
                let _ = h.join();
            }
            self.shared.gpu_running.store(false, Ordering::Release);
            self.shared.gpu_hashrate_ghs_bits.store(0, Ordering::Relaxed);
        }

        if cpu {
            self.shared.cpu_stop.store(true, Ordering::Release);
            for h in handles.cpu_handles.drain(..) {
                let _ = h.join();
            }
            self.shared.cpu_running.store(false, Ordering::Release);
            let mut rate = self.shared.cpu_rate.lock().expect("cpu_rate lock poisoned");
            rate.reset(self.shared.cpu_hashes_total.load(Ordering::Relaxed));
        }
    }

    pub fn shutdown(&self) {
        self.stop(true, true);
    }

    pub fn gpu_info(&self) -> Option<GpuDeviceInfo> {
        self.shared
            .gpu_info
            .read()
            .expect("gpu_info lock poisoned")
            .clone()
    }

    pub fn take_gpu_error(&self) -> Option<String> {
        self.shared
            .gpu_last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    pub fn stats(&self) -> MinerStats {
        let gpu_active = self.shared.gpu_running.load(Ordering::Acquire);
        let cpu_active = self.shared.cpu_running.load(Ordering::Acquire);
        let gpu_hashes_total = self.shared.gpu_hashes_total.load(Ordering::Relaxed);
        let cpu_hashes_total = self.shared.cpu_hashes_total.load(Ordering::Relaxed);

        let gpu_hashrate_ghs = if gpu_active {
            f64::from_bits(self.shared.gpu_hashrate_ghs_bits.load(Ordering::Relaxed))
        } else {
            0.0
        };

        let cpu_hashrate_ghs = if cpu_active {
            let mut rate = self.shared.cpu_rate.lock().expect("cpu_rate lock poisoned");
            rate.sample(cpu_hashes_total)
        } else {
            0.0
        };

        let info = self.gpu_info();
        let (gpu_regs, gpu_local_bytes, gpu_occupancy_pct) = match info {
            Some(i) => (i.num_regs, i.local_size_bytes, i.theoretical_occupancy_pct),
            None => (0, 0, 0),
        };

        MinerStats {
            gpu_active,
            cpu_active,
            gpu_hashes_total,
            cpu_hashes_total,
            gpu_hashrate_ghs,
            cpu_hashrate_ghs,
            total_hashrate_ghs: gpu_hashrate_ghs + cpu_hashrate_ghs,
            gpu_last_batch_ms: f64::from_bits(
                self.shared.gpu_last_batch_ms_bits.load(Ordering::Relaxed),
            ),
            gpu_batch_size: self.shared.gpu_batch_size.load(Ordering::Relaxed) as u32,
            gpu_regs,
            gpu_local_bytes,
            gpu_occupancy_pct,
            gpu_candidates_found: self.shared.gpu_candidates_found.load(Ordering::Relaxed),
            gpu_candidates_verified: self.shared.gpu_candidates_verified.load(Ordering::Relaxed),
            gpu_false_positives: self.shared.gpu_false_positives.load(Ordering::Relaxed),
            cpu_threads: self.shared.cpu_threads,
            cpu_candidates_found: self.shared.cpu_candidates_found.load(Ordering::Relaxed),
        }
    }
}

fn snapshot_job(shared: &CoordinatorShared) -> Option<Arc<PreparedJob>> {
    shared
        .active_job
        .read()
        .expect("active_job lock poisoned")
        .clone()
}

fn run_gpu_worker(shared: Arc<CoordinatorShared>) {
    let mut gpu_miner = {
        let mut guard = shared.gpu_miner.lock().expect("gpu_miner lock poisoned");
        match guard.take() {
            Some(m) => m,
            None => return,
        }
    };

    if gpu_miner.bind_to_current_thread().is_err() {
        let mut guard = shared.gpu_miner.lock().expect("gpu_miner lock poisoned");
        *guard = Some(gpu_miner);
        shared.gpu_running.store(false, Ordering::Release);
        return;
    }

    let mut smoothed_ghs = 0.0f64;

    while !shared.gpu_stop.load(Ordering::Acquire) {
        let Some(prepared) = snapshot_job(&shared) else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };

        let Ok(extranonce2) = shared
            .allocator
            .next_for_worker(0, prepared.job.extranonce2_size)
        else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };

        let Ok(header80) = prepared.job.build_header80(&extranonce2) else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        let template = WorkTemplate::from_header80(header80, prepared.target_le);

        let mut cursor = 0u64;
        let nonce_limit = u32::MAX as u64 + 1;
        while cursor < nonce_limit && !shared.gpu_stop.load(Ordering::Acquire) {
            if shared.job_generation.load(Ordering::Acquire) != prepared.generation {
                break;
            }
            let batch_len = (nonce_limit - cursor).min(gpu_miner.current_batch_size() as u64) as u32;
            let batch = match gpu_miner.launch_batch(&template, cursor as u32, batch_len) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("GPU batch launch error: {err}");
                    if let Ok(mut last_err) = shared.gpu_last_error.lock() {
                        *last_err = Some(err.to_string());
                    }
                    thread::sleep(Duration::from_millis(50));
                    break;
                }
            };

            shared
                .gpu_hashes_total
                .fetch_add(batch.hashes_done, Ordering::Relaxed);
            shared
                .gpu_last_batch_ms_bits
                .store((batch.elapsed_ms as f64).to_bits(), Ordering::Relaxed);
            shared
                .gpu_batch_size
                .store(gpu_miner.current_batch_size() as u64, Ordering::Relaxed);

            if batch.ghs > 0.0 {
                smoothed_ghs = if smoothed_ghs == 0.0 {
                    batch.ghs
                } else {
                    smoothed_ghs * 0.7 + batch.ghs * 0.3
                };
                shared
                    .gpu_hashrate_ghs_bits
                    .store(smoothed_ghs.to_bits(), Ordering::Relaxed);
            }

            for nonce_u32 in batch.candidate_nonces {
                shared.gpu_candidates_found.fetch_add(1, Ordering::Relaxed);
                if let Some((hash_le, diff)) =
                    verify_candidate_cpu(&template.header_template, nonce_u32, &template.target_le)
                {
                    shared
                        .gpu_candidates_verified
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = shared.share_tx.send(ShareCandidate {
                        job_id: prepared.job.job_id.clone(),
                        extranonce2: extranonce2.clone(),
                        ntime_u32: prepared.job.ntime_u32,
                        nonce_u32,
                        hash_le,
                        difficulty: diff,
                        source: HashDevice::Gpu,
                    });
                } else {
                    shared.gpu_false_positives.fetch_add(1, Ordering::Relaxed);
                }
            }

            cursor += batch.hashes_done;
        }
    }

    let mut guard = shared.gpu_miner.lock().expect("gpu_miner lock poisoned");
    *guard = Some(gpu_miner);
    shared.gpu_running.store(false, Ordering::Release);
}

fn run_cpu_worker(shared: Arc<CoordinatorShared>, worker_id: usize) {
    while !shared.cpu_stop.load(Ordering::Acquire) {
        let Some(prepared) = snapshot_job(&shared) else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };

        let Ok(extranonce2) = shared
            .allocator
            .next_for_worker(worker_id, prepared.job.extranonce2_size)
        else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };

        let Ok(header80) = prepared.job.build_header80(&extranonce2) else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };
        let template = WorkTemplate::from_header80(header80, prepared.target_le);

        let mut cursor = 0u64;
        let nonce_limit = u32::MAX as u64 + 1;
        while cursor < nonce_limit && !shared.cpu_stop.load(Ordering::Acquire) {
            if shared.job_generation.load(Ordering::Acquire) != prepared.generation {
                break;
            }
            let chunk_len = (nonce_limit - cursor).min(CPU_CHUNK_NONCES);
            let start_nonce = cursor as u32;
            let mut flushed_offset = 0u64;
            for offset in 0..chunk_len {
                let nonce_u32 = start_nonce.wrapping_add(offset as u32);
                if sha256d_from_invariants_fast(&template, nonce_u32).is_some() {
                    if let Some((hash_le, diff)) = verify_candidate_cpu(
                        &template.header_template,
                        nonce_u32,
                        &template.target_le,
                    ) {
                        let done = offset + 1;
                        let delta = done.saturating_sub(flushed_offset);
                        if delta > 0 {
                            shared.cpu_hashes_total.fetch_add(delta, Ordering::Relaxed);
                            flushed_offset = done;
                        }
                        shared.cpu_candidates_found.fetch_add(1, Ordering::Relaxed);
                        let _ = shared.share_tx.send(ShareCandidate {
                            job_id: prepared.job.job_id.clone(),
                            extranonce2: extranonce2.clone(),
                            ntime_u32: prepared.job.ntime_u32,
                            nonce_u32,
                            hash_le,
                            difficulty: diff,
                            source: HashDevice::Cpu,
                        });
                    }
                }
            }
            let rem = chunk_len.saturating_sub(flushed_offset);
            if rem > 0 {
                shared.cpu_hashes_total.fetch_add(rem, Ordering::Relaxed);
            }
            cursor += chunk_len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RateTracker;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_rate_tracker_cold_start_and_zero_hashes() {
        let mut tracker = RateTracker::new(0);

        // Zero hashes ran -> must remain 0.0 even after sleeping > 2ms and > 100ms
        assert_eq!(tracker.sample(0), 0.0);
        thread::sleep(Duration::from_millis(5));
        assert_eq!(tracker.sample(0), 0.0);

        // Once hashes advance after >= 2ms from the updated idle baseline, cold-start returns > 0.0
        thread::sleep(Duration::from_millis(5));
        let first_ghs = tracker.sample(50_000);
        assert!(
            first_ghs > 0.0 && first_ghs.is_finite(),
            "expected positive cold-start GH/s, got {first_ghs}"
        );

        // Immediate poll (< 100ms) keeps smoothed rate stable
        assert_eq!(tracker.sample(50_000), first_ghs);

        // Reset clears rate back to 0.0 and tracks new baseline
        tracker.reset(50_000);
        assert_eq!(tracker.sample(50_000), 0.0);
    }
}
