use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt;
use std::ptr;
use std::sync::Arc;

use super::types::MinerError;

pub type HModule = *mut c_void;
pub type FarProc = *mut c_void;

pub type CUresult = i32;
pub type CUdevice = i32;
pub type CUdeviceptr = u64;
pub type CUcontext = *mut c_void;
pub type CUmodule = *mut c_void;
pub type CUfunction = *mut c_void;
pub type CUstream = *mut c_void;
pub type CUevent = *mut c_void;

pub const CUDA_SUCCESS: CUresult = 0;

// CUjit_option
pub const CU_JIT_MAX_REGISTERS: i32 = 0;
pub const CU_JIT_INFO_LOG_BUFFER: i32 = 3;
pub const CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES: i32 = 4;
pub const CU_JIT_ERROR_LOG_BUFFER: i32 = 5;
pub const CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES: i32 = 6;
pub const CU_JIT_TARGET: i32 = 9;
pub const CU_TARGET_COMPUTE_86: usize = 86;

// CUdevice_attribute
pub const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK: i32 = 1;
pub const CU_DEVICE_ATTRIBUTE_WARP_SIZE: i32 = 10;
pub const CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT: i32 = 16;
pub const CU_DEVICE_ATTRIBUTE_KERNEL_EXEC_TIMEOUT: i32 = 17;
pub const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR: i32 = 39;
pub const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: i32 = 75;
pub const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: i32 = 76;
pub const CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_MULTIPROCESSOR: i32 = 82;

// CUfunction_attribute
pub const CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK: i32 = 0;
pub const CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES: i32 = 1;
pub const CU_FUNC_ATTRIBUTE_CONST_SIZE_BYTES: i32 = 2;
pub const CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES: i32 = 3;
pub const CU_FUNC_ATTRIBUTE_NUM_REGS: i32 = 4;

// CUevent_flags
pub const CU_EVENT_DEFAULT: u32 = 0;
pub const CU_EVENT_BLOCKING_SYNC: u32 = 1;

const NVCUDA_DLL_PATH: &[u8] = b"C:\\Windows\\System32\\nvcuda.dll\0";

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(lp_lib_file_name: *const c_char) -> HModule;
    fn GetProcAddress(h_module: HModule, lp_proc_name: *const c_char) -> FarProc;
    fn FreeLibrary(h_module: HModule) -> i32;
    fn GetLastError() -> u32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CudaError {
    LoadLibrary {
        path: &'static str,
        win32_error: u32,
    },
    MissingSymbol {
        symbol: &'static str,
        win32_error: u32,
    },
    Driver {
        op: &'static str,
        code: CUresult,
        msg: String,
    },
    JitCompile {
        code: CUresult,
        msg: String,
        error_log: String,
        info_log: String,
    },
    InvalidArgument(String),
}

impl fmt::Display for CudaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoadLibrary { path, win32_error } => {
                write!(f, "LoadLibraryA({path}) failed with Win32 error {win32_error}")
            }
            Self::MissingSymbol {
                symbol,
                win32_error,
            } => {
                write!(
                    f,
                    "GetProcAddress({symbol}) failed with Win32 error {win32_error}"
                )
            }
            Self::Driver { op, code, msg } => {
                write!(f, "{op} failed with CUresult={code} ({msg})")
            }
            Self::JitCompile {
                code,
                msg,
                error_log,
                info_log,
            } => {
                write!(
                    f,
                    "cuModuleLoadDataEx failed with CUresult={code} ({msg}); error_log=[{error_log}]; info_log=[{info_log}]"
                )
            }
            Self::InvalidArgument(msg) => write!(f, "invalid CUDA argument: {msg}"),
        }
    }
}

impl std::error::Error for CudaError {}

impl From<CudaError> for MinerError {
    fn from(err: CudaError) -> Self {
        match err {
            CudaError::LoadLibrary { .. } | CudaError::MissingSymbol { .. } => {
                MinerError::CudaInit(err.to_string())
            }
            _ => MinerError::CudaRuntime(err.to_string()),
        }
    }
}

struct HModuleGuard(HModule);

impl Drop for HModuleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

pub struct CudaApi {
    hmod: HModule,
    pub cu_init: unsafe extern "system" fn(flags: u32) -> CUresult,
    pub cu_driver_get_version: unsafe extern "system" fn(driver_version: *mut i32) -> CUresult,
    pub cu_device_get: unsafe extern "system" fn(device: *mut CUdevice, ordinal: i32) -> CUresult,
    pub cu_device_get_count: unsafe extern "system" fn(count: *mut i32) -> CUresult,
    pub cu_device_get_name:
        unsafe extern "system" fn(name: *mut c_char, len: i32, dev: CUdevice) -> CUresult,
    pub cu_device_get_attribute:
        unsafe extern "system" fn(pi: *mut i32, attrib: i32, dev: CUdevice) -> CUresult,
    pub cu_ctx_create_v2:
        unsafe extern "system" fn(pctx: *mut CUcontext, flags: u32, dev: CUdevice) -> CUresult,
    pub cu_ctx_destroy_v2: unsafe extern "system" fn(ctx: CUcontext) -> CUresult,
    pub cu_ctx_set_current: unsafe extern "system" fn(ctx: CUcontext) -> CUresult,
    pub cu_module_load_data_ex: unsafe extern "system" fn(
        module: *mut CUmodule,
        image: *const c_void,
        num_options: u32,
        options: *mut i32,
        option_values: *mut *mut c_void,
    ) -> CUresult,
    pub cu_module_unload: unsafe extern "system" fn(hmod: CUmodule) -> CUresult,
    pub cu_module_get_function: unsafe extern "system" fn(
        hfunc: *mut CUfunction,
        hmod: CUmodule,
        name: *const c_char,
    ) -> CUresult,
    pub cu_func_get_attribute:
        unsafe extern "system" fn(pi: *mut i32, attrib: i32, hfunc: CUfunction) -> CUresult,
    pub cu_occupancy_max_active_blocks_per_multiprocessor: unsafe extern "system" fn(
        num_blocks: *mut i32,
        func: CUfunction,
        block_size: i32,
        dynamic_smem_size: usize,
    ) -> CUresult,
    pub cu_mem_alloc_v2:
        unsafe extern "system" fn(dptr: *mut CUdeviceptr, bytesize: usize) -> CUresult,
    pub cu_mem_free_v2: unsafe extern "system" fn(dptr: CUdeviceptr) -> CUresult,
    pub cu_memcpy_htod_v2: unsafe extern "system" fn(
        dst_device: CUdeviceptr,
        src_host: *const c_void,
        byte_count: usize,
    ) -> CUresult,
    pub cu_memcpy_dtoh_v2: unsafe extern "system" fn(
        dst_host: *mut c_void,
        src_device: CUdeviceptr,
        byte_count: usize,
    ) -> CUresult,
    pub cu_memset_d32_v2: unsafe extern "system" fn(
        dst_device: CUdeviceptr,
        ui: u32,
        n_u32_elems: usize,
    ) -> CUresult,
    #[allow(clippy::too_many_arguments)]
    pub cu_launch_kernel: unsafe extern "system" fn(
        f: CUfunction,
        grid_dim_x: u32,
        grid_dim_y: u32,
        grid_dim_z: u32,
        block_dim_x: u32,
        block_dim_y: u32,
        block_dim_z: u32,
        shared_mem_bytes: u32,
        h_stream: CUstream,
        kernel_params: *mut *mut c_void,
        extra: *mut *mut c_void,
    ) -> CUresult,
    pub cu_ctx_synchronize: unsafe extern "system" fn() -> CUresult,
    pub cu_event_create: unsafe extern "system" fn(ph_event: *mut CUevent, flags: u32) -> CUresult,
    pub cu_event_destroy_v2: unsafe extern "system" fn(h_event: CUevent) -> CUresult,
    pub cu_event_record:
        unsafe extern "system" fn(h_event: CUevent, h_stream: CUstream) -> CUresult,
    pub cu_event_synchronize: unsafe extern "system" fn(h_event: CUevent) -> CUresult,
    pub cu_event_elapsed_time: unsafe extern "system" fn(
        p_milliseconds: *mut f32,
        h_start: CUevent,
        h_end: CUevent,
    ) -> CUresult,
    pub cu_get_error_string:
        unsafe extern "system" fn(error: CUresult, p_str: *mut *const c_char) -> CUresult,
}

unsafe impl Send for CudaApi {}
unsafe impl Sync for CudaApi {}

impl Drop for CudaApi {
    fn drop(&mut self) {
        if !self.hmod.is_null() {
            unsafe {
                let _ = FreeLibrary(self.hmod);
            }
            self.hmod = ptr::null_mut();
        }
    }
}

unsafe fn resolve_symbol<T: Copy>(
    hmod: HModule,
    name_nul: &'static [u8],
    name_str: &'static str,
) -> Result<T, CudaError> {
    let proc_ptr = GetProcAddress(hmod, name_nul.as_ptr().cast::<c_char>());
    if proc_ptr.is_null() {
        return Err(CudaError::MissingSymbol {
            symbol: name_str,
            win32_error: GetLastError(),
        });
    }
    Ok(std::mem::transmute_copy(&proc_ptr))
}

impl CudaApi {
    pub fn load() -> Result<Arc<Self>, CudaError> {
        let hmod = unsafe { LoadLibraryA(NVCUDA_DLL_PATH.as_ptr().cast::<c_char>()) };
        if hmod.is_null() {
            return Err(CudaError::LoadLibrary {
                path: "C:\\Windows\\System32\\nvcuda.dll",
                win32_error: unsafe { GetLastError() },
            });
        }
        let mut guard = HModuleGuard(hmod);

        let api = unsafe {
            Self {
                hmod,
                cu_init: resolve_symbol(hmod, b"cuInit\0", "cuInit")?,
                cu_driver_get_version: resolve_symbol(
                    hmod,
                    b"cuDriverGetVersion\0",
                    "cuDriverGetVersion",
                )?,
                cu_device_get: resolve_symbol(hmod, b"cuDeviceGet\0", "cuDeviceGet")?,
                cu_device_get_count: resolve_symbol(
                    hmod,
                    b"cuDeviceGetCount\0",
                    "cuDeviceGetCount",
                )?,
                cu_device_get_name: resolve_symbol(hmod, b"cuDeviceGetName\0", "cuDeviceGetName")?,
                cu_device_get_attribute: resolve_symbol(
                    hmod,
                    b"cuDeviceGetAttribute\0",
                    "cuDeviceGetAttribute",
                )?,
                cu_ctx_create_v2: resolve_symbol(hmod, b"cuCtxCreate_v2\0", "cuCtxCreate_v2")?,
                cu_ctx_destroy_v2: resolve_symbol(hmod, b"cuCtxDestroy_v2\0", "cuCtxDestroy_v2")?,
                cu_ctx_set_current: resolve_symbol(
                    hmod,
                    b"cuCtxSetCurrent\0",
                    "cuCtxSetCurrent",
                )?,
                cu_module_load_data_ex: resolve_symbol(
                    hmod,
                    b"cuModuleLoadDataEx\0",
                    "cuModuleLoadDataEx",
                )?,
                cu_module_unload: resolve_symbol(hmod, b"cuModuleUnload\0", "cuModuleUnload")?,
                cu_module_get_function: resolve_symbol(
                    hmod,
                    b"cuModuleGetFunction\0",
                    "cuModuleGetFunction",
                )?,
                cu_func_get_attribute: resolve_symbol(
                    hmod,
                    b"cuFuncGetAttribute\0",
                    "cuFuncGetAttribute",
                )?,
                cu_occupancy_max_active_blocks_per_multiprocessor: resolve_symbol(
                    hmod,
                    b"cuOccupancyMaxActiveBlocksPerMultiprocessor\0",
                    "cuOccupancyMaxActiveBlocksPerMultiprocessor",
                )?,
                cu_mem_alloc_v2: resolve_symbol(hmod, b"cuMemAlloc_v2\0", "cuMemAlloc_v2")?,
                cu_mem_free_v2: resolve_symbol(hmod, b"cuMemFree_v2\0", "cuMemFree_v2")?,
                cu_memcpy_htod_v2: resolve_symbol(hmod, b"cuMemcpyHtoD_v2\0", "cuMemcpyHtoD_v2")?,
                cu_memcpy_dtoh_v2: resolve_symbol(hmod, b"cuMemcpyDtoH_v2\0", "cuMemcpyDtoH_v2")?,
                cu_memset_d32_v2: resolve_symbol(hmod, b"cuMemsetD32_v2\0", "cuMemsetD32_v2")?,
                cu_launch_kernel: resolve_symbol(hmod, b"cuLaunchKernel\0", "cuLaunchKernel")?,
                cu_ctx_synchronize: resolve_symbol(
                    hmod,
                    b"cuCtxSynchronize\0",
                    "cuCtxSynchronize",
                )?,
                cu_event_create: resolve_symbol(hmod, b"cuEventCreate\0", "cuEventCreate")?,
                cu_event_destroy_v2: resolve_symbol(
                    hmod,
                    b"cuEventDestroy_v2\0",
                    "cuEventDestroy_v2",
                )?,
                cu_event_record: resolve_symbol(hmod, b"cuEventRecord\0", "cuEventRecord")?,
                cu_event_synchronize: resolve_symbol(
                    hmod,
                    b"cuEventSynchronize\0",
                    "cuEventSynchronize",
                )?,
                cu_event_elapsed_time: resolve_symbol(
                    hmod,
                    b"cuEventElapsedTime\0",
                    "cuEventElapsedTime",
                )?,
                cu_get_error_string: resolve_symbol(
                    hmod,
                    b"cuGetErrorString\0",
                    "cuGetErrorString",
                )?,
            }
        };

        guard.0 = ptr::null_mut();
        Ok(Arc::new(api))
    }

    pub fn error_string(&self, code: CUresult) -> String {
        let mut p_str: *const c_char = ptr::null();
        let res = unsafe { (self.cu_get_error_string)(code, &mut p_str) };
        if res == CUDA_SUCCESS && !p_str.is_null() {
            unsafe { CStr::from_ptr(p_str) }
                .to_string_lossy()
                .into_owned()
        } else {
            format!("CUDA error {code}")
        }
    }

    pub fn check(&self, op: &'static str, code: CUresult) -> Result<(), CudaError> {
        if code == CUDA_SUCCESS {
            Ok(())
        } else {
            Err(CudaError::Driver {
                op,
                code,
                msg: self.error_string(code),
            })
        }
    }
}

#[derive(Clone)]
pub struct CudaDriver {
    api: Arc<CudaApi>,
}

impl CudaDriver {
    pub fn init() -> Result<Self, CudaError> {
        let api = CudaApi::load()?;
        let res = unsafe { (api.cu_init)(0) };
        api.check("cuInit", res)?;
        Ok(Self { api })
    }

    pub fn api(&self) -> &Arc<CudaApi> {
        &self.api
    }

    pub fn driver_version(&self) -> Result<i32, CudaError> {
        let mut ver = 0i32;
        let res = unsafe { (self.api.cu_driver_get_version)(&mut ver) };
        self.api.check("cuDriverGetVersion", res)?;
        Ok(ver)
    }

    pub fn device_count(&self) -> Result<i32, CudaError> {
        let mut count = 0i32;
        let res = unsafe { (self.api.cu_device_get_count)(&mut count) };
        self.api.check("cuDeviceGetCount", res)?;
        Ok(count)
    }

    pub fn device(&self, ordinal: i32) -> Result<CudaDevice, CudaError> {
        let mut dev: CUdevice = 0;
        let res = unsafe { (self.api.cu_device_get)(&mut dev, ordinal) };
        self.api.check("cuDeviceGet", res)?;
        Ok(CudaDevice {
            api: Arc::clone(&self.api),
            dev,
            ordinal,
        })
    }
}

#[derive(Clone)]
pub struct CudaDevice {
    api: Arc<CudaApi>,
    dev: CUdevice,
    ordinal: i32,
}

impl CudaDevice {
    pub fn raw(&self) -> CUdevice {
        self.dev
    }

    pub fn ordinal(&self) -> i32 {
        self.ordinal
    }

    pub fn name(&self) -> Result<String, CudaError> {
        let mut buf = [0u8; 256];
        let res = unsafe {
            (self.api.cu_device_get_name)(
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as i32,
                self.dev,
            )
        };
        self.api.check("cuDeviceGetName", res)?;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..end]).trim().to_string())
    }

    pub fn attribute(&self, attrib: i32) -> Result<i32, CudaError> {
        let mut val = 0i32;
        let res = unsafe { (self.api.cu_device_get_attribute)(&mut val, attrib, self.dev) };
        self.api.check("cuDeviceGetAttribute", res)?;
        Ok(val)
    }
}

pub struct CudaContextInner {
    api: Arc<CudaApi>,
    ctx: CUcontext,
    dev: CUdevice,
}

unsafe impl Send for CudaContextInner {}
unsafe impl Sync for CudaContextInner {}

impl Drop for CudaContextInner {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe {
                let _ = (self.api.cu_ctx_destroy_v2)(self.ctx);
            }
            self.ctx = ptr::null_mut();
        }
    }
}

impl CudaContextInner {
    pub fn bind_current(&self) -> Result<(), CudaError> {
        let res = unsafe { (self.api.cu_ctx_set_current)(self.ctx) };
        self.api.check("cuCtxSetCurrent", res)
    }

    fn bind_best_effort(&self) {
        unsafe {
            let _ = (self.api.cu_ctx_set_current)(self.ctx);
        }
    }
}

#[derive(Clone)]
pub struct CudaContext {
    inner: Arc<CudaContextInner>,
}

impl CudaContext {
    pub fn create(driver: &CudaDriver, ordinal: i32) -> Result<Self, CudaError> {
        let dev = driver.device(ordinal)?;
        let mut ctx: CUcontext = ptr::null_mut();
        let res = unsafe { (driver.api.cu_ctx_create_v2)(&mut ctx, 0, dev.raw()) };
        driver.api.check("cuCtxCreate_v2", res)?;
        Ok(Self {
            inner: Arc::new(CudaContextInner {
                api: Arc::clone(&driver.api),
                ctx,
                dev: dev.raw(),
            }),
        })
    }

    pub fn raw(&self) -> CUcontext {
        self.inner.ctx
    }

    pub fn device_handle(&self) -> CUdevice {
        self.inner.dev
    }

    pub fn make_current(&self) -> Result<(), CudaError> {
        self.inner.bind_current()
    }

    pub fn synchronize(&self) -> Result<(), CudaError> {
        self.inner.bind_current()?;
        let res = unsafe { (self.inner.api.cu_ctx_synchronize)() };
        self.inner.api.check("cuCtxSynchronize", res)
    }

    pub fn inner(&self) -> &Arc<CudaContextInner> {
        &self.inner
    }
}

pub struct CudaModuleInner {
    ctx: Arc<CudaContextInner>,
    module: CUmodule,
}

unsafe impl Send for CudaModuleInner {}
unsafe impl Sync for CudaModuleInner {}

impl Drop for CudaModuleInner {
    fn drop(&mut self) {
        if !self.module.is_null() {
            self.ctx.bind_best_effort();
            unsafe {
                let _ = (self.ctx.api.cu_module_unload)(self.module);
            }
            self.module = ptr::null_mut();
        }
    }
}

pub struct JitModule {
    pub module: CudaModule,
    pub info_log: String,
    pub error_log: String,
}

#[derive(Clone)]
pub struct CudaModule {
    inner: Arc<CudaModuleInner>,
}

fn extract_jit_log(buf: &[u8], reported_len: *mut c_void) -> String {
    let written = (reported_len as usize).min(buf.len());
    let slice = &buf[..written];
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul_pos]).trim().to_string()
}

impl CudaModule {
    pub fn load_ptx(
        ctx: &CudaContext,
        ptx_cstr: &CStr,
        target_compute: Option<usize>,
        max_registers: Option<usize>,
    ) -> Result<JitModule, CudaError> {
        ctx.make_current()?;

        let mut info_buf = vec![0u8; 8192];
        let mut err_buf = vec![0u8; 8192];

        let mut options = vec![
            CU_JIT_INFO_LOG_BUFFER,
            CU_JIT_INFO_LOG_BUFFER_SIZE_BYTES,
            CU_JIT_ERROR_LOG_BUFFER,
            CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES,
        ];
        let mut values: Vec<*mut c_void> = vec![
            info_buf.as_mut_ptr().cast::<c_void>(),
            info_buf.len() as *mut c_void,
            err_buf.as_mut_ptr().cast::<c_void>(),
            err_buf.len() as *mut c_void,
        ];

        if let Some(target) = target_compute {
            options.push(CU_JIT_TARGET);
            values.push(target as *mut c_void);
        }
        if let Some(max_regs) = max_registers {
            options.push(CU_JIT_MAX_REGISTERS);
            values.push(max_regs as *mut c_void);
        }

        let mut module: CUmodule = ptr::null_mut();
        let res = unsafe {
            (ctx.inner.api.cu_module_load_data_ex)(
                &mut module,
                ptx_cstr.as_ptr().cast::<c_void>(),
                options.len() as u32,
                options.as_mut_ptr(),
                values.as_mut_ptr(),
            )
        };

        let info_log = extract_jit_log(&info_buf, values[1]);
        let error_log = extract_jit_log(&err_buf, values[3]);

        if res != CUDA_SUCCESS {
            return Err(CudaError::JitCompile {
                code: res,
                msg: ctx.inner.api.error_string(res),
                error_log,
                info_log,
            });
        }

        Ok(JitModule {
            module: Self {
                inner: Arc::new(CudaModuleInner {
                    ctx: Arc::clone(&ctx.inner),
                    module,
                }),
            },
            info_log,
            error_log,
        })
    }

    pub fn function(&self, name: &str) -> Result<CudaFunction, CudaError> {
        self.inner.ctx.bind_current()?;
        let cname = CString::new(name)
            .map_err(|_| CudaError::InvalidArgument(format!("interior NUL in kernel name {name}")))?;
        let mut func: CUfunction = ptr::null_mut();
        let res = unsafe {
            (self.inner.ctx.api.cu_module_get_function)(
                &mut func,
                self.inner.module,
                cname.as_ptr(),
            )
        };
        self.inner
            .ctx
            .api
            .check("cuModuleGetFunction", res)?;
        Ok(CudaFunction {
            module: Arc::clone(&self.inner),
            func,
        })
    }
}

#[derive(Clone)]
pub struct CudaFunction {
    module: Arc<CudaModuleInner>,
    func: CUfunction,
}

unsafe impl Send for CudaFunction {}
unsafe impl Sync for CudaFunction {}

impl CudaFunction {
    pub fn raw(&self) -> CUfunction {
        self.func
    }

    pub fn attribute(&self, attrib: i32) -> Result<i32, CudaError> {
        self.module.ctx.bind_current()?;
        let mut val = 0i32;
        let res = unsafe { (self.module.ctx.api.cu_func_get_attribute)(&mut val, attrib, self.func) };
        self.module.ctx.api.check("cuFuncGetAttribute", res)?;
        Ok(val)
    }

    pub fn local_size_bytes(&self) -> Result<i32, CudaError> {
        self.attribute(CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES)
    }

    pub fn num_regs(&self) -> Result<i32, CudaError> {
        self.attribute(CU_FUNC_ATTRIBUTE_NUM_REGS)
    }

    pub fn max_threads_per_block(&self) -> Result<i32, CudaError> {
        self.attribute(CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK)
    }

    pub fn shared_size_bytes(&self) -> Result<i32, CudaError> {
        self.attribute(CU_FUNC_ATTRIBUTE_SHARED_SIZE_BYTES)
    }

    pub fn const_size_bytes(&self) -> Result<i32, CudaError> {
        self.attribute(CU_FUNC_ATTRIBUTE_CONST_SIZE_BYTES)
    }

    pub fn max_active_blocks_per_sm(
        &self,
        block_size: i32,
        dynamic_smem_bytes: usize,
    ) -> Result<i32, CudaError> {
        self.module.ctx.bind_current()?;
        let mut blocks = 0i32;
        let res = unsafe {
            (self.module.ctx.api.cu_occupancy_max_active_blocks_per_multiprocessor)(
                &mut blocks,
                self.func,
                block_size,
                dynamic_smem_bytes,
            )
        };
        self.module
            .ctx
            .api
            .check("cuOccupancyMaxActiveBlocksPerMultiprocessor", res)?;
        Ok(blocks)
    }

    /// Launches the CUDA kernel on the bound context.
    ///
    /// # Safety
    /// Callers must ensure `kernel_params` points to a valid array of pointers matching the PTX
    /// `.param` layout and remaining valid for the duration of `cuLaunchKernel`.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn launch(
        &self,
        grid_dim: (u32, u32, u32),
        block_dim: (u32, u32, u32),
        shared_mem_bytes: u32,
        stream: CUstream,
        kernel_params: &mut [*mut c_void],
    ) -> Result<(), CudaError> {
        self.module.ctx.bind_current()?;
        let res = (self.module.ctx.api.cu_launch_kernel)(
            self.func,
            grid_dim.0,
            grid_dim.1,
            grid_dim.2,
            block_dim.0,
            block_dim.1,
            block_dim.2,
            shared_mem_bytes,
            stream,
            kernel_params.as_mut_ptr(),
            ptr::null_mut(),
        );
        self.module.ctx.api.check("cuLaunchKernel", res)
    }
}

pub struct CudaDeviceBuffer {
    ctx: Arc<CudaContextInner>,
    ptr: CUdeviceptr,
    len_bytes: usize,
}

unsafe impl Send for CudaDeviceBuffer {}
unsafe impl Sync for CudaDeviceBuffer {}

impl Drop for CudaDeviceBuffer {
    fn drop(&mut self) {
        if self.ptr != 0 {
            self.ctx.bind_best_effort();
            unsafe {
                let _ = (self.ctx.api.cu_mem_free_v2)(self.ptr);
            }
            self.ptr = 0;
        }
    }
}

impl CudaDeviceBuffer {
    pub fn alloc(ctx: &CudaContext, len_bytes: usize) -> Result<Self, CudaError> {
        if len_bytes == 0 {
            return Err(CudaError::InvalidArgument(
                "CUDA allocation size must be > 0".to_string(),
            ));
        }
        ctx.make_current()?;
        let mut ptr: CUdeviceptr = 0;
        let res = unsafe { (ctx.inner.api.cu_mem_alloc_v2)(&mut ptr, len_bytes) };
        ctx.inner.api.check("cuMemAlloc_v2", res)?;
        Ok(Self {
            ctx: Arc::clone(&ctx.inner),
            ptr,
            len_bytes,
        })
    }

    pub fn ptr(&self) -> CUdeviceptr {
        self.ptr
    }

    pub fn len_bytes(&self) -> usize {
        self.len_bytes
    }

    pub fn memset_d32(&self, value: u32, count_u32: usize) -> Result<(), CudaError> {
        let bytes = count_u32
            .checked_mul(4)
            .ok_or_else(|| CudaError::InvalidArgument("memset_d32 count overflow".to_string()))?;
        if bytes > self.len_bytes {
            return Err(CudaError::InvalidArgument(format!(
                "memset_d32 out of bounds: {bytes} > {}",
                self.len_bytes
            )));
        }
        self.ctx.bind_current()?;
        let res = unsafe { (self.ctx.api.cu_memset_d32_v2)(self.ptr, value, count_u32) };
        self.ctx.api.check("cuMemsetD32_v2", res)
    }

    pub fn copy_from_host<T: Copy>(&self, src: &[T]) -> Result<(), CudaError> {
        let byte_len = std::mem::size_of_val(src);
        if byte_len > self.len_bytes {
            return Err(CudaError::InvalidArgument(format!(
                "copy_from_host out of bounds: {byte_len} > {}",
                self.len_bytes
            )));
        }
        if byte_len == 0 {
            return Ok(());
        }
        self.ctx.bind_current()?;
        let res = unsafe {
            (self.ctx.api.cu_memcpy_htod_v2)(self.ptr, src.as_ptr().cast::<c_void>(), byte_len)
        };
        self.ctx.api.check("cuMemcpyHtoD_v2", res)
    }

    pub fn copy_to_host<T: Copy>(&self, dst: &mut [T]) -> Result<(), CudaError> {
        let byte_len = std::mem::size_of_val(dst);
        if byte_len > self.len_bytes {
            return Err(CudaError::InvalidArgument(format!(
                "copy_to_host out of bounds: {byte_len} > {}",
                self.len_bytes
            )));
        }
        if byte_len == 0 {
            return Ok(());
        }
        self.ctx.bind_current()?;
        let res = unsafe {
            (self.ctx.api.cu_memcpy_dtoh_v2)(dst.as_mut_ptr().cast::<c_void>(), self.ptr, byte_len)
        };
        self.ctx.api.check("cuMemcpyDtoH_v2", res)
    }
}

pub struct CudaEvent {
    ctx: Arc<CudaContextInner>,
    event: CUevent,
}

unsafe impl Send for CudaEvent {}
unsafe impl Sync for CudaEvent {}

impl Drop for CudaEvent {
    fn drop(&mut self) {
        if !self.event.is_null() {
            self.ctx.bind_best_effort();
            unsafe {
                let _ = (self.ctx.api.cu_event_destroy_v2)(self.event);
            }
            self.event = ptr::null_mut();
        }
    }
}

impl CudaEvent {
    pub fn new(ctx: &CudaContext, flags: u32) -> Result<Self, CudaError> {
        ctx.make_current()?;
        let mut event: CUevent = ptr::null_mut();
        let res = unsafe { (ctx.inner.api.cu_event_create)(&mut event, flags) };
        ctx.inner.api.check("cuEventCreate", res)?;
        Ok(Self {
            ctx: Arc::clone(&ctx.inner),
            event,
        })
    }

    pub fn record_default_stream(&self) -> Result<(), CudaError> {
        self.ctx.bind_current()?;
        let res = unsafe { (self.ctx.api.cu_event_record)(self.event, ptr::null_mut()) };
        self.ctx.api.check("cuEventRecord", res)
    }

    /// # Safety
    /// `stream` must be null (default stream) or a valid `CUstream` belonging to this context.
    pub unsafe fn record(&self, stream: CUstream) -> Result<(), CudaError> {
        self.ctx.bind_current()?;
        let res = (self.ctx.api.cu_event_record)(self.event, stream);
        self.ctx.api.check("cuEventRecord", res)
    }

    pub fn synchronize(&self) -> Result<(), CudaError> {
        self.ctx.bind_current()?;
        let res = unsafe { (self.ctx.api.cu_event_synchronize)(self.event) };
        self.ctx.api.check("cuEventSynchronize", res)
    }

    pub fn elapsed_ms(start: &Self, end: &Self) -> Result<f32, CudaError> {
        end.ctx.bind_current()?;
        let mut ms = 0.0f32;
        let res = unsafe { (end.ctx.api.cu_event_elapsed_time)(&mut ms, start.event, end.event) };
        end.ctx.api.check("cuEventElapsedTime", res)?;
        Ok(ms)
    }
}
