//! GPU (`sm_86` PTX via `nvcuda.dll`) and multi-threaded CPU `SHA-256d` mining engine.

pub mod coordinator;
pub mod cpu;
pub mod cuda_ffi;
pub mod gpu;
pub mod ptx_sm86;
pub mod types;

pub use coordinator::{encode_worker_extranonce2, Extranonce2Allocator, MiningCoordinator};
pub use cpu::{sha256d_from_invariants_fast, verify_candidate_cpu, CpuMiner, CpuScanResult};
pub use gpu::{GpuBatchResult, GpuMiner};
pub use ptx_sm86::{sha256d_ptx_cstr, sha256d_ptx_str, SHA256D_KERNEL_NAME};
pub use types::{
    GpuDeviceInfo, HashDevice, MinerConfig, MinerError, MinerStats, MiningJob, ShareCandidate,
    WorkTemplate,
};
