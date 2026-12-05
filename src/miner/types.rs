use std::fmt;

use crate::crypto::sha256::{
    precompute_chunk1_invariants, sha256_midstate, sha256d, Chunk1Invariants,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashDevice {
    Gpu,
    Cpu,
}

impl HashDevice {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gpu => "gpu",
            Self::Cpu => "cpu",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MinerError {
    CudaInit(String),
    CudaRuntime(String),
    SpillDetected { local_bytes: i32 },
    InvalidJob(String),
    AuditFailed(String),
    InvalidConfig(String),
    VerificationFailed { nonce: u32 },
}

impl fmt::Display for MinerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CudaInit(msg) => write!(f, "CUDA initialization error: {msg}"),
            Self::CudaRuntime(msg) => write!(f, "CUDA runtime error: {msg}"),
            Self::SpillDetected { local_bytes } => {
                write!(
                    f,
                    "PTX kernel spilled {local_bytes} bytes to local memory (must be 0)"
                )
            }
            Self::InvalidJob(msg) => write!(f, "invalid mining job: {msg}"),
            Self::AuditFailed(msg) => write!(f, "coinbase audit failed: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid miner config: {msg}"),
            Self::VerificationFailed { nonce } => {
                write!(
                    f,
                    "CPU cross-verification rejected GPU candidate nonce {nonce:#010x}"
                )
            }
        }
    }
}

impl std::error::Error for MinerError {}

impl From<MinerError> for String {
    fn from(err: MinerError) -> Self {
        err.to_string()
    }
}

/// Stratum V1 job snapshot shared between `stratum` (M3) and `miner` (M2).
#[derive(Clone, Debug, PartialEq)]
pub struct MiningJob {
    pub job_id: String,
    pub version_u32: u32,
    pub prevhash_le_bytes: [u8; 32],
    pub coinb1: Vec<u8>,
    pub coinb2: Vec<u8>,
    pub merkle_branches: Vec<[u8; 32]>,
    pub ntime_u32: u32,
    pub nbits_u32: u32,
    pub clean_jobs: bool,
    pub extranonce1: Vec<u8>,
    pub extranonce2_size: usize,
    pub share_difficulty: f64,
    pub network_height: Option<u64>,
    pub audit_passed: bool,
}

impl MiningJob {
    /// Assembles the 80-byte block header (with `nonce = 0`) for a given `extranonce2`.
    pub fn build_header80(&self, extranonce2: &[u8]) -> Result<[u8; 80], MinerError> {
        if self.extranonce2_size == 0 {
            return Err(MinerError::InvalidJob(
                "extranonce2_size must be >= 1".to_string(),
            ));
        }
        if extranonce2.len() != self.extranonce2_size {
            return Err(MinerError::InvalidJob(format!(
                "extranonce2 length mismatch: expected {}, got {}",
                self.extranonce2_size,
                extranonce2.len()
            )));
        }

        let mut coinbase = Vec::with_capacity(
            self.coinb1.len() + self.extranonce1.len() + extranonce2.len() + self.coinb2.len(),
        );
        coinbase.extend_from_slice(&self.coinb1);
        coinbase.extend_from_slice(&self.extranonce1);
        coinbase.extend_from_slice(extranonce2);
        coinbase.extend_from_slice(&self.coinb2);

        let mut merkle_root = sha256d(&coinbase);
        let mut concat = [0u8; 64];
        for branch in &self.merkle_branches {
            concat[..32].copy_from_slice(&merkle_root);
            concat[32..].copy_from_slice(branch);
            merkle_root = sha256d(&concat);
        }

        let mut header = [0u8; 80];
        header[0..4].copy_from_slice(&self.version_u32.to_le_bytes());
        header[4..36].copy_from_slice(&self.prevhash_le_bytes);
        header[36..68].copy_from_slice(&merkle_root);
        header[68..72].copy_from_slice(&self.ntime_u32.to_le_bytes());
        header[72..76].copy_from_slice(&self.nbits_u32.to_le_bytes());
        Ok(header)
    }
}

/// Precomputed per-`extranonce2` hashing state ready for GPU PTX and fast CPU loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkTemplate {
    pub header_template: [u8; 80],
    pub midstate: [u32; 8],
    pub invariants: Chunk1Invariants,
    pub w0: u32,
    pub w1: u32,
    pub w2: u32,
    pub target_le: [u8; 32],
    pub target_words_le: [u32; 8],
    pub top32_zero: bool,
}

impl WorkTemplate {
    /// Builds a `WorkTemplate` from an 80-byte header template and 256-bit LE target.
    pub fn from_header80(mut header80: [u8; 80], target_le: [u8; 32]) -> Self {
        header80[76..80].fill(0);
        let chunk0: &[u8; 64] = header80[0..64].try_into().expect("64-byte chunk0");
        let midstate = sha256_midstate(chunk0);
        let w0 = u32::from_be_bytes([header80[64], header80[65], header80[66], header80[67]]);
        let w1 = u32::from_be_bytes([header80[68], header80[69], header80[70], header80[71]]);
        let w2 = u32::from_be_bytes([header80[72], header80[73], header80[74], header80[75]]);
        let invariants = precompute_chunk1_invariants(&midstate, w0, w1, w2);

        let mut target_words_le = [0u32; 8];
        for (i, word) in target_words_le.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                target_le[off],
                target_le[off + 1],
                target_le[off + 2],
                target_le[off + 3],
            ]);
        }
        let top32_zero = target_words_le[7] == 0;

        Self {
            header_template: header80,
            midstate,
            invariants,
            w0,
            w1,
            w2,
            target_le,
            target_words_le,
            top32_zero,
        }
    }

    #[inline]
    pub fn header_with_nonce(&self, nonce_u32: u32) -> [u8; 80] {
        let mut h = self.header_template;
        h[76..80].copy_from_slice(&nonce_u32.to_le_bytes());
        h
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ShareCandidate {
    pub job_id: String,
    pub extranonce2: Vec<u8>,
    pub ntime_u32: u32,
    pub nonce_u32: u32,
    pub hash_le: [u8; 32],
    pub difficulty: f64,
    pub source: HashDevice,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuDeviceInfo {
    pub ordinal: i32,
    pub name: String,
    pub driver_version: i32,
    pub compute_major: i32,
    pub compute_minor: i32,
    pub multiprocessor_count: i32,
    pub max_threads_per_sm: i32,
    pub warp_size: i32,
    pub num_regs: i32,
    pub local_size_bytes: i32,
    pub max_active_blocks_per_sm: i32,
    pub theoretical_occupancy_pct: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MinerStats {
    pub gpu_active: bool,
    pub cpu_active: bool,
    pub gpu_hashes_total: u64,
    pub cpu_hashes_total: u64,
    pub gpu_hashrate_ghs: f64,
    pub cpu_hashrate_ghs: f64,
    pub total_hashrate_ghs: f64,
    pub gpu_last_batch_ms: f64,
    pub gpu_batch_size: u32,
    pub gpu_regs: i32,
    pub gpu_local_bytes: i32,
    pub gpu_occupancy_pct: u32,
    pub gpu_candidates_found: u64,
    pub gpu_candidates_verified: u64,
    pub gpu_false_positives: u64,
    pub cpu_threads: usize,
    pub cpu_candidates_found: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MinerConfig {
    pub enable_gpu: bool,
    pub enable_cpu: bool,
    pub gpu_ordinal: i32,
    pub initial_gpu_batch_nonces: u32,
    pub min_gpu_batch_nonces: u32,
    pub max_gpu_batch_nonces: u32,
    pub target_kernel_ms: f32,
    pub cpu_threads: usize,
    pub max_hits_per_batch: u32,
}

impl Default for MinerConfig {
    fn default() -> Self {
        Self {
            enable_gpu: true,
            enable_cpu: true,
            gpu_ordinal: 0,
            initial_gpu_batch_nonces: 1 << 25,
            min_gpu_batch_nonces: 1 << 23,
            max_gpu_batch_nonces: 1 << 26,
            target_kernel_ms: 35.0,
            cpu_threads: 0,
            max_hits_per_batch: 256,
        }
    }
}
