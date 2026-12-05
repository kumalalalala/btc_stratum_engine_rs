use crate::crypto::sha256::{
    precompute_chunk1_invariants, sha256_midstate, sha256d, Chunk1Invariants,
};
use crate::encoding::hex::{decode_hex, decode_hex_32, encode_hex};
use crate::math::u256::{
    difficulty_to_target_le, hash_le_meets_target, hash_le_to_difficulty, nbits_to_target,
};

/// Hashing execution backend that produced a `ShareCandidate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashDevice {
    Gpu,
    Cpu,
}

/// Validated Stratum V1 mining job ready for `WorkTemplate` expansion.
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

/// Per-`extranonce2` precomputed work unit for GPU (`sm_86`) and CPU `SHA-256d` workers.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkTemplate {
    pub job_id: String,
    pub extranonce2: Vec<u8>,
    pub ntime_u32: u32,
    pub nbits_u32: u32,
    pub merkle_root: [u8; 32],
    pub header_80b: [u8; 80],
    pub midstate: [u32; 8],
    pub invariants: Chunk1Invariants,
    pub target_le: [u8; 32],
    pub target_words_le: [u32; 8],
    pub share_difficulty: f64,
}

/// Verified PoW candidate meeting `WorkTemplate::target_le`.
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

/// Strictly parses an 8-character big-endian hex string (`version`, `nbits`, `ntime`) into `u32`.
pub fn parse_be_hex_u32(hex_8: &str) -> Result<u32, String> {
    if hex_8.len() != 8 {
        return Err(format!(
            "expected 8 hex chars for u32 field, got {} chars",
            hex_8.len()
        ));
    }
    let bytes = decode_hex(hex_8)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Decodes a 64-char Stratum `prevhash` by applying a 4-byte word-by-word byte swap
/// to produce Bitcoin's internal 32-byte little-endian `hashPrevBlock` header layout.
pub fn decode_stratum_prevhash(prevhash_hex: &str) -> Result<[u8; 32], String> {
    let mut bytes = decode_hex_32(prevhash_hex)?;
    for word in bytes.as_chunks_mut::<4>().0 {
        word.reverse();
    }
    Ok(bytes)
}

/// Assembles raw coinbase bytes: `coinb1 || extranonce1 || extranonce2 || coinb2`.
pub fn compute_coinbase_tx(
    coinb1: &[u8],
    extranonce1: &[u8],
    extranonce2: &[u8],
    coinb2: &[u8],
) -> Vec<u8> {
    let total_len = coinb1.len() + extranonce1.len() + extranonce2.len() + coinb2.len();
    let mut tx = Vec::with_capacity(total_len);
    tx.extend_from_slice(coinb1);
    tx.extend_from_slice(extranonce1);
    tx.extend_from_slice(extranonce2);
    tx.extend_from_slice(coinb2);
    tx
}

/// Computes raw 32-byte `merkle_root` by hashing the coinbase with `SHA-256d` and folding
/// sequentially across `merkle_branches` (`SHA256d(cur || branch)`) with zero byte reversals.
pub fn compute_merkle_root(
    coinb1: &[u8],
    extranonce1: &[u8],
    extranonce2: &[u8],
    coinb2: &[u8],
    merkle_branches: &[[u8; 32]],
) -> [u8; 32] {
    let coinbase = compute_coinbase_tx(coinb1, extranonce1, extranonce2, coinb2);
    let mut cur = sha256d(&coinbase);
    let mut pair = [0u8; 64];
    for branch in merkle_branches {
        pair[..32].copy_from_slice(&cur);
        pair[32..64].copy_from_slice(branch);
        cur = sha256d(&pair);
    }
    cur
}

/// Assembles the exact 80-byte Bitcoin block header in wire order.
pub fn assemble_header_80b(
    version_u32: u32,
    prevhash_le_bytes: &[u8; 32],
    merkle_root: &[u8; 32],
    ntime_u32: u32,
    nbits_u32: u32,
    nonce_u32: u32,
) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version_u32.to_le_bytes());
    header[4..36].copy_from_slice(prevhash_le_bytes);
    header[36..68].copy_from_slice(merkle_root);
    header[68..72].copy_from_slice(&ntime_u32.to_le_bytes());
    header[72..76].copy_from_slice(&nbits_u32.to_le_bytes());
    header[76..80].copy_from_slice(&nonce_u32.to_le_bytes());
    header
}

/// Converts a 32-byte little-endian target into 8 little-endian `u32` words (`word[7]` is MSW).
pub fn target_to_words_le(target_le: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (i, slot) in words.iter_mut().enumerate() {
        let base = i * 4;
        *slot = u32::from_le_bytes([
            target_le[base],
            target_le[base + 1],
            target_le[base + 2],
            target_le[base + 3],
        ]);
    }
    words
}

/// Converts a Stratum share difficulty (`> 0.0`, finite) to a 32-byte little-endian target.
pub fn share_target_le(share_difficulty: f64) -> Result<[u8; 32], String> {
    if !share_difficulty.is_finite() || share_difficulty <= 0.0 {
        return Err(format!("invalid share difficulty: {share_difficulty}"));
    }
    Ok(difficulty_to_target_le(share_difficulty))
}

/// Converts Bitcoin compact `nBits` (big-endian `u32`) to a 32-byte little-endian block target.
pub fn block_target_le(nbits_u32: u32) -> [u8; 32] {
    nbits_to_target(nbits_u32)
}

/// Builds a `WorkTemplate` using `job.ntime_u32`, enforcing that the coinbase audit passed.
pub fn build_work_template(job: &MiningJob, extranonce2: &[u8]) -> Result<WorkTemplate, String> {
    build_work_template_with_ntime(job, extranonce2, job.ntime_u32)
}

/// Builds a `WorkTemplate` with an explicit `ntime_u32`, enforcing `job.audit_passed`.
pub fn build_work_template_with_ntime(
    job: &MiningJob,
    extranonce2: &[u8],
    ntime_u32: u32,
) -> Result<WorkTemplate, String> {
    if !job.audit_passed {
        return Err(format!(
            "refusing to build work template for unaudited job '{}'",
            job.job_id
        ));
    }
    if job.extranonce2_size == 0 {
        return Err("job has extranonce2_size == 0".to_string());
    }
    if extranonce2.len() != job.extranonce2_size {
        return Err(format!(
            "extranonce2 length mismatch: expected {} bytes, got {}",
            job.extranonce2_size,
            extranonce2.len()
        ));
    }

    let target_le = share_target_le(job.share_difficulty)?;
    let target_words_le = target_to_words_le(&target_le);

    let merkle_root = compute_merkle_root(
        &job.coinb1,
        &job.extranonce1,
        extranonce2,
        &job.coinb2,
        &job.merkle_branches,
    );
    let header_80b = assemble_header_80b(
        job.version_u32,
        &job.prevhash_le_bytes,
        &merkle_root,
        ntime_u32,
        job.nbits_u32,
        0,
    );

    let chunk0: &[u8; 64] = header_80b[0..64]
        .try_into()
        .map_err(|_| "internal slice error for chunk0".to_string())?;
    let midstate = sha256_midstate(chunk0);
    let w0 = u32::from_be_bytes([
        header_80b[64],
        header_80b[65],
        header_80b[66],
        header_80b[67],
    ]);
    let w1 = u32::from_be_bytes([
        header_80b[68],
        header_80b[69],
        header_80b[70],
        header_80b[71],
    ]);
    let w2 = u32::from_be_bytes([
        header_80b[72],
        header_80b[73],
        header_80b[74],
        header_80b[75],
    ]);
    let invariants = precompute_chunk1_invariants(&midstate, w0, w1, w2);

    Ok(WorkTemplate {
        job_id: job.job_id.clone(),
        extranonce2: extranonce2.to_vec(),
        ntime_u32,
        nbits_u32: job.nbits_u32,
        merkle_root,
        header_80b,
        midstate,
        invariants,
        target_le,
        target_words_le,
        share_difficulty: job.share_difficulty,
    })
}

/// Cross-verifies a candidate `nonce_u32` on CPU `SHA-256d` against `template.target_le`.
pub fn verify_work_candidate(
    template: &WorkTemplate,
    nonce_u32: u32,
    source: HashDevice,
) -> Result<ShareCandidate, String> {
    let mut header = template.header_80b;
    header[76..80].copy_from_slice(&nonce_u32.to_le_bytes());
    let hash_le = sha256d(&header);
    if !hash_le_meets_target(&hash_le, &template.target_le) {
        return Err(format!(
            "candidate nonce 0x{nonce_u32:08x} for job '{}' does not meet share target",
            template.job_id
        ));
    }
    let difficulty = hash_le_to_difficulty(&hash_le);
    Ok(ShareCandidate {
        job_id: template.job_id.clone(),
        extranonce2: template.extranonce2.clone(),
        ntime_u32: template.ntime_u32,
        nonce_u32,
        hash_le,
        difficulty,
        source,
    })
}

/// Returns `true` iff `hash_le <= block_target(nbits_u32)` and the block target is non-zero.
pub fn meets_block_target(hash_le: &[u8; 32], nbits_u32: u32) -> bool {
    let target = block_target_le(nbits_u32);
    target != [0u8; 32] && hash_le_meets_target(hash_le, &target)
}

/// Encodes a `u64` counter into a fixed-length big-endian `extranonce2` byte vector.
pub fn extranonce2_from_u64(counter: u64, extranonce2_size: usize) -> Result<Vec<u8>, String> {
    if extranonce2_size == 0 {
        return Err("extranonce2_size must be > 0".to_string());
    }
    let be = counter.to_be_bytes();
    if extranonce2_size < 8 {
        let shift = extranonce2_size * 8;
        if (counter >> shift) != 0 {
            return Err(format!(
                "extranonce2 counter {counter} overflows {extranonce2_size} byte(s)"
            ));
        }
        return Ok(be[8 - extranonce2_size..8].to_vec());
    }
    let mut out = vec![0u8; extranonce2_size];
    out[extranonce2_size - 8..extranonce2_size].copy_from_slice(&be);
    Ok(out)
}

/// Formats `extranonce2` as exact `extranonce2_size * 2` lowercase hex characters.
pub fn format_extranonce2_hex(extranonce2: &[u8], extranonce2_size: usize) -> Result<String, String> {
    if extranonce2_size == 0 {
        return Err("extranonce2_size must be > 0".to_string());
    }
    if extranonce2.len() != extranonce2_size {
        return Err(format!(
            "extranonce2 length mismatch: expected {extranonce2_size} bytes, got {}",
            extranonce2.len()
        ));
    }
    Ok(encode_hex(extranonce2))
}

/// Formats a `u32` header field (`ntime` or `nonce`) as 8-char lowercase big-endian hex.
#[inline]
pub fn format_be_u32_hex(val: u32) -> String {
    format!("{val:08x}")
}

/// Formats the exact 5-element Stratum `mining.submit` parameter tuple:
/// `[worker_name, job_id, extranonce2_hex, ntime_be8, nonce_be8]`.
pub fn submit_params(
    candidate: &ShareCandidate,
    worker_name: &str,
    extranonce2_size: usize,
) -> Result<[String; 5], String> {
    if worker_name.trim().is_empty() {
        return Err("worker_name must not be empty".to_string());
    }
    if candidate.job_id.is_empty() {
        return Err("candidate job_id must not be empty".to_string());
    }
    let en2_hex = format_extranonce2_hex(&candidate.extranonce2, extranonce2_size)?;
    Ok([
        worker_name.to_string(),
        candidate.job_id.clone(),
        en2_hex,
        format_be_u32_hex(candidate.ntime_u32),
        format_be_u32_hex(candidate.nonce_u32),
    ])
}
