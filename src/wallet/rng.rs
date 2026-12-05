pub const SECP256K1_ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

#[cfg(windows)]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const MAX_SCALAR_RETRIES: usize = 64;

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        hAlgorithm: *mut core::ffi::c_void,
        pbBuffer: *mut u8,
        cbBuffer: u32,
        dwFlags: u32,
    ) -> i32;
}

/// Scrubs sensitive bytes in memory using volatile writes and a compiler fence.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Fills `buf` with cryptographically secure random bytes from Windows `BCryptGenRandom`.
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                    status as u32
                ));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = buf;
        Err("Windows BCryptGenRandom is required for CSPRNG".to_string())
    }
}

/// Returns `true` iff `bytes` (big-endian) is a valid secp256k1 scalar in `[1, n - 1]`.
#[inline]
pub fn is_valid_secp256k1_scalar(bytes: &[u8; 32]) -> bool {
    let is_zero = bytes.iter().all(|&b| b == 0);
    !is_zero && bytes < &SECP256K1_ORDER_BE
}

/// Generates a valid secp256k1 private key scalar `[1, n - 1]` using a caller-supplied entropy source.
pub fn generate_secp256k1_private_key_with<F>(mut fill: F) -> Result<[u8; 32], String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    for _ in 0..MAX_SCALAR_RETRIES {
        let mut candidate = [0u8; 32];
        fill(&mut candidate)?;
        if is_valid_secp256k1_scalar(&candidate) {
            return Ok(candidate);
        }
        zeroize_bytes(&mut candidate);
    }
    Err("CSPRNG failed to produce a valid secp256k1 scalar within retry bound".to_string())
}

/// Generates a random valid secp256k1 private key scalar `[1, n - 1]` via `BCryptGenRandom`.
pub fn generate_secp256k1_private_key() -> Result<[u8; 32], String> {
    generate_secp256k1_private_key_with(fill_random_bytes)
}
