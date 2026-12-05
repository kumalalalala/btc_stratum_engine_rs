const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn decode_nibble(b: u8, idx: usize) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x} at index {idx}")),
    }
}

/// Encodes raw bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly decodes ASCII hex (even length, `[0-9a-fA-F]` only; rejects whitespace/UTF-8).
pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {} chars", raw.len()));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for (pair_idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_nibble(pair[0], pair_idx * 2)?;
        let lo = decode_nibble(pair[1], pair_idx * 2 + 1)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Strictly decodes a 64-char ASCII hex string into `[u8; 32]` with zero heap allocation.
pub fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64 hex chars (32 bytes), got {} chars",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_nibble(pair[0], i * 2)?;
        let lo = decode_nibble(pair[1], i * 2 + 1)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
