use crate::crypto::sha256::sha256d;

pub const BITCOIN_BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE58_DECODE_TABLE: [i8; 256] = {
    let mut table = [-1i8; 256];
    let mut i = 0;
    while i < 58 {
        table[BITCOIN_BASE58_ALPHABET[i] as usize] = i as i8;
        i += 1;
    }
    table
};

/// secp256k1 group order `n` in big-endian bytes.
const SECP256K1_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

pub fn encode_base58(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity((data.len() - zeros) * 138 / 100 + 1);

    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BITCOIN_BASE58_ALPHABET[d as usize] as char);
    }
    out
}

pub fn decode_base58(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let ones = raw.iter().take_while(|&&b| b == b'1').count();
    let mut out: Vec<u8> = Vec::with_capacity((raw.len() - ones) * 733 / 1000 + 1);

    for (idx, &b) in raw[ones..].iter().enumerate() {
        let val = BASE58_DECODE_TABLE[b as usize];
        if val < 0 {
            return Err(format!("invalid base58 byte 0x{b:02x} at index {}", ones + idx));
        }
        let mut carry = val as u32;
        for byte in out.iter_mut() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    let mut result = Vec::with_capacity(ones + out.len());
    result.resize(ones, 0u8);
    result.extend(out.into_iter().rev());
    Ok(result)
}

pub fn encode_base58check(payload: &[u8]) -> String {
    let checksum = sha256d(payload);
    let mut buf = Vec::with_capacity(payload.len() + 4);
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&checksum[..4]);
    encode_base58(&buf)
}

pub fn decode_base58check(s: &str) -> Result<Vec<u8>, String> {
    let raw = decode_base58(s)?;
    if raw.len() < 4 {
        return Err(format!(
            "base58check input too short: {} bytes (need >= 4)",
            raw.len()
        ));
    }
    let (payload, checksum) = raw.split_at(raw.len() - 4);
    let expected = sha256d(payload);
    if checksum != &expected[..4] {
        return Err("base58check checksum mismatch".to_string());
    }
    Ok(payload.to_vec())
}

/// Encodes a 32-byte private key as Bitcoin Mainnet compressed WIF (`0x80 || privkey || 0x01`).
pub fn encode_wif_compressed(privkey: &[u8; 32]) -> String {
    let mut payload = [0u8; 34];
    payload[0] = 0x80;
    payload[1..33].copy_from_slice(privkey);
    payload[33] = 0x01;
    encode_base58check(&payload)
}

/// Decodes and validates a Bitcoin Mainnet compressed WIF private key (`[1, n-1]`).
pub fn decode_wif_compressed(wif: &str) -> Result<[u8; 32], String> {
    let payload = decode_base58check(wif)?;
    if payload.len() != 34 {
        return Err(format!(
            "expected 34-byte compressed WIF payload, got {} bytes",
            payload.len()
        ));
    }
    if payload[0] != 0x80 {
        return Err(format!(
            "invalid WIF version prefix 0x{:02x}, expected 0x80 (mainnet)",
            payload[0]
        ));
    }
    if payload[33] != 0x01 {
        return Err(format!(
            "invalid WIF compression suffix 0x{:02x}, expected 0x01",
            payload[33]
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&payload[1..33]);
    if key == [0u8; 32] || key >= SECP256K1_N_BE {
        return Err("WIF private key scalar out of secp256k1 range [1, n-1]".to_string());
    }
    Ok(key)
}
