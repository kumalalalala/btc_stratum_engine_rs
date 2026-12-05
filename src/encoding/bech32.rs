const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const BECH32_DECODE_TABLE: [i8; 128] = {
    let mut table = [-1i8; 128];
    let mut i = 0;
    while i < 32 {
        table[BECH32_CHARSET[i] as usize] = i as i8;
        i += 1;
    }
    table
};

const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST: u32 = 1;

fn bech32_polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let mut ret = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        ret.push(b >> 5);
    }
    ret.push(0);
    for &b in bytes {
        ret.push(b & 31);
    }
    ret
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    bech32_polymod(&values) == BECH32_CONST
}

/// BIP-173 bit-group conversion with strict zero-padding validation when `pad == false`.
pub fn convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Result<Vec<u8>, String> {
    if from_bits == 0 || to_bits == 0 || from_bits > 8 || to_bits > 8 {
        return Err("invalid bit width in convert_bits".to_string());
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::with_capacity((data.len() * from_bits as usize) / to_bits as usize + 1);
    let maxv: u32 = (1u32 << to_bits) - 1;
    let max_acc: u32 = (1u32 << (from_bits + to_bits - 1)) - 1;

    for &value in data {
        let v = value as u32;
        if (v >> from_bits) != 0 {
            return Err(format!("convert_bits input {v} exceeds {from_bits} bits"));
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else {
        if bits >= from_bits {
            return Err("excess padding bits in convert_bits".to_string());
        }
        if ((acc << (to_bits - bits)) & maxv) != 0 {
            return Err("non-zero padding bits in convert_bits".to_string());
        }
    }
    Ok(ret)
}

/// Encodes a 20-byte HASH160 witness program as a Bitcoin Mainnet BIP-173 P2WPKH `bc1q...` address.
pub fn encode_p2wpkh_mainnet(program20: &[u8; 20]) -> Result<String, String> {
    let words = convert_bits(program20, 8, 5, true)?;
    let mut data = Vec::with_capacity(1 + words.len());
    data.push(0u8);
    data.extend_from_slice(&words);

    let checksum = create_checksum("bc", &data);
    let mut out = String::with_capacity(3 + data.len() + 6);
    out.push_str("bc1");
    for &d in data.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    Ok(out)
}

/// Strictly decodes a Bitcoin Mainnet BIP-173 SegWit v0 address (`bc1q...`), returning `(0, program)`.
pub fn decode_bech32_segwit_v0(addr: &str) -> Result<(u8, Vec<u8>), String> {
    let raw = addr.as_bytes();
    if raw.len() < 8 || raw.len() > 90 {
        return Err(format!("invalid bech32 length: {} (must be 8..=90)", raw.len()));
    }

    let mut has_lower = false;
    let mut has_upper = false;
    for (idx, &b) in raw.iter().enumerate() {
        if !(33..=126).contains(&b) {
            return Err(format!("invalid ASCII byte 0x{b:02x} at index {idx}"));
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err("mixed case is invalid in bech32".to_string());
    }

    let lower = addr.to_ascii_lowercase();
    let pos = lower
        .rfind('1')
        .ok_or_else(|| "missing bech32 separator '1'".to_string())?;
    if pos < 1 {
        return Err("empty bech32 HRP".to_string());
    }
    if pos + 7 > lower.len() {
        return Err("bech32 data part shorter than 6 checksum chars".to_string());
    }

    let hrp = &lower[..pos];
    if hrp != "bc" {
        return Err(format!("invalid mainnet HRP '{hrp}', expected 'bc'"));
    }

    let data_bytes = &lower.as_bytes()[pos + 1..];
    let mut data_vals = Vec::with_capacity(data_bytes.len());
    for (idx, &b) in data_bytes.iter().enumerate() {
        let v = if (b as usize) < 128 {
            BECH32_DECODE_TABLE[b as usize]
        } else {
            -1
        };
        if v < 0 {
            return Err(format!(
                "invalid bech32 data char '{}' at index {}",
                b as char,
                pos + 1 + idx
            ));
        }
        data_vals.push(v as u8);
    }

    if !verify_checksum(hrp, &data_vals) {
        return Err("invalid bech32 checksum".to_string());
    }

    let payload_5bit = &data_vals[..data_vals.len() - 6];
    if payload_5bit.is_empty() {
        return Err("empty witness data".to_string());
    }

    let witver = payload_5bit[0];
    if witver > 16 {
        return Err(format!("invalid witness version {witver} (must be <= 16)"));
    }
    if witver != 0 {
        return Err(format!(
            "unsupported witness version {witver} (only BIP-173 v0 is supported)"
        ));
    }

    let program = convert_bits(&payload_5bit[1..], 5, 8, false)?;
    if program.len() != 20 && program.len() != 32 {
        return Err(format!(
            "invalid SegWit v0 program length {} (expected 20 or 32 bytes)",
            program.len()
        ));
    }

    Ok((witver, program))
}

/// Converts a Mainnet SegWit v0 `bc1q...` address into its Bitcoin `scriptPubKey` (`0014<20B>` or `0020<32B>`).
pub fn address_to_script_pubkey(addr: &str) -> Result<Vec<u8>, String> {
    let (_ver, program) = decode_bech32_segwit_v0(addr)?;
    let mut spk = Vec::with_capacity(2 + program.len());
    spk.push(0x00);
    spk.push(program.len() as u8);
    spk.extend_from_slice(&program);
    Ok(spk)
}
