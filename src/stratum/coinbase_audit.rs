use core::fmt;

use crate::encoding::bech32;

/// Hard upper bound on a single serialized coinbase transaction (1 MB consensus limit).
pub const MAX_COINBASE_TX_BYTES: usize = 1_000_000;

/// Policy governing non-user positive-value outputs in audited coinbase transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutPolicy {
    /// Rejects every positive-value output not paying `expected_script_pubkey`
    /// (zero-satoshi outputs such as the SegWit `OP_RETURN` commitment are permitted).
    Strict,
    /// Permits up to `max_other_positive_outputs` pool-fee outputs whose combined value
    /// does not exceed `max_fee_bps` basis points (1 bps = 0.01%) of `total_output_satoshis`.
    FeeCapped {
        max_fee_bps: u16,
        max_other_positive_outputs: usize,
    },
}

impl PayoutPolicy {
    /// Policy for `public-pool.io` (0% pool fee; 100% coinbase reward to miner).
    pub const fn public_pool() -> Self {
        Self::Strict
    }

    /// Policy for `solo.ckpool.org` (2.0% solo fee, capped with headroom at 250 bps / 1 output).
    pub const fn solo_ckpool() -> Self {
        Self::FeeCapped {
            max_fee_bps: 250,
            max_other_positive_outputs: 1,
        }
    }

    /// Selects the canonical payout policy for a Stratum pool host (optionally with `:port` or scheme).
    pub fn for_pool_host(host: &str) -> Self {
        let trimmed = host.trim();
        let without_scheme = if let Some(idx) = trimmed.find("://") {
            &trimmed[idx + 3..]
        } else {
            trimmed
        };
        let bare = if let Some(stripped) = without_scheme.strip_prefix('[') {
            stripped.split(']').next().unwrap_or(without_scheme)
        } else {
            without_scheme.split(':').next().unwrap_or(without_scheme)
        };
        let normalized = bare.trim().trim_end_matches('.');
        if normalized.eq_ignore_ascii_case("solo.ckpool.org") {
            Self::solo_ckpool()
        } else {
            Self::Strict
        }
    }
}

/// Structured failure reasons produced by Bitcoin coinbase parsing and payout verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoinbaseAuditError {
    UnexpectedEof {
        context: &'static str,
        needed: usize,
        remaining: usize,
    },
    NonCanonicalCompactSize {
        prefix: u8,
        value: u64,
    },
    LengthOverflow {
        context: &'static str,
    },
    TxTooLarge {
        len: usize,
        max: usize,
    },
    InvalidTxInCount {
        count: u64,
    },
    InvalidCoinbasePrevout {
        reason: &'static str,
    },
    EmptyOutputs,
    ValueOverflow,
    TrailingData {
        remaining: usize,
    },
    ExtranonceOutsideScriptSig {
        en_start: usize,
        en_end: usize,
        sig_start: usize,
        sig_end: usize,
    },
    InvalidUserAddress(String),
    ZeroTotalOutput,
    MissingOrZeroUserPayout {
        expected_address: String,
    },
    PositiveOpReturnOutput {
        output_index: usize,
        value_satoshis: u64,
    },
    UnexpectedPositiveOutputs {
        unexpected_count: usize,
        max_allowed: usize,
        diverted_satoshis: u64,
    },
    DivertedRewardExceedsCap {
        diverted_satoshis: u64,
        total_satoshis: u64,
        diverted_bps: u64,
        max_fee_bps: u16,
    },
}

impl fmt::Display for CoinbaseAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof {
                context,
                needed,
                remaining,
            } => write!(
                f,
                "unexpected EOF reading {context}: needed {needed} bytes, {remaining} remaining"
            ),
            Self::NonCanonicalCompactSize { prefix, value } => write!(
                f,
                "non-canonical CompactSize encoding: prefix 0x{prefix:02x} for value {value}"
            ),
            Self::LengthOverflow { context } => {
                write!(f, "integer/length overflow in {context}")
            }
            Self::TxTooLarge { len, max } => {
                write!(f, "coinbase transaction length {len} exceeds max {max} bytes")
            }
            Self::InvalidTxInCount { count } => {
                write!(f, "invalid coinbase tx_in_count {count} (expected 1)")
            }
            Self::InvalidCoinbasePrevout { reason } => {
                write!(f, "invalid coinbase prevout: {reason}")
            }
            Self::EmptyOutputs => write!(f, "coinbase transaction has zero outputs"),
            Self::ValueOverflow => write!(f, "coinbase output satoshi sum overflowed u64"),
            Self::TrailingData { remaining } => {
                write!(f, "trailing unparsed bytes after nLockTime: {remaining} bytes")
            }
            Self::ExtranonceOutsideScriptSig {
                en_start,
                en_end,
                sig_start,
                sig_end,
            } => write!(
                f,
                "extranonce span [{en_start}..{en_end}) falls outside tx_in[0].scriptSig [{sig_start}..{sig_end})"
            ),
            Self::InvalidUserAddress(msg) => write!(f, "invalid user payout address: {msg}"),
            Self::ZeroTotalOutput => write!(f, "coinbase total output value is 0 satoshis"),
            Self::MissingOrZeroUserPayout { expected_address } => write!(
                f,
                "coinbase contains no positive payout to expected address {expected_address}"
            ),
            Self::PositiveOpReturnOutput {
                output_index,
                value_satoshis,
            } => write!(
                f,
                "coinbase output[{output_index}] burns {value_satoshis} satoshis in an OP_RETURN output"
            ),
            Self::UnexpectedPositiveOutputs {
                unexpected_count,
                max_allowed,
                diverted_satoshis,
            } => write!(
                f,
                "coinbase has {unexpected_count} unexpected positive output(s) (max allowed {max_allowed}), diverting {diverted_satoshis} satoshis"
            ),
            Self::DivertedRewardExceedsCap {
                diverted_satoshis,
                total_satoshis,
                diverted_bps,
                max_fee_bps,
            } => write!(
                f,
                "coinbase diverts {diverted_satoshis}/{total_satoshis} satoshis ({diverted_bps} bps), exceeding policy cap of {max_fee_bps} bps"
            ),
        }
    }
}

impl std::error::Error for CoinbaseAuditError {}

impl From<CoinbaseAuditError> for String {
    fn from(err: CoinbaseAuditError) -> Self {
        err.to_string()
    }
}

/// A parsed Bitcoin transaction output (`CTxOut`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinbaseTxOut {
    pub value_satoshis: u64,
    pub script_pubkey: Vec<u8>,
}

/// Structurally validated, non-witness Bitcoin coinbase transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCoinbaseTx {
    pub version: u32,
    pub prevout_hash: [u8; 32],
    pub prevout_index: u32,
    pub script_sig: Vec<u8>,
    pub script_sig_offset: usize,
    pub sequence: u32,
    pub outputs: Vec<CoinbaseTxOut>,
    pub lock_time: u32,
    pub total_output_satoshis: u64,
    pub bip34_height: Option<u64>,
}

/// Full outcome of a defensive coinbase payout audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinbaseAuditResult {
    pub passed: bool,
    pub expected_address: String,
    pub expected_script_pubkey: Vec<u8>,
    pub policy: PayoutPolicy,
    pub network_height: Option<u64>,
    pub user_payout_satoshis: u64,
    pub total_output_satoshis: u64,
    pub diverted_satoshis: u64,
    pub user_output_indices: Vec<usize>,
    pub other_positive_outputs: Vec<(usize, CoinbaseTxOut)>,
    pub has_witness_commitment: bool,
    pub outputs: Vec<CoinbaseTxOut>,
}

fn read_bytes<'a>(
    data: &'a [u8],
    offset: &mut usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8], CoinbaseAuditError> {
    let remaining = data.len().saturating_sub(*offset);
    if len > remaining {
        return Err(CoinbaseAuditError::UnexpectedEof {
            context,
            needed: len,
            remaining,
        });
    }
    let end = offset
        .checked_add(len)
        .ok_or(CoinbaseAuditError::LengthOverflow { context })?;
    let slice = &data[*offset..end];
    *offset = end;
    Ok(slice)
}

fn read_u32_le(
    data: &[u8],
    offset: &mut usize,
    context: &'static str,
) -> Result<u32, CoinbaseAuditError> {
    let b = read_bytes(data, offset, 4, context)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(
    data: &[u8],
    offset: &mut usize,
    context: &'static str,
) -> Result<u64, CoinbaseAuditError> {
    let b = read_bytes(data, offset, 8, context)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Decodes a canonical Bitcoin `CompactSize` unsigned integer and advances `*offset`.
pub fn decode_compact_size(data: &[u8], offset: &mut usize) -> Result<u64, CoinbaseAuditError> {
    let first = read_bytes(data, offset, 1, "compact_size_prefix")?[0];
    match first {
        0x00..=0xfc => Ok(first as u64),
        0xfd => {
            let b = read_bytes(data, offset, 2, "compact_size_u16")?;
            let val = u16::from_le_bytes([b[0], b[1]]) as u64;
            if val < 0xfd {
                return Err(CoinbaseAuditError::NonCanonicalCompactSize {
                    prefix: 0xfd,
                    value: val,
                });
            }
            Ok(val)
        }
        0xfe => {
            let b = read_bytes(data, offset, 4, "compact_size_u32")?;
            let val = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
            if val < 0x1_0000 {
                return Err(CoinbaseAuditError::NonCanonicalCompactSize {
                    prefix: 0xfe,
                    value: val,
                });
            }
            Ok(val)
        }
        0xff => {
            let b = read_bytes(data, offset, 8, "compact_size_u64")?;
            let val = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if val < 0x1_0000_0000 {
                return Err(CoinbaseAuditError::NonCanonicalCompactSize {
                    prefix: 0xff,
                    value: val,
                });
            }
            Ok(val)
        }
    }
}

/// Extracts the BIP-34 block height from the first minimal push in `tx_in[0].scriptSig`.
pub fn extract_bip34_height(script_sig: &[u8]) -> Option<u64> {
    let &op = script_sig.first()?;
    if op == 0x00 {
        return Some(0);
    }
    if (0x51..=0x60).contains(&op) {
        return Some((op - 0x50) as u64);
    }
    if !(0x01..=0x08).contains(&op) {
        return None;
    }

    let n = op as usize;
    if 1 + n > script_sig.len() {
        return None;
    }
    let b = &script_sig[1..1 + n];

    // Reject negative CScriptNum encodings.
    if (b[n - 1] & 0x80) != 0 {
        return None;
    }
    // Reject non-minimal 1-byte pushes for values 0..=16 (must use OP_0 or OP_1..=OP_16).
    if n == 1 && b[0] <= 16 {
        return None;
    }
    // Reject redundant leading zero bytes in CScriptNum minimal encoding.
    if n > 1 && (b[n - 1] & 0x7f) == 0 && (b[n - 2] & 0x80) == 0 {
        return None;
    }

    let mut val = 0u64;
    for (i, &byte) in b.iter().enumerate() {
        val |= (byte as u64) << (8 * i);
    }
    Some(val)
}

/// Parses a raw non-witness Bitcoin coinbase transaction strictly without trusting untrusted lengths.
pub fn parse_coinbase_tx(raw_tx: &[u8]) -> Result<ParsedCoinbaseTx, CoinbaseAuditError> {
    if raw_tx.len() > MAX_COINBASE_TX_BYTES {
        return Err(CoinbaseAuditError::TxTooLarge {
            len: raw_tx.len(),
            max: MAX_COINBASE_TX_BYTES,
        });
    }

    let mut offset = 0usize;
    let version = read_u32_le(raw_tx, &mut offset, "nVersion")?;

    let tx_in_count = decode_compact_size(raw_tx, &mut offset)?;
    if tx_in_count != 1 {
        return Err(CoinbaseAuditError::InvalidTxInCount { count: tx_in_count });
    }

    let prevout_slice = read_bytes(raw_tx, &mut offset, 32, "prevout_hash")?;
    let mut prevout_hash = [0u8; 32];
    prevout_hash.copy_from_slice(prevout_slice);
    if prevout_hash != [0u8; 32] {
        return Err(CoinbaseAuditError::InvalidCoinbasePrevout {
            reason: "non-null coinbase prevout hash",
        });
    }

    let prevout_index = read_u32_le(raw_tx, &mut offset, "prevout_index")?;
    if prevout_index != 0xffff_ffff {
        return Err(CoinbaseAuditError::InvalidCoinbasePrevout {
            reason: "coinbase prevout index is not 0xffffffff",
        });
    }

    let script_sig_len_u64 = decode_compact_size(raw_tx, &mut offset)?;
    let script_sig_offset = offset;
    let script_sig_len = usize::try_from(script_sig_len_u64).map_err(|_| {
        CoinbaseAuditError::LengthOverflow {
            context: "script_sig_len",
        }
    })?;
    let script_sig = read_bytes(raw_tx, &mut offset, script_sig_len, "script_sig")?.to_vec();
    let sequence = read_u32_le(raw_tx, &mut offset, "nSequence")?;

    let tx_out_count = decode_compact_size(raw_tx, &mut offset)?;
    if tx_out_count == 0 {
        return Err(CoinbaseAuditError::EmptyOutputs);
    }

    let remaining = raw_tx.len().saturating_sub(offset);
    let out_count = usize::try_from(tx_out_count).map_err(|_| {
        CoinbaseAuditError::LengthOverflow {
            context: "tx_out_count",
        }
    })?;
    // Each output requires at least 8 bytes (value) + 1 byte (scriptPubKey CompactSize).
    if out_count > remaining / 9 {
        return Err(CoinbaseAuditError::UnexpectedEof {
            context: "tx_outs",
            needed: out_count.saturating_mul(9),
            remaining,
        });
    }

    let mut outputs = Vec::with_capacity(out_count);
    let mut total_output_satoshis = 0u64;
    for _ in 0..out_count {
        let value_satoshis = read_u64_le(raw_tx, &mut offset, "tx_out.value")?;
        let spk_len_u64 = decode_compact_size(raw_tx, &mut offset)?;
        let spk_len = usize::try_from(spk_len_u64).map_err(|_| {
            CoinbaseAuditError::LengthOverflow {
                context: "script_pubkey_len",
            }
        })?;
        let script_pubkey =
            read_bytes(raw_tx, &mut offset, spk_len, "tx_out.script_pubkey")?.to_vec();
        total_output_satoshis = total_output_satoshis
            .checked_add(value_satoshis)
            .ok_or(CoinbaseAuditError::ValueOverflow)?;
        outputs.push(CoinbaseTxOut {
            value_satoshis,
            script_pubkey,
        });
    }

    let lock_time = read_u32_le(raw_tx, &mut offset, "nLockTime")?;
    if offset != raw_tx.len() {
        return Err(CoinbaseAuditError::TrailingData {
            remaining: raw_tx.len() - offset,
        });
    }

    let bip34_height = extract_bip34_height(&script_sig);

    Ok(ParsedCoinbaseTx {
        version,
        prevout_hash,
        prevout_index,
        script_sig,
        script_sig_offset,
        sequence,
        outputs,
        lock_time,
        total_output_satoshis,
        bip34_height,
    })
}

fn validate_p2wpkh_script_pubkey(user_address: &str) -> Result<Vec<u8>, CoinbaseAuditError> {
    let spk = bech32::address_to_script_pubkey(user_address)
        .map_err(CoinbaseAuditError::InvalidUserAddress)?;
    if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 {
        return Err(CoinbaseAuditError::InvalidUserAddress(
            "expected Mainnet P2WPKH bc1q... address (22-byte 0014<20B> scriptPubKey)".to_string(),
        ));
    }
    Ok(spk)
}

fn audit_parsed_coinbase(
    parsed: ParsedCoinbaseTx,
    user_address: &str,
    policy: PayoutPolicy,
) -> Result<CoinbaseAuditResult, CoinbaseAuditError> {
    let expected_script_pubkey = validate_p2wpkh_script_pubkey(user_address)?;

    if parsed.total_output_satoshis == 0 {
        return Err(CoinbaseAuditError::ZeroTotalOutput);
    }

    let mut user_payout_satoshis = 0u64;
    let mut diverted_satoshis = 0u64;
    let mut user_output_indices = Vec::new();
    let mut other_positive_outputs = Vec::new();
    let mut has_witness_commitment = false;

    for (idx, out) in parsed.outputs.iter().enumerate() {
        if out.script_pubkey == expected_script_pubkey {
            if out.value_satoshis > 0 {
                user_payout_satoshis = user_payout_satoshis
                    .checked_add(out.value_satoshis)
                    .ok_or(CoinbaseAuditError::ValueOverflow)?;
                user_output_indices.push(idx);
            }
        } else if out.value_satoshis > 0 {
            if out.script_pubkey.first() == Some(&0x6a) {
                return Err(CoinbaseAuditError::PositiveOpReturnOutput {
                    output_index: idx,
                    value_satoshis: out.value_satoshis,
                });
            }
            diverted_satoshis = diverted_satoshis
                .checked_add(out.value_satoshis)
                .ok_or(CoinbaseAuditError::ValueOverflow)?;
            other_positive_outputs.push((idx, out.clone()));
        }

        if out.value_satoshis == 0
            && out.script_pubkey.len() >= 38
            && out
                .script_pubkey
                .starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed])
        {
            has_witness_commitment = true;
        }
    }

    if user_payout_satoshis == 0 {
        return Err(CoinbaseAuditError::MissingOrZeroUserPayout {
            expected_address: user_address.to_string(),
        });
    }

    match policy {
        PayoutPolicy::Strict => {
            if !other_positive_outputs.is_empty() {
                return Err(CoinbaseAuditError::UnexpectedPositiveOutputs {
                    unexpected_count: other_positive_outputs.len(),
                    max_allowed: 0,
                    diverted_satoshis,
                });
            }
        }
        PayoutPolicy::FeeCapped {
            max_fee_bps,
            max_other_positive_outputs,
        } => {
            if other_positive_outputs.len() > max_other_positive_outputs {
                return Err(CoinbaseAuditError::UnexpectedPositiveOutputs {
                    unexpected_count: other_positive_outputs.len(),
                    max_allowed: max_other_positive_outputs,
                    diverted_satoshis,
                });
            }
            let total128 = parsed.total_output_satoshis as u128;
            let div128 = diverted_satoshis as u128;
            if div128 * 10_000 > total128 * (max_fee_bps as u128) {
                let diverted_bps = ((div128 * 10_000) / total128) as u64;
                return Err(CoinbaseAuditError::DivertedRewardExceedsCap {
                    diverted_satoshis,
                    total_satoshis: parsed.total_output_satoshis,
                    diverted_bps,
                    max_fee_bps,
                });
            }
        }
    }

    Ok(CoinbaseAuditResult {
        passed: true,
        expected_address: user_address.to_string(),
        expected_script_pubkey,
        policy,
        network_height: parsed.bip34_height,
        user_payout_satoshis,
        total_output_satoshis: parsed.total_output_satoshis,
        diverted_satoshis,
        user_output_indices,
        other_positive_outputs,
        has_witness_commitment,
        outputs: parsed.outputs,
    })
}

/// Audits an assembled raw coinbase transaction against `user_address` and `policy`.
pub fn audit_coinbase_tx(
    raw_tx: &[u8],
    user_address: &str,
    policy: PayoutPolicy,
) -> Result<CoinbaseAuditResult, CoinbaseAuditError> {
    let parsed = parse_coinbase_tx(raw_tx)?;
    audit_parsed_coinbase(parsed, user_address, policy)
}

/// Audits an assembled raw coinbase transaction under `PayoutPolicy::Strict`.
pub fn audit_coinbase_strict(
    raw_tx: &[u8],
    user_address: &str,
) -> Result<CoinbaseAuditResult, CoinbaseAuditError> {
    audit_coinbase_tx(raw_tx, user_address, PayoutPolicy::Strict)
}

/// Assembles a Stratum coinbase (`coinb1 || extranonce1 || [0; extranonce2_size] || coinb2`),
/// proves the extranonce span lies strictly inside `tx_in[0].scriptSig`, and audits payouts.
pub fn audit_stratum_coinbase(
    coinb1: &[u8],
    extranonce1: &[u8],
    extranonce2_size: usize,
    coinb2: &[u8],
    user_address: &str,
    policy: PayoutPolicy,
) -> Result<CoinbaseAuditResult, CoinbaseAuditError> {
    let en_len = extranonce1
        .len()
        .checked_add(extranonce2_size)
        .ok_or(CoinbaseAuditError::LengthOverflow {
            context: "extranonce_len",
        })?;
    let en_start = coinb1.len();
    let en_end = en_start
        .checked_add(en_len)
        .ok_or(CoinbaseAuditError::LengthOverflow {
            context: "extranonce_end",
        })?;
    let total_len = en_end
        .checked_add(coinb2.len())
        .ok_or(CoinbaseAuditError::LengthOverflow {
            context: "coinbase_total_len",
        })?;
    if total_len > MAX_COINBASE_TX_BYTES {
        return Err(CoinbaseAuditError::TxTooLarge {
            len: total_len,
            max: MAX_COINBASE_TX_BYTES,
        });
    }

    let mut raw_tx = Vec::with_capacity(total_len);
    raw_tx.extend_from_slice(coinb1);
    raw_tx.extend_from_slice(extranonce1);
    raw_tx.resize(en_end, 0u8);
    raw_tx.extend_from_slice(coinb2);

    let parsed = parse_coinbase_tx(&raw_tx)?;
    let sig_start = parsed.script_sig_offset;
    let sig_end = sig_start
        .checked_add(parsed.script_sig.len())
        .ok_or(CoinbaseAuditError::LengthOverflow {
            context: "script_sig_end",
        })?;

    if en_start < sig_start || en_end > sig_end {
        return Err(CoinbaseAuditError::ExtranonceOutsideScriptSig {
            en_start,
            en_end,
            sig_start,
            sig_end,
        });
    }

    audit_parsed_coinbase(parsed, user_address, policy)
}
