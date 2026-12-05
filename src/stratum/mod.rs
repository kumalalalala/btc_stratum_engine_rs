//! Stratum V1 client, 80-byte block header builder, and defensive coinbase payout audit.

pub mod client;
pub mod coinbase_audit;
pub mod work;

pub use client::{
    validate_pool_endpoint, validate_pool_endpoint_with_policy, EndpointPolicy, PoolEndpoint,
    StratumClient, StratumConfig, StratumEvent, StratumSession, BLOCKED_POOL_HOSTS,
    DEFAULT_POOL_ENDPOINT, DEFAULT_USER_AGENT, SECONDARY_POOL_ENDPOINT,
};
pub use coinbase_audit::{
    audit_coinbase_strict, audit_coinbase_tx, audit_stratum_coinbase, decode_compact_size,
    extract_bip34_height, parse_coinbase_tx, CoinbaseAuditError, CoinbaseAuditResult,
    CoinbaseTxOut, ParsedCoinbaseTx, PayoutPolicy, MAX_COINBASE_TX_BYTES,
};
pub use work::{
    assemble_header_80b, block_target_le, build_work_template, build_work_template_with_ntime,
    compute_coinbase_tx, compute_merkle_root, decode_stratum_prevhash, extranonce2_from_u64,
    format_be_u32_hex, format_extranonce2_hex, meets_block_target, parse_be_hex_u32,
    share_target_le, submit_params, target_to_words_le, verify_work_candidate, HashDevice,
    MiningJob, ShareCandidate, WorkTemplate,
};
