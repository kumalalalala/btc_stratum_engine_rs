use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use btc_stratum_engine_rs::crypto::sha256::sha256d;
use btc_stratum_engine_rs::encoding::hex::{decode_hex, decode_hex_32, encode_hex};
use btc_stratum_engine_rs::encoding::json::{parse_json, JsonValue};
use btc_stratum_engine_rs::math::u256::hash_le_meets_target;
use btc_stratum_engine_rs::stratum::{
    assemble_header_80b, audit_coinbase_strict, audit_coinbase_tx, audit_stratum_coinbase,
    build_work_template, build_work_template_with_ntime, compute_coinbase_tx, compute_merkle_root,
    decode_compact_size, decode_stratum_prevhash, extranonce2_from_u64, extract_bip34_height,
    format_be_u32_hex, format_extranonce2_hex, meets_block_target, parse_be_hex_u32,
    parse_coinbase_tx, share_target_le, submit_params, validate_pool_endpoint,
    validate_pool_endpoint_with_policy, verify_work_candidate, CoinbaseAuditError, EndpointPolicy,
    HashDevice, MiningJob, PayoutPolicy, ShareCandidate, StratumClient, StratumConfig,
    StratumEvent, BLOCKED_POOL_HOSTS, DEFAULT_POOL_ENDPOINT, SECONDARY_POOL_ENDPOINT,
};

const TEST_USER_ADDR: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const ALT_USER_ADDR: &str = "bc1qq6hag67dl53wl99vzg42z8eyzfz2xlkvxechjp";
const P2WSH_ADDR: &str = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";

const SURVEY3_COINB1_HEX: &str = "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1b03aae90e5075626c69632d506f6f6c";
const SURVEY3_COINB2_HEX: &str = "ffffffff020598c01200000000160014751e76e8199196d454941c45d1b3a323f1433bd60000000000000000266a24aa21a9ed8156f9a3f46158cfa903edd80fc838b1dc2abbbfd72f4fda746b7d6e4c9f149a00000000";
const SURVEY3_EN1_HEX: &str = "00fb5614";
const SURVEY3_PREVHASH_HEX: &str =
    "82da8ff40e4062b35c0e73e127a0582c38cb819e0000bac60000000000000000";
const SURVEY3_VERSION_HEX: &str = "20000000";
const SURVEY3_NBITS_HEX: &str = "17021673";
const SURVEY3_NTIME_HEX: &str = "6b051748";
const SURVEY3_BRANCHES: [&str; 12] = [
    "1adb3f2f08504e97092d24d8f58dac0d72549cf3e4b8d48bdf299734fe1ce80d",
    "edb52251f6dd759d50246fafacca05cafcc12bace91a64daad52101547961f32",
    "b2853e73886f1078b627cfa19c511fc9965b77fc8eca6e22030e1c6d1420dccf",
    "e15fd9488275f10950d1336c94109eab5873c31dd3aa1529b23211d60ddc0f51",
    "e4e38f728aaba9d3a1830f51070868c1c1641d70b129a44b2fa4b042afc4abd8",
    "516d8f89a48ce39e18f01e032f569d21cba09eebd8b011c551cc9f05fed79e11",
    "fb36cad867ca179dc6f8468d91f1aebd107806dc662cb72615c1cd65f73f78c4",
    "9a7d1f3f0b35890c2f68ad2e2b591fc11c2fa53040f2205b6cb3d8cbfb7aa2d9",
    "b4c1fd15f58ac7308ef408110c7d1fcd4514d82391f78da3d8f521284a0b779b",
    "181d5a58c7416ed216a2426152a0145eb40b79ba9fb1642c129633086cee3f2b",
    "0072ee89112192b4f387a6b4efdff656e545a4d6ce03b334708a76871c77d1f1",
    "2b5b477ce68ef87eb2e335b92e09ed4db9650cd1c4cfbcc326ce55cf92275160",
];

const CKPOOL_COINB1_HEX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3703ade90e0004271e056b0403a4c2000c";
const CKPOOL_COINB2_HEX: &str = "0a636b706f6f6c1375772f736f6c6f2e636b706f6f6c2e6f72672ffffffffe033d70581200000000160014751e76e8199196d454941c45d1b3a323f1433bd67ed85f000000000016001451ed61d2f6aa260cc72cdf743e4e436a82c010270000000000000000266a24aa21a9ed28f39cf0fb6ab6b72ce284c2f66ecd33253bb156f97a5dfd0a9bc8c8ed488950ace90e00";
const CKPOOL_EN1_HEX: &str = "4280f06b";

fn build_synthetic_coinbase(script_sig: &[u8], outputs: &[(u64, &[u8])], lock_time: u32) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes()); // version
    tx.push(1); // tx_in_count
    tx.extend_from_slice(&[0u8; 32]); // null prevout
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // prevout index
    tx.push(script_sig.len() as u8);
    tx.extend_from_slice(script_sig);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    tx.push(outputs.len() as u8);
    for &(val, spk) in outputs {
        tx.extend_from_slice(&val.to_le_bytes());
        tx.push(spk.len() as u8);
        tx.extend_from_slice(spk);
    }
    tx.extend_from_slice(&lock_time.to_le_bytes());
    tx
}

#[test]
fn test_survey3_80b_header_merkle_and_work_template_vector() {
    let coinb1 = decode_hex(SURVEY3_COINB1_HEX).unwrap();
    let coinb2 = decode_hex(SURVEY3_COINB2_HEX).unwrap();
    let en1 = decode_hex(SURVEY3_EN1_HEX).unwrap();
    let en2 = extranonce2_from_u64(0, 8).unwrap();
    assert_eq!(format_extranonce2_hex(&en2, 8).unwrap(), "0000000000000000");

    let branches: Vec<[u8; 32]> = SURVEY3_BRANCHES
        .iter()
        .map(|h| decode_hex_32(h).unwrap())
        .collect();

    let coinbase = compute_coinbase_tx(&coinb1, &en1, &en2, &coinb2);
    let coinbase_txid = sha256d(&coinbase);
    assert_eq!(
        encode_hex(&coinbase_txid),
        "150d3975900c7ebc62f48bb9e7540dc61b59639c71ca40902bf3aed914235afc"
    );

    let merkle_root = compute_merkle_root(&coinb1, &en1, &en2, &coinb2, &branches);
    assert_eq!(
        encode_hex(&merkle_root),
        "b7cf6369275f33b972fb980fb0e2794d74d4629616d5220d433cd34ce3363114"
    );

    let version_u32 = parse_be_hex_u32(SURVEY3_VERSION_HEX).unwrap();
    let prevhash_le = decode_stratum_prevhash(SURVEY3_PREVHASH_HEX).unwrap();
    let nbits_u32 = parse_be_hex_u32(SURVEY3_NBITS_HEX).unwrap();
    let ntime_u32 = parse_be_hex_u32(SURVEY3_NTIME_HEX).unwrap();
    assert_eq!(version_u32, 0x2000_0000);
    assert_eq!(nbits_u32, 0x1702_1673);
    assert_eq!(ntime_u32, 0x6b05_1748);

    let header_nonce0 = assemble_header_80b(
        version_u32,
        &prevhash_le,
        &merkle_root,
        ntime_u32,
        nbits_u32,
        0,
    );
    assert_eq!(
        encode_hex(&header_nonce0),
        "00000020f48fda82b362400ee1730e5c2c58a0279e81cb38c6ba00000000000000000000b7cf6369275f33b972fb980fb0e2794d74d4629616d5220d433cd34ce33631144817056b7316021700000000"
    );
    assert_eq!(
        encode_hex(&sha256d(&header_nonce0)),
        "d394302857f4d84010e996e7c8cdd4a9af9cb8f102cb599fde56ddfd54df096d"
    );

    let mut job = MiningJob {
        job_id: "18a38a3".to_string(),
        version_u32,
        prevhash_le_bytes: prevhash_le,
        coinb1,
        coinb2,
        merkle_branches: branches,
        ntime_u32,
        nbits_u32,
        clean_jobs: false,
        extranonce1: en1,
        extranonce2_size: 8,
        share_difficulty: 2.0,
        network_height: Some(977_322),
        audit_passed: false,
    };

    // Defensive gate: unaudited job must be rejected by build_work_template.
    assert!(build_work_template(&job, &en2).is_err());

    job.audit_passed = true;
    let tmpl = build_work_template(&job, &en2).unwrap();
    assert_eq!(tmpl.header_80b, header_nonce0);
    assert_eq!(tmpl.merkle_root, merkle_root);
    assert_eq!(tmpl.target_words_le[7], 0);
    assert_eq!(tmpl.target_le, share_target_le(2.0).unwrap());

    let rolled = build_work_template_with_ntime(&job, &en2, ntime_u32 + 1).unwrap();
    assert_eq!(rolled.ntime_u32, ntime_u32 + 1);
    assert_ne!(rolled.header_80b[68..72], tmpl.header_80b[68..72]);

    // Test verify_work_candidate rejection at d=2.0 and acceptance at low difficulty d=1e-9.
    assert!(verify_work_candidate(&tmpl, 0, HashDevice::Cpu).is_err());

    job.share_difficulty = 1e-9;
    let easy_tmpl = build_work_template(&job, &en2).unwrap();
    assert_ne!(easy_tmpl.target_words_le[7], 0);
    assert_ne!(easy_tmpl.target_le, [0xffu8; 32]);
    let mut found = None;
    for nonce in 0..256u32 {
        if let Ok(cand) = verify_work_candidate(&easy_tmpl, nonce, HashDevice::Gpu) {
            found = Some(cand);
            break;
        }
    }
    let cand = found.expect("expected at least one nonce in 0..256 to meet diff 1e-9");
    assert!(hash_le_meets_target(&cand.hash_le, &easy_tmpl.target_le));
    assert!(!meets_block_target(&cand.hash_le, nbits_u32));

    let params = submit_params(&cand, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1", 8).unwrap();
    assert_eq!(params[0], "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1");
    assert_eq!(params[1], "18a38a3");
    assert_eq!(params[2], "0000000000000000");
    assert_eq!(params[3], "6b051748");
    assert_eq!(params[4], format_be_u32_hex(cand.nonce_u32));

    // extranonce2 overflow check for smaller sizes
    assert_eq!(extranonce2_from_u64(0x1234, 4).unwrap(), vec![0, 0, 0x12, 0x34]);
    assert!(extranonce2_from_u64(0x1_0000_0000, 4).is_err());
    assert!(extranonce2_from_u64(0, 0).is_err());
}

#[test]
fn test_coinbase_audit_valid_pools_and_tamper_rejections() {
    let coinb1 = decode_hex(SURVEY3_COINB1_HEX).unwrap();
    let coinb2 = decode_hex(SURVEY3_COINB2_HEX).unwrap();
    let en1 = decode_hex(SURVEY3_EN1_HEX).unwrap();

    // 1. public-pool.io Strict pass
    let res = audit_stratum_coinbase(
        &coinb1,
        &en1,
        8,
        &coinb2,
        TEST_USER_ADDR,
        PayoutPolicy::for_pool_host("public-pool.io:3333"),
    )
    .unwrap();
    assert!(res.passed);
    assert_eq!(res.network_height, Some(977_322));
    assert_eq!(res.user_payout_satoshis, 314_611_717);
    assert_eq!(res.diverted_satoshis, 0);
    assert!(res.has_witness_commitment);

    // 2. solo.ckpool.org 2% fee pass under FeeCapped, fail under Strict
    let ck_b1 = decode_hex(CKPOOL_COINB1_HEX).unwrap();
    let ck_b2 = decode_hex(CKPOOL_COINB2_HEX).unwrap();
    let ck_en1 = decode_hex(CKPOOL_EN1_HEX).unwrap();
    let ck_res = audit_stratum_coinbase(
        &ck_b1,
        &ck_en1,
        8,
        &ck_b2,
        TEST_USER_ADDR,
        PayoutPolicy::for_pool_host("solo.ckpool.org:3333"),
    )
    .unwrap();
    assert!(ck_res.passed);
    assert_eq!(ck_res.network_height, Some(977_325));
    assert_eq!(ck_res.user_payout_satoshis, 307_785_789);
    assert_eq!(ck_res.diverted_satoshis, 6_281_342);
    assert_eq!(ck_res.total_output_satoshis, 314_067_131);
    assert!(matches!(
        audit_stratum_coinbase(
            &ck_b1,
            &ck_en1,
            8,
            &ck_b2,
            TEST_USER_ADDR,
            PayoutPolicy::Strict
        ),
        Err(CoinbaseAuditError::UnexpectedPositiveOutputs { .. })
    ));

    // 3. Wrong user address
    assert!(matches!(
        audit_stratum_coinbase(
            &coinb1,
            &en1,
            8,
            &coinb2,
            ALT_USER_ADDR,
            PayoutPolicy::Strict
        ),
        Err(CoinbaseAuditError::MissingOrZeroUserPayout { .. })
    ));

    // 3b. P2WSH address (34-byte 0020...) must be rejected when enforcing P2WPKH 0014<20B>
    assert!(matches!(
        audit_stratum_coinbase(&coinb1, &en1, 8, &coinb2, P2WSH_ADDR, PayoutPolicy::Strict),
        Err(CoinbaseAuditError::InvalidUserAddress(_))
    ));

    let user_spk = decode_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
    let attacker_spk = decode_hex("001406afd46bcdfd22ef94ac122aa11f241244a37ecc").unwrap();
    let op_return_spk =
        decode_hex("6a24aa21a9ed8156f9a3f46158cfa903edd80fc838b1dc2abbbfd72f4fda746b7d6e4c9f")
            .unwrap();

    // 4. 0-satoshi user output + full reward to attacker
    let zero_user_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[(0, &user_spk), (314_611_717, &attacker_spk)],
        0,
    );
    assert!(matches!(
        audit_coinbase_strict(&zero_user_tx, TEST_USER_ADDR),
        Err(CoinbaseAuditError::MissingOrZeroUserPayout { .. })
    ));
    assert!(matches!(
        audit_coinbase_tx(&zero_user_tx, TEST_USER_ADDR, PayoutPolicy::solo_ckpool()),
        Err(CoinbaseAuditError::MissingOrZeroUserPayout { .. })
    ));

    // 5. 1-satoshi diversion rejected under Strict; large diversion & 2-output split rejected under solo_ckpool
    let dust_divert_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[(314_611_716, &user_spk), (1, &attacker_spk)],
        0,
    );
    assert!(matches!(
        audit_coinbase_strict(&dust_divert_tx, TEST_USER_ADDR),
        Err(CoinbaseAuditError::UnexpectedPositiveOutputs {
            unexpected_count: 1,
            max_allowed: 0,
            diverted_satoshis: 1
        })
    ));

    let big_divert_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[(200_000_000, &user_spk), (114_611_717, &attacker_spk)],
        0,
    );
    assert!(matches!(
        audit_coinbase_tx(&big_divert_tx, TEST_USER_ADDR, PayoutPolicy::solo_ckpool()),
        Err(CoinbaseAuditError::DivertedRewardExceedsCap { .. })
    ));

    let multi_divert_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[
            (300_000_000, &user_spk),
            (100, &attacker_spk),
            (100, &attacker_spk),
        ],
        0,
    );
    assert!(matches!(
        audit_coinbase_tx(&multi_divert_tx, TEST_USER_ADDR, PayoutPolicy::solo_ckpool()),
        Err(CoinbaseAuditError::UnexpectedPositiveOutputs {
            unexpected_count: 2,
            max_allowed: 1,
            diverted_satoshis: 200
        })
    ));

    // 6. Positive OP_RETURN burn
    let op_return_burn_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[(300_000_000, &user_spk), (1000, &op_return_spk)],
        0,
    );
    assert!(matches!(
        audit_coinbase_strict(&op_return_burn_tx, TEST_USER_ADDR),
        Err(CoinbaseAuditError::PositiveOpReturnOutput {
            output_index: 1,
            value_satoshis: 1000
        })
    ));

    // 7. Truncation & 8. Trailing garbage
    let valid_tx = compute_coinbase_tx(&coinb1, &en1, &[0u8; 8], &coinb2);
    for cut in [4usize, 41, 42, 50, valid_tx.len() - 1] {
        assert!(matches!(
            parse_coinbase_tx(&valid_tx[..cut]),
            Err(CoinbaseAuditError::UnexpectedEof { .. })
        ));
    }
    let mut trailing = valid_tx.clone();
    trailing.push(0x00);
    assert!(matches!(
        parse_coinbase_tx(&trailing),
        Err(CoinbaseAuditError::TrailingData { remaining: 1 })
    ));

    // 9. Non-coinbase prevout & input count & SegWit marker
    let mut bad_prevhash = valid_tx.clone();
    bad_prevhash[36] = 0x01;
    assert!(matches!(
        parse_coinbase_tx(&bad_prevhash),
        Err(CoinbaseAuditError::InvalidCoinbasePrevout { .. })
    ));

    let mut bad_previdx = valid_tx.clone();
    bad_previdx[37] = 0x00;
    assert!(matches!(
        parse_coinbase_tx(&bad_previdx),
        Err(CoinbaseAuditError::InvalidCoinbasePrevout { .. })
    ));

    let mut zero_in = valid_tx.clone();
    zero_in[4] = 0x00; // also covers SegWit 0x00 0x01 marker
    assert!(matches!(
        parse_coinbase_tx(&zero_in),
        Err(CoinbaseAuditError::InvalidTxInCount { count: 0 })
    ));

    // 10. CompactSize canonical boundaries & OOM guard
    for (bytes, expected) in [
        (&[0x00][..], 0u64),
        (&[0xfc][..], 252),
        (&[0xfd, 0xfd, 0x00][..], 253),
        (&[0xfd, 0xff, 0xff][..], 65535),
        (&[0xfe, 0x00, 0x00, 0x01, 0x00][..], 65536),
        (&[0xfe, 0xff, 0xff, 0xff, 0xff][..], u32::MAX as u64),
        (&[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00][..], 1u64 << 32),
    ] {
        let mut off = 0usize;
        assert_eq!(decode_compact_size(bytes, &mut off).unwrap(), expected);
        assert_eq!(off, bytes.len());
    }
    for non_canon in [
        &[0xfd, 0xfc, 0x00][..],
        &[0xfe, 0xff, 0xff, 0x00, 0x00][..],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00][..],
    ] {
        let mut off = 0usize;
        assert!(matches!(
            decode_compact_size(non_canon, &mut off),
            Err(CoinbaseAuditError::NonCanonicalCompactSize { .. })
        ));
    }
    let mut adv_tx = valid_tx[..41].to_vec();
    adv_tx.extend_from_slice(&[0xff; 9]);
    assert!(matches!(
        parse_coinbase_tx(&adv_tx),
        Err(CoinbaseAuditError::UnexpectedEof { .. })
    ));

    // 11. BIP-34 heights
    assert_eq!(extract_bip34_height(&[]), None);
    assert_eq!(extract_bip34_height(&[0x00]), Some(0));
    assert_eq!(extract_bip34_height(&[0x51]), Some(1));
    assert_eq!(extract_bip34_height(&[0x60]), Some(16));
    assert_eq!(extract_bip34_height(&[0x01, 0x11]), Some(17));
    assert_eq!(extract_bip34_height(&[0x02, 0x80, 0x00]), Some(128));
    assert_eq!(
        extract_bip34_height(&[0x03, 0xaa, 0xe9, 0x0e]),
        Some(977_322)
    );
    for invalid in [
        &[0x01, 0x00][..],
        &[0x01, 0x05][..],
        &[0x01, 0x80][..],
        &[0x02, 0x01, 0x00][..],
        &[0x04, 0xaa, 0xe9, 0x0e, 0x00][..],
        &[0x03, 0xaa, 0xe9][..],
        &[0x4f][..],
    ] {
        assert_eq!(extract_bip34_height(invalid), None, "expected None for {invalid:02x?}");
    }

    // 12. Extranonce outside scriptSig (after scriptSig in OP_RETURN / nLockTime, and before scriptSig in prevout)
    let split_after_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e],
        &[
            (300_000_000, &user_spk),
            (0, &[0x6a, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
        ],
        0,
    );
    let en_total = 12usize;
    let lock_tail = 4usize;
    let b1_after = &split_after_tx[..split_after_tx.len() - en_total - lock_tail];
    let b2_after = &split_after_tx[split_after_tx.len() - lock_tail..];
    assert!(matches!(
        audit_stratum_coinbase(b1_after, &[1, 2, 3, 4], 8, b2_after, TEST_USER_ADDR, PayoutPolicy::Strict),
        Err(CoinbaseAuditError::ExtranonceOutsideScriptSig { .. })
    ));

    let b1_before = &valid_tx[..20];
    let b2_before = &valid_tx[32..];
    assert!(matches!(
        audit_stratum_coinbase(b1_before, &[0u8; 4], 8, b2_before, TEST_USER_ADDR, PayoutPolicy::Strict),
        Err(CoinbaseAuditError::ExtranonceOutsideScriptSig { .. })
    ));
}

#[test]
fn test_pool_endpoint_validation_and_blocked_hosts() {
    assert_eq!(DEFAULT_POOL_ENDPOINT, "public-pool.io:3333");
    assert_eq!(SECONDARY_POOL_ENDPOINT, "solo.ckpool.org:3333");
    assert!(BLOCKED_POOL_HOSTS.contains(&"stratum.ckpool.org"));
    assert!(BLOCKED_POOL_HOSTS.contains(&"sgsolo.ckpool.org"));

    for ok in [
        "public-pool.io:3333",
        "PUBLIC-POOL.IO:3333",
        "solo.ckpool.org:3333",
        "127.0.0.1:3333",
        "localhost:3333",
        "[::1]:3333",
        "stratum+tcp://public-pool.io:3333",
    ] {
        assert!(validate_pool_endpoint(ok).is_ok(), "expected ok for {ok}");
    }

    for blocked in [
        "stratum.ckpool.org:3333",
        "STRATUM.CKPOOL.ORG:3333",
        "stratum.ckpool.org",
        "stratum.ckpool.org.:3333",
        "stratum+tcp://STRATUM.CKPOOL.ORG.:3333",
        "sgsolo.ckpool.org:3333",
        "SGSOLO.CKPOOL.ORG:3333",
        "sgsolo.ckpool.org",
        "sgsolo.ckpool.org.:3333",
    ] {
        let err = validate_pool_endpoint(blocked).unwrap_err();
        assert!(
            err.contains("blocked"),
            "expected blocked error for {blocked}, got: {err}"
        );
        let custom_err = validate_pool_endpoint_with_policy(
            blocked,
            &EndpointPolicy::AllowCustomHosts(vec![
                "stratum.ckpool.org".to_string(),
                "sgsolo.ckpool.org".to_string(),
            ]),
        )
        .unwrap_err();
        assert!(
            custom_err.contains("blocked"),
            "AllowCustomHosts must still block {blocked}, got: {custom_err}"
        );
    }

    for invalid in [
        "",
        "http://public-pool.io:3333",
        "evil.example:3333",
        "public-pool.io:0",
        "public-pool.io",
        "public-pool.io:3333/path",
    ] {
        assert!(
            validate_pool_endpoint(invalid).is_err(),
            "expected error for {invalid}"
        );
    }

    assert!(validate_pool_endpoint_with_policy(
        "custom.pool.local:3333",
        &EndpointPolicy::AllowCustomHosts(vec!["custom.pool.local".to_string()])
    )
    .is_ok());

    // StratumClient::start must reject blocked hosts & P2WSH addresses synchronously without spawning.
    let mut cfg = StratumConfig {
        endpoint: "stratum.ckpool.org:3333".to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        ..StratumConfig::default()
    };
    assert!(StratumClient::start(cfg.clone()).unwrap_err().contains("blocked"));

    cfg.endpoint = DEFAULT_POOL_ENDPOINT.to_string();
    cfg.payout_address = P2WSH_ADDR.to_string();
    assert!(StratumClient::start(cfg).is_err());
}

fn recv_until<F>(client: &StratumClient, timeout: Duration, mut pred: F) -> Vec<StratumEvent>
where
    F: FnMut(&StratumEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if let Some(ev) = client.recv_event_timeout(rem.min(Duration::from_millis(100))) {
            let done = pred(&ev);
            out.push(ev);
            if done {
                break;
            }
        }
    }
    out
}

#[test]
fn test_local_tcp_mock_handshake_nonblocking_suggest_audit_and_submit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let sub = parse_json(line.trim()).unwrap();
        assert_eq!(sub.get("id").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            sub.get("method").and_then(JsonValue::as_str),
            Some("mining.subscribe")
        );
        writeln!(
            writer,
            r#"{{"id":1,"error":null,"result":[[["mining.notify","f902d913"]],"{SURVEY3_EN1_HEX}",8]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // Expect mining.suggest_difficulty (id: 2) — intentionally DO NOT reply to id: 2!
        line.clear();
        reader.read_line(&mut line).unwrap();
        let sug = parse_json(line.trim()).unwrap();
        assert_eq!(sug.get("id").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(
            sug.get("method").and_then(JsonValue::as_str),
            Some("mining.suggest_difficulty")
        );

        // Client must proceed directly to mining.authorize (id: 3) without blocking on id: 2.
        line.clear();
        reader.read_line(&mut line).unwrap();
        let auth = parse_json(line.trim()).unwrap();
        assert_eq!(auth.get("id").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(
            auth.get("method").and_then(JsonValue::as_str),
            Some("mining.authorize")
        );

        writeln!(writer, r#"{{"id":null,"method":"mining.set_difficulty","params":[4]}}"#).unwrap();
        writeln!(writer, r#"{{"id":3,"error":null,"result":true}}"#).unwrap();
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.set_difficulty","params":[0.25]}}"#
        )
        .unwrap();

        let branches_json: String = SURVEY3_BRANCHES
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(",");

        // 1. Valid notify
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.notify","params":["18a38a3","{SURVEY3_PREVHASH_HEX}","{SURVEY3_COINB1_HEX}","{SURVEY3_COINB2_HEX}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",false]}}"#
        )
        .unwrap();

        // 2. Tampered notify (pays ALT_USER_ADDR instead of TEST_USER_ADDR)
        let tampered_b2 = SURVEY3_COINB2_HEX.replace(
            "751e76e8199196d454941c45d1b3a323f1433bd6",
            "06afd46bcdfd22ef94ac122aa11f241244a37ecc",
        );
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.notify","params":["evil_job","{SURVEY3_PREVHASH_HEX}","{SURVEY3_COINB1_HEX}","{tampered_b2}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // Receive 2 share submissions: first accepted, second rejected as stale.
        for (idx, expected_id) in [4u64, 5u64].into_iter().enumerate() {
            line.clear();
            reader.read_line(&mut line).unwrap();
            let sub_req = parse_json(line.trim()).unwrap();
            assert_eq!(sub_req.get("id").and_then(JsonValue::as_u64), Some(expected_id));
            assert_eq!(
                sub_req.get("method").and_then(JsonValue::as_str),
                Some("mining.submit")
            );
            let p = sub_req.get("params").and_then(JsonValue::as_array).unwrap();
            assert_eq!(p.len(), 5);
            assert_eq!(p[0].as_str(), Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.mock"));
            assert_eq!(p[1].as_str(), Some("18a38a3"));
            assert_eq!(p[2].as_str(), Some("0000000000000000"));
            assert_eq!(p[3].as_str(), Some("6b051748"));
            assert_eq!(p[4].as_str().map(|s| s.len()), Some(8));
            if idx == 0 {
                assert_eq!(p[4].as_str(), Some("01020304"));
                writeln!(writer, r#"{{"id":{expected_id},"result":true,"error":null}}"#).unwrap();
            } else {
                assert_eq!(p[4].as_str(), Some("000000ff"));
                writeln!(
                    writer,
                    r#"{{"id":{expected_id},"result":false,"error":[21,"Job not found",null]}}"#
                )
                .unwrap();
            }
            writer.flush().unwrap();
        }
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "mock".to_string(),
        suggested_difficulty: 2.0,
        read_timeout: Duration::from_millis(100),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let events = recv_until(&client, Duration::from_secs(5), |ev| {
        matches!(ev, StratumEvent::CoinbaseAuditFailed { .. })
    });
    assert!(events.iter().any(|e| matches!(e, StratumEvent::Connected { .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, StratumEvent::DifficultyChanged(d) if (*d - 4.0).abs() < 1e-9)));
    assert!(events
        .iter()
        .any(|e| matches!(e, StratumEvent::DifficultyChanged(d) if (*d - 0.25).abs() < 1e-9)));

    let valid_jobs: Vec<&MiningJob> = events
        .iter()
        .filter_map(|e| match e {
            StratumEvent::NewJob(j) => Some(j),
            _ => None,
        })
        .collect();
    assert_eq!(valid_jobs.len(), 1);
    assert_eq!(valid_jobs[0].job_id, "18a38a3");
    assert!(valid_jobs[0].audit_passed);
    assert_eq!(valid_jobs[0].network_height, Some(977_322));
    assert!((valid_jobs[0].share_difficulty - 0.25).abs() < 1e-9);

    assert!(events.iter().any(|e| matches!(
        e,
        StratumEvent::CoinbaseAuditFailed { job_id, .. } if job_id == "evil_job"
    )));

    let c1 = ShareCandidate {
        job_id: "18a38a3".to_string(),
        extranonce2: vec![0u8; 8],
        ntime_u32: 0x6b05_1748,
        nonce_u32: 0x0102_0304,
        hash_le: [0u8; 32],
        difficulty: 0.25,
        source: HashDevice::Gpu,
    };
    let c2 = ShareCandidate {
        nonce_u32: 0x0000_00ff,
        ..c1.clone()
    };

    let id1 = client.submit_share(&c1).unwrap();
    let id2 = client.submit_share(&c2).unwrap();
    assert_eq!(id1, 4);
    assert_eq!(id2, 5);

    let sub_events = recv_until(&client, Duration::from_secs(5), |ev| {
        matches!(ev, StratumEvent::ShareRejected { id, .. } if *id == 5)
    });
    assert!(sub_events.iter().any(|e| matches!(
        e,
        StratumEvent::ShareAccepted {
            id: 4,
            ntime_be8,
            nonce_be8,
            ..
        } if ntime_be8 == "6b051748" && nonce_be8 == "01020304"
    )));
    assert!(sub_events.iter().any(|e| matches!(
        e,
        StratumEvent::ShareRejected {
            id: 5,
            is_stale: true,
            ..
        }
    )));

    let t0 = Instant::now();
    client.stop();
    assert!(t0.elapsed() < Duration::from_millis(500));
    server_handle.join().unwrap();
}

#[test]
fn test_local_tcp_mock_ckpool_suggest_reply_auth_reject_and_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let server_handle = thread::spawn(move || {
        // Attempt 1: reply to id:2, reject auth (id:3 -> result:false)
        // Attempt 2: reply to id:2, accept auth, then abrupt EOF
        // Attempt 3: accept auth, push set_difficulty & notify
        for round in 0..3usize {
            let (stream, _) = listener.accept().unwrap();
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();

            if reader.read_line(&mut line).unwrap() == 0 {
                continue;
            }
            writeln!(
                writer,
                r#"{{"id":1,"error":null,"result":[[["mining.notify","sub1"]],"{SURVEY3_EN1_HEX}",8]}}"#
            )
            .unwrap();
            writer.flush().unwrap();

            line.clear();
            let _ = reader.read_line(&mut line);
            // Send explicit id:2 reply like ckpool might
            writeln!(writer, r#"{{"id":2,"result":true,"error":null}}"#).unwrap();
            writer.flush().unwrap();

            line.clear();
            let _ = reader.read_line(&mut line);
            if round == 0 {
                writeln!(writer, r#"{{"id":3,"result":false,"error":null}}"#).unwrap();
                writer.flush().unwrap();
            } else if round == 1 {
                writeln!(writer, r#"{{"id":3,"result":true,"error":null}}"#).unwrap();
                writer.flush().unwrap();
                // Abrupt EOF right after authorize
            } else {
                writeln!(writer, r#"{{"id":3,"result":true,"error":null}}"#).unwrap();
                writeln!(writer, r#"{{"id":null,"method":"mining.set_difficulty","params":[2]}}"#)
                    .unwrap();
                let branches_json: String = SURVEY3_BRANCHES
                    .iter()
                    .map(|b| format!("\"{b}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                writeln!(
                    writer,
                    r#"{{"id":null,"method":"mining.notify","params":["recon_job","{SURVEY3_PREVHASH_HEX}","{SURVEY3_COINB1_HEX}","{SURVEY3_COINB2_HEX}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
                )
                .unwrap();
                writer.flush().unwrap();
                // Keep socket open briefly until client disconnects
                line.clear();
                let _ = reader.read_line(&mut line);
            }
        }
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "recon".to_string(),
        suggested_difficulty: 2.0,
        read_timeout: Duration::from_millis(80),
        reconnect_base_delay: Duration::from_millis(50),
        reconnect_max_delay: Duration::from_millis(100),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let events = recv_until(&client, Duration::from_secs(5), |ev| {
        matches!(ev, StratumEvent::NewJob(j) if j.job_id == "recon_job")
    });

    assert!(events
        .iter()
        .any(|e| matches!(e, StratumEvent::Disconnected { .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, StratumEvent::NewJob(j) if j.job_id == "recon_job" && j.audit_passed)));
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    client.stop();
    server_handle.join().unwrap();
}

#[test]
fn test_live_public_pool_non_submitting_handshake_and_audit() {
    let cfg = StratumConfig {
        endpoint: DEFAULT_POOL_ENDPOINT.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "m3audit".to_string(),
        suggested_difficulty: 2.0,
        connect_timeout: Duration::from_secs(8),
        handshake_timeout: Duration::from_secs(12),
        read_timeout: Duration::from_millis(250),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let mut saw_connected = false;
    let mut saw_diff = false;
    let mut saw_job = false;

    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && !(saw_connected && saw_diff && saw_job) {
        if let Some(ev) = client.recv_event_timeout(Duration::from_millis(250)) {
            match ev {
                StratumEvent::Connected {
                    extranonce2_size, ..
                } => {
                    assert!((1..=16).contains(&extranonce2_size));
                    saw_connected = true;
                }
                StratumEvent::DifficultyChanged(d) => {
                    assert!(d > 0.0);
                    if (d - 2.0).abs() < 1e-6 {
                        saw_diff = true;
                    }
                }
                StratumEvent::NewJob(job) => {
                    assert!(job.audit_passed);
                    assert!(job.network_height.is_some());
                    // Verify WorkTemplate builds cleanly for the live job without submitting any share.
                    let en2 = extranonce2_from_u64(0, job.extranonce2_size).unwrap();
                    let tmpl = build_work_template(&job, &en2).unwrap();
                    assert_eq!(tmpl.header_80b.len(), 80);
                    saw_job = true;
                }
                StratumEvent::CoinbaseAuditFailed { job_id, reason } => {
                    panic!("live public-pool.io coinbase audit failed for {job_id}: {reason}");
                }
                StratumEvent::Disconnected { reason } => {
                    panic!("unexpected disconnect from public-pool.io: {reason}");
                }
                _ => {}
            }
        }
    }

    assert!(saw_connected, "did not receive Connected from public-pool.io");
    assert!(saw_diff, "did not receive DifficultyChanged(2.0) from public-pool.io");
    assert!(saw_job, "did not receive audited NewJob from public-pool.io");
    assert!(client.session().is_some());

    // Never submit shares to public-pool.io in M3; cleanly stop and join.
    let t0 = Instant::now();
    client.stop();
    assert!(t0.elapsed() < Duration::from_secs(1));
}

#[test]
fn test_pre_auth_session_and_submit_gated_during_delayed_handshake() {
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let (sub_seen_tx, sub_seen_rx) = mpsc::channel();
    let (allow_sub_tx, allow_sub_rx) = mpsc::channel();
    let (auth_seen_tx, auth_seen_rx) = mpsc::channel();
    let (allow_auth_tx, allow_auth_rx) = mpsc::channel();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();

        // Receive mining.subscribe (id: 1) and hold before replying.
        reader.read_line(&mut line).unwrap();
        let sub = parse_json(line.trim()).unwrap();
        assert_eq!(sub.get("id").and_then(JsonValue::as_u64), Some(1));
        sub_seen_tx.send(()).unwrap();
        allow_sub_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        writeln!(
            writer,
            r#"{{"id":1,"error":null,"result":[[["mining.notify","s1"]],"{SURVEY3_EN1_HEX}",8]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // Receive mining.suggest_difficulty (id: 2) and mining.authorize (id: 3), hold before auth reply.
        line.clear();
        reader.read_line(&mut line).unwrap();
        let sug = parse_json(line.trim()).unwrap();
        assert_eq!(sug.get("id").and_then(JsonValue::as_u64), Some(2));

        line.clear();
        reader.read_line(&mut line).unwrap();
        let auth = parse_json(line.trim()).unwrap();
        assert_eq!(auth.get("id").and_then(JsonValue::as_u64), Some(3));
        auth_seen_tx.send(()).unwrap();
        allow_auth_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        writeln!(writer, r#"{{"id":3,"error":null,"result":true}}"#).unwrap();
        writer.flush().unwrap();

        // Accept two shares to verify PendingSubmit.difficulty attribution.
        for expected_id in [4u64, 5u64] {
            line.clear();
            reader.read_line(&mut line).unwrap();
            let req = parse_json(line.trim()).unwrap();
            assert_eq!(req.get("id").and_then(JsonValue::as_u64), Some(expected_id));
            assert_eq!(
                req.get("method").and_then(JsonValue::as_str),
                Some("mining.submit")
            );
            writeln!(writer, r#"{{"id":{expected_id},"result":true,"error":null}}"#).unwrap();
            writer.flush().unwrap();
        }
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "gate".to_string(),
        suggested_difficulty: 2.0,
        read_timeout: Duration::from_millis(80),
        handshake_timeout: Duration::from_secs(5),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let dummy_cand = ShareCandidate {
        job_id: "18a38a3".to_string(),
        extranonce2: vec![0u8; 8],
        ntime_u32: 0x6b05_1748,
        nonce_u32: 0x0102_0304,
        hash_le: [0u8; 32],
        difficulty: 3.5,
        source: HashDevice::Gpu,
    };

    // Stage 1: before id: 1 subscribe reply.
    sub_seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        client.session().is_none(),
        "session() must return None before mining.subscribe completes"
    );
    let err1 = client.submit_share(&dummy_cand).unwrap_err();
    assert!(err1.contains("not authenticated"), "unexpected err1: {err1}");
    allow_sub_tx.send(()).unwrap();

    // Stage 2: after id: 1 subscribe reply, before id: 3 authorize reply.
    auth_seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        client.session().is_none(),
        "session() must return None before mining.authorize completes"
    );
    let err2 = client.submit_share(&dummy_cand).unwrap_err();
    assert!(err2.contains("not authenticated"), "unexpected err2: {err2}");
    allow_auth_tx.send(()).unwrap();

    // Stage 3: Connected emitted -> session() becomes Some and submit_share succeeds.
    let conn_events = recv_until(&client, Duration::from_secs(2), |ev| {
        matches!(ev, StratumEvent::Connected { .. })
    });
    assert!(conn_events
        .iter()
        .any(|e| matches!(e, StratumEvent::Connected { .. })));

    let sess = client
        .session()
        .expect("session() must be Some after Connected");
    assert_eq!(sess.extranonce1_hex, SURVEY3_EN1_HEX);
    assert_eq!(sess.extranonce2_size, 8);
    assert!((sess.share_difficulty - 2.0).abs() < 1e-9);

    // Verify candidate.difficulty attribution (3.5) and non-positive fallback (2.0).
    let id_custom = client.submit_share(&dummy_cand).unwrap();
    let fallback_cand = ShareCandidate {
        difficulty: 0.0,
        nonce_u32: 0x0506_0708,
        ..dummy_cand.clone()
    };
    let id_fallback = client.submit_share(&fallback_cand).unwrap();

    let sub_events = recv_until(&client, Duration::from_secs(2), |ev| {
        matches!(ev, StratumEvent::ShareAccepted { id, .. } if *id == id_fallback)
    });
    assert!(sub_events.iter().any(|e| matches!(
        e,
        StratumEvent::ShareAccepted { id, difficulty, .. }
            if *id == id_custom && (*difficulty - 3.5).abs() < 1e-9
    )));
    assert!(sub_events.iter().any(|e| matches!(
        e,
        StratumEvent::ShareAccepted { id, difficulty, .. }
            if *id == id_fallback && (*difficulty - 2.0).abs() < 1e-9
    )));

    client.stop();
    server_handle.join().unwrap();

    // Stage 4: stalled pre-auth handshake still stops cleanly in < 500ms.
    let blackhole = TcpListener::bind("127.0.0.1:0").unwrap();
    let bh_addr = blackhole.local_addr().unwrap();
    let (bh_seen_tx, bh_seen_rx) = mpsc::channel();
    let (bh_done_tx, bh_done_rx) = mpsc::channel();

    let bh_server = thread::spawn(move || {
        let (stream, _) = blackhole.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        bh_seen_tx.send(()).unwrap();
        let _ = bh_done_rx.recv_timeout(Duration::from_secs(5));
    });

    let bh_cfg = StratumConfig {
        endpoint: bh_addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "blackhole".to_string(),
        read_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(10),
        ..StratumConfig::default()
    };
    let bh_client = StratumClient::start(bh_cfg).unwrap();
    bh_seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(bh_client.session().is_none());
    assert!(bh_client.submit_share(&dummy_cand).is_err());

    let t0 = Instant::now();
    bh_client.stop();
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "stop() during pre-auth handshake took too long: {:?}",
        t0.elapsed()
    );
    let _ = bh_done_tx.send(());
    bh_server.join().unwrap();
}

#[test]
fn test_presubscribe_self_contained_notify_rejected_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let user_spk = decode_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
    let self_contained_tx = build_synthetic_coinbase(
        &[0x03, 0xaa, 0xe9, 0x0e, 0xde, 0xad, 0xbe, 0xef],
        &[(314_611_717, &user_spk)],
        0,
    );
    // Split inside scriptSig so coinb1 || [] || [] || coinb2 forms a valid coinbase even with en2_size=0.
    let split_idx = 46usize;
    let pre_b1 = encode_hex(&self_contained_tx[..split_idx]);
    let pre_b2 = encode_hex(&self_contained_tx[split_idx..]);

    let server_handle = thread::spawn(move || {
        let branches_json: String = SURVEY3_BRANCHES
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(",");

        // Round 0: send self-contained mining.notify BEFORE replying to id: 1 mining.subscribe.
        {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            let _ = reader.read_line(&mut line);

            writeln!(
                writer,
                r#"{{"id":null,"method":"mining.notify","params":["presub_0","{SURVEY3_PREVHASH_HEX}","{pre_b1}","{pre_b2}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
            )
            .unwrap();
            writer.flush().unwrap();
            // Wait briefly for client to close on protocol error before dropping socket.
            line.clear();
            let _ = reader.read_line(&mut line);
        }

        // Round 1: normal handshake & valid notify.
        {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();

            reader.read_line(&mut line).unwrap();
            writeln!(
                writer,
                r#"{{"id":1,"error":null,"result":[[["mining.notify","sub2"]],"{SURVEY3_EN1_HEX}",8]}}"#
            )
            .unwrap();
            writer.flush().unwrap();

            line.clear();
            let _ = reader.read_line(&mut line); // suggest_difficulty (id: 2)
            line.clear();
            let _ = reader.read_line(&mut line); // authorize (id: 3)
            writeln!(writer, r#"{{"id":3,"error":null,"result":true}}"#).unwrap();
            writeln!(
                writer,
                r#"{{"id":null,"method":"mining.notify","params":["post_sub_ok","{SURVEY3_PREVHASH_HEX}","{SURVEY3_COINB1_HEX}","{SURVEY3_COINB2_HEX}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
            )
            .unwrap();
            writer.flush().unwrap();

            line.clear();
            let _ = reader.read_line(&mut line);
        }
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "presub".to_string(),
        suggested_difficulty: 2.0,
        read_timeout: Duration::from_millis(80),
        reconnect_base_delay: Duration::from_millis(50),
        reconnect_max_delay: Duration::from_millis(100),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let events = recv_until(&client, Duration::from_secs(5), |ev| {
        matches!(ev, StratumEvent::NewJob(j) if j.job_id == "post_sub_ok")
    });

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, StratumEvent::NewJob(j) if j.job_id == "presub_0" || j.extranonce2_size == 0)),
        "pre-subscribe mining.notify must NEVER emit NewJob with extranonce2_size == 0: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, StratumEvent::CoinbaseAuditFailed { .. })),
        "pre-subscribe mining.notify must not emit spurious CoinbaseAuditFailed: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            StratumEvent::Disconnected { reason } if reason.contains("before mining.subscribe completed")
        )),
        "expected Disconnected for pre-subscribe mining.notify, got: {events:?}"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        StratumEvent::NewJob(j) if j.job_id == "post_sub_ok" && j.extranonce2_size == 8 && j.audit_passed
    )));

    let t0 = Instant::now();
    client.stop();
    assert!(t0.elapsed() < Duration::from_millis(500));
    server_handle.join().unwrap();
}

#[test]
fn test_endpoint_and_worker_hardening() {
    // 1. Reject leading '+' on ports.
    for bad_port in ["public-pool.io:+3333", "127.0.0.1:+3333", "[::1]:+3333"] {
        assert!(
            validate_pool_endpoint(bad_port).is_err(),
            "leading '+' port must be rejected: {bad_port}"
        );
    }

    // 2. Bracketed IPv6 AllowCustomHosts normalization.
    let ep_v6 = validate_pool_endpoint_with_policy(
        "[2001:db8::1]:3333",
        &EndpointPolicy::AllowCustomHosts(vec!["[2001:db8::1]".to_string()]),
    )
    .unwrap();
    assert_eq!(ep_v6.host, "2001:db8::1");
    assert_eq!(ep_v6.canonical, "[2001:db8::1]:3333");

    let ep_v6_upper_dot = validate_pool_endpoint_with_policy(
        "[2001:db8::1]:3333",
        &EndpointPolicy::AllowCustomHosts(vec![" [2001:DB8::1]. ".to_string()]),
    )
    .unwrap();
    assert_eq!(ep_v6_upper_dot.canonical, "[2001:db8::1]:3333");

    let blocked_v6_err = validate_pool_endpoint_with_policy(
        "[stratum.ckpool.org]:3333",
        &EndpointPolicy::AllowCustomHosts(vec!["[stratum.ckpool.org]".to_string()]),
    )
    .unwrap_err();
    assert!(blocked_v6_err.contains("blocked"));

    // 3. Case-insensitive payout_address prefix on worker_name (uppercase BC1QW508... + lowercase bc1qw508....rig1).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();

        reader.read_line(&mut line).unwrap(); // subscribe
        writeln!(
            writer,
            r#"{{"id":1,"error":null,"result":[[["mining.notify","w1"]],"{SURVEY3_EN1_HEX}",8]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap(); // suggest_difficulty
        line.clear();
        reader.read_line(&mut line).unwrap(); // authorize
        let auth = parse_json(line.trim()).unwrap();
        let params = auth.get("params").and_then(JsonValue::as_array).unwrap();
        assert_eq!(
            params[0].as_str(),
            Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1")
        );
        writeln!(writer, r#"{{"id":3,"error":null,"result":true}}"#).unwrap();
        writer.flush().unwrap();

        line.clear();
        let _ = reader.read_line(&mut line);
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_ascii_uppercase(),
        worker_name: format!("{TEST_USER_ADDR}.rig1"),
        read_timeout: Duration::from_millis(80),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    let events = recv_until(&client, Duration::from_secs(2), |ev| {
        matches!(ev, StratumEvent::Connected { .. })
    });
    assert!(events
        .iter()
        .any(|e| matches!(e, StratumEvent::Connected { .. })));
    let sess = client.session().unwrap();
    assert_eq!(
        sess.worker_name,
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1"
    );

    client.stop();
    server_handle.join().unwrap();
}

#[test]
fn test_set_extranonce_emits_event_and_preserves_pre_notify_job_submits() {
    use std::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let (pre_notify_sub_tx, pre_notify_sub_rx) = mpsc::channel();

    let server_handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();

        // 1. subscribe -> en1=SURVEY3_EN1_HEX, en2_size=8
        reader.read_line(&mut line).unwrap();
        writeln!(
            writer,
            r#"{{"id":1,"error":null,"result":[[["mining.notify","s1"]],"{SURVEY3_EN1_HEX}",8]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // 2. suggest_difficulty + authorize
        line.clear();
        reader.read_line(&mut line).unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        writeln!(writer, r#"{{"id":3,"error":null,"result":true}}"#).unwrap();
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.set_difficulty","params":[1]}}"#
        )
        .unwrap();

        let branches_json: String = SURVEY3_BRANCHES
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(",");

        // 3. Initial job with en2_size=8
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.notify","params":["job_en8","{SURVEY3_PREVHASH_HEX}","{SURVEY3_COINB1_HEX}","{SURVEY3_COINB2_HEX}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // 4. Send mining.set_extranonce BEFORE next mining.notify
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.set_extranonce","params":["deadbeef",4]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // 5. Expect in-flight share for job_en8 with 8-byte extranonce2 (16 hex chars)
        line.clear();
        reader.read_line(&mut line).unwrap();
        let sub1 = parse_json(line.trim()).unwrap();
        let id1 = sub1.get("id").and_then(JsonValue::as_u64).unwrap();
        let p1 = sub1.get("params").and_then(JsonValue::as_array).unwrap();
        assert_eq!(p1[1].as_str(), Some("job_en8"));
        assert_eq!(p1[2].as_str().map(str::len), Some(16));
        writeln!(writer, r#"{{"id":{id1},"result":true,"error":null}}"#).unwrap();
        writer.flush().unwrap();
        let _ = pre_notify_sub_tx.send(());

        // 6. Now send mining.notify for job_en4 with updated coinb1/coinb2 scriptSig len (4+4 instead of 4+8)
        let b1_en4 = SURVEY3_COINB1_HEX.replacen("1b03aae90e", "1703aae90e", 1);
        writeln!(
            writer,
            r#"{{"id":null,"method":"mining.notify","params":["job_en4","{SURVEY3_PREVHASH_HEX}","{b1_en4}","{SURVEY3_COINB2_HEX}",[{branches_json}],"{SURVEY3_VERSION_HEX}","{SURVEY3_NBITS_HEX}","{SURVEY3_NTIME_HEX}",true]}}"#
        )
        .unwrap();
        writer.flush().unwrap();

        // 7. Expect share for job_en4 with 4-byte extranonce2 (8 hex chars)
        line.clear();
        reader.read_line(&mut line).unwrap();
        let sub2 = parse_json(line.trim()).unwrap();
        let id2 = sub2.get("id").and_then(JsonValue::as_u64).unwrap();
        let p2 = sub2.get("params").and_then(JsonValue::as_array).unwrap();
        assert_eq!(p2[1].as_str(), Some("job_en4"));
        assert_eq!(p2[2].as_str().map(str::len), Some(8));
        writeln!(writer, r#"{{"id":{id2},"result":true,"error":null}}"#).unwrap();
        writer.flush().unwrap();
    });

    let cfg = StratumConfig {
        endpoint: addr.to_string(),
        payout_address: TEST_USER_ADDR.to_string(),
        worker_name: "en_change".to_string(),
        suggested_difficulty: 1.0,
        read_timeout: Duration::from_millis(80),
        ..StratumConfig::default()
    };
    let client = StratumClient::start(cfg).unwrap();

    // Wait for ExtranonceChanged event after mining.set_extranonce
    let events = recv_until(&client, Duration::from_secs(3), |ev| {
        matches!(ev, StratumEvent::ExtranonceChanged { .. })
    });
    assert!(events.iter().any(|e| matches!(
        e,
        StratumEvent::ExtranonceChanged {
            extranonce1_hex,
            extranonce2_size
        } if extranonce1_hex == "deadbeef" && *extranonce2_size == 4
    )));

    // Pre-notify in-flight share for job_en8 (8 bytes) must still succeed!
    let pre_cand = ShareCandidate {
        job_id: "job_en8".to_string(),
        extranonce2: vec![0x11; 8],
        ntime_u32: 0x6b05_1748,
        nonce_u32: 0x0102_0304,
        hash_le: [0u8; 32],
        difficulty: 1.0,
        source: HashDevice::Cpu,
    };
    let id1 = client.submit_share(&pre_cand).unwrap();
    pre_notify_sub_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Wait for job_en4 NewJob with extranonce2_size == 4
    let post_events = recv_until(&client, Duration::from_secs(3), |ev| {
        matches!(ev, StratumEvent::NewJob(j) if j.job_id == "job_en4")
    });
    let job_en4 = post_events
        .iter()
        .find_map(|e| match e {
            StratumEvent::NewJob(j) if j.job_id == "job_en4" => Some(j),
            _ => None,
        })
        .expect("job_en4");
    assert_eq!(job_en4.extranonce2_size, 4);
    assert_eq!(encode_hex(&job_en4.extranonce1), "deadbeef");

    // Mismatched length for job_en4 (e.g. 8 bytes) must still be rejected
    let bad_cand = ShareCandidate {
        job_id: "job_en4".to_string(),
        extranonce2: vec![0x22; 8],
        ..pre_cand.clone()
    };
    assert!(client.submit_share(&bad_cand).is_err());

    // Valid 4-byte extranonce2 for job_en4 succeeds
    let post_cand = ShareCandidate {
        job_id: "job_en4".to_string(),
        extranonce2: vec![0x22; 4],
        ..pre_cand
    };
    let id2 = client.submit_share(&post_cand).unwrap();

    let ack_events = recv_until(&client, Duration::from_secs(3), |ev| {
        matches!(ev, StratumEvent::ShareAccepted { id, .. } if *id == id2)
    });
    assert!(ack_events
        .iter()
        .any(|e| matches!(e, StratumEvent::ShareAccepted { id, .. } if *id == id2)));
    assert_ne!(id1, id2);

    client.stop();
    server_handle.join().unwrap();
}
