use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use btc_stratum_engine_rs::crypto::ripemd160::{hash160, ripemd160};
use btc_stratum_engine_rs::crypto::secp256k1::{
    compressed_pubkey, inv_mod_p, mul_mod_p, point_add, point_double, sub_mod_p, CURVE_P,
    JacobianPoint,
};
use btc_stratum_engine_rs::crypto::sha256::{
    precompute_chunk1_invariants, sha256, sha256_midstate, sha256d, SHA256_IV, SHA256_K,
};
use btc_stratum_engine_rs::encoding::base58::{
    decode_base58, decode_wif_compressed, encode_base58, encode_wif_compressed,
};
use btc_stratum_engine_rs::encoding::bech32::{
    address_to_script_pubkey, decode_bech32_segwit_v0, encode_p2wpkh_mainnet,
};
use btc_stratum_engine_rs::encoding::hex::{decode_hex, decode_hex_32, encode_hex};
use btc_stratum_engine_rs::encoding::json::{
    parse_json, to_json_pretty, to_json_string, JsonValue,
};
use btc_stratum_engine_rs::math::u256::{
    difficulty_to_target_le, hash_le_meets_target, hash_le_to_difficulty, nbits_to_target, U256,
};
use btc_stratum_engine_rs::wallet::rng::{
    fill_random_bytes, generate_secp256k1_private_key, generate_secp256k1_private_key_with,
    SECP256K1_ORDER_BE,
};
use btc_stratum_engine_rs::wallet::{unix_secs_to_iso8601_utc, Wallet};

struct TempWalletDir {
    path: PathBuf,
}

impl TempWalletDir {
    fn new(prefix: &str) -> Self {
        static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("{prefix}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempWalletDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[inline(always)]
const fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ ((!e) & g)
}

#[inline(always)]
const fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

#[inline(always)]
const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline(always)]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline(always)]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Completes Pass 1 Chunk 1 from `Chunk1Invariants` + `w3` (big-endian nonce) and Pass 2 SHA-256,
/// returning `(digest_le_bytes, pass2_e_at_round_60)`.
fn sha256d_from_invariants(header_80b: &[u8; 80]) -> ([u8; 32], u32) {
    let chunk0: &[u8; 64] = header_80b[0..64].try_into().unwrap();
    let midstate = sha256_midstate(chunk0);
    let w0 = u32::from_be_bytes(header_80b[64..68].try_into().unwrap());
    let w1 = u32::from_be_bytes(header_80b[68..72].try_into().unwrap());
    let w2 = u32::from_be_bytes(header_80b[72..76].try_into().unwrap());
    let w3 = u32::from_be_bytes(header_80b[76..80].try_into().unwrap());

    let inv = precompute_chunk1_invariants(&midstate, w0, w1, w2);

    let mut w = [0u32; 64];
    w[0] = w0;
    w[1] = w1;
    w[2] = w2;
    w[3] = w3;
    w[4] = 0x8000_0000;
    w[15] = 0x0000_0280;
    w[16] = inv.w16;
    w[17] = inv.w17;
    w[18] = inv.w18_const.wrapping_add(small_sigma0(w3));
    w[19] = inv.w19_const.wrapping_add(w3);

    for i in 20..64 {
        w[i] = small_sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(small_sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }

    // Apply Round 3 via ce4/ca4 directly from state_r3
    let [a3, b3, c3, _d3, e3, f3, g3, _h3] = inv.state_r3;
    let mut a = inv.ca4.wrapping_add(w3);
    let mut b = a3;
    let mut c = b3;
    let mut d = c3;
    let mut e = inv.ce4.wrapping_add(w3);
    let mut f = e3;
    let mut g = f3;
    let mut h = g3;

    for i in 4..64 {
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let mut pass1 = [0u32; 8];
    pass1[0] = midstate[0].wrapping_add(a);
    pass1[1] = midstate[1].wrapping_add(b);
    pass1[2] = midstate[2].wrapping_add(c);
    pass1[3] = midstate[3].wrapping_add(d);
    pass1[4] = midstate[4].wrapping_add(e);
    pass1[5] = midstate[5].wrapping_add(f);
    pass1[6] = midstate[6].wrapping_add(g);
    pass1[7] = midstate[7].wrapping_add(h);

    // Pass 2: 32-byte digest + padding
    let mut w2_sched = [0u32; 64];
    w2_sched[..8].copy_from_slice(&pass1);
    w2_sched[8] = 0x8000_0000;
    w2_sched[15] = 0x0000_0100;
    for i in 16..64 {
        w2_sched[i] = small_sigma1(w2_sched[i - 2])
            .wrapping_add(w2_sched[i - 7])
            .wrapping_add(small_sigma0(w2_sched[i - 15]))
            .wrapping_add(w2_sched[i - 16]);
    }

    let [mut a2, mut b2, mut c2, mut d2, mut e2, mut f2, mut g2, mut h2] = SHA256_IV;
    let mut e_r60 = 0u32;
    for i in 0..64 {
        let t1 = h2
            .wrapping_add(big_sigma1(e2))
            .wrapping_add(ch(e2, f2, g2))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w2_sched[i]);
        let t2 = big_sigma0(a2).wrapping_add(maj(a2, b2, c2));
        h2 = g2;
        g2 = f2;
        f2 = e2;
        e2 = d2.wrapping_add(t1);
        d2 = c2;
        c2 = b2;
        b2 = a2;
        a2 = t1.wrapping_add(t2);
        if i == 60 {
            e_r60 = e2;
        }
    }

    let final_words = [
        SHA256_IV[0].wrapping_add(a2),
        SHA256_IV[1].wrapping_add(b2),
        SHA256_IV[2].wrapping_add(c2),
        SHA256_IV[3].wrapping_add(d2),
        SHA256_IV[4].wrapping_add(e2),
        SHA256_IV[5].wrapping_add(f2),
        SHA256_IV[6].wrapping_add(g2),
        SHA256_IV[7].wrapping_add(h2),
    ];

    let mut out = [0u8; 32];
    for (i, word) in final_words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    (out, e_r60)
}

#[test]
fn test_sha256_and_sha256d_nist_vectors() {
    let cases: &[(&[u8], &str, &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "0cffe17f68954dac3a84fb1458bd5ec99209449749b2b308b7cb55812f9563af",
        ),
    ];

    for &(input, expected_sha, expected_shad) in cases {
        assert_eq!(encode_hex(&sha256(input)), expected_sha);
        assert_eq!(encode_hex(&sha256d(input)), expected_shad);
    }

    for len in [55usize, 56, 63, 64, 65, 119, 120, 128] {
        let msg = vec![b'a'; len];
        assert_eq!(sha256d(&msg), sha256(&sha256(&msg)));
    }
}

#[test]
fn test_genesis_80b_header_and_chunk1_invariants_equivalence() {
    let genesis_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
    let genesis_bytes = decode_hex(genesis_hex).unwrap();
    let genesis_80b: [u8; 80] = genesis_bytes.try_into().unwrap();

    let digest = sha256d(&genesis_80b);
    assert_eq!(
        encode_hex(&digest),
        "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
    );

    let mut be_display = digest;
    be_display.reverse();
    assert_eq!(
        encode_hex(&be_display),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    );

    let (inv_digest, e_r60) = sha256d_from_invariants(&genesis_80b);
    assert_eq!(inv_digest, digest);
    // Genesis header has H_out[7] == 0, so Round-60 e_61 == -IV[7] == 0xa41f32e7
    assert_eq!(e_r60, 0xa41f_32e7);
    assert_eq!(SHA256_IV[7].wrapping_add(e_r60), 0);

    // Survey 3 live-captured public-pool.io header (job_id="18a38a3", nonce=0)
    let live_hex = "00000020f48fda82b362400ee1730e5c2c58a0279e81cb38c6ba00000000000000000000b7cf6369275f33b972fb980fb0e2794d74d4629616d5220d433cd34ce33631144817056b7316021700000000";
    let mut live_80b: [u8; 80] = decode_hex(live_hex).unwrap().try_into().unwrap();
    assert_eq!(
        encode_hex(&sha256d(&live_80b)),
        "d394302857f4d84010e996e7c8cdd4a9af9cb8f102cb599fde56ddfd54df096d"
    );

    for nonce in [0u32, 1, 0x1234_5678, 0xdead_beef, u32::MAX] {
        live_80b[76..80].copy_from_slice(&nonce.to_le_bytes());
        let expected = sha256d(&live_80b);
        let (actual, _) = sha256d_from_invariants(&live_80b);
        assert_eq!(actual, expected, "mismatch for nonce {nonce:#x}");
    }
}

#[test]
fn test_ripemd160_cosic_vectors_and_hash160() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "b0e20b6e3116640286ed3a87a5713079b21f5189",
        ),
    ];

    for &(input, expected) in cases {
        assert_eq!(encode_hex(&ripemd160(input)), expected);
    }

    let pk_g = decode_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    let h160 = hash160(&pk_g);
    assert_eq!(h160, ripemd160(&sha256(&pk_g)));
    assert_eq!(
        encode_hex(&h160),
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );
}

#[test]
fn test_secp256k1_keypair_address_and_wif_vectors() {
    let vectors = [
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "751e76e8199196d454941c45d1b3a323f1433bd6",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000002",
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "06afd46bcdfd22ef94ac122aa11f241244a37ecc",
            "bc1qq6hag67dl53wl99vzg42z8eyzfz2xlkvxechjp",
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4",
        ),
        (
            "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d",
            "02d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645c",
            "d9351dcbad5b8f3b8bfa2f2cdc85c28118ca9326",
            "bc1qmy63mjadtw8nhzl69ukdepwzsyvv4yex5qlmkd",
            "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617",
        ),
        (
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
            "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "adde4c73c7b9cee17da6c7b3e2b2eea1a0dcbe67",
            "bc1q4h0ycu78h88wzldxc7e79vhw5xsde0n8jk4wl5",
            "L5oLkpV3aqBjhki6LmvChTCV6odsp4SXM6FfU2Gppt5kFLaHLuZ9",
        ),
    ];

    for (priv_hex, pub_hex, h160_hex, addr_expected, wif_expected) in vectors {
        let privkey = decode_hex_32(priv_hex).unwrap();
        let pubkey = compressed_pubkey(&privkey).unwrap();
        assert_eq!(encode_hex(&pubkey), pub_hex);

        let h160 = hash160(&pubkey);
        assert_eq!(encode_hex(&h160), h160_hex);

        let addr = encode_p2wpkh_mainnet(&h160).unwrap();
        assert_eq!(addr, addr_expected);

        let wif = encode_wif_compressed(&privkey);
        assert_eq!(wif, wif_expected);
        assert_eq!(decode_wif_compressed(&wif).unwrap(), privkey);

        let wallet = Wallet::from_private_key(privkey, "2026-11-24T04:54:44Z".to_string()).unwrap();
        assert_eq!(wallet.info().address, addr_expected);
        assert_eq!(wallet.info().pubkey_hex, pub_hex);
        assert_eq!(wallet.export_secret(true).unwrap().wif, wif_expected);
        assert_eq!(
            encode_hex(&wallet.script_pubkey().unwrap()),
            format!("0014{h160_hex}")
        );
    }

    // Invalid scalar checks
    assert!(compressed_pubkey(&[0u8; 32]).is_err());
    assert!(compressed_pubkey(&SECP256K1_ORDER_BE).is_err());
    let mut n_plus_1 = SECP256K1_ORDER_BE;
    n_plus_1[31] = 0x42;
    assert!(compressed_pubkey(&n_plus_1).is_err());
    assert!(compressed_pubkey(&[0xffu8; 32]).is_err());

    // Field & Jacobian consistency checks
    let p_minus_1 = CURVE_P.wrapping_sub(&U256::ONE);
    assert_eq!(mul_mod_p(&p_minus_1, &p_minus_1), U256::ONE);

    let g = JacobianPoint::GENERATOR;
    let neg_g = JacobianPoint {
        x: g.x,
        y: sub_mod_p(&CURVE_P, &g.y),
        z: g.z,
    };
    assert!(point_add(&g, &neg_g).z.is_zero());

    let two_g_add = point_add(&g, &g);
    let two_g_dbl = point_double(&g);
    let norm_x = |pt: JacobianPoint| {
        let zi = inv_mod_p(&pt.z);
        let zi2 = mul_mod_p(&zi, &zi);
        mul_mod_p(&pt.x, &zi2)
    };
    assert_eq!(norm_x(two_g_add), norm_x(two_g_dbl));
}

#[test]
fn test_bech32_bip173_valid_invalid_and_script_pubkey() {
    let (ver, prog) =
        decode_bech32_segwit_v0("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap();
    assert_eq!(ver, 0);
    assert_eq!(
        encode_hex(&prog),
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    assert_eq!(
        encode_hex(&address_to_script_pubkey("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap()),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );

    let (ver_wsh, prog_wsh) =
        decode_bech32_segwit_v0("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3")
            .unwrap();
    assert_eq!(ver_wsh, 0);
    assert_eq!(
        encode_hex(&prog_wsh),
        "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
    );
    assert_eq!(
        encode_hex(
            &address_to_script_pubkey(
                "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"
            )
            .unwrap()
        ),
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
    );

    let invalid_vectors = [
        "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
        "bc1rw5uspcuh",
        "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
        "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
        "bc1gmk9yu",
        "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ];
    for addr in invalid_vectors {
        assert!(
            decode_bech32_segwit_v0(addr).is_err(),
            "expected decode rejection for {addr}"
        );
        assert!(
            address_to_script_pubkey(addr).is_err(),
            "expected scriptPubKey rejection for {addr}"
        );
    }
}

#[test]
fn test_base58check_wif_and_rejections() {
    assert_eq!(encode_base58(&[]), "");
    assert_eq!(decode_base58("").unwrap(), Vec::<u8>::new());
    assert_eq!(encode_base58(&[0, 0, 0]), "111");
    assert_eq!(decode_base58("111").unwrap(), vec![0, 0, 0]);
    assert_eq!(encode_base58(&[0, 1]), "12");
    assert_eq!(decode_base58("12").unwrap(), vec![0, 1]);

    for bad_char in ["0", "O", "I", "l", "abc def"] {
        assert!(decode_base58(bad_char).is_err());
    }

    // Mutated checksum
    assert!(
        decode_wif_compressed("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWm").is_err()
    );
    // Uncompressed WIF
    assert!(
        decode_wif_compressed("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ").is_err()
    );
    // Testnet compressed WIF (0xef)
    let testnet_wif = btc_stratum_engine_rs::encoding::base58::encode_base58check(&{
        let mut p = [0u8; 34];
        p[0] = 0xef;
        p[32] = 1;
        p[33] = 0x01;
        p
    });
    assert!(decode_wif_compressed(&testnet_wif).is_err());
    // Wrong compression flag (0x02)
    let bad_flag_wif = btc_stratum_engine_rs::encoding::base58::encode_base58check(&{
        let mut p = [0u8; 34];
        p[0] = 0x80;
        p[32] = 1;
        p[33] = 0x02;
        p
    });
    assert!(decode_wif_compressed(&bad_flag_wif).is_err());
    // Scalar 0 and scalar n
    let zero_wif = encode_wif_compressed(&[0u8; 32]);
    assert!(decode_wif_compressed(&zero_wif).is_err());
    let n_wif = encode_wif_compressed(&SECP256K1_ORDER_BE);
    assert!(decode_wif_compressed(&n_wif).is_err());
}

#[test]
fn test_u256_targets_and_difficulty_math() {
    let one = U256::ONE;
    assert_eq!(one.shl(0), one);
    assert_eq!(one.shl(64), U256([0, 1, 0, 0]));
    assert_eq!(U256([0, 1, 0, 0]).shr(64), one);
    assert_eq!(one.shl(256), U256::ZERO);
    assert_eq!(one.shr(256), U256::ZERO);
    assert!(U256([u64::MAX, 0, 0, 0]) < U256([0, 1, 0, 0]));

    let diff1 = nbits_to_target(0x1d00_ffff);
    assert_eq!(diff1[26], 0xff);
    assert_eq!(diff1[27], 0xff);
    assert!(diff1[..26].iter().all(|&b| b == 0));
    assert!(diff1[28..].iter().all(|&b| b == 0));

    let genesis_hash_le: [u8; 32] =
        decode_hex_32("6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000")
            .unwrap();
    assert!(hash_le_meets_target(&genesis_hash_le, &diff1));

    let live_nbits = nbits_to_target(0x1702_1673);
    assert_eq!(live_nbits[20], 0x73);
    assert_eq!(live_nbits[21], 0x16);
    assert_eq!(live_nbits[22], 0x02);
    assert!(live_nbits[..20].iter().all(|&b| b == 0));
    assert!(live_nbits[23..].iter().all(|&b| b == 0));

    assert_eq!(nbits_to_target(0x1d80_ffff), [0u8; 32]);
    assert_eq!(nbits_to_target(0x2301_0000), [0u8; 32]);
    let small_nbits = nbits_to_target(0x0212_3456);
    assert_eq!(small_nbits[0], 0x34);
    assert_eq!(small_nbits[1], 0x12);
    assert!(small_nbits[2..].iter().all(|&b| b == 0));

    assert_eq!(difficulty_to_target_le(1.0), diff1);
    for d in [1.0, 2.0, 10.0, 1e12] {
        let t = difficulty_to_target_le(d);
        assert_eq!(t[28..32], [0u8; 4], "d={d} must have top 32 bits == 0");
    }
    let t2 = difficulty_to_target_le(2.0);
    assert_eq!(t2[27], 0x7f);
    assert_eq!(t2[26], 0xff);
    assert_eq!(t2[25], 0x80);

    let t_low = difficulty_to_target_le(0.0001);
    assert_ne!(t_low[28..32], [0u8; 4]);
    assert_eq!(difficulty_to_target_le(1e-12), [0xffu8; 32]);
    assert_eq!(difficulty_to_target_le(0.0), [0u8; 32]);
    assert_eq!(difficulty_to_target_le(-1.0), [0u8; 32]);
    assert_eq!(difficulty_to_target_le(f64::NAN), [0u8; 32]);

    assert!(hash_le_meets_target(&diff1, &diff1));
    let mut just_over = diff1;
    just_over[0] = 1;
    assert!(!hash_le_meets_target(&just_over, &diff1));

    assert!((hash_le_to_difficulty(&diff1) - 1.0).abs() < 1e-12);
    assert!((hash_le_to_difficulty(&t2) - 2.0).abs() < 1e-12);
    assert!(hash_le_to_difficulty(&[0u8; 32]).is_infinite());
}

#[test]
fn test_json_roundtrip_and_malformed_rejection() {
    let sub_line = r#"{"id":1,"error":null,"result":[[["mining.notify","f902d913"]],"f902d913",8]}"#;
    let parsed = parse_json(sub_line).unwrap();
    assert_eq!(parsed.get("id").and_then(JsonValue::as_u64), Some(1));
    assert!(parsed.get("error").unwrap().is_null());
    let res = parsed.get("result").and_then(JsonValue::as_array).unwrap();
    assert_eq!(res[1].as_str(), Some("f902d913"));
    assert_eq!(res[2].as_u64(), Some(8));

    let rocket = parse_json(r#""\uD83D\uDE80 \b\f\n\r\t\"\\\/""#).unwrap();
    assert_eq!(rocket.as_str(), Some("🚀 \u{0008}\u{000C}\n\r\t\"\\/"));
    assert_eq!(
        parse_json(&to_json_string(&rocket)).unwrap().as_str(),
        rocket.as_str()
    );

    let mut obj = BTreeMap::new();
    obj.insert("z_u64".to_string(), JsonValue::from_u64(u64::MAX));
    obj.insert("a_i64".to_string(), JsonValue::from_i64(i64::MIN));
    obj.insert("f_nan".to_string(), JsonValue::from_f64_or_null(f64::NAN));
    obj.insert(
        "f_ok".to_string(),
        JsonValue::from_f64_checked(0.0001).unwrap(),
    );
    let val = JsonValue::Object(obj);
    let pretty = to_json_pretty(&val);
    let reparsed = parse_json(&pretty).unwrap();
    assert_eq!(reparsed.get("z_u64").and_then(JsonValue::as_u64), Some(u64::MAX));
    assert_eq!(reparsed.get("a_i64").and_then(JsonValue::as_i64), Some(i64::MIN));
    assert!(reparsed.get("f_nan").unwrap().is_null());
    assert_eq!(reparsed.get("f_ok").and_then(JsonValue::as_f64), Some(0.0001));

    let malformed = [
        "",
        "{",
        "[1,2,]",
        r#"{"a":1,}"#,
        "{a:1}",
        "{} []",
        r#""unterminated"#,
        r#""\uZZZZ""#,
        r#""\uD800""#,
        r#""\uDC00""#,
        "\"\n\"",
        "01",
        "-01",
        ".5",
        "1.",
        "1e",
        "+1",
        "NaN",
        "Infinity",
        "1e500",
        "-",
    ];
    for bad in malformed {
        assert!(parse_json(bad).is_err(), "expected JSON error for {bad:?}");
    }

    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(parse_json(&deep).is_err());
}

#[test]
fn test_rng_and_wallet_atomic_persistence_and_tamper_guards() {
    let mut buf1 = [0u8; 32];
    let mut buf2 = [0u8; 32];
    fill_random_bytes(&mut buf1).unwrap();
    fill_random_bytes(&mut buf2).unwrap();
    assert_ne!(buf1, [0u8; 32]);
    assert_ne!(buf1, buf2);

    let k1 = generate_secp256k1_private_key().unwrap();
    let k2 = generate_secp256k1_private_key().unwrap();
    assert_ne!(k1, k2);

    // Deterministic rejection sampling test
    let mut attempt = 0usize;
    let sampled = generate_secp256k1_private_key_with(|out| {
        attempt += 1;
        match attempt {
            1 => out.fill(0x00),
            2 => out.copy_from_slice(&SECP256K1_ORDER_BE),
            3 => {
                out.copy_from_slice(&SECP256K1_ORDER_BE);
                out[31] = 0x42;
            }
            _ => {
                out.fill(0x00);
                out[31] = 0x07;
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempt, 4);
    assert_eq!(sampled[31], 0x07);

    // Bounded retry exhaustion test
    assert!(generate_secp256k1_private_key_with(|out| {
        out.fill(0x00);
        Ok(())
    })
    .is_err());

    // Exact UTC ISO-8601 date tests
    assert_eq!(unix_secs_to_iso8601_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(unix_secs_to_iso8601_utc(951_868_800), "2000-03-01T00:00:00Z");
    assert_eq!(
        unix_secs_to_iso8601_utc(1_709_164_800),
        "2024-02-29T00:00:00Z"
    );
    assert_eq!(
        unix_secs_to_iso8601_utc(1_795_496_084),
        "2026-11-24T04:54:44Z"
    );

    let dir = TempWalletDir::new("btc_m1_wallet_test");
    let wallet_path = dir.path.join("wallet.json");

    let w = Wallet::generate_and_save(&wallet_path).unwrap();
    assert!(w.export_secret(false).is_err());
    let sec = w.export_secret(true).unwrap();

    // Redacted Debug invariant
    let w_dbg = format!("{w:?}");
    let s_dbg = format!("{sec:?}");
    assert!(!w_dbg.contains(&sec.privkey_hex));
    assert!(!w_dbg.contains(&sec.wif));
    assert!(!s_dbg.contains(&sec.privkey_hex));
    assert!(!s_dbg.contains(&sec.wif));

    // Verify loaded wallet matches generated wallet
    let loaded = Wallet::load(&wallet_path).unwrap();
    assert_eq!(loaded.info(), w.info());
    assert_eq!(loaded.export_secret(true).unwrap(), sec);
    assert_eq!(loaded.script_pubkey().unwrap().len(), 22);

    // load_or_create preserves existing wallet
    let loc_existing = Wallet::load_or_create(&wallet_path).unwrap();
    assert_eq!(loc_existing.info(), w.info());

    // load_or_create creates when missing
    let fresh_path = dir.path.join("fresh_wallet.json");
    let loc_new = Wallet::load_or_create(&fresh_path).unwrap();
    assert!(fresh_path.exists());
    assert!(loc_new.address().starts_with("bc1q"));

    // Overwrite atomically and verify zero .tmp files left behind
    loc_new.save_atomic(&wallet_path).unwrap();
    let reloaded = Wallet::load(&wallet_path).unwrap();
    assert_eq!(reloaded.info(), loc_new.info());
    for entry in fs::read_dir(&dir.path).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.ends_with(".tmp"), "leftover tmp file: {name}");
    }

    // Tamper rejection checks
    let orig_json = fs::read_to_string(&wallet_path).unwrap();
    let orig_val = parse_json(&orig_json).unwrap();
    let orig_obj = orig_val.as_object().unwrap();

    let write_tampered = |suffix: &str, mut obj: BTreeMap<String, JsonValue>| {
        let p = dir.path.join(format!("tampered_{suffix}.json"));
        fs::write(&p, to_json_pretty(&JsonValue::Object(std::mem::take(&mut obj)))).unwrap();
        p
    };

    // 1. Mutate address to another valid bc1q
    let mut t1 = orig_obj.clone();
    let alt_addr = if loc_new.address() == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" {
        "bc1qq6hag67dl53wl99vzg42z8eyzfz2xlkvxechjp"
    } else {
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    };
    t1.insert("address".to_string(), JsonValue::from(alt_addr));
    assert!(Wallet::load(&write_tampered("addr", t1)).is_err());

    // 2. Mutate pubkey_hex
    let mut t2 = orig_obj.clone();
    t2.insert(
        "pubkey_hex".to_string(),
        JsonValue::from("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    );
    assert!(Wallet::load(&write_tampered("pub", t2)).is_err());

    // 3. Mutate wif to mismatch privkey_hex
    let mut t3 = orig_obj.clone();
    t3.insert(
        "wif".to_string(),
        JsonValue::from("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4"),
    );
    assert!(Wallet::load(&write_tampered("wif", t3)).is_err());

    // 4. Zero privkey_hex
    let mut t4 = orig_obj.clone();
    t4.insert("privkey_hex".to_string(), JsonValue::from("0".repeat(64)));
    assert!(Wallet::load(&write_tampered("zero", t4)).is_err());

    // 5. Corrupt JSON syntax -> load and load_or_create fail without overwriting
    let corrupt_path = dir.path.join("corrupt.json");
    fs::write(&corrupt_path, "{not json").unwrap();
    assert!(Wallet::load(&corrupt_path).is_err());
    assert!(Wallet::load_or_create(&corrupt_path).is_err());
    assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), "{not json");
}
