use std::ffi::{CStr, CString};
use std::fmt::Write as _;
use std::sync::OnceLock;

use crate::crypto::sha256::{SHA256_IV, SHA256_K};

pub const SHA256D_KERNEL_NAME: &str = "sha256d_mine";

static PTX_CACHE: OnceLock<CString> = OnceLock::new();

pub fn sha256d_ptx_cstr() -> &'static CStr {
    PTX_CACHE
        .get_or_init(|| CString::new(generate_sha256d_sm86_ptx()).expect("PTX contains no NUL"))
        .as_c_str()
}

pub fn sha256d_ptx_str() -> &'static str {
    sha256d_ptx_cstr()
        .to_str()
        .expect("generated PTX is valid UTF-8")
}

fn emit_small_sigma0(out: &mut String, dst: &str, x: &str) {
    debug_assert_ne!(dst, x);
    let _ = writeln!(out, "    shf.r.wrap.b32 %t3, {x}, {x}, 7;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t4, {x}, {x}, 18;");
    let _ = writeln!(out, "    shr.u32        {dst}, {x}, 3;");
    let _ = writeln!(out, "    lop3.b32       {dst}, %t3, %t4, {dst}, 0x96;");
}

fn emit_small_sigma1(out: &mut String, dst: &str, x: &str) {
    debug_assert_ne!(dst, x);
    let _ = writeln!(out, "    shf.r.wrap.b32 %t3, {x}, {x}, 17;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t4, {x}, {x}, 19;");
    let _ = writeln!(out, "    shr.u32        {dst}, {x}, 10;");
    let _ = writeln!(out, "    lop3.b32       {dst}, %t3, %t4, {dst}, 0x96;");
}

fn emit_t1(out: &mut String, s: &[&str; 8], k_const: u32, w_reg: Option<&str>) {
    let e = s[4];
    let f = s[5];
    let g = s[6];
    let h = s[7];
    // big_sigma1(e) -> %t1 (temps %t2, %t3)
    let _ = writeln!(out, "    shf.r.wrap.b32 %t2, {e}, {e}, 6;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t3, {e}, {e}, 11;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t1, {e}, {e}, 25;");
    let _ = writeln!(out, "    lop3.b32       %t1, %t2, %t3, %t1, 0x96;");
    // ch(e, f, g) -> %t2
    let _ = writeln!(out, "    lop3.b32       %t2, {e}, {f}, {g}, 0xCA;");
    let _ = writeln!(out, "    add.u32        %t1, %t1, %t2;");
    let _ = writeln!(out, "    add.u32        %t1, %t1, {h};");
    let _ = writeln!(out, "    add.u32        %t1, %t1, 0x{k_const:08x};");
    if let Some(w) = w_reg {
        let _ = writeln!(out, "    add.u32        %t1, %t1, {w};");
    }
}

fn emit_t2_and_rotate(out: &mut String, s: &mut [&str; 8]) {
    let a = s[0];
    let b = s[1];
    let c = s[2];
    let h = s[7];
    // big_sigma0(a) -> %t2 (temps %t3, %t4)
    let _ = writeln!(out, "    shf.r.wrap.b32 %t3, {a}, {a}, 2;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t4, {a}, {a}, 13;");
    let _ = writeln!(out, "    shf.r.wrap.b32 %t2, {a}, {a}, 22;");
    let _ = writeln!(out, "    lop3.b32       %t2, %t3, %t4, %t2, 0x96;");
    // maj(a, b, c) -> %t3
    let _ = writeln!(out, "    lop3.b32       %t3, {a}, {b}, {c}, 0xE8;");
    let _ = writeln!(out, "    add.u32        %t2, %t2, %t3;");
    let _ = writeln!(out, "    add.u32        {h}, %t1, %t2;");
    s.rotate_right(1);
}

fn emit_round(out: &mut String, s: &mut [&str; 8], k_const: u32, w_reg: Option<&str>) {
    emit_t1(out, s, k_const, w_reg);
    let d = s[3];
    let _ = writeln!(out, "    add.u32        {d}, {d}, %t1;");
    emit_t2_and_rotate(out, s);
}

fn emit_expand_std(out: &mut String, t: usize) {
    let dst = format!("%w{}", t & 15);
    let m2 = format!("%w{}", (t - 2) & 15);
    let m7 = format!("%w{}", (t - 7) & 15);
    let m15 = format!("%w{}", (t - 15) & 15);
    emit_small_sigma1(out, "%t1", &m2);
    emit_small_sigma0(out, "%t2", &m15);
    let _ = writeln!(out, "    add.u32        {dst}, {dst}, %t1;");
    let _ = writeln!(out, "    add.u32        {dst}, {dst}, {m7};");
    let _ = writeln!(out, "    add.u32        {dst}, {dst}, %t2;");
}

pub fn generate_sha256d_sm86_ptx() -> String {
    let mut out = String::with_capacity(64 * 1024);

    out.push_str(
        "\
.version 7.8
.target sm_86
.address_size 64

.visible .entry sha256d_mine(
    .param .u32 p_ce4,
    .param .u32 p_ca4,
    .param .u32 p_a3,
    .param .u32 p_b3,
    .param .u32 p_c3,
    .param .u32 p_e3,
    .param .u32 p_f3,
    .param .u32 p_g3,
    .param .u32 p_w16,
    .param .u32 p_w17,
    .param .u32 p_w18c,
    .param .u32 p_w19c,
    .param .u32 p_mid0,
    .param .u32 p_mid1,
    .param .u32 p_mid2,
    .param .u32 p_mid3,
    .param .u32 p_mid4,
    .param .u32 p_mid5,
    .param .u32 p_mid6,
    .param .u32 p_mid7,
    .param .u32 p_tgt0,
    .param .u32 p_tgt1,
    .param .u32 p_tgt2,
    .param .u32 p_tgt3,
    .param .u32 p_tgt4,
    .param .u32 p_tgt5,
    .param .u32 p_tgt6,
    .param .u32 p_tgt7,
    .param .u32 p_base_nonce,
    .param .u32 p_count,
    .param .u64 p_hits_out,
    .param .u64 p_hit_count,
    .param .u32 p_max_hits
)
{
    .reg .u32 %r_a, %r_b, %r_c, %r_d, %r_e, %r_f, %r_g, %r_h;
    .reg .u32 %w<16>;
    .reg .u32 %t<5>;
    .reg .u32 %nonce, %gid, %cnt;
    .reg .u64 %ptr, %off;
    .reg .pred %p_exit, %p_gen, %p_hit, %p_miss, %p_store;

    mov.u32 %t1, %ctaid.x;
    mov.u32 %t2, %ntid.x;
    mov.u32 %t3, %tid.x;
    mad.lo.u32 %gid, %t1, %t2, %t3;
    ld.param.u32 %cnt, [p_count];
    setp.ge.u32 %p_exit, %gid, %cnt;
    @%p_exit ret;

    ld.param.u32 %t1, [p_base_nonce];
    add.u32 %nonce, %t1, %gid;
    prmt.b32 %w3, %nonce, 0, 0x0123;

    ld.param.u32 %t1, [p_ca4];
    ld.param.u32 %t2, [p_ce4];
    add.u32 %r_a, %t1, %w3;
    add.u32 %r_e, %t2, %w3;
    ld.param.u32 %r_b, [p_a3];
    ld.param.u32 %r_c, [p_b3];
    ld.param.u32 %r_d, [p_c3];
    ld.param.u32 %r_f, [p_e3];
    ld.param.u32 %r_g, [p_f3];
    ld.param.u32 %r_h, [p_g3];

",
    );

    let mut s = [
        "%r_a", "%r_b", "%r_c", "%r_d", "%r_e", "%r_f", "%r_g", "%r_h",
    ];

    // Pass 1 Rounds 4..15 (constant-folded W4=0x80000000, W5..14=0, W15=0x00000280)
    emit_round(&mut out, &mut s, SHA256_K[4].wrapping_add(0x8000_0000), None);
    for &k in &SHA256_K[5..15] {
        emit_round(&mut out, &mut s, k, None);
    }
    emit_round(&mut out, &mut s, SHA256_K[15].wrapping_add(0x0000_0280), None);

    // Pass 1 Rounds 16..31 (folded message schedule)
    out.push_str("    ld.param.u32   %w0, [p_w16];\n");
    emit_round(&mut out, &mut s, SHA256_K[16], Some("%w0"));

    out.push_str("    ld.param.u32   %w1, [p_w17];\n");
    emit_round(&mut out, &mut s, SHA256_K[17], Some("%w1"));

    emit_small_sigma0(&mut out, "%t1", "%w3");
    out.push_str("    ld.param.u32   %t2, [p_w18c];\n");
    out.push_str("    add.u32        %w2, %t1, %t2;\n");
    emit_round(&mut out, &mut s, SHA256_K[18], Some("%w2"));

    out.push_str("    ld.param.u32   %t1, [p_w19c];\n");
    out.push_str("    add.u32        %w3, %w3, %t1;\n");
    emit_round(&mut out, &mut s, SHA256_K[19], Some("%w3"));

    emit_small_sigma1(&mut out, "%w4", "%w2");
    out.push_str("    add.u32        %w4, %w4, 0x80000000;\n");
    emit_round(&mut out, &mut s, SHA256_K[20], Some("%w4"));

    emit_small_sigma1(&mut out, "%w5", "%w3");
    emit_round(&mut out, &mut s, SHA256_K[21], Some("%w5"));

    emit_small_sigma1(&mut out, "%w6", "%w4");
    out.push_str("    add.u32        %w6, %w6, 0x00000280;\n");
    emit_round(&mut out, &mut s, SHA256_K[22], Some("%w6"));

    for (t, &k) in SHA256_K.iter().enumerate().take(30).skip(23) {
        let dst = format!("%w{}", t & 15);
        let m2 = format!("%w{}", (t - 2) & 15);
        let m7 = format!("%w{}", (t - 7) & 15);
        emit_small_sigma1(&mut out, &dst, &m2);
        let _ = writeln!(out, "    add.u32        {dst}, {dst}, {m7};");
        emit_round(&mut out, &mut s, k, Some(&dst));
    }

    // t = 30: small_sigma0(0x0000_0280) == 0x00a0_0055
    emit_small_sigma1(&mut out, "%w14", "%w12");
    out.push_str("    add.u32        %w14, %w14, %w7;\n");
    out.push_str("    add.u32        %w14, %w14, 0x00a00055;\n");
    emit_round(&mut out, &mut s, SHA256_K[30], Some("%w14"));

    // t = 31: W_31 = sigma1(W_29) + W_24 + sigma0(W_16) + 0x0000_0280
    emit_small_sigma1(&mut out, "%w15", "%w13");
    out.push_str("    add.u32        %w15, %w15, %w8;\n");
    emit_small_sigma0(&mut out, "%t1", "%w0");
    out.push_str("    add.u32        %w15, %w15, %t1;\n");
    out.push_str("    add.u32        %w15, %w15, 0x00000280;\n");
    emit_round(&mut out, &mut s, SHA256_K[31], Some("%w15"));

    // Pass 1 Rounds 32..63
    for (t, &k) in SHA256_K.iter().enumerate().skip(32) {
        emit_expand_std(&mut out, t);
        let w = format!("%w{}", t & 15);
        emit_round(&mut out, &mut s, k, Some(&w));
    }

    // Pass 1 -> Pass 2 state feed-forward into %w0..%w7
    for (i, reg) in s.iter().enumerate() {
        let _ = writeln!(out, "    ld.param.u32   %t1, [p_mid{i}];");
        let _ = writeln!(out, "    add.u32        %w{i}, %t1, {reg};");
    }

    // Initialize Pass 2 state to SHA256_IV[0..7]
    s = [
        "%r_a", "%r_b", "%r_c", "%r_d", "%r_e", "%r_f", "%r_g", "%r_h",
    ];
    for (reg, &iv) in s.iter().zip(SHA256_IV.iter()) {
        let _ = writeln!(out, "    mov.u32        {reg}, 0x{iv:08x};");
    }

    // Pass 2 Rounds 0..7
    for (t, &k) in SHA256_K.iter().enumerate().take(8) {
        let w = format!("%w{t}");
        emit_round(&mut out, &mut s, k, Some(&w));
    }

    // Pass 2 Rounds 8..15 (W8=0x80000000, W9..14=0, W15=0x00000100)
    emit_round(&mut out, &mut s, SHA256_K[8].wrapping_add(0x8000_0000), None);
    for &k in &SHA256_K[9..15] {
        emit_round(&mut out, &mut s, k, None);
    }
    emit_round(&mut out, &mut s, SHA256_K[15].wrapping_add(0x0000_0100), None);

    // Pass 2 Rounds 16..31 (folded message schedule)
    emit_small_sigma0(&mut out, "%t1", "%w1");
    out.push_str("    add.u32        %w0, %w0, %t1;\n");
    emit_round(&mut out, &mut s, SHA256_K[16], Some("%w0"));

    // t = 17: small_sigma1(0x0000_0100) == 0x00a0_0000
    emit_small_sigma0(&mut out, "%t1", "%w2");
    out.push_str("    add.u32        %w1, %w1, %t1;\n");
    out.push_str("    add.u32        %w1, %w1, 0x00a00000;\n");
    emit_round(&mut out, &mut s, SHA256_K[17], Some("%w1"));

    for (t, &k) in SHA256_K.iter().enumerate().take(22).skip(18) {
        let dst = format!("%w{}", t - 16);
        let m15 = format!("%w{}", t - 15);
        let m2 = format!("%w{}", t - 18);
        emit_small_sigma0(&mut out, "%t1", &m15);
        emit_small_sigma1(&mut out, "%t2", &m2);
        let _ = writeln!(out, "    add.u32        {dst}, {dst}, %t1;");
        let _ = writeln!(out, "    add.u32        {dst}, {dst}, %t2;");
        emit_round(&mut out, &mut s, k, Some(&dst));
    }

    // t = 22: W_22 = W_6 + sigma0(W_7) + sigma1(W_20=%w4) + W_15(0x0000_0100)
    emit_small_sigma0(&mut out, "%t1", "%w7");
    emit_small_sigma1(&mut out, "%t2", "%w4");
    out.push_str("    add.u32        %w6, %w6, %t1;\n");
    out.push_str("    add.u32        %w6, %w6, %t2;\n");
    out.push_str("    add.u32        %w6, %w6, 0x00000100;\n");
    emit_round(&mut out, &mut s, SHA256_K[22], Some("%w6"));

    // t = 23: W_23 = W_7 + W_16(%w0) + sigma1(W_21=%w5) + sigma0(0x8000_0000)=0x1100_2000
    emit_small_sigma1(&mut out, "%t1", "%w5");
    out.push_str("    add.u32        %w7, %w7, %w0;\n");
    out.push_str("    add.u32        %w7, %w7, %t1;\n");
    out.push_str("    add.u32        %w7, %w7, 0x11002000;\n");
    emit_round(&mut out, &mut s, SHA256_K[23], Some("%w7"));

    // t = 24: W_24 = W_17(%w1) + sigma1(W_22=%w6) + 0x8000_0000
    emit_small_sigma1(&mut out, "%w8", "%w6");
    out.push_str("    add.u32        %w8, %w8, %w1;\n");
    out.push_str("    add.u32        %w8, %w8, 0x80000000;\n");
    emit_round(&mut out, &mut s, SHA256_K[24], Some("%w8"));

    // t = 25..29
    for (t, &k) in SHA256_K.iter().enumerate().take(30).skip(25) {
        let dst = format!("%w{}", t & 15);
        let m2 = format!("%w{}", (t - 2) & 15);
        let m7 = format!("%w{}", (t - 7) & 15);
        emit_small_sigma1(&mut out, &dst, &m2);
        let _ = writeln!(out, "    add.u32        {dst}, {dst}, {m7};");
        emit_round(&mut out, &mut s, k, Some(&dst));
    }

    // t = 30: W_30 = W_23(%w7) + sigma1(W_28=%w12) + sigma0(0x0000_0100)=0x0040_0022
    emit_small_sigma1(&mut out, "%w14", "%w12");
    out.push_str("    add.u32        %w14, %w14, %w7;\n");
    out.push_str("    add.u32        %w14, %w14, 0x00400022;\n");
    emit_round(&mut out, &mut s, SHA256_K[30], Some("%w14"));

    // t = 31: W_31 = W_24(%w8) + sigma1(W_29=%w13) + sigma0(W_16=%w0) + 0x0000_0100
    emit_small_sigma1(&mut out, "%w15", "%w13");
    out.push_str("    add.u32        %w15, %w15, %w8;\n");
    emit_small_sigma0(&mut out, "%t1", "%w0");
    out.push_str("    add.u32        %w15, %w15, %t1;\n");
    out.push_str("    add.u32        %w15, %w15, 0x00000100;\n");
    emit_round(&mut out, &mut s, SHA256_K[31], Some("%w15"));

    // Pass 2 Rounds 32..59
    for (t, &k) in SHA256_K.iter().enumerate().take(60).skip(32) {
        emit_expand_std(&mut out, t);
        let w = format!("%w{}", t & 15);
        emit_round(&mut out, &mut s, k, Some(&w));
    }

    // Pass 2 Round 60 + Early Exit (e61 == 0xa41f32e7 for target_words_le[7] == 0, or general d < 1 check)
    emit_expand_std(&mut out, 60);
    emit_t1(&mut out, &s, SHA256_K[60], Some("%w12"));
    let d60 = s[3];
    let _ = writeln!(out, "    add.u32        {d60}, {d60}, %t1;");
    let _ = writeln!(out, "    ld.param.u32   %t4, [p_tgt7];");
    let _ = writeln!(out, "    setp.ne.u32    %p_gen, %t4, 0;");
    let _ = writeln!(out, "    @%p_gen bra    CHECK_R60_GENERAL;");
    let _ = writeln!(out, "    setp.ne.u32    %p_miss, {d60}, 0xa41f32e7;");
    let _ = writeln!(out, "    @%p_miss ret;");
    let _ = writeln!(out, "    bra            R60_FINISH;");
    let _ = writeln!(out, "CHECK_R60_GENERAL:");
    let _ = writeln!(out, "    add.u32        %t2, {d60}, 0x5be0cd19;");
    let _ = writeln!(out, "    prmt.b32       %t2, %t2, 0, 0x0123;");
    let _ = writeln!(out, "    setp.gt.u32    %p_miss, %t2, %t4;");
    let _ = writeln!(out, "    @%p_miss ret;");
    let _ = writeln!(out, "R60_FINISH:");
    emit_t2_and_rotate(&mut out, &mut s);

    // Pass 2 Rounds 61..63
    for (t, &k) in SHA256_K.iter().enumerate().skip(61) {
        emit_expand_std(&mut out, t);
        let w = format!("%w{}", t & 15);
        emit_round(&mut out, &mut s, k, Some(&w));
    }

    // Finalize digest in-place as little-endian 32-bit words matching target_words_le[0..7]
    for (reg, &iv) in s.iter().zip(SHA256_IV.iter()) {
        let _ = writeln!(out, "    add.u32        {reg}, {reg}, 0x{iv:08x};");
        let _ = writeln!(out, "    prmt.b32       {reg}, {reg}, 0, 0x0123;");
    }

    // Full 256-bit MSB-to-LSB comparison: hash_le <= target_le
    for i in (1..=7).rev() {
        let r = s[i];
        let _ = writeln!(out, "    ld.param.u32   %t1, [p_tgt{i}];");
        let _ = writeln!(out, "    setp.lt.u32    %p_hit, {r}, %t1;");
        let _ = writeln!(out, "    @%p_hit bra    RECORD_HIT;");
        let _ = writeln!(out, "    setp.gt.u32    %p_miss, {r}, %t1;");
        let _ = writeln!(out, "    @%p_miss ret;");
    }
    let r0 = s[0];
    let _ = writeln!(out, "    ld.param.u32   %t1, [p_tgt0];");
    let _ = writeln!(out, "    setp.gt.u32    %p_miss, {r0}, %t1;");
    let _ = writeln!(out, "    @%p_miss ret;");

    out.push_str(
        "\
RECORD_HIT:
    ld.param.u64   %ptr, [p_hit_count];
    ld.param.u32   %t2, [p_max_hits];
    atom.global.add.u32 %t1, [%ptr], 1;
    setp.lt.u32    %p_store, %t1, %t2;
    @!%p_store     ret;
    ld.param.u64   %ptr, [p_hits_out];
    mul.wide.u32   %off, %t1, 4;
    add.u64        %ptr, %ptr, %off;
    st.global.u32  [%ptr], %nonce;
    ret;
}
",
    );

    out
}
