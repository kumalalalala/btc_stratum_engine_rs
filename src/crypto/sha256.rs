pub const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

pub const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Precomputed Chunk 1 invariant values for 80-byte Bitcoin block headers.
///
/// Rounds 0, 1, and 2 depend only on `midstate` and header words `W0..W2`, while
/// Round 3 introduces `W3 = nonce_be`. `ce4` and `ca4` fold all constant Round 3
/// terms so the GPU kernel computes `e4 = ce4 + w3` and `a4 = ca4 + w3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk1Invariants {
    pub state_r3: [u32; 8],
    pub ce4: u32,
    pub ca4: u32,
    pub w16: u32,
    pub w17: u32,
    pub w18_const: u32,
    pub w19_const: u32,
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

/// Compresses a single 64-byte block into `state` according to FIPS 180-4 SHA-256.
pub fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().enumerate().take(16) {
        let idx = i * 4;
        *word = u32::from_be_bytes([block[idx], block[idx + 1], block[idx + 2], block[idx + 3]]);
    }
    for i in 16..64 {
        w[i] = small_sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(small_sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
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

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes single-pass FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        sha256_compress(&mut state, block);
    }

    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    if rem.len() >= 56 {
        sha256_compress(&mut state, &pad);
        pad = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &pad);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes double SHA-256 (`SHA256(SHA256(data))`).
#[inline]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// Computes the 8-word SHA-256 midstate after compressing Chunk 0 (`bytes[0..64]`) of an 80-byte header.
#[inline]
pub fn sha256_midstate(chunk0: &[u8; 64]) -> [u32; 8] {
    let mut state = SHA256_IV;
    sha256_compress(&mut state, chunk0);
    state
}

/// Precomputes Chunk 1 invariants (Rounds 0–2, Round 3 constants, and message schedule constants)
/// for an 80-byte Bitcoin block header given `midstate` and big-endian words `w0, w1, w2` (`header[64..76]`).
pub fn precompute_chunk1_invariants(
    midstate: &[u32; 8],
    w0: u32,
    w1: u32,
    w2: u32,
) -> Chunk1Invariants {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *midstate;
    let words = [w0, w1, w2];
    for i in 0..3 {
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(words[i]);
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

    let state_r3 = [a, b, c, d, e, f, g, h];
    let p3 = h
        .wrapping_add(big_sigma1(e))
        .wrapping_add(ch(e, f, g))
        .wrapping_add(SHA256_K[3]);
    let t2_3 = big_sigma0(a).wrapping_add(maj(a, b, c));
    let ce4 = d.wrapping_add(p3);
    let ca4 = p3.wrapping_add(t2_3);

    let w16 = small_sigma0(w1).wrapping_add(w0);
    // sigma1(0x0000_0280) == 0x0110_0000
    let w17 = 0x0110_0000u32
        .wrapping_add(small_sigma0(w2))
        .wrapping_add(w1);
    let w18_const = small_sigma1(w16).wrapping_add(w2);
    // sigma0(0x8000_0000) == 0x1100_2000
    let w19_const = small_sigma1(w17).wrapping_add(0x1100_2000u32);

    Chunk1Invariants {
        state_r3,
        ce4,
        ca4,
        w16,
        w17,
        w18_const,
        w19_const,
    }
}
