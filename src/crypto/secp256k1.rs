use crate::math::u256::U256;

/// secp256k1 base field prime `p = 2^256 - 2^32 - 977` (little-endian limbs).
pub const CURVE_P: U256 = U256([
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// secp256k1 group order `n` (little-endian limbs).
pub const CURVE_N: U256 = U256([
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// secp256k1 generator point X coordinate (little-endian limbs).
pub const GX: U256 = U256([
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
]);

/// secp256k1 generator point Y coordinate (little-endian limbs).
pub const GY: U256 = U256([
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
]);

/// Reduction constant `2^256 mod p = 2^32 + 977`.
const P_REDUCE_C: u64 = 0x0000_0001_0000_03D1;

#[inline]
pub fn add_mod_p(a: &U256, b: &U256) -> U256 {
    let (sum, carry) = a.overflowing_add(b);
    let (diff, borrow) = sum.overflowing_sub(&CURVE_P);
    if carry || !borrow {
        diff
    } else {
        sum
    }
}

#[inline]
pub fn sub_mod_p(a: &U256, b: &U256) -> U256 {
    let (diff, borrow) = a.overflowing_sub(b);
    if borrow {
        diff.wrapping_add(&CURVE_P)
    } else {
        diff
    }
}

#[inline]
pub fn mul_mod_p(a: &U256, b: &U256) -> U256 {
    let t = a.mul_wide(b);
    let c = P_REDUCE_C as u128;

    let mut r = [0u128; 5];
    let mut carry = 0u128;
    for (i, r_slot) in r.iter_mut().enumerate().take(4) {
        let sum = (t.0[i] as u128) + (t.0[i + 4] as u128) * c + carry;
        *r_slot = sum & 0xffff_ffff_ffff_ffff;
        carry = sum >> 64;
    }
    r[4] = carry;

    let mut carry2 = r[4] * c;
    let mut z = [0u64; 4];
    for i in 0..4 {
        let sum = r[i] + carry2;
        z[i] = sum as u64;
        carry2 = sum >> 64;
    }

    if carry2 > 0 {
        let mut carry3 = carry2 * c;
        for z_limb in &mut z {
            let sum = (*z_limb as u128) + carry3;
            *z_limb = sum as u64;
            carry3 = sum >> 64;
        }
    }

    let res = U256(z);
    let (diff, borrow) = res.overflowing_sub(&CURVE_P);
    if borrow {
        res
    } else {
        diff
    }
}

#[inline]
pub fn sqr_mod_p(a: &U256) -> U256 {
    mul_mod_p(a, a)
}

#[inline]
fn sqr_n_mod_p(a: &U256, n: usize) -> U256 {
    let mut cur = *a;
    for _ in 0..n {
        cur = sqr_mod_p(&cur);
    }
    cur
}

/// Computes `a^(p - 2) mod p` using a fixed 255-squaring, 15-multiplication addition chain.
pub fn inv_mod_p(a: &U256) -> U256 {
    let x2 = mul_mod_p(&sqr_mod_p(a), a);
    let x3 = mul_mod_p(&sqr_mod_p(&x2), a);
    let x6 = mul_mod_p(&sqr_n_mod_p(&x3, 3), &x3);
    let x9 = mul_mod_p(&sqr_n_mod_p(&x6, 3), &x3);
    let x11 = mul_mod_p(&sqr_n_mod_p(&x9, 2), &x2);
    let x22 = mul_mod_p(&sqr_n_mod_p(&x11, 11), &x11);
    let x44 = mul_mod_p(&sqr_n_mod_p(&x22, 22), &x22);
    let x88 = mul_mod_p(&sqr_n_mod_p(&x44, 44), &x44);
    let x176 = mul_mod_p(&sqr_n_mod_p(&x88, 88), &x88);
    let x220 = mul_mod_p(&sqr_n_mod_p(&x176, 44), &x44);
    let x223 = mul_mod_p(&sqr_n_mod_p(&x220, 3), &x3);

    let t = mul_mod_p(&sqr_n_mod_p(&x223, 23), &x22);
    let t = mul_mod_p(&sqr_n_mod_p(&t, 5), a);
    let t = mul_mod_p(&sqr_n_mod_p(&t, 3), &x2);
    mul_mod_p(&sqr_n_mod_p(&t, 2), a)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JacobianPoint {
    pub x: U256,
    pub y: U256,
    pub z: U256,
}

impl JacobianPoint {
    pub const INFINITY: Self = Self {
        x: U256::ZERO,
        y: U256::ONE,
        z: U256::ZERO,
    };

    pub const GENERATOR: Self = Self {
        x: GX,
        y: GY,
        z: U256::ONE,
    };
}

pub fn point_double(p: &JacobianPoint) -> JacobianPoint {
    if p.z.is_zero() || p.y.is_zero() {
        return JacobianPoint::INFINITY;
    }
    let a = sqr_mod_p(&p.x);
    let b = sqr_mod_p(&p.y);
    let c = sqr_mod_p(&b);
    let x_plus_b = add_mod_p(&p.x, &b);
    let d_half = sub_mod_p(&sqr_mod_p(&x_plus_b), &add_mod_p(&a, &c));
    let d = add_mod_p(&d_half, &d_half);
    let e = add_mod_p(&add_mod_p(&a, &a), &a);
    let f = sqr_mod_p(&e);
    let two_d = add_mod_p(&d, &d);
    let x3 = sub_mod_p(&f, &two_d);
    let two_c = add_mod_p(&c, &c);
    let four_c = add_mod_p(&two_c, &two_c);
    let eight_c = add_mod_p(&four_c, &four_c);
    let y3 = sub_mod_p(&mul_mod_p(&e, &sub_mod_p(&d, &x3)), &eight_c);
    let yz = mul_mod_p(&p.y, &p.z);
    let z3 = add_mod_p(&yz, &yz);
    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

pub fn point_add(p: &JacobianPoint, q: &JacobianPoint) -> JacobianPoint {
    if p.z.is_zero() {
        return *q;
    }
    if q.z.is_zero() {
        return *p;
    }
    let z1z1 = sqr_mod_p(&p.z);
    let z2z2 = sqr_mod_p(&q.z);
    let u1 = mul_mod_p(&p.x, &z2z2);
    let u2 = mul_mod_p(&q.x, &z1z1);
    let s1 = mul_mod_p(&p.y, &mul_mod_p(&q.z, &z2z2));
    let s2 = mul_mod_p(&q.y, &mul_mod_p(&p.z, &z1z1));

    let h = sub_mod_p(&u2, &u1);
    let r = sub_mod_p(&s2, &s1);
    if h.is_zero() {
        if r.is_zero() {
            return point_double(p);
        } else {
            return JacobianPoint::INFINITY;
        }
    }

    let h2 = sqr_mod_p(&h);
    let h3 = mul_mod_p(&h, &h2);
    let v = mul_mod_p(&u1, &h2);
    let two_v = add_mod_p(&v, &v);
    let x3 = sub_mod_p(&sub_mod_p(&sqr_mod_p(&r), &h3), &two_v);
    let y3 = sub_mod_p(&mul_mod_p(&r, &sub_mod_p(&v, &x3)), &mul_mod_p(&s1, &h3));
    let z3 = mul_mod_p(&h, &mul_mod_p(&p.z, &q.z));
    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

#[inline]
fn cswap_u256(a: &mut U256, b: &mut U256, mask: u64) {
    for i in 0..4 {
        let diff = (a.0[i] ^ b.0[i]) & mask;
        a.0[i] ^= diff;
        b.0[i] ^= diff;
    }
}

#[inline]
fn cswap_points(a: &mut JacobianPoint, b: &mut JacobianPoint, swap: bool) {
    let mask = 0u64.wrapping_sub(u64::from(swap));
    cswap_u256(&mut a.x, &mut b.x, mask);
    cswap_u256(&mut a.y, &mut b.y, mask);
    cswap_u256(&mut a.z, &mut b.z, mask);
}

/// Validates that a 32-byte big-endian private key scalar lies in `[1, CURVE_N - 1]`.
#[inline]
pub fn is_valid_scalar(privkey: &[u8; 32]) -> bool {
    let k = U256::from_be_bytes(privkey);
    !k.is_zero() && k < CURVE_N
}

/// Computes `k * G` in Jacobian coordinates using a Montgomery ladder.
pub fn scalar_mult_g(privkey: &[u8; 32]) -> Result<JacobianPoint, String> {
    let k = U256::from_be_bytes(privkey);
    if k.is_zero() || k >= CURVE_N {
        return Err("secp256k1 private key scalar out of range [1, n-1]".to_string());
    }

    let mut r0 = JacobianPoint::INFINITY;
    let mut r1 = JacobianPoint::GENERATOR;

    for bit_idx in (0..256).rev() {
        let bit = k.bit(bit_idx);
        cswap_points(&mut r0, &mut r1, !bit);
        r0 = point_add(&r0, &r1);
        r1 = point_double(&r1);
        cswap_points(&mut r0, &mut r1, !bit);
    }

    Ok(r0)
}

/// Computes the 33-byte compressed SEC1 public key for a valid 32-byte big-endian private key.
pub fn compressed_pubkey(privkey: &[u8; 32]) -> Result<[u8; 33], String> {
    let pt = scalar_mult_g(privkey)?;
    if pt.z.is_zero() {
        return Err("secp256k1 scalar multiplication yielded point at infinity".to_string());
    }
    let z_inv = inv_mod_p(&pt.z);
    let z_inv2 = sqr_mod_p(&z_inv);
    let z_inv3 = mul_mod_p(&z_inv2, &z_inv);
    let x = mul_mod_p(&pt.x, &z_inv2);
    let y = mul_mod_p(&pt.y, &z_inv3);

    let mut out = [0u8; 33];
    out[0] = if (y.0[0] & 1) == 0 { 0x02 } else { 0x03 };
    out[1..33].copy_from_slice(&x.to_be_bytes());
    Ok(out)
}
