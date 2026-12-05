use core::cmp::Ordering;

/// Unsigned 256-bit integer stored in little-endian limb order (`0[0]` = LSB, `0[3]` = MSB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

/// Unsigned 512-bit integer stored in little-endian limb order (`0[0]` = LSB, `0[7]` = MSB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct U512(pub [u64; 8]);

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[inline]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let s = (a as u128) + (b as u128) + (carry as u128);
    (s as u64, (s >> 64) as u64)
}

#[inline]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let d = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (d as u64, if (d >> 64) != 0 { 1 } else { 0 })
}

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    #[inline]
    pub fn from_le_bytes(b: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = i * 8;
            *limb = u64::from_le_bytes([
                b[start],
                b[start + 1],
                b[start + 2],
                b[start + 3],
                b[start + 4],
                b[start + 5],
                b[start + 6],
                b[start + 7],
            ]);
        }
        Self(limbs)
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    #[inline]
    pub fn from_be_bytes(b: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            *limb = u64::from_be_bytes([
                b[start],
                b[start + 1],
                b[start + 2],
                b[start + 3],
                b[start + 4],
                b[start + 5],
                b[start + 6],
                b[start + 7],
            ]);
        }
        Self(limbs)
    }

    #[inline]
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    #[inline]
    pub const fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    pub const fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx >> 6] >> (idx & 63)) & 1) != 0
    }

    #[inline]
    pub const fn bits(&self) -> u32 {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    #[inline]
    pub const fn overflowing_add(&self, rhs: &Self) -> (Self, bool) {
        let (l0, c0) = adc(self.0[0], rhs.0[0], 0);
        let (l1, c1) = adc(self.0[1], rhs.0[1], c0);
        let (l2, c2) = adc(self.0[2], rhs.0[2], c1);
        let (l3, c3) = adc(self.0[3], rhs.0[3], c2);
        (Self([l0, l1, l2, l3]), c3 != 0)
    }

    #[inline]
    pub const fn wrapping_add(&self, rhs: &Self) -> Self {
        self.overflowing_add(rhs).0
    }

    #[inline]
    pub const fn checked_add(&self, rhs: &Self) -> Option<Self> {
        let (res, overflow) = self.overflowing_add(rhs);
        if overflow {
            None
        } else {
            Some(res)
        }
    }

    #[inline]
    pub const fn overflowing_sub(&self, rhs: &Self) -> (Self, bool) {
        let (l0, b0) = sbb(self.0[0], rhs.0[0], 0);
        let (l1, b1) = sbb(self.0[1], rhs.0[1], b0);
        let (l2, b2) = sbb(self.0[2], rhs.0[2], b1);
        let (l3, b3) = sbb(self.0[3], rhs.0[3], b2);
        (Self([l0, l1, l2, l3]), b3 != 0)
    }

    #[inline]
    pub const fn wrapping_sub(&self, rhs: &Self) -> Self {
        self.overflowing_sub(rhs).0
    }

    #[inline]
    pub const fn checked_sub(&self, rhs: &Self) -> Option<Self> {
        let (res, borrow) = self.overflowing_sub(rhs);
        if borrow {
            None
        } else {
            Some(res)
        }
    }

    #[inline]
    pub fn mul_wide(&self, rhs: &Self) -> U512 {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            let a = self.0[i] as u128;
            for j in 0..4 {
                let prod = a * (rhs.0[j] as u128) + (out[i + j] as u128) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 4] = carry as u64;
        }
        U512(out)
    }

    #[inline]
    pub fn wrapping_mul(&self, rhs: &Self) -> Self {
        let wide = self.mul_wide(rhs);
        Self([wide.0[0], wide.0[1], wide.0[2], wide.0[3]])
    }

    #[inline]
    pub fn shl(&self, shift: u32) -> Self {
        if shift == 0 {
            return *self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        if bit_shift == 0 {
            out[word_shift..4].copy_from_slice(&self.0[..(4 - word_shift)]);
        } else {
            let inv = 64 - bit_shift;
            out[word_shift] = self.0[0] << bit_shift;
            for (i, slot) in out.iter_mut().enumerate().skip(word_shift + 1) {
                *slot = (self.0[i - word_shift] << bit_shift)
                    | (self.0[i - word_shift - 1] >> inv);
            }
        }
        Self(out)
    }

    #[inline]
    pub fn shr(&self, shift: u32) -> Self {
        if shift == 0 {
            return *self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let limit = 4 - word_shift;
        if bit_shift == 0 {
            out[..limit].copy_from_slice(&self.0[word_shift..(limit + word_shift)]);
        } else {
            let inv = 64 - bit_shift;
            for (i, slot) in out.iter_mut().enumerate().take(limit - 1) {
                *slot = (self.0[i + word_shift] >> bit_shift)
                    | (self.0[i + word_shift + 1] << inv);
            }
            out[limit - 1] = self.0[3] >> bit_shift;
        }
        Self(out)
    }
}

impl U512 {
    pub const ZERO: Self = Self([0; 8]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline]
    pub fn shl(&self, shift: u32) -> Self {
        if shift == 0 {
            return *self;
        }
        if shift >= 512 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 8];
        if bit_shift == 0 {
            out[word_shift..8].copy_from_slice(&self.0[..(8 - word_shift)]);
        } else {
            let inv = 64 - bit_shift;
            out[word_shift] = self.0[0] << bit_shift;
            for (i, slot) in out.iter_mut().enumerate().skip(word_shift + 1) {
                *slot = (self.0[i - word_shift] << bit_shift)
                    | (self.0[i - word_shift - 1] >> inv);
            }
        }
        Self(out)
    }

    #[inline]
    pub fn shr(&self, shift: u32) -> Self {
        if shift == 0 {
            return *self;
        }
        if shift >= 512 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 8];
        let limit = 8 - word_shift;
        if bit_shift == 0 {
            out[..limit].copy_from_slice(&self.0[word_shift..(limit + word_shift)]);
        } else {
            let inv = 64 - bit_shift;
            for (i, slot) in out.iter_mut().enumerate().take(limit - 1) {
                *slot = (self.0[i + word_shift] >> bit_shift)
                    | (self.0[i + word_shift + 1] << inv);
            }
            out[limit - 1] = self.0[7] >> bit_shift;
        }
        Self(out)
    }
}

/// Converts Bitcoin compact `nBits` (big-endian `u32`) to a 256-bit little-endian target.
pub fn nbits_to_target(nbits_be: u32) -> [u8; 32] {
    let size = nbits_be >> 24;
    let word = nbits_be & 0x007f_ffff;
    let is_negative = (nbits_be & 0x0080_0000) != 0;

    if word == 0 || is_negative {
        return [0u8; 32];
    }
    if size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32) {
        return [0u8; 32];
    }

    if size <= 3 {
        let shifted = word >> (8 * (3 - size));
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&shifted.to_le_bytes());
        out
    } else {
        U256::from_u64(word as u64)
            .shl(8 * (size - 3))
            .to_le_bytes()
    }
}

/// Converts a Stratum pool difficulty (`diff_1 = 0xFFFF * 2^208`) to a 256-bit little-endian target.
pub fn difficulty_to_target_le(difficulty: f64) -> [u8; 32] {
    if !difficulty.is_finite() || difficulty <= 0.0 {
        return [0u8; 32];
    }

    let bits = difficulty.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (mantissa, exp2) = if exp_bits == 0 {
        (frac, -1074i32)
    } else {
        ((1u64 << 52) | frac, exp_bits - 1075)
    };

    let s = 208 - exp2;
    if s < 0 {
        return [0u8; 32];
    }
    if s > 309 {
        return [0xffu8; 32];
    }

    let num = U512::from_u64(0xFFFF).shl(s as u32);
    let mut rem = 0u128;
    let mut q = [0u64; 8];
    let m128 = mantissa as u128;
    for i in (0..8).rev() {
        let cur = (rem << 64) | (num.0[i] as u128);
        q[i] = (cur / m128) as u64;
        rem = cur % m128;
    }

    if (q[4] | q[5] | q[6] | q[7]) != 0 {
        return [0xffu8; 32];
    }
    U256([q[0], q[1], q[2], q[3]]).to_le_bytes()
}

/// Returns `true` iff `hash_le <= target_le` interpreted as unsigned 256-bit little-endian integers.
#[inline]
pub fn hash_le_meets_target(hash_le: &[u8; 32], target_le: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if hash_le[i] < target_le[i] {
            return true;
        }
        if hash_le[i] > target_le[i] {
            return false;
        }
    }
    true
}

/// Converts a 256-bit little-endian hash digest into Bitcoin pool difficulty (`diff_1 / hash`).
pub fn hash_le_to_difficulty(hash_le: &[u8; 32]) -> f64 {
    let h = U256::from_le_bytes(hash_le);
    if h.is_zero() {
        return f64::INFINITY;
    }
    const DIFF1_F64: f64 = 65535.0 * f64::from_bits((1023u64 + 208) << 52);
    let bits = h.bits();
    let shift = bits.saturating_sub(64);
    let top64 = h.shr(shift).0[0] as f64;
    let scale = f64::from_bits((1023u64 + (shift as u64)) << 52);
    DIFF1_F64 / (top64 * scale)
}
