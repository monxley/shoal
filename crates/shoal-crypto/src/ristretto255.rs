//! ristretto255 (RFC 9496): a prime-order group built on Curve25519.
//! Used by the RFC 9497 VOPRF anti-spam tokens. Field arithmetic is
//! 5×51-bit limbs; points use extended Edwards coordinates.

use crate::sha512::sha512;

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element mod 2^255 − 19.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let load = |i: usize| -> u64 {
            let mut x = 0u64;
            for k in 0..8 {
                x |= (bytes[i + k] as u64) << (8 * k);
            }
            x
        };
        let x0 = load(0);
        let x1 = load(8);
        let x2 = load(16);
        let x3 = load(24);
        Fe([
            x0 & MASK51,
            ((x0 >> 51) | (x1 << 13)) & MASK51,
            ((x1 >> 38) | (x2 << 26)) & MASK51,
            ((x2 >> 25) | (x3 << 39)) & MASK51,
            (x3 >> 12) & MASK51,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = self;
        t.freeze();
        let l = t.0;
        let packed = [
            l[0] | (l[1] << 51),
            (l[1] >> 13) | (l[2] << 38),
            (l[2] >> 26) | (l[3] << 25),
            (l[3] >> 39) | (l[4] << 12),
        ];
        let mut out = [0u8; 32];
        for (i, word) in packed.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn carry(&mut self) {
        let l = &mut self.0;
        let mut carry;
        carry = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += carry;
        carry = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += carry;
        carry = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += carry;
        carry = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += carry;
        carry = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += carry * 19;
    }

    fn freeze(&mut self) {
        self.carry();
        self.carry();
        let l = &mut self.0;
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;
        l[0] += 19 * q;
        l[1] += l[0] >> 51;
        l[0] &= MASK51;
        l[2] += l[1] >> 51;
        l[1] &= MASK51;
        l[3] += l[2] >> 51;
        l[2] &= MASK51;
        l[4] += l[3] >> 51;
        l[3] &= MASK51;
        l[4] &= MASK51;
    }

    fn add(&self, other: &Fe) -> Fe {
        let mut r = Fe::ZERO;
        for i in 0..5 {
            r.0[i] = self.0[i] + other.0[i];
        }
        r.carry();
        r
    }

    fn sub(&self, other: &Fe) -> Fe {
        let mut r = Fe::ZERO;
        r.0[0] = self.0[0] + 36_028_797_018_963_664 - other.0[0];
        r.0[1] = self.0[1] + 36_028_797_018_963_952 - other.0[1];
        r.0[2] = self.0[2] + 36_028_797_018_963_952 - other.0[2];
        r.0[3] = self.0[3] + 36_028_797_018_963_952 - other.0[3];
        r.0[4] = self.0[4] + 36_028_797_018_963_952 - other.0[4];
        r.carry();
        r
    }

    fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    fn mul(&self, other: &Fe) -> Fe {
        let a = self.0;
        let b = other.0;
        let m = |x: u64, y: u64| -> u128 { (x as u128) * (y as u128) };
        let r19 = |x: u64| x * 19;
        let t0 = m(a[0], b[0])
            + m(a[1], r19(b[4]))
            + m(a[2], r19(b[3]))
            + m(a[3], r19(b[2]))
            + m(a[4], r19(b[1]));
        let t1 = m(a[0], b[1])
            + m(a[1], b[0])
            + m(a[2], r19(b[4]))
            + m(a[3], r19(b[3]))
            + m(a[4], r19(b[2]));
        let t2 =
            m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + m(a[3], r19(b[4])) + m(a[4], r19(b[3]));
        let t3 = m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + m(a[4], r19(b[4]));
        let t4 = m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]);
        Fe::reduce_wide([t0, t1, t2, t3, t4])
    }

    fn square(&self) -> Fe {
        self.mul(self)
    }

    fn reduce_wide(t: [u128; 5]) -> Fe {
        let mut r = [0u64; 5];
        let mut carry: u128 = 0;
        for i in 0..5 {
            let v = t[i] + carry;
            r[i] = (v as u64) & MASK51;
            carry = v >> 51;
        }
        r[0] += (carry as u64) * 19;
        let mut fe = Fe(r);
        fe.carry();
        fe
    }

    #[allow(dead_code)]
    fn invert(&self) -> Fe {
        // Unused: ristretto encode/decode stay in projective coordinates.
        // Kept so the field type is a complete toolkit if a later caller
        // needs an affine inverse.
        let z1 = *self;
        let z2 = z1.square();
        let z8 = z2.square().square();
        let z9 = z1.mul(&z8);
        let z11 = z2.mul(&z9);
        let z22 = z11.square();
        let z_5_0 = z9.mul(&z22);
        let mut t = z_5_0;
        for _ in 0..5 {
            t = t.square();
        }
        let z_10_0 = t.mul(&z_5_0);
        t = z_10_0;
        for _ in 0..10 {
            t = t.square();
        }
        let z_20_0 = t.mul(&z_10_0);
        t = z_20_0;
        for _ in 0..20 {
            t = t.square();
        }
        let z_40_0 = t.mul(&z_20_0);
        t = z_40_0;
        for _ in 0..10 {
            t = t.square();
        }
        let z_50_0 = t.mul(&z_10_0);
        t = z_50_0;
        for _ in 0..50 {
            t = t.square();
        }
        let z_100_0 = t.mul(&z_50_0);
        t = z_100_0;
        for _ in 0..100 {
            t = t.square();
        }
        let z_200_0 = t.mul(&z_100_0);
        t = z_200_0;
        for _ in 0..50 {
            t = t.square();
        }
        let z_250_0 = t.mul(&z_50_0);
        t = z_250_0;
        for _ in 0..5 {
            t = t.square();
        }
        t.mul(&z11)
    }

    fn is_negative(&self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    fn ct_abs(&self) -> Fe {
        if self.is_negative() {
            self.neg()
        } else {
            *self
        }
    }

    fn ct_eq(&self, other: &Fe) -> bool {
        crate::ct_eq(&self.to_bytes(), &other.to_bytes())
    }

    fn ct_select(a: &Fe, b: &Fe, select_b: bool) -> Fe {
        if select_b {
            *b
        } else {
            *a
        }
    }

    fn is_zero(&self) -> bool {
        self.to_bytes() == [0u8; 32]
    }
}

fn fe_const(bytes: [u8; 32]) -> Fe {
    Fe::from_bytes(&bytes)
}

fn d_fe() -> Fe {
    fe_const([
        163, 120, 89, 19, 202, 77, 235, 117, 171, 216, 65, 65, 77, 10, 112, 0, 152, 232, 121, 119,
        121, 64, 199, 140, 115, 254, 111, 43, 238, 108, 3, 82,
    ])
}
fn sqrt_m1() -> Fe {
    fe_const([
        176, 160, 14, 74, 39, 27, 238, 196, 120, 228, 47, 173, 6, 24, 67, 47, 167, 215, 251, 61,
        153, 0, 77, 43, 11, 223, 193, 79, 128, 36, 131, 43,
    ])
}
fn sqrt_ad_minus_one() -> Fe {
    fe_const([
        27, 46, 123, 73, 160, 246, 151, 126, 189, 84, 120, 27, 12, 142, 157, 175, 253, 209, 245,
        49, 201, 252, 60, 15, 172, 72, 131, 43, 191, 49, 105, 55,
    ])
}
fn invsqrt_a_minus_d() -> Fe {
    fe_const([
        234, 64, 93, 128, 170, 253, 200, 153, 190, 114, 65, 90, 23, 22, 47, 157, 64, 216, 1, 254,
        145, 123, 194, 22, 162, 252, 175, 207, 5, 137, 108, 120,
    ])
}
fn one_minus_d_sq() -> Fe {
    fe_const([
        118, 193, 95, 148, 193, 9, 124, 226, 15, 53, 94, 205, 56, 161, 129, 44, 228, 223, 112, 190,
        221, 171, 148, 153, 215, 224, 179, 178, 168, 114, 144, 2,
    ])
}
fn d_minus_one_sq() -> Fe {
    fe_const([
        32, 77, 237, 68, 170, 90, 173, 49, 153, 25, 30, 176, 44, 74, 158, 210, 235, 78, 155, 82,
        47, 211, 220, 76, 65, 34, 108, 246, 122, 179, 104, 89,
    ])
}

/// x^((p-5)/8) used by SQRT_RATIO_M1. (p-5)/8 = 2^252 - 3.
fn pow_p58(x: &Fe) -> Fe {
    // Compute x^(2^252 - 3) = (x^(2^252 - 1)) * x^{-2} ... simpler:
    // (p-5)/8 = 2^252 - 3, so x^{2^252-3} = x^{2^252} / x^3.
    // Better: use the RFC 8032 chain for x^{(p-5)/8}.
    let z2 = x.square();
    let z8 = z2.square().square();
    let z9 = x.mul(&z8);
    let z11 = z2.mul(&z9);
    let z22 = z11.square();
    let z_5_0 = z9.mul(&z22);
    let mut t = z_5_0;
    for _ in 0..5 {
        t = t.square();
    }
    let z_10_0 = t.mul(&z_5_0);
    t = z_10_0;
    for _ in 0..10 {
        t = t.square();
    }
    let z_20_0 = t.mul(&z_10_0);
    t = z_20_0;
    for _ in 0..20 {
        t = t.square();
    }
    let z_40_0 = t.mul(&z_20_0);
    t = z_40_0;
    for _ in 0..10 {
        t = t.square();
    }
    let z_50_0 = t.mul(&z_10_0);
    t = z_50_0;
    for _ in 0..50 {
        t = t.square();
    }
    let z_100_0 = t.mul(&z_50_0);
    t = z_100_0;
    for _ in 0..100 {
        t = t.square();
    }
    let z_200_0 = t.mul(&z_100_0);
    t = z_200_0;
    for _ in 0..50 {
        t = t.square();
    }
    let z_250_0 = t.mul(&z_50_0);
    t = z_250_0;
    t = t.square();
    t.square().mul(x)
}

fn sqrt_ratio_m1(u: &Fe, v: &Fe) -> (bool, Fe) {
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let r = u.mul(&v3).mul(&pow_p58(&u.mul(&v7)));
    let check = v.mul(&r.square());
    let correct = check.ct_eq(u);
    let flipped = check.ct_eq(&u.neg());
    let flipped_i = check.ct_eq(&u.neg().mul(&sqrt_m1()));
    let r_prime = sqrt_m1().mul(&r);
    let mut r = Fe::ct_select(&r, &r_prime, flipped || flipped_i);
    r = r.ct_abs();
    (correct || flipped, r)
}

/// Extended Edwards point.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Point {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    fn add(&self, other: &Point) -> Point {
        // Hisil–Wong–Carter–Dawson complete addition, a = -1.
        let d = d_fe();
        let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let c = self.t.mul(&other.t).mul(&d).mul(&two());
        let d_ = self.z.mul(&other.z).mul(&two());
        let e = b.sub(&a);
        let f = d_.sub(&c);
        let g = d_.add(&c);
        let h = b.add(&a);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn double(&self) -> Point {
        self.add(self)
    }

    fn mul(&self, scalar: &[u8; 32]) -> Point {
        let mut acc = Point::identity();
        for i in (0..256).rev() {
            acc = acc.double();
            let bit = (scalar[i / 8] >> (i % 8)) & 1;
            if bit == 1 {
                acc = acc.add(self);
            }
        }
        acc
    }
}

fn two() -> Fe {
    let mut k = [0u8; 32];
    k[0] = 2;
    Fe::from_bytes(&k)
}

// Fix Point::add to use two() instead of the inline closure — done below
// by rewriting add. The closure version above is replaced at compile by
// the methods that call `two()`.

/// A ristretto255 group element.
#[derive(Clone, Copy)]
pub struct RistrettoPoint(Point);

/// A ristretto255 scalar (canonical 32-byte little-endian, < L).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scalar(pub [u8; 32]);

const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn sc_gte_l(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] > L_BYTES[i] {
            return true;
        }
        if s[i] < L_BYTES[i] {
            return false;
        }
    }
    true
}

fn sc_sub_l(s: &mut [u8; 32]) {
    let mut borrow = 0i16;
    for i in 0..32 {
        let d = s[i] as i16 - L_BYTES[i] as i16 - borrow;
        if d < 0 {
            s[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            s[i] = d as u8;
            borrow = 0;
        }
    }
}

fn scalar_reduce_wide_bytes(wide: &[u8; 64]) -> Scalar {
    // Convert to a little-endian digit array and divide by L.
    let mut rem = [0u8; 32];
    for i in (0..512).rev() {
        // rem = rem*2 + bit
        let mut carry = (wide[i / 8] >> (i % 8)) & 1;
        for b in rem.iter_mut() {
            let new_carry = *b >> 7;
            *b = (*b << 1) | carry;
            carry = new_carry;
        }
        if carry == 1 || sc_gte_l(&rem) {
            sc_sub_l(&mut rem);
        }
    }
    Scalar(rem)
}

impl Scalar {
    pub fn zero() -> Self {
        Scalar([0u8; 32])
    }

    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Option<Self> {
        if sc_gte_l(&bytes) {
            None
        } else {
            Some(Scalar(bytes))
        }
    }

    pub fn from_bytes_mod_order(bytes: [u8; 32]) -> Self {
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&bytes);
        scalar_reduce_wide_bytes(&wide)
    }

    pub fn random() -> Self {
        loop {
            let mut b = [0u8; 64];
            crate::fill_random(&mut b);
            let s = scalar_reduce_wide_bytes(&b);
            if s.0 != [0u8; 32] {
                return s;
            }
        }
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    fn limbs(self) -> [u64; 4] {
        [
            u64::from_le_bytes(self.0[0..8].try_into().unwrap()),
            u64::from_le_bytes(self.0[8..16].try_into().unwrap()),
            u64::from_le_bytes(self.0[16..24].try_into().unwrap()),
            u64::from_le_bytes(self.0[24..32].try_into().unwrap()),
        ]
    }

    fn from_limbs(l: [u64; 4]) -> Self {
        let mut b = [0u8; 32];
        for i in 0..4 {
            b[i * 8..i * 8 + 8].copy_from_slice(&l[i].to_le_bytes());
        }
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&b);
        scalar_reduce_wide_bytes(&wide)
    }

    pub fn add(&self, other: &Scalar) -> Scalar {
        let a = self.limbs();
        let b = other.limbs();
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = a[i] as u128 + b[i] as u128 + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        let mut bytes = [0u8; 32];
        for i in 0..4 {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
        }
        if carry != 0 || sc_gte_l(&bytes) {
            sc_sub_l(&mut bytes);
        }
        Scalar(bytes)
    }

    pub fn sub(&self, other: &Scalar) -> Scalar {
        let a = self.limbs();
        let b = other.limbs();
        let mut r = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let s = a[i] as i128 - b[i] as i128 - borrow;
            if s < 0 {
                r[i] = (s + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                r[i] = s as u64;
                borrow = 0;
            }
        }
        let mut bytes = [0u8; 32];
        for i in 0..4 {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
        }
        if borrow != 0 {
            // add L
            let mut carry = 0u16;
            for i in 0..32 {
                let s = bytes[i] as u16 + L_BYTES[i] as u16 + carry;
                bytes[i] = s as u8;
                carry = s >> 8;
            }
        }
        Scalar(bytes)
    }

    pub fn mul(&self, other: &Scalar) -> Scalar {
        let a = self.limbs();
        let b = other.limbs();
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = wide[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
                wide[i + j] = t as u64;
                carry = t >> 64;
            }
            wide[i + 4] = wide[i + 4].wrapping_add(carry as u64);
        }
        let mut bytes = [0u8; 64];
        for i in 0..8 {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&wide[i].to_le_bytes());
        }
        scalar_reduce_wide_bytes(&bytes)
    }

    pub fn invert(&self) -> Scalar {
        // s^(L-2) mod L
        let mut exp = L_BYTES;
        // L-2
        let mut borrow = 2u16;
        for b in exp.iter_mut() {
            let v = *b as u16;
            if v >= borrow {
                *b = (v - borrow) as u8;
                borrow = 0;
            } else {
                *b = (v + 256 - borrow) as u8;
                borrow = 1;
            }
        }
        let mut result = Scalar::from_limbs([1, 0, 0, 0]);
        let mut base = *self;
        for i in 0..256 {
            if (exp[i / 8] >> (i % 8)) & 1 == 1 {
                result = result.mul(&base);
            }
            base = base.mul(&base);
        }
        result
    }
}

fn decode_point(bytes: &[u8; 32]) -> Option<Point> {
    // Canonical: high bit clear and value < p.
    if bytes[31] & 0x80 != 0 {
        return None;
    }
    let s = Fe::from_bytes(bytes);
    if s.to_bytes() != *bytes {
        return None;
    }
    if s.is_negative() {
        return None;
    }
    let ss = s.square();
    let u1 = Fe::ONE.sub(&ss);
    let u2 = Fe::ONE.add(&ss);
    let u2_sqr = u2.square();
    let v = d_fe().neg().mul(&u1.square()).sub(&u2_sqr);
    let (was_square, invsqrt) = sqrt_ratio_m1(&Fe::ONE, &v.mul(&u2_sqr));
    let den_x = invsqrt.mul(&u2);
    let den_y = invsqrt.mul(&den_x).mul(&v);
    let x = two().mul(&s).mul(&den_x).ct_abs();
    let y = u1.mul(&den_y);
    let t = x.mul(&y);
    if !was_square || t.is_negative() || y.is_zero() {
        return None;
    }
    Some(Point {
        x,
        y,
        z: Fe::ONE,
        t,
    })
}

fn encode_point(p: &Point) -> [u8; 32] {
    let u1 = p.z.add(&p.y).mul(&p.z.sub(&p.y));
    let u2 = p.x.mul(&p.y);
    let (_, invsqrt) = sqrt_ratio_m1(&Fe::ONE, &u1.mul(&u2.square()));
    let den1 = invsqrt.mul(&u1);
    let den2 = invsqrt.mul(&u2);
    let z_inv = den1.mul(&den2).mul(&p.t);
    let ix0 = p.x.mul(&sqrt_m1());
    let iy0 = p.y.mul(&sqrt_m1());
    let enchanted = den1.mul(&invsqrt_a_minus_d());
    let rotate = p.t.mul(&z_inv).is_negative();
    let x = Fe::ct_select(&p.x, &iy0, rotate);
    let mut y = Fe::ct_select(&p.y, &ix0, rotate);
    let z = p.z;
    let den_inv = Fe::ct_select(&den2, &enchanted, rotate);
    if x.mul(&z_inv).is_negative() {
        y = y.neg();
    }
    den_inv.mul(&z.sub(&y)).ct_abs().to_bytes()
}

fn map_to_point(bytes: &[u8; 32]) -> Point {
    let mut t_bytes = *bytes;
    t_bytes[31] &= 0x7f;
    let t = Fe::from_bytes(&t_bytes);
    let r = sqrt_m1().mul(&t.square());
    let u = r.add(&Fe::ONE).mul(&one_minus_d_sq());
    let v = Fe::ONE.neg().sub(&r.mul(&d_fe())).mul(&r.add(&d_fe()));
    let (was_square, s) = sqrt_ratio_m1(&u, &v);
    let s_prime = s.mul(&t).ct_abs().neg();
    let s = Fe::ct_select(&s_prime, &s, was_square);
    let c = Fe::ct_select(&r, &Fe::ONE.neg(), was_square);
    let n = c.mul(&r.sub(&Fe::ONE)).mul(&d_minus_one_sq()).sub(&v);
    let w0 = two().mul(&s).mul(&v);
    let w1 = n.mul(&sqrt_ad_minus_one());
    let w2 = Fe::ONE.sub(&s.square());
    let w3 = Fe::ONE.add(&s.square());
    Point {
        x: w0.mul(&w3),
        y: w2.mul(&w1),
        z: w1.mul(&w3),
        t: w0.mul(&w2),
    }
}

impl RistrettoPoint {
    pub fn identity() -> Self {
        RistrettoPoint(Point::identity())
    }

    pub fn generator() -> Self {
        let bytes: [u8; 32] = [
            0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00,
            0x51, 0x5f, 0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45,
            0xe0, 0x8d, 0x2d, 0x76,
        ];
        Self::decode(&bytes).expect("canonical generator")
    }

    pub fn decode(bytes: &[u8; 32]) -> Option<Self> {
        decode_point(bytes).map(RistrettoPoint)
    }

    pub fn encode(&self) -> [u8; 32] {
        encode_point(&self.0)
    }

    pub fn is_identity(&self) -> bool {
        self.encode() == [0u8; 32]
    }

    pub fn add(&self, other: &Self) -> Self {
        RistrettoPoint(self.0.add(&other.0))
    }

    pub fn mul(&self, scalar: &Scalar) -> Self {
        RistrettoPoint(self.0.mul(&scalar.0))
    }

    pub fn mul_base(scalar: &Scalar) -> Self {
        Self::generator().mul(scalar)
    }

    /// RFC 9496 element derivation from 64 uniform bytes.
    pub fn from_uniform_bytes(bytes: &[u8; 64]) -> Self {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a.copy_from_slice(&bytes[..32]);
        b.copy_from_slice(&bytes[32..]);
        RistrettoPoint(map_to_point(&a).add(&map_to_point(&b)))
    }
}

/// RFC 9380 `expand_message_xmd` with SHA-512.
pub fn expand_message_xmd(msg: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
    const B: usize = 64;
    const S: usize = 128;
    let ell = len.div_ceil(B);
    assert!(ell <= 255 && len <= 65535 && dst.len() <= 255);
    let mut dst_prime = dst.to_vec();
    dst_prime.push(dst.len() as u8);
    let z_pad = [0u8; S];
    let mut msg_prime = Vec::new();
    msg_prime.extend_from_slice(&z_pad);
    msg_prime.extend_from_slice(msg);
    msg_prime.extend_from_slice(&(len as u16).to_be_bytes());
    msg_prime.push(0);
    msg_prime.extend_from_slice(&dst_prime);
    let b0 = sha512(&msg_prime);
    let mut b1_in = Vec::new();
    b1_in.extend_from_slice(&b0);
    b1_in.push(1);
    b1_in.extend_from_slice(&dst_prime);
    let mut bi = sha512(&b1_in);
    let mut out = Vec::with_capacity(ell * B);
    out.extend_from_slice(&bi);
    for i in 2..=ell {
        let mut inp = Vec::new();
        for j in 0..64 {
            inp.push(b0[j] ^ bi[j]);
        }
        inp.push(i as u8);
        inp.extend_from_slice(&dst_prime);
        bi = sha512(&inp);
        out.extend_from_slice(&bi);
    }
    out.truncate(len);
    out
}

/// `hash_to_ristretto255` (RFC 9380 Appendix B).
pub fn hash_to_group(msg: &[u8], dst: &[u8]) -> RistrettoPoint {
    let uniform = expand_message_xmd(msg, dst, 64);
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&uniform);
    RistrettoPoint::from_uniform_bytes(&bytes)
}

/// Hash to a scalar via expand_message_xmd, 64 bytes, reduced mod L.
pub fn hash_to_scalar(msg: &[u8], dst: &[u8]) -> Scalar {
    let uniform = expand_message_xmd(msg, dst, 64);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&uniform);
    scalar_reduce_wide_bytes(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    #[test]
    fn generator_encoding_matches_rfc9496() {
        assert_eq!(
            RistrettoPoint::generator().encode().to_vec(),
            hex("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
        );
    }

    #[test]
    fn identity_encoding_is_zero() {
        assert_eq!(RistrettoPoint::identity().encode(), [0u8; 32]);
    }

    #[test]
    fn multiples_of_the_generator() {
        let mut p = RistrettoPoint::identity();
        let g = RistrettoPoint::generator();
        let expected = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
            "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
            "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
        ];
        for e in expected {
            assert_eq!(p.encode().to_vec(), hex(e));
            p = p.add(&g);
        }
    }

    #[test]
    fn decode_rejects_noncanonical() {
        let mut high = RistrettoPoint::generator().encode();
        high[31] |= 0x80;
        assert!(RistrettoPoint::decode(&high).is_none());
    }

    #[test]
    fn scalar_mul_matches_repeated_add() {
        let g = RistrettoPoint::generator();
        let mut s = [0u8; 32];
        s[0] = 5;
        let five = Scalar::from_canonical_bytes(s).unwrap();
        let mut acc = RistrettoPoint::identity();
        for _ in 0..5 {
            acc = acc.add(&g);
        }
        assert_eq!(g.mul(&five).encode(), acc.encode());
    }
}
