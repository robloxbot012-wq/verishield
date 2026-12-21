//! Pure-Rust, zero-dependency, auditable RFC 8032 Ed25519 signing and verification.
//!
//! Operates strictly offline over the twisted Edwards curve
//! `-x^2 + y^2 = 1 + d*x^2*y^2 (mod p)` where:
//! - `p = 2^255 - 19`
//! - `d = -121665 / 121666 (mod p)`
//! - `L = 2^252 + 27742317777372353535851937790883648493`
//!
//! Uses `verishield_core::sha256::Sha512` (FIPS 180-4) and constant-time field
//! and scalar arithmetic with `#![forbid(unsafe_code)]`.

use std::fmt;

use verishield_core::sha256::{constant_time_eq, hex_encode, sha512, Sha512};

use crate::error::EnterpriseError;

/// Length in bytes of an Ed25519 public key.
pub const PUBLIC_KEY_LENGTH: usize = 32;
/// Length in bytes of an Ed25519 secret seed.
pub const SECRET_KEY_LENGTH: usize = 32;
/// Length in bytes of an Ed25519 signature (`R || S`).
pub const SIGNATURE_LENGTH: usize = 64;

/// 51-bit limb mask (`2^51 - 1`).
const MASK51: u64 = (1u64 << 51) - 1;

/// Curve parameter `d = -121665 / 121666 mod p` in radix-`2^51`.
const FE_D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);

/// `2 * d mod p` in radix-`2^51` (used in complete extended Edwards addition).
const FE_2D: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);

/// `sqrt(-1) = 2^((p - 1) / 4) mod p` in radix-`2^51`.
const FE_SQRT_M1: Fe = Fe([
    0x61b274a0ea0b0,
    0x0d5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
]);

/// Base point `B` x-coordinate in radix-`2^51`.
const BASE_X: Fe = Fe([
    0x62d608f25d51a,
    0x412a4b4f6592a,
    0x75b7171a4b31d,
    0x1ff60527118fe,
    0x216936d3cd6e5,
]);

/// Base point `B` y-coordinate (`4/5 mod p`) in radix-`2^51`.
const BASE_Y: Fe = Fe([
    0x6666666666658,
    0x4cccccccccccc,
    0x1999999999999,
    0x3333333333333,
    0x6666666666666,
]);

/// Base point `B` auxiliary coordinate `T = B_x * B_y mod p` in radix-`2^51`.
const BASE_T: Fe = Fe([
    0x68ab3a5b7dda3,
    0x00eea2a5eadbb,
    0x2af8df483c27e,
    0x332b375274732,
    0x67875f0fd78b7,
]);

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in four
/// little-endian 64-bit limbs.
const ORDER_L: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// An RFC 8032 Ed25519 compressed 32-byte public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_LENGTH]);

impl PublicKey {
    /// Constructs a [`PublicKey`] from raw 32 bytes, validating that it encodes
    /// a canonical, non-small-order curve point.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnterpriseError> {
        let arr: [u8; PUBLIC_KEY_LENGTH] = bytes
            .try_into()
            .map_err(|_| EnterpriseError::InvalidKeyLength)?;
        let point = ExtendedPoint::decompress(&arr)?;
        if point.is_small_order() {
            return Err(EnterpriseError::InvalidPointEncoding);
        }
        Ok(Self(arr))
    }

    /// Constructs a [`PublicKey`] directly from a 32-byte array, validating the point.
    pub fn from_array(bytes: [u8; PUBLIC_KEY_LENGTH]) -> Result<Self, EnterpriseError> {
        Self::from_bytes(&bytes)
    }

    /// Returns the compressed 32-byte representation of this public key.
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// Copies out the compressed 32-byte representation of this public key.
    pub const fn to_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.0
    }

    /// Verifies an Ed25519 signature over `message` under this public key.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), EnterpriseError> {
        verify(self, message, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex_encode(&self.0))
    }
}

/// An RFC 8032 Ed25519 64-byte signature (`R || S`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LENGTH]);

impl Signature {
    /// Parses a [`Signature`] from a 64-byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnterpriseError> {
        let arr: [u8; SIGNATURE_LENGTH] = bytes
            .try_into()
            .map_err(|_| EnterpriseError::InvalidSignatureLength)?;
        Ok(Self(arr))
    }

    /// Constructs a [`Signature`] from a 64-byte array.
    pub const fn from_array(bytes: [u8; SIGNATURE_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 64-byte signature slice.
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LENGTH] {
        &self.0
    }

    /// Copies out the 64-byte signature array.
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LENGTH] {
        self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", hex_encode(&self.0))
    }
}

/// An RFC 8032 Ed25519 signing keypair derived deterministically from a 32-byte seed.
#[derive(Clone)]
pub struct Keypair {
    seed: [u8; SECRET_KEY_LENGTH],
    clamped_scalar: [u8; 32],
    prefix: [u8; 32],
    public: PublicKey,
}

impl Keypair {
    /// Derives an Ed25519 [`Keypair`] from a 32-byte secret seed per RFC 8032 §5.1.5.
    pub fn from_seed(seed: [u8; SECRET_KEY_LENGTH]) -> Self {
        let digest = sha512(&seed);
        let mut clamped = [0u8; 32];
        clamped.copy_from_slice(&digest[..32]);
        clamped[0] &= 248;
        clamped[31] &= 63;
        clamped[31] |= 64;

        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&digest[32..64]);

        let pub_point = ExtendedPoint::basepoint().scalar_mul_ct(&clamped);
        let pub_bytes = pub_point.compress();

        Self {
            seed,
            clamped_scalar: clamped,
            prefix,
            public: PublicKey(pub_bytes),
        }
    }

    /// Parses a 32-byte secret seed slice into a [`Keypair`].
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, EnterpriseError> {
        let seed: [u8; SECRET_KEY_LENGTH] = bytes
            .try_into()
            .map_err(|_| EnterpriseError::InvalidKeyLength)?;
        Ok(Self::from_seed(seed))
    }

    /// Returns the 32-byte secret seed.
    pub const fn seed(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.seed
    }

    /// Returns the derived [`PublicKey`].
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Produces a deterministic RFC 8032 Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Signature {
        sign(self, message)
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public)
            .field("seed", &"<redacted>")
            .finish()
    }
}

/// Signs `message` deterministically using RFC 8032 §5.1.6 (PureEd25519).
pub fn sign(keypair: &Keypair, message: &[u8]) -> Signature {
    // 1. r = SHA-512(prefix || M) mod L
    let mut r_hasher = Sha512::new();
    r_hasher.update(&keypair.prefix);
    r_hasher.update(message);
    let r = Scalar::from_bytes_mod_order_wide(&r_hasher.finalize());

    // 2. R = [r]B
    let r_point = ExtendedPoint::basepoint().scalar_mul_ct(&r.to_bytes());
    let r_bytes = r_point.compress();

    // 3. k = SHA-512(R || A || M) mod L
    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(keypair.public.as_bytes());
    k_hasher.update(message);
    let k = Scalar::from_bytes_mod_order_wide(&k_hasher.finalize());

    // 4. S = (r + k * s) mod L
    let a = Scalar::from_bytes_mod_order(&keypair.clamped_scalar);
    let s = Scalar::mul_add_mod_order(&k, &a, &r);
    let s_bytes = s.to_bytes();

    let mut sig = [0u8; SIGNATURE_LENGTH];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    Signature(sig)
}

/// Verifies an RFC 8032 §5.1.7 Ed25519 signature over `message`.
///
/// Enforces:
/// - Strict canonical public key point encoding (`y < p`, non-small-order `A`)
/// - Strict canonical `R` point encoding (`y < p`, on curve)
/// - Strict canonical scalar `0 <= S < L` (prevents signature malleability)
/// - Cofactored verification equation `[8][S]B == [8]R + [8][k]A`
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), EnterpriseError> {
    verify_raw(public_key.as_bytes(), message, signature.as_bytes())
}

/// Verifies raw 32-byte public key and 64-byte signature arrays against `message`.
pub fn verify_raw(
    pubkey_bytes: &[u8; PUBLIC_KEY_LENGTH],
    message: &[u8],
    sig_bytes: &[u8; SIGNATURE_LENGTH],
) -> Result<(), EnterpriseError> {
    let a_point = ExtendedPoint::decompress(pubkey_bytes)?;
    if a_point.is_small_order() {
        return Err(EnterpriseError::InvalidPointEncoding);
    }

    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig_bytes[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig_bytes[32..64]);

    let r_point = ExtendedPoint::decompress(&r_bytes)?;
    let s_scalar = Scalar::from_canonical_bytes(&s_bytes).ok_or(EnterpriseError::InvalidScalar)?;

    // k = SHA-512(R || A || M) mod L
    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(pubkey_bytes);
    k_hasher.update(message);
    let k_scalar = Scalar::from_bytes_mod_order_wide(&k_hasher.finalize());

    // Check [8]([S]B - R - [k]A) == O  <=>  [8S]B == [8]R + [8k]A
    let sb = ExtendedPoint::basepoint().scalar_mul_ct(&s_scalar.to_bytes());
    let ka = a_point.scalar_mul_ct(&k_scalar.to_bytes());
    let rhs = r_point.add(&ka);
    let diff = sb.add(&rhs.negate());
    let cofactored = diff.mul_by_cofactor();

    if cofactored.is_identity() {
        Ok(())
    } else {
        Err(EnterpriseError::SignatureVerificationFailed)
    }
}

// ============================================================================
// Field Arithmetic mod p = 2^255 - 19 (5 x 51-bit limbs, invariant: limbs < 2^51)
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// Unpacks a 255-bit little-endian canonical integer (`< p`) into a field element.
    /// Returns `Err(InvalidPointEncoding)` if the cleared 255-bit integer is `>= p`.
    fn from_canonical_bytes_masked(bytes: &[u8; 32]) -> Result<Self, EnterpriseError> {
        // Reject non-canonical encodings y >= 2^255 - 19.
        let top_is_all_ones = (bytes[31] & 0x7F) == 0x7F;
        let mid_all_ones = bytes[1..31].iter().all(|&b| b == 0xFF);
        if top_is_all_ones && mid_all_ones && bytes[0] >= 0xED {
            return Err(EnterpriseError::InvalidPointEncoding);
        }

        let w0 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1 = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let w2 = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let w3 = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]) & 0x7FFF_FFFF_FFFF_FFFF;

        let h0 = w0 & MASK51;
        let h1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
        let h2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
        let h3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
        let h4 = (w3 >> 12) & MASK51;

        Ok(Fe([h0, h1, h2, h3, h4]))
    }

    /// Reduces limbs in-place so all limbs are strictly `< 2^51`.
    #[inline]
    fn reduce(mut h: [u64; 5]) -> Self {
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        Fe(h)
    }

    /// Constant-time canonical serialization to 32 little-endian bytes in `[0, p - 1]`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0).0;

        // q = 1 iff value >= 2^255 - 19, else 0.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2p so each limb subtraction stays strictly non-negative.
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PI: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce([
            self.0[0] + TWO_P0 - rhs.0[0],
            self.0[1] + TWO_PI - rhs.0[1],
            self.0[2] + TWO_PI - rhs.0[2],
            self.0[3] + TWO_PI - rhs.0[3],
            self.0[4] + TWO_PI - rhs.0[4],
        ])
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let a = [
            u128::from(self.0[0]),
            u128::from(self.0[1]),
            u128::from(self.0[2]),
            u128::from(self.0[3]),
            u128::from(self.0[4]),
        ];
        let b = [
            u128::from(rhs.0[0]),
            u128::from(rhs.0[1]),
            u128::from(rhs.0[2]),
            u128::from(rhs.0[3]),
            u128::from(rhs.0[4]),
        ];

        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let mut t0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let mut t1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let mut t2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let mut t3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let mut t4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

        let mask = u128::from(MASK51);
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;

        Self::reduce([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    fn pow2k(mut self, k: usize) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Computes `(self^(2^250 - 1), self^11)` via an optimal addition chain.
    fn pow250_and_11(self) -> (Self, Self) {
        let t0 = self.square(); // 2
        let t1 = t0.pow2k(2); // 8
        let t2 = self.mul(t1); // 9
        let z11 = t0.mul(t2); // 11
        let t1 = z11.square(); // 22
        let z_2_5_m1 = t2.mul(t1); // 2^5 - 1
        let z_2_10_m1 = z_2_5_m1.pow2k(5).mul(z_2_5_m1); // 2^10 - 1
        let z_2_20_m1 = z_2_10_m1.pow2k(10).mul(z_2_10_m1); // 2^20 - 1
        let z_2_40_m1 = z_2_20_m1.pow2k(20).mul(z_2_20_m1); // 2^40 - 1
        let z_2_50_m1 = z_2_40_m1.pow2k(10).mul(z_2_10_m1); // 2^50 - 1
        let z_2_100_m1 = z_2_50_m1.pow2k(50).mul(z_2_50_m1); // 2^100 - 1
        let z_2_200_m1 = z_2_100_m1.pow2k(100).mul(z_2_100_m1); // 2^200 - 1
        let z_2_250_m1 = z_2_200_m1.pow2k(50).mul(z_2_50_m1); // 2^250 - 1
        (z_2_250_m1, z11)
    }

    /// Computes `self^(p - 2) = self^(2^255 - 21) mod p` (multiplicative inverse).
    fn invert(self) -> Self {
        let (z_2_250_m1, z11) = self.pow250_and_11();
        z_2_250_m1.pow2k(5).mul(z11)
    }

    /// Computes `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow22523(self) -> Self {
        let (z_2_250_m1, _) = self.pow250_and_11();
        z_2_250_m1.pow2k(2).mul(self)
    }

    #[inline]
    fn ct_eq(self, other: Self) -> bool {
        constant_time_eq(&self.to_bytes(), &other.to_bytes())
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.ct_eq(Self::ZERO)
    }

    #[inline]
    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    #[inline]
    fn ct_select(a: Self, b: Self, choice: u8) -> Self {
        let mask = 0u64.wrapping_sub(u64::from(choice & 1));
        Fe([
            (a.0[0] & !mask) | (b.0[0] & mask),
            (a.0[1] & !mask) | (b.0[1] & mask),
            (a.0[2] & !mask) | (b.0[2] & mask),
            (a.0[3] & !mask) | (b.0[3] & mask),
            (a.0[4] & !mask) | (b.0[4] & mask),
        ])
    }
}

// ============================================================================
// Extended Twisted Edwards Curve Points (X : Y : Z : T), x = X/Z, y = Y/Z, xy = T/Z
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtendedPoint {
    const fn identity() -> Self {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    const fn basepoint() -> Self {
        Self {
            x: BASE_X,
            y: BASE_Y,
            z: Fe::ONE,
            t: BASE_T,
        }
    }

    /// Complete unified point addition (RFC 8032 §5.1.4).
    fn add(&self, other: &Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(FE_2D).mul(other.t);
        let z_prod = self.z.mul(other.z);
        let d = z_prod.add(z_prod);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Dedicated complete point doubling (RFC 8032 §5.1.4).
    fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c.add(g);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn negate(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    fn mul_by_cofactor(&self) -> Self {
        self.double().double().double()
    }

    fn is_identity(&self) -> bool {
        // (X/Z == 0) && (Y/Z == 1)  <=>  X == 0 && Y == Z
        self.x.is_zero() && self.y.ct_eq(self.z)
    }

    fn is_small_order(&self) -> bool {
        self.mul_by_cofactor().is_identity()
    }

    fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        Self {
            x: Fe::ct_select(a.x, b.x, choice),
            y: Fe::ct_select(a.y, b.y, choice),
            z: Fe::ct_select(a.z, b.z, choice),
            t: Fe::ct_select(a.t, b.t, choice),
        }
    }

    /// Constant-time double-and-always-add scalar multiplication `[s]P`.
    fn scalar_mul_ct(&self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::identity();
        for &byte in scalar_le.iter().rev() {
            for bit_idx in (0..8).rev() {
                acc = acc.double();
                let added = acc.add(self);
                let bit = (byte >> bit_idx) & 1;
                acc = Self::ct_select(&acc, &added, bit);
            }
        }
        acc
    }

    /// Encodes a curve point into 32 compressed bytes per RFC 8032 §5.1.2.
    fn compress(&self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    /// Decodes a 32-byte compressed point strictly per RFC 8032 §5.1.3.
    fn decompress(bytes: &[u8; 32]) -> Result<Self, EnterpriseError> {
        let x_sign = (bytes[31] >> 7) & 1;
        let y = Fe::from_canonical_bytes_masked(bytes)?;

        // u = y^2 - 1, v = d*y^2 + 1
        let y2 = y.square();
        let u = y2.sub(Fe::ONE);
        let v = FE_D.mul(y2).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        // Check v * x^2 == u or v * x^2 == -u
        let vx2 = v.mul(x.square());
        if !vx2.ct_eq(u) {
            if vx2.ct_eq(u.neg()) {
                x = x.mul(FE_SQRT_M1);
            } else {
                return Err(EnterpriseError::InvalidPointEncoding);
            }
        }

        // RFC 8032 §5.1.3: if x == 0 and sign bit is 1, decoding fails.
        if x.is_zero() && x_sign == 1 {
            return Err(EnterpriseError::InvalidPointEncoding);
        }

        if x.is_negative() != x_sign {
            x = x.neg();
        }

        let t = x.mul(y);
        Ok(Self {
            x,
            y,
            z: Fe::ONE,
            t,
        })
    }
}

// ============================================================================
// Scalar Arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scalar([u64; 4]);

impl Scalar {
    /// Parses a strictly canonical 32-byte little-endian scalar (`0 <= S < L`).
    fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = bytes_to_u256(bytes);
        let (_, borrow) = sub_u256(limbs, ORDER_L);
        // borrow == 1 means limbs < L.
        if borrow == 1 {
            Some(Self(limbs))
        } else {
            None
        }
    }

    /// Reduces a 32-byte little-endian integer modulo `L` in constant time.
    fn from_bytes_mod_order(bytes: &[u8; 32]) -> Self {
        let mut wide = [0u64; 8];
        let low = bytes_to_u256(bytes);
        wide[0..4].copy_from_slice(&low);
        Self(reduce_u512_mod_l(&wide))
    }

    /// Reduces a 64-byte little-endian SHA-512 output modulo `L` in constant time.
    fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
        let mut wide = [0u64; 8];
        for (i, slot) in wide.iter_mut().enumerate() {
            let off = i * 8;
            *slot = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
        }
        Self(reduce_u512_mod_l(&wide))
    }

    /// Computes `(a * b + c) mod L` in constant time.
    fn mul_add_mod_order(a: &Self, b: &Self, c: &Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = u128::from(a.0[i]) * u128::from(b.0[j])
                    + u128::from(wide[i + j])
                    + carry;
                wide[i + j] = prod as u64;
                carry = prod >> 64;
            }
            wide[i + 4] = carry as u64;
        }

        // Add c (since a, b, c < L < 2^253, a*b + c < 2^506 + 2^253 << 2^512).
        let mut carry = 0u128;
        for (idx, &c_limb) in c.0.iter().enumerate() {
            let sum = u128::from(wide[idx]) + u128::from(c_limb) + carry;
            wide[idx] = sum as u64;
            carry = sum >> 64;
        }
        for limb in wide.iter_mut().skip(4) {
            let sum = u128::from(*limb) + carry;
            *limb = sum as u64;
            carry = sum >> 64;
        }

        Self(reduce_u512_mod_l(&wide))
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }
}

fn bytes_to_u256(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ]
}

#[inline]
fn sub_u256(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    (out, borrow)
}

/// Constant-time exact reduction of an arbitrary 512-bit unsigned integer mod `L`.
///
/// Since `L < 2^253`, at every shift step `2 * rem + bit < 2 * L < 2^254 < 2^256`,
/// so `rem` never overflows `[u64; 4]`.
fn reduce_u512_mod_l(wide: &[u64; 8]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    for &word in wide.iter().rev() {
        for bit_idx in (0..64).rev() {
            let bit = (word >> bit_idx) & 1;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            rem[0] = (rem[0] << 1) | bit;

            let (diff, borrow) = sub_u256(rem, ORDER_L);
            // If borrow == 0, rem >= L, so select diff; otherwise keep rem.
            let take_diff_mask = 0u64.wrapping_sub(1u64 ^ (borrow & 1));
            for i in 0..4 {
                rem[i] = (rem[i] & !take_diff_mask) | (diff[i] & take_diff_mask);
            }
        }
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::*;
    use verishield_core::sha256::hex_decode;

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        hex_decode(hex)
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    fn decode_hex_64(hex: &str) -> [u8; 64] {
        hex_decode(hex)
            .expect("valid hex")
            .try_into()
            .expect("64 bytes")
    }

    #[test]
    fn field_and_curve_constants_satisfy_identities() {
        // Verify 121666 * d + 121665 == 0 (mod p)
        let c121666 = Fe([121_666, 0, 0, 0, 0]);
        let c121665 = Fe([121_665, 0, 0, 0, 0]);
        assert!(c121666.mul(FE_D).add(c121665).is_zero());

        // Verify I^2 == -1 (mod p)
        assert!(FE_SQRT_M1.square().add(Fe::ONE).is_zero());

        // Verify basepoint lies on -x^2 + y^2 == 1 + d*x^2*y^2
        let x2 = BASE_X.square();
        let y2 = BASE_Y.square();
        let lhs = y2.sub(x2);
        let rhs = Fe::ONE.add(FE_D.mul(x2).mul(y2));
        assert!(lhs.ct_eq(rhs));

        // Verify [L]B == identity
        let l_bytes = Scalar(ORDER_L).to_bytes();
        let lb = ExtendedPoint::basepoint().scalar_mul_ct(&l_bytes);
        assert!(lb.is_identity());

        // Verify double() == add(P, P)
        let b = ExtendedPoint::basepoint();
        assert_eq!(b.double().compress(), b.add(&b).compress());
    }

    #[test]
    fn rfc8032_section_7_1_test_vector_1_empty_message() {
        let seed = decode_hex_32(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        );
        let expected_pk = decode_hex_32(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        );
        let expected_sig = decode_hex_64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        let kp = Keypair::from_seed(seed);
        assert_eq!(kp.public_key().to_bytes(), expected_pk);

        let sig = sign(&kp, b"");
        assert_eq!(sig.to_bytes(), expected_sig);
        assert!(verify(&kp.public_key(), b"", &sig).is_ok());

        // Tampered message must fail.
        assert_eq!(
            verify(&kp.public_key(), b"\x00", &sig),
            Err(EnterpriseError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rfc8032_section_7_1_test_vector_2_one_byte() {
        let seed = decode_hex_32(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        );
        let expected_pk = decode_hex_32(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        );
        let expected_sig = decode_hex_64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        let kp = Keypair::from_seed(seed);
        assert_eq!(kp.public_key().to_bytes(), expected_pk);

        let sig = kp.sign(&[0x72]);
        assert_eq!(sig.to_bytes(), expected_sig);
        assert!(kp.public_key().verify(&[0x72], &sig).is_ok());

        // Flip 1 bit in signature R and in S.
        let mut tampered_r = sig.to_bytes();
        tampered_r[0] ^= 0x01;
        assert!(verify(&kp.public_key(), &[0x72], &Signature::from_array(tampered_r)).is_err());

        let mut tampered_s = sig.to_bytes();
        tampered_s[32] ^= 0x01;
        assert_eq!(
            verify(&kp.public_key(), &[0x72], &Signature::from_array(tampered_s)),
            Err(EnterpriseError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rfc8032_section_7_1_test_vector_3_two_bytes() {
        let seed = decode_hex_32(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        );
        let expected_pk = decode_hex_32(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        );
        let expected_sig = decode_hex_64(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );

        let kp = Keypair::from_seed(seed);
        assert_eq!(kp.public_key().to_bytes(), expected_pk);

        let sig = sign(&kp, &[0xaf, 0x82]);
        assert_eq!(sig.to_bytes(), expected_sig);
        assert!(verify(&kp.public_key(), &[0xaf, 0x82], &sig).is_ok());

        // Wrong public key must fail.
        let other = Keypair::from_seed([0x11; 32]);
        assert_eq!(
            verify(&other.public_key(), &[0xaf, 0x82], &sig),
            Err(EnterpriseError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rejects_malleable_non_canonical_scalar_and_small_order_keys() {
        let kp = Keypair::from_seed([0x42; 32]);
        let msg = b"VeriShield anti-malleability test";
        let sig = kp.sign(msg);

        // Add L to S -> must be rejected as InvalidScalar.
        let mut s_limbs = bytes_to_u256(sig.as_bytes()[32..64].try_into().unwrap());
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = u128::from(s_limbs[i]) + u128::from(ORDER_L[i]) + carry;
            s_limbs[i] = sum as u64;
            carry = sum >> 64;
        }
        let mut malleable = sig.to_bytes();
        malleable[32..64].copy_from_slice(&Scalar(s_limbs).to_bytes());
        assert_eq!(
            verify(&kp.public_key(), msg, &Signature::from_array(malleable)),
            Err(EnterpriseError::InvalidScalar)
        );

        // Identity point (small-order public key) must be rejected.
        let mut identity_bytes = [0u8; 32];
        identity_bytes[0] = 1;
        assert_eq!(
            PublicKey::from_bytes(&identity_bytes),
            Err(EnterpriseError::InvalidPointEncoding)
        );
        let mut forged = [0u8; 64];
        forged[0] = 1; // R = identity, S = 0
        assert_eq!(
            verify_raw(&identity_bytes, b"any message", &forged),
            Err(EnterpriseError::InvalidPointEncoding)
        );

        // Non-canonical y = p (2^255 - 19) must be rejected.
        let mut non_canonical_p = [0xFFu8; 32];
        non_canonical_p[0] = 0xED;
        non_canonical_p[31] = 0x7F;
        assert_eq!(
            PublicKey::from_bytes(&non_canonical_p),
            Err(EnterpriseError::InvalidPointEncoding)
        );
    }

    #[test]
    fn keypair_debug_redacts_secret_seed() {
        let kp = Keypair::from_seed([0xAB; 32]);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("abababab"));
    }

    #[test]
    fn handles_multi_block_messages_and_strict_point_decompression_edge_cases() {
        let kp = Keypair::from_seed([0x77; 32]);
        // 2,048-byte message spanning 16 SHA-512 blocks.
        let large_msg: Vec<u8> = (0..2048usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let sig = kp.sign(&large_msg);
        assert!(kp.public_key().verify(&large_msg, &sig).is_ok());

        let mut flipped = large_msg.clone();
        flipped[1999] ^= 0x04;
        assert_eq!(
            kp.public_key().verify(&flipped, &sig),
            Err(EnterpriseError::SignatureVerificationFailed)
        );

        // RFC 8032 §5.1.3: y = 1 gives x = 0; sign bit 1 MUST be rejected.
        let mut neg_zero_x = [0u8; 32];
        neg_zero_x[0] = 1;
        neg_zero_x[31] = 0x80;
        assert_eq!(
            ExtendedPoint::decompress(&neg_zero_x).err(),
            Some(EnterpriseError::InvalidPointEncoding)
        );

        // Order-2 point (0, -1) = (0, p - 1) is small-order -> must be rejected as PublicKey.
        let mut order2_bytes = [0xFFu8; 32];
        order2_bytes[0] = 0xEC; // p - 1 = 2^255 - 20
        order2_bytes[31] = 0x7F;
        let pt_order2 = ExtendedPoint::decompress(&order2_bytes).expect("valid curve point");
        assert!(pt_order2.is_small_order());
        assert_eq!(
            PublicKey::from_bytes(&order2_bytes),
            Err(EnterpriseError::InvalidPointEncoding)
        );

        // Invalid lengths return clean errors.
        assert_eq!(
            PublicKey::from_bytes(&[0u8; 31]),
            Err(EnterpriseError::InvalidKeyLength)
        );
        assert_eq!(
            Keypair::from_seed_bytes(&[0u8; 33]).err(),
            Some(EnterpriseError::InvalidKeyLength)
        );
        assert_eq!(
            Signature::from_bytes(&[0u8; 63]),
            Err(EnterpriseError::InvalidSignatureLength)
        );
    }
}
