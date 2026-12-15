//! Zero-dependency FIPS 180-4 SHA-512 and RFC 8032 Ed25519 (`EdDSA`, RFC 8037)
//! digital signatures using TweetNaCl-style 16-limb `GF(2^255 - 19)` arithmetic.

use crate::adapters::crypto::ct_eq;

/// Standard FIPS 180-4 SHA-512 digest.
#[allow(clippy::many_single_char_names, clippy::unreadable_literal)]
pub(crate) fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];

    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];

    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 17).next_multiple_of(128));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                chunk[i * 8],
                chunk[i * 8 + 1],
                chunk[i * 8 + 2],
                chunk[i * 8 + 3],
                chunk[i * 8 + 4],
                chunk[i * 8 + 5],
                chunk[i * 8 + 6],
                chunk[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        let delta = [a, b, c, d, e, f, g, hh];
        for (slot, val) in h.iter_mut().zip(delta) {
            *slot = slot.wrapping_add(val);
        }
    }

    let mut out = [0u8; 64];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 8..idx * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// GF(2^255 - 19) Field Arithmetic (16 x 16-bit limbs in i64)
// ---------------------------------------------------------------------------

type Gf = [i64; 16];

const GF0: Gf = [0; 16];
const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[allow(clippy::unreadable_literal)]
const D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
#[allow(clippy::unreadable_literal)]
const D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
#[allow(clippy::unreadable_literal)]
const BX: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
#[allow(clippy::unreadable_literal)]
const BY: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];
#[allow(clippy::unreadable_literal)]
const SQRT_M1: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        o[(i + 1) * usize::from(i < 15)] += c - 1 + 37 * (c - 1) * i64::from(i == 15);
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Gf, q: &mut Gf, bit: i64) {
    let mask = !(bit - 1);
    for i in 0..16 {
        let diff = mask & (p[i] ^ q[i]);
        p[i] ^= diff;
        q[i] ^= diff;
    }
}

fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            out[2 * i] = (t[i] & 0xff) as u8;
            out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
        }
    }
    out
}

fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = GF0;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn gf_sq(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sq(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = gf_sq(&c);
        if a != 1 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn neq25519(a: &Gf, b: &Gf) -> bool {
    let c = pack25519(a);
    let d = pack25519(b);
    !ct_eq(&c, &d)
}

fn par25519(a: &Gf) -> u8 {
    let d = pack25519(a);
    d[0] & 1
}

// ---------------------------------------------------------------------------
// Extended Twisted Edwards Curve Points (X, Y, Z, T)
// ---------------------------------------------------------------------------

type Point = [Gf; 4];

fn point_identity() -> Point {
    [GF0, GF1, GF1, GF0]
}

fn point_base() -> Point {
    [BX, BY, GF1, gf_mul(&BX, &BY)]
}

#[allow(clippy::many_single_char_names)]
fn point_add(p: &Point, q: &Point) -> Point {
    let a = gf_sub(&p[1], &p[0]);
    let t = gf_sub(&q[1], &q[0]);
    let a = gf_mul(&a, &t);

    let b = gf_add(&p[0], &p[1]);
    let t = gf_add(&q[0], &q[1]);
    let b = gf_mul(&b, &t);

    let c = gf_mul(&p[3], &q[3]);
    let c = gf_mul(&c, &D2);

    let d = gf_mul(&p[2], &q[2]);
    let d = gf_add(&d, &d);

    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);

    [
        gf_mul(&e, &f),
        gf_mul(&h, &g),
        gf_mul(&g, &f),
        gf_mul(&e, &h),
    ]
}

fn cswap(p: &mut Point, q: &mut Point, b: u8) {
    let mask = i64::from(b);
    for i in 0..4 {
        sel25519(&mut p[i], &mut q[i], mask);
    }
}

fn scalarmult(q: &Point, s: &[u8; 32]) -> Point {
    let mut p = point_identity();
    let mut q_acc = *q;
    for i in (0..=255).rev() {
        let b = (s[i >> 3] >> (i & 7)) & 1;
        cswap(&mut p, &mut q_acc, b);
        q_acc = point_add(&q_acc, &p);
        p = point_add(&p, &p);
        cswap(&mut p, &mut q_acc, b);
    }
    p
}

fn scalarbase(s: &[u8; 32]) -> Point {
    scalarmult(&point_base(), s)
}

fn encode_point(p: &Point) -> [u8; 32] {
    let zi = gf_inv(&p[2]);
    let tx = gf_mul(&p[0], &zi);
    let ty = gf_mul(&p[1], &zi);
    let mut out = pack25519(&ty);
    out[31] ^= par25519(&tx) << 7;
    out
}

fn decode_point(s: &[u8; 32]) -> Option<Point> {
    let y = unpack25519(s);
    let y2 = gf_sq(&y);
    let num = gf_sub(&y2, &GF1);
    let den = gf_add(&gf_mul(&D, &y2), &GF1);
    let den2 = gf_sq(&den);
    let den3 = gf_mul(&den2, &den);
    let den4 = gf_sq(&den2);
    let den7 = gf_mul(&den3, &den4);
    let t = gf_mul(&num, &den7);
    let mut x = gf_mul(&pow2523(&t), &gf_mul(&num, &den3));

    let check = gf_sub(&gf_mul(&gf_sq(&x), &den), &num);
    if neq25519(&check, &GF0) {
        x = gf_mul(&x, &SQRT_M1);
    }
    let check2 = gf_sub(&gf_mul(&gf_sq(&x), &den), &num);
    if neq25519(&check2, &GF0) {
        return None;
    }

    if par25519(&x) != (s[31] >> 7) {
        x = gf_sub(&GF0, &x);
    }

    Some([x, y, GF1, gf_mul(&x, &y)])
}

// ---------------------------------------------------------------------------
// Scalar Arithmetic Modulo Group Order L
// ---------------------------------------------------------------------------

const L: [i64; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * L[j];
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            out[i] = (x[i] & 255) as u8;
        }
    }
    out
}

fn reduce_64(r: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(r[i]);
    }
    mod_l(&mut x)
}

fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    // Reject signatures with S >= L (prevents Ed25519 signature malleability).
    for i in (0..32).rev() {
        let s_i = i64::from(s[i]);
        if s_i < L[i] {
            return true;
        }
        if s_i > L[i] {
            return false;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Public RFC 8032 Ed25519 API
// ---------------------------------------------------------------------------

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed.
pub(crate) fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut hash = sha512(seed);
    hash[0] &= 0xf8;
    hash[31] &= 0x7f;
    hash[31] |= 0x40;
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    encode_point(&scalarbase(&scalar))
}

/// Computes a deterministic 64-byte RFC 8032 Ed25519 signature over `message`.
#[allow(clippy::many_single_char_names)]
pub(crate) fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut hash = sha512(seed);
    hash[0] &= 0xf8;
    hash[31] &= 0x7f;
    hash[31] |= 0x40;
    let mut a = [0u8; 32];
    a.copy_from_slice(&hash[..32]);
    let public_key = encode_point(&scalarbase(&a));

    // r = SHA-512(prefix || message) mod L
    let mut r_in = Vec::with_capacity(32 + message.len());
    r_in.extend_from_slice(&hash[32..64]);
    r_in.extend_from_slice(message);
    let r = reduce_64(&sha512(&r_in));
    let r_enc = encode_point(&scalarbase(&r));

    // k = SHA-512(R || A || message) mod L
    let mut k_in = Vec::with_capacity(64 + message.len());
    k_in.extend_from_slice(&r_enc);
    k_in.extend_from_slice(&public_key);
    k_in.extend_from_slice(message);
    let k = reduce_64(&sha512(&k_in));

    // S = (r + k * a) mod L
    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(k[i]) * i64::from(a[j]);
        }
    }
    let s = mod_l(&mut x);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 Ed25519 signature (`[S]B == R + [k]A`), rejecting non-canonical `S >= L`.
pub(crate) fn ed25519_verify(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);

    if !is_canonical_scalar(&s_bytes) {
        return false;
    }

    let Some(a_pt) = decode_point(public_key) else {
        return false;
    };
    let Some(r_pt) = decode_point(&r_bytes) else {
        return false;
    };

    let mut k_in = Vec::with_capacity(64 + message.len());
    k_in.extend_from_slice(&r_bytes);
    k_in.extend_from_slice(public_key);
    k_in.extend_from_slice(message);
    let k = reduce_64(&sha512(&k_in));

    let lhs = scalarbase(&s_bytes);
    let rhs = point_add(&r_pt, &scalarmult(&a_pt, &k));
    ct_eq(&encode_point(&lhs), &encode_point(&rhs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::crypto::hex_encode;

    fn decode_hex_vec(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.chunks_exact(2) {
            let s = std::str::from_utf8(chunk).expect("ascii hex");
            out.push(u8::from_str_radix(s, 16).expect("valid hex byte"));
        }
        out
    }

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        let v = decode_hex_vec(hex);
        v.try_into().expect("32 bytes")
    }

    #[test]
    fn sha512_matches_fips_180_4_abc_vector() {
        let digest = sha512(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn ed25519_matches_rfc_8032_section_7_1_vectors_1_2_and_3() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        let seed1 = decode_hex_32(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        );
        let pub1 = ed25519_public_key(&seed1);
        assert_eq!(
            hex_encode(&pub1),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = ed25519_sign(&seed1, b"");
        assert_eq!(
            hex_encode(&sig1),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519_verify(&pub1, b"", &sig1));
        assert!(!ed25519_verify(&pub1, b"x", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let seed2 = decode_hex_32(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        );
        let pub2 = ed25519_public_key(&seed2);
        assert_eq!(
            hex_encode(&pub2),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = ed25519_sign(&seed2, &[0x72]);
        assert_eq!(
            hex_encode(&sig2),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(ed25519_verify(&pub2, &[0x72], &sig2));

        // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
        let seed3 = decode_hex_32(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        );
        let pub3 = ed25519_public_key(&seed3);
        assert_eq!(
            hex_encode(&pub3),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig3 = ed25519_sign(&seed3, &[0xaf, 0x82]);
        assert_eq!(
            hex_encode(&sig3),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        assert!(ed25519_verify(&pub3, &[0xaf, 0x82], &sig3));

        // Tampered signature byte must fail
        let mut bad_sig = sig3;
        bad_sig[0] ^= 0x01;
        assert!(!ed25519_verify(&pub3, &[0xaf, 0x82], &bad_sig));
    }
}
