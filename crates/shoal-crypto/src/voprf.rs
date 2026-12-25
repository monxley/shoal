//! Ristretto255 VOPRF (RFC 9497, ciphersuite `ristretto255-SHA512`).
//!
//! A client blinds an input, the server evaluates it under a secret
//! scalar and returns a batch DLEQ proof, and the client unblinds and
//! verifies. The server never sees the input or the output; the client
//! never sees the server key. Shoal uses this as an unlinkable
//! single-use anti-spam token: mint blindly, spend once.

use crate::ristretto255::{hash_to_group, hash_to_scalar, RistrettoPoint, Scalar};
use crate::sha512::sha512;

/// Ciphersuite identifier from RFC 9497 §4.1.
pub const SUITE: &str = "ristretto255-SHA512";
/// VOPRF mode byte.
pub const MODE_VOPRF: u8 = 0x01;

/// Serialized group element / scalar length.
pub const ELEMENT_LEN: usize = 32;
pub const SCALAR_LEN: usize = 32;
/// A DLEQ proof is two scalars.
pub const PROOF_LEN: usize = 64;
/// VOPRF output length (SHA-512).
pub const OUTPUT_LEN: usize = 64;

/// `OPRFV1-|| I2OSP(mode, 1) || "-" || identifier`
pub fn context_string() -> Vec<u8> {
    let mut c = b"OPRFV1-".to_vec();
    c.push(MODE_VOPRF);
    c.push(b'-');
    c.extend_from_slice(SUITE.as_bytes());
    c
}

fn dst(prefix: &str) -> Vec<u8> {
    let mut d = prefix.as_bytes().to_vec();
    d.extend_from_slice(&context_string());
    d
}

fn i2osp2(n: usize) -> [u8; 2] {
    (n as u16).to_be_bytes()
}

/// Server key pair.
#[derive(Clone)]
pub struct ServerKey {
    pub secret: Scalar,
    pub public: RistrettoPoint,
}

impl ServerKey {
    /// Fresh random key pair.
    pub fn generate() -> Self {
        let secret = Scalar::random();
        let public = RistrettoPoint::mul_base(&secret);
        ServerKey { secret, public }
    }

    /// RFC 9497 `DeriveKeyPair`.
    pub fn derive(seed: &[u8; 32], info: &[u8]) -> Option<Self> {
        let mut derive_input = seed.to_vec();
        derive_input.extend_from_slice(&i2osp2(info.len()));
        derive_input.extend_from_slice(info);
        let dst = dst("DeriveKeyPair");
        for counter in 0..=255u8 {
            let mut input = derive_input.clone();
            input.push(counter);
            let secret = hash_to_scalar(&input, &dst);
            if secret.0 != [0u8; 32] {
                let public = RistrettoPoint::mul_base(&secret);
                return Some(ServerKey { secret, public });
            }
        }
        None
    }
}

/// Client state held between Blind and Finalize.
pub struct BlindState {
    pub input: Vec<u8>,
    pub blind: Scalar,
    pub blinded: RistrettoPoint,
}

/// Blind `input` for the server. Fails if the hashed element is the identity.
pub fn blind(input: &[u8]) -> Option<BlindState> {
    blind_with_scalar(input, Scalar::random())
}

/// Deterministic blind (tests / RFC vectors).
pub fn blind_with_scalar(input: &[u8], blind: Scalar) -> Option<BlindState> {
    let input_element = hash_to_group(input, &dst("HashToGroup-"));
    if input_element.is_identity() {
        return None;
    }
    let blinded = input_element.mul(&blind);
    Some(BlindState {
        input: input.to_vec(),
        blind,
        blinded,
    })
}

/// Server evaluation of one or more blinded elements, with a batch DLEQ proof.
pub fn blind_evaluate(
    key: &ServerKey,
    blinded: &[RistrettoPoint],
) -> Option<(Vec<RistrettoPoint>, [u8; PROOF_LEN])> {
    blind_evaluate_with_scalar(key, blinded, Scalar::random())
}

/// Deterministic evaluation (RFC vectors supply the proof nonce).
pub fn blind_evaluate_with_scalar(
    key: &ServerKey,
    blinded: &[RistrettoPoint],
    proof_scalar: Scalar,
) -> Option<(Vec<RistrettoPoint>, [u8; PROOF_LEN])> {
    if blinded.is_empty() {
        return None;
    }
    for p in blinded {
        if p.is_identity() {
            return None;
        }
    }
    let evaluated: Vec<RistrettoPoint> = blinded.iter().map(|p| p.mul(&key.secret)).collect();
    let proof = generate_proof(
        &key.secret,
        &RistrettoPoint::generator(),
        &key.public,
        blinded,
        &evaluated,
        proof_scalar,
    );
    Some((evaluated, proof))
}

/// Client finalize: verify the batch proof and unblind.
pub fn finalize(
    state: &BlindState,
    evaluated: &RistrettoPoint,
    public: &RistrettoPoint,
    proof: &[u8; PROOF_LEN],
) -> Option<[u8; OUTPUT_LEN]> {
    finalize_batch(
        std::slice::from_ref(state),
        std::slice::from_ref(evaluated),
        public,
        proof,
    )
    .map(|mut v| v.remove(0))
}

/// Batch finalize.
pub fn finalize_batch(
    states: &[BlindState],
    evaluated: &[RistrettoPoint],
    public: &RistrettoPoint,
    proof: &[u8; PROOF_LEN],
) -> Option<Vec<[u8; OUTPUT_LEN]>> {
    if states.len() != evaluated.len() || states.is_empty() {
        return None;
    }
    let blinded: Vec<RistrettoPoint> = states.iter().map(|s| s.blinded).collect();
    if !verify_proof(
        &RistrettoPoint::generator(),
        public,
        &blinded,
        evaluated,
        proof,
    ) {
        return None;
    }
    let mut out = Vec::with_capacity(states.len());
    for (state, eval) in states.iter().zip(evaluated.iter()) {
        let inv = state.blind.invert();
        let n = eval.mul(&inv);
        out.push(prf_finalize(&state.input, &n));
    }
    Some(out)
}

/// Direct evaluation when the caller knows the server key (tests).
pub fn evaluate(key: &ServerKey, input: &[u8]) -> Option<[u8; OUTPUT_LEN]> {
    let p = hash_to_group(input, &dst("HashToGroup-"));
    if p.is_identity() {
        return None;
    }
    Some(prf_finalize(input, &p.mul(&key.secret)))
}

fn prf_finalize(input: &[u8], unblinded: &RistrettoPoint) -> [u8; OUTPUT_LEN] {
    let elem = unblinded.encode();
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&i2osp2(input.len()));
    hash_input.extend_from_slice(input);
    hash_input.extend_from_slice(&i2osp2(elem.len()));
    hash_input.extend_from_slice(&elem);
    hash_input.extend_from_slice(b"Finalize");
    sha512(&hash_input)
}

fn generate_proof(
    k: &Scalar,
    a: &RistrettoPoint,
    b: &RistrettoPoint,
    c: &[RistrettoPoint],
    d: &[RistrettoPoint],
    r: Scalar,
) -> [u8; PROOF_LEN] {
    let (m, z) = compute_composites_fast(k, b, c, d);
    let t2 = a.mul(&r);
    let t3 = m.mul(&r);
    let challenge = challenge_scalar(b, &m, &z, &t2, &t3);
    let s = r.sub(&challenge.mul(k));
    let mut proof = [0u8; PROOF_LEN];
    proof[..32].copy_from_slice(&challenge.to_bytes());
    proof[32..].copy_from_slice(&s.to_bytes());
    proof
}

fn verify_proof(
    a: &RistrettoPoint,
    b: &RistrettoPoint,
    c: &[RistrettoPoint],
    d: &[RistrettoPoint],
    proof: &[u8; PROOF_LEN],
) -> bool {
    let Some(c_scalar) = Scalar::from_canonical_bytes(proof[..32].try_into().unwrap()) else {
        return false;
    };
    let Some(s) = Scalar::from_canonical_bytes(proof[32..].try_into().unwrap()) else {
        return false;
    };
    let (m, z) = compute_composites(b, c, d);
    let t2 = a.mul(&s).add(&b.mul(&c_scalar));
    let t3 = m.mul(&s).add(&z.mul(&c_scalar));
    let expected = challenge_scalar(b, &m, &z, &t2, &t3);
    crate::ct_eq(&expected.to_bytes(), &c_scalar.to_bytes())
}

fn challenge_scalar(
    b: &RistrettoPoint,
    m: &RistrettoPoint,
    z: &RistrettoPoint,
    t2: &RistrettoPoint,
    t3: &RistrettoPoint,
) -> Scalar {
    let bm = b.encode();
    let a0 = m.encode();
    let a1 = z.encode();
    let a2 = t2.encode();
    let a3 = t3.encode();
    let mut t = Vec::new();
    for part in [&bm, &a0, &a1, &a2, &a3] {
        t.extend_from_slice(&i2osp2(part.len()));
        t.extend_from_slice(part);
    }
    t.extend_from_slice(b"Challenge");
    hash_to_scalar(&t, &dst("HashToScalar-"))
}

fn seed_transcript(b: &RistrettoPoint) -> [u8; 64] {
    let bm = b.encode();
    let seed_dst = {
        let mut d = b"Seed-".to_vec();
        d.extend_from_slice(&context_string());
        d
    };
    let mut t = Vec::new();
    t.extend_from_slice(&i2osp2(bm.len()));
    t.extend_from_slice(&bm);
    t.extend_from_slice(&i2osp2(seed_dst.len()));
    t.extend_from_slice(&seed_dst);
    sha512(&t)
}

fn composite_scalar(seed: &[u8; 64], i: usize, c: &RistrettoPoint, d: &RistrettoPoint) -> Scalar {
    let ci = c.encode();
    let di = d.encode();
    let mut t = Vec::new();
    t.extend_from_slice(&i2osp2(seed.len()));
    t.extend_from_slice(seed);
    t.extend_from_slice(&i2osp2(i));
    t.extend_from_slice(&i2osp2(ci.len()));
    t.extend_from_slice(&ci);
    t.extend_from_slice(&i2osp2(di.len()));
    t.extend_from_slice(&di);
    t.extend_from_slice(b"Composite");
    hash_to_scalar(&t, &dst("HashToScalar-"))
}

fn compute_composites(
    b: &RistrettoPoint,
    c: &[RistrettoPoint],
    d: &[RistrettoPoint],
) -> (RistrettoPoint, RistrettoPoint) {
    let seed = seed_transcript(b);
    let mut m = RistrettoPoint::identity();
    let mut z = RistrettoPoint::identity();
    for i in 0..c.len() {
        let di = composite_scalar(&seed, i, &c[i], &d[i]);
        m = c[i].mul(&di).add(&m);
        z = d[i].mul(&di).add(&z);
    }
    (m, z)
}

fn compute_composites_fast(
    k: &Scalar,
    b: &RistrettoPoint,
    c: &[RistrettoPoint],
    d: &[RistrettoPoint],
) -> (RistrettoPoint, RistrettoPoint) {
    let seed = seed_transcript(b);
    let mut m = RistrettoPoint::identity();
    for i in 0..c.len() {
        let di = composite_scalar(&seed, i, &c[i], &d[i]);
        m = c[i].mul(&di).add(&m);
    }
    let z = m.mul(k);
    (m, z)
}

/// Parse a 32-byte element, rejecting the identity (RFC 9497).
pub fn decode_element(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    let p = RistrettoPoint::decode(bytes)?;
    if p.is_identity() {
        None
    } else {
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    fn seed() -> [u8; 32] {
        [0xa3; 32]
    }

    fn scalar_hex(s: &str) -> Scalar {
        let b: [u8; 32] = hex(s).try_into().unwrap();
        Scalar::from_canonical_bytes(b).unwrap()
    }

    #[test]
    fn rfc9497_derive_voprf_key() {
        let key = ServerKey::derive(&seed(), b"test key").unwrap();
        assert_eq!(
            key.secret.to_bytes().to_vec(),
            hex("e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909")
        );
        assert_eq!(
            key.public.encode().to_vec(),
            hex("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e")
        );
    }

    #[test]
    fn rfc9497_voprf_vector_1() {
        let key = ServerKey::derive(&seed(), b"test key").unwrap();
        let blind = scalar_hex("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706");
        let state = blind_with_scalar(&[0x00], blind).unwrap();
        assert_eq!(
            state.blinded.encode().to_vec(),
            hex("863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945")
        );
        let proof_r =
            scalar_hex("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e");
        let (eval, proof) = blind_evaluate_with_scalar(&key, &[state.blinded], proof_r).unwrap();
        assert_eq!(
            eval[0].encode().to_vec(),
            hex("aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e")
        );
        assert_eq!(
            proof.to_vec(),
            hex(
                "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd06\
                 6d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d"
            )
        );
        let out = finalize(&state, &eval[0], &key.public, &proof).unwrap();
        assert_eq!(
            out.to_vec(),
            hex(
                "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d\
                 a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"
            )
        );
    }

    #[test]
    fn rfc9497_voprf_batch_2() {
        let key = ServerKey::derive(&seed(), b"test key").unwrap();
        let b0 = scalar_hex("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706");
        let b1 = scalar_hex("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e");
        let s0 = blind_with_scalar(&[0x00], b0).unwrap();
        let s1 = blind_with_scalar(&[0x5a; 17], b1).unwrap();
        let proof_r =
            scalar_hex("419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c");
        let (eval, proof) =
            blind_evaluate_with_scalar(&key, &[s0.blinded, s1.blinded], proof_r).unwrap();
        assert_eq!(
            proof.to_vec(),
            hex(
                "cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a\
                 5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08"
            )
        );
        let outs = finalize_batch(&[s0, s1], &eval, &key.public, &proof).unwrap();
        assert_eq!(
            outs[0].to_vec(),
            hex(
                "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d\
                 a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"
            )
        );
        assert_eq!(
            outs[1].to_vec(),
            hex(
                "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60\
                 356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"
            )
        );
    }

    #[test]
    fn round_trip_random() {
        let key = ServerKey::generate();
        let state = blind(b"shoal-token").unwrap();
        let (eval, proof) = blind_evaluate(&key, &[state.blinded]).unwrap();
        let out = finalize(&state, &eval[0], &key.public, &proof).unwrap();
        assert_eq!(out, evaluate(&key, b"shoal-token").unwrap());
    }
}
