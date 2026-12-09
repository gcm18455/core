//! Winternitz One-Time Signatures (WOTS+), following RFC 8391's structure.
//!
//! Parameters: `n = 32` (SHA-256), Winternitz parameter `w = 16`,
//! `len1 = 64`, `len2 = 3`, `len = 67`. The chain function is a simplified
//! domain-separated hash chain (`SHA-256(domain || step || value)`); it
//! preserves the one-time security argument (each chain step is one-way,
//! the checksum binds the digit sum so no digit can be raised without
//! lowering another, which would require inverting the chain). This is a
//! benchmark harness, not a production signer: keys are one-time and the
//! PRNG below is deterministic for reproducibility.
//!
//! Sizes: public key 32 bytes (a hash of the chain ends), signature
//! `67 * 32 = 2144` bytes.

use crate::prng::Prng;
use crate::sha256::sha256_parts;

/// Hash output length in bytes.
pub const N: usize = 32;
/// Winternitz parameter.
pub const W: usize = 16;
/// Message digits (base-16 digits of the 32-byte message hash).
pub const LEN1: usize = 64;
/// Checksum digits.
pub const LEN2: usize = 3;
/// Total chain count.
pub const LEN: usize = LEN1 + LEN2;

/// Domain separation bytes.
const DOM_CHAIN: u8 = 0x01;
const DOM_PK: u8 = 0x02;
const DOM_MSG: u8 = 0x03;

/// One chain step: `SHA-256(DOM_CHAIN || step || value)`.
fn chain_step(value: &[u8; N], step: u8) -> [u8; N] {
    sha256_parts(&[&[DOM_CHAIN, step], value])
}

/// Hash `value` forward `steps` times starting at chain position `start`.
/// Composition holds: `chain(chain(x, 0, s), s, t) == chain(x, 0, s + t)`,
/// which is what verification relies on.
pub fn chain(value: &[u8; N], start: usize, steps: usize) -> [u8; N] {
    let mut cur = *value;
    for j in start..start + steps {
        cur = chain_step(&cur, j as u8);
    }
    cur
}

/// Base-16 digits of the message hash plus the RFC 8391 checksum digits.
pub fn msg_digits(message: &[u8]) -> [u8; LEN] {
    let digest = sha256_parts(&[&[DOM_MSG], message]);
    let mut digits = [0u8; LEN];
    for (i, byte) in digest.iter().enumerate() {
        digits[2 * i] = byte >> 4;
        digits[2 * i + 1] = byte & 0x0f;
    }
    let mut csum: u32 = 0;
    for d in digits.iter().take(LEN1) {
        csum += (W as u32 - 1) - (*d as u32);
    }
    // 3 base-16 digits, big-endian (max csum is 64*15 = 960 < 4096).
    digits[LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

/// Hash chain ends into a WOTS+ public key
/// (`SHA-256(DOM_PK || end[0] || ... || end[66])`).
pub fn hash_chain_ends(ends: &[[u8; N]; LEN]) -> [u8; N] {
    let mut h = crate::sha256::Sha256::new();
    h.update(&[DOM_PK]);
    for end in ends {
        h.update(end);
    }
    h.finalize()
}

/// WOTS+ secret key: the 67 chain starting points. One-time only.
#[derive(Clone)]
pub struct SecretKey {
    pub sk: [[u8; N]; LEN],
}

/// WOTS+ public key: `SHA-256(DOM_PK || chain_end[0] || ... || chain_end[66])`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub hash: [u8; N],
}

/// WOTS+ signature: one chain element per digit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub sig: [[u8; N]; LEN],
}

impl SecretKey {
    /// Generate a fresh keypair from a deterministic PRNG.
    pub fn generate(prng: &mut Prng) -> (Self, PublicKey) {
        let mut sk = [[0u8; N]; LEN];
        for s in sk.iter_mut() {
            *s = prng.next_32();
        }
        let secret = Self { sk };
        let public = secret.public_key();
        (secret, public)
    }

    /// The public key: hash the 67 chain ends (each chained to step `w-1`).
    pub fn public_key(&self) -> PublicKey {
        let mut ends = [[0u8; N]; LEN];
        for (i, s) in self.sk.iter().enumerate() {
            ends[i] = chain(s, 0, W - 1);
        }
        PublicKey {
            hash: hash_chain_ends(&ends),
        }
    }

    /// Sign a message: chain each secret forward by its digit value.
    pub fn sign(&self, message: &[u8]) -> Signature {
        let digits = msg_digits(message);
        let mut sig = [[0u8; N]; LEN];
        for (i, s) in sig.iter_mut().enumerate() {
            *s = chain(&self.sk[i], 0, digits[i] as usize);
        }
        Signature { sig }
    }
}

impl PublicKey {
    /// Verify: chain each signature element the remaining steps, hash the
    /// resulting ends, and compare with the public key hash.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        let digits = msg_digits(message);
        let mut ends = [[0u8; N]; LEN];
        for i in 0..LEN {
            ends[i] = chain(
                &signature.sig[i],
                digits[i] as usize,
                (W - 1) - digits[i] as usize,
            );
        }
        hash_chain_ends(&ends) == self.hash
    }
}

/// Public-key size in bytes (the scheme's on-wire public key).
pub const PUBLIC_KEY_BYTES: usize = N;
/// Signature size in bytes.
pub const SIGNATURE_BYTES: usize = LEN * N;

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (SecretKey, PublicKey) {
        SecretKey::generate(&mut Prng::new([42u8; 32]))
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (sk, pk) = keypair();
        let sig = sk.sign(b"hello post-quantum world");
        assert!(pk.verify(b"hello post-quantum world", &sig));
    }

    #[test]
    fn deterministic_keygen() {
        let (_, pk1) = keypair();
        let (_, pk2) = keypair();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn tampered_signature_rejected() {
        let (sk, pk) = keypair();
        let mut sig = sk.sign(b"message");
        sig.sig[0][0] ^= 0xff;
        assert!(!pk.verify(b"message", &sig));
    }

    #[test]
    fn tampered_message_rejected() {
        let (sk, pk) = keypair();
        let sig = sk.sign(b"message");
        assert!(!pk.verify(b"messagf", &sig));
    }

    #[test]
    fn wrong_public_key_rejected() {
        let (sk, _) = keypair();
        let (_, pk2) = SecretKey::generate(&mut Prng::new([99u8; 32]));
        let sig = sk.sign(b"message");
        assert!(!pk2.verify(b"message", &sig));
    }

    #[test]
    fn raised_digit_forgery_rejected() {
        // Forgery attempt: take a valid signature and hash one element one
        // step further (as if its digit were one higher). The checksum
        // digit would have to drop to compensate, which needs inverting
        // the chain, so verification must fail.
        let (sk, pk) = keypair();
        let msg = b"forgery test";
        let mut sig = sk.sign(msg);
        let digits = msg_digits(msg);
        sig.sig[0] = chain(&sig.sig[0], digits[0] as usize, 1);
        assert!(!pk.verify(msg, &sig));
    }

    #[test]
    fn sizes_match_spec() {
        assert_eq!(PUBLIC_KEY_BYTES, 32);
        assert_eq!(SIGNATURE_BYTES, 67 * 32);
        assert_eq!(LEN, 67);
    }

    #[test]
    fn empty_message_roundtrip() {
        let (sk, pk) = keypair();
        let sig = sk.sign(b"");
        assert!(pk.verify(b"", &sig));
    }
}
