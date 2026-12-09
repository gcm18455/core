//! XMSS-style Merkle-tree one-time signatures over WOTS+.
//!
//! A binary Merkle tree of height 10 (1024 leaves). Each leaf is a WOTS+
//! public-key hash; internal nodes are `SHA-256(DOM_NODE || left || right)`.
//! Leaf WOTS+ keys are derived deterministically from the master seed, so a
//! secret key is just the seed plus the precomputed tree (64 KiB) and the
//! next unused leaf index. Each leaf is one-time: signing advances the
//! index and an exhausted tree refuses to sign.
//!
//! Sizes: public key 32 bytes (the Merkle root), signature
//! `4 + 2144 + 320 = 2468` bytes (leaf index + WOTS+ signature + auth path).

use crate::prng::Prng;
use crate::sha256::sha256_parts;
use crate::wots::{self, PublicKey as WotsPublicKey, SecretKey as WotsSecretKey, Signature as WotsSignature};

/// Merkle tree height: 2^10 = 1024 one-time leaves.
pub const HEIGHT: usize = 10;
/// Leaf count.
pub const LEAVES: usize = 1 << HEIGHT;

/// Domain separation bytes.
const DOM_LEAF_SEED: u8 = 0x10;
const DOM_LEAF: u8 = 0x11;
const DOM_NODE: u8 = 0x12;

/// Derive a leaf's WOTS+ seed from the master seed and leaf index.
fn leaf_seed(master: &[u8; 32], index: u32) -> [u8; 32] {
    sha256_parts(&[&[DOM_LEAF_SEED], master, &index.to_be_bytes()])
}

/// Generate the WOTS+ keypair for one leaf (deterministic).
fn leaf_keypair(master: &[u8; 32], index: u32) -> (WotsSecretKey, WotsPublicKey) {
    WotsSecretKey::generate(&mut Prng::new(leaf_seed(master, index)))
}

/// Hash of a leaf's WOTS+ public key.
fn leaf_hash(wots_pk: &WotsPublicKey) -> [u8; 32] {
    sha256_parts(&[&[DOM_LEAF], &wots_pk.hash])
}

/// Merkle node hash.
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[&[DOM_NODE], left, right])
}

/// XMSS secret key: master seed, precomputed tree levels, next leaf index.
pub struct SecretKey {
    seed: [u8; 32],
    /// levels[0] = 1024 leaf hashes, levels[10] = [root].
    levels: Vec<Vec<[u8; 32]>>,
    next_index: u32,
}

/// XMSS public key: the Merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub root: [u8; 32],
}

/// XMSS signature: leaf index + WOTS+ signature + Merkle auth path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub index: u32,
    pub wots_sig: WotsSignature,
    pub auth_path: [[u8; 32]; HEIGHT],
}

impl SecretKey {
    /// Generate a fresh XMSS keypair (builds the full Merkle tree).
    pub fn generate(seed: [u8; 32]) -> (Self, PublicKey) {
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(LEAVES);
        for i in 0..LEAVES as u32 {
            let (_, wots_pk) = leaf_keypair(&seed, i);
            level.push(leaf_hash(&wots_pk));
        }
        let mut levels = vec![level];
        while levels.last().map(|l| l.len()).unwrap_or(0) > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(node_hash(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        let root = levels.last().unwrap()[0];
        (
            Self {
                seed,
                levels,
                next_index: 0,
            },
            PublicKey { root },
        )
    }

    /// Remaining unused leaves.
    pub fn remaining(&self) -> u32 {
        LEAVES as u32 - self.next_index
    }

    /// Sign with the next unused leaf. Returns `None` once exhausted.
    pub fn sign(&mut self, message: &[u8]) -> Option<Signature> {
        if self.next_index >= LEAVES as u32 {
            return None;
        }
        let index = self.next_index;
        self.next_index += 1;
        let (wots_sk, _) = leaf_keypair(&self.seed, index);
        let wots_sig = wots_sk.sign(message);
        let mut auth_path = [[0u8; 32]; HEIGHT];
        let mut node = index as usize;
        for (level, sibling) in auth_path.iter_mut().enumerate() {
            *sibling = self.levels[level][node ^ 1];
            node >>= 1;
        }
        Some(Signature {
            index,
            wots_sig,
            auth_path,
        })
    }
}

impl PublicKey {
    /// Verify: WOTS+ verify, rebuild the leaf hash, walk the auth path to
    /// the root using the leaf-index bits, and compare with the root.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        if signature.index as usize >= LEAVES {
            return false;
        }
        // Recompute the WOTS+ public-key hash from the signature.
        let digits = wots::msg_digits(message);
        let mut ends = [[0u8; 32]; wots::LEN];
        for i in 0..wots::LEN {
            ends[i] = wots::chain(
                &signature.wots_sig.sig[i],
                digits[i] as usize,
                (wots::W - 1) - digits[i] as usize,
            );
        }
        let wots_pk_hash = wots::hash_chain_ends(&ends);
        let mut cur = leaf_hash(&WotsPublicKey { hash: wots_pk_hash });
        let mut node = signature.index as usize;
        for sibling in signature.auth_path.iter() {
            cur = if node & 1 == 0 {
                node_hash(&cur, sibling)
            } else {
                node_hash(sibling, &cur)
            };
            node >>= 1;
        }
        cur == self.root
    }
}

/// Public-key size in bytes (the Merkle root).
pub const PUBLIC_KEY_BYTES: usize = 32;
/// Signature size in bytes: 4 (index) + 2144 (WOTS+) + 320 (auth path).
pub const SIGNATURE_BYTES: usize = 4 + wots::SIGNATURE_BYTES + HEIGHT * 32;

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (SecretKey, PublicKey) {
        SecretKey::generate([7u8; 32])
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (mut sk, pk) = keypair();
        let sig = sk.sign(b"xmss test message").expect("leaf available");
        assert!(pk.verify(b"xmss test message", &sig));
    }

    #[test]
    fn sequential_leaves_all_verify() {
        let (mut sk, pk) = keypair();
        for i in 0..8u32 {
            let msg = format!("message {i}");
            let sig = sk.sign(msg.as_bytes()).expect("leaf available");
            assert_eq!(sig.index, i);
            assert!(pk.verify(msg.as_bytes(), &sig), "leaf {i} failed");
        }
    }

    #[test]
    fn tampered_wots_signature_rejected() {
        let (mut sk, pk) = keypair();
        let mut sig = sk.sign(b"message").expect("leaf available");
        sig.wots_sig.sig[3][0] ^= 0x01;
        assert!(!pk.verify(b"message", &sig));
    }

    #[test]
    fn tampered_auth_path_rejected() {
        let (mut sk, pk) = keypair();
        let mut sig = sk.sign(b"message").expect("leaf available");
        sig.auth_path[0][0] ^= 0x01;
        assert!(!pk.verify(b"message", &sig));
    }

    #[test]
    fn tampered_message_rejected() {
        let (mut sk, pk) = keypair();
        let sig = sk.sign(b"message").expect("leaf available");
        assert!(!pk.verify(b"messagf", &sig));
    }

    #[test]
    fn wrong_root_rejected() {
        let (mut sk, _) = keypair();
        let (_, pk2) = SecretKey::generate([8u8; 32]);
        let sig = sk.sign(b"message").expect("leaf available");
        assert!(!pk2.verify(b"message", &sig));
    }

    #[test]
    fn root_is_deterministic() {
        let (_, pk1) = keypair();
        let (_, pk2) = keypair();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn sizes_match_spec() {
        assert_eq!(PUBLIC_KEY_BYTES, 32);
        assert_eq!(SIGNATURE_BYTES, 4 + 2144 + 320);
        assert_eq!(LEAVES, 1024);
    }
}
