//! Deterministic SHA-256 counter-mode DRBG.
//!
//! Benchmarks and tests must be reproducible: the same seed always yields
//! the same keys, so measurements are comparable across runs and machines.
//! This is a test/benchmark aid only — it is NOT a cryptographic RNG and
//! must never seed production keys.

use crate::sha256::sha256_parts;

/// Deterministic PRNG: block `i` is `SHA-256(seed || be64(i))`.
pub struct Prng {
    seed: [u8; 32],
    counter: u64,
}

impl Prng {
    pub fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    /// Fill `out` with deterministic bytes.
    pub fn fill(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            let block = sha256_parts(&[&self.seed, &self.counter.to_be_bytes()]);
            self.counter = self.counter.wrapping_add(1);
            let take = out.len().min(32);
            out[..take].copy_from_slice(&block[..take]);
            out = &mut out[take..];
        }
    }

    pub fn next_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_across_instances() {
        let mut a = Prng::new([7u8; 32]);
        let mut b = Prng::new([7u8; 32]);
        let mut buf_a = [0u8; 100];
        let mut buf_b = [0u8; 100];
        a.fill(&mut buf_a);
        b.fill(&mut buf_b);
        assert_eq!(buf_a, buf_b);
    }

    #[test]
    fn different_seeds_differ() {
        let mut a = Prng::new([7u8; 32]);
        let mut b = Prng::new([8u8; 32]);
        assert_ne!(a.next_32(), b.next_32());
    }
}
