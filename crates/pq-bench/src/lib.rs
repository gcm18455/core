//! Clean-room Rust benchmark harness for conservative hash-based
//! post-quantum signatures (WOTS+ and XMSS), informing RFC-003.
//!
//! Everything is implemented from the public specifications (FIPS 180-4
//! SHA-256, RFC 8391 WOTS+, XMSS Merkle-tree construction) with zero
//! external dependencies, so the crate passes the G0 license gate
//! (`cargo deny`: MIT / Apache-2.0 only). Keys are generated from a
//! deterministic SHA-256 counter-mode DRBG so benchmarks are reproducible.
//!
//! This is a measurement harness, not a production signer: WOTS+ keys are
//! one-time, XMSS leaves are one-time, and the chain function is a
//! simplified domain-separated hash chain (see `wots`).

pub mod bench;
pub mod prng;
pub mod sha256;
pub mod wots;
pub mod xmss;
