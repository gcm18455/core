# pq-bench — Clean-Room Post-Quantum Signature Benchmarks

Benchmark harness for conservative hash-based post-quantum signatures,
informing [RFC-003](../../rfcs/003-pq-cryptography-and-privacy.md).
Implements **WOTS+** (RFC 8391 structure, `n = 32`, `w = 16`) and an
**XMSS-style Merkle tree** over WOTS+ (`h = 10`, 1024 one-time leaves),
all over a clean-room SHA-256 (FIPS 180-4), with **zero external
dependencies** so the crate passes the G0 license gate (`cargo deny`:
MIT / Apache-2.0 only).

## Run

```sh
cargo run --release -p pq-bench
```

Prints a Markdown table and a JSON table of reproducible measurements:
public-key size, signature size, keygen / signing / verification latency
(averages), verification latency per 1,000 signatures, and peak heap
during verification (counting global allocator).

## Test

```sh
cargo test --workspace --locked
```

Includes forgery / tamper rejection tests for every benchmarked scheme
(tampered signature, tampered message, tampered auth path, wrong public
key, raised-digit forgery).

## Notes

- Keys are deterministic (fixed seeds via a SHA-256 counter-mode DRBG),
  so runs are reproducible and comparable across machines.
- Benchmark signing reuses one-time keys for measurement only; production
  use must never reuse a WOTS+ key or an XMSS leaf.
- The WOTS+ chain function is a simplified domain-separated hash chain
  (`SHA-256(domain || step || value)`); it preserves the one-time
  security argument (one-way chains + checksum binding). This is a
  measurement harness, not a production signer.
- SLH-DSA / SPHINCS+ is out of scope for this crate (its full parameter
  sets are an order of magnitude larger); WOTS+ and XMSS cover the
  conservative hash-based design space RFC-003 needs numbers for.
