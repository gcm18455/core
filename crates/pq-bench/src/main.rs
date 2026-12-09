//! `pq-bench` binary: benchmark WOTS+ and XMSS and print Markdown + JSON
//! tables of reproducible measurements (key/signature sizes, signing and
//! verification latency, peak heap during verification).
//!
//! Keys are deterministic (fixed seeds) so runs are comparable across
//! machines. Note: benchmark signing reuses one-time keys for measurement
//! only; production use must never reuse a WOTS+ / XMSS leaf.

use pq_bench::bench::{json_table, markdown_table, peak_bytes, reset_peak, time_avg_ms, SchemeResult};
use pq_bench::prng::Prng;
use pq_bench::wots;
use pq_bench::xmss;

fn bench_wots() -> SchemeResult {
    // Keygen: average over a few runs (it is fast).
    let keygen_ms = time_avg_ms(
        || {
            let _ = wots::SecretKey::generate(&mut Prng::new([1u8; 32]));
        },
        5,
    );
    let (sk, pk) = wots::SecretKey::generate(&mut Prng::new([1u8; 32]));

    let sign_iters = 200;
    let mut counter = 0u64;
    let sign_ms = time_avg_ms(
        || {
            counter += 1;
            let msg = format!("benchmark message {counter}");
            let _ = sk.sign(msg.as_bytes());
        },
        sign_iters,
    );

    let sig = sk.sign(b"benchmark message");
    let verify_iters = 2000;
    reset_peak();
    let verify_ms = time_avg_ms(|| assert!(pk.verify(b"benchmark message", &sig)), verify_iters);
    let peak = peak_bytes();

    SchemeResult {
        scheme: "WOTS+ (n=32, w=16)",
        public_key_bytes: wots::PUBLIC_KEY_BYTES,
        signature_bytes: wots::SIGNATURE_BYTES,
        keygen_ms,
        sign_ms,
        verify_ms,
        verify_per_1000_ms: verify_ms * 1000.0,
        peak_verify_heap_bytes: peak,
        sign_iters,
        verify_iters,
    }
}

fn bench_xmss() -> SchemeResult {
    // Keygen builds the full 1024-leaf tree: measure a single run.
    let start = std::time::Instant::now();
    let (mut sk, pk) = xmss::SecretKey::generate([2u8; 32]);
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;

    let sign_iters = 50;
    let mut counter = 0u64;
    let sign_ms = time_avg_ms(
        || {
            counter += 1;
            let msg = format!("benchmark message {counter}");
            let _ = sk.sign(msg.as_bytes()).expect("leaf available");
        },
        sign_iters,
    );

    let sig = sk.sign(b"benchmark message").expect("leaf available");
    let verify_iters = 500;
    reset_peak();
    let verify_ms = time_avg_ms(|| assert!(pk.verify(b"benchmark message", &sig)), verify_iters);
    let peak = peak_bytes();

    SchemeResult {
        scheme: "XMSS (h=10, WOTS+ n=32 w=16)",
        public_key_bytes: xmss::PUBLIC_KEY_BYTES,
        signature_bytes: xmss::SIGNATURE_BYTES,
        keygen_ms,
        sign_ms,
        verify_ms,
        verify_per_1000_ms: verify_ms * 1000.0,
        peak_verify_heap_bytes: peak,
        sign_iters,
        verify_iters,
    }
}

fn main() {
    let results = vec![bench_wots(), bench_xmss()];
    print!("{}", markdown_table(&results));
    println!("```json");
    print!("{}", json_table(&results));
    println!("```");
}
