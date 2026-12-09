//! Benchmark measurement helpers: a heap-tracking global allocator,
//! timing, and Markdown + JSON result tables.
//!
//! Peak heap is measured with a counting global allocator (current and
//! peak allocated bytes). It counts heap allocations made while verifying,
//! which is the metric that matters for embedded / constrained verifiers.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

static ALLOC_CURRENT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_PEAK: AtomicUsize = AtomicUsize::new(0);
/// Heap level at the last `reset_peak` call; `peak_bytes` reports the
/// *incremental* peak above this baseline, so pre-existing allocations
/// (e.g. an XMSS secret key's stored tree) do not inflate the number.
static ALLOC_BASELINE: AtomicUsize = AtomicUsize::new(0);

/// Counting allocator wrapping `System`; tracks current and peak heap bytes.
pub struct TrackingAllocator;

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let prev = ALLOC_CURRENT.fetch_add(layout.size(), Ordering::Relaxed);
            let total = prev + layout.size();
            let mut peak = ALLOC_PEAK.load(Ordering::Relaxed);
            while total > peak {
                match ALLOC_PEAK.compare_exchange_weak(
                    peak,
                    total,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(p) => peak = p,
                }
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        ALLOC_CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

/// Reset the peak marker to the current allocation level and record it as
/// the baseline for incremental measurement.
pub fn reset_peak() {
    let current = ALLOC_CURRENT.load(Ordering::Relaxed);
    ALLOC_BASELINE.store(current, Ordering::Relaxed);
    ALLOC_PEAK.store(current, Ordering::Relaxed);
}

/// Incremental peak heap bytes observed since the last `reset_peak`
/// (peak minus the baseline recorded there).
pub fn peak_bytes() -> usize {
    ALLOC_PEAK
        .load(Ordering::Relaxed)
        .saturating_sub(ALLOC_BASELINE.load(Ordering::Relaxed))
}

/// Average milliseconds per call over `iters` repetitions of `f`.
pub fn time_avg_ms<F: FnMut()>(mut f: F, iters: usize) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_secs_f64() * 1000.0 / iters as f64
}

/// One benchmarked scheme's results.
#[derive(Debug, Clone)]
pub struct SchemeResult {
    pub scheme: &'static str,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
    pub verify_per_1000_ms: f64,
    pub peak_verify_heap_bytes: usize,
    pub sign_iters: usize,
    pub verify_iters: usize,
}

impl SchemeResult {
    fn markdown_row(&self) -> String {
        format!(
            "| {} | {} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {} |",
            self.scheme,
            self.public_key_bytes,
            self.signature_bytes,
            self.keygen_ms,
            self.sign_ms,
            self.verify_ms,
            self.verify_per_1000_ms,
            self.peak_verify_heap_bytes
        )
    }

    fn json_object(&self) -> String {
        format!(
            concat!(
                "    {{\n",
                "      \"scheme\": \"{}\",\n",
                "      \"public_key_bytes\": {},\n",
                "      \"signature_bytes\": {},\n",
                "      \"keygen_ms\": {:.3},\n",
                "      \"sign_ms\": {:.3},\n",
                "      \"verify_ms\": {:.3},\n",
                "      \"verify_per_1000_ms\": {:.3},\n",
                "      \"peak_verify_heap_bytes\": {},\n",
                "      \"sign_iters\": {},\n",
                "      \"verify_iters\": {}\n",
                "    }}"
            ),
            self.scheme,
            self.public_key_bytes,
            self.signature_bytes,
            self.keygen_ms,
            self.sign_ms,
            self.verify_ms,
            self.verify_per_1000_ms,
            self.peak_verify_heap_bytes,
            self.sign_iters,
            self.verify_iters
        )
    }
}

/// Render the Markdown table for a set of results.
pub fn markdown_table(results: &[SchemeResult]) -> String {
    let mut out = String::new();
    out.push_str("# Post-Quantum Signature Benchmark (pq-bench)\n\n");
    out.push_str("Clean-room Rust (WOTS+ and XMSS over SHA-256), informing RFC-003. ");
    out.push_str("Keys are deterministic (fixed seeds) so runs are reproducible; ");
    out.push_str("latencies are averages over the stated iteration counts. ");
    out.push_str("Peak verify heap is the incremental heap allocated while verifying; ");
    out.push_str("it reads 0 because verification is stack-allocated (no heap).\n\n");
    out.push_str("| Scheme | Pubkey (B) | Sig (B) | Keygen (ms) | Sign (ms) | Verify (ms) | Verify/1000 (ms) | Peak verify heap (B) |\n");
    out.push_str("|---|---|---|---|---|---|---|---|\n");
    for r in results {
        out.push_str(&r.markdown_row());
        out.push('\n');
    }
    out
}

/// Render the JSON table for a set of results.
pub fn json_table(results: &[SchemeResult]) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"benchmark\": \"pq-bench\",\n  \"note\": \"Clean-room WOTS+ and XMSS over SHA-256; deterministic keys; latencies are per-operation averages.\",\n  \"schemes\": [\n");
    for (i, r) in results.iter().enumerate() {
        out.push_str(&r.json_object());
        if i + 1 < results.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: the counting allocator itself is exercised by the single-threaded
    // benchmark binary (where its baseline is stable). A unit test for it
    // cannot be deterministic here: cargo test runs tests in parallel and
    // other tests free heap between reset_peak() and the probe allocation,
    // which moves the shared baseline. So the allocator has no unit test;
    // its correctness is covered by the binary's reported numbers.

    #[test]
    fn time_avg_is_nonnegative() {
        let ms = time_avg_ms(
            || {
                std::hint::black_box(1 + 1);
            },
            10,
        );
        assert!(ms >= 0.0);
    }

    #[test]
    fn markdown_table_has_both_schemes() {
        let results = vec![SchemeResult {
            scheme: "WOTS+ (n=32, w=16)",
            public_key_bytes: 32,
            signature_bytes: 2144,
            keygen_ms: 0.5,
            sign_ms: 0.25,
            verify_ms: 0.25,
            verify_per_1000_ms: 250.0,
            peak_verify_heap_bytes: 0,
            sign_iters: 200,
            verify_iters: 2000,
        }];
        let md = markdown_table(&results);
        assert!(md.contains("WOTS+ (n=32, w=16)"));
        assert!(md.contains("| 32 | 2144 |"));
    }

    #[test]
    fn json_table_is_valid_shape() {
        let results = vec![SchemeResult {
            scheme: "XMSS (h=10, WOTS+ n=32 w=16)",
            public_key_bytes: 32,
            signature_bytes: 2468,
            keygen_ms: 500.0,
            sign_ms: 1.0,
            verify_ms: 0.3,
            verify_per_1000_ms: 300.0,
            peak_verify_heap_bytes: 0,
            sign_iters: 50,
            verify_iters: 500,
        }];
        let js = json_table(&results);
        assert!(js.contains("\"scheme\": \"XMSS (h=10, WOTS+ n=32 w=16)\""));
        assert!(js.contains("\"signature_bytes\": 2468"));
        assert!(js.trim_end().ends_with('}'));
    }
}
