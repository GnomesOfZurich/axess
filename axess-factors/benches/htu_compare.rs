//! The `htu` comparison of a device-key app proof and of a DPoP proof
//! against a byte compare of the same two strings.
//!
//! A proof's `htu` is compared with the server's URL as RFC 9449 section 4.3
//! says: each cut at its query, equal as written, or equal once the scheme's
//! and the host's case, a default port, an empty path and the case of a
//! percent-escape are normalised. This bench times that comparison on the
//! pair an app proof to the device-key path and a DPoP proof to a token
//! endpoint present, for a byte-equal pair, which ends at the cut compare
//! with no allocation, and for a pair that differs only in its host's case,
//! which normalises each side once into one `String`. The byte compare
//! beside each is what an exact match cost. Each proof also pays an ES256
//! signature check, which this does not time.
//!
//! # Running
//!
//! ```bash
//! cargo bench -p axess-factors --bench htu_compare
//! ```

// The comparison itself, compiled from its own source file: it is internal
// to the crate, so the bench builds it as it is rather than through a
// public path.
#[path = "../src/htu/compare.rs"]
mod htu;

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

use htu::htu_names;

/// The server's URL and the `htu` a proof names it with: the same bytes,
/// and the host in upper case.
struct Pair {
    proof: &'static str,
    url: &'static str,
    equal: &'static str,
    host_case: &'static str,
}

const PAIRS: [Pair; 2] = [
    Pair {
        proof: "app proof",
        url: "https://app.example/axess/device-key",
        equal: "https://app.example/axess/device-key",
        host_case: "https://APP.example/axess/device-key",
    },
    Pair {
        proof: "DPoP proof",
        url: "https://api.example.com/token",
        equal: "https://api.example.com/token",
        host_case: "https://API.example.com/token",
    },
];

fn bench_htu(c: &mut Criterion) {
    let mut group = c.benchmark_group("htu_compare");
    for pair in &PAIRS {
        for (spelling, claim) in [("byte-equal", pair.equal), ("host case", pair.host_case)] {
            // The bench must time an accepted proof's comparison.
            assert!(htu_names(claim, pair.url), "{claim} names {}", pair.url);
            let case = format!("{}, {spelling}", pair.proof);
            group.bench_with_input(BenchmarkId::new("htu", &case), &claim, |b, claim| {
                b.iter(|| htu_names(black_box(claim), black_box(pair.url)));
            });
            group.bench_with_input(
                BenchmarkId::new("byte compare", &case),
                &claim,
                |b, claim| {
                    b.iter(|| black_box(*claim) == black_box(pair.url));
                },
            );
        }
    }
    group.finish();
}

criterion_group!(benches, bench_htu);
criterion_main!(benches);
