//! Shared TLS benchmark implementation.

mod rustls_benchmark;
mod support;

pub use support::{
    BenchTarget, BoxError, Btls, ClientAdapter, Clock, Direction, Plain, Rustls, Tls, Transport,
    accept, acceptor, bench, criterion,
};

/// Runs a Criterion target, terminating the benchmark with a diagnostic on failure.
///
/// The Criterion entry point cannot return a Result. A failed measurement
/// must exit unsuccessfully rather than report a partial result as success.
pub fn run_or_exit(c: &mut criterion::Criterion, target: BenchTarget) {
    if let Err(error) = bench(c, target) {
        eprintln!("TLS benchmark failed: {error}");
        std::process::exit(1);
    }
}
