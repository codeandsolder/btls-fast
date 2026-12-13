//! Shared dimensions, adapters and lifecycle helpers for the TLS read and write targets.

mod aead;
mod allocator;
mod case;
mod client;
mod memory;
mod runner;
mod runtime;
mod server;

pub use case::{BenchTarget, Clock, Direction, Tls, Transport};
pub use client::{Btls, ClientAdapter, Plain, Rustls};
pub use runner::{bench, criterion};
pub use server::{accept, acceptor};

/// Error type used while preparing or cleaning up a benchmark case.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
