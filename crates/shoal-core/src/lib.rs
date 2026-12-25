//! # shoal-core
//!
//! Clean protocol boundary for Shoal's anonymity upgrade, ready for
//! UniFFI / WASM bindings:
//!
//! - [`pq_sphinx`] — fixed-size layered onion packets with 2 KiB cells,
//!   hybrid X25519 + ML-KEM-768 per hop, BLAKE3 stream cipher and MAC.
//! - [`loopix`] — Poisson cover traffic and exponential mix delay.
//! - [`relay`] — RAM-only blind relay with Ristretto255 VOPRF anti-spam.
//! - [`config`] — stateless relay configuration, zeroize, failover list.

pub mod config;
pub mod loopix;
pub mod pq_sphinx;
pub mod relay;

pub use config::{failover, RelayConfig, RelayEndpoint, SecretBytes};
pub use loopix::{CoverClient, LoopixConfig};
pub use pq_sphinx::{
    unwrap_path, PqHop, PqMix, PqPacket, PqProcessed, PqSphinxError, CELL_LEN, MAX_HOPS, PACKET_LEN,
};
pub use relay::{mint_token, BlindRelay, RelayError, SpendToken};

/// Crate version tag for bindings.
pub const SHOAL_CORE_VERSION: &str = "pq-sphinx-2k-v1";
