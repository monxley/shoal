//! RAM-only, stateless relay configuration.
//!
//! Secrets live in memory and are zeroized on drop. The relay writes
//! no disk logs. Clients carry a failover list of relays and try the
//! next entry when one is unreachable.

use shoal_crypto::secure_zero;

/// One relay endpoint in a failover list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub addr: String,
    pub pin: Option<[u8; 32]>,
}

/// Blind-relay configuration. Persistence is off: mail, nullifiers,
/// and keys stay in RAM.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Listen address (`host:port`).
    pub listen: String,
    /// Ordered failover list. Index 0 is preferred.
    pub failover: Vec<RelayEndpoint>,
    /// Always true for this configuration: no disk logs, no on-disk
    /// mailbox, no persisted nullifier set.
    pub ram_only: bool,
    /// Disk logging is refused.
    pub disk_logs: bool,
    /// Loopix mean delay in milliseconds (`0` in tests).
    pub mean_delay_ms: u64,
    /// Epoch length in seconds for the spent-nullifier set.
    pub epoch_secs: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            listen: "127.0.0.1:0".into(),
            failover: Vec::new(),
            ram_only: true,
            disk_logs: false,
            mean_delay_ms: crate::loopix::DEFAULT_MEAN_DELAY_MS,
            epoch_secs: 600,
        }
    }
}

impl RelayConfig {
    /// Deterministic test configuration: RAM-only, no delay.
    pub fn deterministic() -> Self {
        RelayConfig {
            mean_delay_ms: 0,
            ..RelayConfig::default()
        }
    }

    pub fn with_failover(mut self, addrs: &[&str]) -> Self {
        self.failover = addrs
            .iter()
            .map(|a| RelayEndpoint {
                addr: (*a).to_string(),
                pin: None,
            })
            .collect();
        self
    }
}

/// A secret byte buffer that zeroizes on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        SecretBytes(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

/// Try `op` against each failover address until one succeeds.
pub fn failover<T, E, F>(endpoints: &[RelayEndpoint], mut op: F) -> Result<T, E>
where
    F: FnMut(&RelayEndpoint) -> Result<T, E>,
    E: From<&'static str>,
{
    let mut last = None;
    for ep in endpoints {
        match op(ep) {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| E::from("no relays configured")))
}
