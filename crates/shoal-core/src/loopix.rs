//! Loopix traffic shaping for PQ-Sphinx 2 KiB cells.
//!
//! Cover traffic is a Poisson stream of drop cells that are the same
//! wire size as real packets. Each hop holds a packet for an
//! independent exponential delay (Loopix mix). Deterministic tests
//! set the mean delay to 0 ms.

use crate::pq_sphinx::{PqHop, PqPacket, PqSphinxError, CELL_LEN, PACKET_LEN};
use shoal_net::loopix::{exp_delay, MixQueue, PoissonEmitter};
use shoal_net::rng::Rng;

/// Default mean mix delay: 2 seconds (inside the 1..3 s band).
pub const DEFAULT_MEAN_DELAY_MS: u64 = 2_000;
/// Default mean gap between client cover cells.
pub const DEFAULT_COVER_MEAN_MS: u64 = 5_000;

/// Traffic-shaping parameters. Unit tests use [`LoopixConfig::deterministic`].
#[derive(Clone, Debug)]
pub struct LoopixConfig {
    /// Mean per-hop exponential delay in milliseconds. `0` disables delay.
    pub mean_delay_ms: u64,
    /// Mean Poisson gap between cover cells, in milliseconds.
    pub cover_mean_ms: u64,
}

impl Default for LoopixConfig {
    fn default() -> Self {
        LoopixConfig {
            mean_delay_ms: DEFAULT_MEAN_DELAY_MS,
            cover_mean_ms: DEFAULT_COVER_MEAN_MS,
        }
    }
}

impl LoopixConfig {
    /// Zero delay and a fixed cover gap — for deterministic unit tests.
    pub fn deterministic() -> Self {
        LoopixConfig {
            mean_delay_ms: 0,
            cover_mean_ms: 0,
        }
    }

    /// Sample one mix delay in seconds.
    pub fn sample_delay_secs(&self, rng: &mut impl Rng) -> f64 {
        if self.mean_delay_ms == 0 {
            return 0.0;
        }
        let mean_secs = self.mean_delay_ms as f64 / 1000.0;
        exp_delay(1.0 / mean_secs, rng)
    }

    /// Sample one cover-traffic gap in seconds.
    pub fn sample_cover_gap_secs(&self, rng: &mut impl Rng) -> f64 {
        if self.cover_mean_ms == 0 {
            return 0.0;
        }
        PoissonEmitter::new(1000.0 / self.cover_mean_ms as f64).next_delay(rng)
    }
}

/// Per-hop Loopix mix queue over fixed-size PQ-Sphinx packets.
pub struct CellMix {
    queue: MixQueue<[u8; PACKET_LEN]>,
    immediate: Vec<[u8; PACKET_LEN]>,
    config: LoopixConfig,
}

impl CellMix {
    pub fn new(config: LoopixConfig) -> Self {
        let rate = if config.mean_delay_ms == 0 {
            1.0
        } else {
            1000.0 / config.mean_delay_ms as f64
        };
        CellMix {
            queue: MixQueue::new(rate),
            immediate: Vec::new(),
            config,
        }
    }

    /// Enqueue a packet at time `now` (seconds).
    pub fn enqueue(&mut self, packet: [u8; PACKET_LEN], now: f64, rng: &mut impl Rng) {
        if self.config.mean_delay_ms == 0 {
            self.immediate.push(packet);
        } else {
            self.queue.enqueue(packet, now, rng);
        }
    }

    /// Packets whose delay has elapsed.
    pub fn pop_due(&mut self, now: f64) -> Vec<[u8; PACKET_LEN]> {
        let mut out = std::mem::take(&mut self.immediate);
        out.extend(self.queue.pop_due(now));
        out
    }

    pub fn len(&self) -> usize {
        self.immediate.len() + self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Build one drop-cover packet through `path`. Same [`PACKET_LEN`] as a
/// real cell, so a passive observer cannot tell them apart by size.
pub fn drop_cover(path: &[PqHop]) -> Result<PqPacket, PqSphinxError> {
    PqPacket::seal_drop(path)
}

/// Wire size of every real and dummy cell packet.
pub fn wire_size() -> usize {
    PACKET_LEN
}

/// Payload cell size.
pub fn cell_size() -> usize {
    CELL_LEN
}

/// Client cover scheduler: yields the next Poisson gap and a dummy packet.
pub struct CoverClient {
    config: LoopixConfig,
}

impl CoverClient {
    pub fn new(config: LoopixConfig) -> Self {
        CoverClient { config }
    }

    pub fn next_gap_secs(&self, rng: &mut impl Rng) -> f64 {
        self.config.sample_cover_gap_secs(rng)
    }

    pub fn dummy(&self, path: &[PqHop]) -> Result<[u8; PACKET_LEN], PqSphinxError> {
        Ok(drop_cover(path)?.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_sphinx::PqMix;
    use shoal_net::rng::ChaChaRng;

    #[test]
    fn dummy_and_real_cells_share_wire_size() {
        let mixes: Vec<_> = (0..3)
            .map(|i| PqMix::from_seed(&[(i as u8) + 1; 32]))
            .collect();
        let path: Vec<_> = mixes.iter().map(|m| m.public_hop()).collect();
        let real = PqPacket::seal(&path, b"payload").unwrap().to_bytes();
        let dummy = drop_cover(&path).unwrap().to_bytes();
        assert_eq!(real.len(), dummy.len());
        assert_eq!(real.len(), PACKET_LEN);
        assert_eq!(real.len(), dummy.len());
        // The 2 KiB cell is inside both packets.
        assert_eq!(CELL_LEN, 2048);
    }

    #[test]
    fn deterministic_delay_is_zero_and_releases_immediately() {
        let cfg = LoopixConfig::deterministic();
        let mut rng = ChaChaRng::from_seed([1u8; 32]);
        assert_eq!(cfg.sample_delay_secs(&mut rng), 0.0);
        let mut mix = CellMix::new(cfg);
        mix.enqueue([7u8; PACKET_LEN], 0.0, &mut rng);
        let due = mix.pop_due(0.0);
        assert_eq!(due.len(), 1);
        assert!(mix.is_empty());
    }

    #[test]
    fn default_mean_delay_is_in_the_one_to_three_second_band() {
        let cfg = LoopixConfig::default();
        assert!((1_000..=3_000).contains(&cfg.mean_delay_ms));
        let mut rng = ChaChaRng::from_seed([9u8; 32]);
        let mut sum = 0.0;
        let n = 20_000;
        for _ in 0..n {
            sum += cfg.sample_delay_secs(&mut rng);
        }
        let mean = sum / n as f64;
        assert!((mean - 2.0).abs() < 0.08, "mean delay {mean}");
    }

    #[test]
    fn mix_delay_schedules_release_in_the_future() {
        let cfg = LoopixConfig {
            mean_delay_ms: 2_000,
            cover_mean_ms: 1_000,
        };
        let mut rng = ChaChaRng::from_seed([3u8; 32]);
        let mut mix = CellMix::new(cfg);
        for _ in 0..50 {
            mix.enqueue([1u8; PACKET_LEN], 0.0, &mut rng);
        }
        let early = mix.pop_due(0.0);
        assert!(early.len() < 50);
        let rest = mix.pop_due(1_000_000.0);
        assert_eq!(early.len() + rest.len(), 50);
    }
}
