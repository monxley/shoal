//! RAM-only blind relay: VOPRF anti-spam, spent-nullifier set per
//! epoch, Loopix delay, no disk logs.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use shoal_crypto::ristretto255::RistrettoPoint;
use shoal_crypto::voprf::{self, BlindState, ServerKey, OUTPUT_LEN, PROOF_LEN};
use shoal_crypto::{blake3, secure_zero};

use crate::config::RelayConfig;
use crate::loopix::{CellMix, LoopixConfig};
use crate::pq_sphinx::{PqMix, PqPacket, PqProcessed, PACKET_LEN};

/// A minted, single-use anti-spam token.
#[derive(Clone)]
pub struct SpendToken {
    pub input: Vec<u8>,
    pub output: [u8; OUTPUT_LEN],
}

impl SpendToken {
    /// Nullifier published to the relay: BLAKE3(output). Unlinkable to
    /// the blinded mint request.
    pub fn nullifier(&self) -> [u8; 32] {
        blake3::hash(&self.output)
    }
}

/// Client mint: blind a fresh random input, ask the relay, unblind.
pub fn mint_token(
    evaluate: impl FnOnce(&[u8; 32]) -> Option<([u8; 32], [u8; PROOF_LEN])>,
    public: &RistrettoPoint,
) -> Option<(SpendToken, BlindState)> {
    let mut input = [0u8; 32];
    shoal_crypto::fill_random(&mut input);
    let state = voprf::blind(&input)?;
    let blinded = state.blinded.encode();
    let (eval_bytes, proof) = evaluate(&blinded)?;
    let evaluated = voprf::decode_element(&eval_bytes)?;
    let output = voprf::finalize(&state, &evaluated, public, &proof)?;
    Some((
        SpendToken {
            input: input.to_vec(),
            output,
        },
        state,
    ))
}

/// In-process RAM-only blind relay.
pub struct BlindRelay {
    mix: PqMix,
    voprf: ServerKey,
    spent: Mutex<HashSet<[u8; 32]>>,
    epoch: Mutex<u64>,
    mix_queue: Mutex<CellMix>,
    delivered: Mutex<Vec<Vec<u8>>>,
    config: RelayConfig,
}

impl Drop for BlindRelay {
    fn drop(&mut self) {
        let mut sk = self.voprf.secret.to_bytes();
        secure_zero(&mut sk);
    }
}

impl BlindRelay {
    pub fn new(seed: &[u8; 32], config: RelayConfig) -> Self {
        let loopix = LoopixConfig {
            mean_delay_ms: config.mean_delay_ms,
            cover_mean_ms: crate::loopix::DEFAULT_COVER_MEAN_MS,
        };
        BlindRelay {
            mix: PqMix::from_seed(seed),
            voprf: ServerKey::generate(),
            spent: Mutex::new(HashSet::new()),
            epoch: Mutex::new(current_epoch(config.epoch_secs)),
            mix_queue: Mutex::new(CellMix::new(loopix)),
            delivered: Mutex::new(Vec::new()),
            config,
        }
    }

    pub fn public_hop(&self) -> crate::pq_sphinx::PqHop {
        self.mix.public_hop()
    }

    pub fn voprf_public(&self) -> RistrettoPoint {
        self.voprf.public
    }

    /// Blind-evaluate a batch of tokens and return a single DLEQ proof.
    pub fn evaluate_batch(
        &self,
        blinded: &[RistrettoPoint],
    ) -> Option<(Vec<RistrettoPoint>, [u8; PROOF_LEN])> {
        voprf::blind_evaluate(&self.voprf, blinded)
    }

    pub fn evaluate_one(&self, blinded: &[u8; 32]) -> Option<([u8; 32], [u8; PROOF_LEN])> {
        let p = voprf::decode_element(blinded)?;
        let (evals, proof) = self.evaluate_batch(&[p])?;
        Some((evals[0].encode(), proof))
    }

    fn rotate_epoch(&self) {
        let now = current_epoch(self.config.epoch_secs);
        let mut epoch = self.epoch.lock().unwrap();
        if now != *epoch {
            *epoch = now;
            self.spent.lock().unwrap().clear();
        }
    }

    /// Spend a token and accept a packet. Double-spend is rejected.
    /// The relay never logs the token, the packet, or a client address.
    pub fn submit(&self, packet_bytes: &[u8], token: &SpendToken) -> Result<(), RelayError> {
        if !self.config.ram_only || self.config.disk_logs {
            return Err(RelayError::Config);
        }
        if packet_bytes.len() != PACKET_LEN {
            return Err(RelayError::BadPacket);
        }
        // Re-evaluate the token: the relay checks the VOPRF output
        // without learning who minted it.
        let expected = voprf::evaluate(&self.voprf, &token.input).ok_or(RelayError::BadToken)?;
        if !shoal_crypto::ct_eq(&expected, &token.output) {
            return Err(RelayError::BadToken);
        }
        self.rotate_epoch();
        let nf = token.nullifier();
        {
            let mut spent = self.spent.lock().unwrap();
            if !spent.insert(nf) {
                return Err(RelayError::DoubleSpend);
            }
        }
        let packet = PqPacket::from_bytes(packet_bytes).ok_or(RelayError::BadPacket)?;
        match self
            .mix
            .process(&packet)
            .map_err(|_| RelayError::BadPacket)?
        {
            PqProcessed::Forward { packet, .. } => {
                let mut rng = shoal_net::rng::ChaChaRng::from_os();
                self.mix_queue
                    .lock()
                    .unwrap()
                    .enqueue(packet.to_bytes(), 0.0, &mut rng);
                Ok(())
            }
            PqProcessed::Deliver { payload } => {
                self.delivered.lock().unwrap().push(payload);
                Ok(())
            }
            PqProcessed::Drop => Ok(()),
        }
    }

    pub fn take_delivered(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.delivered.lock().unwrap())
    }

    pub fn spent_count(&self) -> usize {
        self.spent.lock().unwrap().len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    BadPacket,
    BadToken,
    DoubleSpend,
    Config,
    Unreachable,
}

fn current_epoch(epoch_secs: u64) -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs.checked_div(epoch_secs).unwrap_or(0)
}

/// Shared handle for tests that spawn more than one relay.
pub type SharedRelay = Arc<BlindRelay>;
