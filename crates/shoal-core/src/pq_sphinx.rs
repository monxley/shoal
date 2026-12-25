//! PQ-Sphinx: fixed-size layered onion packets whose payload is a
//! uniform 2048-byte cell. Each hop derives a hybrid key from
//! X25519 and ML-KEM-768, then BLAKE3 supplies the KDF, stream
//! cipher, and MAC. After a hop peels one layer the packet is the
//! same length, so a relay learns neither the sender–recipient
//! pairing nor the packet's position on the path.

use shoal_crypto::blake3;
use shoal_crypto::ml_kem::{self, CT_LEN, EK_LEN};
use shoal_crypto::x25519::SecretKey;
use shoal_crypto::{fill_random, secure_zero};

/// Uniform cell / dummy-cell size on the wire.
pub const CELL_LEN: usize = 2048;
/// Mix node id length.
pub const NODE_ID_LEN: usize = 16;
/// Truncated BLAKE3 MAC length.
pub const MAC_LEN: usize = 16;
/// Maximum path length. Unused hops are filled so every packet is identical.
pub const MAX_HOPS: usize = 3;
/// Per-hop routing block: next-hop id + next-hop MAC.
const HOP_META: usize = NODE_ID_LEN + MAC_LEN;
/// Routing header length.
const BETA_LEN: usize = MAX_HOPS * HOP_META;
/// Remaining ML-KEM ciphertexts after the current hop.
const KEM_TAIL_LEN: usize = (MAX_HOPS - 1) * CT_LEN;
/// X25519 group element.
const ALPHA_LEN: usize = 32;

/// Fixed on-the-wire packet length. Every hop sees this many bytes.
pub const PACKET_LEN: usize = ALPHA_LEN + CT_LEN + KEM_TAIL_LEN + BETA_LEN + MAC_LEN + CELL_LEN;

/// Exit marker: this hop recovers the cell payload.
pub const DEST_MARKER: [u8; NODE_ID_LEN] = [0xff; NODE_ID_LEN];
/// Drop-cover marker: exit discards the cell.
pub const DROP_MARKER: [u8; NODE_ID_LEN] = [0xfd; NODE_ID_LEN];

/// Public hop description a sender routes through.
#[derive(Clone)]
pub struct PqHop {
    pub id: [u8; NODE_ID_LEN],
    pub x25519_public: [u8; 32],
    pub kem_ek: Vec<u8>,
}

/// A mix that can peel one PQ-Sphinx layer.
pub struct PqMix {
    x25519: SecretKey,
    kem_dk: Vec<u8>,
    kem_ek: Vec<u8>,
    id: [u8; NODE_ID_LEN],
    x25519_public: [u8; 32],
}

impl Drop for PqMix {
    fn drop(&mut self) {
        secure_zero(&mut self.kem_dk);
    }
}

impl PqMix {
    /// Deterministic node from a 32-byte seed (tests / persisted mix keys).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let x25519 = SecretKey::from_bytes(*seed);
        let x25519_public = x25519.public_key();
        let d = blake3::derive_key("shoal/pq-sphinx/kem-d", seed);
        let z = blake3::derive_key("shoal/pq-sphinx/kem-z", seed);
        let kp = ml_kem::keygen_internal(&d, &z);
        let mut id = [0u8; NODE_ID_LEN];
        let mut id_in = Vec::with_capacity(32 + kp.ek.len());
        id_in.extend_from_slice(&x25519_public);
        id_in.extend_from_slice(&kp.ek);
        id.copy_from_slice(&blake3::hash(&id_in)[..NODE_ID_LEN]);
        PqMix {
            x25519,
            kem_dk: kp.dk,
            kem_ek: kp.ek,
            id,
            x25519_public,
        }
    }

    pub fn public_hop(&self) -> PqHop {
        PqHop {
            id: self.id,
            x25519_public: self.x25519_public,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn id(&self) -> [u8; NODE_ID_LEN] {
        self.id
    }

    /// Peel one layer. Returns either a forward or a delivered cell.
    pub fn process(&self, packet: &PqPacket) -> Result<PqProcessed, PqSphinxError> {
        let ss_x = self.x25519.diffie_hellman(&packet.alpha);
        if ss_x == [0u8; 32] {
            return Err(PqSphinxError::Degenerate);
        }
        if packet.kem_ct.len() != CT_LEN {
            return Err(PqSphinxError::BadMac);
        }
        let ss_k = ml_kem::decapsulate(&self.kem_dk, &packet.kem_ct);
        let keys = HopKeys::derive(&ss_x, &ss_k);

        let mut mac_input = Vec::with_capacity(CT_LEN + KEM_TAIL_LEN + BETA_LEN);
        mac_input.extend_from_slice(&packet.kem_ct);
        mac_input.extend_from_slice(&packet.kem_tail);
        mac_input.extend_from_slice(&packet.beta);
        let expected = mac(&keys.mu, &mac_input);
        if !shoal_crypto::ct_eq(&expected, &packet.gamma) {
            return Err(PqSphinxError::BadMac);
        }

        let mut tail = packet.kem_tail;
        blake3::xor_stream(&keys.kem, b"kem-tail", &mut tail);
        let mut beta = packet.beta;
        blake3::xor_stream(&keys.rho, b"beta", &mut beta);

        let mut next_id = [0u8; NODE_ID_LEN];
        next_id.copy_from_slice(&beta[..NODE_ID_LEN]);
        let mut next_gamma = [0u8; MAC_LEN];
        next_gamma.copy_from_slice(&beta[NODE_ID_LEN..HOP_META]);
        let mut next_beta = [0u8; BETA_LEN];
        next_beta[..BETA_LEN - HOP_META].copy_from_slice(&beta[HOP_META..]);
        // Sphinx filler: the shifted-out tail is the hop PRG so the
        // header stays BETA_LEN bytes at every hop.
        let beta_stream = prg(&keys.rho, b"beta", BETA_LEN + HOP_META);
        next_beta[BETA_LEN - HOP_META..].copy_from_slice(&beta_stream[BETA_LEN..]);

        let mut cell = packet.cell;
        lioness_decrypt(&keys.pi, &mut cell);

        if next_id == DEST_MARKER || next_id == DROP_MARKER {
            let payload = unpad_cell(&cell)?;
            if next_id == DROP_MARKER {
                return Ok(PqProcessed::Drop);
            }
            return Ok(PqProcessed::Deliver { payload });
        }

        // Next hop's ML-KEM ciphertext is the first slot of the peeled tail.
        let mut next_ct = vec![0u8; CT_LEN];
        next_ct.copy_from_slice(&tail[..CT_LEN]);
        let mut next_tail = [0u8; KEM_TAIL_LEN];
        next_tail[..KEM_TAIL_LEN - CT_LEN].copy_from_slice(&tail[CT_LEN..]);
        let kem_stream = prg(&keys.kem, b"kem-tail", KEM_TAIL_LEN + CT_LEN);
        next_tail[KEM_TAIL_LEN - CT_LEN..].copy_from_slice(&kem_stream[KEM_TAIL_LEN..]);

        let blinding = blinding_scalar(&packet.alpha, &keys.hybrid);
        let next_alpha = SecretKey::from_bytes(blinding).diffie_hellman(&packet.alpha);

        Ok(PqProcessed::Forward {
            next: next_id,
            packet: Box::new(PqPacket {
                alpha: next_alpha,
                kem_ct: next_ct,
                kem_tail: next_tail,
                beta: next_beta,
                gamma: next_gamma,
                cell,
            }),
        })
    }
}

/// Result of peeling one layer.
pub enum PqProcessed {
    Forward {
        next: [u8; NODE_ID_LEN],
        packet: Box<PqPacket>,
    },
    Deliver {
        payload: Vec<u8>,
    },
    Drop,
}

/// Fixed-size PQ-Sphinx packet.
#[derive(Clone)]
pub struct PqPacket {
    pub alpha: [u8; 32],
    pub kem_ct: Vec<u8>,
    pub kem_tail: [u8; KEM_TAIL_LEN],
    pub beta: [u8; BETA_LEN],
    pub gamma: [u8; MAC_LEN],
    pub cell: [u8; CELL_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSphinxError {
    BadPathLength,
    MessageTooLong,
    BadMac,
    Degenerate,
    BadPadding,
    BadHopKey,
}

impl core::fmt::Display for PqSphinxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            PqSphinxError::BadPathLength => "path must be 1..=MAX_HOPS mixes",
            PqSphinxError::MessageTooLong => "message too long for a 2 KiB cell",
            PqSphinxError::BadMac => "header MAC verification failed",
            PqSphinxError::Degenerate => "degenerate shared secret",
            PqSphinxError::BadPadding => "malformed cell padding",
            PqSphinxError::BadHopKey => "hop ML-KEM public key has the wrong length",
        };
        f.write_str(s)
    }
}

impl std::error::Error for PqSphinxError {}

impl PqPacket {
    /// Seal `message` into a packet routed through `path`. The last hop
    /// is the exit that recovers the payload.
    pub fn seal(path: &[PqHop], message: &[u8]) -> Result<PqPacket, PqSphinxError> {
        Self::seal_with_marker(path, message, DEST_MARKER)
    }

    /// Seal a drop-cover cell (same wire size as a real packet).
    pub fn seal_drop(path: &[PqHop]) -> Result<PqPacket, PqSphinxError> {
        Self::seal_with_marker(path, b"shoal/loopix/drop", DROP_MARKER)
    }

    fn seal_with_marker(
        path: &[PqHop],
        message: &[u8],
        marker: [u8; NODE_ID_LEN],
    ) -> Result<PqPacket, PqSphinxError> {
        let nu = path.len();
        if nu == 0 || nu > MAX_HOPS {
            return Err(PqSphinxError::BadPathLength);
        }
        for hop in path {
            if hop.kem_ek.len() != EK_LEN {
                return Err(PqSphinxError::BadHopKey);
            }
        }

        let mut ephemeral = [0u8; 32];
        fill_random(&mut ephemeral);
        let (alphas, hybrids, kem_cts) = hybrid_chain(&ephemeral, path)?;

        let keys: Vec<HopKeys> = hybrids.iter().map(HopKeys::from_hybrid).collect();
        let (beta, gamma, kem_tail) = build_header(path, &keys, &kem_cts, marker);

        let mut cell = pad_cell(message)?;
        for k in keys.iter().rev() {
            lioness_encrypt(&k.pi, &mut cell);
        }

        Ok(PqPacket {
            alpha: alphas[0],
            kem_ct: kem_cts[0].clone(),
            kem_tail,
            beta,
            gamma,
            cell,
        })
    }

    pub fn to_bytes(&self) -> [u8; PACKET_LEN] {
        let mut out = [0u8; PACKET_LEN];
        let mut o = 0;
        out[o..o + 32].copy_from_slice(&self.alpha);
        o += 32;
        out[o..o + CT_LEN].copy_from_slice(&self.kem_ct);
        o += CT_LEN;
        out[o..o + KEM_TAIL_LEN].copy_from_slice(&self.kem_tail);
        o += KEM_TAIL_LEN;
        out[o..o + BETA_LEN].copy_from_slice(&self.beta);
        o += BETA_LEN;
        out[o..o + MAC_LEN].copy_from_slice(&self.gamma);
        o += MAC_LEN;
        out[o..o + CELL_LEN].copy_from_slice(&self.cell);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<PqPacket> {
        if bytes.len() != PACKET_LEN {
            return None;
        }
        let mut o = 0;
        let mut alpha = [0u8; 32];
        alpha.copy_from_slice(&bytes[o..o + 32]);
        o += 32;
        let kem_ct = bytes[o..o + CT_LEN].to_vec();
        o += CT_LEN;
        let mut kem_tail = [0u8; KEM_TAIL_LEN];
        kem_tail.copy_from_slice(&bytes[o..o + KEM_TAIL_LEN]);
        o += KEM_TAIL_LEN;
        let mut beta = [0u8; BETA_LEN];
        beta.copy_from_slice(&bytes[o..o + BETA_LEN]);
        o += BETA_LEN;
        let mut gamma = [0u8; MAC_LEN];
        gamma.copy_from_slice(&bytes[o..o + MAC_LEN]);
        o += MAC_LEN;
        let mut cell = [0u8; CELL_LEN];
        cell.copy_from_slice(&bytes[o..o + CELL_LEN]);
        Some(PqPacket {
            alpha,
            kem_ct,
            kem_tail,
            beta,
            gamma,
            cell,
        })
    }
}

struct HopKeys {
    hybrid: [u8; 32],
    rho: [u8; 32],
    mu: [u8; 32],
    pi: [u8; 32],
    kem: [u8; 32],
}

impl HopKeys {
    fn derive(ss_x: &[u8; 32], ss_k: &[u8; 32]) -> Self {
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(ss_x);
        ikm[32..].copy_from_slice(ss_k);
        let hybrid = blake3::derive_key("shoal/pq-sphinx/hybrid", &ikm);
        Self::from_hybrid(&hybrid)
    }

    fn from_hybrid(hybrid: &[u8; 32]) -> Self {
        HopKeys {
            hybrid: *hybrid,
            rho: blake3::derive_key("shoal/pq-sphinx/rho", hybrid),
            mu: blake3::derive_key("shoal/pq-sphinx/mu", hybrid),
            pi: blake3::derive_key("shoal/pq-sphinx/pi", hybrid),
            kem: blake3::derive_key("shoal/pq-sphinx/kem", hybrid),
        }
    }
}

type HybridChain = (Vec<[u8; 32]>, Vec<[u8; 32]>, Vec<Vec<u8>>);

fn hybrid_chain(ephemeral: &[u8; 32], path: &[PqHop]) -> Result<HybridChain, PqSphinxError> {
    let mut alphas = Vec::with_capacity(path.len());
    let mut hybrids = Vec::with_capacity(path.len());
    let mut kem_cts = Vec::with_capacity(path.len());
    let mut blindings: Vec<[u8; 32]> = Vec::new();

    let mut alpha = SecretKey::from_bytes(*ephemeral).public_key();
    for hop in path {
        alphas.push(alpha);
        let mut ss_x = SecretKey::from_bytes(*ephemeral).diffie_hellman(&hop.x25519_public);
        for b in &blindings {
            ss_x = SecretKey::from_bytes(*b).diffie_hellman(&ss_x);
        }
        if ss_x == [0u8; 32] {
            return Err(PqSphinxError::Degenerate);
        }
        let (ct, ss_k) = ml_kem::encapsulate(&hop.kem_ek);
        let keys = HopKeys::derive(&ss_x, &ss_k);
        hybrids.push(keys.hybrid);
        kem_cts.push(ct);
        let b = blinding_scalar(&alpha, &keys.hybrid);
        blindings.push(b);
        alpha = SecretKey::from_bytes(b).diffie_hellman(&alpha);
    }
    Ok((alphas, hybrids, kem_cts))
}

fn prg(key: &[u8; 32], domain: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::xof_keyed(key, domain, &mut out);
    out
}

fn xor_prg(key: &[u8; 32], domain: &[u8], data: &mut [u8]) {
    let ks = prg(key, domain, data.len());
    for (b, k) in data.iter_mut().zip(ks.iter()) {
        *b ^= k;
    }
}

/// Sphinx filler for a shifting header of `block` bytes per hop.
fn filler(keys: &[HopKeys], rho: bool, header_len: usize, block: usize) -> Vec<u8> {
    let nu = keys.len();
    let mut filler = vec![0u8; nu.saturating_sub(1) * block];
    for (i, k) in keys.iter().enumerate().take(nu.saturating_sub(1)) {
        let key = if rho { &k.rho } else { &k.kem };
        let domain: &[u8] = if rho { b"beta" } else { b"kem-tail" };
        let stream = prg(key, domain, header_len + block);
        let start = header_len - i * block;
        let piece_len = (i + 1) * block;
        for j in 0..piece_len {
            filler[j] ^= stream[start + j];
        }
    }
    filler
}

fn build_header(
    path: &[PqHop],
    keys: &[HopKeys],
    kem_cts: &[Vec<u8>],
    marker: [u8; NODE_ID_LEN],
) -> ([u8; BETA_LEN], [u8; MAC_LEN], [u8; KEM_TAIL_LEN]) {
    let nu = path.len();
    let last = nu - 1;
    let beta_filler = filler(keys, true, BETA_LEN, HOP_META);
    let kem_filler = filler(keys, false, KEM_TAIL_LEN, CT_LEN);

    // Exit hop: (marker ‖ pad) XOR PRG, with the filler in the shifted tail.
    let mut beta = [0u8; BETA_LEN];
    let prefix_len = BETA_LEN - last * HOP_META;
    let mut prefix = vec![0u8; prefix_len];
    prefix[..NODE_ID_LEN].copy_from_slice(&marker);
    let stream = prg(&keys[last].rho, b"beta", prefix_len);
    for i in 0..prefix_len {
        beta[i] = prefix[i] ^ stream[i];
    }
    if last > 0 {
        beta[prefix_len..].copy_from_slice(&beta_filler);
    }

    let mut kem_tail = [0u8; KEM_TAIL_LEN];
    let kem_prefix_len = KEM_TAIL_LEN - last * CT_LEN;
    let mut kem_prefix = vec![0u8; kem_prefix_len];
    fill_random(&mut kem_prefix);
    let kstream = prg(&keys[last].kem, b"kem-tail", kem_prefix_len);
    for i in 0..kem_prefix_len {
        kem_tail[i] = kem_prefix[i] ^ kstream[i];
    }
    if last > 0 {
        kem_tail[kem_prefix_len..].copy_from_slice(&kem_filler);
    }

    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(&kem_cts[last]);
    mac_input.extend_from_slice(&kem_tail);
    mac_input.extend_from_slice(&beta);
    let mut gamma = mac(&keys[last].mu, &mac_input);

    for i in (0..last).rev() {
        let mut plain_tail = [0u8; KEM_TAIL_LEN];
        plain_tail[..CT_LEN].copy_from_slice(&kem_cts[i + 1]);
        plain_tail[CT_LEN..].copy_from_slice(&kem_tail[..KEM_TAIL_LEN - CT_LEN]);
        kem_tail = plain_tail;
        xor_prg(&keys[i].kem, b"kem-tail", &mut kem_tail);

        let mut plain_beta = [0u8; BETA_LEN];
        plain_beta[..NODE_ID_LEN].copy_from_slice(&path[i + 1].id);
        plain_beta[NODE_ID_LEN..HOP_META].copy_from_slice(&gamma);
        plain_beta[HOP_META..].copy_from_slice(&beta[..BETA_LEN - HOP_META]);
        beta = plain_beta;
        xor_prg(&keys[i].rho, b"beta", &mut beta);

        mac_input.clear();
        mac_input.extend_from_slice(&kem_cts[i]);
        mac_input.extend_from_slice(&kem_tail);
        mac_input.extend_from_slice(&beta);
        gamma = mac(&keys[i].mu, &mac_input);
    }
    (beta, gamma, kem_tail)
}

fn blinding_scalar(alpha: &[u8; 32], hybrid: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(alpha);
    input[32..].copy_from_slice(hybrid);
    blake3::derive_key("shoal/pq-sphinx/blind", &input)
}

fn mac(key: &[u8; 32], data: &[u8]) -> [u8; MAC_LEN] {
    let full = blake3::keyed_hash(key, data);
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&full[..MAC_LEN]);
    out
}

const LION_L: usize = 32;

fn lion_subkeys(pi: &[u8; 32]) -> [[u8; 32]; 4] {
    [
        blake3::derive_key("shoal/pq-sphinx/lion/k1", pi),
        blake3::derive_key("shoal/pq-sphinx/lion/k2", pi),
        blake3::derive_key("shoal/pq-sphinx/lion/k3", pi),
        blake3::derive_key("shoal/pq-sphinx/lion/k4", pi),
    ]
}

fn lioness_encrypt(pi: &[u8; 32], block: &mut [u8; CELL_LEN]) {
    let [k1, k2, k3, k4] = lion_subkeys(pi);
    let (l, r) = block.split_at_mut(LION_L);
    xor32(l, &k1);
    blake3::xor_stream(&l_key(l), b"lion-s", r);
    xor32(l, &k1);
    let h = blake3::keyed_hash(&k2, r);
    for i in 0..32 {
        l[i] ^= h[i];
    }
    xor32(l, &k3);
    blake3::xor_stream(&l_key(l), b"lion-s", r);
    xor32(l, &k3);
    let h = blake3::keyed_hash(&k4, r);
    for i in 0..32 {
        l[i] ^= h[i];
    }
}

fn lioness_decrypt(pi: &[u8; 32], block: &mut [u8; CELL_LEN]) {
    let [k1, k2, k3, k4] = lion_subkeys(pi);
    let (l, r) = block.split_at_mut(LION_L);
    let h = blake3::keyed_hash(&k4, r);
    for i in 0..32 {
        l[i] ^= h[i];
    }
    xor32(l, &k3);
    blake3::xor_stream(&l_key(l), b"lion-s", r);
    xor32(l, &k3);
    let h = blake3::keyed_hash(&k2, r);
    for i in 0..32 {
        l[i] ^= h[i];
    }
    xor32(l, &k1);
    blake3::xor_stream(&l_key(l), b"lion-s", r);
    xor32(l, &k1);
}

fn l_key(l: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k.copy_from_slice(l);
    k
}

fn xor32(l: &mut [u8], k: &[u8; 32]) {
    for i in 0..32 {
        l[i] ^= k[i];
    }
}

fn pad_cell(message: &[u8]) -> Result<[u8; CELL_LEN], PqSphinxError> {
    if message.len() + 4 > CELL_LEN {
        return Err(PqSphinxError::MessageTooLong);
    }
    let mut out = [0u8; CELL_LEN];
    out[..4].copy_from_slice(&(message.len() as u32).to_le_bytes());
    out[4..4 + message.len()].copy_from_slice(message);
    Ok(out)
}

fn unpad_cell(cell: &[u8; CELL_LEN]) -> Result<Vec<u8>, PqSphinxError> {
    let len = u32::from_le_bytes(cell[..4].try_into().unwrap()) as usize;
    if len + 4 > CELL_LEN {
        return Err(PqSphinxError::BadPadding);
    }
    Ok(cell[4..4 + len].to_vec())
}

/// Route `packet` through `mixes` in order (tests / in-process relays).
pub fn unwrap_path(mixes: &[PqMix], mut packet: PqPacket) -> Result<Vec<u8>, PqSphinxError> {
    for mix in mixes {
        match mix.process(&packet)? {
            PqProcessed::Forward { packet: next, .. } => packet = *next,
            PqProcessed::Deliver { payload } => return Ok(payload),
            PqProcessed::Drop => return Ok(Vec::new()),
        }
    }
    Err(PqSphinxError::BadPathLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mixes(n: usize) -> Vec<PqMix> {
        (0..n)
            .map(|i| PqMix::from_seed(&[(i as u8).wrapping_add(1); 32]))
            .collect()
    }

    #[test]
    fn packet_len_is_fixed_and_cell_is_2kib() {
        assert_eq!(CELL_LEN, 2048);
        let m = mixes(3);
        let path: Vec<_> = m.iter().map(|x| x.public_hop()).collect();
        let pkt = PqPacket::seal(&path, b"hello").unwrap();
        assert_eq!(pkt.to_bytes().len(), PACKET_LEN);
        assert_eq!(pkt.cell.len(), CELL_LEN);
    }

    #[test]
    fn three_hop_unwrap_recovers_the_cell() {
        let m = mixes(3);
        let path: Vec<_> = m.iter().map(|x| x.public_hop()).collect();
        let pkt = PqPacket::seal(&path, b"meet at dawn").unwrap();
        let got = unwrap_path(&m, pkt).unwrap();
        assert_eq!(got, b"meet at dawn");
    }

    #[test]
    fn drop_cover_is_discarded_at_the_exit() {
        let m = mixes(2);
        let path: Vec<_> = m.iter().map(|x| x.public_hop()).collect();
        let pkt = PqPacket::seal_drop(&path).unwrap();
        let real = PqPacket::seal(&path, b"real").unwrap();
        assert_eq!(pkt.to_bytes().len(), real.to_bytes().len());
        assert!(unwrap_path(&m, pkt).unwrap().is_empty());
    }
}
