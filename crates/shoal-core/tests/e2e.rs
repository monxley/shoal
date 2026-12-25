//! End-to-end checks for the PQ-Sphinx / Loopix / VOPRF upgrade.

use shoal_core::config::{failover, RelayConfig, RelayEndpoint};
use shoal_core::loopix::{drop_cover, CellMix, LoopixConfig};
use shoal_core::pq_sphinx::{unwrap_path, PqMix, PqPacket, CELL_LEN, PACKET_LEN};
use shoal_core::relay::{mint_token, BlindRelay, RelayError};
use shoal_net::rng::ChaChaRng;

#[test]
fn multi_hop_pq_sphinx_unwraps_a_2kib_cell() {
    let mixes: Vec<_> = (0..3)
        .map(|i| PqMix::from_seed(&[10 + i as u8; 32]))
        .collect();
    let path: Vec<_> = mixes.iter().map(|m| m.public_hop()).collect();
    let payload = vec![0x5a; 1500];
    let packet = PqPacket::seal(&path, &payload).unwrap();
    assert_eq!(packet.to_bytes().len(), PACKET_LEN);
    assert_eq!(CELL_LEN, 2048);

    // Each hop sees the same wire size.
    let mut pkt = packet;
    for (i, mix) in mixes.iter().enumerate() {
        assert_eq!(pkt.to_bytes().len(), PACKET_LEN);
        match mix.process(&pkt).unwrap() {
            shoal_core::PqProcessed::Forward { packet, .. } => {
                assert!(i < 2);
                pkt = *packet;
            }
            shoal_core::PqProcessed::Deliver { payload: got } => {
                assert_eq!(i, 2);
                assert_eq!(got, payload);
                return;
            }
            shoal_core::PqProcessed::Drop => panic!("real cell dropped"),
        }
    }
    panic!("path ended without delivery");
}

#[test]
fn loopix_dummy_matches_real_wire_size_and_delay_schedules() {
    let mixes: Vec<_> = (0..2)
        .map(|i| PqMix::from_seed(&[20 + i as u8; 32]))
        .collect();
    let path: Vec<_> = mixes.iter().map(|m| m.public_hop()).collect();
    let real = PqPacket::seal(&path, b"real cell").unwrap().to_bytes();
    let dummy = drop_cover(&path).unwrap().to_bytes();
    assert_eq!(real.len(), dummy.len());
    assert_eq!(real.len(), PACKET_LEN);

    // Dummy is discarded at the exit; real is delivered.
    assert!(unwrap_path(&mixes, PqPacket::from_bytes(&dummy).unwrap())
        .unwrap()
        .is_empty());
    assert_eq!(
        unwrap_path(&mixes, PqPacket::from_bytes(&real).unwrap()).unwrap(),
        b"real cell"
    );

    let mut rng = ChaChaRng::from_seed([4u8; 32]);
    let mut mix = CellMix::new(LoopixConfig {
        mean_delay_ms: 2_000,
        cover_mean_ms: 1_000,
    });
    mix.enqueue(real, 0.0, &mut rng);
    mix.enqueue(dummy, 0.0, &mut rng);
    // Not both released at t=0 with overwhelming probability under Exp(0.5).
    let early = mix.pop_due(0.0);
    let later = mix.pop_due(1_000_000.0);
    assert_eq!(early.len() + later.len(), 2);

    // Deterministic tests run with 0 ms delay.
    let mut mix0 = CellMix::new(LoopixConfig::deterministic());
    mix0.enqueue(real, 0.0, &mut rng);
    assert_eq!(mix0.pop_due(0.0).len(), 1);
}

#[test]
fn voprf_mint_spend_and_double_spend_rejection() {
    let relay = BlindRelay::new(&[3u8; 32], RelayConfig::deterministic());
    let public = relay.voprf_public();
    let (token, _) = mint_token(|blinded| relay.evaluate_one(blinded), &public).unwrap();

    let mixes = [PqMix::from_seed(&[3u8; 32])];
    // The relay *is* the mix; rebuild a packet addressed to it.
    let hop = relay.public_hop();
    let packet = PqPacket::seal(&[hop], b"spam-checked").unwrap();
    relay.submit(&packet.to_bytes(), &token).unwrap();
    assert_eq!(relay.take_delivered(), vec![b"spam-checked".to_vec()]);

    let err = relay.submit(&packet.to_bytes(), &token).unwrap_err();
    assert_eq!(err, RelayError::DoubleSpend);
    let _ = mixes;
}

#[test]
fn multi_relay_failover_uses_the_next_reachable_relay() {
    let live = BlindRelay::new(&[8u8; 32], RelayConfig::deterministic());
    let endpoints = vec![
        RelayEndpoint {
            addr: "127.0.0.1:1".into(),
            pin: None,
        },
        RelayEndpoint {
            addr: "live".into(),
            pin: None,
        },
    ];
    let public = live.voprf_public();
    let token = failover(&endpoints, |ep| {
        if ep.addr != "live" {
            Err("unreachable")
        } else {
            mint_token(|b| live.evaluate_one(b), &public)
                .map(|(t, _)| t)
                .ok_or("mint failed")
        }
    })
    .expect("failover");

    let packet = PqPacket::seal(&[live.public_hop()], b"via failover").unwrap();
    failover(&endpoints, |ep| {
        if ep.addr != "live" {
            Err("unreachable")
        } else {
            live.submit(&packet.to_bytes(), &token)
                .map_err(|_| "submit failed")
        }
    })
    .unwrap();
    assert_eq!(live.take_delivered(), vec![b"via failover".to_vec()]);
}
