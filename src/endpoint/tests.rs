use super::*;
use crate::{decode_datagram, encode_frame};
fn remote() -> SocketAddr {
    "127.0.0.1:30001".parse().unwrap()
}
fn binding() -> reliable::Binding {
    reliable::Binding {
        outgoing: reliable::Direction {
            source: 0x31,
            destination: 0x32,
            session: 8,
            field_14: 0x0a0b0c0d,
            checksum_seed: prudp::ChecksumSeed::U8(0),
        },
        incoming: reliable::Direction {
            source: 0x32,
            destination: 0x31,
            session: 7,
            field_14: 0x01020304,
            checksum_seed: prudp::ChecksumSeed::U8(0),
        },
    }
}
fn settings() -> Settings {
    Settings {
        profile: Profile::LegacyChecksum1Rc4,
        limits: Limits::default(),
        send: reliable::Policy {
            window: 8,
            max_buffered: 4096,
            max_message: 1024,
            fragment_payload: 3,
            retry_ms: 10,
            adaptive: None,
            max_attempts: 3,
            lifetime_ms: 100,
        },
        receive: transport::Budgets {
            assembly_timeout_ms: 25,
            ..transport::Budgets::default()
        },
        station_key: [1, 2, 3, 4, 5],
        disconnect_body: DisconnectBody::Empty,
        idle_timeout_ms: 200,
        lifetime_ms: 1000,
        disconnect_linger_ms: 30,
        heartbeat: None,
    }
}
fn pair(settings: Settings) -> (Endpoint, Endpoint) {
    let b = binding();
    (
        Endpoint::new(remote(), b, 65535, 100, settings, 0).unwrap(),
        Endpoint::new(
            remote(),
            reliable::Binding {
                outgoing: b.incoming,
                incoming: b.outgoing,
            },
            100,
            65535,
            settings,
            0,
        )
        .unwrap(),
    )
}
#[test]
fn sequence_budget_tracks_fragments_without_refunding_retries_or_acks() {
    let (mut server, mut client) = pair(settings());
    let initial = SequenceBudget {
        outgoing: 65_536,
        incoming: 65_536,
    };
    assert_eq!(server.sequence_budget(), initial);
    assert_eq!(client.sequence_budget(), initial);
    server.enqueue(b"abcdef", 0).unwrap();
    let frames = server.poll(0).unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(server.sequence_budget().outgoing, 65_534);
    assert_eq!(server.poll(10).unwrap(), frames);
    assert_eq!(server.sequence_budget().outgoing, 65_534);
    // Out-of-order admission does not move the contiguous receive cursor.
    let later = client.receive(remote(), &frames[1], 10).unwrap();
    assert!(later.messages.is_empty());
    assert_eq!(client.sequence_budget().incoming, 65_536);
    let first = client.receive(remote(), &frames[0], 10).unwrap();
    assert_eq!(first.messages, [b"abcdef"]);
    assert_eq!(client.sequence_budget().incoming, 65_534);
    for ack in later.datagrams.iter().chain(&first.datagrams) {
        server.receive(remote(), ack, 10).unwrap();
    }
    assert_eq!(server.sequence_budget().outgoing, 65_534);
    server.disconnect(None, 11).unwrap();
    assert_eq!(server.sequence_budget().outgoing, 65_533);
    server.close();
    assert_eq!(
        server.sequence_budget(),
        SequenceBudget {
            outgoing: 0,
            incoming: 0
        }
    );
}

#[test]
fn outgoing_rmc_survives_fragment_loss_without_completing_on_data_ack() {
    use crate::calls::{
        Admission, Inbound,
        outgoing::{Outgoing, Policy as OutPolicy, Reply},
    };
    let mut config = settings();
    config.send.fragment_payload = 8;
    let (mut initiator, mut responder) = pair(config);
    let mut outgoing = Outgoing::new(
        OutPolicy {
            max_calls: 4,
            max_pending: 2,
            max_message: 128,
            timeout_ms: 50,
        },
        1,
        0,
    )
    .unwrap();
    let mut incoming = Inbound::new(
        crate::calls::Policy {
            max_pending: 4,
            max_message: 128,
            pending_timeout_ms: 50,
        },
        0,
    )
    .unwrap();
    let call = outgoing.begin(200, 15, b"request", 0x800f, 0).unwrap();
    initiator.enqueue(&call.wire, 0).unwrap();
    let packets = initiator.poll(0).unwrap();
    assert!(packets.len() > 1);
    // Lose the first fragment and all initial ACKs; reorder the remainder.
    for packet in packets[1..].iter().rev() {
        assert!(
            responder
                .receive(remote(), packet, 0)
                .unwrap()
                .messages
                .is_empty()
        );
    }
    let retries = initiator.poll(10).unwrap();
    assert_eq!(retries, packets);
    let mut delivered = Vec::new();
    for packet in &retries {
        let output = responder.receive(remote(), packet, 10).unwrap();
        delivered.extend(output.messages);
        for ack in output.datagrams {
            assert!(
                initiator
                    .receive(remote(), &ack, 10)
                    .unwrap()
                    .messages
                    .is_empty()
            );
        }
    }
    assert_eq!(delivered, std::slice::from_ref(&call.wire));
    assert!(initiator.poll(10).unwrap().is_empty());
    assert_eq!(outgoing.pending_count(), 1); // Transport success is not the RPC result.
    assert_eq!(
        incoming.begin(&delivered[0], 0x800f, 10).unwrap(),
        Admission::New
    );
    let reply = crate::rmc::success(200, call.call.id, 0x800f, b"response", 128).unwrap();
    incoming.complete(&reply, 10).unwrap();
    responder.enqueue(&reply, 10).unwrap();
    let replies = responder.poll(10).unwrap();
    let mut result = Vec::new();
    for packet in &replies {
        // Lose response ACKs so the same encoded fragments will be retried.
        result.extend(initiator.receive(remote(), packet, 10).unwrap().messages);
    }
    assert_eq!(result, std::slice::from_ref(&reply));
    assert!(matches!(
        outgoing.receive(&result[0], 10).unwrap(),
        Reply::Success {
            body: b"response",
            ..
        }
    ));
    assert_eq!(outgoing.pending_count(), 0);
    assert_eq!(responder.poll(20).unwrap(), replies);
    for packet in &replies {
        let duplicate = initiator.receive(remote(), packet, 20).unwrap();
        assert!(duplicate.messages.is_empty());
        for ack in duplicate.datagrams {
            responder.receive(remote(), &ack, 20).unwrap();
        }
    }
    // ACK loss is handled by PRUDP without retaining a completed RMC call.
    assert!(!incoming.has_pending());
    assert!(responder.poll(20).unwrap().is_empty());
}
#[test]
fn independent_ping_bytes_and_binding_checks() {
    // Hand-computed LE word-fold checksum, not an encoder-produced fixture.
    let ping = [0x32, 0x31, 0x24, 7, 4, 3, 2, 1, 9, 0, 0xa1];
    let expected = [
        0x31, 0x32, 0x4c, 8, 0x0d, 0x0c, 0x0b, 0x0a, 9, 0, 0, 0, 0xee,
    ];
    let (mut server, _) = pair(settings());
    let other = "127.0.0.2:30001".parse().unwrap();
    assert!(server.receive(other, &ping, 999999).is_err());
    let got = server.receive(remote(), &ping, 1).unwrap();
    assert_eq!(got.datagrams, [expected]);
    assert!(got.messages.is_empty());
    assert!(!got.disconnected);
    let mut bad = ping;
    bad[3] = 9;
    bad[10] = crate::checksum(&bad[..10], 0);
    assert!(server.receive(remote(), &bad, 2).is_err());
    assert_eq!(
        server.receive(remote(), &ping, 2).unwrap().datagrams,
        [expected]
    );
}
#[test]
fn keepalives_allow_two_hours_but_sixty_seconds_of_silence_expires() {
    let mut config = settings();
    config.lifetime_ms = 0;
    config.idle_timeout_ms = 60000;
    let (mut server, _) = pair(config);
    let ping = [0x32, 0x31, 0x24, 7, 4, 3, 2, 1, 9, 0, 0xa1];
    for ms in (10000..=7200000).step_by(10000) {
        assert_eq!(
            server.receive(remote(), &ping, ms).unwrap().datagrams.len(),
            1
        );
        server.poll(ms).unwrap();
        assert!(!server.is_closed());
    }
    server.poll(7259999).unwrap();
    assert!(server.poll(7260000).is_err());
    assert!(server.is_finished());
}
#[test]
fn matched_ping_updates_future_retries_and_requires_heartbeat() {
    let mut config = settings();
    config.send.adaptive = Some(reliable::Adaptive {
        min_ms: 5,
        max_ms: 40,
    });
    assert!(Endpoint::new(remote(), binding(), 65535, 100, config, 0).is_err());
    config.heartbeat = Some(heartbeat::Policy {
        interval_ms: 10,
        response_timeout_ms: 8,
    });
    let (mut server, mut client) = pair(config);
    let ping = server.poll(10).unwrap().remove(0);
    let ack = client
        .receive(remote(), &ping, 10)
        .unwrap()
        .datagrams
        .remove(0);
    server.receive(remote(), &ack, 14).unwrap(); // RTT4, variation2 => retry12.
    server.enqueue(b"abc", 14).unwrap();
    let data = server.poll(14).unwrap().remove(0);
    let at25 = server.poll(25).unwrap();
    assert_eq!(at25.len(), 1); // Next PING only, DATA is not due yet.
    assert_eq!(at25[0][2] & 7, 4);
    assert_eq!(server.poll(26).unwrap(), std::slice::from_ref(&data));
    let reply = client.receive(remote(), &data, 26).unwrap();
    server.receive(remote(), &reply.datagrams[0], 26).unwrap();
    assert_eq!(server.round_trip().unwrap().samples, 1); // DATA ACK is not a sample.
    server.disconnect(None, 27).unwrap();
    let close = server.poll(27).unwrap();
    assert_eq!(close[0][2] & 7, 3);
    assert!(server.poll(38).unwrap().is_empty());
    assert_eq!(server.poll(39).unwrap(), close);
    assert!(server.round_trip().is_none());
}
#[test]
fn active_ping_bytes_rtt_and_data_sequences_are_independent() {
    let mut config = settings();
    config.heartbeat = Some(heartbeat::Policy {
        interval_ms: 10,
        response_timeout_ms: 8,
    });
    let (mut server, mut client) = pair(config);
    assert!(server.poll(9).unwrap().is_empty());
    let ping = server.poll(10).unwrap();
    // Independently calculated header/checksum; no DATA sequence consumed.
    assert_eq!(
        ping,
        [vec![
            0x31, 0x32, 0x64, 8, 0x0d, 0x0c, 0x0b, 0x0a, 1, 0, 0, 0, 0xfe
        ]]
    );
    let reply = client.receive(remote(), &ping[0], 10).unwrap();
    assert!(reply.messages.is_empty());
    assert_eq!(
        reply.datagrams,
        [vec![0x32, 0x31, 0x4c, 7, 4, 3, 2, 1, 1, 0, 0, 0, 0xc1]]
    );
    let sample = server.receive(remote(), &reply.datagrams[0], 14).unwrap();
    assert_eq!(sample.round_trip_ms, Some(4));
    assert_eq!(server.round_trip().unwrap().samples, 1);
    assert_eq!(
        server
            .receive(remote(), &reply.datagrams[0], 15)
            .unwrap()
            .round_trip_ms,
        None
    );
    server.enqueue(b"abc", 15).unwrap();
    let data = server.poll(15).unwrap();
    let mut seeds = [None; 9];
    seeds[3] = Some(0);
    let frame = decode_datagram(&data[0], config.limits, &seeds).unwrap();
    assert_eq!((frame[0].kind, frame[0].sequence), (2, 100));
    let got = client.receive(remote(), &data[0], 15).unwrap();
    assert_eq!(got.messages, [b"abc"]);
    server.receive(remote(), &got.datagrams[0], 15).unwrap();
    assert_eq!(server.round_trip().unwrap().samples, 1); // DATA ACK is not RTT.
    server.disconnect(None, 16).unwrap();
    assert!(server.round_trip().is_none());
    assert!(
        server
            .poll(20)
            .unwrap()
            .iter()
            .all(|p| decode_datagram(p, config.limits, &seeds).unwrap()[0].kind == 3)
    );
}
#[test]
fn expired_ping_acks_cannot_refresh_idle_and_corrupt_batch_cannot_sample() {
    let mut config = settings();
    config.idle_timeout_ms = 40;
    config.heartbeat = Some(heartbeat::Policy {
        interval_ms: 10,
        response_timeout_ms: 8,
    });
    let (mut server, mut client) = pair(config);
    let ping = server.poll(10).unwrap().remove(0);
    let ack = client
        .receive(remote(), &ping, 10)
        .unwrap()
        .datagrams
        .remove(0);
    let mut corrupt = ack.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let batch = [ack.clone(), corrupt].concat();
    assert!(matches!(
        server.receive(remote(), &batch, 11),
        Err(Error::Checksum)
    ));
    assert!(server.round_trip().is_none());
    assert_eq!(
        server.receive(remote(), &ack, 18).unwrap().round_trip_ms,
        None
    );
    assert_eq!(server.poll(20).unwrap().len(), 1);
    assert_eq!(
        server.receive(remote(), &ack, 21).unwrap().round_trip_ms,
        None
    );
    assert_eq!(server.poll(30).unwrap().len(), 1);
    assert!(server.poll(40).is_err()); // Unmatched ACKs did not refresh idle.
    assert!(server.is_closed());
    assert_eq!(server.buffered_bytes(), 0);
    assert!(server.round_trip().is_none());
}
#[test]
fn loss_reordering_wrap_and_graceful_disconnect_lost_ack() {
    let (mut server, mut client) = pair(settings());
    client.enqueue(b"abcdefghi", 0).unwrap();
    assert!(client.disconnect(None, 0).is_err()); // no implicit data loss
    let packets = client.poll(0).unwrap();
    for i in [2, 1] {
        let got = server.receive(remote(), &packets[i], 1).unwrap();
        assert!(got.messages.is_empty());
        client.receive(remote(), &got.datagrams[0], 1).unwrap();
    }
    let retries = client.poll(10).unwrap();
    assert_eq!(retries, packets[..1]);
    let got = server.receive(remote(), &retries[0], 10).unwrap();
    assert_eq!(got.messages, [b"abcdefghi"]);
    client.receive(remote(), &got.datagrams[0], 10).unwrap();
    client.disconnect(None, 11).unwrap();
    assert!(client.enqueue(b"late", 11).is_err());
    let close = client.poll(11).unwrap().remove(0);
    let got = server.receive(remote(), &close, 11).unwrap();
    assert!(got.disconnected && server.is_closed());
    assert!(!server.is_finished());
    assert_eq!(server.buffered_bytes(), got.datagrams[0].len());
    assert_eq!(client.poll(21).unwrap(), std::slice::from_ref(&close));
    let retry = server.receive(remote(), &close, 21).unwrap();
    assert_eq!(retry.datagrams, got.datagrams);
    assert!(
        client
            .receive(remote(), &retry.datagrams[0], 21)
            .unwrap()
            .disconnected
    );
    assert!(client.is_closed());
    assert!(client.is_finished());
    assert_eq!(client.buffered_bytes(), 0);
    // Cached ACK expires at original deadline, not last retry.
    assert!(server.poll(41).unwrap().is_empty());
    assert!(server.is_finished());
    assert_eq!(server.buffered_bytes(), 0);
    assert!(server.receive(remote(), &close, 41).is_err());
}
#[test]
fn coalesced_corruption_is_checked_before_delivery_or_ack() {
    let (mut server, mut client) = pair(settings());
    client.enqueue(b"abcdef", 0).unwrap();
    let packets = client.poll(0).unwrap();
    let good: Vec<u8> = packets.concat();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(matches!(
        server.receive(remote(), &bad, 1),
        Err(Error::Checksum)
    ));
    assert_eq!(server.buffered_bytes(), 0);
    let output = server.receive(remote(), &good, 2).unwrap();
    assert_eq!(output.messages, [b"abcdef"]);
    assert_eq!(output.datagrams.len(), 2);
    let duplicate = server.receive(remote(), &good, 3).unwrap();
    assert!(duplicate.messages.is_empty());
    assert_eq!(duplicate.datagrams, output.datagrams);
}
#[test]
fn silent_assembly_send_exhaustion_idle_and_reversal_close_both_directions() {
    let (mut server, mut client) = pair(settings());
    client.enqueue(b"abcdef", 0).unwrap();
    server.enqueue(b"reply", 0).unwrap();
    let packets = client.poll(0).unwrap();
    server.receive(remote(), &packets[1], 1).unwrap();
    assert!(server.buffered_bytes() > 3);
    assert!(server.poll(26).is_err());
    assert!(server.is_closed());
    assert_eq!(server.buffered_bytes(), 0);
    client.poll(10).unwrap();
    client.poll(20).unwrap();
    assert!(client.poll(30).is_err());
    assert!(client.is_closed());
    assert_eq!(client.buffered_bytes(), 0);
    let (mut server, _) = pair(settings());
    assert!(server.poll(200).is_err());
    assert!(server.is_closed());
    let (mut server, _) = pair(settings());
    server.poll(10).unwrap();
    assert!(server.poll(9).is_err());
    assert!(server.is_closed());
}
#[test]
fn disconnect_body_policy_simultaneous_close_and_changed_retry() {
    let mut config = settings();
    config.disconnect_body = DisconnectBody::OneByte;
    let (mut server, mut client) = pair(config);
    assert!(server.disconnect(None, 0).is_err());
    server.disconnect(Some(1), 0).unwrap();
    client.disconnect(Some(0), 0).unwrap();
    let s = server.poll(0).unwrap().remove(0);
    let c = client.poll(0).unwrap().remove(0);
    let received = server.receive(remote(), &c, 1).unwrap();
    assert!(received.disconnected);
    assert_eq!(server.buffered_bytes(), received.datagrams[0].len() + 1);
    assert!(client.receive(remote(), &s, 1).unwrap().disconnected);
    let (_, mut other) = pair(config);
    other.disconnect(Some(1), 0).unwrap();
    let changed = other.poll(0).unwrap().remove(0);
    assert!(server.receive(remote(), &changed, 2).is_err());
    assert!(server.receive(remote(), &c, 2).unwrap().disconnected);
}
#[test]
fn control_packets_do_not_deliver_application_data() {
    let (mut server, _) = pair(settings());
    let d = binding().incoming;
    for (kind, flags) in [(4, 0x70), (5, 0x40), (0, 0x60), (1, 0x70), (2, 0xf0)] {
        let wire = encode_frame(
            &Frame {
                source: d.source,
                destination: d.destination,
                session: d.session,
                field_14: d.field_14,
                kind,
                flags,
                sequence: 65535,
                fragment: if kind == 2 { Some(0) } else { None },
                connection_signature: if kind <= 1 { Some(0) } else { None },
                payload: &[],
            },
            Limits::default(),
            0,
        )
        .unwrap();
        assert!(server.receive(remote(), &wire, 0).is_err());
        assert!(!server.is_closed());
    }
}
