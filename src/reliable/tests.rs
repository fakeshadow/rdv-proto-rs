use super::*;
use crate::{
    decode_datagram,
    transport::{Budgets, Receiver, decode_station_payload},
};
fn binding() -> Binding {
    Binding {
        outgoing: Direction {
            source: 0x31,
            destination: 0x32,
            session: 4,
            field_14: 0x01020304,
            checksum_seed: ChecksumSeed::U8(0),
        },
        incoming: Direction {
            source: 0x32,
            destination: 0x31,
            session: 9,
            field_14: 0x05060708,
            checksum_seed: ChecksumSeed::U8(0),
        },
    }
}
fn policy() -> Policy {
    Policy {
        window: 4,
        max_buffered: 512,
        max_message: 32,
        fragment_payload: 3,
        retry_ms: 10,
        adaptive: None,
        max_attempts: 3,
        lifetime_ms: 100,
    }
}
fn sender(first: u16) -> Sender {
    Sender::new(binding(), first, policy(), Limits::default(), *b"abcde", 0).unwrap()
}
fn ack(sequence: u16, fragment: u8) -> Frame<'static> {
    Frame {
        source: 0x32,
        destination: 0x31,
        kind: 2,
        flags: 8,
        session: 9,
        field_14: 0x05060708,
        sequence,
        connection_signature: None,
        fragment: Some(fragment),
        payload: &[],
    }
}
#[test]
fn adaptive_samples_clamp_backoff_without_moving_existing_deadlines() {
    let mut p = policy();
    p.adaptive = Some(Adaptive {
        min_ms: 5,
        max_ms: 40,
    });
    p.max_attempts = 4;
    p.lifetime_ms = 120;
    let mut sender = Sender::new(binding(), 1, p, Limits::default(), *b"abcde", 0).unwrap();
    sender.enqueue(b"abc", 0).unwrap();
    let first = sender.poll(0).unwrap();
    sender.observe_round_trip(crate::heartbeat::RoundTrip {
        latest_ms: u64::MAX,
        smoothed_ms: u64::MAX,
        variation_ms: u64::MAX,
        samples: 1,
    });
    assert_eq!(sender.retry_ms, 40);
    assert!(sender.poll(9).unwrap().is_empty());
    assert_eq!(sender.poll(10).unwrap(), first); // Already promised ten, not forty.
    assert!(sender.poll(49).unwrap().is_empty());
    assert_eq!(sender.poll(50).unwrap(), first); // Linear backoff capped at forty.
    sender.observe_round_trip(crate::heartbeat::RoundTrip {
        latest_ms: 0,
        smoothed_ms: 0,
        variation_ms: 0,
        samples: 2,
    });
    assert_eq!(sender.retry_ms, 5);
    assert!(sender.poll(89).unwrap().is_empty());
    assert_eq!(sender.poll(90).unwrap(), first);
    assert!(sender.poll(109).unwrap().is_empty());
    assert!(sender.poll(110).is_err()); // Attempt cap still terminal.
    assert!(sender.is_closed());
    assert_eq!(sender.buffered_bytes(), 0);
}
#[test]
fn adaptive_policy_validation_lifetime_and_fixed_fallback() {
    for adaptive in [
        Adaptive {
            min_ms: 0,
            max_ms: 10,
        },
        Adaptive {
            min_ms: 11,
            max_ms: 20,
        },
        Adaptive {
            min_ms: 5,
            max_ms: 9,
        },
        Adaptive {
            min_ms: 5,
            max_ms: 101,
        },
    ] {
        let mut p = policy();
        p.adaptive = Some(adaptive);
        assert!(Sender::new(binding(), 1, p, Limits::default(), *b"abcde", 0).is_err());
    }
    let mut fixed = sender(1);
    fixed.observe_round_trip(crate::heartbeat::RoundTrip {
        latest_ms: 30,
        smoothed_ms: 30,
        variation_ms: 20,
        samples: 1,
    });
    assert_eq!(fixed.retry_ms, 10);
    let mut p = policy();
    p.adaptive = Some(Adaptive {
        min_ms: 5,
        max_ms: 100,
    });
    p.max_attempts = 10;
    let mut sender = Sender::new(binding(), 1, p, Limits::default(), *b"abcde", 0).unwrap();
    sender.disconnect(None, 0).unwrap();
    let wire = sender.poll(0).unwrap();
    sender.observe_round_trip(crate::heartbeat::RoundTrip {
        latest_ms: 40,
        smoothed_ms: 40,
        variation_ms: 40,
        samples: 1,
    });
    assert_eq!(sender.poll(10).unwrap(), wire);
    assert!(sender.poll(99).unwrap().is_empty());
    assert!(sender.poll(100).is_err()); // RTT does not extend absolute lifetime.
    assert_eq!(sender.buffered_bytes(), 0);
}
#[test]
fn independent_ack_bytes_and_peer_fields() {
    let b = binding();
    let mut incoming = ack(0x1234, 7);
    incoming.flags = 0x30;
    let wire = b.data_ack(&incoming, Limits::default()).unwrap();
    // LE words044a3231,01020304,00071234; tail00. Sum05534769; byte fold=0x08.
    assert_eq!(
        wire,
        [0x31, 0x32, 0x4a, 4, 4, 3, 2, 1, 0x34, 0x12, 7, 0, 0, 0x08]
    );
    incoming.flags = 8;
    assert!(b.data_ack(&incoming, Limits::default()).is_err());
    incoming.flags = 0x30;
    incoming.session = 4;
    assert!(b.data_ack(&incoming, Limits::default()).is_err());
}
#[test]
fn fragment_number_rollover_preserves_terminal_zero() {
    let mut p = policy();
    p.window = 300;
    p.max_message = 300;
    p.max_buffered = 8192;
    p.fragment_payload = 1;
    let mut s = Sender::new(binding(), 100, p, Limits::default(), *b"abcde", 0).unwrap();
    let message = vec![42; 257];
    s.enqueue(&message, 0).unwrap();
    let packets = s.poll(0).unwrap();
    let mut seeds = [None; 9];
    seeds[3] = Some(0);
    let mut receiver = Receiver::new(4, 100, Budgets::default()).unwrap();
    let mut messages = Vec::new();
    for (index, packet) in packets.iter().enumerate() {
        let frames = decode_datagram(packet, Limits::default(), &seeds).unwrap();
        if index >= 254 {
            assert_eq!(frames[0].fragment, Some([255, 1, 0][index - 254]));
        }
        let payload = decode_station_payload(&frames[0], b"abcde", 300).unwrap();
        messages.extend(receiver.receive(&frames[0], &payload, 0).unwrap().messages);
    }
    assert_eq!(messages, [message]);
}
#[test]
fn ack_cannot_retire_unsent_or_wrong_binding_fragment() {
    let mut s = sender(0);
    s.enqueue(b"abc", 0).unwrap();
    assert!(s.acknowledge(&ack(0, 0), 0).is_err());
    s.poll(0).unwrap();
    for change in 0..7 {
        let mut a = ack(0, 0);
        match change {
            0 => a.source ^= 1,
            1 => a.destination ^= 1,
            2 => a.session ^= 1,
            3 => a.field_14 ^= 1,
            4 => a.fragment = Some(1),
            5 => a.payload = b"x",
            _ => a.flags = 0x28,
        }
        assert!(s.acknowledge(&a, 1).is_err());
        assert_eq!(s.pending_count(), 1);
    }
    assert!(s.acknowledge(&ack(0, 0), 1).unwrap());
    assert!(!s.acknowledge(&ack(0, 0), 1).unwrap());
}
#[test]
fn atomic_budgets_window_gap_and_sequence_exhaustion() {
    let mut s = sender(0);
    assert!(s.enqueue(b"abcdefghijklm", 0).is_err());
    assert_eq!(s.allocated, 0);
    s.enqueue(b"abcdefghijkl", 0).unwrap();
    s.poll(0).unwrap();
    for (n, f) in [(1, 2), (2, 3), (3, 0)] {
        s.acknowledge(&ack(n, f), 0).unwrap();
    }
    assert!(s.enqueue(b"a", 0).is_err()); // Oldest gap still consumes window.
    s.acknowledge(&ack(0, 1), 0).unwrap();
    s.allocated = 65536;
    assert!(s.enqueue(b"a", 0).is_err());
    assert_eq!(s.pending_count(), 0);
    let mut p = policy();
    p.max_buffered = 20;
    let mut s = Sender::new(binding(), 0, p, Limits::default(), *b"abcde", 0).unwrap();
    assert!(s.enqueue(b"abcdef", 0).is_err());
    assert_eq!(s.buffered_bytes(), 0);
    assert_eq!(s.allocated, 0);
}
#[test]
fn deadlines_attempts_clock_reversal_and_close_are_terminal() {
    let mut s = sender(0);
    s.enqueue(b"abc", 0).unwrap();
    for t in [0, 10, 20] {
        assert_eq!(s.poll(t).unwrap().len(), 1);
    }
    assert!(s.poll(30).is_err());
    assert!(s.is_closed());
    assert_eq!(s.buffered_bytes(), 0);
    assert!(s.enqueue(b"a", 31).is_err());
    assert!(s.acknowledge(&ack(0, 0), 31).is_err());
    let mut s = sender(0);
    s.enqueue(b"abc", 0).unwrap();
    assert!(s.poll(100).is_err());
    let mut s = sender(0);
    s.enqueue(b"abc", 10).unwrap();
    assert!(s.poll(9).is_err());
    assert!(s.is_closed());
    let mut s = sender(0);
    s.enqueue(b"abc", 0).unwrap();
    s.close();
    assert_eq!(s.buffered_bytes(), 0);
}
