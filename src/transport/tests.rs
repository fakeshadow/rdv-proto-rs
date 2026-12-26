use super::*;
fn frame(seq: u16, fragment: u8) -> Frame<'static> {
    Frame {
        source: 0x31,
        destination: 0x32,
        kind: 2,
        flags: 0x30,
        session: 7,
        field_14: 0,
        sequence: seq,
        connection_signature: None,
        fragment: Some(fragment),
        payload: &[],
    }
}

#[test]
fn next_message_keeps_its_own_arrival_deadline_across_sequence_wrap() {
    let mut receiver = Receiver::new(
        7,
        65534,
        Budgets {
            assembly_timeout_ms: 10,
            ..Budgets::default()
        },
    )
    .unwrap();
    receiver.receive(&frame(65534, 1), b"A1", 0).unwrap();
    receiver.receive(&frame(0, 1), b"B1", 8).unwrap();
    let first = receiver.receive(&frame(65535, 0), b"A2", 9).unwrap();
    assert_eq!(first.messages, [b"A1A2"]);
    let second = receiver.receive(&frame(1, 0), b"B2", 10).unwrap();
    assert_eq!(second.messages, [b"B1B2"]);
    assert_eq!(receiver.buffered_bytes(), 0);
    receiver.poll(100).unwrap();
}

#[test]
fn queued_arrival_deadlines_survive_completion_progress_and_duplicates() {
    let mut receiver = Receiver::new(
        7,
        0,
        Budgets {
            assembly_timeout_ms: 10,
            ..Budgets::default()
        },
    )
    .unwrap();
    receiver.receive(&frame(0, 1), b"A1", 0).unwrap();
    // The terminal fragment arrived before the first fragment of B.
    receiver.receive(&frame(4, 0), b"B3", 7).unwrap();
    receiver.receive(&frame(2, 1), b"B1", 8).unwrap();
    let first = receiver.receive(&frame(1, 0), b"A2", 9).unwrap();
    assert_eq!(first.messages, [b"A1A2"]);
    receiver.poll(10).unwrap();
    assert!(receiver.receive(&frame(4, 0), b"B3", 15).unwrap().duplicate);
    assert!(receiver.receive(&frame(2, 1), b"B1", 16).unwrap().duplicate);
    assert!(receiver.receive(&frame(3, 2), b"B2", 17).is_err());
    assert!(receiver.is_closed());
    assert_eq!(receiver.buffered_bytes(), 0);
}

#[test]
fn draining_multiple_messages_preserves_the_remaining_gap_deadline() {
    let mut receiver = Receiver::new(
        7,
        0,
        Budgets {
            assembly_timeout_ms: 10,
            ..Budgets::default()
        },
    )
    .unwrap();
    receiver.receive(&frame(1, 0), b"B", 0).unwrap();
    receiver.receive(&frame(4, 0), b"D2", 5).unwrap();
    receiver.receive(&frame(2, 0), b"C", 8).unwrap();
    let delivered = receiver.receive(&frame(0, 0), b"A", 9).unwrap();
    assert_eq!(delivered.messages, [b"A", b"B", b"C"]);
    receiver.poll(10).unwrap();
    assert!(receiver.receive(&frame(4, 0), b"D2", 14).unwrap().duplicate);
    assert!(receiver.poll(15).is_err());
    assert_eq!(receiver.buffered_bytes(), 0);
}
#[test]
fn ordered_receive_allows_numeric_wrap_but_never_reuses_an_incarnation_id() {
    let first = 65530u16;
    let mut receiver = Receiver::new(7, first, Budgets::default()).unwrap();
    for offset in 0..65_536u32 {
        let seq = first.wrapping_add(offset as u16);
        assert_eq!(receiver.remaining_sequences(), 65_536 - offset);
        let delivery = receiver.receive(&frame(seq, 0), b"x", 0).unwrap();
        assert_eq!(delivery.messages, [b"x"]);
        assert!(!delivery.duplicate);
    }
    assert_eq!(receiver.remaining_sequences(), 0);
    assert!(!receiver.is_closed());
    // Lost final ACK may still be recovered, without delivering again.
    let retry = receiver
        .receive(&frame(first.wrapping_sub(1), 0), b"x", 1)
        .unwrap();
    assert!(retry.duplicate && retry.acknowledge && retry.messages.is_empty());
    assert!(
        receiver
            .receive(&frame(first, 0), b"old first frame", 2)
            .is_err()
    );
    assert!(receiver.is_closed());
    assert_eq!(receiver.buffered_bytes(), 0);
}

#[test]
fn reordered_frame_cannot_reserve_a_reused_sequence_ahead_of_exhaustion() {
    let mut receiver = Receiver::new(7, 10, Budgets::default()).unwrap();
    for offset in 0..65_534u32 {
        receiver
            .receive(&frame(10u16.wrapping_add(offset as u16), 0), &[], 0)
            .unwrap();
    }
    assert_eq!(receiver.remaining_sequences(), 2);
    assert!(
        receiver
            .receive(&frame(9, 0), b"final", 0)
            .unwrap()
            .messages
            .is_empty()
    );
    assert_eq!(receiver.buffered_bytes(), 5);
    // Sequence 10 is within the reorder window but beyond the final ID.
    assert!(receiver.receive(&frame(10, 0), b"replayed", 0).is_err());
    assert!(receiver.is_closed());
    assert_eq!(receiver.buffered_bytes(), 0);
    assert_eq!(receiver.remaining_sequences(), 0);
}

#[test]
fn fragment_corruption_session_limits_and_expiry_are_fatal_or_rejected() {
    let budgets = Budgets {
        max_message: 4,
        max_buffered: 8,
        assembly_timeout_ms: 10,
        ..Budgets::default()
    };
    let mut receiver = Receiver::new(7, 0, budgets).unwrap();
    let mut bad = frame(0, 1);
    bad.session = 8;
    assert!(receiver.receive(&bad, b"a", 0).is_err());
    receiver.receive(&frame(0, 1), b"abc", 0).unwrap();
    assert!(receiver.receive(&frame(1, 0), b"de", 1).is_err());
    assert!(receiver.receive(&frame(1, 0), b"d", 2).is_err());
    let mut receiver = Receiver::new(7, 0, budgets).unwrap();
    receiver.receive(&frame(1, 0), b"b", 0).unwrap();
    assert!(receiver.receive(&frame(0, 1), b"a", 10).is_err());
    let mut receiver = Receiver::new(7, 0, budgets).unwrap();
    assert!(receiver.receive(&frame(0, 2), b"a", 0).is_err());
}
#[test]
fn silent_expiry_clock_reversal_and_corruption_release_buffers() {
    let budget = Budgets {
        assembly_timeout_ms: 10,
        ..Budgets::default()
    };
    let mut r = Receiver::new(7, 0, budget).unwrap();
    r.receive(&frame(1, 0), b"buffered", 5).unwrap();
    assert_eq!(r.buffered_bytes(), 8);
    assert!(r.poll(15).is_err());
    assert!(r.is_closed());
    assert_eq!(r.buffered_bytes(), 0);
    let mut r = Receiver::new(7, 0, budget).unwrap();
    r.receive(&frame(0, 1), b"partial", 5).unwrap();
    assert!(r.poll(4).is_err());
    assert_eq!(r.buffered_bytes(), 0);
    let mut r = Receiver::new(7, 0, budget).unwrap();
    r.receive(&frame(0, 1), b"partial", 5).unwrap();
    assert!(r.receive(&frame(1, 3), b"bad fragment", 6).is_err());
    assert_eq!(r.buffered_bytes(), 0);
}
#[test]
fn station_and_secure_layers_preserve_message_order() {
    let station = [1, 2, 3, 4, 5];
    let secure = [3; 9];
    let request = crate::rmc::request(0x24, 1, 4, &[], 100).unwrap();
    let encrypted = encode_secure_stream(&request, &secure, 100).unwrap();
    let payload = encode_station_payload(&encrypted, &station, 100).unwrap();
    let mut frame = frame(0, 0);
    frame.payload = &payload;
    let decoded = decode_station_payload(&frame, &station, 100).unwrap();
    assert_eq!(decoded, encrypted);
    assert_eq!(
        decode_secure_stream(&decoded, &secure, 100).unwrap(),
        request
    );
    assert!(decode_secure_stream(&decoded, &[4; 9], 100).is_err());
}
