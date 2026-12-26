use super::*;
fn policy() -> Policy {
    Policy {
        max_calls: 4,
        max_pending: 2,
        max_message: 64,
        timeout_ms: 10,
    }
}
#[test]
fn success_failure_and_duplicates_are_correlated_without_storing_bodies() {
    let mut calls = Outgoing::new(policy(), 7, 0).unwrap();
    let first = calls.begin(200, 15, b"x", 0x800f, 0).unwrap();
    assert_eq!(
        first.wire,
        [12, 0, 0, 0, 255, 200, 0, 7, 0, 0, 0, 15, 0, 0, 0, b'x']
    );
    let second = calls.begin(83, 1, b"y", 0x8001, 1).unwrap();
    let reply = rmc::success(200, 7, 0x800f, b"ok", 64).unwrap();
    for invalid in [
        rmc::success(83, 7, 0x800f, b"ok", 64).unwrap(),
        rmc::success(200, 7, 0x8001, b"ok", 64).unwrap(),
        rmc::failure(200, 99, 1, 64).unwrap(),
        first.wire.clone(),
        [reply.as_slice(), reply.as_slice()].concat(),
    ] {
        assert!(calls.receive(&invalid, 2).is_err());
    }
    assert_eq!(calls.pending_count(), 2);
    assert!(
        matches!(calls.receive(&reply, 3).unwrap(), Reply::Success { call, body: b"ok" } if call == first.call)
    );
    assert!(matches!(calls.receive(&reply, 4).unwrap(), Reply::Duplicate(c) if c == first.call));
    assert!(
        calls
            .receive(&rmc::success(200, 7, 0x800f, b"changed", 64).unwrap(), 4)
            .is_err()
    );
    let failed = rmc::failure(83, second.call.id, 0x80000001, 64).unwrap();
    assert!(
        matches!(calls.receive(&failed, 5).unwrap(), Reply::Failure { call, error: 0x80000001 } if call == second.call)
    );
    assert!(matches!(
        calls.receive(&failed, 5).unwrap(),
        Reply::Duplicate(_)
    ));
    assert_eq!(calls.pending_count(), 0);
    assert!(calls.poll(20).unwrap().is_empty());
}
#[test]
fn deadlines_cancellation_and_late_replies_never_reissue_ids() {
    let mut calls = Outgoing::new(policy(), 1, 0).unwrap();
    let first = calls.begin(10, 1, &[], 0x8001, 0).unwrap();
    let second = calls.begin(10, 1, &[], 0x8001, 2).unwrap();
    assert!(calls.begin(10, 1, &[], 0x8001, 2).is_err());
    let reply = rmc::success(10, 1, 0x8001, b"late", 64).unwrap();
    assert!(matches!(calls.receive(&reply, 10).unwrap(), Reply::Late(c) if c == first.call));
    calls.cancel(second.call, 10).unwrap();
    assert_eq!(calls.poll(11).unwrap(), vec![first.call]);
    assert!(calls.poll(12).unwrap().is_empty());
    let late = rmc::failure(10, 2, 7, 64).unwrap();
    assert!(matches!(calls.receive(&late, 12).unwrap(), Reply::Late(c) if c == second.call));
    assert!(calls.cancel(first.call, 12).is_err());
    assert_eq!(calls.begin(10, 1, &[], 0x8001, 12).unwrap().call.id, 3);
    assert_eq!(
        calls.poll(22).unwrap(),
        vec![Call {
            protocol: 10,
            id: 3
        }]
    );
    assert_eq!(calls.begin(10, 1, &[], 0x8001, 22).unwrap().call.id, 4);
    calls.poll(32).unwrap();
    assert!(calls.begin(10, 1, &[], 0x8001, 32).is_err());
}
#[test]
fn malformed_inputs_wrap_and_clock_reversal_fail_closed() {
    let mut calls = Outgoing::new(policy(), u32::MAX, 1).unwrap();
    assert!(calls.begin(200, 1, &[0; 64], 0x8001, 1).is_err());
    assert_eq!(calls.pending_count(), 0);
    let call = calls.begin(200, 1, &[], 0x8001, 1).unwrap().call;
    assert_eq!(call.id, u32::MAX);
    assert!(calls.begin(200, 1, &[], 0x8001, 1).is_err());
    calls.cancel(call, 2).unwrap();
    assert!(calls.begin(200, 1, &[], 0x8001, 2).is_err());
    assert!(calls.poll(1).is_err());
    assert!(calls.is_closed());
    assert_eq!(calls.pending_count(), 0);
    assert!(calls.poll(3).is_err());
    let mut overflow = Outgoing::new(policy(), 1, u64::MAX - 5).unwrap();
    assert!(overflow.begin(200, 1, &[], 0x8001, u64::MAX - 5).is_err());
    assert_eq!(overflow.pending_count(), 0);
}
#[test]
fn explicit_one_way_calls_consume_identities_without_pending_responses() {
    let mut calls = Outgoing::new(policy(), 1, 0).unwrap();
    let one = calls.begin_one_way(36, 4, b"event", 0).unwrap();
    assert_eq!(calls.pending_count(), 0);
    assert_eq!(one.wire, rmc::request(36, 1, 4, b"event", 64).unwrap());
    assert!(calls.cancel(one.call, 1).is_err());
    assert!(
        calls
            .receive(&rmc::success(36, 1, 0x8004, &[], 64).unwrap(), 1)
            .is_err()
    );
    assert!(calls.poll(20).unwrap().is_empty());
    assert_eq!(calls.begin(36, 5, &[], 0x8005, 20).unwrap().call.id, 2);
    calls.close();
    assert_eq!(calls.pending_count(), 0);
    assert!(calls.begin_one_way(36, 4, &[], 21).is_err());
}
