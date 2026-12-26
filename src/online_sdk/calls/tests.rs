use super::*;
fn policy() -> Policy {
    Policy {
        max_pending: 3,
        max_message: 64,
        pending_timeout_ms: 20,
    }
}
fn request(call: u32, body: &[u8]) -> Vec<u8> {
    rmc::request(200, call, 15, body, 64).unwrap()
}
fn response(call: u32) -> Vec<u8> {
    rmc::success(200, call, 0x800f, b"ok", 64).unwrap()
}
#[test]
fn completed_calls_release_capacity_without_a_lifetime_limit() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    for id in 1..=10_000 {
        assert_eq!(
            calls.begin(&request(id, b"a"), 0x800f, 0).unwrap(),
            Admission::New
        );
        calls.complete(&response(id), 0).unwrap();
        assert!(!calls.has_pending());
        assert!(!calls.inner.has_pending());
    }
    calls.poll(100).unwrap();
    assert_eq!(
        calls.begin(&request(1, b"b"), 0x800f, 100).unwrap(),
        Admission::New
    );
}
#[test]
fn pending_requests_and_responses_are_correlated() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    let req = request(1, b"a");
    assert!(calls.require_pending(&req, 0).is_err());
    assert_eq!(calls.begin(&req, 0x800f, 0).unwrap(), Admission::New);
    assert_eq!(calls.begin(&req, 0x800f, 1).unwrap(), Admission::Pending);
    calls.require_pending(&req, 1).unwrap();
    for bad in [
        response(2),
        rmc::success(200, 1, 0x8010, b"ok", 64).unwrap(),
        rmc::failure(201, 1, 1, 64).unwrap(),
    ] {
        assert!(calls.complete(&bad, 2).is_err());
    }
    assert!(calls.begin(&request(1, b"b"), 0x800f, 2).is_err());
    assert!(calls.begin(&req, 0x8010, 2).is_err());
    calls.complete(&response(1), 2).unwrap();
    assert!(calls.require_pending(&req, 2).is_err());
    assert!(calls.complete(&response(1), 2).is_err());
    assert!(!calls.has_pending());
}
#[test]
fn cancellation_releases_capacity_and_deadlines_still_close() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    for i in 1..=3 {
        calls.begin(&request(i, &[]), 0x800f, 0).unwrap();
    }
    assert_eq!(calls.begin(&request(4, &[]), 0x800f, 0), Err(Error::Limit));
    calls.cancel(200, 1, 1).unwrap();
    assert!(calls.complete(&response(1), 1).is_err());
    calls.begin(&request(4, &[]), 0x800f, 1).unwrap();
    assert_eq!(
        calls.begin(&request(2, &[]), 0x800f, 19).unwrap(),
        Admission::Pending
    );
    assert!(calls.poll(20).is_err());
    assert!(calls.is_closed());
    assert!(!calls.has_pending());
}
#[test]
fn one_way_completion_and_cancellation_release_entries() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    let req = request(1, b"event");
    assert_eq!(calls.begin_one_way(&req, 0).unwrap(), OneWayAdmission::New);
    assert_eq!(
        calls.begin_one_way(&req, 1).unwrap(),
        OneWayAdmission::Pending
    );
    assert!(calls.begin(&req, 0x800f, 1).is_err());
    assert!(calls.complete(&response(1), 1).is_err());
    assert!(calls.complete_one_way(&request(1, b"changed"), 1).is_err());
    calls.complete_one_way(&req, 2).unwrap();
    assert!(!calls.has_pending());
    calls.begin_one_way(&req, 2).unwrap();
    calls.cancel(200, 1, 2).unwrap();
    assert!(calls.complete_one_way(&req, 2).is_err());
    calls.close();
    assert!(calls.begin_one_way(&req, 2).is_err());
}
#[test]
fn failures_release_entries_and_clock_reversal_closes() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    calls.begin(&request(1, &[]), 0x800f, 0).unwrap();
    calls
        .complete(&rmc::failure(200, 1, 0x80000001, 64).unwrap(), 1)
        .unwrap();
    assert!(!calls.has_pending());
    assert!(calls.poll(0).is_err());
    assert!(calls.is_closed());
}
