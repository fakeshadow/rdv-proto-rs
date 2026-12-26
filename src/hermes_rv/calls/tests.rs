use super::*;

fn policy() -> Policy {
    Policy {
        max_pending: 3,
        max_message: 256,
        pending_timeout_ms: 20,
    }
}

fn req(call: u32, body: &[u8]) -> Vec<u8> {
    rv::request(
        b"WorldDanceFloorProtocol",
        call,
        b"WorldDanceFloorProtocol::JoinDanceFloorCommunity_V1",
        &[],
        body,
        256,
    )
    .unwrap()
}

fn ok_resp(call: u32) -> Vec<u8> {
    rv::success(
        b"WorldDanceFloorProtocol",
        call,
        b"WorldDanceFloorProtocol::JoinDanceFloorCommunity_V1",
        b"ok",
        256,
    )
    .unwrap()
}

#[test]
fn pending_string_rv_requests_and_responses_are_correlated() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    let r = req(1, b"\x01\x00\x00\x00");
    assert!(calls.require_pending(&r, 0).is_err());
    assert_eq!(calls.begin(&r, 0).unwrap(), Admission::New);
    assert_eq!(calls.begin(&r, 1).unwrap(), Admission::Pending);
    calls.require_pending(&r, 1).unwrap();
    for bad in [
        ok_resp(2),
        rv::success(
            b"WorldDanceFloorProtocol",
            1,
            b"WorldDanceFloorProtocol::UpdateAndPoll_V1",
            b"ok",
            256,
        )
        .unwrap(),
        rv::failure(b"GSCustomProtocol", 1, 1, 256).unwrap(),
    ] {
        assert!(calls.complete(&bad, 2).is_err());
    }
    assert!(calls.begin(&req(1, b"\x02\x00\x00\x00"), 2).is_err());
    calls.complete(&ok_resp(1), 2).unwrap();
    assert!(calls.require_pending(&r, 2).is_err());
    assert!(calls.complete(&ok_resp(1), 2).is_err());
    assert!(!calls.has_pending());
}

#[test]
fn cancellation_one_way_failure_and_deadlines_behave_fail_closed() {
    let mut calls = Inbound::new(policy(), 0).unwrap();
    for i in 1..=3 {
        calls.begin(&req(i, &[]), 0).unwrap();
    }
    assert_eq!(calls.begin(&req(4, &[]), 0), Err(Error::Limit));
    calls.cancel(b"WorldDanceFloorProtocol", 1, 1).unwrap();
    assert!(calls.complete(&ok_resp(1), 1).is_err());
    calls
        .complete(
            &rv::failure(b"WorldDanceFloorProtocol", 2, 0x8001_0001, 256).unwrap(),
            1,
        )
        .unwrap();
    let one = req(5, b"notify");
    assert_eq!(calls.begin_one_way(&one, 2).unwrap(), OneWayAdmission::New);
    assert_eq!(
        calls.begin_one_way(&one, 3).unwrap(),
        OneWayAdmission::Pending
    );
    assert!(calls.complete(&ok_resp(5), 3).is_err());
    calls.complete_one_way(&one, 3).unwrap();
    assert!(calls.poll(20).is_err());
    assert!(calls.is_closed());
    assert!(!calls.has_pending());
}
