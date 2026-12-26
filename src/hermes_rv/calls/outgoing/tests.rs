use super::*;

fn policy() -> Policy {
    Policy {
        max_calls: 4,
        max_pending: 2,
        max_message: 256,
        timeout_ms: 10,
    }
}

#[test]
fn outgoing_notification_correlation_duplicates_and_deadlines() {
    let mut calls = Outgoing::new(policy(), 7, 0).unwrap();
    let first = calls
        .begin(
            b"NotificationProtocol",
            b"NotificationProtocol::ProcessNotificationEvent_V1",
            &[ClassVersion {
                name: b"NotificationEvent",
                version: 1,
            }],
            b"evt",
            0,
        )
        .unwrap();
    let second = calls
        .begin(
            b"NotificationProtocol",
            b"NotificationProtocol::ProcessNotificationEvent_V1",
            &[],
            b"evt2",
            1,
        )
        .unwrap();
    assert_eq!(calls.pending_count(), 2);
    assert!(
        calls
            .begin(
                b"NotificationProtocol",
                b"NotificationProtocol::ProcessNotificationEvent_V1",
                &[],
                &[],
                1,
            )
            .is_err()
    );
    let reply = rv::success(
        b"NotificationProtocol",
        7,
        b"NotificationProtocol::ProcessNotificationEvent_V1",
        &[],
        256,
    )
    .unwrap();
    for bad in [
        rv::success(
            b"OtherProtocol",
            7,
            b"NotificationProtocol::ProcessNotificationEvent_V1",
            &[],
            256,
        )
        .unwrap(),
        rv::success(b"NotificationProtocol", 7, b"Other::Method", &[], 256).unwrap(),
        first.wire.clone(),
    ] {
        assert!(calls.receive(&bad, 2).is_err());
    }
    assert!(
        matches!(calls.receive(&reply, 3).unwrap(), Reply::Success { ref call, body: [] } if *call == first.call)
    );
    assert!(
        matches!(calls.receive(&reply, 4).unwrap(), Reply::Duplicate(ref c) if *c == first.call)
    );
    assert!(
        calls
            .receive(
                &rv::success(
                    b"NotificationProtocol",
                    7,
                    b"NotificationProtocol::ProcessNotificationEvent_V1",
                    b"changed",
                    256,
                )
                .unwrap(),
                4,
            )
            .is_err()
    );

    // Timeout second call and verify late reply never delivers its body.
    assert_eq!(calls.poll(11).unwrap(), vec![second.call.clone()]);
    assert!(calls.poll(12).unwrap().is_empty());
    let late = rv::failure(b"NotificationProtocol", second.call.id, 7, 256).unwrap();
    assert!(matches!(calls.receive(&late, 12).unwrap(), Reply::Late(ref c) if *c == second.call));

    // One-way call consumes identity without pending response.
    let one = calls
        .begin_one_way(
            b"NotificationProtocol",
            b"NotificationProtocol::Ping",
            &[],
            &[],
            12,
        )
        .unwrap();
    assert_eq!(calls.pending_count(), 0);
    assert!(calls.cancel(&one.call, 13).is_err());
    assert!(calls.poll(12).is_err());
    assert!(calls.is_closed());
}
