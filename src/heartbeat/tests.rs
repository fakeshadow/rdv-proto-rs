use super::*;
#[test]
fn delayed_poll_has_no_catchup_burst_and_stale_ack_has_no_sample() {
    let mut s = State::new(
        Policy {
            interval_ms: 10,
            response_timeout_ms: 8,
        },
        1000,
        0,
    )
    .unwrap();
    assert_eq!(s.poll(9).unwrap(), None);
    assert_eq!(s.poll(100).unwrap(), Some(1));
    assert_eq!(s.poll(100).unwrap(), None);
    assert_eq!(s.acknowledge(2, 101), None);
    assert_eq!(s.acknowledge(1, 104), Some(4));
    assert_eq!(s.acknowledge(1, 105), None);
    assert_eq!(s.poll(110).unwrap(), Some(2));
    assert_eq!(s.acknowledge(2, 118), None); // Exact timeout is expired.
    assert_eq!(s.poll(120).unwrap(), Some(3));
    assert_eq!(s.acknowledge(2, 121), None);
    assert_eq!(s.acknowledge(3, 126), Some(6));
    assert_eq!(
        s.estimate(),
        Some(RoundTrip {
            latest_ms: 6,
            smoothed_ms: 4,
            variation_ms: 2,
            samples: 2
        })
    );
}
#[test]
fn probe_space_is_bounded_and_deadlines_do_not_overflow() {
    let p = Policy {
        interval_ms: 10,
        response_timeout_ms: 5,
    };
    for policy in [
        Policy {
            interval_ms: 0,
            response_timeout_ms: 0,
        },
        Policy {
            interval_ms: 10,
            response_timeout_ms: 11,
        },
        Policy {
            interval_ms: 100,
            response_timeout_ms: 1,
        },
    ] {
        assert!(State::new(policy, 100, 0).is_err());
    }
    assert!(State::new(p, 100, u64::MAX - 5).is_err());
    let mut s = State::new(p, 100, 0).unwrap();
    s.sent = 65534;
    assert_eq!(s.poll(10).unwrap(), Some(65535));
    assert_eq!(s.poll(20).unwrap(), Some(0));
    assert!(s.poll(30).is_err());
}
