use super::*;
#[test]
fn independently_written_envelopes() {
    let req = [9, 0, 0, 0, 0xa4, 7, 0, 0, 0, 4, 0, 0, 0];
    assert_eq!(request(0x24, 7, 4, &[], 100).unwrap(), req);
    assert!(
        matches!(decode(&req, 100, 1).unwrap()[0], Message::Request { ref header, body } if header.method == 4 && body.is_empty())
    );
    let resp = [10, 0, 0, 0, 0x24, 1, 7, 0, 0, 0, 5, 0x80, 0, 0];
    assert_eq!(success(0x24, 7, 0x8005, &[], 100).unwrap(), resp);
    assert!(matches!(
        decode(&resp, 100, 1).unwrap()[0],
        Message::Success {
            method: 0x8005,
            body: [],
            ..
        }
    ));
    let err = [10, 0, 0, 0, 0x24, 0, 2, 0, 1, 0x80, 7, 0, 0, 0];
    assert_eq!(failure(0x24, 7, 0x80010002, 100).unwrap(), err);
    assert!(matches!(
        decode(&err, 100, 1).unwrap()[0],
        Message::Failure {
            error: 0x80010002,
            ..
        }
    ));
}
#[test]
fn bounded_coalescing_and_truncation() {
    let a = [9, 0, 0, 0, 0xa4, 7, 0, 0, 0, 4, 0, 0, 0];
    for len in 0..a.len() {
        assert!(decode(&a[..len], 100, 1).is_err());
    }
    assert_eq!(decode(&a.repeat(2), 100, 1), Err(Error::Limit));
    assert_eq!(decode(&a.repeat(2), 100, 2).unwrap().len(), 2);
    assert_eq!(decode(&a, 8, 1), Err(Error::Limit));
    let b = [11, 0, 0, 0, 0xff, 0x80, 0, 7, 0, 0, 0, 4, 0, 0, 0];
    assert!(
        matches!(decode(&b, 100, 1).unwrap()[0], Message::Request { ref header, .. } if header.protocol == 128)
    );
}
