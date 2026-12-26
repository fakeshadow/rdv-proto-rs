use super::*;

#[test]
fn independently_written_hermes_rv_request_success_and_failure() {
    // Hand-assembled request: protocol="P" (2+2=4B), flag=1 (1B), call_id=7 (4B),
    // method="P::M" (2+5=7B), class_versions count=1 (4B) + ("C", version=1) (2+2+2=6B),
    // body=[0xaa, 0xbb] (2B) => total body length = 28 bytes (0x1c).
    let raw_req: Vec<u8> = vec![
        28, 0, 0, 0, // outer length = 28
        2, 0, b'P', 0, // protocol = "P"
        1, // direction = request
        7, 0, 0, 0, // call_id = 7
        5, 0, b'P', b':', b':', b'M', 0, // method = "P::M"
        1, 0, 0, 0, // class_versions.len() = 1
        2, 0, b'C', 0, // class name = "C"
        1, 0, // class version = 1
        0xaa, 0xbb, // body
    ];
    let encoded_req = request(
        b"P",
        7,
        b"P::M",
        &[ClassVersion {
            name: b"C",
            version: 1,
        }],
        &[0xaa, 0xbb],
        128,
    )
    .unwrap();
    assert_eq!(encoded_req, raw_req);
    assert_eq!(
        decode(&raw_req, 128, 1).unwrap(),
        vec![Message::Request {
            header: RequestHeader {
                protocol: b"P",
                call_id: 7,
                method: b"P::M",
                class_versions: vec![ClassVersion {
                    name: b"C",
                    version: 1,
                }],
            },
            body: &[0xaa, 0xbb],
        }]
    );

    // Hand-assembled success response: NO class_versions map; method carries '*' suffix.
    // protocol="P" (4B) + flag=0 (1B) + status=1 (1B) + call_id=7 (4B) +
    // method="P::M*" (2+6=8B) + body="ok" (2B) => body len = 20 bytes.
    let raw_ok: Vec<u8> = vec![
        20, 0, 0, 0, // outer length = 20
        2, 0, b'P', 0, // protocol = "P"
        0, // direction = response
        1, // status = success
        7, 0, 0, 0, // call_id = 7
        6, 0, b'P', b':', b':', b'M', b'*', 0, // method = "P::M*"
        b'o', b'k', // body
    ];
    assert_eq!(success(b"P", 7, b"P::M", b"ok", 128).unwrap(), raw_ok);
    assert_eq!(
        decode(&raw_ok, 128, 1).unwrap(),
        vec![Message::Success {
            protocol: b"P",
            call_id: 7,
            method: b"P::M",
            body: b"ok",
        }]
    );

    // Hand-assembled error response: error_code BEFORE call_id, no method string.
    // protocol="P" (4B) + flag=0 (1B) + status=0 (1B) + error=0x80010002 (4B) + call_id=7 (4B) = 14B.
    let raw_err: Vec<u8> = vec![
        14, 0, 0, 0, // outer length = 14
        2, 0, b'P', 0, // protocol = "P"
        0, // direction = response
        0, // status = failure
        2, 0, 1, 0x80, // error = 0x80010002
        7, 0, 0, 0, // call_id = 7
    ];
    assert_eq!(failure(b"P", 7, 0x8001_0002, 128).unwrap(), raw_err);
    assert_eq!(
        decode(&raw_err, 128, 1).unwrap(),
        vec![Message::Failure {
            protocol: b"P",
            call_id: 7,
            error: 0x8001_0002,
        }]
    );
}

#[test]
fn rejects_missing_star_duplicates_truncation_and_limits() {
    let req = request(
        b"SimpleAuthenticationProtocol",
        1,
        b"SimpleAuthenticationProtocol::LoginWithToken_V2",
        &[
            ClassVersion {
                name: b"ClientVersionInfo",
                version: 1,
            },
            ClassVersion {
                name: b"RVConnectionData",
                version: 1,
            },
        ],
        b"payload",
        512,
    )
    .unwrap();
    for len in 0..req.len() {
        assert!(decode(&req[..len], 512, 1).is_err());
    }
    assert_eq!(decode(&req.repeat(2), 512, 1), Err(Error::Limit));
    assert_eq!(decode(&req.repeat(2), 512, 2).unwrap().len(), 2);

    // Duplicate DDL class-version names fail closed on both encode and decode.
    assert_eq!(
        request(
            b"P",
            1,
            b"P::M",
            &[
                ClassVersion {
                    name: b"Dup",
                    version: 1,
                },
                ClassVersion {
                    name: b"Dup",
                    version: 2,
                },
            ],
            &[],
            128,
        ),
        Err(Error::Noncanonical)
    );

    // Success response without trailing '*' is rejected.
    let no_star: Vec<u8> = vec![
        17, 0, 0, 0, 2, 0, b'P', 0, 0, 1, 7, 0, 0, 0, 5, 0, b'P', b':', b':', b'M', 0,
    ];
    assert_eq!(decode(&no_star, 128, 1), Err(Error::Noncanonical));

    // Error response with trailing garbage is rejected.
    let trailing_err: Vec<u8> = vec![
        15, 0, 0, 0, 2, 0, b'P', 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 0xff,
    ];
    assert_eq!(decode(&trailing_err, 128, 1), Err(Error::Noncanonical));

    // Method with trailing '*' rejected in request/success inputs.
    assert_eq!(
        request(b"P", 1, b"P::M*", &[], &[], 128),
        Err(Error::Noncanonical)
    );
    assert_eq!(
        success(b"P", 1, b"P::M*", &[], 128),
        Err(Error::Noncanonical)
    );

    // Name exceeding 0xff wire cap rejected.
    assert_eq!(success(b"P", 1, &[b'a'; 254], &[], 512), Err(Error::Limit));
    assert!(success(b"P", 1, &[b'a'; 253], &[], 512).is_ok());
}
