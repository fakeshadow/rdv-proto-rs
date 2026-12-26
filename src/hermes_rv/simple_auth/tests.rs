use super::*;
use crate::hermes_rv::ddl::Variant;
use crate::hermes_rv::rv::Message;

#[test]
fn login_with_token_v2_request_and_response_roundtrip() {
    let limits = DdlLimits::default();
    let req = LoginWithTokenV2Request {
        token: Some(b"synthetic-session-token".to_vec()),
        extra: Some(Vec::new()),
        version: ClientVersionInfo {
            major: 2,
            minor: 3,
            patch: 0,
            build: 94_531,
            custom: Variant::I64(0),
        },
        connection_data: RvConnectionData {
            regular_url: Some(Vec::new()),
            special_protocols: Vec::new(),
            special_url: Some(Vec::new()),
            field_78: 0,
        },
    };
    let wire_req = req.encode_request(1, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_req, 4_096, 4).unwrap();
    assert_eq!(msgs.len(), 1);
    let Message::Request { header, body } = &msgs[0] else {
        panic!("expected request");
    };
    assert_eq!(header.call_id, 1);
    let decoded = LoginWithTokenV2Request::decode_request(header, body, limits).unwrap();
    assert_eq!(decoded, req);

    // Response has NO leading qResult: starts immediately with 16-byte Hermes GUID.
    let resp = LoginWithTokenV2Response {
        principal_guid: Guid::ANONYMOUS_SENTINEL,
        connection_data: RvConnectionData {
            regular_url: Some(
                b"prudp:/address=127.0.0.1;port=21145;stream=3;sid=1;type=2;redirected=1".to_vec(),
            ),
            special_protocols: Vec::new(),
            special_url: None,
            field_78: 0,
        },
    };
    let wire_resp = resp.encode_success(1, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_resp, 4_096, 4).unwrap();
    let Message::Success {
        protocol,
        call_id,
        method,
        body,
    } = &msgs[0]
    else {
        panic!("expected success");
    };
    assert_eq!(*protocol, PROTOCOL_NAME);
    assert_eq!(*call_id, 1);
    assert_eq!(*method, METHOD_LOGIN_WITH_TOKEN_V2);
    // Verify first 16 bytes of response body are the swapped Hermes-JD ANONYMOUS_SENTINEL.
    assert_eq!(
        &body[..16],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x00]
    );
    let decoded_resp = LoginWithTokenV2Response::decode_body(body, limits).unwrap();
    assert_eq!(decoded_resp, resp);
}

#[test]
fn register_v1_request_and_response_roundtrip() {
    let limits = DdlLimits::default();
    let req = RegisterV1Request {
        station_urls: vec![Some(
            b"prudp:/address=192.0.2.10;port=3658;RVCID=1".to_vec(),
        )],
    };
    let wire_req = req.encode_request(2, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_req, 4_096, 4).unwrap();
    let Message::Request { header, body } = &msgs[0] else {
        panic!("expected request");
    };
    let decoded = RegisterV1Request::decode_request(header, body, limits).unwrap();
    assert_eq!(decoded, req);

    let resp = RegisterV1Response {
        result: QResult::OK,
        station_id: 1001,
        public_url: Some(b"prudp:/address=198.51.100.20;port=3658;PID=1001".to_vec()),
    };
    let wire_resp = resp.encode_success(2, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_resp, 4_096, 4).unwrap();
    let Message::Success {
        protocol,
        call_id,
        method,
        body,
    } = &msgs[0]
    else {
        panic!("expected success");
    };
    assert_eq!(*protocol, PROTOCOL_NAME);
    assert_eq!(*call_id, 2);
    assert_eq!(*method, METHOD_REGISTER_V1);
    let decoded_resp = RegisterV1Response::decode_body(body, limits).unwrap();
    assert_eq!(decoded_resp, resp);
}

#[test]
fn rejects_trailing_bytes_and_mismatched_class_versions() {
    let limits = DdlLimits::default();
    let mut body = RegisterV1Response {
        result: QResult::OK,
        station_id: 7,
        public_url: None,
    }
    .encode_body(limits, 256)
    .unwrap();
    body.push(0x99);
    assert_eq!(
        RegisterV1Response::decode_body(&body, limits),
        Err(Error::Noncanonical)
    );

    let wrong_versions = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_LOGIN_WITH_TOKEN_V2,
        class_versions: vec![ClassVersion {
            name: b"ClientVersionInfo",
            version: 2,
        }],
    };
    assert_eq!(
        LoginWithTokenV2Request::decode_request(&wrong_versions, &[], limits),
        Err(Error::Noncanonical)
    );

    let wrong_method = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_REGISTER_V1,
        class_versions: vec![ClassVersion {
            name: b"Unexpected",
            version: 1,
        }],
    };
    assert_eq!(
        RegisterV1Request::decode_request(&wrong_method, &[0, 0, 0, 0], limits),
        Err(Error::Noncanonical)
    );
}
