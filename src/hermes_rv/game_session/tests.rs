use super::*;
use crate::hermes_rv::rv::Message;

#[test]
fn register_urls_v1_roundtrip_and_strict_checks() {
    let limits = DdlLimits::default();
    let req = RegisterUrlsV1Request {
        station_urls: vec![Some(b"prudp://dummyUrl".to_vec())],
    };
    let wire_req = req.encode_request(5, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_req, 4_096, 4).unwrap();
    let [Message::Request { header, body }] = msgs.as_slice() else {
        panic!("expected request");
    };
    assert_eq!(header.call_id, 5);
    assert!(header.class_versions.is_empty());
    assert_eq!(
        RegisterUrlsV1Request::decode_request(header, body, limits).unwrap(),
        req
    );

    let wire_resp = RegisterUrlsV1Response::encode_success(5, 4_096).unwrap();
    let resp_msgs = rv::decode(&wire_resp, 4_096, 4).unwrap();
    let [
        Message::Success {
            protocol,
            call_id,
            method,
            body,
        },
    ] = resp_msgs.as_slice()
    else {
        panic!("expected success");
    };
    assert_eq!(*protocol, PROTOCOL_NAME);
    assert_eq!(*call_id, 5);
    assert_eq!(*method, METHOD_REGISTER_URLS_V1);
    assert_eq!(
        RegisterUrlsV1Response::decode_body(body).unwrap(),
        RegisterUrlsV1Response
    );
    assert_eq!(
        RegisterUrlsV1Response::decode_body(&[0]),
        Err(Error::Noncanonical)
    );
}

#[test]
fn search_sessions_with_participants_v1_roundtrip_and_limits() {
    let limits = DdlLimits::default();
    let g1 = Guid::parse_str("10203040-5060-7080-90a0-b0c0d0e0f001").unwrap();
    let g2 = Guid::parse_str("10203040-5060-7080-90a0-b0c0d0e0f002").unwrap();

    let req = SearchSessionsWithParticipantsV1Request {
        session_type_id: 1,
        participant_guids: vec![g1, g2],
    };
    let wire_req = req.encode_request(6, limits, 4_096).unwrap();
    let msgs = rv::decode(&wire_req, 4_096, 4).unwrap();
    let [Message::Request { header, body }] = msgs.as_slice() else {
        panic!("expected request");
    };
    assert_eq!(
        header.class_versions.as_slice(),
        SEARCH_SESSIONS_WITH_PARTICIPANTS_V1_CLASS_VERSIONS
    );
    assert_eq!(
        SearchSessionsWithParticipantsV1Request::decode_request(header, body, limits).unwrap(),
        req
    );

    let resp = SearchSessionsWithParticipantsV1Response {
        results: vec![GameSessionSearchWithParticipantsResult {
            base: GameSessionSearchResult {
                key: GameSessionKey {
                    type_id: 1,
                    session_id: 777,
                },
                host_pid: g1,
                host_urls: vec![Some(b"prudp://dummyUrl".to_vec())],
                attributes: vec![
                    Property { id: 3, value: 0 },
                    Property { id: 5, value: 2 },
                    Property { id: 6, value: 3 },
                ],
            },
            participants: vec![g1, g2],
        }],
    };
    let wire_resp = resp.encode_success(6, limits, 4_096).unwrap();
    let resp_msgs = rv::decode(&wire_resp, 4_096, 4).unwrap();
    let [
        Message::Success {
            protocol,
            call_id,
            method,
            body,
        },
    ] = resp_msgs.as_slice()
    else {
        panic!("expected success");
    };
    assert_eq!(*protocol, PROTOCOL_NAME);
    assert_eq!(*call_id, 6);
    assert_eq!(*method, METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1);
    assert_eq!(
        SearchSessionsWithParticipantsV1Response::decode_body(body, limits).unwrap(),
        resp
    );

    let tiny = DdlLimits {
        max_list_items: 1,
        ..limits
    };
    assert_eq!(
        SearchSessionsWithParticipantsV1Response::decode_body(body, tiny),
        Err(Error::Limit)
    );

    // Reject trailing bytes and mismatched class-version maps.
    let mut bad_body = body.to_vec();
    bad_body.push(0xaa);
    assert_eq!(
        SearchSessionsWithParticipantsV1Response::decode_body(&bad_body, limits),
        Err(Error::Noncanonical)
    );
    let wrong_versions = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 6,
        method: METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1,
        class_versions: vec![ClassVersion {
            name: b"GameSessionKey",
            version: 1,
        }],
    };
    assert_eq!(
        SearchSessionsWithParticipantsV1Request::decode_request(&wrong_versions, &[], limits),
        Err(Error::Noncanonical)
    );
}
