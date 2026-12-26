use super::*;
use crate::hermes_rv::rv::Message;

#[test]
fn notification_event_json_and_rv_roundtrip() {
    let limits = DdlLimits::default();
    let source = Guid::parse_str("11223344-5566-7788-99aa-bbccddeeff00").unwrap();
    let target = Guid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();

    let mut params = BTreeMap::new();
    params.insert("majortype".to_owned(), NotificationParam::Int(7));
    params.insert("minortype".to_owned(), NotificationParam::Int(3));
    params.insert(
        "param1".to_owned(),
        NotificationParam::String(target.to_string()),
    );
    params.insert("param2".to_owned(), NotificationParam::Int(42));
    params.insert("param3".to_owned(), NotificationParam::Int(1));
    params.insert("active".to_owned(), NotificationParam::Bool(true));

    let json = NotificationJson {
        facility: "GameSession".to_owned(),
        code: 1001,
        params,
    };
    let event = NotificationEvent::from_json(source, &json, limits).unwrap();
    let wire = event.encode_request(9, limits, 4_096).unwrap();

    let msgs = rv::decode(&wire, 4_096, 4).unwrap();
    let [Message::Request { header, body }] = msgs.as_slice() else {
        panic!("expected single RV request");
    };
    assert_eq!(header.protocol, PROTOCOL_NAME);
    assert_eq!(header.method, METHOD_PROCESS_NOTIFICATION_EVENT_V1);
    assert_eq!(header.call_id, 9);
    assert!(header.class_versions.is_empty());

    let decoded = NotificationEvent::decode_request(header, body, limits).unwrap();
    assert_eq!(decoded, event);
    assert_eq!(decoded.parse_json(limits).unwrap(), json);

    // Client mandatory empty success reply ("...ProcessNotificationEvent_V1*").
    let reply_wire = NotificationEvent::encode_success_reply(9, 4_096).unwrap();
    let reply_msgs = rv::decode(&reply_wire, 4_096, 4).unwrap();
    let [
        Message::Success {
            protocol,
            call_id,
            method,
            body,
        },
    ] = reply_msgs.as_slice()
    else {
        panic!("expected single RV success");
    };
    assert_eq!(*protocol, PROTOCOL_NAME);
    assert_eq!(*call_id, 9);
    assert_eq!(*method, METHOD_PROCESS_NOTIFICATION_EVENT_V1);
    NotificationEvent::decode_success_reply(body).unwrap();
    assert_eq!(
        NotificationEvent::decode_success_reply(&[0x01]),
        Err(Error::Noncanonical)
    );
}

#[test]
fn notification_accepts_optional_class_version_and_rejects_unknown() {
    let limits = DdlLimits::default();
    let event = NotificationEvent {
        source: Guid::ZERO,
        payload: Some(br#"{"facility":"WorldDanceFloor","code":0}"#.to_vec()),
    };
    let body = event.encode_body(limits, 256).unwrap();

    let with_class = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_PROCESS_NOTIFICATION_EVENT_V1,
        class_versions: NOTIFICATION_EVENT_CLASS_VERSIONS.to_vec(),
    };
    assert_eq!(
        NotificationEvent::decode_request(&with_class, &body, limits).unwrap(),
        event
    );

    let wrong_class = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_PROCESS_NOTIFICATION_EVENT_V1,
        class_versions: vec![ClassVersion {
            name: b"Other",
            version: 1,
        }],
    };
    assert_eq!(
        NotificationEvent::decode_request(&wrong_class, &body, limits),
        Err(Error::Noncanonical)
    );
}

#[test]
fn notification_json_escapes_and_strict_cjson_validation() {
    let limits = DdlLimits::default();
    let mut params = BTreeMap::new();
    params.insert(
        "string".to_owned(),
        NotificationParam::String("hi \"world\" \\\n\t\x01".to_owned()),
    );
    params.insert("neg".to_owned(), NotificationParam::Int(-17));
    params.insert("flag".to_owned(), NotificationParam::Bool(false));

    let json = NotificationJson {
        facility: "GameSession".to_owned(),
        code: -5,
        params,
    };
    let raw = json.to_json_bytes(limits).unwrap();
    let parsed = NotificationJson::parse_json_bytes(&raw, limits).unwrap();
    assert_eq!(parsed, json);

    // Pretty-printed JSON with empty params object and Unicode escape.
    let pretty =
        br#" { "facility" : "GameSession" , "code" : 7 , "params" : { "msg" : "A\u0042\uD83D\uDE00" } } "#;
    let parsed_pretty = NotificationJson::parse_json_bytes(pretty, limits).unwrap();
    assert_eq!(parsed_pretty.facility, "GameSession");
    assert_eq!(parsed_pretty.code, 7);
    assert_eq!(
        parsed_pretty.params.get("msg"),
        Some(&NotificationParam::String("AB😀".to_owned()))
    );

    // Reject missing facility or code, null/array/object/float param values,
    // duplicate keys, trailing garbage, and embedded NUL escapes.
    for bad in [
        br#"{"code":1}"#.as_slice(),
        br#"{"facility":"GameSession"}"#,
        br#"{"facility":"","code":1}"#,
        br#"{"facility":"GameSession","code":1,"params":{"x":null}}"#,
        br#"{"facility":"GameSession","code":1,"params":{"x":[1,2]}}"#,
        br#"{"facility":"GameSession","code":1,"params":{"x":{}}}"#,
        br#"{"facility":"GameSession","code":1,"params":{"x":1.5}}"#,
        br#"{"facility":"GameSession","code":1,"params":{"a":1,"a":2}}"#,
        br#"{"facility":"GameSession","code":1,"extra":2}"#,
        br#"{"facility":"GameSession","code":1} trailing"#,
        br#"{"facility":"GameSession","code":1,"params":{"x":"a\u0000b"}}"#,
    ] {
        assert!(
            NotificationJson::parse_json_bytes(bad, limits).is_err(),
            "expected rejection for {:?}",
            std::str::from_utf8(bad)
        );
    }

    // Param count budget enforcement.
    let tiny = DdlLimits {
        max_list_items: 1,
        ..limits
    };
    assert_eq!(
        NotificationJson::parse_json_bytes(
            br#"{"facility":"GameSession","code":1,"params":{"a":1,"b":2}}"#,
            tiny
        ),
        Err(Error::Limit)
    );
}
