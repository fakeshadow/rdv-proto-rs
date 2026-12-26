use super::*;
use crate::hermes_rv::rv::{self, Message};

fn sample_guid() -> Guid {
    Guid::parse_str("11223344-5566-7788-99aa-bbccddeeff00").unwrap()
}

fn sample_key() -> UserContentKey {
    UserContentKey {
        type_id: 2,
        content_id: 0x0102_0304_0506_0708,
    }
}

fn sample_props() -> Vec<ContentProperty> {
    vec![
        ContentProperty {
            property_id: 1,
            value: Variant::U64(42),
        },
        ContentProperty {
            property_id: 7,
            value: Variant::String(Some(b"autodebug".to_vec())),
        },
    ]
}

fn sample_query() -> UserStorageQuery {
    UserStorageQuery {
        type_id: 2,
        query_id: 10,
        range: ResultRange {
            offset: 0,
            size: 25,
        },
        properties: sample_props(),
    }
}

fn sample_content() -> UserContent {
    UserContent {
        key: sample_key(),
        owner: sample_guid(),
        properties: sample_props(),
    }
}

#[test]
fn all_17_requests_roundtrip_with_exact_class_maps() {
    let limits = DdlLimits::default();
    let requests = [
        UserStorageRequest::SearchContentsV1 {
            query: sample_query(),
        },
        UserStorageRequest::SearchContentsWithTotalV1 {
            query: sample_query(),
        },
        UserStorageRequest::DeleteContentV1 { key: sample_key() },
        UserStorageRequest::SaveMetaDataV1 {
            properties: sample_props(),
            key: sample_key(),
        },
        UserStorageRequest::SaveContentAndGetUploadInfoV1 {
            properties: sample_props(),
            key: sample_key(),
            upload_requests: vec![
                ContentUploadRequest {
                    field_0c: 0,
                    field_10: 65_536,
                },
                ContentUploadRequest {
                    field_0c: 1,
                    field_10: 4_096,
                },
            ],
        },
        UserStorageRequest::UploadEndV1 {
            transaction_id: 0xaabb_ccdd_1122_3344,
            success: true,
            key: sample_key(),
        },
        UserStorageRequest::GetContentUrlV1 { key: sample_key() },
        UserStorageRequest::IsLikedV1 { key: sample_key() },
        UserStorageRequest::GetFavouritesV1 {
            type_ids: vec![1, 2, 3],
        },
        UserStorageRequest::MakeFavouriteV1 { key: sample_key() },
        UserStorageRequest::RemoveFromFavouritesV1 { key: sample_key() },
        UserStorageRequest::ReportInappropriateV1 {
            key: sample_key(),
            reason: Some(b"spam".to_vec()),
        },
        UserStorageRequest::IncrementPlayCountV1 { key: sample_key() },
        UserStorageRequest::UpdateCustomStatV1 {
            key: sample_key(),
            stat_id: 5,
            value: 100,
        },
        UserStorageRequest::GetOwnContentsV1 { type_id: 2 },
        UserStorageRequest::SearchContentsByPlayersV1 {
            player_guids: vec![sample_guid()],
            query: sample_query(),
        },
        UserStorageRequest::SearchContentsByPlayersWithTotalV1 {
            player_guids: vec![sample_guid(), Guid::ANONYMOUS_SENTINEL],
            query: sample_query(),
        },
    ];

    for (idx, req) in requests.iter().enumerate() {
        let call_id = u32::try_from(idx + 1).unwrap();
        let wire = req.encode_request(call_id, limits, 8192).unwrap();
        let msgs = rv::decode(&wire, 8192, 1).unwrap();
        let [Message::Request { header, body }] = msgs.as_slice() else {
            panic!("expected request for index {idx}");
        };
        assert_eq!(header.protocol, PROTOCOL_NAME);
        assert_eq!(header.call_id, call_id);
        assert_eq!(header.method, req.method());
        assert_eq!(
            header.class_versions.as_slice(),
            req.expected_class_versions()
        );
        assert_eq!(
            UserStorageRequest::decode_request(header, body, limits).unwrap(),
            *req
        );
    }
}

#[test]
fn all_17_responses_roundtrip_without_leading_qresult() {
    let limits = DdlLimits::default();
    let responses = [
        UserStorageResponse::SearchContentsV1(vec![sample_content()]),
        UserStorageResponse::SearchContentsWithTotalV1 {
            contents: vec![sample_content()],
            total: 99,
        },
        UserStorageResponse::DeleteContentV1,
        UserStorageResponse::SaveMetaDataV1(sample_key()),
        UserStorageResponse::SaveContentAndGetUploadInfoV1 {
            uploads: vec![ContentUploadResponse {
                url: Some(b"http://192.0.2.10:8080/ugc/upload/1".to_vec()),
                headers: vec![
                    Some(b"Content-Type: application/octet-stream".to_vec()),
                    Some(b"X-Upload-Token: synthetic".to_vec()),
                ],
            }],
            transaction_id: 0x0102_0304_0506_0708,
        },
        UserStorageResponse::UploadEndV1(sample_key()),
        UserStorageResponse::GetContentUrlV1(vec![
            Some(b"http://192.0.2.10:8080/ugc/video/1.bin".to_vec()),
            Some(b"http://192.0.2.10:8080/ugc/thumb/1.jpg".to_vec()),
        ]),
        UserStorageResponse::IsLikedV1(true),
        UserStorageResponse::GetFavouritesV1(vec![sample_content()]),
        UserStorageResponse::MakeFavouriteV1,
        UserStorageResponse::RemoveFromFavouritesV1,
        UserStorageResponse::ReportInappropriateV1,
        UserStorageResponse::IncrementPlayCountV1,
        UserStorageResponse::UpdateCustomStatV1,
        UserStorageResponse::GetOwnContentsV1(vec![]),
        UserStorageResponse::SearchContentsByPlayersV1(vec![sample_content()]),
        UserStorageResponse::SearchContentsByPlayersWithTotalV1 {
            contents: vec![sample_content()],
            total: 1,
        },
    ];

    for (idx, resp) in responses.iter().enumerate() {
        let call_id = u32::try_from(idx + 100).unwrap();
        let wire = resp.encode_success(call_id, limits, 8192).unwrap();
        let msgs = rv::decode(&wire, 8192, 1).unwrap();
        let [
            Message::Success {
                protocol,
                call_id: rx_call,
                method,
                body,
            },
        ] = msgs.as_slice()
        else {
            panic!("expected success for index {idx}");
        };
        assert_eq!(*protocol, PROTOCOL_NAME);
        assert_eq!(*rx_call, call_id);
        assert_eq!(*method, resp.method());
        assert_eq!(
            UserStorageResponse::decode_body(method, body, limits).unwrap(),
            *resp
        );
    }
}

#[test]
fn hand_checked_wire_bytes_for_save_metadata_and_upload_end() {
    let limits = DdlLimits::default();
    // SaveMetaData_V1 serializes properties BEFORE UserContentKey (0x72f6bc..0x72f758).
    let req = UserStorageRequest::SaveMetaDataV1 {
        properties: vec![ContentProperty {
            property_id: 9,
            value: Variant::Bool(true),
        }],
        key: UserContentKey {
            type_id: 3,
            content_id: 0x0102_0304_0506_0708,
        },
    };
    let body = req.encode_body(limits, 256).unwrap();
    let expected = [
        // properties count = 1 (u32 LE)
        1, 0, 0, 0, // property_id = 9 (u32 LE)
        9, 0, 0, 0, // Variant::Bool(true) = tag 3, val 1
        3, 1, // UserContentKey: type_id = 3 (u32 LE), content_id (u64 LE)
        3, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1,
    ];
    assert_eq!(body, expected);

    // UploadEnd_V1: transaction_id (u64 LE), success (u8), UserContentKey.
    let end_req = UserStorageRequest::UploadEndV1 {
        transaction_id: 0x1122_3344_5566_7788,
        success: false,
        key: UserContentKey {
            type_id: 1,
            content_id: 7,
        },
    };
    let end_body = end_req.encode_body(limits, 256).unwrap();
    let expected_end = [
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // transaction_id
        0x00, // success = false
        1, 0, 0, 0, // type_id = 1
        7, 0, 0, 0, 0, 0, 0, 0, // content_id = 7
    ];
    assert_eq!(end_body, expected_end);
}

#[test]
fn rejects_wrong_class_map_noncanonical_bool_trailing_bytes_and_limits() {
    let limits = DdlLimits::default();
    let req = UserStorageRequest::DeleteContentV1 { key: sample_key() };
    let body = req.encode_body(limits, 256).unwrap();

    // Empty class map rejected (must include UserContentKey:1).
    let bad_hdr = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_DELETE_CONTENT_V1,
        class_versions: Vec::new(),
    };
    assert_eq!(
        UserStorageRequest::decode_request(&bad_hdr, &body, limits),
        Err(Error::Noncanonical)
    );

    // Unknown method / wrong protocol rejected.
    let bad_method = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: b"UserStorageProtocol::Like_V1",
        class_versions: CLASS_VERSIONS_KEY_ONLY.to_vec(),
    };
    assert_eq!(
        UserStorageRequest::decode_request(&bad_method, &body, limits),
        Err(Error::Unsupported)
    );
    let bad_proto = RequestHeader {
        protocol: b"USCustomProtocol",
        call_id: 1,
        method: METHOD_DELETE_CONTENT_V1,
        class_versions: CLASS_VERSIONS_KEY_ONLY.to_vec(),
    };
    assert_eq!(
        UserStorageRequest::decode_request(&bad_proto, &body, limits),
        Err(Error::Unsupported)
    );

    // Trailing bytes on request and response rejected.
    let mut trailing = body.clone();
    trailing.push(0);
    let ok_hdr = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 1,
        method: METHOD_DELETE_CONTENT_V1,
        class_versions: CLASS_VERSIONS_KEY_ONLY.to_vec(),
    };
    assert_eq!(
        UserStorageRequest::decode_request(&ok_hdr, &trailing, limits),
        Err(Error::Noncanonical)
    );
    assert_eq!(
        UserStorageResponse::decode_body(METHOD_DELETE_CONTENT_V1, &[0], limits),
        Err(Error::Noncanonical)
    );

    // Non-canonical boolean (>1) rejected on both UploadEnd_V1 and IsLiked_V1.
    assert_eq!(
        UserStorageResponse::decode_body(METHOD_IS_LIKED_V1, &[2], limits),
        Err(Error::Noncanonical)
    );
    let bad_upload_end_hdr = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 2,
        method: METHOD_UPLOAD_END_V1,
        class_versions: CLASS_VERSIONS_KEY_ONLY.to_vec(),
    };
    let bad_upload_end_body = [
        1, 0, 0, 0, 0, 0, 0, 0, // tx_id
        2, // invalid bool
        1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(
        UserStorageRequest::decode_request(&bad_upload_end_hdr, &bad_upload_end_body, limits),
        Err(Error::Noncanonical)
    );

    // List limit enforced.
    let tight = DdlLimits {
        max_list_items: 1,
        ..limits
    };
    let too_many = UserStorageRequest::GetFavouritesV1 {
        type_ids: vec![1, 2],
    };
    assert_eq!(too_many.encode_body(tight, 256), Err(Error::Limit));
    let wire_two = too_many.encode_body(limits, 256).unwrap();
    let fav_hdr = RequestHeader {
        protocol: PROTOCOL_NAME,
        call_id: 3,
        method: METHOD_GET_FAVOURITES_V1,
        class_versions: CLASS_VERSIONS_LIST_CONTENTS.to_vec(),
    };
    assert_eq!(
        UserStorageRequest::decode_request(&fav_hdr, &wire_two, tight),
        Err(Error::Limit)
    );
}
