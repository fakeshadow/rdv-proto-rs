use super::*;

#[test]
fn guid_anonymous_sentinel_swaps_data4_u16_pairs_on_wire() {
    let parsed = Guid::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
    assert_eq!(parsed, Guid::ANONYMOUS_SENTINEL);
    assert_eq!(parsed.to_string(), "00000000-0000-0000-0000-000000000002");

    // Verified against 0x7563c4..0x756b60 + 0x78cb78/0x78d178:
    // Data4 is four u16s, each serialized little-endian -> trailing 0x0002 is [0x02, 0x00].
    let expected_wire = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x00];
    assert_eq!(parsed.to_wire_bytes(), expected_wire);
    assert_eq!(
        parsed.to_rfc_bytes(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02]
    );
    assert_eq!(Guid::from_wire_bytes(expected_wire), parsed);
}

#[test]
fn guid_full_wire_and_rfc_roundtrip() {
    let g = Guid::parse_str("01234567-89ab-cdef-1122-334455667788").unwrap();
    assert_eq!(
        g.to_wire_bytes(),
        [
            0x67, 0x45, 0x23, 0x01, // data1 LE
            0xab, 0x89, // data2 LE
            0xef, 0xcd, // data3 LE
            0x22, 0x11, // data4[0] LE
            0x44, 0x33, // data4[1] LE
            0x66, 0x55, // data4[2] LE
            0x88, 0x77, // data4[3] LE
        ]
    );
    assert_eq!(
        g.to_rfc_bytes(),
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88
        ]
    );
    assert_eq!(Guid::from_rfc_bytes(g.to_rfc_bytes()), g);

    let mut w = Writer::new(64);
    g.encode(&mut w).unwrap();
    let mut r = Reader::new(w.as_slice());
    assert_eq!(Guid::decode(&mut r).unwrap(), g);
    assert_eq!(r.remaining(), 0);
}

#[test]
fn guid_rejects_malformed_strings_and_truncated_wire() {
    assert_eq!(Guid::parse_str("not-a-guid"), Err(Error::Noncanonical));
    assert_eq!(
        Guid::parse_str("01234567_89ab-cdef-1122-334455667788"),
        Err(Error::Noncanonical)
    );
    assert_eq!(
        Guid::parse_str("01234567-89ab-cdef-1122-33445566778g"),
        Err(Error::Noncanonical)
    );
    let mut r = Reader::new(&[0u8; 15]);
    assert_eq!(Guid::decode(&mut r), Err(Error::Truncated));
}

#[test]
fn variant_all_tags_roundtrip_and_reject_invalid() {
    let limits = DdlLimits::default();
    let guid = Guid::parse_str("a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90").unwrap();
    let cases = [
        Variant::Empty,
        Variant::I64(-42),
        Variant::F64Bits(3.5_f64.to_bits()),
        Variant::Bool(false),
        Variant::Bool(true),
        Variant::String(None),
        Variant::String(Some(b"hello".to_vec())),
        Variant::DateTime(0x0102_0304_0506_0708),
        Variant::U64(0xfedc_ba98_7654_3210),
        Variant::Guid(guid),
    ];
    for case in &cases {
        let mut w = Writer::new(256);
        case.encode(&mut w, limits).unwrap();
        let mut r = Reader::new(w.as_slice());
        assert_eq!(Variant::decode(&mut r, limits).unwrap(), *case);
        assert_eq!(r.remaining(), 0);
    }

    // Invalid tag 8
    let mut r = Reader::new(&[8]);
    assert_eq!(Variant::decode(&mut r, limits), Err(Error::Noncanonical));
    // Non-canonical bool byte 2
    let mut r = Reader::new(&[3, 2]);
    assert_eq!(Variant::decode(&mut r, limits), Err(Error::Noncanonical));
}

#[test]
fn client_version_info_and_rv_connection_data_roundtrip() {
    let limits = DdlLimits::default();
    let version = ClientVersionInfo {
        major: 2,
        minor: 3,
        patch: 0,
        build: 94_531,
        custom: Variant::I64(0),
    };
    let mut w = Writer::new(256);
    version.encode(&mut w, limits).unwrap();
    assert_eq!(
        w.as_slice(),
        &[
            0x02, 0x00, // major
            0x03, 0x00, // minor
            0x00, 0x00, // patch
            0x43, 0x71, 0x01, 0x00, // build = 0x00017143
            0x01, // Variant tag=1 (I64)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 0i64
        ]
    );
    let mut r = Reader::new(w.as_slice());
    assert_eq!(ClientVersionInfo::decode(&mut r, limits).unwrap(), version);
    assert_eq!(r.remaining(), 0);

    let conn = RvConnectionData {
        regular_url: Some(b"prudp:/address=127.0.0.1;port=21145;stream=3;sid=1;type=2".to_vec()),
        special_protocols: vec![1, 2, 3],
        special_url: Some(Vec::new()),
        field_78: 7,
    };
    let mut w = Writer::new(256);
    conn.encode(&mut w, limits).unwrap();
    let mut r = Reader::new(w.as_slice());
    assert_eq!(RvConnectionData::decode(&mut r, limits).unwrap(), conn);
    assert_eq!(r.remaining(), 0);

    let tiny = DdlLimits {
        max_special_protocols: 2,
        ..limits
    };
    let mut r = Reader::new(w.as_slice());
    assert_eq!(RvConnectionData::decode(&mut r, tiny), Err(Error::Limit));
}

#[test]
fn qresult_checks_sign_bit() {
    assert!(QResult::OK.is_success());
    assert!(QResult(0x0000_0000).is_success());
    assert!(!QResult(0x8003_0001).is_success());
    assert!(!QResult(0x8020_0001).is_success());
}

#[test]
fn property_roundtrip_and_truncation() {
    let prop = Property { id: 3, value: 0 };
    let mut w = Writer::new(16);
    prop.encode(&mut w).unwrap();
    assert_eq!(w.as_slice(), &[3, 0, 0, 0, 0, 0, 0, 0]);
    let mut r = Reader::new(w.as_slice());
    assert_eq!(Property::decode(&mut r).unwrap(), prop);
    assert_eq!(r.remaining(), 0);

    let mut short = Reader::new(&[3, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Property::decode(&mut short), Err(Error::Truncated));
}
