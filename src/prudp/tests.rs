use super::*;
use crate::{
    hermes_rv::rv::{self, ClassVersion},
    online_sdk::rmc,
    prudp::inspect::{
        RpcWireKind, SynCandidate, SynMatch, SynProfileHint, inspect_rpc_envelope,
        inspect_syn_shape, match_syn,
    },
};

#[test]
fn checksum4_matches_hand_computed_word_sum_and_shifted_remainder() {
    // 0 bytes -> seed unchanged.
    assert_eq!(checksum4(&[], 0x1234_5678), 0x1234_5678);
    // 3-byte remainder shifted by 8*i: 0x01 + (0x02 << 8) + (0x03 << 16) = 0x0003_0201.
    assert_eq!(checksum4(&[1, 2, 3], 0x10), 0x0003_0211);
    // Full LE word carry + 1-byte remainder: 0xffff_fffe + 0x0000_0005 + 0x09 = 0x0000_000c.
    assert_eq!(
        checksum4(&[0xfe, 0xff, 0xff, 0xff, 0x05, 0x00, 0x00, 0x00, 0x09], 0),
        0x0000_000c
    );
    // 2-byte remainder: LE word 0x0403_0201 + 0x0000_0605 + seed 0x1000_0000.
    assert_eq!(checksum4(&[1, 2, 3, 4, 5, 6], 0x1000_0000), 0x1403_0806);
}

#[test]
fn access_key_seed_derivation_differs_by_sdk_branch() {
    let key = b"TestKey1";
    // OnlineSDK u8: sum of ASCII bytes mod 256.
    let expected_u8 = key.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    assert_eq!(
        Profile::LegacyChecksum1Rc4.derive_access_key_seed(key),
        ChecksumSeed::U8(expected_u8)
    );
    // OnlineCore u32: u32::from_le_bytes(b"Test") + u32::from_le_bytes(b"Key1").
    let expected_u32 = u32::from_le_bytes(*b"Test").wrapping_add(u32::from_le_bytes(*b"Key1"));
    assert_eq!(
        Profile::Checksum4Rc4.derive_access_key_seed(key),
        ChecksumSeed::U32(expected_u32)
    );
    // Suffix branch ("%s%d").
    let with_suffix = ChecksumSeed::from_online_core_access_key_with_suffix(b"Key", 42).unwrap();
    assert_eq!(with_suffix, ChecksumSeed::U32(checksum4(b"Key42", 0)));
    assert_eq!(
        ChecksumSeed::from_online_core_access_key_with_suffix(b"a\0b", 1),
        Err(Error::Noncanonical)
    );
}

#[test]
fn independent_checksum4_syn_data_and_coalesced_frames() {
    // Hand-computed 18-byte JD2014-style SYN (stream 3, flags=0x20, no HAS_SIZE, seed=0x11223344):
    // Words: [32 31 20 00]=0x00203132, [00 00 00 00]=0, [00 00 00 00]=0, tail [00 00]=0.
    // checksum4 = 0x11223344 + 0x00203132 = 0x11426476 -> LE bytes [76, 64, 42, 11].
    let seed = ChecksumSeed::U32(0x1122_3344);
    let syn_wire = [
        0x32, 0x31, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x76, 0x64, 0x42, 0x11,
    ];
    let mut seeds = [None; 9];
    seeds[3] = Some(seed);
    let frames = decode_datagram(&syn_wire, Limits::default(), &seeds).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].source, 0x32);
    assert_eq!(frames[0].destination, 0x31);
    assert_eq!(frames[0].kind, 0);
    assert_eq!(frames[0].flags, 0x20);
    assert_eq!(frames[0].connection_signature, Some(0));
    assert!(frames[0].payload.is_empty());
    assert_eq!(
        encode_frame(&frames[0], Limits::default(), seed).unwrap(),
        syn_wire
    );

    // Every truncation fails closed; every single-bit flip in the 4-byte checksum fails.
    for len in 0..syn_wire.len() {
        assert!(decode_datagram(&syn_wire[..len], Limits::default(), &seeds).is_err());
    }
    for byte_idx in 14..18 {
        let mut bad = syn_wire;
        bad[byte_idx] ^= 1;
        assert_eq!(
            decode_datagram(&bad, Limits::default(), &seeds),
            Err(Error::Checksum)
        );
    }

    // Coalesced FLAG_HAS_SIZE DATA frames with individual 4-byte checksums.
    let data = Frame {
        source: 0x32,
        destination: 0x31,
        kind: 2,
        flags: 0x70,
        session: 7,
        field_14: 0x0102_0304,
        sequence: 2,
        connection_signature: None,
        fragment: Some(0),
        payload: &[0xde, 0xad, 0xbe],
    };
    let one = encode_frame(&data, Limits::default(), seed).unwrap();
    assert_eq!(one.len(), 10 + 1 + 2 + 3 + 4);
    let two = [one.as_slice(), one.as_slice()].concat();
    let decoded = decode_datagram(&two, Limits::default(), &seeds).unwrap();
    assert_eq!(
        decoded,
        vec![
            data,
            Frame {
                source: 0x32,
                destination: 0x31,
                kind: 2,
                flags: 0x70,
                session: 7,
                field_14: 0x0102_0304,
                sequence: 2,
                connection_signature: None,
                fragment: Some(0),
                payload: &[0xde, 0xad, 0xbe],
            }
        ]
    );
}

#[test]
fn first_flight_syn_inspection_separates_1b_and_4b_profiles() {
    let syn_1b = [0x32, 0x31, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x83];
    let syn_4b = [
        0x32, 0x31, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x76, 0x64, 0x42, 0x11,
    ];
    assert_eq!(
        inspect_syn_shape(&syn_1b).unwrap(),
        SynProfileHint {
            profile: Profile::LegacyChecksum1Rc4,
            has_size: false,
            source: 0x32,
            destination: 0x31,
            payload_len: 0,
        }
    );
    assert_eq!(
        inspect_syn_shape(&syn_4b).unwrap(),
        SynProfileHint {
            profile: Profile::Checksum4Rc4,
            has_size: false,
            source: 0x32,
            destination: 0x31,
            payload_len: 0,
        }
    );
    // FLAG_HAS_SIZE variants (17 bytes vs 20 bytes).
    let syn_1b_sized = encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 0,
            flags: 0x60,
            session: 0,
            field_14: 0,
            sequence: 0,
            connection_signature: Some(0),
            fragment: None,
            payload: &[],
        },
        Limits::default(),
        ChecksumSeed::U8(0),
    )
    .unwrap();
    let syn_4b_sized = encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 0,
            flags: 0x60,
            session: 0,
            field_14: 0,
            sequence: 0,
            connection_signature: Some(0),
            fragment: None,
            payload: &[],
        },
        Limits::default(),
        ChecksumSeed::U32(0x1122_3344),
    )
    .unwrap();
    assert_eq!(syn_1b_sized.len(), 17);
    assert_eq!(syn_4b_sized.len(), 20);
    assert_eq!(
        inspect_syn_shape(&syn_1b_sized).unwrap().profile,
        Profile::LegacyChecksum1Rc4
    );
    assert_eq!(
        inspect_syn_shape(&syn_4b_sized).unwrap().profile,
        Profile::Checksum4Rc4
    );
    // Reject PRUDPv1 magic, non-zero SYN session, and non-SYN packets.
    assert_eq!(
        inspect_syn_shape(&[0xea, 0xd0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Unsupported)
    );
    let mut nonzero_session = syn_4b;
    nonzero_session[3] = 1;
    assert_eq!(
        inspect_syn_shape(&nonzero_session),
        Err(Error::Noncanonical)
    );

    // Verified allowlist matching across mixed 1B + 4B candidates.
    let candidates = [
        SynCandidate {
            profile: Profile::LegacyChecksum1Rc4,
            seed: ChecksumSeed::U8(0),
            local_station: Some(0x31),
            remote_stream: Some(3),
        },
        SynCandidate {
            profile: Profile::Checksum4Rc4,
            seed: ChecksumSeed::U32(0x1122_3344),
            local_station: Some(0x31),
            remote_stream: Some(3),
        },
    ];
    assert_eq!(
        match_syn(&syn_1b, Limits::default(), &candidates).unwrap(),
        SynMatch {
            index: 0,
            profile: Profile::LegacyChecksum1Rc4,
            source: 0x32,
            destination: 0x31,
            has_size: false,
        }
    );
    assert_eq!(
        match_syn(&syn_4b, Limits::default(), &candidates).unwrap(),
        SynMatch {
            index: 1,
            profile: Profile::Checksum4Rc4,
            source: 0x32,
            destination: 0x31,
            has_size: false,
        }
    );
    // Duplicate matching candidate fails closed with Error::State.
    let ambiguous = [candidates[1], candidates[1]];
    assert_eq!(
        match_syn(&syn_4b, Limits::default(), &ambiguous),
        Err(Error::State)
    );
    // Mismatched profile/seed configuration fails closed.
    let invalid = [SynCandidate {
        profile: Profile::Checksum4Rc4,
        seed: ChecksumSeed::U8(0),
        local_station: None,
        remote_stream: None,
    }];
    assert_eq!(
        match_syn(&syn_4b, Limits::default(), &invalid),
        Err(Error::Unsupported)
    );
}

#[test]
fn first_flight_rpc_envelope_inspection_separates_numeric_rmc_and_hermes_rv() {
    let rmc_req = rmc::request(10, 1, 1, b"abc", 1024).unwrap();
    let rmc_ok = rmc::success(10, 1, 0x8001, b"ok", 1024).unwrap();
    let rmc_err = rmc::failure(10, 1, 0x8001_0002, 1024).unwrap();

    let rv_req = rv::request(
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
        b"tok",
        1024,
    )
    .unwrap();
    let rv_ok = rv::success(
        b"SimpleAuthenticationProtocol",
        1,
        b"SimpleAuthenticationProtocol::LoginWithToken_V2",
        b"guid",
        1024,
    )
    .unwrap();
    let rv_err = rv::failure(b"SimpleAuthenticationProtocol", 1, 0x8001_0002, 1024).unwrap();

    for wire in [&rmc_req, &rmc_ok, &rmc_err] {
        assert_eq!(
            inspect_rpc_envelope(wire, 1024).unwrap(),
            RpcWireKind::OnlineSdkNumericRmc
        );
    }
    for wire in [&rv_req, &rv_ok, &rv_err] {
        assert_eq!(
            inspect_rpc_envelope(wire, 1024).unwrap(),
            RpcWireKind::HermesStringRv
        );
    }
    assert_eq!(
        inspect_rpc_envelope(&[0, 0, 0, 0], 1024),
        Err(Error::Truncated)
    );
    assert_eq!(
        inspect_rpc_envelope(&[1, 0, 0, 0, 0x01], 1024),
        Err(Error::Unsupported)
    );
}
