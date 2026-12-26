use super::*;
fn settings() -> Settings {
    Settings {
        profile: Profile::LegacyChecksum1Rc4,
        station: 0x31,
        checksum_seed: ChecksumSeed::U8(0),
        station_key: [1, 2, 3, 4, 5],
        limits: Limits {
            max_datagram: 100,
            max_frames: 4,
            max_payload: 50,
        },
        max_message: 20,
        max_batch: 30,
    }
}
fn remote() -> SocketAddr {
    "192.0.2.1:30001".parse().unwrap()
}
// RFC6229 keystream b2 39 63 05 XOR raw prefix 00 + ASCII abc;
// independently folded header/payload words give checksum 1c.
const ABC: [u8; 17] = [
    0x31, 0x31, 0x45, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0xb2, 0x58, 1, 0x66, 0x1c,
];

#[test]
fn compressed_batch_does_not_retain_per_frame_message_limits() {
    let mut config = settings();
    config.limits = Limits::default();
    config.max_message = 1_048_576;
    config.max_batch = 2_097_152;
    let channel = Channel::new(config).unwrap();
    // Independent zlib vector for "hello", plus its station compression hint.
    let mut payload = vec![
        2, 0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0, 0x06, 0x2c, 0x02, 0x15,
    ];
    crate::crypto::crypt5(&config.station_key, &mut payload);
    let packet = prudp::encode_frame(
        &Frame {
            source: config.station,
            destination: config.station,
            kind: 5,
            flags: 0x40,
            session: 0,
            field_14: 0,
            sequence: 0,
            connection_signature: None,
            fragment: None,
            payload: &payload,
        },
        config.limits,
        config.checksum_seed,
    )
    .unwrap();
    let messages = channel.receive(remote(), &packet.repeat(8)).unwrap();
    assert_eq!(messages.len(), 8);
    assert!(messages.iter().all(|m| m.payload == b"hello"));
    assert_eq!(
        messages.iter().map(|m| m.payload.capacity()).sum::<usize>(),
        40
    );
}
#[test]
fn independent_bytes_empty_and_duplicate_datagrams() {
    let channel = Channel::new(settings()).unwrap();
    assert_eq!(channel.encode(b"abc").unwrap(), ABC);
    let expected = vec![Message {
        remote: remote(),
        payload: b"abc".to_vec(),
    }];
    assert_eq!(channel.receive(remote(), &ABC).unwrap(), expected);
    assert_eq!(channel.receive(remote(), &ABC).unwrap(), expected);
    let empty = [0x31, 0x31, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa7];
    assert_eq!(channel.encode(&[]).unwrap(), empty);
    assert!(
        channel.receive(remote(), &empty).unwrap()[0]
            .payload
            .is_empty()
    );
    let mut without_length = ABC[..10].to_vec();
    without_length[2] = 5;
    without_length.extend_from_slice(&ABC[12..16]);
    without_length.push(crate::checksum(&without_length, 0));
    assert_eq!(
        channel.receive(remote(), &without_length).unwrap(),
        expected
    );
}
#[test]
fn session_controls_wrong_channel_and_corrupt_batches_are_rejected() {
    let channel = Channel::new(settings()).unwrap();
    for (offset, value) in [
        (0, 0x32),
        (1, 0x32),
        (2, 0x65),
        (2, 0x4d),
        (2, 0x44),
        (3, 1),
        (4, 1),
        (8, 1),
    ] {
        let mut packet = ABC;
        packet[offset] = value;
        packet[16] = crate::checksum(&packet[..16], 0);
        assert!(
            channel
                .receive(remote(), &[ABC.as_slice(), &packet].concat())
                .is_err()
        );
    }
    let mut corrupt = ABC;
    corrupt[16] ^= 1;
    assert_eq!(
        channel.receive(remote(), &[ABC.as_slice(), &corrupt].concat()),
        Err(Error::Checksum)
    );
    for end in 0..ABC.len() {
        assert!(channel.receive(remote(), &ABC[..end]).is_err());
    }
}
#[test]
fn message_batch_frame_and_transform_limits() {
    let channel = Channel::new(settings()).unwrap();
    assert_eq!(channel.encode(&[0; 21]), Err(Error::Limit));
    let packet = channel.encode(&[9; 16]).unwrap();
    assert_eq!(
        channel.receive(remote(), &[packet.as_slice(), &packet].concat()),
        Err(Error::Limit)
    );
    assert_eq!(channel.receive(remote(), &ABC.repeat(5)), Err(Error::Limit));
    let mut invalid_transform = ABC;
    invalid_transform[12] ^= 0xff; // Nonzero compression hint with invalid zlib bytes.
    invalid_transform[16] = crate::checksum(&invalid_transform[..16], 0);
    assert!(channel.receive(remote(), &invalid_transform).is_err());
    let mut config = settings();
    config.station = 0x11;
    assert!(Channel::new(config).is_err());
    config = settings();
    config.max_batch = config.max_message - 1;
    assert!(Channel::new(config).is_err());
}

#[test]
fn checksum4_connectionless_channel_validates_seed_and_roundtrips() {
    let seed = crate::hermes_rv::checksum_seed(b"JD5TestKey");
    let config = Settings {
        profile: Profile::Checksum4Rc4,
        station: 0x31,
        checksum_seed: seed,
        station_key: [1, 2, 3, 4, 5],
        limits: Limits {
            max_datagram: 100,
            max_frames: 4,
            max_payload: 50,
        },
        max_message: 20,
        max_batch: 40,
    };
    let channel = Channel::new(config).unwrap();
    let wire = channel.encode(b"abc").unwrap();
    // 10B header + 2B size + 4B payload + 4B u32 LE checksum = 20B.
    assert_eq!(wire.len(), 20);
    assert_eq!(
        channel.receive(remote(), &wire).unwrap(),
        vec![Message {
            remote: remote(),
            payload: b"abc".to_vec(),
        }]
    );
    let mut bad = wire.clone();
    bad[19] ^= 1;
    assert_eq!(channel.receive(remote(), &bad), Err(Error::Checksum));
    // Mismatched profile/seed rejected.
    let mut wrong = config;
    wrong.checksum_seed = ChecksumSeed::U8(0);
    assert_eq!(Channel::new(wrong).err(), Some(Error::Unsupported));
}
