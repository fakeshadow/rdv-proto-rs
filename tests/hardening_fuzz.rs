//! Deterministic offline adversarial fuzzing & boundary hardening suite for
//! `rdv-proto-rs`.
//!
//! Exercises PRUDPv0 framing/inspection, Hermes-JD RV & DDL codecs, OnlineSDK
//! numeric RMC decoding, and `transport::Receiver` sequence/fragment/budget
//! boundaries across thousands of PRNG-mutated inputs with zero panics.

#![forbid(unsafe_code)]

use rdv_proto_rs::{
    ChecksumSeed, Error, Frame, Limits, Profile, Reader,
    hermes_rv::{
        self,
        ddl::{DdlLimits, Guid, RvConnectionData, Variant},
        game_session::{
            RegisterUrlsV1Request, SearchSessionsWithParticipantsV1Request,
            SearchSessionsWithParticipantsV1Response,
        },
        notification::NotificationEvent,
        rv,
        simple_auth::{
            LoginWithTokenV2Request, LoginWithTokenV2Response, RegisterV1Request,
            RegisterV1Response,
        },
        user_storage::{UserStorageRequest, UserStorageResponse},
    },
    online_sdk::rmc,
    prudp::{
        self,
        inspect::{SynCandidate, inspect_rpc_envelope, inspect_syn_shape, match_syn},
    },
    transport,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

#[test]
fn fuzz_prudp_decode_and_first_flight_inspection_never_panics() {
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let limits = Limits {
        max_datagram: 1_472,
        max_frames: 16,
        max_payload: 1_200,
    };
    let seed_u8 = ChecksumSeed::U8(0x42);
    let seed_u32 = hermes_rv::checksum_seed(b"TESTKEY!");
    let candidates = [
        SynCandidate {
            profile: Profile::LegacyChecksum1Rc4,
            seed: seed_u8,
            local_station: Some(0x31),
            remote_stream: Some(3),
        },
        SynCandidate {
            profile: Profile::Checksum4Rc4,
            seed: seed_u32,
            local_station: Some(0x31),
            remote_stream: Some(3),
        },
    ];

    // Valid seed corpus (SYN frames for both profiles) mutated systematically.
    let valid_syn_v4 = prudp::encode_frame(
        &Frame {
            source: 0x3f,
            destination: 0x31,
            kind: 0,
            flags: 0x20,
            session: 0,
            field_14: 0,
            sequence: 0,
            connection_signature: Some(0),
            fragment: None,
            payload: &[],
        },
        limits,
        seed_u32,
    )
    .expect("valid v4 SYN");
    assert_eq!(
        match_syn(&valid_syn_v4, limits, &candidates).unwrap().index,
        1
    );

    let mut buf = vec![0u8; 256];
    for iter in 0..4_000 {
        let len = if iter % 3 == 0 {
            let mut m = valid_syn_v4.clone();
            let flips = 1 + rng.next_usize(4);
            for _ in 0..flips {
                let idx = rng.next_usize(m.len());
                m[idx] ^= (1u8) << rng.next_usize(8);
            }
            if iter % 9 == 0 && !m.is_empty() {
                let new_len = rng.next_usize(m.len());
                m.truncate(new_len);
            }
            buf.clear();
            buf.extend_from_slice(&m);
            buf.len()
        } else {
            let n = rng.next_usize(256);
            buf.resize(n, 0);
            rng.fill_bytes(&mut buf);
            n
        };
        let slice = &buf[..len];
        let seeds_u8 = [Some(seed_u8); 9];
        let seeds_u32 = [Some(seed_u32); 9];
        let _ = prudp::decode_datagram(slice, limits, &seeds_u8);
        let _ = prudp::decode_datagram(slice, limits, &seeds_u32);
        let _ = inspect_syn_shape(slice);
        let _ = match_syn(slice, limits, &candidates);
        let _ = inspect_rpc_envelope(slice, 4_096);
    }

    // PRUDPv1 magic (`0xEA 0xD0`) must always be rejected fail-closed.
    let mut prudp_v1 = valid_syn_v4.clone();
    prudp_v1[0] = 0xea;
    prudp_v1[1] = 0xd0;
    assert_eq!(inspect_syn_shape(&prudp_v1), Err(Error::Unsupported));
}

#[test]
fn fuzz_hermes_rv_ddl_and_online_sdk_decoders_never_panic() {
    let mut rng = XorShift64(0x517c_c1b7_2722_0a95);
    let limits = DdlLimits {
        max_string_wire_len: 256,
        max_list_items: 32,
        max_special_protocols: 16,
        max_station_urls: 16,
    };

    let methods: &[&[u8]] = &[
        b"UserStorageProtocol::SearchContents_V1",
        b"UserStorageProtocol::SearchContentsWithTotal_V1",
        b"UserStorageProtocol::SaveContentAndGetUploadInfo_V1",
        b"UserStorageProtocol::UploadEnd_V1",
        b"UserStorageProtocol::GetContentURL_V1",
        b"UserStorageProtocol::UpdateCustomStat_V1",
    ];

    let mut buf = Vec::new();
    for iter in 0..3_000 {
        let len = rng.next_usize(192);
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);

        let _ = rv::decode(&buf, 4_096, 4);
        let _ = rmc::decode(&buf, 4_096, 4);

        let mut r = Reader::new(&buf);
        let _ = Guid::decode(&mut r);
        let mut r = Reader::new(&buf);
        let _ = Variant::decode(&mut r, limits);
        let mut r = Reader::new(&buf);
        let _ = RvConnectionData::decode(&mut r, limits);

        let _ = LoginWithTokenV2Request::decode_body(&buf, limits);
        let _ = LoginWithTokenV2Response::decode_body(&buf, limits);
        let _ = RegisterV1Request::decode_body(&buf, limits);
        let _ = RegisterV1Response::decode_body(&buf, limits);
        let _ = RegisterUrlsV1Request::decode_body(&buf, limits);
        let _ = SearchSessionsWithParticipantsV1Request::decode_body(&buf, limits);
        let _ = SearchSessionsWithParticipantsV1Response::decode_body(&buf, limits);
        let _ = NotificationEvent::decode_body(&buf, limits);

        let method = methods[iter % methods.len()];
        let hdr = rv::RequestHeader {
            protocol: b"UserStorageProtocol",
            call_id: 1,
            method,
            class_versions: Vec::new(),
        };
        let _ = UserStorageRequest::decode_request(&hdr, &buf, limits);
        let _ = UserStorageResponse::decode_body(method, &buf, limits);
    }
}

#[test]
fn transport_receiver_handles_sequence_wraparound_and_budget_bounds() {
    let mut rx = transport::Receiver::new(
        7,
        u16::MAX - 2,
        transport::Budgets {
            window: 8,
            max_message: 1_024,
            max_fragments: 4,
            max_buffered: 2_048,
            assembly_timeout_ms: 5_000,
        },
    )
    .expect("create receiver near u16::MAX");

    // Deliver 5 sequential 1-fragment messages crossing u16::MAX -> 0 -> 1.
    let expected_seqs = [u16::MAX - 2, u16::MAX - 1, u16::MAX, 0, 1];
    for (idx, &seq) in expected_seqs.iter().enumerate() {
        let plain = format!("msg-{idx}").into_bytes();
        let frame = Frame {
            source: 0x3f,
            destination: 0x31,
            kind: 2,
            flags: 0x30,
            session: 7,
            field_14: 0,
            sequence: seq,
            connection_signature: None,
            fragment: Some(0),
            payload: &plain,
        };
        let del = rx
            .receive(&frame, &plain, 100 + (idx as u64) * 10)
            .expect("wraparound delivery");
        assert!(del.acknowledge);
        assert!(!del.duplicate);
        assert_eq!(del.messages, vec![plain]);
    }

    // Replaying an already-delivered sequence before wraparound must be treated as duplicate.
    let dup_plain = b"msg-0";
    let dup_frame = Frame {
        source: 0x3f,
        destination: 0x31,
        kind: 2,
        flags: 0x30,
        session: 7,
        field_14: 0,
        sequence: u16::MAX - 2,
        connection_signature: None,
        fragment: Some(0),
        payload: dup_plain,
    };
    let dup = rx
        .receive(&dup_frame, dup_plain, 200)
        .expect("duplicate ack");
    assert!(dup.duplicate);
    assert!(dup.messages.is_empty());

    // Monotonic clock regression must fail closed cleanly.
    assert_eq!(rx.poll(150), Err(Error::State));
    assert!(rx.is_closed());
}
