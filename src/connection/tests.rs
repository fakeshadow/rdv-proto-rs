use super::*;
use crate::{Frame, Limits, decode_datagram, encode_frame, transport};
#[derive(Default)]
struct Gate {
    admits: usize,
    releases: usize,
    denied: bool,
}
impl Admission for Gate {
    type Handle = u32;
    type Error = Error;
    fn admit(
        &mut self,
        request: handshake::Connect<'_>,
    ) -> Result<handshake::Accepted<u32>, Error> {
        assert!(request.payload.is_empty());
        self.admits += 1;
        Ok(handshake::Accepted {
            handle: 42,
            reply: vec![],
        })
    }
    fn validate(&mut self, handle: u32) -> Result<(), Error> {
        assert_eq!(handle, 42);
        if self.denied {
            Err(Error::Authentication)
        } else {
            Ok(())
        }
    }
    fn release(&mut self, _: u32) {
        self.releases += 1;
    }
}
fn remote() -> SocketAddr {
    "192.0.2.1:1234".parse().unwrap()
}
fn settings() -> Settings {
    Settings {
        handshake: handshake::Settings {
            profile: endpoint::Profile::LegacyChecksum1Rc4,
            local_station: 0x31,
            remote_station: 0x32,
            local_checksum_seed: prudp::ChecksumSeed::U8(0),
            remote_checksum_seed: prudp::ChecksumSeed::U8(0),
            station_key: [1; 5],
            limits: Limits::default(),
            max_connect_payload: 0,
            max_reply_payload: 0,
            timeout_ms: 10,
        },
        endpoint: endpoint::Settings {
            profile: endpoint::Profile::LegacyChecksum1Rc4,
            station_key: [1; 5],
            limits: Limits::default(),
            send: reliable::Policy {
                window: 8,
                max_buffered: 4096,
                max_message: 1024,
                fragment_payload: 3,
                retry_ms: 10,
                adaptive: None,
                max_attempts: 3,
                lifetime_ms: 100,
            },
            receive: transport::Budgets {
                assembly_timeout_ms: 25,
                ..transport::Budgets::default()
            },
            disconnect_body: endpoint::DisconnectBody::Empty,
            idle_timeout_ms: 200,
            lifetime_ms: 1000,
            disconnect_linger_ms: 30,
            heartbeat: None,
        },
    }
}
fn connect() -> Vec<u8> {
    encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 1,
            flags: 0x30,
            session: 7,
            field_14: 123,
            sequence: 1,
            connection_signature: Some(55),
            fragment: None,
            payload: &[],
        },
        Limits::default(),
        0,
    )
    .unwrap()
}
fn pair() -> (Connection<u32>, Gate, endpoint::Endpoint) {
    pair_with(settings())
}
fn pair_with(config: Settings) -> (Connection<u32>, Gate, endpoint::Endpoint) {
    let mut server = Connection::new(config, remote(), 123, 8, 0).unwrap();
    let mut gate = Gate::default();
    let syn = [0x32, 0x31, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x83];
    server.receive(&mut gate, remote(), &syn, 0).unwrap();
    server.receive(&mut gate, remote(), &connect(), 0).unwrap();
    let binding = server.handshake.established().unwrap().binding;
    let client = endpoint::Endpoint::new(
        remote(),
        reliable::Binding {
            incoming: binding.outgoing,
            outgoing: binding.incoming,
        },
        1,
        2,
        config.endpoint,
        0,
    )
    .unwrap();
    (server, gate, client)
}
#[test]
fn connectionless_packets_cannot_admit_or_keep_a_session_alive() {
    let config = settings();
    let channel = crate::connectionless::Channel::new(crate::connectionless::Settings {
        profile: config.endpoint.profile,
        station: config.handshake.remote_station,
        checksum_seed: config.handshake.remote_checksum_seed,
        station_key: config.handshake.station_key,
        limits: config.handshake.limits,
        max_message: 100,
        max_batch: 100,
    })
    .unwrap();
    let packet = channel.encode(b"opaque").unwrap();
    let mut gate = Gate::default();
    let mut server = Connection::new(config, remote(), 9, 7, 0).unwrap();
    assert!(server.receive(&mut gate, remote(), &packet, 1).is_err());
    assert_eq!(gate.admits, 0);
    assert_eq!(gate.releases, 0);
    let (mut server, mut gate, _) = pair();
    let deadline = config.endpoint.idle_timeout_ms;
    assert!(
        server
            .receive(&mut gate, remote(), &packet, deadline - 1)
            .is_err()
    );
    assert_eq!(gate.admits, 1);
    assert_eq!(gate.releases, 0);
    assert!(server.poll(&mut gate, deadline).is_err());
    assert_eq!(gate.releases, 1);
}
#[test]
fn heartbeat_survives_connect_retry_but_not_authority_revocation() {
    let mut config = settings();
    config.endpoint.heartbeat = Some(crate::heartbeat::Policy {
        interval_ms: 10,
        response_timeout_ms: 8,
    });
    let (mut server, mut gate, mut client) = pair_with(config);
    let probe = server.poll(&mut gate, 10).unwrap().remove(0);
    server.receive(&mut gate, remote(), &connect(), 11).unwrap();
    assert!(server.poll(&mut gate, 11).unwrap().is_empty());
    let ack = client
        .receive(remote(), &probe, 11)
        .unwrap()
        .datagrams
        .remove(0);
    assert_eq!(
        server
            .receive(&mut gate, remote(), &ack, 12)
            .unwrap()
            .round_trip_ms,
        Some(2)
    );
    assert_eq!(server.round_trip().unwrap().samples, 1);
    assert_eq!(gate.admits, 1);
    gate.denied = true;
    assert!(server.poll(&mut gate, 20).is_err());
    assert!(server.is_closed());
    assert!(server.round_trip().is_none());
    assert_eq!(gate.releases, 1);
    server.close(&mut gate);
    assert_eq!(gate.releases, 1);
}
#[test]
fn connect_retry_preserves_reassembly_pending_replies_and_sequence() {
    let (mut server, mut gate, mut client) = pair();
    client.enqueue(b"abcdef", 0).unwrap();
    let packets = client.poll(0).unwrap();
    server.receive(&mut gate, remote(), &packets[1], 1).unwrap();
    server.enqueue(&mut gate, b"reply", 1).unwrap();
    let buffered = server.buffered_bytes();
    server.receive(&mut gate, remote(), &connect(), 2).unwrap();
    assert_eq!(server.buffered_bytes(), buffered);
    assert_eq!(gate.admits, 1);
    let got = server.receive(&mut gate, remote(), &packets[0], 2).unwrap();
    assert_eq!(got.messages, [b"abcdef"]);
    assert_eq!(server.poll(&mut gate, 2).unwrap().len(), 2);
    assert!(
        server
            .receive(&mut gate, remote(), &packets[0], 3)
            .unwrap()
            .messages
            .is_empty()
    );
}
#[test]
fn revocation_and_silent_deadlines_release_once_and_clear_buffers() {
    let (mut server, mut gate, _) = pair();
    server.enqueue(&mut gate, b"pending", 0).unwrap();
    gate.denied = true;
    assert!(server.poll(&mut gate, 1).is_err());
    assert!(server.is_closed());
    assert_eq!(server.buffered_bytes(), 0);
    server.close(&mut gate);
    assert_eq!(gate.releases, 1);
    let (mut server, mut gate, mut client) = pair();
    client.enqueue(b"abcdef", 0).unwrap();
    let packets = client.poll(0).unwrap();
    server.receive(&mut gate, remote(), &packets[0], 0).unwrap();
    assert!(server.poll(&mut gate, 25).is_err());
    assert_eq!(gate.releases, 1);
    assert_eq!(server.buffered_bytes(), 0);
}
#[test]
fn remote_disconnect_lingers_without_authority_or_resurrection() {
    let (mut server, mut gate, mut client) = pair();
    assert!(!server.is_finished());
    client.disconnect(None, 0).unwrap();
    let close = client.poll(0).unwrap().remove(0);
    let received = server.receive(&mut gate, remote(), &close, 1).unwrap();
    assert!(received.disconnected && server.is_closed());
    assert!(!server.is_finished());
    assert_eq!(server.buffered_bytes(), received.datagrams[0].len());
    assert_eq!(gate.releases, 1);
    gate.denied = true;
    assert!(server.handle(&mut gate, 2).is_err());
    assert!(server.receive(&mut gate, remote(), &connect(), 2).is_err());
    assert_eq!(
        server
            .receive(&mut gate, remote(), &close, 2)
            .unwrap()
            .datagrams,
        received.datagrams
    );
    assert!(server.poll(&mut gate, 31).is_err());
    assert!(server.is_finished());
    assert_eq!(server.buffered_bytes(), 0);
    assert_eq!(gate.releases, 1);
}
#[test]
fn unestablished_close_and_expiry_are_removal_ready_without_admission() {
    let mut gate = Gate::default();
    let mut server = Connection::<u32>::new(settings(), remote(), 123, 8, 0).unwrap();
    assert!(!server.is_finished());
    assert!(server.poll(&mut gate, 10).is_err());
    assert!(server.is_finished());
    assert_eq!((gate.admits, gate.releases), (0, 0));
    let (mut server, mut gate, _) = pair();
    server.close(&mut gate);
    server.close(&mut gate);
    assert!(server.is_finished());
    assert_eq!(gate.releases, 1);
    assert_eq!(server.buffered_bytes(), 0);
}
#[test]
fn mixed_control_data_and_wrong_remote_are_rejected_before_delivery() {
    let (mut server, mut gate, mut client) = pair();
    client.enqueue(b"abc", 0).unwrap();
    let packet = client.poll(0).unwrap().remove(0);
    // CONNECT without length consumes the remainder, so use explicit length.
    let control = connect();
    let mut frames = decode_datagram(
        &control,
        Limits::default(),
        &[None, None, None, Some(0), None, None, None, None, None],
    )
    .unwrap();
    frames[0].flags |= 0x40;
    let mut mixed = encode_frame(&frames[0], Limits::default(), 0).unwrap();
    mixed.extend(&packet);
    assert!(server.receive(&mut gate, remote(), &mixed, 1).is_err());
    assert!(
        server
            .receive(&mut gate, "192.0.2.2:1234".parse().unwrap(), &packet, 9999)
            .is_err()
    );
    assert_eq!(
        server
            .receive(&mut gate, remote(), &packet, 1)
            .unwrap()
            .messages,
        [b"abc"]
    );
    let mut bad = settings();
    bad.endpoint.station_key = [2; 5];
    assert!(Connection::<u32>::new(bad, remote(), 123, 8, 0).is_err());
}
#[test]
fn local_disconnect_ack_and_send_exhaustion_release_authority() {
    let (mut server, mut gate, mut client) = pair();
    server.disconnect(&mut gate, None, 0).unwrap();
    assert!(server.enqueue(&mut gate, b"late", 0).is_err());
    let packet = server.poll(&mut gate, 0).unwrap().remove(0);
    let ack = client
        .receive(remote(), &packet, 1)
        .unwrap()
        .datagrams
        .remove(0);
    assert!(
        server
            .receive(&mut gate, remote(), &ack, 1)
            .unwrap()
            .disconnected
    );
    assert_eq!(gate.releases, 1);
    let (mut server, mut gate, _) = pair();
    server.enqueue(&mut gate, b"lost", 0).unwrap();
    for time in [0, 10, 20] {
        assert!(!server.poll(&mut gate, time).unwrap().is_empty());
    }
    assert!(server.poll(&mut gate, 30).is_err());
    assert_eq!(gate.releases, 1);
    assert_eq!(server.buffered_bytes(), 0);
}

#[test]
fn hermes_rv_checksum4_full_runtime_connection_lifecycle() {
    use crate::hermes_rv::{
        self,
        calls::{Admission as RvAdmission, Inbound, Policy as InPolicy, outgoing},
        rv::{self, ClassVersion, Message as RvMessage},
    };

    let seed = hermes_rv::checksum_seed(b"JD2014SyntheticKey");
    let mut config = settings();
    config.handshake.profile = hermes_rv::PROFILE;
    config.handshake.local_checksum_seed = seed;
    config.handshake.remote_checksum_seed = seed;
    config.handshake.timeout_ms = 5_000;
    config.endpoint.profile = hermes_rv::PROFILE;
    config.endpoint.send.fragment_payload = 32;
    config.endpoint.send.max_message = 4096;
    config.endpoint.send.window = 16;
    config.endpoint.heartbeat = Some(crate::heartbeat::Policy {
        interval_ms: hermes_rv::CLIENT_KEEPALIVE_MS,
        response_timeout_ms: 5_000,
    });
    config.endpoint.idle_timeout_ms = hermes_rv::CLIENT_TIMEOUT_MS;
    config.endpoint.lifetime_ms = 0;

    // Cross-profile mismatch between handshake and endpoint fails closed.
    let mut mismatched = config;
    mismatched.endpoint.profile = endpoint::Profile::LegacyChecksum1Rc4;
    assert!(Connection::<u32>::new(mismatched, remote(), 123, 8, 0).is_err());

    let mut server = Connection::new(config, remote(), 0x1234_5678, 8, 0).unwrap();
    let mut gate = Gate::default();

    // Client SYN (18 bytes, no FLAG_HAS_SIZE, 4-byte LE checksum).
    let syn = prudp::encode_frame(
        &Frame {
            source: 0x32,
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
        Limits::default(),
        seed,
    )
    .unwrap();
    assert_eq!(syn.len(), 18);
    assert_eq!(
        prudp::inspect::inspect_syn_shape(&syn).unwrap().profile,
        hermes_rv::PROFILE
    );
    let syn_reply = server.receive(&mut gate, remote(), &syn, 0).unwrap();
    assert_eq!(syn_reply.datagrams.len(), 1);
    assert_eq!(syn_reply.datagrams[0].len(), 20); // 14B + 2B size + 4B checksum

    // Client empty CONNECT echoing server cookie and supplying its own signature.
    let conn = prudp::encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 1,
            flags: 0x30,
            session: 7,
            field_14: 0x1234_5678,
            sequence: 1,
            connection_signature: Some(0x9988_7766),
            fragment: None,
            payload: &[],
        },
        Limits::default(),
        seed,
    )
    .unwrap();
    let conn_reply = server.receive(&mut gate, remote(), &conn, 10).unwrap();
    assert_eq!(conn_reply.datagrams.len(), 1);
    assert_eq!(gate.admits, 1);

    let binding = server.handshake.established().unwrap().binding;
    let mut client = endpoint::Endpoint::new(
        remote(),
        reliable::Binding {
            incoming: binding.outgoing,
            outgoing: binding.incoming,
        },
        1,
        2,
        config.endpoint,
        10,
    )
    .unwrap();

    // Client -> Server fragmented Hermes-JD LoginWithToken_V2 request.
    let login_req = rv::request(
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
        b"synthetic-token",
        4096,
    )
    .unwrap();
    client.enqueue(&login_req, 20).unwrap();
    let client_frags = client.poll(20).unwrap();
    assert!(client_frags.len() > 2);

    let mut inbound = Inbound::new(
        InPolicy {
            max_pending: 8,
            max_message: 4096,
            pending_timeout_ms: 5_000,
        },
        20,
    )
    .unwrap();
    let mut delivered = Vec::new();
    for frag in &client_frags {
        let rx = server.receive(&mut gate, remote(), frag, 25).unwrap();
        for ack in &rx.datagrams {
            client.receive(remote(), ack, 25).unwrap();
        }
        delivered.extend(rx.messages);
    }
    assert_eq!(delivered, vec![login_req.clone()]);
    assert_eq!(
        prudp::inspect::inspect_rpc_envelope(&delivered[0], 4096).unwrap(),
        prudp::inspect::RpcWireKind::HermesStringRv
    );
    assert_eq!(inbound.begin(&delivered[0], 25).unwrap(), RvAdmission::New);

    // Server -> Client LoginWithToken_V2* reply.
    let login_resp = rv::success(
        b"SimpleAuthenticationProtocol",
        1,
        b"SimpleAuthenticationProtocol::LoginWithToken_V2",
        b"0123456789abcdef",
        4096,
    )
    .unwrap();
    inbound.complete(&login_resp, 30).unwrap();
    server.enqueue(&mut gate, &login_resp, 30).unwrap();
    let mut client_msgs = Vec::new();
    for frag in server.poll(&mut gate, 30).unwrap() {
        let rx = client.receive(remote(), &frag, 35).unwrap();
        for ack in &rx.datagrams {
            server.receive(&mut gate, remote(), ack, 35).unwrap();
        }
        client_msgs.extend(rx.messages);
    }
    assert_eq!(client_msgs, vec![login_resp]);
    assert!(matches!(
        rv::decode(&client_msgs[0], 4096, 1).unwrap().as_slice(),
        [RvMessage::Success {
            protocol: b"SimpleAuthenticationProtocol",
            call_id: 1,
            method: b"SimpleAuthenticationProtocol::LoginWithToken_V2",
            body: b"0123456789abcdef",
        }]
    ));

    // Server -> Client NotificationProtocol::ProcessNotificationEvent_V1 + client reply.
    let mut out_calls = outgoing::Outgoing::new(
        outgoing::Policy {
            max_calls: 16,
            max_pending: 4,
            max_message: 4096,
            timeout_ms: 5_000,
        },
        1,
        40,
    )
    .unwrap();
    let notif = out_calls
        .begin(
            b"NotificationProtocol",
            b"NotificationProtocol::ProcessNotificationEvent_V1",
            &[ClassVersion {
                name: b"NotificationEvent",
                version: 1,
            }],
            b"event-body",
            40,
        )
        .unwrap();
    server.enqueue(&mut gate, &notif.wire, 40).unwrap();
    let mut client_notifs = Vec::new();
    for frag in server.poll(&mut gate, 40).unwrap() {
        let rx = client.receive(remote(), &frag, 45).unwrap();
        for ack in &rx.datagrams {
            server.receive(&mut gate, remote(), ack, 45).unwrap();
        }
        client_notifs.extend(rx.messages);
    }
    assert_eq!(client_notifs, vec![notif.wire]);
    let notif_reply = rv::success(
        b"NotificationProtocol",
        notif.call.id,
        b"NotificationProtocol::ProcessNotificationEvent_V1",
        &[],
        4096,
    )
    .unwrap();
    client.enqueue(&notif_reply, 50).unwrap();
    let mut server_replies = Vec::new();
    for frag in client.poll(50).unwrap() {
        let rx = server.receive(&mut gate, remote(), &frag, 55).unwrap();
        for ack in &rx.datagrams {
            client.receive(remote(), ack, 55).unwrap();
        }
        server_replies.extend(rx.messages);
    }
    assert!(matches!(
        out_calls.receive(&server_replies[0], 55).unwrap(),
        outgoing::Reply::Success { ref call, body: [] } if *call == notif.call
    ));

    // Active PING/RTT under 4-byte checksum profile.
    let ping = server.poll(&mut gate, 10_010).unwrap().remove(0);
    assert_eq!(ping.len(), 16); // 10B + 2B size + 4B checksum
    let ping_ack = client
        .receive(remote(), &ping, 10_015)
        .unwrap()
        .datagrams
        .remove(0);
    let rtt = server
        .receive(&mut gate, remote(), &ping_ack, 10_020)
        .unwrap();
    assert_eq!(rtt.round_trip_ms, Some(10));

    // Graceful DISCONNECT completes and releases authority.
    server.disconnect(&mut gate, None, 10_025).unwrap();
    let disc = server.poll(&mut gate, 10_025).unwrap().remove(0);
    let disc_ack = client
        .receive(remote(), &disc, 10_030)
        .unwrap()
        .datagrams
        .remove(0);
    assert!(
        server
            .receive(&mut gate, remote(), &disc_ack, 10_030)
            .unwrap()
            .disconnected
    );
    assert_eq!(gate.releases, 1);
    assert!(server.is_finished());
}

#[test]
fn hermes_rv_full_stack_auth_session_and_notification_exchange() {
    use crate::hermes_rv::{
        self,
        calls::{Admission as RvAdmission, Inbound, Policy as InPolicy, outgoing},
        ddl::{ClientVersionInfo, DdlLimits, Guid, Property, QResult, RvConnectionData, Variant},
        game_session::{
            GameSessionKey, GameSessionSearchResult, GameSessionSearchWithParticipantsResult,
            RegisterUrlsV1Request, RegisterUrlsV1Response, SearchSessionsWithParticipantsV1Request,
            SearchSessionsWithParticipantsV1Response,
        },
        notification::{self, NotificationEvent, NotificationJson, NotificationParam},
        rv::{self, Message as RvMessage},
        simple_auth::{
            LoginWithTokenV2Request, LoginWithTokenV2Response, RegisterV1Request,
            RegisterV1Response,
        },
    };
    use std::collections::BTreeMap;

    let limits = DdlLimits::default();
    let seed = hermes_rv::checksum_seed(b"SyntheticAccessKey");
    let mut config = settings();
    config.handshake.profile = hermes_rv::PROFILE;
    config.handshake.local_checksum_seed = seed;
    config.handshake.remote_checksum_seed = seed;
    config.handshake.timeout_ms = 5_000;
    config.endpoint.profile = hermes_rv::PROFILE;
    config.endpoint.send.fragment_payload = 48;
    config.endpoint.send.max_message = 4096;
    config.endpoint.send.window = 32;
    config.endpoint.idle_timeout_ms = hermes_rv::CLIENT_TIMEOUT_MS;
    config.endpoint.lifetime_ms = 0;

    let mut server = Connection::new(config, remote(), 0x55aa_1234, 8, 0).unwrap();
    let mut gate = Gate::default();

    // SYN -> CONNECT handshake under Profile::Checksum4Rc4.
    let syn = prudp::encode_frame(
        &Frame {
            source: 0x32,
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
        Limits::default(),
        seed,
    )
    .unwrap();
    server.receive(&mut gate, remote(), &syn, 0).unwrap();
    let conn = prudp::encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 1,
            flags: 0x30,
            session: 3,
            field_14: 0x55aa_1234,
            sequence: 1,
            connection_signature: Some(0x1122_3344),
            fragment: None,
            payload: &[],
        },
        Limits::default(),
        seed,
    )
    .unwrap();
    server.receive(&mut gate, remote(), &conn, 10).unwrap();
    let binding = server.handshake.established().unwrap().binding;
    let client = endpoint::Endpoint::new(
        remote(),
        reliable::Binding {
            incoming: binding.outgoing,
            outgoing: binding.incoming,
        },
        1,
        2,
        config.endpoint,
        10,
    )
    .unwrap();

    let inbound = Inbound::new(
        InPolicy {
            max_pending: 8,
            max_message: 4096,
            pending_timeout_ms: 5_000,
        },
        10,
    )
    .unwrap();
    let out_calls = outgoing::Outgoing::new(
        outgoing::Policy {
            max_calls: 16,
            max_pending: 4,
            max_message: 4096,
            timeout_ms: 5_000,
        },
        1,
        10,
    )
    .unwrap();

    struct Harness {
        server: Connection<u32>,
        gate: Gate,
        client: endpoint::Endpoint,
        inbound: Inbound,
        out_calls: outgoing::Outgoing,
    }
    impl Harness {
        fn send_c2s(&mut self, msg: &[u8], t: u64) -> Vec<Vec<u8>> {
            self.client.enqueue(msg, t).unwrap();
            self.client
                .poll(t)
                .unwrap()
                .into_iter()
                .flat_map(|frag| {
                    let rx = self
                        .server
                        .receive(&mut self.gate, remote(), &frag, t + 1)
                        .unwrap();
                    rx.datagrams
                        .iter()
                        .for_each(|ack| _ = self.client.receive(remote(), ack, t + 1).unwrap());
                    rx.messages
                })
                .collect()
        }
        fn send_s2c(&mut self, msg: &[u8], t: u64) -> Vec<Vec<u8>> {
            self.server.enqueue(&mut self.gate, msg, t).unwrap();
            self.server
                .poll(&mut self.gate, t)
                .unwrap()
                .into_iter()
                .flat_map(|frag| {
                    let rx = self.client.receive(remote(), &frag, t + 1).unwrap();
                    rx.datagrams.iter().for_each(|ack| {
                        _ = self
                            .server
                            .receive(&mut self.gate, remote(), ack, t + 1)
                            .unwrap();
                    });
                    rx.messages
                })
                .collect()
        }
        #[allow(clippy::too_many_arguments)]
        fn exchange_c2s<Req: std::fmt::Debug + PartialEq, Resp: std::fmt::Debug + PartialEq>(
            &mut self,
            t: u64,
            req: &Req,
            req_wire: &[u8],
            decode_req: impl FnOnce(&rv::RequestHeader<'_>, &[u8]) -> Result<Req, Error>,
            resp: &Resp,
            resp_wire: &[u8],
            decode_resp: impl FnOnce(&[u8], &[u8]) -> Result<Resp, Error>,
        ) {
            let delivered = self.send_c2s(req_wire, t);
            assert_eq!(
                self.inbound.begin(&delivered[0], t + 1).unwrap(),
                RvAdmission::New
            );
            let msgs = rv::decode(&delivered[0], 4096, 1).unwrap();
            let [RvMessage::Request { header, body }] = msgs.as_slice() else {
                panic!("expected request");
            };
            assert_eq!(decode_req(header, body).unwrap(), *req);
            self.inbound.complete(resp_wire, t + 2).unwrap();
            let rx = self.send_s2c(resp_wire, t + 3);
            let msgs = rv::decode(&rx[0], 4096, 1).unwrap();
            let [RvMessage::Success { method, body, .. }] = msgs.as_slice() else {
                panic!("expected success");
            };
            assert_eq!(decode_resp(method, body).unwrap(), *resp);
        }
    }

    let mut h = Harness {
        server,
        gate,
        client,
        inbound,
        out_calls,
    };

    let player_guid = Guid::parse_str("01234567-89ab-cdef-1020-304050607080").unwrap();

    // 1) SimpleAuthenticationProtocol::LoginWithToken_V2 (non-guest principal)
    let login_req = LoginWithTokenV2Request {
        token: Some(b"synthetic-ubi-ticket".to_vec()),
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
    let login_resp = LoginWithTokenV2Response {
        principal_guid: player_guid,
        connection_data: RvConnectionData {
            regular_url: Some(
                b"prudp:/address=192.0.2.1;port=21145;stream=3;sid=1;type=2".to_vec(),
            ),
            special_protocols: Vec::new(),
            special_url: Some(Vec::new()),
            field_78: 0,
        },
    };
    h.exchange_c2s(
        20,
        &login_req,
        &login_req.encode_request(1, limits, 4096).unwrap(),
        |hdr, b| LoginWithTokenV2Request::decode_request(hdr, b, limits),
        &login_resp,
        &login_resp.encode_success(1, limits, 4096).unwrap(),
        |_, b| LoginWithTokenV2Response::decode_body(b, limits),
    );

    // 2) Mandatory SimpleAuthenticationProtocol::Register_V1
    let reg_req = RegisterV1Request {
        station_urls: vec![Some(
            b"prudp:/address=192.0.2.99;port=3658;RVCID=1".to_vec(),
        )],
    };
    let reg_resp = RegisterV1Response {
        result: QResult::OK,
        station_id: 4242,
        public_url: Some(b"prudp:/address=198.51.100.1;port=3658;PID=4242".to_vec()),
    };
    h.exchange_c2s(
        40,
        &reg_req,
        &reg_req.encode_request(2, limits, 4096).unwrap(),
        |hdr, b| RegisterV1Request::decode_request(hdr, b, limits),
        &reg_resp,
        &reg_resp.encode_success(2, limits, 4096).unwrap(),
        |_, b| RegisterV1Response::decode_body(b, limits),
    );

    // 3) GameSessionProtocol::RegisterURLs_V1 + SearchSessionsWithParticipants_V1
    let reg_urls = RegisterUrlsV1Request {
        station_urls: vec![Some(b"prudp://dummyUrl".to_vec())],
    };
    h.exchange_c2s(
        60,
        &reg_urls,
        &reg_urls.encode_request(3, limits, 4096).unwrap(),
        |hdr, b| RegisterUrlsV1Request::decode_request(hdr, b, limits),
        &RegisterUrlsV1Response,
        &RegisterUrlsV1Response::encode_success(3, 4096).unwrap(),
        |_, b| RegisterUrlsV1Response::decode_body(b),
    );

    let search_req = SearchSessionsWithParticipantsV1Request {
        session_type_id: 1,
        participant_guids: vec![player_guid],
    };
    let search_resp = SearchSessionsWithParticipantsV1Response {
        results: vec![GameSessionSearchWithParticipantsResult {
            base: GameSessionSearchResult {
                key: GameSessionKey {
                    type_id: 1,
                    session_id: 99,
                },
                host_pid: player_guid,
                host_urls: vec![Some(b"prudp://dummyUrl".to_vec())],
                attributes: vec![Property { id: 3, value: 0 }, Property { id: 5, value: 4 }],
            },
            participants: vec![player_guid],
        }],
    };
    h.exchange_c2s(
        80,
        &search_req,
        &search_req.encode_request(4, limits, 4096).unwrap(),
        |hdr, b| SearchSessionsWithParticipantsV1Request::decode_request(hdr, b, limits),
        &search_resp,
        &search_resp.encode_success(4, limits, 4096).unwrap(),
        |_, b| SearchSessionsWithParticipantsV1Response::decode_body(b, limits),
    );

    // 4) Server -> Client NotificationProtocol::ProcessNotificationEvent_V1 + client reply
    let notif_json = NotificationJson {
        facility: "GameSession".to_owned(),
        code: 1,
        params: BTreeMap::from([
            ("majortype".to_owned(), NotificationParam::Int(7)),
            ("minortype".to_owned(), NotificationParam::Int(1)),
            ("param1".to_owned(), NotificationParam::Int(99)),
            ("param2".to_owned(), NotificationParam::Int(99)),
            ("param3".to_owned(), NotificationParam::Int(1)),
        ]),
    };
    let notif_event = NotificationEvent::from_json(player_guid, &notif_json, limits).unwrap();
    let notif_body = notif_event.encode_body(limits, 4096).unwrap();
    let started = h
        .out_calls
        .begin(
            notification::PROTOCOL_NAME,
            notification::METHOD_PROCESS_NOTIFICATION_EVENT_V1,
            &[],
            &notif_body,
            100,
        )
        .unwrap();
    let rx = h.send_s2c(&started.wire, 100);
    let msgs = rv::decode(&rx[0], 4096, 1).unwrap();
    let [RvMessage::Request { header, body }] = msgs.as_slice() else {
        panic!("expected notification request");
    };
    let decoded_notif = NotificationEvent::decode_request(header, body, limits).unwrap();
    assert_eq!(decoded_notif.source, player_guid);
    assert_eq!(decoded_notif.parse_json(limits).unwrap(), notif_json);

    let reply_wire = NotificationEvent::encode_success_reply(header.call_id, 4096).unwrap();
    let delivered = h.send_c2s(&reply_wire, 110);
    assert!(matches!(
        h.out_calls.receive(&delivered[0], 112).unwrap(),
        outgoing::Reply::Success { ref call, body: [] } if *call == started.call
    ));

    // 5) UserStorageProtocol: SaveContentAndGetUploadInfo_V1 -> UploadEnd_V1 -> GetContentURL_V1
    {
        use crate::hermes_rv::user_storage::{
            ContentProperty, ContentUploadRequest, ContentUploadResponse, UserContentKey,
            UserStorageRequest, UserStorageResponse,
        };
        let key = UserContentKey {
            type_id: 2,
            content_id: 777,
        };
        let upload_req = UserStorageRequest::SaveContentAndGetUploadInfoV1 {
            properties: vec![ContentProperty {
                property_id: 1,
                value: Variant::U64(42),
            }],
            key,
            upload_requests: vec![ContentUploadRequest {
                field_0c: 0,
                field_10: 16_384,
            }],
        };
        let upload_resp = UserStorageResponse::SaveContentAndGetUploadInfoV1 {
            uploads: vec![ContentUploadResponse {
                url: Some(b"http://192.0.2.10:8080/ugc/upload/777".to_vec()),
                headers: vec![Some(b"Content-Type: application/octet-stream".to_vec())],
            }],
            transaction_id: 0x0011_2233_4455_6677,
        };
        h.exchange_c2s(
            114,
            &upload_req,
            &upload_req.encode_request(5, limits, 4096).unwrap(),
            |hdr, b| UserStorageRequest::decode_request(hdr, b, limits),
            &upload_resp,
            &upload_resp.encode_success(5, limits, 4096).unwrap(),
            |m, b| UserStorageResponse::decode_body(m, b, limits),
        );

        let end_req = UserStorageRequest::UploadEndV1 {
            transaction_id: 0x0011_2233_4455_6677,
            success: true,
            key,
        };
        let end_resp = UserStorageResponse::UploadEndV1(key);
        h.exchange_c2s(
            120,
            &end_req,
            &end_req.encode_request(6, limits, 4096).unwrap(),
            |hdr, b| UserStorageRequest::decode_request(hdr, b, limits),
            &end_resp,
            &end_resp.encode_success(6, limits, 4096).unwrap(),
            |m, b| UserStorageResponse::decode_body(m, b, limits),
        );
    }

    // 6) Graceful DISCONNECT
    h.server.disconnect(&mut h.gate, None, 130).unwrap();
    let disc = h.server.poll(&mut h.gate, 130).unwrap().remove(0);
    let disc_ack = h
        .client
        .receive(remote(), &disc, 131)
        .unwrap()
        .datagrams
        .remove(0);
    assert!(
        h.server
            .receive(&mut h.gate, remote(), &disc_ack, 132)
            .unwrap()
            .disconnected
    );
    assert_eq!(h.gate.releases, 1);
    assert!(h.server.is_finished());
}
