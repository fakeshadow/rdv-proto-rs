use super::*;
use crate::encode_frame;
struct Gate {
    admit: usize,
    release: usize,
    valid: bool,
    deny: bool,
    reply: Vec<u8>,
}
impl Admission for Gate {
    type Handle = u32;
    type Error = Error;
    fn admit(&mut self, request: Connect<'_>) -> Result<Accepted<u32>, Error> {
        self.admit += 1;
        assert_eq!(request.remote, remote());
        assert_eq!(request.session, 7);
        if self.deny || request.payload != b"proof" {
            return Err(Error::Authentication);
        }
        Ok(Accepted {
            handle: 42,
            reply: self.reply.clone(),
        })
    }
    fn validate(&mut self, handle: u32) -> Result<(), Error> {
        assert_eq!(handle, 42);
        if self.valid {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
    fn release(&mut self, handle: u32) {
        assert_eq!(handle, 42);
        self.release += 1;
    }
}
fn gate() -> Gate {
    Gate {
        admit: 0,
        release: 0,
        valid: true,
        deny: false,
        reply: b"ok".to_vec(),
    }
}
fn remote() -> SocketAddr {
    "192.0.2.1:1000".parse().unwrap()
}
fn settings() -> Settings {
    Settings {
        profile: Profile::LegacyChecksum1Rc4,
        local_station: 0x31,
        remote_station: 0x32,
        local_checksum_seed: ChecksumSeed::U8(0),
        remote_checksum_seed: ChecksumSeed::U8(0),
        station_key: [1; 5],
        limits: Limits::default(),
        max_connect_payload: 100,
        max_reply_payload: 2,
        timeout_ms: 10,
    }
}
fn syn() -> Vec<u8> {
    // Independent checksum: 0x00203132 -> byte fold0x83.
    vec![0x32, 0x31, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x83]
}
fn connect(body: &[u8], flags: u8, signature: u32) -> Vec<u8> {
    let payload = transport::encode_station_payload(body, &[1; 5], 100).unwrap();
    encode_frame(
        &Frame {
            source: 0x32,
            destination: 0x31,
            kind: 1,
            flags,
            session: 7,
            field_14: 123,
            sequence: 1,
            connection_signature: Some(signature),
            fragment: None,
            payload: &payload,
        },
        Limits::default(),
        0,
    )
    .unwrap()
}
#[test]
fn mandatory_admission_retry_binding_and_revocation() {
    let mut h = Handshake::new(settings(), remote(), 123, 8, 0).unwrap();
    let mut g = gate();
    assert!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 0)
            .is_err()
    );
    assert_eq!(g.admit, 0);
    h.receive(&mut g, remote(), &syn(), 0).unwrap();
    assert!(
        h.receive(&mut g, remote(), &connect(b"", 0x30, 456), 0)
            .is_err()
    );
    let reply = h
        .receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 1)
        .unwrap();
    let value = reply.established.unwrap();
    assert_eq!(value.handle, 42);
    assert_eq!(
        (
            value.binding.incoming.field_14,
            value.binding.outgoing.field_14
        ),
        (123, 456)
    );
    assert_eq!(
        (value.first_incoming_sequence, value.first_outgoing_sequence),
        (2, 1)
    );
    assert_eq!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x70, 456), 2)
            .unwrap()
            .datagram,
        reply.datagram
    );
    assert!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x70, 457), 2)
            .is_err()
    );
    assert_eq!(g.admit, 2); // denied empty plus successful proof; no re-admit on retry
    g.valid = false;
    assert!(h.poll(&mut g, 3).is_err());
    assert!(h.is_closed());
    assert_eq!(g.release, 1);
    h.close(&mut g);
    assert_eq!(g.release, 1);
}
#[test]
fn response_budget_rolls_back_admission_and_rejections_do_not_commit() {
    let mut h = Handshake::new(settings(), remote(), 123, 8, 0).unwrap();
    let mut g = gate();
    h.receive(&mut g, remote(), &syn(), 0).unwrap();
    g.deny = true;
    assert!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 1)
            .is_err()
    );
    assert_eq!(g.release, 0);
    g.deny = false;
    g.reply = vec![0; 3];
    assert!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 1)
            .is_err()
    );
    assert_eq!(g.release, 1);
    g.reply = b"ok".to_vec();
    h.receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 1)
        .unwrap();
    h.close(&mut g);
    assert_eq!(g.release, 2);
    let mut s = settings();
    s.limits.max_datagram = 19; // reply needs20 bytes
    assert!(Handshake::<u32>::new(s, remote(), 123, 8, 0).is_err());
}
#[test]
fn preadmission_checks_deadline_and_clock_are_bounded() {
    let mut h = Handshake::new(settings(), remote(), 123, 8, 0).unwrap();
    let mut g = gate();
    let mut bad = syn();
    bad[1] ^= 1;
    assert!(h.receive(&mut g, remote(), &bad, 0).is_err());
    assert!(h.receive(&mut g, remote(), &syn().repeat(2), 0).is_err());
    h.receive(&mut g, remote(), &syn(), 9).unwrap();
    assert!(
        h.receive(&mut g, remote(), &connect(b"proof", 0x30, 456), 10)
            .is_err()
    );
    assert_eq!(g.admit, 0);
    assert!(h.is_closed());
    let mut h = Handshake::new(settings(), remote(), 123, 8, 5).unwrap();
    assert!(h.poll(&mut g, 4).is_err());
    assert!(h.is_closed());
}
