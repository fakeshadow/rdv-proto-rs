use super::*;
// Hand-computed synthetic type-2 frame; not an encoder round trip or captured game data.
// Payload length is 0x0002. The checksum is calculated below by hand.
const FRAME: [u8; 16] = [
    0x20, 0x31, 0x42, 1, 4, 3, 2, 1, 5, 0, 0, 2, 0, 0xaa, 0xbb, 0,
];
fn seeds() -> [Option<u8>; 9] {
    let mut s = [None; 9];
    s[2] = Some(0);
    s
}
fn sample() -> Vec<u8> {
    // LE words 01423120,01020304,02000005; tail 00 aa bb.
    // sum=04443429; byte fold=a5; tails=165; total=0x0a.
    let mut b = FRAME.to_vec();
    b[15] = 0x0a;
    b
}
#[test]
fn control_header_has_fourteen_bytes_before_checksum() {
    let bytes = [0x31, 0x32, 0x20, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0x8d];
    let mut seeds = [None; 9];
    seeds[3] = Some(0);
    let mut frames = decode_datagram(&bytes, Limits::default(), &seeds).unwrap();
    assert_eq!(frames[0].connection_signature, Some(0x04030201));
    assert!(frames[0].payload.is_empty());
    assert_eq!(
        encode_frame(&frames[0], Limits::default(), 0).unwrap(),
        bytes
    );
    for n in 0..bytes.len() {
        assert!(decode_datagram(&bytes[..n], Limits::default(), &seeds).is_err());
    }
    let mut connect = Frame {
        kind: 1,
        flags: 0x70,
        payload: b"ticket",
        ..frames.remove(0)
    };
    let wire = encode_frame(&connect, Limits::default(), 0).unwrap();
    assert_eq!(&wire[14..16], &[6, 0]);
    assert_eq!(
        decode_datagram(&wire, Limits::default(), &seeds).unwrap()[0],
        connect
    );
    connect.connection_signature = None;
    assert!(encode_frame(&connect, Limits::default(), 0).is_err());
}
#[test]
fn checksum_carry_is_not_byte_sum() {
    assert_eq!(checksum(&[0xff, 0, 0, 0, 1, 0, 0, 0], 0), 1);
    assert_eq!(checksum(&[0xff; 8], 0), 0xfb);
    assert_eq!(checksum(&[1, 2, 3], 7), 13);
}
#[test]
fn independent_data_frame_truncation_checksum_and_limits() {
    let b = sample();
    let v = decode_datagram(&b, Limits::default(), &seeds()).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].field_14, 0x01020304);
    assert_eq!(v[0].sequence, 5);
    assert_eq!(v[0].payload, [0xaa, 0xbb]);
    for len in 0..b.len() {
        assert!(decode_datagram(&b[..len], Limits::default(), &seeds()).is_err());
    }
    let mut broken = b.clone();
    broken[14] ^= 1;
    assert_eq!(
        decode_datagram(&broken, Limits::default(), &seeds()),
        Err(Error::Checksum)
    );
    assert_eq!(
        decode_datagram(
            &b,
            Limits {
                max_payload: 1,
                ..Limits::default()
            },
            &seeds()
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        decode_datagram(&b, Limits::default(), &[None; 9]),
        Err(Error::Unsupported)
    );
}
#[test]
fn coalesced_frames_have_individual_checksums() {
    let b = sample().repeat(2);
    assert_eq!(
        decode_datagram(&b, Limits::default(), &seeds())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        decode_datagram(
            &b,
            Limits {
                max_frames: 1,
                ..Limits::default()
            },
            &seeds()
        ),
        Err(Error::Limit)
    );
}
#[test]
fn compact_boundaries_and_request_direction() {
    let mut r = Reader::new(&[0xfe, 0xff, 0x7f, 0, 0x7f, 0xff, 0xff]);
    assert_eq!(r.compact().unwrap(), (126, true));
    assert_eq!(r.compact().unwrap(), (127, true));
    assert_eq!(r.compact().unwrap(), (65535, false));
    assert_eq!(
        Reader::new(&[0x7f, 1, 0]).compact(),
        Err(Error::Noncanonical)
    );
    let (h, p) = request_header(&[0xa4, 7, 0, 0, 0, 4, 0, 0, 0, 0xde, 0xad]).unwrap();
    assert_eq!(h.protocol, 0x24);
    assert_eq!(h.method, 4);
    assert_eq!(h.call_context, 7);
    assert_eq!(p, [0xde, 0xad]);
}
#[test]
fn malformed_types_and_length_are_not_guessed() {
    let mut b = sample();
    b[2] = 7;
    assert_eq!(
        decode_datagram(&b, Limits::default(), &seeds()),
        Err(Error::Unsupported)
    );
    b[2] = 0x42;
    b[11] = 0xff;
    b[12] = 0xff;
    assert!(decode_datagram(&b, Limits::default(), &seeds()).is_err());
    assert_eq!(
        Reader::new(&[2, 0, 1]).string_bytes(8),
        Err(Error::Truncated)
    );
}

#[test]
fn writer_matches_reader_scalars_ddl_strings_and_limits() {
    let mut w = Writer::new(32);
    w.u8(0x12).unwrap();
    w.u16(0x3456).unwrap();
    w.u32(0x789a_bcde).unwrap();
    w.u64(0x0102_0304_0506_0708).unwrap();
    w.ddl_string(b"abc", 8).unwrap();
    w.ddl_string_opt(None, 8).unwrap();
    assert_eq!(w.ddl_string(b"a\0b", 8), Err(Error::Noncanonical));
    assert_eq!(w.ddl_string(b"12345678", 8), Err(Error::Limit));
    let out = w.into_vec();
    let mut r = Reader::new(&out);
    assert_eq!(r.u8().unwrap(), 0x12);
    assert_eq!(r.u16().unwrap(), 0x3456);
    assert_eq!(r.u32().unwrap(), 0x789a_bcde);
    assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
    assert_eq!(r.ddl_string(8).unwrap(), Some(b"abc".as_slice()));
    assert_eq!(r.ddl_string(8).unwrap(), None);
    assert_eq!(r.remaining(), 0);
}
