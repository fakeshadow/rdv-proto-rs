use super::*;

fn compressed(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(vec![1], flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn compressed_output_retains_only_decoded_bytes() {
    for plain in [b"".as_slice(), b"hello"] {
        let zipped = compressed(plain);
        let decoded = decompress(&zipped, zipped.len(), 16 * 1024 * 1024).unwrap();
        assert_eq!(decoded, plain);
        assert_eq!(decoded.capacity(), decoded.len());
    }
}

#[test]
fn incremental_inflate_preserves_limits_and_strict_stream_validation() {
    for len in [0, 1, 8191, 8192, 8193, 16384, 65536] {
        let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let zipped = compressed(&plain);
        for bound in [len, len + 1, 1_048_576] {
            assert_eq!(decompress(&zipped, zipped.len(), bound).unwrap(), plain);
        }
        if len != 0 {
            assert_eq!(
                decompress(&zipped, zipped.len(), len - 1),
                Err(Error::Limit)
            );
        }
        assert_eq!(
            decompress(&zipped, zipped.len() - 1, len),
            Err(Error::Limit)
        );
        assert!(decompress(&zipped[..zipped.len() - 1], zipped.len(), len).is_err());
        let mut bad_checksum = zipped.clone();
        *bad_checksum.last_mut().unwrap() ^= 1;
        assert!(decompress(&bad_checksum, bad_checksum.len(), len).is_err());
        let mut trailing = zipped.clone();
        trailing.push(0);
        assert_eq!(
            decompress(&trailing, trailing.len(), len),
            Err(Error::Compression)
        );
        let concatenated = [zipped.as_slice(), &zipped[1..]].concat();
        assert_eq!(
            decompress(&concatenated, concatenated.len(), len),
            Err(Error::Compression)
        );
    }
}
#[test]
fn independent_kdf_vector() {
    // Independently computed with Python hashlib, 65,007 hashes.
    assert_eq!(
        derive_key(b"synthetic-password", 7).unwrap(),
        [
            0x0d, 0x02, 0x8a, 0x94, 0xe3, 0x5a, 0xdd, 0x5d, 0x87, 0x9d, 0xfa, 0x2a, 0x77, 0xcf,
            0x98, 0x53
        ]
    );
}
#[test]
fn rejects_tampering_before_plaintext_and_bounds_output() {
    let key = [0x42; 16];
    let sealed = seal(&key, b"synthetic", 100).unwrap();
    assert_eq!(open(&key, &sealed, 100).unwrap(), b"synthetic");
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert_eq!(open(&key, &bad, 100), Err(Error::Authentication));
    }
    assert_eq!(open(&key, &sealed, 16), Err(Error::Limit));
    assert_eq!(decompress(&[0, 1, 2], 3, 1), Err(Error::Limit));
    // Python zlib.compress(b"hello"), with independent hint byte.
    let zipped = [
        2, 0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0, 0x06, 0x2c, 0x02, 0x15,
    ];
    assert_eq!(decompress(&zipped, 100, 5).unwrap(), b"hello");
    assert_eq!(decompress(&zipped, 100, 4), Err(Error::Limit));
    assert!(decompress(&zipped[..zipped.len() - 1], 100, 5).is_err());
    let mut trailing = zipped.to_vec();
    trailing.push(0);
    assert!(decompress(&trailing, 100, 5).is_err());
}

#[test]
fn compress_zlib_if_smaller_chooses_raw_or_zlib_and_enforces_max_wire() {
    // Empty and tiny incompressible payloads emit 0x00 raw prefix.
    let empty = compress_zlib_if_smaller(&[], 64).unwrap();
    assert_eq!(empty, [0x00]);
    assert_eq!(decompress(&empty, 64, 64).unwrap(), b"");

    let tiny = [1u8, 2, 3];
    let raw = compress_zlib_if_smaller(&tiny, 64).unwrap();
    assert_eq!(raw, [0x00, 1, 2, 3]);
    assert_eq!(decompress(&raw, 64, 64).unwrap(), tiny);
    assert_eq!(compress_zlib_if_smaller(&tiny, 3), Err(Error::Limit));

    // Compressible payload emits ratio >= 1 and roundtrips cleanly.
    let zeros = vec![0u8; 2048];
    let z = compress_zlib_if_smaller(&zeros, 128).unwrap();
    assert!(z[0] >= 1);
    assert!(z.len() < 128);
    assert_eq!(decompress(&z, 128, 2048).unwrap(), zeros);
    assert_eq!(compress_zlib_if_smaller(&zeros, 4), Err(Error::Limit));
}
