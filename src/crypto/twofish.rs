//! Optional Quazal PRUDPv0 Twofish-256-CBC and Kerberos payload/key transforms.
//!
//! All keys, access keys, and salts are caller-supplied; this module embeds no
//! game credentials or secrets.

use cbc::{Decryptor, Encryptor};
use cipher::generic_array::GenericArray;
use cipher::{BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use hmac::Mac;
use md5::{Digest, Md5};
use twofish::Twofish;

use crate::{Error, Frame};

/// Derived PRUDPv0 Twofish-256 key material and 1-byte checksum base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwofishPrudpKeys {
    pub hmac_key: [u8; 16],
    pub raw_twofish_key: [u8; 32],
    pub key_hex64: String,
    pub checksum_base: u8,
}

/// Applies MD5 `iterations` times (`FUN_003b8854`).
#[must_use]
pub fn md5_iter(input: &[u8], iterations: u32) -> [u8; 16] {
    if iterations == 0 {
        let mut out = [0u8; 16];
        let copy_len = input.len().min(16);
        out[..copy_len].copy_from_slice(&input[..copy_len]);
        return out;
    }
    super::iterate_md5(Md5::digest(input).into(), iterations - 1)
}

/// Computes standard 16-byte HMAC-MD5 (`FUN_003b9cf0`).
#[must_use]
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    super::mac(key)
        .map(|mac| mac.chain_update(data).finalize().into_bytes().into())
        .unwrap_or([0u8; 16])
}

fn encode_hex(bytes: &[u8], table: &[u8; 16]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes `bytes` as uppercase ASCII hexadecimal.
#[must_use]
pub fn encode_hex_upper(bytes: &[u8]) -> String {
    encode_hex(bytes, b"0123456789ABCDEF")
}

/// Encodes `bytes` as lowercase ASCII hexadecimal.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    encode_hex(bytes, b"0123456789abcdef")
}

fn derive_twofish_raw_key_parts(hmac_key: &[u8; 16], seed_a: &[u8], seed_b: &[u8]) -> [u8; 32] {
    let len_with_nul = seed_a.len().saturating_add(seed_b.len()).saturating_add(1) as u16;
    let digest16: [u8; 16] = super::mac(hmac_key)
        .map(|mac| {
            mac.chain_update(len_with_nul.to_le_bytes())
                .chain_update(seed_a)
                .chain_update(seed_b)
                .chain_update([0u8])
                .finalize()
                .into_bytes()
                .into()
        })
        .unwrap_or([0u8; 16]);
    let mut raw32 = [0u8; 32];
    raw32.as_chunks_mut::<16>().0.fill(digest16);
    raw32
}

/// Derives a 32-byte Twofish-256 key (`h || h`) and its 64-char uppercase hex
/// representation from `hmac_key` and `seed` (`FUN_003aae30`).
///
/// The HMAC-MD5 message is `u16_le(seed.len() + 1) || seed || 0x00`.
#[must_use]
pub fn derive_twofish_key_from_hmac(hmac_key: &[u8; 16], seed: &[u8]) -> (String, [u8; 32]) {
    let raw32 = derive_twofish_raw_key_parts(hmac_key, seed, &[]);
    (encode_hex_upper(&raw32), raw32)
}

/// Derives PRUDPv0 Twofish-256 key material and 1-byte checksum base from a
/// caller-supplied `access_key` and `salt` (`FUN_00370d60`, `FUN_003aaae0`,
/// `FUN_003aae30`, `FUN_003a9c1c`).
#[must_use]
pub fn derive_access_key_material(access_key: &[u8], salt: &[u8]) -> TwofishPrudpKeys {
    let first: [u8; 16] = Md5::new()
        .chain_update(access_key)
        .chain_update(salt)
        .finalize()
        .into();
    let hmac_key = super::iterate_md5(first, 4_999);
    let raw_twofish_key = derive_twofish_raw_key_parts(&hmac_key, access_key, salt);
    let key_hex64 = encode_hex_upper(&raw_twofish_key);
    let checksum_base = key_hex64.bytes().fold(0u8, u8::wrapping_add);

    TwofishPrudpKeys {
        hmac_key,
        raw_twofish_key,
        key_hex64,
        checksum_base,
    }
}

/// Derives a 32-byte Twofish-256 key from a 16-byte Kerberos key
/// (`FUN_003a23b8`, `FUN_003bd010`).
#[must_use]
pub fn kerberos_twofish_key(key16: &[u8; 16]) -> [u8; 32] {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut key_lower = [0u8; 32];
    for (index, &b) in key16.iter().enumerate() {
        key_lower[index * 2] = LOWER[usize::from(b >> 4)];
        key_lower[index * 2 + 1] = LOWER[usize::from(b & 0x0f)];
    }
    let hmac_key = md5_iter(&key_lower, 1_000);
    derive_twofish_raw_key_parts(&hmac_key, &key_lower, &[])
}

fn padded_len(len: usize) -> usize {
    let rem = len % 16;
    if rem == 0 {
        len
    } else {
        let aligned = len & !15;
        if rem < 12 { aligned + 16 } else { aligned + 32 }
    }
}

/// Quazal Twofish padding (`FUN_003bdf0c` `AddPadding`).
///
/// - If `buf.len() % 16 == 0`, appends 0 bytes.
/// - Otherwise chooses the next 16-byte boundary leaving at least 5 bytes
///   (`0x80` + >=4 count bytes), appends `0x80`, and fills the remaining
///   `pad_count` bytes with `pad_count as u8`.
pub fn quazal_add_padding(buf: &mut Vec<u8>) {
    let target = padded_len(buf.len());
    if target == buf.len() {
        return;
    }
    let pad_count = (target - buf.len() - 1) as u8;
    buf.push(0x80);
    buf.resize(target, pad_count);
}

/// Quazal Twofish unpadding (`FUN_003be00c` `RemovePadding`).
pub fn quazal_remove_padding(buf: &mut Vec<u8>) {
    if !buf.len().is_multiple_of(16) {
        return;
    }
    let Some((&pad_val, prefix)) = buf.split_last() else {
        return;
    };
    if let Some(marker) = prefix.iter().rposition(|&b| b != pad_val)
        && buf[marker] == 0x80
        && buf.len() - 1 - marker == usize::from(pad_val)
    {
        buf.truncate(marker);
    }
}

/// Builds the 16-byte PRUDPv0 Twofish CBC IV context from a [`Frame`] header
/// (`0x003d12a8`).
#[must_use]
pub fn build_prudp_iv_ctx(frame: &Frame<'_>) -> [u8; 16] {
    let mut ctx = [0u8; 16];
    ctx[0] = frame.source;
    ctx[1] = frame.destination;
    ctx[2] = frame.kind & 0x07;
    ctx[3] = frame.session;
    ctx[4..8].copy_from_slice(&frame.field_14.to_le_bytes());
    ctx[8..10].copy_from_slice(&frame.sequence.to_le_bytes());
    ctx[10..14].copy_from_slice(&frame.connection_signature.unwrap_or(0).to_le_bytes());
    ctx[14] = frame.fragment.unwrap_or(0);
    ctx[15] = 0x00;
    ctx
}

/// Computes the 16-byte PRUDPv0 CBC IV (`FUN_003bd39c` / `FUN_003bd954` /
/// `FUN_00387c9c`): Twofish-256-ECB encryption of `iv_ctx` followed by
/// per-32-bit-word byte reversal.
pub fn derive_prudp_iv(key: &[u8; 32], iv_ctx: &[u8; 16]) -> Result<[u8; 16], Error> {
    let cipher = Twofish::new_from_slice(key).map_err(|_| Error::Authentication)?;
    let mut block = GenericArray::clone_from_slice(iv_ctx);
    cipher.encrypt_block(&mut block);
    block
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .for_each(|w| w.reverse());
    Ok(block.into())
}

fn transform_cbc_blocks(input: &[u8], mut f: impl FnMut(&mut [u8; 16])) -> Result<Vec<u8>, Error> {
    if !input.len().is_multiple_of(16) {
        return Err(Error::Noncanonical);
    }
    let mut out = input.to_vec();
    out.as_chunks_mut::<16>().0.iter_mut().for_each(&mut f);
    Ok(out)
}

fn encrypt_twofish_cbc_in_place(
    key: &[u8; 32],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), Error> {
    if buf.is_empty() {
        return Ok(());
    }
    if !buf.len().is_multiple_of(16) {
        return Err(Error::Noncanonical);
    }
    let mut enc =
        Encryptor::<Twofish>::new_from_slices(key, iv).map_err(|_| Error::Authentication)?;
    for chunk in buf.as_chunks_mut::<16>().0 {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    Ok(())
}

/// Encrypts a 16-byte-aligned buffer using Twofish-256-CBC.
pub fn encrypt_twofish_cbc(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = plaintext.to_vec();
    encrypt_twofish_cbc_in_place(key, iv, &mut out)?;
    Ok(out)
}

/// Decrypts a 16-byte-aligned buffer using Twofish-256-CBC.
pub fn decrypt_twofish_cbc(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    let mut dec =
        Decryptor::<Twofish>::new_from_slices(key, iv).map_err(|_| Error::Authentication)?;
    transform_cbc_blocks(ciphertext, |chunk| {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
    })
}

/// Encrypts a compressed PRUDPv0 payload (`quazal_add_padding` ->
/// `Twofish-256-CBC(key, derive_prudp_iv(key, iv_ctx))`).
pub fn encrypt_prudp_payload(
    key: &[u8; 32],
    iv_ctx: &[u8; 16],
    compressed: &[u8],
) -> Result<Vec<u8>, Error> {
    if compressed.is_empty() {
        return Ok(Vec::new());
    }
    let iv = derive_prudp_iv(key, iv_ctx)?;
    let mut out = Vec::with_capacity(padded_len(compressed.len()));
    out.extend_from_slice(compressed);
    quazal_add_padding(&mut out);
    encrypt_twofish_cbc_in_place(key, &iv, &mut out)?;
    Ok(out)
}

/// Decrypts a PRUDPv0 payload (`Twofish-256-CBC(key, derive_prudp_iv(key,
/// iv_ctx))` -> `quazal_remove_padding`).
pub fn decrypt_prudp_payload(
    key: &[u8; 32],
    iv_ctx: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    let iv = derive_prudp_iv(key, iv_ctx)?;
    let mut plaintext = decrypt_twofish_cbc(key, &iv, ciphertext)?;
    quazal_remove_padding(&mut plaintext);
    Ok(plaintext)
}

/// Kerberos ticket / RequestData encryption (`FUN_00370184`):
/// `quazal_add_padding(pt) -> Twofish-256-CBC(kerberos_twofish_key(key16), IV=0) -> append 16B HMAC-MD5(key16, ct)`.
pub fn kerberos_encrypt(key16: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let tf_key = kerberos_twofish_key(key16);
    let mut out = Vec::with_capacity(padded_len(plaintext.len()) + 16);
    out.extend_from_slice(plaintext);
    quazal_add_padding(&mut out);
    encrypt_twofish_cbc_in_place(&tf_key, &[0u8; 16], &mut out)?;
    let tag = hmac_md5(key16, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Kerberos ticket / RequestData decryption (`FUN_003700bc` / `FUN_0037033c`):
/// verify and strip 16B `HMAC-MD5(key16, ct)` ->
/// `Twofish-256-CBC(kerberos_twofish_key(key16), IV=0)` -> `quazal_remove_padding`.
pub fn kerberos_decrypt(key16: &[u8; 16], ciphertext_with_mac: &[u8]) -> Result<Vec<u8>, Error> {
    let (ct, tag) = ciphertext_with_mac
        .split_last_chunk::<16>()
        .ok_or(Error::Truncated)?;
    super::mac(key16)?
        .chain_update(ct)
        .verify_slice(tag)
        .map_err(|_| Error::Authentication)?;

    let tf_key = kerberos_twofish_key(key16);
    let mut pt = decrypt_twofish_cbc(&tf_key, &[0u8; 16], ct)?;
    quazal_remove_padding(&mut pt);
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_boundaries_and_roundtrip() {
        // Multiple of 16: unchanged.
        let mut b16 = vec![0x41u8; 16];
        quazal_add_padding(&mut b16);
        assert_eq!(b16.len(), 16);
        quazal_remove_padding(&mut b16);
        assert_eq!(b16, vec![0x41u8; 16]);

        // rem == 11 (< 12): pads to 16 with 0x80 + 4 x 0x04.
        let mut b11 = vec![0x42u8; 11];
        quazal_add_padding(&mut b11);
        assert_eq!(b11.len(), 16);
        assert_eq!(&b11[11..], &[0x80, 4, 4, 4, 4]);
        quazal_remove_padding(&mut b11);
        assert_eq!(b11, vec![0x42u8; 11]);

        // rem == 12 (>= 12): bumps to 32 with 0x80 + 19 x 0x13.
        let mut b12 = vec![0x43u8; 12];
        quazal_add_padding(&mut b12);
        assert_eq!(b12.len(), 32);
        assert_eq!(b12[12], 0x80);
        assert!(b12[13..].iter().all(|&x| x == 19));
        quazal_remove_padding(&mut b12);
        assert_eq!(b12, vec![0x43u8; 12]);
    }

    #[test]
    fn synthetic_prudp_payload_and_kerberos_roundtrip_and_tamper_rejection() {
        let keys = derive_access_key_material(b"synthetic-key", b"synthetic-salt-value");
        assert_eq!(keys.key_hex64.len(), 64);
        assert_eq!(keys.raw_twofish_key[..16], keys.raw_twofish_key[16..]);
        assert_eq!(
            keys.checksum_base,
            keys.key_hex64.bytes().fold(0u8, u8::wrapping_add)
        );

        let frame = Frame {
            source: 0x3f,
            destination: 0x31,
            kind: 2,
            flags: 0x70,
            session: 7,
            field_14: 0x4433_2211,
            sequence: 5,
            connection_signature: None,
            fragment: Some(0),
            payload: &[],
        };
        let iv_ctx = build_prudp_iv_ctx(&frame);
        assert_eq!(
            iv_ctx,
            [
                0x3f, 0x31, 0x02, 0x07, 0x11, 0x22, 0x33, 0x44, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
        );

        let pt = b"synthetic-twofish-prudp-payload-bytes";
        let ct = encrypt_prudp_payload(&keys.raw_twofish_key, &iv_ctx, pt).unwrap();
        assert_eq!(ct.len() % 16, 0);
        assert_eq!(
            decrypt_prudp_payload(&keys.raw_twofish_key, &iv_ctx, &ct).unwrap(),
            pt
        );
        assert_eq!(
            decrypt_prudp_payload(&keys.raw_twofish_key, &iv_ctx, &ct[..ct.len() - 1]),
            Err(Error::Noncanonical)
        );

        let user_key = crate::crypto::derive_key(b"synthetic-password", 42).unwrap();
        let mut kerb_ct = kerberos_encrypt(&user_key, b"synthetic-kerberos-ticket").unwrap();
        assert_eq!(
            kerberos_decrypt(&user_key, &kerb_ct).unwrap(),
            b"synthetic-kerberos-ticket"
        );
        kerb_ct[0] ^= 0x01;
        assert_eq!(
            kerberos_decrypt(&user_key, &kerb_ct),
            Err(Error::Authentication)
        );
        assert_eq!(
            kerberos_decrypt(&user_key, &[0u8; 10]),
            Err(Error::Truncated)
        );
    }
}
