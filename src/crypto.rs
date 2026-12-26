//! Compatibility transforms composed from RustCrypto and flate2 primitives.
//! Keys are caller-owned input; this module embeds no client keys or credentials.
#[cfg(feature = "twofish")]
pub mod twofish;

use crate::Error;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rc4::{KeyInit, StreamCipher};
use std::io::Write as _;

macro_rules! rc4_fn {
    ($name:ident, $size:ident, $len:expr) => {
        pub fn $name(key: &[u8; $len], bytes: &mut [u8]) {
            let mut cipher = rc4::Rc4::<rc4::consts::$size>::new(key.into());
            cipher.apply_keystream(bytes);
        }
    };
}
rc4_fn!(crypt5, U5, 5);
rc4_fn!(crypt9, U9, 9);
rc4_fn!(crypt16, U16, 16);

pub(crate) fn iterate_md5(seed: [u8; 16], rounds: u32) -> [u8; 16] {
    (0..rounds).fold(seed, |digest, _| Md5::digest(digest).into())
}

/// The synchronous and scheduled KDF both hash the previous digest repeatedly.
/// 0x98cf60 / 0x98d170, 0x96a220 / 0x96d728. The selector is a numeric argument,
/// not the password length. Rayman's login caller 0x9af220 supplies the returned
/// principal ID; other callers must establish their own selector mapping.
pub fn derive_key(password: &[u8], selector: u32) -> Result<[u8; 16], Error> {
    if password.is_empty() || password.len() > 4096 || password.contains(&0) {
        return Err(Error::Limit);
    }
    Ok(iterate_md5(
        Md5::digest(password).into(),
        64_999 + (selector % 1024),
    ))
}

/// Account creation uses the scheduled MD5 job with exactly 65,000 rounds
/// (0x98d24c -> 0x96aa38 -> 0x96d728), then lowercase hex (0x95bc0c).
/// This digest is password-equivalent material; keep it private.
pub fn account_digest(password: &[u8]) -> Result<[u8; 16], Error> {
    derive_key(password, 0)
}

/// Continue the same digest chain after the service allocates a principal ID.
pub fn key_from_account_digest(digest: [u8; 16], principal_id: u32) -> [u8; 16] {
    iterate_md5(digest, principal_id % 1024)
}

pub(crate) fn mac(key: &[u8]) -> Result<Hmac<Md5>, Error> {
    <Hmac<Md5> as Mac>::new_from_slice(key).map_err(|_| Error::Authentication)
}

pub fn seal(key: &[u8; 16], plain: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let total = plain.len().checked_add(16).ok_or(Error::Limit)?;
    if total > max {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(plain);
    crypt16(key, &mut out);
    let tag = mac(key)?.chain_update(&out).finalize().into_bytes();
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn open(key: &[u8; 16], sealed: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    if sealed.len() > max {
        return Err(Error::Limit);
    }
    let (ciphertext, tag) = sealed.split_last_chunk::<16>().ok_or(Error::Truncated)?;
    mac(key)?
        .chain_update(ciphertext)
        .verify_slice(tag)
        .map_err(|_| Error::Authentication)?;
    let mut out = ciphertext.to_vec();
    crypt16(key, &mut out);
    Ok(out)
}

/// Station compression uses one byte before the payload. Zero means raw;
/// nonzero is only an allocation hint. Never trust it as an output bound.
pub fn decompress(bytes: &[u8], max_input: usize, max_output: usize) -> Result<Vec<u8>, Error> {
    if bytes.len() > max_input || max_output > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    let (&hint, payload) = bytes.split_first().ok_or(Error::Truncated)?;
    if hint == 0 {
        if payload.len() > max_output {
            return Err(Error::Limit);
        }
        return Ok(payload.to_vec());
    }
    // Keep one extra byte to distinguish an exact fit from excess output.
    // Grow on demand: tiny compressed frames must not retain max_output each.
    let limit = max_output.checked_add(1).ok_or(Error::Limit)?;
    let initial = payload.len().saturating_mul(2).clamp(256, 8192).min(limit);
    let mut out = vec![0; initial];
    let mut decoder = Decompress::new(true);
    loop {
        let consumed = usize::try_from(decoder.total_in()).map_err(|_| Error::Limit)?;
        let written = usize::try_from(decoder.total_out()).map_err(|_| Error::Limit)?;
        if written == out.len() {
            let next = (out.len() * 2).min(limit);
            out.reserve_exact(next - out.len());
            out.resize(next, 0);
        }
        let status = decoder
            .decompress(
                &payload[consumed..],
                &mut out[written..],
                FlushDecompress::None,
            )
            .map_err(|_| Error::Compression)?;
        let len = usize::try_from(decoder.total_out()).map_err(|_| Error::Limit)?;
        if len > max_output {
            return Err(Error::Limit);
        }
        if status == Status::StreamEnd {
            if decoder.total_in() != payload.len() as u64 {
                return Err(Error::Compression);
            }
            out.truncate(len);
            return Ok(out.into_boxed_slice().into_vec());
        }
        // A truncated stream cannot make progress, even with output room.
        if decoder.total_in() == consumed as u64 && len == written {
            return Err(Error::Compression);
        }
    }
}

/// Owned variant of [`decompress`] that avoids a second allocation on raw
/// (`hint == 0`) payloads by shifting out the 1-byte prefix in place.
pub(crate) fn decompress_owned(
    mut bytes: Vec<u8>,
    max_input: usize,
    max_output: usize,
) -> Result<Vec<u8>, Error> {
    if bytes.len() > max_input || max_output > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    let &hint = bytes.first().ok_or(Error::Truncated)?;
    if hint == 0 {
        if bytes.len() - 1 > max_output {
            return Err(Error::Limit);
        }
        bytes.copy_within(1.., 0);
        bytes.pop();
        return Ok(bytes);
    }
    decompress(&bytes, max_input, max_output)
}

/// The raw representation is an explicit client-supported compression variant.
pub fn uncompressed(bytes: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let len = bytes.len().checked_add(1).ok_or(Error::Limit)?;
    if len > max {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(len);
    out.push(0);
    out.extend_from_slice(bytes);
    Ok(out)
}

/// Quazal `ZLibCompression::Compress` (`0x003ac620`): emits a 1-byte ratio
/// prefix (`0x00` = raw uncompressed bytes; `1..=255` = zlib deflate stream)
/// choosing zlib only when it strictly reduces wire length, bounded by
/// `max_wire`.
pub fn compress_zlib_if_smaller(plain: &[u8], max_wire: usize) -> Result<Vec<u8>, Error> {
    if plain.is_empty() {
        return uncompressed(plain, max_wire);
    }
    let mut encoder = ZlibEncoder::new(vec![0], Compression::default());
    if encoder.write_all(plain).is_ok()
        && let Ok(mut out) = encoder.finish()
        && out.len() > 1
        && out.len() - 1 < plain.len()
    {
        if out.len() > max_wire {
            return Err(Error::Limit);
        }
        out[0] = (plain.len() / (out.len() - 1)).saturating_add(1).min(255) as u8;
        return Ok(out);
    }
    uncompressed(plain, max_wire)
}

#[cfg(test)]
mod tests;
