//! PRUDPv0 `OnlineCore` framing, checksum variants and wire profiles.
//!
//! Both Ubisoft `OnlineSDK 1.4.x` (e.g. Rayman Legends, 1-byte checksum) and
//! `Hermes / RendezVousClientSDK` (e.g. Just Dance 2014, 4-byte checksum) share
//! the same PRUDPv0 header layout, station RC4-5 + Zlib payload transforms and
//! control-packet state machine, differing only in checksum width/algorithm and
//! access-key seed derivation.
pub mod inspect;

use crate::{Error, Frame, Limits, Reader, crypto};
use std::io::Write as _;

/// Explicit selection prevents an adapter silently inheriting another PRUDPv0
/// checksum variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// PRUDPv0 with 1-byte folded checksum + 5-byte RC4 + Zlib (`OnlineSDK 1.4.x`).
    LegacyChecksum1Rc4,
    /// PRUDPv0 with 4-byte LE checksum + 5-byte RC4 + Zlib (`OnlineCore` 4B /
    /// `Hermes-JD RendezVousClientSDK`).
    Checksum4Rc4,
}

impl Profile {
    /// Trailing wire checksum width in bytes (`1` or `4`).
    pub const fn checksum_len(self) -> usize {
        match self {
            Self::LegacyChecksum1Rc4 => 1,
            Self::Checksum4Rc4 => 4,
        }
    }

    /// Returns true iff `seed` belongs to this profile's checksum width.
    pub const fn matches_seed(self, seed: ChecksumSeed) -> bool {
        matches!(
            (self, seed),
            (Self::LegacyChecksum1Rc4, ChecksumSeed::U8(_))
                | (Self::Checksum4Rc4, ChecksumSeed::U32(_))
        )
    }

    /// Derives the per-stream checksum seed from a title's access-key bytes.
    pub fn derive_access_key_seed(self, access_key: &[u8]) -> ChecksumSeed {
        match self {
            Self::LegacyChecksum1Rc4 => ChecksumSeed::from_online_sdk_access_key(access_key),
            Self::Checksum4Rc4 => ChecksumSeed::from_online_core_access_key(access_key),
        }
    }
}

/// Compact internal pair of matching-profile checksum seeds (12 B vs 16 B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChecksumSeeds {
    U8 { local: u8, remote: u8 },
    U32 { local: u32, remote: u32 },
}

impl ChecksumSeeds {
    pub(crate) const fn from_pair(
        profile: Profile,
        local: ChecksumSeed,
        remote: ChecksumSeed,
    ) -> Option<Self> {
        match (profile, local, remote) {
            (Profile::LegacyChecksum1Rc4, ChecksumSeed::U8(local), ChecksumSeed::U8(remote)) => {
                Some(Self::U8 { local, remote })
            }
            (Profile::Checksum4Rc4, ChecksumSeed::U32(local), ChecksumSeed::U32(remote)) => {
                Some(Self::U32 { local, remote })
            }
            _ => None,
        }
    }

    pub(crate) const fn local(self) -> ChecksumSeed {
        match self {
            Self::U8 { local, .. } => ChecksumSeed::U8(local),
            Self::U32 { local, .. } => ChecksumSeed::U32(local),
        }
    }

    pub(crate) const fn remote(self) -> ChecksumSeed {
        match self {
            Self::U8 { remote, .. } => ChecksumSeed::U8(remote),
            Self::U32 { remote, .. } => ChecksumSeed::U32(remote),
        }
    }

    pub(crate) const fn wire_len(self) -> usize {
        match self {
            Self::U8 { .. } => 1,
            Self::U32 { .. } => 4,
        }
    }
}

/// Typed PRUDPv0 checksum seed that pairs each seed value with its wire width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumSeed {
    /// 1-byte seed used by `Profile::LegacyChecksum1Rc4`.
    U8(u8),
    /// 4-byte seed used by `Profile::Checksum4Rc4`.
    U32(u32),
}

impl From<u8> for ChecksumSeed {
    fn from(value: u8) -> Self {
        Self::U8(value)
    }
}

impl ChecksumSeed {
    /// Trailing wire checksum width in bytes (`1` or `4`).
    pub const fn wire_len(self) -> usize {
        match self {
            Self::U8(_) => 1,
            Self::U32(_) => 4,
        }
    }

    /// The PRUDPv0 wire profile corresponding to this seed width.
    pub const fn profile(self) -> Profile {
        match self {
            Self::U8(_) => Profile::LegacyChecksum1Rc4,
            Self::U32(_) => Profile::Checksum4Rc4,
        }
    }

    /// `OnlineSDK 1.4.x` access-key seed: wrapping sum of access-key bytes mod 256.
    pub fn from_online_sdk_access_key(access_key: &[u8]) -> Self {
        Self::U8(access_key.iter().copied().fold(0u8, u8::wrapping_add))
    }

    /// `OnlineCore` 4-byte access-key seed (`0x759b54` -> `0x759ac4(key, len, 0)`).
    pub fn from_online_core_access_key(access_key: &[u8]) -> Self {
        Self::U32(checksum4(access_key, 0))
    }

    /// `OnlineCore` 4-byte access-key seed with optional decimal suffix (`"%s%d"`
    /// branch in `0x759b54` when the global suffix register is nonzero).
    pub fn from_online_core_access_key_with_suffix(
        access_key: &[u8],
        suffix: i32,
    ) -> Result<Self, Error> {
        if access_key.len() > 256 {
            return Err(Error::Limit);
        }
        if access_key.contains(&0) {
            return Err(Error::Noncanonical);
        }
        let mut buf = [0u8; 256 + 11];
        buf[..access_key.len()].copy_from_slice(access_key);
        let mut tail = &mut buf[access_key.len()..];
        write!(tail, "{suffix}").map_err(|_| Error::Limit)?;
        let rem = tail.len();
        let total = buf.len() - rem;
        Ok(Self::U32(checksum4(&buf[..total], 0)))
    }
}

/// Static 1-byte checksum: sum LE `u32` words with wrapping, then fold the 4
/// sum bytes, trailing bytes and `u8` seed mod 256. Carries make this differ
/// from a plain byte sum.
/// Provenance: `OnlineSDK 1.4.12` serializer helper `0x93d85c` (`width = 1`).
pub fn checksum1(bytes: &[u8], seed: u8) -> u8 {
    let (words, remainder) = bytes.as_chunks::<4>();
    let sum = words.iter().fold(0u32, |sum, word| {
        sum.wrapping_add(u32::from_le_bytes(*word))
    });
    sum.to_le_bytes()
        .iter()
        .chain(remainder)
        .copied()
        .fold(seed, u8::wrapping_add)
}

/// Static 4-byte checksum: starting from `seed`, sum full LE `u32` words with
/// wrapping, then add remaining `1..=3` bytes shifted by `8 * i` into a LE
/// `u32` word (zero-padded).
/// Provenance: `Hermes-JD RendezVousClientSDK` `0x759ac4` / `0x76434c` and
/// `OnlineSDK 1.4.12` `0x93d85c` (`width != 1` branch).
pub fn checksum4(bytes: &[u8], seed: u32) -> u32 {
    let (words, remainder) = bytes.as_chunks::<4>();
    let sum = words.iter().fold(seed, |acc, word| {
        acc.wrapping_add(u32::from_le_bytes(*word))
    });
    remainder
        .iter()
        .enumerate()
        .fold(sum, |acc, (index, byte)| {
            acc.wrapping_add(u32::from(*byte) << (index * 8))
        })
}

fn frame_wire_len(
    frame: &Frame<'_>,
    payload_len: usize,
    limits: Limits,
    seed: ChecksumSeed,
) -> Result<usize, Error> {
    if frame.kind > 5 || frame.source >> 4 >= 9 {
        return Err(Error::Unsupported);
    }
    if frame.flags & 7 != 0
        || (frame.kind <= 1) != frame.connection_signature.is_some()
        || (frame.kind == 2) != frame.fragment.is_some()
    {
        return Err(Error::Noncanonical);
    }
    if payload_len > limits.max_payload {
        return Err(Error::Limit);
    }
    let has_size = frame.flags & 0x40 != 0;
    if has_size && u16::try_from(payload_len).is_err() {
        return Err(Error::Limit);
    }
    let header_len =
        10 + if frame.connection_signature.is_some() {
            4
        } else {
            0
        } + usize::from(frame.fragment.is_some())
            + if has_size { 2 } else { 0 };
    let total = header_len
        .checked_add(payload_len)
        .and_then(|x| x.checked_add(seed.wire_len()))
        .ok_or(Error::Limit)?;
    if total > limits.max_datagram {
        return Err(Error::Limit);
    }
    Ok(total)
}

fn write_frame_header(out: &mut Vec<u8>, frame: &Frame<'_>, payload_len: usize) {
    out.push(frame.source);
    out.push(frame.destination);
    out.push(frame.kind | frame.flags);
    out.push(frame.session);
    out.extend_from_slice(&frame.field_14.to_le_bytes());
    out.extend_from_slice(&frame.sequence.to_le_bytes());
    if let Some(value) = frame.connection_signature {
        out.extend_from_slice(&value.to_le_bytes());
    }
    if let Some(value) = frame.fragment {
        out.push(value);
    }
    if frame.flags & 0x40 != 0 {
        out.extend_from_slice(&(payload_len as u16).to_le_bytes());
    }
}

fn append_checksum(out: &mut Vec<u8>, seed: ChecksumSeed) {
    match seed {
        ChecksumSeed::U8(s) => out.push(checksum1(out, s)),
        ChecksumSeed::U32(s) => out.extend_from_slice(&checksum4(out, s).to_le_bytes()),
    }
}

/// Profile-aware PRUDPv0 frame serializer. Payload transforms are a separate layer.
/// Provenance: `OnlineSDK` `0x93db04` and `Hermes-JD` `0x77178c`.
pub fn encode_frame(
    frame: &Frame<'_>,
    limits: Limits,
    seed: ChecksumSeed,
) -> Result<Vec<u8>, Error> {
    let total = frame_wire_len(frame, frame.payload.len(), limits, seed)?;
    let mut out = Vec::with_capacity(total);
    write_frame_header(&mut out, frame, frame.payload.len());
    out.extend_from_slice(frame.payload);
    append_checksum(&mut out, seed);
    Ok(out)
}

/// Encodes a PRUDPv0 frame whose raw `plain` payload is station-transformed
/// (uncompressed `0x00` prefix + 5-byte RC4) directly into one exact buffer.
pub(crate) fn encode_station_frame(
    frame: &Frame<'_>,
    station_key: &[u8; 5],
    limits: Limits,
    seed: ChecksumSeed,
) -> Result<Vec<u8>, Error> {
    let plain = frame.payload;
    let wire_payload_len = if plain.is_empty() {
        0
    } else {
        plain.len().checked_add(1).ok_or(Error::Limit)?
    };
    let total = frame_wire_len(frame, wire_payload_len, limits, seed)?;
    let mut out = Vec::with_capacity(total);
    write_frame_header(&mut out, frame, wire_payload_len);
    if !plain.is_empty() {
        let payload_start = out.len();
        out.push(0);
        out.extend_from_slice(plain);
        crypto::crypt5(station_key, &mut out[payload_start..]);
    }
    append_checksum(&mut out, seed);
    Ok(out)
}

fn decode_next_frame<'a>(
    rest: &'a [u8],
    limits: Limits,
    seeds: &[Option<ChecksumSeed>; 9],
) -> Result<(Frame<'a>, usize), Error> {
    let mut r = Reader::new(rest);
    let source = r.u8()?;
    let destination = r.u8()?;
    let tag = r.u8()?;
    let kind = tag & 7;
    if kind > 5 {
        return Err(Error::Unsupported);
    }
    let seed = seeds
        .get(usize::from(source >> 4))
        .copied()
        .flatten()
        .ok_or(Error::Unsupported)?;
    let checksum_len = seed.wire_len();
    let session = r.u8()?;
    let field_14 = r.u32()?;
    let sequence = r.u16()?;
    let connection_signature = if kind <= 1 { Some(r.u32()?) } else { None };
    let fragment = if kind == 2 { Some(r.u8()?) } else { None };
    let len = if tag & 0x40 != 0 {
        usize::from(r.u16()?)
    } else {
        r.remaining()
            .checked_sub(checksum_len)
            .ok_or(Error::Truncated)?
    };
    if len > limits.max_payload {
        return Err(Error::Limit);
    }
    let payload = r.take(len)?;
    let body_len = rest.len() - r.remaining();
    let valid = match seed {
        ChecksumSeed::U8(s) => checksum1(&rest[..body_len], s) == r.u8()?,
        ChecksumSeed::U32(s) => checksum4(&rest[..body_len], s) == r.u32()?,
    };
    if !valid {
        return Err(Error::Checksum);
    }
    let consumed = body_len.checked_add(checksum_len).ok_or(Error::Limit)?;
    Ok((
        Frame {
            source,
            destination,
            kind,
            flags: tag & !7,
            session,
            field_14,
            sequence,
            connection_signature,
            fragment,
            payload,
        },
        consumed,
    ))
}

/// Profile-aware PRUDPv0 datagram decoder supporting both 1-byte and 4-byte
/// checksum variants. Caller must supply the configured `ChecksumSeed` for each
/// accepted source station type (`0..=8`); no inferred zero seed.
/// Provenance: `OnlineSDK` `0x940144` and `Hermes-JD` `0x7710dc` / `0x76434c`.
pub fn decode_datagram<'a>(
    bytes: &'a [u8],
    limits: Limits,
    seeds: &[Option<ChecksumSeed>; 9],
) -> Result<Vec<Frame<'a>>, Error> {
    if bytes.is_empty() {
        return Err(Error::Truncated);
    }
    if bytes.len() > limits.max_datagram {
        return Err(Error::Limit);
    }
    let mut frames = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        if frames.len() >= limits.max_frames {
            return Err(Error::Limit);
        }
        let (frame, consumed) = decode_next_frame(&bytes[offset..], limits, seeds)?;
        offset = offset.checked_add(consumed).ok_or(Error::Limit)?;
        frames.push(frame);
    }
    Ok(frames)
}

pub(crate) fn decode_datagram_for_station<'a>(
    bytes: &'a [u8],
    limits: Limits,
    station: u8,
    seed: ChecksumSeed,
) -> Result<Vec<Frame<'a>>, Error> {
    let stream = usize::from(station >> 4);
    if stream >= 9 {
        return Err(Error::Unsupported);
    }
    let mut seeds = [None; 9];
    seeds[stream] = Some(seed);
    decode_datagram(bytes, limits, &seeds)
}

pub(crate) fn decode_single_frame_for_station<'a>(
    bytes: &'a [u8],
    limits: Limits,
    station: u8,
    seed: ChecksumSeed,
) -> Result<Frame<'a>, Error> {
    let stream = usize::from(station >> 4);
    if stream >= 9 {
        return Err(Error::Unsupported);
    }
    if bytes.is_empty() {
        return Err(Error::Truncated);
    }
    if bytes.len() > limits.max_datagram || limits.max_frames == 0 {
        return Err(Error::Limit);
    }
    let mut seeds = [None; 9];
    seeds[stream] = Some(seed);
    let (frame, consumed) = decode_next_frame(bytes, limits, &seeds)?;
    if consumed < bytes.len() {
        return Err(Error::Limit);
    }
    Ok(frame)
}

impl Frame<'_> {
    pub(crate) fn is_canonical_syn(&self) -> bool {
        self.kind == 0
            && matches!(self.flags, 0x20 | 0x60)
            && self.session == 0
            && self.field_14 == 0
            && self.sequence == 0
            && self.connection_signature == Some(0)
            && self.payload.is_empty()
    }
}

#[cfg(test)]
mod tests;
