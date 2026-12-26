//! Reusable PRUDPv0 transport, wire codecs and SDK-branch modules for Ubisoft
//! Rendez-Vous (RDV) titles.
//!
//! Module layout by protocol/SDK boundary:
//! - [`prudp`]: shared PRUDPv0 `OnlineCore` framing, 1-byte and 4-byte checksum
//!   variants, typed seeds, profiles and first-flight wire inspection.
//! - [`online_sdk`]: Ubisoft `OnlineSDK 1.4.x` / classic Quazal numeric RMC
//!   branch (e.g. Rayman Legends PS3/Vita).
//! - [`hermes_rv`]: Ubisoft `Hermes / RendezVousClientSDK` string-dispatched RV
//!   branch (e.g. Just Dance 2014 PS3).
//! - Shared transport layers: [`crypto`], [`station_url`], [`transport`],
//!   [`reliable`], [`heartbeat`], [`handshake`], [`endpoint`], [`connection`],
//!   [`connectionless`].
//!
//! Not a declaration of compatibility with every RDV or PRUDP variant.
//! Decoding alone does not authenticate a peer; service admission stays outside.
mod call_ledger;
pub mod calls;
pub mod connection;
pub mod connectionless;
pub mod crypto;
pub mod endpoint;
pub mod handshake;
pub mod heartbeat;
pub mod hermes_rv;
pub mod online_sdk;
pub mod prudp;
pub mod reliable;
pub mod rmc;
pub mod station_url;
pub mod transport;

pub use online_sdk::rmc::{RequestHeader, request_header};
pub use prudp::{ChecksumSeed, Profile};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("truncated input")]
    Truncated,
    #[error("input exceeds configured resource budget")]
    Limit,
    #[error("unsupported frame or station type")]
    Unsupported,
    #[error("checksum mismatch")]
    Checksum,
    #[error("noncanonical field encoding")]
    Noncanonical,
    #[error("cryptographic verification failed")]
    Authentication,
    #[error("invalid compressed payload")]
    Compression,
    #[error("invalid transport state, sequence or fragment")]
    State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_datagram: usize,
    pub max_frames: usize,
    pub max_payload: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_datagram: 65_507,
            max_frames: 64,
            max_payload: 32_768,
        }
    }
}

/// Checked cursor; strings remain bytes because character encoding is adapter-owned.
pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.offset.checked_add(len).ok_or(Error::Limit)?;
        let value = self.bytes.get(self.offset..end).ok_or(Error::Truncated)?;
        self.offset = end;
        Ok(value)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Truncated)
    }
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let value = &self.bytes[self.offset..];
        self.offset = self.bytes.len();
        value
    }
    pub(crate) fn finish(self) -> Result<(), Error> {
        (self.remaining() == 0)
            .then_some(())
            .ok_or(Error::Noncanonical)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }
    pub(crate) fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Noncanonical),
        }
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    pub fn string_bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(Error::Limit);
        }
        self.take(len)
    }
    /// DDL string length includes its trailing NUL; zero length denotes null.
    /// `0x9367ac`/`0x936c6c` (`OnlineSDK`) and `0x770b10` (`Hermes-JD`).
    /// Interior NULs are rejected to avoid split interpretations.
    pub fn ddl_string(&mut self, max: usize) -> Result<Option<&'a [u8]>, Error> {
        let bytes = self.string_bytes(max)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        let body = bytes.strip_suffix(&[0]).ok_or(Error::Noncanonical)?;
        if body.contains(&0) {
            return Err(Error::Noncanonical);
        }
        Ok(Some(body))
    }
    pub(crate) fn ddl_string_owned(&mut self, max: usize) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.ddl_string(max)?.map(<[u8]>::to_vec))
    }
    pub(crate) fn vec_u32<T>(
        &mut self,
        max_items: usize,
        mut item: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let count = usize::try_from(self.u32()?).map_err(|_| Error::Limit)?;
        if count > max_items {
            return Err(Error::Limit);
        }
        (0..count).map(|_| item(self)).collect()
    }
    pub fn compact(&mut self) -> Result<(u16, bool), Error> {
        let marker = self.u8()?;
        let flag = marker & 0x80 != 0;
        let value = if marker & 0x7f == 0x7f {
            let n = self.u16()?;
            if n < 0x7f {
                return Err(Error::Noncanonical);
            }
            n
        } else {
            u16::from(marker & 0x7f)
        };
        Ok((value, flag))
    }
}

/// Bounded little-endian and DDL string writer symmetric with [`Reader`].
pub struct Writer {
    bytes: Vec<u8>,
    max: usize,
}
impl Writer {
    pub fn new(max: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max,
        }
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
    fn ensure_space(&self, add: usize) -> Result<(), Error> {
        let next = self.bytes.len().checked_add(add).ok_or(Error::Limit)?;
        (next <= self.max).then_some(()).ok_or(Error::Limit)
    }
    pub fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        self.ensure_space(data.len())?;
        self.bytes.extend_from_slice(data);
        Ok(())
    }
    pub fn u8(&mut self, value: u8) -> Result<(), Error> {
        self.bytes(&[value])
    }
    pub fn u16(&mut self, value: u16) -> Result<(), Error> {
        self.bytes(&value.to_le_bytes())
    }
    pub fn u32(&mut self, value: u32) -> Result<(), Error> {
        self.bytes(&value.to_le_bytes())
    }
    pub fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.bytes(&value.to_le_bytes())
    }
    pub fn i64(&mut self, value: i64) -> Result<(), Error> {
        self.bytes(&value.to_le_bytes())
    }
    /// Writes a non-null DDL string (`[u16 LE len_with_nul][bytes][0x00]`).
    /// Rejects interior NUL bytes and wire lengths above `max_wire_len`.
    pub fn ddl_string(&mut self, value: &[u8], max_wire_len: usize) -> Result<(), Error> {
        if value.contains(&0) {
            return Err(Error::Noncanonical);
        }
        let wire_len = value.len().checked_add(1).ok_or(Error::Limit)?;
        if wire_len > max_wire_len {
            return Err(Error::Limit);
        }
        let wire_len_u16 = u16::try_from(wire_len).map_err(|_| Error::Limit)?;
        self.ensure_space(wire_len.checked_add(2).ok_or(Error::Limit)?)?;
        self.bytes.extend_from_slice(&wire_len_u16.to_le_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes.push(0);
        Ok(())
    }
    /// Writes a non-null DDL string with a single trailing ASCII suffix byte
    /// (`[u16 LE len_with_suffix_and_nul][bytes][suffix][0x00]`).
    pub(crate) fn ddl_string_with_suffix(
        &mut self,
        value: &[u8],
        suffix: u8,
        max_wire_len: usize,
    ) -> Result<(), Error> {
        if value.contains(&0) || suffix == 0 {
            return Err(Error::Noncanonical);
        }
        let wire_len = value.len().checked_add(2).ok_or(Error::Limit)?;
        if wire_len > max_wire_len {
            return Err(Error::Limit);
        }
        let wire_len_u16 = u16::try_from(wire_len).map_err(|_| Error::Limit)?;
        self.ensure_space(wire_len.checked_add(2).ok_or(Error::Limit)?)?;
        self.bytes.extend_from_slice(&wire_len_u16.to_le_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes.push(suffix);
        self.bytes.push(0);
        Ok(())
    }
    /// Writes an optional DDL string; `None` encodes as `u16 LE 0`.
    pub fn ddl_string_opt(
        &mut self,
        value: Option<&[u8]>,
        max_wire_len: usize,
    ) -> Result<(), Error> {
        match value {
            None => self.u16(0),
            Some(bytes) => self.ddl_string(bytes, max_wire_len),
        }
    }
    pub(crate) fn write_vec_u32<T>(
        &mut self,
        items: &[T],
        max_items: usize,
        mut encode: impl FnMut(&mut Self, &T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if items.len() > max_items {
            return Err(Error::Limit);
        }
        self.u32(u32::try_from(items.len()).map_err(|_| Error::Limit)?)?;
        items.iter().try_for_each(|item| encode(self, item))
    }
}

pub(crate) fn decode_one_len_prefixed<'a, T>(
    bytes: &'a [u8],
    max_message: usize,
    decode_one: impl FnOnce(&'a [u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut stream = Reader::new(bytes);
    let len = usize::try_from(stream.u32()?).map_err(|_| Error::Limit)?;
    if len > max_message {
        return Err(Error::Limit);
    }
    let message = decode_one(stream.take(len)?)?;
    if stream.remaining() != 0 {
        return Err(Error::Limit);
    }
    Ok(message)
}

pub(crate) fn decode_len_prefixed<'a, T>(
    bytes: &'a [u8],
    max_message: usize,
    max_messages: usize,
    mut decode_one: impl FnMut(&'a [u8]) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut stream = Reader::new(bytes);
    let mut messages = Vec::new();
    while stream.remaining() != 0 {
        if messages.len() == max_messages {
            return Err(Error::Limit);
        }
        let len = usize::try_from(stream.u32()?).map_err(|_| Error::Limit)?;
        if len > max_message {
            return Err(Error::Limit);
        }
        messages.push(decode_one(stream.take(len)?)?);
    }
    if messages.is_empty() {
        return Err(Error::Truncated);
    }
    Ok(messages)
}

pub(crate) fn encode_len_prefixed(
    max_body: usize,
    encode_body: impl FnOnce(&mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let mut w = Writer::new(max_body.checked_add(4).ok_or(Error::Limit)?);
    w.u32(0)?;
    encode_body(&mut w)?;
    let body_len = w.len().checked_sub(4).ok_or(Error::State)?;
    if body_len > max_body {
        return Err(Error::Limit);
    }
    let mut out = w.into_vec();
    out[..4].copy_from_slice(
        &u32::try_from(body_len)
            .map_err(|_| Error::Limit)?
            .to_le_bytes(),
    );
    Ok(out)
}

/// Legacy 1-byte checksum serializer wrapper; delegates to [`prudp::encode_frame`].
pub fn encode_frame(frame: &Frame<'_>, limits: Limits, seed: u8) -> Result<Vec<u8>, Error> {
    prudp::encode_frame(frame, limits, ChecksumSeed::U8(seed))
}

/// Legacy 1-byte checksum helper; delegates to [`prudp::checksum1`].
pub fn checksum(bytes: &[u8], seed: u8) -> u8 {
    prudp::checksum1(bytes, seed)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub source: u8,
    pub destination: u8,
    pub kind: u8,
    pub flags: u8,
    pub session: u8,
    pub field_14: u32,
    pub sequence: u16,
    pub connection_signature: Option<u32>,
    pub fragment: Option<u8>,
    pub payload: &'a [u8],
}

/// Legacy 1-byte checksum datagram decoder wrapper; delegates to
/// [`prudp::decode_datagram`].
pub fn decode_datagram<'a>(
    bytes: &'a [u8],
    limits: Limits,
    seeds: &[Option<u8>; 9],
) -> Result<Vec<Frame<'a>>, Error> {
    let typed = seeds.map(|s| s.map(ChecksumSeed::U8));
    prudp::decode_datagram(bytes, limits, &typed)
}

#[cfg(test)]
mod tests;
