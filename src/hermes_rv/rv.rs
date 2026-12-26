//! String-dispatched Hermes-JD RV envelopes (`0x771fe0`/`0x771f90`, `0x73a444`,
//! `0x73a4d4`, `0x73a690`, `0x73b068`, `0x73f28c`, `0x73e2e8`, `0x78d990`,
//! `0x78dacc`). Outer 4-byte LE length excludes its own four bytes.
use crate::{
    Error, Reader, Writer, decode_len_prefixed, decode_one_len_prefixed, encode_len_prefixed,
};
use std::collections::BTreeSet;

/// Maximum wire DDL string length (including trailing NUL) enforced by
/// `0x770ab0` / `0x770b10` (`r5 = 0xff`).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Bounded upper limit for the DDL class-version map (`0x78d990`/`0x78dacc`).
pub const MAX_CLASS_VERSIONS: usize = 256;

/// One entry in a Hermes-JD RV request's DDL class-version map (`std::map<String, u16>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassVersion<'a> {
    pub name: &'a [u8],
    pub version: u16,
}

/// Decoded header of a Hermes-JD RV request (`direction_flag == 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader<'a> {
    pub protocol: &'a [u8],
    pub call_id: u32,
    pub method: &'a [u8],
    pub class_versions: Vec<ClassVersion<'a>>,
}

impl RequestHeader<'_> {
    pub(crate) fn expect(
        &self,
        protocol: &[u8],
        method: &[u8],
        class_versions: &[ClassVersion<'_>],
    ) -> Result<(), Error> {
        if self.protocol != protocol || self.method != method {
            return Err(Error::Unsupported);
        }
        (self.class_versions.as_slice() == class_versions)
            .then_some(())
            .ok_or(Error::Noncanonical)
    }
}

/// Decoded Hermes-JD RV envelope.
///
/// For `Success`, the wire method string carries a trailing `'*'` suffix
/// (`0x00be71d8`); `decode` strictly verifies and strips that suffix so `method`
/// always holds the canonical base method name matching the request, and
/// `success` appends `'*'` automatically.
#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Request {
        header: RequestHeader<'a>,
        body: &'a [u8],
    },
    Success {
        protocol: &'a [u8],
        call_id: u32,
        method: &'a [u8],
        body: &'a [u8],
    },
    Failure {
        protocol: &'a [u8],
        call_id: u32,
        error: u32,
    },
}

/// Zero-allocation decoded metadata of a single RV message (without retaining
/// `class_versions`), used by call ledgers and first-flight wire inspection.
pub(crate) enum MessageMeta<'a> {
    Request {
        protocol: &'a [u8],
        call_id: u32,
        method: &'a [u8],
        all_class_names_ascii_graphic: bool,
    },
    Success {
        protocol: &'a [u8],
        call_id: u32,
        method: &'a [u8],
        body: &'a [u8],
    },
    Failure {
        protocol: &'a [u8],
        call_id: u32,
        error: u32,
    },
}

/// Duplicate-name tracker that avoids heap allocation for the common `<= 8`
/// class-version tables while preserving `O(n log n)` behavior up to `MAX_CLASS_VERSIONS`.
enum SeenNames<'a> {
    Small { buf: [&'a [u8]; 8], len: usize },
    Large(BTreeSet<&'a [u8]>),
}

impl<'a> SeenNames<'a> {
    fn new(expected_count: usize) -> Self {
        if expected_count <= 8 {
            Self::Small {
                buf: [&[]; 8],
                len: 0,
            }
        } else {
            Self::Large(BTreeSet::new())
        }
    }

    fn insert(&mut self, name: &'a [u8]) -> bool {
        match self {
            Self::Small { buf, len } => {
                if buf[..*len].contains(&name) {
                    return false;
                }
                buf[*len] = name;
                *len += 1;
                true
            }
            Self::Large(set) => set.insert(name),
        }
    }
}

fn read_required_name<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    r.ddl_string(MAX_NAME_WIRE_LEN)?
        .filter(|name| !name.is_empty())
        .ok_or(Error::Noncanonical)
}

fn validate_name(name: &[u8], max_bytes: usize) -> Result<(), Error> {
    if name.is_empty() || name.contains(&0) {
        return Err(Error::Noncanonical);
    }
    if name.len() > max_bytes {
        return Err(Error::Limit);
    }
    Ok(())
}

/// Validates a base response method name (reserving 1 byte for `'*'` and 1 byte
/// for trailing NUL within `MAX_NAME_WIRE_LEN`).
pub(crate) fn validate_response_method(method: &[u8]) -> Result<(), Error> {
    if method.is_empty() || method.contains(&0) || method.ends_with(b"*") {
        return Err(Error::Noncanonical);
    }
    if method.len() > MAX_NAME_WIRE_LEN - 2 {
        return Err(Error::Limit);
    }
    Ok(())
}

fn read_class_versions<'a>(
    r: &mut Reader<'a>,
    mut on_entry: impl FnMut(ClassVersion<'a>),
) -> Result<(), Error> {
    let count = usize::try_from(r.u32()?).map_err(|_| Error::Limit)?;
    if count > MAX_CLASS_VERSIONS {
        return Err(Error::Limit);
    }
    let mut seen = SeenNames::new(count);
    for _ in 0..count {
        let name = read_required_name(r)?;
        let version = r.u16()?;
        if !seen.insert(name) {
            return Err(Error::Noncanonical);
        }
        on_entry(ClassVersion { name, version });
    }
    Ok(())
}

fn decode_body(body: &[u8]) -> Result<Message<'_>, Error> {
    let mut r = Reader::new(body);
    let protocol = read_required_name(&mut r)?;
    match r.u8()? {
        1 => {
            let call_id = r.u32()?;
            let method = read_required_name(&mut r)?;
            if method.ends_with(b"*") {
                return Err(Error::Noncanonical);
            }
            let mut class_versions = Vec::new();
            read_class_versions(&mut r, |entry| class_versions.push(entry))?;
            Ok(Message::Request {
                header: RequestHeader {
                    protocol,
                    call_id,
                    method,
                    class_versions,
                },
                body: r.rest(),
            })
        }
        0 => match r.u8()? {
            1 => {
                let call_id = r.u32()?;
                let method = read_required_name(&mut r)?
                    .strip_suffix(b"*")
                    .filter(|m| !m.is_empty() && !m.ends_with(b"*"))
                    .ok_or(Error::Noncanonical)?;
                Ok(Message::Success {
                    protocol,
                    call_id,
                    method,
                    body: r.rest(),
                })
            }
            0 => {
                let error = r.u32()?;
                let call_id = r.u32()?;
                r.finish()?;
                Ok(Message::Failure {
                    protocol,
                    call_id,
                    error,
                })
            }
            _ => Err(Error::Noncanonical),
        },
        _ => Err(Error::Noncanonical),
    }
}

pub(crate) fn decode_one_meta(bytes: &[u8], max_message: usize) -> Result<MessageMeta<'_>, Error> {
    decode_one_len_prefixed(bytes, max_message, |body| {
        let mut r = Reader::new(body);
        let protocol = read_required_name(&mut r)?;
        match r.u8()? {
            1 => {
                let call_id = r.u32()?;
                let method = read_required_name(&mut r)?;
                if method.ends_with(b"*") {
                    return Err(Error::Noncanonical);
                }
                let mut all_ascii_graphic = true;
                read_class_versions(&mut r, |entry| {
                    if !entry.name.iter().all(u8::is_ascii_graphic) {
                        all_ascii_graphic = false;
                    }
                })?;
                Ok(MessageMeta::Request {
                    protocol,
                    call_id,
                    method,
                    all_class_names_ascii_graphic: all_ascii_graphic,
                })
            }
            0 => match r.u8()? {
                1 => {
                    let call_id = r.u32()?;
                    let method = read_required_name(&mut r)?
                        .strip_suffix(b"*")
                        .filter(|m| !m.is_empty() && !m.ends_with(b"*"))
                        .ok_or(Error::Noncanonical)?;
                    Ok(MessageMeta::Success {
                        protocol,
                        call_id,
                        method,
                        body: r.rest(),
                    })
                }
                0 => {
                    let error = r.u32()?;
                    let call_id = r.u32()?;
                    r.finish()?;
                    Ok(MessageMeta::Failure {
                        protocol,
                        call_id,
                        error,
                    })
                }
                _ => Err(Error::Noncanonical),
            },
            _ => Err(Error::Noncanonical),
        }
    })
}

/// Decodes one or more length-prefixed Hermes-JD RV messages from a reassembled
/// transport payload.
pub fn decode(
    bytes: &[u8],
    max_message: usize,
    max_messages: usize,
) -> Result<Vec<Message<'_>>, Error> {
    decode_len_prefixed(bytes, max_message, max_messages, decode_body)
}

fn encode_envelope(
    protocol: &[u8],
    direction: u8,
    max: usize,
    encode_rest: impl FnOnce(&mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    validate_name(protocol, MAX_NAME_WIRE_LEN - 1)?;
    encode_len_prefixed(max, |w| {
        w.ddl_string(protocol, MAX_NAME_WIRE_LEN)?;
        w.u8(direction)?;
        encode_rest(w)
    })
}

pub(crate) fn request_with(
    protocol: &[u8],
    call_id: u32,
    method: &[u8],
    class_versions: &[ClassVersion<'_>],
    max: usize,
    write_body: impl FnOnce(&mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    validate_name(protocol, MAX_NAME_WIRE_LEN - 1)?;
    validate_name(method, MAX_NAME_WIRE_LEN - 1)?;
    if method.ends_with(b"*") {
        return Err(Error::Noncanonical);
    }
    if class_versions.len() > MAX_CLASS_VERSIONS {
        return Err(Error::Limit);
    }
    let mut seen = SeenNames::new(class_versions.len());
    for entry in class_versions {
        validate_name(entry.name, MAX_NAME_WIRE_LEN - 1)?;
        if !seen.insert(entry.name) {
            return Err(Error::Noncanonical);
        }
    }
    encode_envelope(protocol, 1, max, |w| {
        w.u32(call_id)?;
        w.ddl_string(method, MAX_NAME_WIRE_LEN)?;
        w.write_vec_u32(class_versions, MAX_CLASS_VERSIONS, |w, entry| {
            w.ddl_string(entry.name, MAX_NAME_WIRE_LEN)?;
            w.u16(entry.version)
        })?;
        write_body(w)
    })
}

/// Encodes a Hermes-JD RV request (`direction_flag = 1`), including its DDL
/// class-version map (`0x78d990`).
pub fn request(
    protocol: &[u8],
    call_id: u32,
    method: &[u8],
    class_versions: &[ClassVersion<'_>],
    body: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    request_with(protocol, call_id, method, class_versions, max, |w| {
        w.bytes(body)
    })
}

pub(crate) fn success_with(
    protocol: &[u8],
    call_id: u32,
    method: &[u8],
    max: usize,
    write_body: impl FnOnce(&mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    validate_response_method(method)?;
    encode_envelope(protocol, 0, max, |w| {
        w.u8(1)?;
        w.u32(call_id)?;
        w.ddl_string_with_suffix(method, b'*', MAX_NAME_WIRE_LEN)?;
        write_body(w)
    })
}

/// Encodes a Hermes-JD RV success response (`direction_flag = 0, status = 1`),
/// appending the mandatory `'*'` suffix to `method` (`0x73e42c`/`0x73f300`).
pub fn success(
    protocol: &[u8],
    call_id: u32,
    method: &[u8],
    body: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    success_with(protocol, call_id, method, max, |w| w.bytes(body))
}

/// Encodes a Hermes-JD RV error response (`direction_flag = 0, status = 0`),
/// writing `error` before `call_id` (`0x73a4d4` -> `0x73a690`).
pub fn failure(protocol: &[u8], call_id: u32, error: u32, max: usize) -> Result<Vec<u8>, Error> {
    encode_envelope(protocol, 0, max, |w| {
        w.u8(0)?;
        w.u32(error)?;
        w.u32(call_id)
    })
}

#[cfg(test)]
mod tests;
