//! Numeric Quazal RMC envelopes (`0x96839c`, `0x989034`, `0x988f10`).
//! Length excludes its own four bytes.
use crate::{
    Error, Reader, Writer, decode_len_prefixed, decode_one_len_prefixed, encode_len_prefixed,
};

#[derive(Debug, PartialEq, Eq)]
pub struct RequestHeader {
    pub protocol: u16,
    pub continuation: bool,
    pub call_context: u32,
    pub method: u32,
}

/// Reads the body of a client request, after its RMC length prefix.
pub fn request_header(bytes: &[u8]) -> Result<(RequestHeader, &[u8]), Error> {
    let mut r = Reader::new(bytes);
    let (protocol, continuation) = r.compact()?;
    if !continuation {
        return Err(Error::Noncanonical);
    }
    let call_context = r.u32()?;
    let method = r.u32()?;
    Ok((
        RequestHeader {
            protocol,
            continuation,
            call_context,
            method,
        },
        r.rest(),
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Request {
        header: RequestHeader,
        body: &'a [u8],
    },
    Success {
        protocol: u16,
        call_id: u32,
        method: u32,
        body: &'a [u8],
    },
    Failure {
        protocol: u16,
        call_id: u32,
        error: u32,
    },
}

fn decode_body(body: &[u8]) -> Result<Message<'_>, Error> {
    let mut r = Reader::new(body);
    let (protocol, request) = r.compact()?;
    if request {
        let call_context = r.u32()?;
        let method = r.u32()?;
        return Ok(Message::Request {
            header: RequestHeader {
                protocol,
                continuation: true,
                call_context,
                method,
            },
            body: r.rest(),
        });
    }
    match r.u8()? {
        1 => Ok(Message::Success {
            protocol,
            call_id: r.u32()?,
            method: r.u32()?,
            body: r.rest(),
        }),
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
    }
}

pub(crate) fn decode_one(bytes: &[u8], max_message: usize) -> Result<Message<'_>, Error> {
    decode_one_len_prefixed(bytes, max_message, decode_body)
}

pub fn decode(
    bytes: &[u8],
    max_message: usize,
    max_messages: usize,
) -> Result<Vec<Message<'_>>, Error> {
    decode_len_prefixed(bytes, max_message, max_messages, decode_body)
}

fn write_protocol(w: &mut Writer, protocol: u16, request: bool) -> Result<(), Error> {
    let flag = if request { 0x80 } else { 0 };
    if protocol < 0x7f {
        w.u8(protocol as u8 | flag)
    } else {
        w.u8(0x7f | flag)?;
        w.u16(protocol)
    }
}

pub fn request(
    protocol: u16,
    call_id: u32,
    method: u32,
    body: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    encode_len_prefixed(max, |w| {
        write_protocol(w, protocol, true)?;
        w.u32(call_id)?;
        w.u32(method)?;
        w.bytes(body)
    })
}

/// Method is explicit: generated response stubs determine its direction bit.
pub fn success(
    protocol: u16,
    call_id: u32,
    method: u32,
    body: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    encode_len_prefixed(max, |w| {
        write_protocol(w, protocol, false)?;
        w.u8(1)?;
        w.u32(call_id)?;
        w.u32(method)?;
        w.bytes(body)
    })
}

pub fn failure(protocol: u16, call_id: u32, error: u32, max: usize) -> Result<Vec<u8>, Error> {
    encode_len_prefixed(max, |w| {
        write_protocol(w, protocol, false)?;
        w.u8(0)?;
        w.u32(error)?;
        w.u32(call_id)
    })
}

#[cfg(test)]
mod tests;
