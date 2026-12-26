//! `NotificationProtocol` wire and JSON payload codecs for Ubisoft `Hermes /
//! RendezVousClientSDK` (`0x73e2e8`, `0x746d6c`, `0x73db20`, `0x73dbc0`,
//! `0x73e1c4`).
//!
//! `NotificationProtocol::ProcessNotificationEvent_V1` is a server-to-client RV
//! request whose body is a [`NotificationEvent`] (`(Guid, DDL String)`). The
//! client parses the JSON string payload via `cJSON` (`0x73dbc0`), dispatches to
//! registered facility listeners, and **must** emit an empty RV `Success` reply
//! (`method = "NotificationProtocol::ProcessNotificationEvent_V1*"`).
//!
//! This module owns only bounded wire/JSON codecs; facility routing and
//! title-specific `majortype`/`minortype` event semantics belong to the title
//! service adapter.
use crate::{
    Error, Reader, Writer,
    hermes_rv::{
        ddl::{DdlLimits, Guid},
        rv::{self, ClassVersion, RequestHeader},
    },
};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Write as _;

/// Wire protocol name (`0x00c0a6be`).
pub const PROTOCOL_NAME: &[u8] = b"NotificationProtocol";

/// Wire method name (`0x00c0a68c`).
pub const METHOD_PROCESS_NOTIFICATION_EVENT_V1: &[u8] =
    b"NotificationProtocol::ProcessNotificationEvent_V1";

/// Optional DDL class-version table entry if a peer advertises `NotificationEvent`.
///
/// Both client dispatchers (`0x73e2e8` and `0x746d6c`) parse and discard the
/// incoming class-version map via `0x78dacc` without consulting any entry;
/// [`NotificationEvent::encode_request`] emits an empty map `&[]`.
pub const NOTIFICATION_EVENT_CLASS_VERSIONS: [ClassVersion<'static>; 1] = [ClassVersion {
    name: b"NotificationEvent",
    version: 1,
}];

/// Decoded wire body of `NotificationProtocol::ProcessNotificationEvent_V1`
/// (`0x73db20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationEvent {
    /// Actor / host / sender principal GUID (`0x78d178`, 16-byte Hermes-JD GUID).
    pub source: Guid,
    /// Raw DDL string payload (`0x78d27c`), typically UTF-8 JSON parsed by
    /// `NotificationParser::Parse` (`0x73dbc0`).
    pub payload: Option<Vec<u8>>,
}

impl NotificationEvent {
    /// Constructs a wire [`NotificationEvent`] from a validated [`NotificationJson`].
    pub fn from_json(
        source: Guid,
        json: &NotificationJson,
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        Ok(Self {
            source,
            payload: Some(json.to_json_bytes(limits)?),
        })
    }

    /// Parses this event's DDL string payload as a [`NotificationJson`].
    pub fn parse_json(&self, limits: DdlLimits) -> Result<NotificationJson, Error> {
        let bytes = self.payload.as_deref().ok_or(Error::Noncanonical)?;
        NotificationJson::parse_json_bytes(bytes, limits)
    }

    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let event = Self {
            source: Guid::decode(&mut r)?,
            payload: r.ddl_string_owned(limits.max_string_wire_len)?,
        };
        r.finish()?;
        Ok(event)
    }

    /// Validates the RV request header (`protocol`, `method`, and empty or
    /// `NotificationEvent:1` class-version map) and decodes the body.
    pub fn decode_request(
        header: &RequestHeader<'_>,
        body: &[u8],
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        if header.protocol != PROTOCOL_NAME || header.method != METHOD_PROCESS_NOTIFICATION_EVENT_V1
        {
            return Err(Error::Unsupported);
        }
        if !header.class_versions.is_empty()
            && header.class_versions.as_slice() != NOTIFICATION_EVENT_CLASS_VERSIONS
        {
            return Err(Error::Noncanonical);
        }
        Self::decode_body(body, limits)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.source.encode(w)?;
        w.ddl_string_opt(self.payload.as_deref(), limits.max_string_wire_len)
    }

    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    /// Encodes a server-to-client `NotificationProtocol::ProcessNotificationEvent_V1`
    /// RV request frame with an empty DDL class-version map (`0x73e2e8`/`0x746d6c`).
    pub fn encode_request(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::request_with(
            PROTOCOL_NAME,
            call_id,
            METHOD_PROCESS_NOTIFICATION_EVENT_V1,
            &[],
            max_message,
            |w| self.write_body(w, limits),
        )
    }

    /// Encodes the mandatory client-to-server empty `Success` reply
    /// (`"NotificationProtocol::ProcessNotificationEvent_V1*"`, `0x73e424..0x73e4a8`).
    pub fn encode_success_reply(call_id: u32, max_message: usize) -> Result<Vec<u8>, Error> {
        rv::success(
            PROTOCOL_NAME,
            call_id,
            METHOD_PROCESS_NOTIFICATION_EVENT_V1,
            &[],
            max_message,
        )
    }

    /// Validates that a decoded `ProcessNotificationEvent_V1*` reply body is empty.
    pub fn decode_success_reply(body: &[u8]) -> Result<(), Error> {
        body.is_empty().then_some(()).ok_or(Error::Noncanonical)
    }
}

/// Typed value inside the `"params"` JSON object accepted by
/// `NotificationParser::Parse` (`0x73dd1c..0x73ddc4`).
///
/// The client's `cJSON` loop accepts strictly JSON strings (`cJSON_String=4`,
/// `param_type=1`), 32-bit signed integers (`cJSON_Number=3`, formatted with
/// `"%d"`, `param_type=2`), and booleans (`cJSON_False=0` / `cJSON_True=1`,
/// `param_type=3`). Any other JSON type (`null`, array, object) aborts parsing
/// on the client and returns `NULL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationParam {
    String(String),
    Int(i32),
    Bool(bool),
}

/// Structured representation of the JSON string carried in
/// [`NotificationEvent::payload`] (`NotificationParser::Parse`, `0x73dbc0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationJson {
    /// Required non-empty facility name (e.g. `"GameSession"` or `"WorldDanceFloor"`).
    pub facility: String,
    /// Required 32-bit signed notification code (`cJSON->valueint`).
    pub code: i32,
    /// Optional flat map of strictly typed parameters (`"params"`).
    pub params: BTreeMap<String, NotificationParam>,
}

impl NotificationJson {
    /// Serializes this notification into bounded, compact RFC 8259 JSON bytes
    /// compatible with the client's `cJSON` parser (`0x73dbc0`).
    pub fn to_json_bytes(&self, limits: DdlLimits) -> Result<Vec<u8>, Error> {
        if self.facility.is_empty() || self.facility.as_bytes().contains(&0) {
            return Err(Error::Noncanonical);
        }
        if self.params.len() > limits.max_list_items {
            return Err(Error::Limit);
        }
        let max_bytes = limits
            .max_string_wire_len
            .checked_sub(1)
            .ok_or(Error::Limit)?;
        let mut w = Writer::new(max_bytes);
        w.bytes(b"{\"facility\":")?;
        write_json_string(&mut w, &self.facility)?;
        w.bytes(b",\"code\":")?;
        write_i32_ascii(&mut w, self.code)?;
        if !self.params.is_empty() {
            w.bytes(b",\"params\":{")?;
            for (idx, (key, val)) in self.params.iter().enumerate() {
                if key.is_empty() || key.as_bytes().contains(&0) {
                    return Err(Error::Noncanonical);
                }
                if idx != 0 {
                    w.bytes(b",")?;
                }
                write_json_string(&mut w, key)?;
                w.bytes(b":")?;
                match val {
                    NotificationParam::String(s) => {
                        if s.as_bytes().contains(&0) {
                            return Err(Error::Noncanonical);
                        }
                        write_json_string(&mut w, s)?;
                    }
                    NotificationParam::Int(n) => write_i32_ascii(&mut w, *n)?,
                    NotificationParam::Bool(b) => w.bytes(if *b { b"true" } else { b"false" })?,
                }
            }
            w.bytes(b"}")?;
        }
        w.bytes(b"}")?;
        Ok(w.into_vec())
    }

    /// Strictly parses bounded JSON bytes according to `NotificationParser::Parse`
    /// (`0x73dbc0`): requires `"facility"` (non-empty string), `"code"` (`i32`),
    /// optional flat `"params"` containing only string / `i32` / bool values, no
    /// duplicate keys, no NUL bytes, and no trailing data.
    pub fn parse_json_bytes(bytes: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        if bytes.len().checked_add(1).ok_or(Error::Limit)? > limits.max_string_wire_len {
            return Err(Error::Limit);
        }
        if bytes.contains(&0) {
            return Err(Error::Noncanonical);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Noncanonical)?;
        let mut cursor = JsonCursor::new(text.as_bytes());
        cursor.skip_ws();

        let mut facility: Option<String> = None;
        let mut code: Option<i32> = None;
        let mut params: Option<BTreeMap<String, NotificationParam>> = None;

        cursor.parse_object(|c, key| {
            match key.as_ref() {
                "facility" => {
                    let val = c.parse_string()?;
                    if val.is_empty() || facility.replace(val).is_some() {
                        return Err(Error::Noncanonical);
                    }
                }
                "code" => {
                    if code.replace(c.parse_i32()?).is_some() {
                        return Err(Error::Noncanonical);
                    }
                }
                "params" => {
                    if params.is_some() {
                        return Err(Error::Noncanonical);
                    }
                    params = Some(c.parse_params(limits.max_list_items)?);
                }
                _ => return Err(Error::Noncanonical),
            }
            Ok(())
        })?;
        cursor.skip_ws();
        if cursor.pos != cursor.bytes.len() {
            return Err(Error::Noncanonical);
        }
        Ok(Self {
            facility: facility.ok_or(Error::Noncanonical)?,
            code: code.ok_or(Error::Noncanonical)?,
            params: params.unwrap_or_default(),
        })
    }
}

fn write_i32_ascii(w: &mut Writer, value: i32) -> Result<(), Error> {
    let mut buf = [0u8; 12];
    let mut tail = &mut buf[..];
    write!(tail, "{value}").map_err(|_| Error::Limit)?;
    let rem = tail.len();
    let len = buf.len() - rem;
    w.bytes(&buf[..len])
}

fn write_json_string(w: &mut Writer, s: &str) -> Result<(), Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    w.bytes(b"\"")?;
    for ch in s.chars() {
        match ch {
            '"' => w.bytes(b"\\\"")?,
            '\\' => w.bytes(b"\\\\")?,
            '\x08' => w.bytes(b"\\b")?,
            '\x0c' => w.bytes(b"\\f")?,
            '\n' => w.bytes(b"\\n")?,
            '\r' => w.bytes(b"\\r")?,
            '\t' => w.bytes(b"\\t")?,
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                w.bytes(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(b >> 4)],
                    HEX[usize::from(b & 0x0f)],
                ])?;
            }
            c => {
                let mut buf = [0u8; 4];
                w.bytes(c.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    w.bytes(b"\"")
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8, Error> {
        let b = self.peek().ok_or(Error::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), Error> {
        (self.next_byte()? == expected)
            .then_some(())
            .ok_or(Error::Noncanonical)
    }

    fn skip_ws(&mut self) {
        self.pos += self.bytes[self.pos..]
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .count();
    }

    fn parse_object(
        &mut self,
        mut on_entry: impl FnMut(&mut Self, Cow<'a, str>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() != Some(b'}') {
            loop {
                self.skip_ws();
                let key = self.parse_string_cow()?;
                self.skip_ws();
                self.expect_byte(b':')?;
                self.skip_ws();
                on_entry(self, key)?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(Error::Noncanonical),
                }
            }
        }
        self.expect_byte(b'}')
    }

    fn parse_hex4(&mut self) -> Result<u16, Error> {
        let raw = self.bytes[self.pos..].get(..4).ok_or(Error::Truncated)?;
        self.pos += 4;
        if !raw.iter().all(u8::is_ascii_hexdigit) {
            return Err(Error::Noncanonical);
        }
        let text = std::str::from_utf8(raw).map_err(|_| Error::Noncanonical)?;
        u16::from_str_radix(text, 16).map_err(|_| Error::Noncanonical)
    }

    fn parse_escape(&mut self) -> Result<char, Error> {
        Ok(match self.next_byte()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let code = self.parse_hex4()?;
                let cp = match code {
                    0 | 0xdc00..=0xdfff => return Err(Error::Noncanonical),
                    0xd800..=0xdbff => {
                        self.expect_byte(b'\\')?;
                        self.expect_byte(b'u')?;
                        let low = self.parse_hex4()?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return Err(Error::Noncanonical);
                        }
                        0x1_0000 + ((u32::from(code) - 0xd800) << 10) + (u32::from(low) - 0xdc00)
                    }
                    _ => u32::from(code),
                };
                char::from_u32(cp).ok_or(Error::Noncanonical)?
            }
            _ => return Err(Error::Noncanonical),
        })
    }

    fn parse_string_cow(&mut self) -> Result<Cow<'a, str>, Error> {
        self.expect_byte(b'"')?;
        let rest = self.bytes.get(self.pos..).ok_or(Error::Truncated)?;
        let offset = rest
            .iter()
            .position(|&b| matches!(b, b'"' | b'\\' | 0x00..=0x1f))
            .ok_or(Error::Truncated)?;
        let prefix = std::str::from_utf8(&rest[..offset]).map_err(|_| Error::Noncanonical)?;
        self.pos += offset;
        match self.next_byte()? {
            b'"' => Ok(Cow::Borrowed(prefix)),
            b'\\' => {
                let mut out = String::with_capacity(offset + 16);
                out.push_str(prefix);
                out.push(self.parse_escape()?);
                while let Some(rest) = self.bytes.get(self.pos..) {
                    let offset = rest
                        .iter()
                        .position(|&b| matches!(b, b'"' | b'\\' | 0x00..=0x1f))
                        .ok_or(Error::Truncated)?;
                    if offset > 0 {
                        let chunk = std::str::from_utf8(&rest[..offset])
                            .map_err(|_| Error::Noncanonical)?;
                        out.push_str(chunk);
                        self.pos += offset;
                    }
                    match self.next_byte()? {
                        b'"' => return Ok(Cow::Owned(out)),
                        b'\\' => out.push(self.parse_escape()?),
                        _ => return Err(Error::Noncanonical),
                    }
                }
                Err(Error::Truncated)
            }
            _ => Err(Error::Noncanonical),
        }
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        Ok(self.parse_string_cow()?.into_owned())
    }

    fn parse_i32(&mut self) -> Result<i32, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(Error::Noncanonical);
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += self.bytes[self.pos..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
            }
            _ => return Err(Error::Noncanonical),
        }
        // Reject floats/exponents so integer parameters stay strictly exact.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(Error::Noncanonical);
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| Error::Noncanonical)?
            .parse::<i32>()
            .map_err(|_| Error::Noncanonical)
    }

    fn parse_bool(&mut self) -> Result<bool, Error> {
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(Error::Noncanonical)
        }
    }

    fn parse_params(
        &mut self,
        max_items: usize,
    ) -> Result<BTreeMap<String, NotificationParam>, Error> {
        let mut map = BTreeMap::new();
        self.parse_object(|c, key| {
            if map.len() >= max_items {
                return Err(Error::Limit);
            }
            if key.is_empty() || map.contains_key(key.as_ref()) {
                return Err(Error::Noncanonical);
            }
            let val = match c.peek() {
                Some(b'"') => NotificationParam::String(c.parse_string()?),
                Some(b't' | b'f') => NotificationParam::Bool(c.parse_bool()?),
                Some(b'-' | b'0'..=b'9') => NotificationParam::Int(c.parse_i32()?),
                _ => return Err(Error::Noncanonical),
            };
            map.insert(key.into_owned(), val);
            Ok(())
        })?;
        Ok(map)
    }
}

#[cfg(test)]
mod tests;
