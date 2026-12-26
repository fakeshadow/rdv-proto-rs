//! Standard `GameSessionProtocol` wire codecs for Ubisoft `Hermes /
//! RendezVousClientSDK` (`0x73ed58`/`0x73edc0`, `0x7874c4`, `0x7879a8`,
//! `0x788210`, `0x789834`/`0x78921c`, `0x789af0`/`0x789384`).
//!
//! Covers the standard SDK-level `GameSessionProtocol` methods exercised by
//! `Hermes-JD` clients (`RegisterURLs_V1` and
//! `SearchSessionsWithParticipants_V1`). Title-specific custom session protocols
//! (such as `GSCustomProtocol`) remain in their respective title adapters.
use crate::{
    Error, Reader, Writer,
    hermes_rv::{
        ddl::{DdlLimits, Guid, Property},
        rv::{self, ClassVersion, RequestHeader},
    },
};

/// Wire protocol name (`0x00c0dc78` prefix).
pub const PROTOCOL_NAME: &[u8] = b"GameSessionProtocol";

/// Wire method name for advertising local session URLs (`0x00c0df87`).
pub const METHOD_REGISTER_URLS_V1: &[u8] = b"GameSessionProtocol::RegisterURLs_V1";

/// Wire method name for searching sessions by participant GUIDs (`0x00c0dff7`).
pub const METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1: &[u8] =
    b"GameSessionProtocol::SearchSessionsWithParticipants_V1";

/// Expected DDL class-version map sent in
/// `GameSessionProtocol::SearchSessionsWithParticipants_V1` requests (`0x789af0`),
/// in canonical sorted `std::map` wire order.
pub const SEARCH_SESSIONS_WITH_PARTICIPANTS_V1_CLASS_VERSIONS: [ClassVersion<'static>; 4] = [
    ClassVersion {
        name: b"GameSessionKey",
        version: 1,
    },
    ClassVersion {
        name: b"GameSessionSearchResult",
        version: 1,
    },
    ClassVersion {
        name: b"GameSessionSearchWithParticipantsResult",
        version: 1,
    },
    ClassVersion {
        name: b"Property",
        version: 1,
    },
];

/// DDL `GameSessionKey` (`"GameSessionKey"` version `1` at `0x7874c4`; write
/// `0x73ed58`, read `0x73edc0`, `ToString` `0x7876d0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GameSessionKey {
    pub type_id: u32,
    pub session_id: u32,
}

impl GameSessionKey {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            type_id: r.u32()?,
            session_id: r.u32()?,
        })
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.type_id)?;
        w.u32(self.session_id)
    }
}

/// Decoded request body of `GameSessionProtocol::RegisterURLs_V1` (`0x789834`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegisterUrlsV1Request {
    pub station_urls: Vec<Option<Vec<u8>>>,
}

impl RegisterUrlsV1Request {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let station_urls = r.vec_u32(limits.max_station_urls, |r| {
            r.ddl_string_owned(limits.max_string_wire_len)
        })?;
        r.finish()?;
        Ok(Self { station_urls })
    }

    pub fn decode_request(
        header: &RequestHeader<'_>,
        body: &[u8],
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        header.expect(PROTOCOL_NAME, METHOD_REGISTER_URLS_V1, &[])?;
        Self::decode_body(body, limits)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.write_vec_u32(&self.station_urls, limits.max_station_urls, |w, url| {
            w.ddl_string_opt(url.as_deref(), limits.max_string_wire_len)
        })
    }

    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    pub fn encode_request(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::request_with(
            PROTOCOL_NAME,
            call_id,
            METHOD_REGISTER_URLS_V1,
            &[],
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// Empty success response of `GameSessionProtocol::RegisterURLs_V1*` (`0x78921c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegisterUrlsV1Response;

impl RegisterUrlsV1Response {
    pub fn decode_body(body: &[u8]) -> Result<Self, Error> {
        body.is_empty().then_some(Self).ok_or(Error::Noncanonical)
    }

    pub fn encode_success(call_id: u32, max_message: usize) -> Result<Vec<u8>, Error> {
        rv::success(
            PROTOCOL_NAME,
            call_id,
            METHOD_REGISTER_URLS_V1,
            &[],
            max_message,
        )
    }
}

/// DDL `GameSessionSearchResult` (`"GameSessionSearchResult"` version `1`,
/// `0x7879a8..0x787be8`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GameSessionSearchResult {
    pub key: GameSessionKey,
    pub host_pid: Guid,
    pub host_urls: Vec<Option<Vec<u8>>>,
    pub attributes: Vec<Property>,
}

impl GameSessionSearchResult {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            key: GameSessionKey::decode(r)?,
            host_pid: Guid::decode(r)?,
            host_urls: r.vec_u32(limits.max_station_urls, |r| {
                r.ddl_string_owned(limits.max_string_wire_len)
            })?,
            attributes: r.vec_u32(limits.max_list_items, Property::decode)?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.key.encode(w)?;
        self.host_pid.encode(w)?;
        w.write_vec_u32(&self.host_urls, limits.max_station_urls, |w, url| {
            w.ddl_string_opt(url.as_deref(), limits.max_string_wire_len)
        })?;
        w.write_vec_u32(&self.attributes, limits.max_list_items, |w, attr| {
            attr.encode(w)
        })
    }
}

/// DDL `GameSessionSearchWithParticipantsResult`
/// (`"GameSessionSearchWithParticipantsResult"` version `1`, `0x788210..0x788334`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GameSessionSearchWithParticipantsResult {
    pub base: GameSessionSearchResult,
    pub participants: Vec<Guid>,
}

impl GameSessionSearchWithParticipantsResult {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            base: GameSessionSearchResult::decode(r, limits)?,
            participants: r.vec_u32(limits.max_list_items, Guid::decode)?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.base.encode(w, limits)?;
        w.write_vec_u32(&self.participants, limits.max_list_items, |w, &guid| {
            guid.encode(w)
        })
    }
}

/// Decoded request body of
/// `GameSessionProtocol::SearchSessionsWithParticipants_V1` (`0x789af0`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchSessionsWithParticipantsV1Request {
    pub session_type_id: u32,
    pub participant_guids: Vec<Guid>,
}

impl SearchSessionsWithParticipantsV1Request {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let req = Self {
            session_type_id: r.u32()?,
            participant_guids: r.vec_u32(limits.max_list_items, Guid::decode)?,
        };
        r.finish()?;
        Ok(req)
    }

    pub fn decode_request(
        header: &RequestHeader<'_>,
        body: &[u8],
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        header.expect(
            PROTOCOL_NAME,
            METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1,
            &SEARCH_SESSIONS_WITH_PARTICIPANTS_V1_CLASS_VERSIONS,
        )?;
        Self::decode_body(body, limits)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.u32(self.session_type_id)?;
        w.write_vec_u32(
            &self.participant_guids,
            limits.max_list_items,
            |w, &guid| guid.encode(w),
        )
    }

    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    pub fn encode_request(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::request_with(
            PROTOCOL_NAME,
            call_id,
            METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1,
            &SEARCH_SESSIONS_WITH_PARTICIPANTS_V1_CLASS_VERSIONS,
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// Success response body of
/// `GameSessionProtocol::SearchSessionsWithParticipants_V1*` (`0x789384`).
///
/// Carries **no leading `qResult`**, only a `u32 LE`-counted list of
/// [`GameSessionSearchWithParticipantsResult`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchSessionsWithParticipantsV1Response {
    pub results: Vec<GameSessionSearchWithParticipantsResult>,
}

impl SearchSessionsWithParticipantsV1Response {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let results = r.vec_u32(limits.max_list_items, |r| {
            GameSessionSearchWithParticipantsResult::decode(r, limits)
        })?;
        r.finish()?;
        Ok(Self { results })
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.write_vec_u32(&self.results, limits.max_list_items, |w, item| {
            item.encode(w, limits)
        })
    }

    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    pub fn encode_success(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::success_with(
            PROTOCOL_NAME,
            call_id,
            METHOD_SEARCH_SESSIONS_WITH_PARTICIPANTS_V1,
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

#[cfg(test)]
mod tests;
