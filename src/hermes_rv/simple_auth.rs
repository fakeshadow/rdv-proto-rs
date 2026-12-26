//! `SimpleAuthenticationProtocol` wire codecs for Ubisoft `Hermes /
//! RendezVousClientSDK` (`0x73fd10`, `0x73f28c`, `0x740460`, `0x747064`–`0x748878`).
//!
//! This module owns only bounded wire serialization/deserialization for the
//! recovered protocol messages; token verification, account binding, redirect
//! target selection and session admission belong to the title service adapter.
use crate::{
    Error, Reader, Writer,
    hermes_rv::{
        ddl::{ClientVersionInfo, DdlLimits, Guid, QResult, RvConnectionData},
        rv::{self, ClassVersion, RequestHeader},
    },
};

/// Wire protocol name (`0x00c0b59c`).
pub const PROTOCOL_NAME: &[u8] = b"SimpleAuthenticationProtocol";

/// Wire method name for token login (`0x73fd10`).
pub const METHOD_LOGIN_WITH_TOKEN_V2: &[u8] = b"SimpleAuthenticationProtocol::LoginWithToken_V2";

/// Wire method name for post-login local station URL registration (`0x740460`).
pub const METHOD_REGISTER_V1: &[u8] = b"SimpleAuthenticationProtocol::Register_V1";

/// Expected DDL class-version map sent in `LoginWithToken_V2` requests (`0x73fd10`).
pub const LOGIN_WITH_TOKEN_V2_CLASS_VERSIONS: [ClassVersion<'static>; 2] = [
    ClassVersion {
        name: b"ClientVersionInfo",
        version: 1,
    },
    ClassVersion {
        name: b"RVConnectionData",
        version: 1,
    },
];

/// Decoded request body of `SimpleAuthenticationProtocol::LoginWithToken_V2` (`0x73fd10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginWithTokenV2Request {
    /// First string argument (`JobBackEndServicesLogin+0x15c`); carries the
    /// upstream session ticket on stock `Hermes-JD` clients.
    pub token: Option<Vec<u8>>,
    /// Second string argument (`JobBackEndServicesLogin+0x168`); empty string
    /// `Some(b"")` on stock PS3 `TaskRDV_Signin`.
    pub extra: Option<Vec<u8>>,
    pub version: ClientVersionInfo,
    pub connection_data: RvConnectionData,
}

impl LoginWithTokenV2Request {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let req = Self {
            token: r.ddl_string_owned(limits.max_string_wire_len)?,
            extra: r.ddl_string_owned(limits.max_string_wire_len)?,
            version: ClientVersionInfo::decode(&mut r, limits)?,
            connection_data: RvConnectionData::decode(&mut r, limits)?,
        };
        r.finish()?;
        Ok(req)
    }

    /// Validates the RV request header (`protocol`, `method`, DDL class-version
    /// map) and decodes the body.
    pub fn decode_request(
        header: &RequestHeader<'_>,
        body: &[u8],
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        header.expect(
            PROTOCOL_NAME,
            METHOD_LOGIN_WITH_TOKEN_V2,
            &LOGIN_WITH_TOKEN_V2_CLASS_VERSIONS,
        )?;
        Self::decode_body(body, limits)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.ddl_string_opt(self.token.as_deref(), limits.max_string_wire_len)?;
        w.ddl_string_opt(self.extra.as_deref(), limits.max_string_wire_len)?;
        self.version.encode(w, limits)?;
        self.connection_data.encode(w, limits)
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
            METHOD_LOGIN_WITH_TOKEN_V2,
            &LOGIN_WITH_TOKEN_V2_CLASS_VERSIONS,
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// Success response body of `SimpleAuthenticationProtocol::LoginWithToken_V2*`
/// (`0x73f5e8..0x73f810` inside `0x73f28c`).
///
/// **Wire-layout note**: unlike `Authenticate_V2*`, `Login_V2*` and
/// `Register_V1*`, `LoginWithToken_V2*` carries **no leading `qResult`**; its
/// body is strictly `(Guid, RvConnectionData)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginWithTokenV2Response {
    /// Returned principal GUID; [`Guid::ANONYMOUS_SENTINEL`] causes the client
    /// to assign `PID = 1` and skip `Register_V1` (`0x748084`).
    pub principal_guid: Guid,
    /// Connection data; if `regular_url` contains parameter `redirected`, the
    /// client reconnects once to that URL and re-runs `LoginWithToken_V2` (`0x747bf8`).
    pub connection_data: RvConnectionData,
}

impl LoginWithTokenV2Response {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let resp = Self {
            principal_guid: Guid::decode(&mut r)?,
            connection_data: RvConnectionData::decode(&mut r, limits)?,
        };
        r.finish()?;
        Ok(resp)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.principal_guid.encode(w)?;
        self.connection_data.encode(w, limits)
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
            METHOD_LOGIN_WITH_TOKEN_V2,
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// Decoded request body of `SimpleAuthenticationProtocol::Register_V1` (`0x740460`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegisterV1Request {
    /// Local station URLs advertised by the client (`0x743834` -> `0x740460`).
    pub station_urls: Vec<Option<Vec<u8>>>,
}

impl RegisterV1Request {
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
        header.expect(PROTOCOL_NAME, METHOD_REGISTER_V1, &[])?;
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
            METHOD_REGISTER_V1,
            &[],
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// Success response body of `SimpleAuthenticationProtocol::Register_V1*`
/// (`0x73fb14..0x73fca4` inside `0x73f28c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterV1Response {
    pub result: QResult,
    /// Assigned station / principal ID (`PID`, written to `Credentials+0x1c`).
    pub station_id: u32,
    /// Public `StationURL` returned to the client (`0x748344`).
    pub public_url: Option<Vec<u8>>,
}

impl RegisterV1Response {
    pub fn decode_body(body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let resp = Self {
            result: QResult::decode(&mut r)?,
            station_id: r.u32()?,
            public_url: r.ddl_string_owned(limits.max_string_wire_len)?,
        };
        r.finish()?;
        Ok(resp)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.result.encode(w)?;
        w.u32(self.station_id)?;
        w.ddl_string_opt(self.public_url.as_deref(), limits.max_string_wire_len)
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
            METHOD_REGISTER_V1,
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

#[cfg(test)]
mod tests;
