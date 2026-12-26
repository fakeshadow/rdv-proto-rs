//! Core DDL wire primitives for Ubisoft `Hermes / RendezVousClientSDK`
//! (`0x78cb78`/`0x78d178`, `0x78cf7c`, `0x78cb04`/`0x751924`, `0x73c52c`,
//! `0x73efb0`/`0x73f08c`, `0x73ed28`/`0x73edc0`).
//!
//! All scalar fields are little-endian. Strings stay raw byte slices/vectors
//! without interior NULs (`[u16 LE len_with_nul][bytes][0x00]`, `0` = null).
use crate::{Error, Reader, Writer};
use std::fmt;

/// Bounded decoding/encoding limits for Hermes-JD DDL structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdlLimits {
    /// Maximum wire byte length (including trailing NUL) for DDL strings and StationURLs.
    pub max_string_wire_len: usize,
    /// Maximum number of entries in `RVConnectionData.special_protocols`.
    pub max_special_protocols: usize,
    /// Maximum number of URLs in a station-URL list (e.g. `Register_V1`, `RegisterURLs_V1`).
    pub max_station_urls: usize,
    /// Maximum number of elements in bounded DDL lists and notification parameter maps.
    pub max_list_items: usize,
}

impl Default for DdlLimits {
    fn default() -> Self {
        Self {
            max_string_wire_len: 4_096,
            max_special_protocols: 64,
            max_station_urls: 32,
            max_list_items: 256,
        }
    }
}

/// 16-byte `Hermes / RendezVousClientSDK` GUID (`0x78cb78` write, `0x78d178`
/// read, `0x7563c4..0x756b60` `ParseFromString`).
///
/// **Wire-endianness warning**: unlike standard RFC 4122 big-endian `Data4`
/// bytes, `Hermes-JD` parses `AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFFGGGG` into one
/// `u32` followed by six `u16`s (`Data2`, `Data3`, `DDDD`, `EEEE`, `FFFF`,
/// `GGGG`), and writes/reads each `u16` individually in little-endian order
/// (`0x76cc44`/`0x76f560` with `size=4, count=1` then six `size=2, count=1`
/// calls). Thus every 16-bit pair of `Data4` is byte-swapped on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    /// Four 16-bit words corresponding to `DDDD`, `EEEE`, `FFFF`, `GGGG` in
    /// hyphenated UUID notation, each serialized as a little-endian `u16`.
    pub data4: [u16; 4],
}

impl Guid {
    /// Fixed wire size in bytes.
    pub const WIRE_LEN: usize = 16;

    /// All-zero GUID (`00000000-0000-0000-0000-000000000000`).
    pub const ZERO: Self = Self {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 4],
    };

    /// Anonymous/guest principal GUID sentinel
    /// (`00000000-0000-0000-0000-000000000002`, verified at `0x00c0b6ec` /
    /// `0x748118`). When returned by `LoginWithToken_V2`, the client sets
    /// `PID = 1` and skips `SimpleAuthenticationProtocol::Register_V1`.
    pub const ANONYMOUS_SENTINEL: Self = Self {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0, 0, 0, 2],
    };

    const fn swap_fields(self) -> Self {
        Self {
            data1: self.data1.swap_bytes(),
            data2: self.data2.swap_bytes(),
            data3: self.data3.swap_bytes(),
            data4: [
                self.data4[0].swap_bytes(),
                self.data4[1].swap_bytes(),
                self.data4[2].swap_bytes(),
                self.data4[3].swap_bytes(),
            ],
        }
    }

    /// Constructs a `Guid` from its 16 Hermes-JD wire bytes (`u32 LE` + six `u16 LE`s).
    pub const fn from_wire_bytes(b: [u8; Self::WIRE_LEN]) -> Self {
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [
                u16::from_le_bytes([b[8], b[9]]),
                u16::from_le_bytes([b[10], b[11]]),
                u16::from_le_bytes([b[12], b[13]]),
                u16::from_le_bytes([b[14], b[15]]),
            ],
        }
    }

    /// Serializes a `Guid` into its 16 Hermes-JD wire bytes (`u32 LE` + six `u16 LE`s).
    pub const fn to_wire_bytes(self) -> [u8; Self::WIRE_LEN] {
        let d1 = self.data1.to_le_bytes();
        let d2 = self.data2.to_le_bytes();
        let d3 = self.data3.to_le_bytes();
        let w0 = self.data4[0].to_le_bytes();
        let w1 = self.data4[1].to_le_bytes();
        let w2 = self.data4[2].to_le_bytes();
        let w3 = self.data4[3].to_le_bytes();
        [
            d1[0], d1[1], d1[2], d1[3], d2[0], d2[1], d3[0], d3[1], w0[0], w0[1], w1[0], w1[1],
            w2[0], w2[1], w3[0], w3[1],
        ]
    }

    /// Constructs a `Guid` from canonical RFC 4122 big-endian bytes.
    pub const fn from_rfc_bytes(b: [u8; Self::WIRE_LEN]) -> Self {
        Self::from_wire_bytes(b).swap_fields()
    }

    /// Converts a `Guid` to canonical RFC 4122 big-endian bytes.
    pub const fn to_rfc_bytes(self) -> [u8; Self::WIRE_LEN] {
        self.swap_fields().to_wire_bytes()
    }

    /// Parses a strict 36-character hyphenated UUID string
    /// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, ASCII hex, case-insensitive).
    pub fn parse_str(s: &str) -> Result<Self, Error> {
        let b = s.as_bytes();
        let hyphens = [8, 13, 18, 23];
        if b.len() != 36
            || hyphens.into_iter().any(|i| b[i] != b'-')
            || b.iter()
                .enumerate()
                .any(|(i, c)| !hyphens.contains(&i) && !c.is_ascii_hexdigit())
        {
            return Err(Error::Noncanonical);
        }
        let hex16 = |r: std::ops::Range<usize>| {
            u16::from_str_radix(&s[r], 16).map_err(|_| Error::Noncanonical)
        };
        Ok(Self {
            data1: u32::from_str_radix(&s[0..8], 16).map_err(|_| Error::Noncanonical)?,
            data2: hex16(9..13)?,
            data3: hex16(14..18)?,
            data4: [
                hex16(19..23)?,
                hex16(24..28)?,
                hex16(28..32)?,
                hex16(32..36)?,
            ],
        })
    }

    /// Decodes a Hermes-JD GUID from a wire [`Reader`] (`0x78d178`).
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self::from_wire_bytes(r.array()?))
    }

    /// Encodes a Hermes-JD GUID into a wire [`Writer`] (`0x78cb78`).
    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.to_wire_bytes())
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:04x}{:04x}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3]
        )
    }
}

/// 32-bit Quazal / Hermes `qResult` return code (`0x78cb04` / `0x751924`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QResult(pub u32);

impl QResult {
    /// Standard success result (`0x00010001`).
    pub const OK: Self = Self(0x0001_0001);

    /// Returns `true` when bit 31 is clear (`0x751924`).
    pub const fn is_success(self) -> bool {
        (self.0 & 0x8000_0000) == 0
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(r.u32()?))
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.0)
    }
}

/// Tagged DDL `Variant` (`0x78cf7c`, tags `0..=7`).
///
/// Tag `2` stores raw IEEE-754 little-endian `f64` bits (`u64`) to preserve
/// exact wire equality and round-trip semantics without floating-point NaN
/// comparison ambiguity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Variant {
    /// Tag `0`: empty / unset (0 payload bytes).
    Empty,
    /// Tag `1`: signed 64-bit integer (`i64` LE).
    I64(i64),
    /// Tag `2`: IEEE-754 double stored as raw little-endian bits (`f64::to_bits`).
    F64Bits(u64),
    /// Tag `3`: boolean (`u8`, strictly `0` or `1`, `0x770c20`).
    Bool(bool),
    /// Tag `4`: DDL string (`0x78cc78`).
    String(Option<Vec<u8>>),
    /// Tag `5`: packed `DateTime` (`u64` LE, `0x753770`).
    DateTime(u64),
    /// Tag `6`: unsigned 64-bit integer (`u64` LE).
    U64(u64),
    /// Tag `7`: 16-byte Hermes-JD [`Guid`] (`0x78cb78`).
    Guid(Guid),
}

impl Variant {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        match r.u8()? {
            0 => Ok(Self::Empty),
            1 => Ok(Self::I64(r.i64()?)),
            2 => Ok(Self::F64Bits(r.u64()?)),
            3 => Ok(Self::Bool(r.bool()?)),
            4 => Ok(Self::String(
                r.ddl_string_owned(limits.max_string_wire_len)?,
            )),
            5 => Ok(Self::DateTime(r.u64()?)),
            6 => Ok(Self::U64(r.u64()?)),
            7 => Ok(Self::Guid(Guid::decode(r)?)),
            _ => Err(Error::Noncanonical),
        }
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        match self {
            Self::Empty => w.u8(0),
            Self::I64(v) => {
                w.u8(1)?;
                w.i64(*v)
            }
            Self::F64Bits(bits) => {
                w.u8(2)?;
                w.u64(*bits)
            }
            Self::Bool(v) => {
                w.u8(3)?;
                w.u8(u8::from(*v))
            }
            Self::String(s) => {
                w.u8(4)?;
                w.ddl_string_opt(s.as_deref(), limits.max_string_wire_len)
            }
            Self::DateTime(v) => {
                w.u8(5)?;
                w.u64(*v)
            }
            Self::U64(v) => {
                w.u8(6)?;
                w.u64(*v)
            }
            Self::Guid(g) => {
                w.u8(7)?;
                g.encode(w)
            }
        }
    }
}

/// DDL `ClientVersionInfo` (`0x73c52c`, built by `0x743598`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientVersionInfo {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub build: u32,
    pub custom: Variant,
}

impl ClientVersionInfo {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            major: r.u16()?,
            minor: r.u16()?,
            patch: r.u16()?,
            build: r.u32()?,
            custom: Variant::decode(r, limits)?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.u16(self.major)?;
        w.u16(self.minor)?;
        w.u16(self.patch)?;
        w.u32(self.build)?;
        self.custom.encode(w, limits)
    }
}

/// DDL `RVConnectionData` (`0x73efb0` write, `0x73f08c` read).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RvConnectionData {
    /// `m_urlRegularProtocols` (`StationURL` encoded as a DDL string).
    pub regular_url: Option<Vec<u8>>,
    /// `m_lstSpecialProtocols` (`u32 LE count` followed by `count` raw bytes).
    pub special_protocols: Vec<u8>,
    /// `m_urlSpecialProtocols` (`StationURL` encoded as a DDL string).
    pub special_url: Option<Vec<u8>>,
    /// Trailing `u32 LE` at object offset `+0x78`.
    pub field_78: u32,
}

impl RvConnectionData {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        let regular_url = r.ddl_string_owned(limits.max_string_wire_len)?;
        let special_count = usize::try_from(r.u32()?).map_err(|_| Error::Limit)?;
        if special_count > limits.max_special_protocols {
            return Err(Error::Limit);
        }
        let special_protocols = r.take(special_count)?.to_vec();
        let special_url = r.ddl_string_owned(limits.max_string_wire_len)?;
        let field_78 = r.u32()?;
        Ok(Self {
            regular_url,
            special_protocols,
            special_url,
            field_78,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        if self.special_protocols.len() > limits.max_special_protocols {
            return Err(Error::Limit);
        }
        w.ddl_string_opt(self.regular_url.as_deref(), limits.max_string_wire_len)?;
        w.u32(u32::try_from(self.special_protocols.len()).map_err(|_| Error::Limit)?)?;
        w.bytes(&self.special_protocols)?;
        w.ddl_string_opt(self.special_url.as_deref(), limits.max_string_wire_len)?;
        w.u32(self.field_78)
    }
}

/// DDL `Property` key/value pair (`"Property"` version `1`, `0x73ed28` /
/// `0x73edc0`: two little-endian `u32` fields `(id, value)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Property {
    pub id: u32,
    pub value: u32,
}

impl Property {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            id: r.u32()?,
            value: r.u32()?,
        })
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.id)?;
        w.u32(self.value)
    }
}

#[cfg(test)]
mod tests;
