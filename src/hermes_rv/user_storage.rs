//! Standard `UserStorageProtocol` wire codecs for Ubisoft `Hermes /
//! RendezVousClientSDK` (`0x72d85c`, `0x72b3e8`, `0x72bdec`, `0x72cd0c`,
//! `0x72ed08..0x731d80`, `0x73ed58`, `0xb82984`, `0xb82b24`, `0xb8352c`).
//!
//! Covers all 17 compiled client methods of `UserStorageProtocol` observed in
//! `Hermes-JD` (`NPUB31323` patch `01.01`). Every response carries **no leading
//! `qResult`** — errors use the standard RV failure envelope (`0x00` flag byte
//! + `qResult` + `call_id`).
//!
//! Title-specific UGC wrappers (such as `USCustomProtocol`) remain in their
//! respective title adapters.
use crate::{
    Error, Reader, Writer,
    hermes_rv::{
        ddl::{DdlLimits, Guid, Variant},
        rv::{self, ClassVersion, RequestHeader},
    },
};

/// Wire protocol name (`0x00c09c88` prefix).
pub const PROTOCOL_NAME: &[u8] = b"UserStorageProtocol";

pub const METHOD_SEARCH_CONTENTS_V1: &[u8] = b"UserStorageProtocol::SearchContents_V1";
pub const METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1: &[u8] =
    b"UserStorageProtocol::SearchContentsWithTotal_V1";
pub const METHOD_DELETE_CONTENT_V1: &[u8] = b"UserStorageProtocol::DeleteContent_V1";
pub const METHOD_SAVE_META_DATA_V1: &[u8] = b"UserStorageProtocol::SaveMetaData_V1";
pub const METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1: &[u8] =
    b"UserStorageProtocol::SaveContentAndGetUploadInfo_V1";
pub const METHOD_UPLOAD_END_V1: &[u8] = b"UserStorageProtocol::UploadEnd_V1";
pub const METHOD_GET_CONTENT_URL_V1: &[u8] = b"UserStorageProtocol::GetContentURL_V1";
pub const METHOD_IS_LIKED_V1: &[u8] = b"UserStorageProtocol::IsLiked_V1";
pub const METHOD_GET_FAVOURITES_V1: &[u8] = b"UserStorageProtocol::GetFavourites_V1";
pub const METHOD_MAKE_FAVOURITE_V1: &[u8] = b"UserStorageProtocol::MakeFavourite_V1";
pub const METHOD_REMOVE_FROM_FAVOURITES_V1: &[u8] = b"UserStorageProtocol::RemoveFromFavourites_V1";
pub const METHOD_REPORT_INAPPROPRIATE_V1: &[u8] = b"UserStorageProtocol::ReportInappropriate_V1";
pub const METHOD_INCREMENT_PLAY_COUNT_V1: &[u8] = b"UserStorageProtocol::IncrementPlayCount_V1";
pub const METHOD_UPDATE_CUSTOM_STAT_V1: &[u8] = b"UserStorageProtocol::UpdateCustomStat_V1";
pub const METHOD_GET_OWN_CONTENTS_V1: &[u8] = b"UserStorageProtocol::GetOwnContents_V1";
pub const METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1: &[u8] =
    b"UserStorageProtocol::SearchContentsByPlayers_V1";
pub const METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1: &[u8] =
    b"UserStorageProtocol::SearchContentsByPlayersWithTotal_V1";

/// Canonical sorted DDL class-version map for key-only `UserStorageProtocol`
/// requests (`DeleteContent_V1`, `UploadEnd_V1`, `GetContentURL_V1`,
/// `IsLiked_V1`, `MakeFavourite_V1`, `RemoveFromFavourites_V1`,
/// `ReportInappropriate_V1`, `IncrementPlayCount_V1`, `UpdateCustomStat_V1`).
pub const CLASS_VERSIONS_KEY_ONLY: [ClassVersion<'static>; 1] = [ClassVersion {
    name: b"UserContentKey",
    version: 1,
}];

/// Canonical sorted DDL class-version map for `SaveMetaData_V1` (`0x72f644`).
pub const CLASS_VERSIONS_SAVE_META_DATA: [ClassVersion<'static>; 2] = [
    ClassVersion {
        name: b"ContentProperty",
        version: 1,
    },
    ClassVersion {
        name: b"UserContentKey",
        version: 1,
    },
];

/// Canonical sorted DDL class-version map for `GetFavourites_V1` (`0x7303e8`)
/// and `GetOwnContents_V1` (`0x731550`).
pub const CLASS_VERSIONS_LIST_CONTENTS: [ClassVersion<'static>; 3] = [
    ClassVersion {
        name: b"ContentProperty",
        version: 1,
    },
    ClassVersion {
        name: b"UserContent",
        version: 1,
    },
    ClassVersion {
        name: b"UserContentKey",
        version: 1,
    },
];

/// Canonical sorted DDL class-version map for `SaveContentAndGetUploadInfo_V1`
/// (`0x72f9c0`).
pub const CLASS_VERSIONS_UPLOAD: [ClassVersion<'static>; 4] = [
    ClassVersion {
        name: b"ContentProperty",
        version: 1,
    },
    ClassVersion {
        name: b"ContentUploadRequest",
        version: 1,
    },
    ClassVersion {
        name: b"ContentUploadResponse",
        version: 1,
    },
    ClassVersion {
        name: b"UserContentKey",
        version: 1,
    },
];

/// Canonical sorted DDL class-version map for `SearchContents_V1` (`0x72ed08`),
/// `SearchContentsWithTotal_V1` (`0x72f040`), `SearchContentsByPlayers_V1`
/// (`0x731854`), and `SearchContentsByPlayersWithTotal_V1` (`0x731be0`).
pub const CLASS_VERSIONS_SEARCH: [ClassVersion<'static>; 5] = [
    ClassVersion {
        name: b"ContentProperty",
        version: 1,
    },
    ClassVersion {
        name: b"ResultRange",
        version: 1,
    },
    ClassVersion {
        name: b"UserContent",
        version: 1,
    },
    ClassVersion {
        name: b"UserContentKey",
        version: 1,
    },
    ClassVersion {
        name: b"UserStorageQuery",
        version: 1,
    },
];

const fn class_versions_for_method(method: &[u8]) -> Option<&'static [ClassVersion<'static>]> {
    match method {
        METHOD_SEARCH_CONTENTS_V1
        | METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1
        | METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1
        | METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1 => Some(&CLASS_VERSIONS_SEARCH),
        METHOD_DELETE_CONTENT_V1
        | METHOD_UPLOAD_END_V1
        | METHOD_GET_CONTENT_URL_V1
        | METHOD_IS_LIKED_V1
        | METHOD_MAKE_FAVOURITE_V1
        | METHOD_REMOVE_FROM_FAVOURITES_V1
        | METHOD_REPORT_INAPPROPRIATE_V1
        | METHOD_INCREMENT_PLAY_COUNT_V1
        | METHOD_UPDATE_CUSTOM_STAT_V1 => Some(&CLASS_VERSIONS_KEY_ONLY),
        METHOD_SAVE_META_DATA_V1 => Some(&CLASS_VERSIONS_SAVE_META_DATA),
        METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1 => Some(&CLASS_VERSIONS_UPLOAD),
        METHOD_GET_FAVOURITES_V1 | METHOD_GET_OWN_CONTENTS_V1 => {
            Some(&CLASS_VERSIONS_LIST_CONTENTS)
        }
        _ => None,
    }
}

/// DDL `UserContentKey` (`"UserContentKey"` version `1`, `0x72bbf4`/`0x72bc5c`:
/// `type_id: u32 LE`, `content_id: u64 LE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct UserContentKey {
    pub type_id: u32,
    pub content_id: u64,
}

impl UserContentKey {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            type_id: r.u32()?,
            content_id: r.u64()?,
        })
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.type_id)?;
        w.u64(self.content_id)
    }
}

/// DDL `ResultRange` (`"ResultRange"` version `1`, `0x7407e4`/`0x73ed58`:
/// `offset: u32 LE`, `size: u32 LE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ResultRange {
    pub offset: u32,
    pub size: u32,
}

impl ResultRange {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            offset: r.u32()?,
            size: r.u32()?,
        })
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.offset)?;
        w.u32(self.size)
    }
}

/// DDL `ContentProperty` (`"ContentProperty"` version `1`, `0xb82984`:
/// `property_id: u32 LE`, `value: Variant`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentProperty {
    pub property_id: u32,
    pub value: Variant,
}

impl ContentProperty {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            property_id: r.u32()?,
            value: Variant::decode(r, limits)?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.u32(self.property_id)?;
        self.value.encode(w, limits)
    }
}

/// DDL `UserStorageQuery` (`"UserStorageQuery"` version `1`, `0x72cd0c`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserStorageQuery {
    pub type_id: u32,
    pub query_id: u32,
    pub range: ResultRange,
    pub properties: Vec<ContentProperty>,
}

impl UserStorageQuery {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            type_id: r.u32()?,
            query_id: r.u32()?,
            range: ResultRange::decode(r)?,
            properties: r.vec_u32(limits.max_list_items, |r| {
                ContentProperty::decode(r, limits)
            })?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.u32(self.type_id)?;
        w.u32(self.query_id)?;
        self.range.encode(w)?;
        w.write_vec_u32(&self.properties, limits.max_list_items, |w, p| {
            p.encode(w, limits)
        })
    }
}

/// DDL `UserContent` (`"UserContent"` version `1`, `0xb82b24`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserContent {
    pub key: UserContentKey,
    pub owner: Guid,
    pub properties: Vec<ContentProperty>,
}

impl UserContent {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            key: UserContentKey::decode(r)?,
            owner: Guid::decode(r)?,
            properties: r.vec_u32(limits.max_list_items, |r| {
                ContentProperty::decode(r, limits)
            })?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        self.key.encode(w)?;
        self.owner.encode(w)?;
        w.write_vec_u32(&self.properties, limits.max_list_items, |w, p| {
            p.encode(w, limits)
        })
    }
}

/// DDL `ContentUploadRequest` (`"ContentUploadRequest"` version `1`,
/// `0x72fb3c..0x72fb7c`: two little-endian `u32` fields at offsets `+0x0c` and
/// `+0x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ContentUploadRequest {
    pub field_0c: u32,
    pub field_10: u32,
}

impl ContentUploadRequest {
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            field_0c: r.u32()?,
            field_10: r.u32()?,
        })
    }

    pub fn encode(self, w: &mut Writer) -> Result<(), Error> {
        w.u32(self.field_0c)?;
        w.u32(self.field_10)
    }
}

/// DDL `ContentUploadResponse` (`"ContentUploadResponse"` version `1`,
/// `0x72b3e8`: upload URL DDL string + list of `"Header: Value"` DDL strings).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContentUploadResponse {
    pub url: Option<Vec<u8>>,
    pub headers: Vec<Option<Vec<u8>>>,
}

impl ContentUploadResponse {
    pub fn decode(r: &mut Reader<'_>, limits: DdlLimits) -> Result<Self, Error> {
        Ok(Self {
            url: r.ddl_string_owned(limits.max_string_wire_len)?,
            headers: r.vec_u32(limits.max_list_items, |r| {
                r.ddl_string_owned(limits.max_string_wire_len)
            })?,
        })
    }

    pub fn encode(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        w.ddl_string_opt(self.url.as_deref(), limits.max_string_wire_len)?;
        w.write_vec_u32(&self.headers, limits.max_list_items, |w, h| {
            w.ddl_string_opt(h.as_deref(), limits.max_string_wire_len)
        })
    }
}

/// All 17 compiled `UserStorageProtocol` requests (`0x72bdec`, `0x72ed08..0x731d80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserStorageRequest {
    SearchContentsV1 {
        query: UserStorageQuery,
    },
    SearchContentsWithTotalV1 {
        query: UserStorageQuery,
    },
    DeleteContentV1 {
        key: UserContentKey,
    },
    SaveMetaDataV1 {
        properties: Vec<ContentProperty>,
        key: UserContentKey,
    },
    SaveContentAndGetUploadInfoV1 {
        properties: Vec<ContentProperty>,
        key: UserContentKey,
        upload_requests: Vec<ContentUploadRequest>,
    },
    UploadEndV1 {
        transaction_id: u64,
        success: bool,
        key: UserContentKey,
    },
    GetContentUrlV1 {
        key: UserContentKey,
    },
    IsLikedV1 {
        key: UserContentKey,
    },
    GetFavouritesV1 {
        type_ids: Vec<u32>,
    },
    MakeFavouriteV1 {
        key: UserContentKey,
    },
    RemoveFromFavouritesV1 {
        key: UserContentKey,
    },
    ReportInappropriateV1 {
        key: UserContentKey,
        reason: Option<Vec<u8>>,
    },
    IncrementPlayCountV1 {
        key: UserContentKey,
    },
    UpdateCustomStatV1 {
        key: UserContentKey,
        stat_id: u16,
        value: u64,
    },
    GetOwnContentsV1 {
        type_id: u32,
    },
    SearchContentsByPlayersV1 {
        player_guids: Vec<Guid>,
        query: UserStorageQuery,
    },
    SearchContentsByPlayersWithTotalV1 {
        player_guids: Vec<Guid>,
        query: UserStorageQuery,
    },
}

impl UserStorageRequest {
    /// Returns the wire method name for this request.
    pub const fn method(&self) -> &'static [u8] {
        match self {
            Self::SearchContentsV1 { .. } => METHOD_SEARCH_CONTENTS_V1,
            Self::SearchContentsWithTotalV1 { .. } => METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1,
            Self::DeleteContentV1 { .. } => METHOD_DELETE_CONTENT_V1,
            Self::SaveMetaDataV1 { .. } => METHOD_SAVE_META_DATA_V1,
            Self::SaveContentAndGetUploadInfoV1 { .. } => {
                METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1
            }
            Self::UploadEndV1 { .. } => METHOD_UPLOAD_END_V1,
            Self::GetContentUrlV1 { .. } => METHOD_GET_CONTENT_URL_V1,
            Self::IsLikedV1 { .. } => METHOD_IS_LIKED_V1,
            Self::GetFavouritesV1 { .. } => METHOD_GET_FAVOURITES_V1,
            Self::MakeFavouriteV1 { .. } => METHOD_MAKE_FAVOURITE_V1,
            Self::RemoveFromFavouritesV1 { .. } => METHOD_REMOVE_FROM_FAVOURITES_V1,
            Self::ReportInappropriateV1 { .. } => METHOD_REPORT_INAPPROPRIATE_V1,
            Self::IncrementPlayCountV1 { .. } => METHOD_INCREMENT_PLAY_COUNT_V1,
            Self::UpdateCustomStatV1 { .. } => METHOD_UPDATE_CUSTOM_STAT_V1,
            Self::GetOwnContentsV1 { .. } => METHOD_GET_OWN_CONTENTS_V1,
            Self::SearchContentsByPlayersV1 { .. } => METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1,
            Self::SearchContentsByPlayersWithTotalV1 { .. } => {
                METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1
            }
        }
    }

    /// Returns the exact canonical DDL class-version map required for this request.
    pub const fn expected_class_versions(&self) -> &'static [ClassVersion<'static>] {
        match class_versions_for_method(self.method()) {
            Some(map) => map,
            None => &[],
        }
    }

    /// Decodes a `UserStorageProtocol` request from its verified RV header and body.
    pub fn decode_request(
        header: &RequestHeader<'_>,
        body: &[u8],
        limits: DdlLimits,
    ) -> Result<Self, Error> {
        if header.protocol != PROTOCOL_NAME {
            return Err(Error::Unsupported);
        }
        let expected_map = class_versions_for_method(header.method).ok_or(Error::Unsupported)?;
        if header.class_versions.as_slice() != expected_map {
            return Err(Error::Noncanonical);
        }

        let mut r = Reader::new(body);
        let decoded = match header.method {
            METHOD_SEARCH_CONTENTS_V1 => Self::SearchContentsV1 {
                query: UserStorageQuery::decode(&mut r, limits)?,
            },
            METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1 => Self::SearchContentsWithTotalV1 {
                query: UserStorageQuery::decode(&mut r, limits)?,
            },
            METHOD_DELETE_CONTENT_V1 => Self::DeleteContentV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_SAVE_META_DATA_V1 => Self::SaveMetaDataV1 {
                properties: r.vec_u32(limits.max_list_items, |r| {
                    ContentProperty::decode(r, limits)
                })?,
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1 => Self::SaveContentAndGetUploadInfoV1 {
                properties: r.vec_u32(limits.max_list_items, |r| {
                    ContentProperty::decode(r, limits)
                })?,
                key: UserContentKey::decode(&mut r)?,
                upload_requests: r.vec_u32(limits.max_list_items, ContentUploadRequest::decode)?,
            },
            METHOD_UPLOAD_END_V1 => Self::UploadEndV1 {
                transaction_id: r.u64()?,
                success: r.bool()?,
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_GET_CONTENT_URL_V1 => Self::GetContentUrlV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_IS_LIKED_V1 => Self::IsLikedV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_GET_FAVOURITES_V1 => Self::GetFavouritesV1 {
                type_ids: r.vec_u32(limits.max_list_items, Reader::u32)?,
            },
            METHOD_MAKE_FAVOURITE_V1 => Self::MakeFavouriteV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_REMOVE_FROM_FAVOURITES_V1 => Self::RemoveFromFavouritesV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_REPORT_INAPPROPRIATE_V1 => Self::ReportInappropriateV1 {
                key: UserContentKey::decode(&mut r)?,
                reason: r.ddl_string_owned(limits.max_string_wire_len)?,
            },
            METHOD_INCREMENT_PLAY_COUNT_V1 => Self::IncrementPlayCountV1 {
                key: UserContentKey::decode(&mut r)?,
            },
            METHOD_UPDATE_CUSTOM_STAT_V1 => Self::UpdateCustomStatV1 {
                key: UserContentKey::decode(&mut r)?,
                stat_id: r.u16()?,
                value: r.u64()?,
            },
            METHOD_GET_OWN_CONTENTS_V1 => Self::GetOwnContentsV1 { type_id: r.u32()? },
            METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1 => Self::SearchContentsByPlayersV1 {
                player_guids: r.vec_u32(limits.max_list_items, Guid::decode)?,
                query: UserStorageQuery::decode(&mut r, limits)?,
            },
            METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1 => {
                Self::SearchContentsByPlayersWithTotalV1 {
                    player_guids: r.vec_u32(limits.max_list_items, Guid::decode)?,
                    query: UserStorageQuery::decode(&mut r, limits)?,
                }
            }
            _ => return Err(Error::Unsupported),
        };
        r.finish()?;
        Ok(decoded)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        match self {
            Self::SearchContentsV1 { query } | Self::SearchContentsWithTotalV1 { query } => {
                query.encode(w, limits)?;
            }
            Self::DeleteContentV1 { key }
            | Self::GetContentUrlV1 { key }
            | Self::IsLikedV1 { key }
            | Self::MakeFavouriteV1 { key }
            | Self::RemoveFromFavouritesV1 { key }
            | Self::IncrementPlayCountV1 { key } => {
                key.encode(w)?;
            }
            Self::SaveMetaDataV1 { properties, key } => {
                w.write_vec_u32(properties, limits.max_list_items, |w, p| {
                    p.encode(w, limits)
                })?;
                key.encode(w)?;
            }
            Self::SaveContentAndGetUploadInfoV1 {
                properties,
                key,
                upload_requests,
            } => {
                w.write_vec_u32(properties, limits.max_list_items, |w, p| {
                    p.encode(w, limits)
                })?;
                key.encode(w)?;
                w.write_vec_u32(upload_requests, limits.max_list_items, |w, &req| {
                    req.encode(w)
                })?;
            }
            Self::UploadEndV1 {
                transaction_id,
                success,
                key,
            } => {
                w.u64(*transaction_id)?;
                w.u8(u8::from(*success))?;
                key.encode(w)?;
            }
            Self::GetFavouritesV1 { type_ids } => {
                w.write_vec_u32(type_ids, limits.max_list_items, |w, &id| w.u32(id))?;
            }
            Self::ReportInappropriateV1 { key, reason } => {
                key.encode(w)?;
                w.ddl_string_opt(reason.as_deref(), limits.max_string_wire_len)?;
            }
            Self::UpdateCustomStatV1 {
                key,
                stat_id,
                value,
            } => {
                key.encode(w)?;
                w.u16(*stat_id)?;
                w.u64(*value)?;
            }
            Self::GetOwnContentsV1 { type_id } => {
                w.u32(*type_id)?;
            }
            Self::SearchContentsByPlayersV1 {
                player_guids,
                query,
            }
            | Self::SearchContentsByPlayersWithTotalV1 {
                player_guids,
                query,
            } => {
                w.write_vec_u32(player_guids, limits.max_list_items, |w, &g| g.encode(w))?;
                query.encode(w, limits)?;
            }
        }
        Ok(())
    }

    /// Encodes only the request parameter payload (excluding RV header and class map).
    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    /// Encodes a complete framed RV request envelope.
    pub fn encode_request(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::request_with(
            PROTOCOL_NAME,
            call_id,
            self.method(),
            self.expected_class_versions(),
            max_message,
            |w| self.write_body(w, limits),
        )
    }
}

/// All 17 compiled `UserStorageProtocol` success responses (`0x72d85c`).
///
/// None of these responses carries a leading `qResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserStorageResponse {
    SearchContentsV1(Vec<UserContent>),
    SearchContentsWithTotalV1 {
        contents: Vec<UserContent>,
        total: u32,
    },
    DeleteContentV1,
    SaveMetaDataV1(UserContentKey),
    SaveContentAndGetUploadInfoV1 {
        uploads: Vec<ContentUploadResponse>,
        transaction_id: u64,
    },
    UploadEndV1(UserContentKey),
    GetContentUrlV1(Vec<Option<Vec<u8>>>),
    IsLikedV1(bool),
    GetFavouritesV1(Vec<UserContent>),
    MakeFavouriteV1,
    RemoveFromFavouritesV1,
    ReportInappropriateV1,
    IncrementPlayCountV1,
    UpdateCustomStatV1,
    GetOwnContentsV1(Vec<UserContent>),
    SearchContentsByPlayersV1(Vec<UserContent>),
    SearchContentsByPlayersWithTotalV1 {
        contents: Vec<UserContent>,
        total: u32,
    },
}

impl UserStorageResponse {
    /// Returns the base request wire method name (without trailing `'*'`).
    pub const fn method(&self) -> &'static [u8] {
        match self {
            Self::SearchContentsV1(_) => METHOD_SEARCH_CONTENTS_V1,
            Self::SearchContentsWithTotalV1 { .. } => METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1,
            Self::DeleteContentV1 => METHOD_DELETE_CONTENT_V1,
            Self::SaveMetaDataV1(_) => METHOD_SAVE_META_DATA_V1,
            Self::SaveContentAndGetUploadInfoV1 { .. } => {
                METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1
            }
            Self::UploadEndV1(_) => METHOD_UPLOAD_END_V1,
            Self::GetContentUrlV1(_) => METHOD_GET_CONTENT_URL_V1,
            Self::IsLikedV1(_) => METHOD_IS_LIKED_V1,
            Self::GetFavouritesV1(_) => METHOD_GET_FAVOURITES_V1,
            Self::MakeFavouriteV1 => METHOD_MAKE_FAVOURITE_V1,
            Self::RemoveFromFavouritesV1 => METHOD_REMOVE_FROM_FAVOURITES_V1,
            Self::ReportInappropriateV1 => METHOD_REPORT_INAPPROPRIATE_V1,
            Self::IncrementPlayCountV1 => METHOD_INCREMENT_PLAY_COUNT_V1,
            Self::UpdateCustomStatV1 => METHOD_UPDATE_CUSTOM_STAT_V1,
            Self::GetOwnContentsV1(_) => METHOD_GET_OWN_CONTENTS_V1,
            Self::SearchContentsByPlayersV1(_) => METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1,
            Self::SearchContentsByPlayersWithTotalV1 { .. } => {
                METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1
            }
        }
    }

    /// Decodes a `UserStorageProtocol` success body given the base request method name
    /// (without trailing `'*'`, as returned by `rv::Message::Success`).
    pub fn decode_body(method: &[u8], body: &[u8], limits: DdlLimits) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let decode_contents = |r: &mut Reader<'_>| {
            r.vec_u32(limits.max_list_items, |r| UserContent::decode(r, limits))
        };
        let decoded = match method {
            METHOD_SEARCH_CONTENTS_V1 => Self::SearchContentsV1(decode_contents(&mut r)?),
            METHOD_SEARCH_CONTENTS_WITH_TOTAL_V1 => Self::SearchContentsWithTotalV1 {
                contents: decode_contents(&mut r)?,
                total: r.u32()?,
            },
            METHOD_DELETE_CONTENT_V1 => Self::DeleteContentV1,
            METHOD_SAVE_META_DATA_V1 => Self::SaveMetaDataV1(UserContentKey::decode(&mut r)?),
            METHOD_SAVE_CONTENT_AND_GET_UPLOAD_INFO_V1 => Self::SaveContentAndGetUploadInfoV1 {
                uploads: r.vec_u32(limits.max_list_items, |r| {
                    ContentUploadResponse::decode(r, limits)
                })?,
                transaction_id: r.u64()?,
            },
            METHOD_UPLOAD_END_V1 => Self::UploadEndV1(UserContentKey::decode(&mut r)?),
            METHOD_GET_CONTENT_URL_V1 => {
                Self::GetContentUrlV1(r.vec_u32(limits.max_list_items, |r| {
                    r.ddl_string_owned(limits.max_string_wire_len)
                })?)
            }
            METHOD_IS_LIKED_V1 => Self::IsLikedV1(r.bool()?),
            METHOD_GET_FAVOURITES_V1 => Self::GetFavouritesV1(decode_contents(&mut r)?),
            METHOD_MAKE_FAVOURITE_V1 => Self::MakeFavouriteV1,
            METHOD_REMOVE_FROM_FAVOURITES_V1 => Self::RemoveFromFavouritesV1,
            METHOD_REPORT_INAPPROPRIATE_V1 => Self::ReportInappropriateV1,
            METHOD_INCREMENT_PLAY_COUNT_V1 => Self::IncrementPlayCountV1,
            METHOD_UPDATE_CUSTOM_STAT_V1 => Self::UpdateCustomStatV1,
            METHOD_GET_OWN_CONTENTS_V1 => Self::GetOwnContentsV1(decode_contents(&mut r)?),
            METHOD_SEARCH_CONTENTS_BY_PLAYERS_V1 => {
                Self::SearchContentsByPlayersV1(decode_contents(&mut r)?)
            }
            METHOD_SEARCH_CONTENTS_BY_PLAYERS_WITH_TOTAL_V1 => {
                Self::SearchContentsByPlayersWithTotalV1 {
                    contents: decode_contents(&mut r)?,
                    total: r.u32()?,
                }
            }
            _ => return Err(Error::Unsupported),
        };
        r.finish()?;
        Ok(decoded)
    }

    fn write_body(&self, w: &mut Writer, limits: DdlLimits) -> Result<(), Error> {
        let encode_contents = |w: &mut Writer, contents: &[UserContent]| {
            w.write_vec_u32(contents, limits.max_list_items, |w, item| {
                item.encode(w, limits)
            })
        };
        match self {
            Self::SearchContentsV1(contents)
            | Self::GetFavouritesV1(contents)
            | Self::GetOwnContentsV1(contents)
            | Self::SearchContentsByPlayersV1(contents) => encode_contents(w, contents)?,
            Self::SearchContentsWithTotalV1 { contents, total }
            | Self::SearchContentsByPlayersWithTotalV1 { contents, total } => {
                encode_contents(w, contents)?;
                w.u32(*total)?;
            }
            Self::DeleteContentV1
            | Self::MakeFavouriteV1
            | Self::RemoveFromFavouritesV1
            | Self::ReportInappropriateV1
            | Self::IncrementPlayCountV1
            | Self::UpdateCustomStatV1 => {}
            Self::SaveMetaDataV1(key) | Self::UploadEndV1(key) => key.encode(w)?,
            Self::SaveContentAndGetUploadInfoV1 {
                uploads,
                transaction_id,
            } => {
                w.write_vec_u32(uploads, limits.max_list_items, |w, u| u.encode(w, limits))?;
                w.u64(*transaction_id)?;
            }
            Self::GetContentUrlV1(urls) => {
                w.write_vec_u32(urls, limits.max_list_items, |w, u| {
                    w.ddl_string_opt(u.as_deref(), limits.max_string_wire_len)
                })?;
            }
            Self::IsLikedV1(v) => w.u8(u8::from(*v))?,
        }
        Ok(())
    }

    /// Encodes only the success response body.
    pub fn encode_body(&self, limits: DdlLimits, max_body: usize) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(max_body);
        self.write_body(&mut w, limits)?;
        Ok(w.into_vec())
    }

    /// Encodes a complete framed RV success response envelope (`"<Method>*"`).
    pub fn encode_success(
        &self,
        call_id: u32,
        limits: DdlLimits,
        max_message: usize,
    ) -> Result<Vec<u8>, Error> {
        rv::success_with(PROTOCOL_NAME, call_id, self.method(), max_message, |w| {
            self.write_body(w, limits)
        })
    }
}

#[cfg(test)]
mod tests;
