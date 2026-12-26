//! Ubisoft `Hermes / RendezVousClientSDK` branch (4-byte PRUDPv0 checksum +
//! string-dispatched RV).
//!
//! Verified statically against Just Dance 2014 PS3 (`NPUB31323`, patch `01.01`,
//! `Customized/Hermes-JD/Middleware/RendezVousClientSDK`):
//! - PRUDPv0 with 4-byte LE checksum (`Profile::Checksum4Rc4`)
//! - 4-byte access-key checksum seed (`checksum4(access_key, 0)` at `0x759b54`)
//! - Main RDV stream `3` (`0x748dcc`), client defaults `keepalive = 10s`,
//!   `timeout = 60s` (`0x73c730..0x73c76c`), RC4-5 + Zlib station payload
//! - String-dispatched RV envelopes with per-request DDL class/version map
//!   (`0x78d990`/`0x78dacc`) and `"*"`-suffixed success method names (`0x73f28c`)
//! - Core Hermes-JD DDL primitives (`ddl`: swapped-`Data4` `Guid`, `QResult`,
//!   `Variant`, `ClientVersionInfo`, `RvConnectionData`, `Property`),
//!   `SimpleAuthenticationProtocol` (`simple_auth`: `LoginWithToken_V2`,
//!   `Register_V1`), `GameSessionProtocol` (`game_session`: `GameSessionKey`,
//!   `RegisterURLs_V1`, `SearchSessionsWithParticipants_V1`),
//!   `NotificationProtocol` (`notification`: `ProcessNotificationEvent_V1` +
//!   strict `cJSON`-compatible `NotificationJson`), and `UserStorageProtocol`
//!   (`user_storage`: all 17 compiled UGC request/response codecs)
//! - Inbound and outgoing call ledgers keyed by `(protocol_name, call_id)`
pub mod calls;
pub mod ddl;
pub mod game_session;
pub mod notification;
pub mod rv;
pub mod simple_auth;
pub mod user_storage;

use crate::{
    Error,
    prudp::{ChecksumSeed, Profile},
};

/// PRUDPv0 wire profile used by the `Hermes / RendezVousClientSDK` branch.
pub const PROFILE: Profile = Profile::Checksum4Rc4;

/// Main PRUDPv0 stream type used by `JobBackEndServicesLogin` (`0x748dcc`/`0x7475fc`).
pub const STREAM_MAIN: u8 = 3;

/// Client-side stream-3 keepalive override (`0x2710` ms at `0x73c730..0x73c76c`).
pub const CLIENT_KEEPALIVE_MS: u64 = 10_000;

/// Client-side stream-3 timeout override (`0xea60` ms at `0x73c730..0x73c76c`).
pub const CLIENT_TIMEOUT_MS: u64 = 60_000;

/// Method-name suffix appended to Hermes-JD RV success responses (`0x00be71d8`).
pub const RESPONSE_METHOD_SUFFIX: u8 = b'*';

/// Derives the 4-byte `OnlineCore` checksum seed from a title's access key.
pub fn checksum_seed(access_key: &[u8]) -> ChecksumSeed {
    ChecksumSeed::from_online_core_access_key(access_key)
}

/// Derives the 4-byte `OnlineCore` checksum seed with the optional `"%s%d"`
/// suffix branch (`0x759b54`).
pub fn checksum_seed_with_suffix(access_key: &[u8], suffix: i32) -> Result<ChecksumSeed, Error> {
    ChecksumSeed::from_online_core_access_key_with_suffix(access_key, suffix)
}
