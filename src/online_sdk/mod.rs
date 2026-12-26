//! Ubisoft `OnlineSDK 1.4.x` / classic Quazal Rendez-Vous branch.
//!
//! Verified against Rayman Legends PS3 (`NPUB31218`, `OnlineSDK_1.4.12.78954`)
//! and Vita (`PCSE00277`):
//! - PRUDPv0 with 1-byte folded checksum (`Profile::LegacyChecksum1Rc4`)
//! - 1-byte access-key checksum seed (`sum(access_key) mod 256`)
//! - Numeric Quazal RMC envelopes (compact `u8`/`u16` protocol ID, `u32` method ID)
//! - Inbound and outgoing call ledgers keyed by `(u16 protocol, u32 call_id)`
pub mod calls;
pub mod rmc;

use crate::prudp::{ChecksumSeed, Profile};

/// PRUDPv0 wire profile used by the `OnlineSDK 1.4.x` branch.
pub const PROFILE: Profile = Profile::LegacyChecksum1Rc4;

/// Derives the 1-byte `OnlineSDK` checksum seed from a title's access key.
pub fn checksum_seed(access_key: &[u8]) -> ChecksumSeed {
    ChecksumSeed::from_online_sdk_access_key(access_key)
}
