//! Pure, stateless first-flight wire protocol inspection for Ubisoft RDV stacks.
//!
//! This module classifies unauthenticated initial packets (`SYN` datagrams and
//! decrypted/decompressed first RPC envelopes) without mutating connection state
//! or relaxing admission rules. Production listeners should still pin their
//! expected `Profile` explicitly, using these helpers for fail-closed mismatch
//! diagnostics, offline capture inspection, or explicitly allowlisted routing.
use crate::{
    Error, Limits, Reader, hermes_rv, online_sdk,
    prudp::{ChecksumSeed, Profile, decode_single_frame_for_station},
};

/// Structural classification of a first-flight PRUDPv0 `SYN` datagram before
/// checksum verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynProfileHint {
    pub profile: Profile,
    pub has_size: bool,
    pub source: u8,
    pub destination: u8,
    pub payload_len: usize,
}

/// Allowlisted `(profile, seed, station)` candidate for `match_syn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynCandidate {
    pub profile: Profile,
    pub seed: ChecksumSeed,
    /// Optional exact server destination station byte (e.g. `0x31`).
    pub local_station: Option<u8>,
    /// Optional required client stream type high nibble (`0..=8`, e.g. `3`).
    pub remote_stream: Option<u8>,
}

/// Unique candidate match returned by `match_syn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynMatch {
    /// Index into the caller-supplied `candidates` slice.
    pub index: usize,
    pub profile: Profile,
    pub source: u8,
    pub destination: u8,
    pub has_size: bool,
}

/// First-flight inner RPC framing variant after outer 4-byte LE length framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcWireKind {
    /// Ubisoft `OnlineSDK 1.4.x` / Quazal numeric RMC (compact protocol ID + u32 method ID).
    OnlineSdkNumericRmc,
    /// Ubisoft `Hermes / RendezVousClientSDK` string-dispatched RV (`protocol` + `method` DDL strings).
    HermesStringRv,
}

/// Inspects a first-flight PRUDPv0 `SYN` packet by header shape and length alone.
///
/// For standard empty-payload client SYNs:
/// - `15` bytes (`flags = 0x20`) or `17` bytes (`flags = 0x60`) => `Profile::LegacyChecksum1Rc4`
/// - `18` bytes (`flags = 0x20`) or `20` bytes (`flags = 0x60`) => `Profile::Checksum4Rc4`
///
/// Rejects PRUDPv1 magic (`0xEA 0xD0`), non-SYN frames, non-zero SYN handshake
/// fields, and ambiguous/truncated lengths.
pub fn inspect_syn_shape(datagram: &[u8]) -> Result<SynProfileHint, Error> {
    if datagram.len() < 15 {
        return Err(Error::Truncated);
    }
    if datagram.starts_with(&[0xea, 0xd0]) {
        return Err(Error::Unsupported);
    }
    let mut r = Reader::new(datagram);
    let source = r.u8()?;
    let destination = r.u8()?;
    if source >> 4 >= 9 || destination >> 4 >= 9 {
        return Err(Error::Unsupported);
    }
    let tag = r.u8()?;
    let kind = tag & 7;
    let flags = tag & !7;
    if kind != 0 || !matches!(flags, 0x20 | 0x60) {
        return Err(Error::Unsupported);
    }
    let session = r.u8()?;
    let field_14 = r.u32()?;
    let sequence = r.u16()?;
    let connection_signature = r.u32()?;
    if session != 0 || field_14 != 0 || sequence != 0 || connection_signature != 0 {
        return Err(Error::Noncanonical);
    }
    let has_size = flags & 0x40 != 0;
    let (payload_len, trailer) = if has_size {
        let len = usize::from(r.u16()?);
        let remaining = r.remaining();
        let trailer = remaining.checked_sub(len).ok_or(Error::Truncated)?;
        (len, trailer)
    } else {
        // Without FLAG_HAS_SIZE, only empty-payload SYNs have unambiguous
        // length (14 header + 1 checksum = 15, or 14 header + 4 checksum = 18).
        (0, r.remaining())
    };
    let profile = match trailer {
        1 => Profile::LegacyChecksum1Rc4,
        4 => Profile::Checksum4Rc4,
        0 => return Err(Error::Truncated),
        _ => return Err(Error::Unsupported),
    };
    Ok(SynProfileHint {
        profile,
        has_size,
        source,
        destination,
        payload_len,
    })
}

/// Validates a first-flight `SYN` datagram against an explicit allowlist of
/// `(profile, seed, station)` candidates.
///
/// Fails closed with `Error::State` if more than one candidate matches (for
/// example, a 1-byte checksum collision across two configured seeds), and with
/// `Error::Unsupported` or `Error::Checksum` if none match.
pub fn match_syn(
    datagram: &[u8],
    limits: Limits,
    candidates: &[SynCandidate],
) -> Result<SynMatch, Error> {
    if candidates.is_empty()
        || candidates
            .iter()
            .any(|c| !c.profile.matches_seed(c.seed) || c.remote_stream.is_some_and(|s| s >= 9))
    {
        return Err(Error::Unsupported);
    }
    let Some(&source) = datagram.first() else {
        return Err(Error::Truncated);
    };
    let stream = source >> 4;
    if stream >= 9 {
        return Err(Error::Unsupported);
    }
    let mut matched: Option<SynMatch> = None;
    let mut saw_checksum_mismatch = false;
    let syn_limits = Limits {
        max_frames: 1,
        ..limits
    };
    for (index, candidate) in candidates.iter().enumerate() {
        if candidate
            .remote_stream
            .is_some_and(|expected| expected != stream)
        {
            continue;
        }
        let frame =
            match decode_single_frame_for_station(datagram, syn_limits, source, candidate.seed) {
                Ok(frame) => frame,
                Err(Error::Checksum) => {
                    saw_checksum_mismatch = true;
                    continue;
                }
                Err(_) => continue,
            };
        if !frame.is_canonical_syn()
            || candidate
                .local_station
                .is_some_and(|expected| frame.destination != expected)
        {
            continue;
        }
        if matched
            .replace(SynMatch {
                index,
                profile: candidate.profile,
                source: frame.source,
                destination: frame.destination,
                has_size: frame.flags & 0x40 != 0,
            })
            .is_some()
        {
            return Err(Error::State);
        }
    }
    matched.ok_or(if saw_checksum_mismatch {
        Error::Checksum
    } else {
        Error::Unsupported
    })
}

fn is_printable_ascii_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_graphic)
}

fn is_strict_hermes_rv(first_frame: &[u8], max_message: usize) -> bool {
    let Ok(message) = hermes_rv::rv::decode_one_meta(first_frame, max_message) else {
        return false;
    };
    match message {
        hermes_rv::rv::MessageMeta::Request {
            protocol,
            method,
            all_class_names_ascii_graphic,
            ..
        } => {
            is_printable_ascii_ident(protocol)
                && is_printable_ascii_ident(method)
                && all_class_names_ascii_graphic
        }
        hermes_rv::rv::MessageMeta::Success {
            protocol, method, ..
        } => is_printable_ascii_ident(protocol) && is_printable_ascii_ident(method),
        hermes_rv::rv::MessageMeta::Failure { protocol, .. } => is_printable_ascii_ident(protocol),
    }
}

/// Classifies the first decrypted/decompressed RPC envelope (`[u32 LE len][body]`)
/// as either Ubisoft `OnlineSDK` numeric RMC or `Hermes / RendezVousClientSDK`
/// string-dispatched RV.
///
/// Fails closed with `Error::Noncanonical` if a synthetic payload parses cleanly
/// under both grammars.
pub fn inspect_rpc_envelope(bytes: &[u8], max_message: usize) -> Result<RpcWireKind, Error> {
    let mut r = Reader::new(bytes);
    let len = usize::try_from(r.u32()?).map_err(|_| Error::Limit)?;
    if len == 0 {
        return Err(Error::Truncated);
    }
    if len > max_message {
        return Err(Error::Limit);
    }
    let _body = r.take(len)?;
    let first_frame = &bytes[..4 + len];
    let is_hermes = is_strict_hermes_rv(first_frame, max_message);
    let is_rmc = online_sdk::rmc::decode_one(first_frame, max_message).is_ok();
    match (is_rmc, is_hermes) {
        (true, false) => Ok(RpcWireKind::OnlineSdkNumericRmc),
        (false, true) => Ok(RpcWireKind::HermesStringRv),
        (true, true) => Err(Error::Noncanonical),
        (false, false) => Err(Error::Unsupported),
    }
}
