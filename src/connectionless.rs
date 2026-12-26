//! Legacy type-5 datagrams, separate from session admission and DATA streams.
//! Delivery is unauthenticated. The owner decides which services accept it and
//! supplies destination selection, rate limits and application-level validation.
use crate::{
    Error, Frame, Limits,
    prudp::{self, ChecksumSeed, Profile},
    transport,
};
use std::net::SocketAddr;

#[derive(Clone, Copy)]
pub struct Settings {
    pub profile: Profile,
    /// The recovered sender uses the same station/stream byte in both directions.
    pub station: u8,
    pub checksum_seed: ChecksumSeed,
    pub station_key: [u8; 5],
    pub limits: Limits,
    pub max_message: usize,
    pub max_batch: usize,
}
/// This value carries no authenticated account or admitted connection handle.
#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}
pub struct Channel {
    settings: Settings,
}
impl Channel {
    pub fn new(settings: Settings) -> Result<Self, Error> {
        if !matches!(settings.station >> 4, 2 | 3)
            || !settings.profile.matches_seed(settings.checksum_seed)
        {
            return Err(Error::Unsupported);
        }
        let min_datagram = 12 + settings.profile.checksum_len();
        if !(min_datagram..=65_507).contains(&settings.limits.max_datagram)
            || settings.limits.max_frames == 0
            || settings.limits.max_frames > 1024
            || settings.limits.max_payload > 65_535
            || settings.max_message == 0
            || settings.max_message > 16 * 1024 * 1024
            || settings.max_batch < settings.max_message
            || settings.max_batch > 32 * 1024 * 1024
        {
            return Err(Error::Limit);
        }
        Ok(Self { settings })
    }
    /// One datagram, with no fragmentation, ACK, retransmission or sequence allocation.
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() > self.settings.max_message {
            return Err(Error::Limit);
        }
        prudp::encode_station_frame(
            &Frame {
                source: self.settings.station,
                destination: self.settings.station,
                kind: 5,
                flags: 0x40,
                session: 0,
                field_14: 0,
                sequence: 0,
                connection_signature: None,
                fragment: None,
                payload,
            },
            &self.settings.station_key,
            self.settings.limits,
            self.settings.checksum_seed,
        )
    }
    /// Validate the whole batch before returning any message. Duplicates are
    /// delivered again: this channel has no session sequence or replay identity.
    pub fn receive(&self, remote: SocketAddr, bytes: &[u8]) -> Result<Vec<Message>, Error> {
        let frames = prudp::decode_datagram_for_station(
            bytes,
            self.settings.limits,
            self.settings.station,
            self.settings.checksum_seed,
        )?;
        for frame in &frames {
            if frame.kind != 5 || !matches!(frame.flags, 0 | 0x40) {
                return Err(Error::Unsupported);
            }
            if frame.source != self.settings.station
                || frame.destination != self.settings.station
                || frame.session != 0
                || frame.field_14 != 0
                || frame.sequence != 0
            {
                return Err(Error::State);
            }
        }
        let mut messages = Vec::with_capacity(frames.len());
        let mut remaining = self.settings.max_batch;
        for frame in &frames {
            let payload = transport::decode_station_payload(
                frame,
                &self.settings.station_key,
                self.settings.max_message.min(remaining),
            )?;
            remaining = remaining.checked_sub(payload.len()).ok_or(Error::Limit)?;
            messages.push(Message { remote, payload });
        }
        Ok(messages)
    }
}

#[cfg(test)]
mod tests;
