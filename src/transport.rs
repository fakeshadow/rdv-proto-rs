//! Bounded delivery after a transport session has been established.
//! PRUDP reliability is distinct from application authentication and acceptance.
use crate::{Error, Frame, checksum, crypto};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub struct Budgets {
    pub window: u16,
    pub max_message: usize,
    pub max_buffered: usize,
    pub max_fragments: usize,
    pub assembly_timeout_ms: u64,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            window: 64,
            max_message: 1_048_576,
            max_buffered: 2_097_152,
            max_fragments: 1024,
            assembly_timeout_ms: 10_000,
        }
    }
}

struct Piece {
    payload: Box<[u8]>,
    arrived: u64,
    fragment: u8,
}

enum Payload<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl<'a> Payload<'a> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(v) => v,
        }
    }

    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Borrowed(s) => s.to_vec(),
            Self::Owned(v) => v,
        }
    }

    fn into_boxed_slice(self) -> Box<[u8]> {
        match self {
            Self::Borrowed(s) => Box::from(s),
            Self::Owned(v) => v.into_boxed_slice(),
        }
    }
}

pub struct Receiver {
    queued: BTreeMap<u16, Piece>,
    message: Vec<u8>,
    assembly_timeout_ms: u64,
    assembly_started: u64,
    last_now: u64,
    max_message: u32,
    max_buffered: u32,
    max_fragments: u32,
    buffered: u32,
    fragments: u32,
    consumed: u32,
    window: u16,
    expected: u16,
    session: u8,
    next_fragment: u8,
    has_assembly_started: bool,
    failed: bool,
}

pub struct Delivery {
    pub acknowledge: bool,
    pub duplicate: bool,
    pub messages: Vec<Vec<u8>>,
}

impl Receiver {
    pub(crate) fn validate_budgets(budgets: Budgets) -> Result<(), Error> {
        if budgets.window == 0
            || budgets.window > 32767
            || budgets.max_message == 0
            || budgets.max_message > 16 * 1024 * 1024
            || budgets.max_buffered < budgets.max_message
            || budgets.max_buffered > 32 * 1024 * 1024
            || budgets.max_fragments == 0
            || budgets.assembly_timeout_ms == 0
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    pub(crate) fn max_message(&self) -> usize {
        self.max_message as usize
    }
    pub(crate) fn max_buffered(&self) -> usize {
        self.max_buffered as usize
    }
    /// Ordered sequence positions before the initial value would be reused.
    /// Includes positions already queued out of order; zero requires renewal.
    pub fn remaining_sequences(&self) -> u32 {
        if self.failed {
            0
        } else {
            65_536 - self.consumed
        }
    }
    pub fn is_closed(&self) -> bool {
        self.failed
    }
    pub fn buffered_bytes(&self) -> usize {
        self.buffered as usize
    }
    pub fn close(&mut self) {
        self.failed = true;
        self.queued.clear();
        self.message = Vec::new();
        self.buffered = 0;
        self.has_assembly_started = false;
        self.fragments = 0;
    }
    /// Drive even when the remote is silent. Deadlines never renew on retries.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.failed
            || now_ms < self.last_now
            || (self.has_assembly_started
                && now_ms.saturating_sub(self.assembly_started) >= self.assembly_timeout_ms)
        {
            self.close();
            return Err(Error::State);
        }
        self.last_now = now_ms;
        Ok(())
    }
    pub fn new(session: u8, first_sequence: u16, budgets: Budgets) -> Result<Self, Error> {
        Self::validate_budgets(budgets)?;
        Ok(Self {
            queued: BTreeMap::new(),
            message: Vec::new(),
            assembly_timeout_ms: budgets.assembly_timeout_ms,
            assembly_started: 0,
            last_now: 0,
            max_message: budgets.max_message as u32,
            max_buffered: budgets.max_buffered as u32,
            max_fragments: budgets.max_fragments.min(65_536) as u32,
            buffered: 0,
            fragments: 0,
            consumed: 0,
            window: budgets.window,
            expected: first_sequence,
            session,
            next_fragment: 1,
            has_assembly_started: false,
            failed: false,
        })
    }
    /// Payload must already have passed checksum, cipher and compression decoding.
    /// The caller sends an ACK only after this returns successfully. A transport
    /// ACK does not assert that an application request was committed.
    pub fn receive(
        &mut self,
        frame: &Frame<'_>,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Delivery, Error> {
        self.receive_payload(frame, Payload::Borrowed(payload), now_ms)
    }

    pub(crate) fn receive_owned(
        &mut self,
        frame: &Frame<'_>,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Result<Delivery, Error> {
        self.receive_payload(frame, Payload::Owned(payload), now_ms)
    }

    fn apply_ordered_piece(
        &mut self,
        fragment: u8,
        payload: Payload<'_>,
        arrived: u64,
        messages: &mut Vec<Vec<u8>>,
    ) -> Result<(), Error> {
        if fragment != 0 && fragment != self.next_fragment {
            self.close();
            return Err(Error::State);
        }
        self.fragments += 1;
        let payload_len = payload.as_slice().len();
        let length = self
            .message
            .len()
            .checked_add(payload_len)
            .ok_or(Error::Limit)?;
        if length > self.max_message as usize || self.fragments > self.max_fragments {
            self.close();
            return Err(Error::Limit);
        }
        self.expected = self.expected.wrapping_add(1);
        self.consumed += 1;
        if fragment == 0 {
            let completed = if self.message.is_empty() {
                payload.into_vec()
            } else {
                self.message.extend_from_slice(payload.as_slice());
                std::mem::take(&mut self.message)
            };
            self.buffered -= completed.len() as u32;
            messages.push(completed);
            self.next_fragment = 1;
            self.fragments = 0;
            self.has_assembly_started = false;
        } else {
            if self.message.is_empty() {
                self.message = payload.into_vec();
            } else {
                self.message.extend_from_slice(payload.as_slice());
            }
            self.assembly_started = if self.has_assembly_started {
                self.assembly_started.min(arrived)
            } else {
                arrived
            };
            self.has_assembly_started = true;
            self.next_fragment = self.next_fragment.wrapping_add(1).max(1);
        }
        Ok(())
    }

    fn receive_payload(
        &mut self,
        frame: &Frame<'_>,
        payload: Payload<'_>,
        now_ms: u64,
    ) -> Result<Delivery, Error> {
        self.poll(now_ms)?;
        if frame.kind != 2 || frame.flags & 8 != 0 || frame.session != self.session {
            return Err(Error::State);
        }
        let fragment = frame.fragment.ok_or(Error::State)?;
        let payload_len = payload.as_slice().len();
        if payload_len > self.max_message as usize {
            return Err(Error::Limit);
        }
        let acknowledge = frame.flags & 0x20 != 0;
        if frame.flags & 0x10 == 0 {
            if fragment != 0 {
                return Err(Error::State);
            }
            return Ok(Delivery {
                acknowledge,
                duplicate: false,
                messages: vec![payload.into_vec()],
            });
        }
        let distance = frame.sequence.wrapping_sub(self.expected);
        if distance >= 0x8000 {
            return Ok(Delivery {
                acknowledge,
                duplicate: true,
                messages: Vec::new(),
            });
        }
        if distance >= self.window {
            return Err(Error::Limit);
        }
        // Numeric wrap is allowed, but traversing the entire space would make
        // an old frame indistinguishable from a new one. Reject even an early
        // reordered frame beyond this incarnation's final sequence position.
        if self.consumed + u32::from(distance) >= 65_536 {
            self.close();
            return Err(Error::State);
        }
        if distance != 0 {
            if let Some(existing) = self.queued.get(&frame.sequence) {
                if existing.fragment != fragment || &*existing.payload != payload.as_slice() {
                    return Err(Error::State);
                }
                return Ok(Delivery {
                    acknowledge,
                    duplicate: true,
                    messages: Vec::new(),
                });
            }
            let buffered = (self.buffered as usize)
                .checked_add(payload_len)
                .ok_or(Error::Limit)?;
            if buffered > self.max_buffered as usize {
                return Err(Error::Limit);
            }
            if !self.has_assembly_started {
                self.assembly_started = now_ms;
                self.has_assembly_started = true;
            }
            self.queued.insert(
                frame.sequence,
                Piece {
                    payload: payload.into_boxed_slice(),
                    arrived: now_ms,
                    fragment,
                },
            );
            self.buffered = buffered as u32;
            return Ok(Delivery {
                acknowledge,
                duplicate: false,
                messages: Vec::new(),
            });
        }
        let buffered = (self.buffered as usize)
            .checked_add(payload_len)
            .ok_or(Error::Limit)?;
        if buffered > self.max_buffered as usize {
            return Err(Error::Limit);
        }
        if !self.has_assembly_started {
            self.assembly_started = now_ms;
            self.has_assembly_started = true;
        }
        self.buffered = buffered as u32;
        let mut messages = Vec::new();
        self.apply_ordered_piece(fragment, payload, now_ms, &mut messages)?;
        while let Some(piece) = self.queued.remove(&self.expected) {
            self.apply_ordered_piece(
                piece.fragment,
                Payload::Owned(piece.payload.into_vec()),
                piece.arrived,
                &mut messages,
            )?;
        }
        if !messages.is_empty() {
            // Completed messages no longer own a deadline. Keep the original
            // arrivals of the remaining partial message and reordered pieces.
            // Recompute once after draining, not once per completed message.
            let min_arrived = self
                .has_assembly_started
                .then_some(self.assembly_started)
                .into_iter()
                .chain(self.queued.values().map(|piece| piece.arrived))
                .min();
            match min_arrived {
                Some(started) => {
                    self.assembly_started = started;
                    self.has_assembly_started = true;
                }
                None => self.has_assembly_started = false,
            }
        }
        Ok(Delivery {
            acknowledge,
            duplicate: false,
            messages,
        })
    }
}

pub fn decode_station_payload(
    frame: &Frame<'_>,
    key: &[u8; 5],
    max_plain: usize,
) -> Result<Vec<u8>, Error> {
    if !matches!(frame.source >> 4, 2 | 3) {
        return Err(Error::Unsupported);
    }
    if frame.payload.is_empty() {
        return Ok(Vec::new());
    }
    let mut compressed = frame.payload.to_vec();
    crypto::crypt5(key, &mut compressed);
    crypto::decompress_owned(compressed, 65_535, max_plain)
}

pub fn encode_station_payload(
    payload: &[u8],
    key: &[u8; 5],
    max_wire: usize,
) -> Result<Vec<u8>, Error> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = crypto::uncompressed(payload, max_wire)?;
    crypto::crypt5(key, &mut out);
    Ok(out)
}

pub fn decode_secure_stream(bytes: &[u8], key: &[u8; 9], max: usize) -> Result<Vec<u8>, Error> {
    if bytes.is_empty() {
        return Err(Error::Truncated);
    }
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    let mut out = bytes.to_vec();
    crypto::crypt9(key, &mut out);
    let tag = out.pop().ok_or(Error::Truncated)?;
    if checksum(&out, 0) != tag {
        return Err(Error::Checksum);
    }
    Ok(out)
}

pub fn encode_secure_stream(bytes: &[u8], key: &[u8; 9], max: usize) -> Result<Vec<u8>, Error> {
    let total = bytes.len().checked_add(1).ok_or(Error::Limit)?;
    if total > max {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(bytes);
    out.push(checksum(bytes, 0));
    crypto::crypt9(key, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests;
