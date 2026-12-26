//! Reliable DATA/DISCONNECT output for an already established, externally bound endpoint.
//! No SYN/CONNECT negotiation or application acceptance is implied by an ACK.
use crate::{
    Error, Frame, Limits,
    prudp::{self, ChecksumSeed},
};
use std::collections::VecDeque;
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug)]
pub struct Direction {
    pub source: u8,
    pub destination: u8,
    pub session: u8,
    pub field_14: u32,
    pub checksum_seed: ChecksumSeed,
}
impl Direction {
    /// The caller checks the UDP remote address and the frame checksum first.
    pub fn matches(&self, frame: &Frame<'_>) -> bool {
        frame.source == self.source
            && frame.destination == self.destination
            && frame.session == self.session
            && frame.field_14 == self.field_14
    }

    pub(crate) fn encode_frame(
        &self,
        kind: u8,
        flags: u8,
        sequence: u16,
        fragment: Option<u8>,
        payload: &[u8],
        limits: Limits,
    ) -> Result<Vec<u8>, Error> {
        prudp::encode_frame(
            &Frame {
                source: self.source,
                destination: self.destination,
                kind,
                flags,
                session: self.session,
                field_14: self.field_14,
                sequence,
                connection_signature: None,
                fragment,
                payload,
            },
            limits,
            self.checksum_seed,
        )
    }
}

/// Compact internal representation of a validated [`Binding`] (24 B vs 32 B).
#[derive(Clone, Copy)]
pub(crate) struct CompactBinding {
    seeds: prudp::ChecksumSeeds,
    outgoing_field_14: u32,
    incoming_field_14: u32,
    local_station: u8,
    remote_station: u8,
    outgoing_session: u8,
    incoming_session: u8,
}

impl CompactBinding {
    fn from_validated(binding: Binding) -> Result<Self, Error> {
        let seeds = prudp::ChecksumSeeds::from_pair(
            binding.outgoing.checksum_seed.profile(),
            binding.outgoing.checksum_seed,
            binding.incoming.checksum_seed,
        )
        .ok_or(Error::Unsupported)?;
        Ok(Self {
            seeds,
            outgoing_field_14: binding.outgoing.field_14,
            incoming_field_14: binding.incoming.field_14,
            local_station: binding.outgoing.source,
            remote_station: binding.outgoing.destination,
            outgoing_session: binding.outgoing.session,
            incoming_session: binding.incoming.session,
        })
    }

    pub(crate) fn incoming(&self) -> Direction {
        Direction {
            source: self.remote_station,
            destination: self.local_station,
            session: self.incoming_session,
            field_14: self.incoming_field_14,
            checksum_seed: self.seeds.remote(),
        }
    }

    pub(crate) fn outgoing(&self) -> Direction {
        Direction {
            source: self.local_station,
            destination: self.remote_station,
            session: self.outgoing_session,
            field_14: self.outgoing_field_14,
            checksum_seed: self.seeds.local(),
        }
    }

    pub(crate) fn data_ack(&self, frame: &Frame<'_>, limits: Limits) -> Result<Vec<u8>, Error> {
        Binding {
            outgoing: self.outgoing(),
            incoming: self.incoming(),
        }
        .data_ack(frame, limits)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Binding {
    pub outgoing: Direction,
    pub incoming: Direction,
}
impl Binding {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if !matches!(self.outgoing.source >> 4, 2 | 3)
            || !matches!(self.incoming.source >> 4, 2 | 3)
            || self.outgoing.source != self.incoming.destination
            || self.outgoing.destination != self.incoming.source
            || self.outgoing.checksum_seed.profile() != self.incoming.checksum_seed.profile()
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    /// Call only after the receiver has admitted this DATA frame, including a
    /// duplicate. 0x966c4c copies sequence/fragment; 0x963d50 supplies outgoing
    /// endpoint fields. Empty ACK payloads need no station transform.
    pub fn data_ack(&self, frame: &Frame<'_>, limits: Limits) -> Result<Vec<u8>, Error> {
        self.validate()?;
        if !self.incoming.matches(frame)
            || frame.kind != 2
            || frame.flags & 0x28 != 0x20
            || frame.fragment.is_none()
            || frame.connection_signature.is_some()
        {
            return Err(Error::State);
        }
        self.outgoing
            .encode_frame(2, 0x48, frame.sequence, frame.fragment, &[], limits)
    }
}

/// Optional server retry policy. Samples come only from matched PING ACKs.
/// Bounds and linear backoff are explicit policy, not publisher defaults.
#[derive(Clone, Copy, Debug)]
pub struct Adaptive {
    pub min_ms: u64,
    pub max_ms: u64,
}
impl Adaptive {
    fn estimate(self, sample: crate::heartbeat::RoundTrip) -> u64 {
        sample
            .smoothed_ms
            .saturating_add(sample.variation_ms.saturating_mul(4).max(1))
            .clamp(self.min_ms, self.max_ms)
    }
    fn delay(self, base: u64, attempts: u16) -> u64 {
        base.saturating_mul(u64::from(attempts)).min(self.max_ms)
    }
}

/// Explicit server resource/retry policy, not recovered client timing defaults.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub window: usize,
    pub max_buffered: usize,
    pub max_message: usize,
    pub fragment_payload: usize,
    /// Initial interval, also the fixed interval when adaptive is None.
    pub retry_ms: u64,
    pub adaptive: Option<Adaptive>,
    /// Includes the initial transmission handed to the I/O owner.
    pub max_attempts: u16,
    /// Absolute age from enqueue, never refreshed by progress or retries.
    pub lifetime_ms: u64,
}
struct Pending {
    wire: Box<[u8]>,
    created: u64,
    next_retry_at: u64,
    sequence: u16,
    attempts: u16,
    fragment: Option<u8>,
    retry_overflow: bool,
}

impl Pending {
    fn is_due(&self, now_ms: u64) -> bool {
        self.attempts == 0 || (!self.retry_overflow && now_ms >= self.next_retry_at)
    }

    fn kind(&self) -> u8 {
        if self.fragment.is_some() { 2 } else { 3 }
    }
}

pub struct Sender {
    binding: CompactBinding,
    adaptive: Option<(NonZeroU64, u64)>,
    retry_ms: u64,
    lifetime_ms: u64,
    last_now: u64,
    pending: VecDeque<Pending>,
    max_buffered: u32,
    max_message: u32,
    max_datagram: u32,
    buffered: u32,
    allocated: u32,
    window: u16,
    fragment_payload: u16,
    max_payload: u16,
    max_attempts: u16,
    next_sequence: u16,
    key: [u8; 5],
    closed: bool,
}
impl Sender {
    pub(crate) fn validate_config(
        binding: Binding,
        policy: Policy,
        limits: Limits,
    ) -> Result<(), Error> {
        binding.validate()?;
        if policy.window == 0
            || policy.window > 32767
            || policy.max_buffered == 0
            || policy.max_buffered > 32 * 1024 * 1024
            || policy.max_message == 0
            || policy.max_message > 16 * 1024 * 1024
            || policy.fragment_payload == 0
            || policy.fragment_payload > 65534
            || policy.fragment_payload + 1 > limits.max_payload
            || policy.fragment_payload + 14 + binding.outgoing.checksum_seed.wire_len()
                > limits.max_datagram
            || policy.retry_ms == 0
            || policy.max_attempts == 0
            || policy.lifetime_ms < policy.retry_ms
            || policy.adaptive.is_some_and(|a| {
                a.min_ms == 0
                    || a.max_ms < a.min_ms
                    || a.max_ms > policy.lifetime_ms
                    || policy.retry_ms < a.min_ms
                    || policy.retry_ms > a.max_ms
            })
        {
            return Err(Error::Limit);
        }
        Ok(())
    }

    pub(crate) fn binding(&self) -> &CompactBinding {
        &self.binding
    }

    pub(crate) fn station_key(&self) -> &[u8; 5] {
        &self.key
    }

    pub(crate) fn limits(&self, max_frames: usize) -> Limits {
        Limits {
            max_datagram: self.max_datagram as usize,
            max_frames,
            max_payload: usize::from(self.max_payload),
        }
    }

    fn encode_station_frame(
        &self,
        kind: u8,
        flags: u8,
        sequence: u16,
        fragment: Option<u8>,
        plain: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let out = self.binding.outgoing();
        prudp::encode_station_frame(
            &Frame {
                source: out.source,
                destination: out.destination,
                kind,
                flags,
                session: out.session,
                field_14: out.field_14,
                sequence,
                connection_signature: None,
                fragment,
                payload: plain,
            },
            &self.key,
            self.limits(1),
            out.checksum_seed,
        )
    }

    fn adaptive(&self) -> Option<Adaptive> {
        self.adaptive.map(|(min, max_ms)| Adaptive {
            min_ms: min.get(),
            max_ms,
        })
    }

    /// Includes DATA fragments and DISCONNECT. Retries do not consume IDs.
    /// Owners must reserve one position for graceful disconnect if desired.
    pub fn remaining_sequences(&self) -> u32 {
        if self.closed {
            0
        } else {
            65_536 - self.allocated
        }
    }
    pub fn new(
        binding: Binding,
        first_sequence: u16,
        policy: Policy,
        limits: Limits,
        key: [u8; 5],
        now_ms: u64,
    ) -> Result<Self, Error> {
        Self::validate_config(binding, policy, limits)?;
        let compact = CompactBinding::from_validated(binding)?;
        let adaptive = policy
            .adaptive
            .map(|a| Ok((NonZeroU64::new(a.min_ms).ok_or(Error::Limit)?, a.max_ms)))
            .transpose()?;
        Ok(Self {
            binding: compact,
            adaptive,
            retry_ms: policy.retry_ms,
            lifetime_ms: policy.lifetime_ms,
            last_now: now_ms,
            pending: VecDeque::new(),
            max_buffered: policy.max_buffered as u32,
            max_message: policy.max_message as u32,
            max_datagram: limits.max_datagram.min(u32::MAX as usize) as u32,
            buffered: 0,
            allocated: 0,
            window: policy.window as u16,
            fragment_payload: policy.fragment_payload as u16,
            max_payload: limits.max_payload.min(usize::from(u16::MAX)) as u16,
            max_attempts: policy.max_attempts,
            next_sequence: first_sequence,
            key,
            closed: false,
        })
    }

    /// Changes future handoff intervals only; existing packet deadlines stay fixed.
    pub(crate) fn observe_round_trip(&mut self, sample: crate::heartbeat::RoundTrip) {
        if !self.closed
            && sample.samples != 0
            && let Some(adaptive) = self.adaptive()
        {
            self.retry_ms = adaptive.estimate(sample);
        }
    }
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
    pub fn buffered_bytes(&self) -> usize {
        self.buffered as usize
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn close(&mut self) {
        self.pending.clear();
        self.buffered = 0;
        self.closed = true;
    }
    fn advance(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.closed
            || now_ms < self.last_now
            || self
                .pending
                .iter()
                .any(|p| now_ms.saturating_sub(p.created) >= self.lifetime_ms)
        {
            self.close();
            return Err(Error::State);
        }
        self.last_now = now_ms;
        Ok(())
    }

    /// Input is the complete transport message, after any secure-stream layer.
    /// All fragments are prepared before mutation; budget failures enqueue none.
    pub fn enqueue(&mut self, message: &[u8], now_ms: u64) -> Result<(), Error> {
        self.advance(now_ms)?;
        if message.is_empty() || message.len() > self.max_message as usize {
            return Err(Error::Limit);
        }
        let frag_size = usize::from(self.fragment_payload);
        let count = message.len().div_ceil(frag_size);
        // Bound sequence distance from the oldest unacknowledged packet, not
        // merely pending count: selective ACKs must not let a gap escape window.
        let span = self.pending.front().map_or(0, |p| {
            usize::from(self.next_sequence.wrapping_sub(p.sequence))
        });
        if span + count > usize::from(self.window)
            || u64::from(self.allocated) + count as u64 > 65536
        {
            return Err(Error::Limit);
        }
        // One sequence-space traversal per endpoint lifetime prevents delayed
        // ACKs from retiring a new packet with a reused sequence number.
        let orig_len = self.pending.len();
        let mut total = self.buffered as usize;
        for (index, chunk) in message.chunks(frag_size).enumerate() {
            let fragment = if index + 1 == count {
                0
            } else {
                (index % 255 + 1) as u8
            };
            let sequence = self.next_sequence.wrapping_add(index as u16);
            let wire = match self.encode_station_frame(2, 0x70, sequence, Some(fragment), chunk) {
                Ok(w) => w,
                Err(e) => {
                    self.pending.truncate(orig_len);
                    return Err(e);
                }
            };
            let next_total = total.checked_add(wire.len()).ok_or(Error::Limit);
            let Ok(next_total) = next_total else {
                self.pending.truncate(orig_len);
                return Err(Error::Limit);
            };
            if next_total > self.max_buffered as usize {
                self.pending.truncate(orig_len);
                return Err(Error::Limit);
            }
            total = next_total;
            self.pending.push_back(Pending {
                wire: wire.into_boxed_slice(),
                created: now_ms,
                next_retry_at: 0,
                sequence,
                attempts: 0,
                fragment: Some(fragment),
                retry_overflow: false,
            });
        }
        self.next_sequence = self.next_sequence.wrapping_add(count as u16);
        self.allocated += count as u32;
        self.buffered = total as u32;
        Ok(())
    }

    /// Returns complete datagrams to send now. Handoff counts as an attempt;
    /// the I/O owner sends each once or closes on local I/O failure. Poll even
    /// without traffic. Retries reuse identical encoded bytes.
    pub fn poll(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, Error> {
        self.advance(now_ms)?;
        if self
            .pending
            .iter()
            .any(|p| p.is_due(now_ms) && p.attempts >= self.max_attempts)
        {
            self.close();
            return Err(Error::State);
        }
        let adaptive = self.adaptive();
        let retry_ms = self.retry_ms;
        Ok(self
            .pending
            .iter_mut()
            .filter(|p| p.is_due(now_ms))
            .map(|p| {
                p.attempts += 1;
                let delay = adaptive.map_or(retry_ms, |a| a.delay(retry_ms, p.attempts));
                match now_ms.checked_add(delay) {
                    Some(at) => {
                        p.next_retry_at = at;
                        p.retry_overflow = false;
                    }
                    None => {
                        p.next_retry_at = u64::MAX;
                        p.retry_overflow = true;
                    }
                }
                p.wire.to_vec()
            })
            .collect())
    }

    /// Reliable DISCONNECT shares the DATA sequence space (0x9640f4/0x963d50).
    /// Drain DATA first. The endpoint owner must prohibit subsequent enqueue.
    pub fn disconnect(&mut self, reason: Option<u8>, now_ms: u64) -> Result<(), Error> {
        self.advance(now_ms)?;
        if !self.pending.is_empty() || self.allocated == 65536 {
            return Err(Error::State);
        }
        let wire =
            self.encode_station_frame(3, 0x70, self.next_sequence, None, reason.as_slice())?;
        if wire.len() > self.max_buffered as usize {
            return Err(Error::Limit);
        }
        self.buffered = wire.len() as u32;
        self.pending.push_back(Pending {
            wire: wire.into_boxed_slice(),
            created: now_ms,
            next_retry_at: 0,
            sequence: self.next_sequence,
            attempts: 0,
            fragment: None,
            retry_overflow: false,
        });
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.allocated += 1;
        Ok(())
    }

    /// Only checksum-checked frames from the bound UDP peer may reach here.
    /// Removal is per sequence (0x9654c0), never cumulative or a business commit.
    /// Matching the fragment and rejecting payload/other flags are server policy.
    pub fn acknowledge(&mut self, frame: &Frame<'_>, now_ms: u64) -> Result<bool, Error> {
        self.advance(now_ms)?;
        if !self.binding.incoming().matches(frame)
            || !matches!(frame.kind, 2 | 3)
            || !matches!(frame.flags, 8 | 0x48)
            || !frame.payload.is_empty()
            || frame.connection_signature.is_some()
            || (frame.kind == 2) != frame.fragment.is_some()
        {
            return Err(Error::State);
        }
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.sequence == frame.sequence)
        else {
            return Ok(false);
        };
        let pending = &self.pending[index];
        if pending.attempts == 0
            || pending.kind() != frame.kind
            || pending.fragment != frame.fragment
        {
            return Err(Error::State);
        }
        self.buffered -= pending.wire.len() as u32;
        self.pending.remove(index);
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
