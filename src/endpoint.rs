//! Socket-free established endpoint for the recovered legacy wire profile.
//! The owner supplies admission, drives timers, and handles application messages.
//! Neither a checksum nor a transport ACK authenticates an application request.
use crate::{Error, Frame, Limits, heartbeat, prudp, reliable, transport};
use std::net::{SocketAddr, SocketAddrV4};

pub use crate::prudp::Profile;

/// Per-incarnation sequence capacity; it never resets on an ACK or heartbeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequenceBudget {
    /// Unallocated DATA/DISCONNECT positions, including a needed close position.
    pub outgoing: u32,
    /// Remaining ordered receive span, including positions already reordered.
    pub incoming: u32,
}

#[cfg(test)]
mod tests;
/// The observed library emits an empty body or one byte according to its mode.
/// The byte's application meaning belongs to the service adapter.
#[derive(Clone, Copy, Debug)]
pub enum DisconnectBody {
    Empty,
    OneByte,
}
impl DisconnectBody {
    const fn expected_len(self) -> usize {
        match self {
            Self::Empty => 0,
            Self::OneByte => 1,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub profile: Profile,
    pub limits: Limits,
    pub send: reliable::Policy,
    pub receive: transport::Budgets,
    pub station_key: [u8; 5],
    pub disconnect_body: DisconnectBody,
    /// Explicit server policies, not recovered client timing defaults.
    pub idle_timeout_ms: u64,
    /// Zero disables the absolute age limit; idle expiry still applies.
    pub lifetime_ms: u64,
    pub disconnect_linger_ms: u64,
    pub heartbeat: Option<heartbeat::Policy>,
}
#[derive(Default, Debug)]
pub struct Received {
    pub datagrams: Vec<Vec<u8>>,
    /// Reassembled bytes before any service-specific secure stream/RMC decoding.
    pub messages: Vec<Vec<u8>>,
    pub disconnected: bool,
    /// Only a currently pending, unexpired PING can produce a sample.
    pub round_trip_ms: Option<u64>,
}
enum State {
    Active,
    Closing,
    Linger {
        until: u64,
        sequence: u16,
        body: Option<u8>,
        ack_len: u8,
    },
    Closed,
}
pub struct Endpoint {
    sender: reliable::Sender,
    receiver: transport::Receiver,
    heartbeat: Option<heartbeat::State>,
    state: State,
    idle_timeout_ms: u64,
    lifetime_ms: u64,
    created: u64,
    last_now: u64,
    last_received: u64,
    remote: SocketAddrV4,
    disconnect_linger_ms: u16,
    max_frames: u8,
    disconnect_body: DisconnectBody,
}
impl Endpoint {
    pub(crate) fn validate_settings(
        remote: SocketAddr,
        binding: reliable::Binding,
        settings: Settings,
        now_ms: u64,
    ) -> Result<SocketAddrV4, Error> {
        binding.validate()?;
        if !settings
            .profile
            .matches_seed(binding.outgoing.checksum_seed)
            || !settings
                .profile
                .matches_seed(binding.incoming.checksum_seed)
        {
            return Err(Error::Unsupported);
        }
        let SocketAddr::V4(remote) = remote else {
            return Err(Error::Limit);
        };
        if remote.port() == 0
            || settings.idle_timeout_ms == 0
            || (settings.lifetime_ms != 0 && settings.lifetime_ms < settings.idle_timeout_ms)
            || settings.disconnect_linger_ms == 0
            || settings.disconnect_linger_ms > 60_000
            || settings.limits.max_datagram > 65_507
            || settings.limits.max_frames == 0
            || settings.limits.max_frames > 64
            || (settings.send.adaptive.is_some() && settings.heartbeat.is_none())
        {
            return Err(Error::Limit);
        }
        reliable::Sender::validate_config(binding, settings.send, settings.limits)?;
        transport::Receiver::validate_budgets(settings.receive)?;
        if let Some(policy) = settings.heartbeat {
            heartbeat::State::validate(policy, settings.idle_timeout_ms, now_ms)?;
            if settings.limits.max_datagram < 12 + settings.profile.checksum_len() {
                return Err(Error::Limit);
            }
        }
        Ok(remote)
    }

    pub(crate) fn limits(&self) -> Limits {
        self.sender.limits(usize::from(self.max_frames))
    }

    pub fn sequence_budget(&self) -> SequenceBudget {
        SequenceBudget {
            outgoing: self.sender.remaining_sequences(),
            incoming: self.receiver.remaining_sequences(),
        }
    }
    pub fn new(
        remote: SocketAddr,
        binding: reliable::Binding,
        first_incoming: u16,
        first_outgoing: u16,
        settings: Settings,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let remote = Self::validate_settings(remote, binding, settings, now_ms)?;
        let sender = reliable::Sender::new(
            binding,
            first_outgoing,
            settings.send,
            settings.limits,
            settings.station_key,
            now_ms,
        )?;
        let mut receiver =
            transport::Receiver::new(binding.incoming.session, first_incoming, settings.receive)?;
        receiver.poll(now_ms)?;
        let heartbeat = settings
            .heartbeat
            .map(|policy| heartbeat::State::new(policy, settings.idle_timeout_ms, now_ms))
            .transpose()?;
        Ok(Self {
            sender,
            receiver,
            heartbeat,
            state: State::Active,
            idle_timeout_ms: settings.idle_timeout_ms,
            lifetime_ms: settings.lifetime_ms,
            created: now_ms,
            last_now: now_ms,
            last_received: now_ms,
            remote,
            disconnect_linger_ms: settings.disconnect_linger_ms as u16,
            max_frames: settings.limits.max_frames as u8,
            disconnect_body: settings.disconnect_body,
        })
    }
    /// Linger is already closed for application admission; only a repeated
    /// DISCONNECT may receive the cached ACK until its fixed deadline.
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Linger { .. })
    }
    /// No application authority and no final-ACK retry state remain. Owners
    /// must keep driving timers and routing duplicates while this is false;
    /// `is_closed` alone is not a safe connection-removal signal.
    pub fn is_finished(&self) -> bool {
        matches!(self.state, State::Closed)
    }
    pub fn buffered_bytes(&self) -> usize {
        let linger = match &self.state {
            State::Linger { body, ack_len, .. } => {
                usize::from(body.is_some()) + usize::from(*ack_len)
            }
            _ => 0,
        };
        self.sender.buffered_bytes() + self.receiver.buffered_bytes() + linger
    }
    pub fn round_trip(&self) -> Option<heartbeat::RoundTrip> {
        self.heartbeat.as_ref().and_then(heartbeat::State::estimate)
    }
    pub fn close(&mut self) {
        self.sender.close();
        self.receiver.close();
        self.state = State::Closed;
        self.heartbeat = None;
    }
    pub(crate) fn advance(&mut self, now_ms: u64) -> Result<(), Error> {
        if now_ms < self.last_now {
            self.close();
            return Err(Error::State);
        }
        self.last_now = now_ms;
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.expire(now_ms);
        }
        match self.state {
            State::Closed => return Err(Error::State),
            State::Linger { until, .. } => {
                if now_ms >= until {
                    self.close();
                }
                return Ok(());
            }
            _ => {}
        }
        if (self.lifetime_ms != 0 && now_ms.saturating_sub(self.created) >= self.lifetime_ms)
            || now_ms.saturating_sub(self.last_received) >= self.idle_timeout_ms
            || self.receiver.poll(now_ms).is_err()
        {
            self.close();
            return Err(Error::State);
        }
        Ok(())
    }
    pub fn poll(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>, Error> {
        self.advance(now_ms)?;
        if self.is_closed() {
            return Ok(Vec::new());
        }
        (|| {
            let mut wire = self.sender.poll(now_ms)?;
            if matches!(self.state, State::Active)
                && let Some(sequence) = self
                    .heartbeat
                    .as_mut()
                    .map(|h| h.poll(now_ms))
                    .transpose()?
                    .flatten()
            {
                wire.push(self.ping(sequence)?);
            }
            Ok(wire)
        })()
        .inspect_err(|_| self.close())
    }
    pub fn enqueue(&mut self, message: &[u8], now_ms: u64) -> Result<(), Error> {
        self.advance(now_ms)?;
        if !matches!(self.state, State::Active) {
            return Err(Error::State);
        }
        let result = self.sender.enqueue(message, now_ms);
        if self.sender.is_closed() {
            self.close();
        }
        result
    }
    /// Graceful local close is admitted only after all DATA has been ACKed.
    /// The owner keeps polling until DISCONNECT is ACKed or a deadline fails.
    pub fn disconnect(&mut self, reason: Option<u8>, now_ms: u64) -> Result<(), Error> {
        self.advance(now_ms)?;
        if !matches!(self.state, State::Active)
            || !matches!(
                (self.disconnect_body, reason),
                (DisconnectBody::Empty, None) | (DisconnectBody::OneByte, Some(_))
            )
        {
            return Err(Error::State);
        }
        let result = self.sender.disconnect(reason, now_ms);
        if self.sender.is_closed() {
            self.close();
        }
        result?;
        self.state = State::Closing;
        self.heartbeat = None;
        Ok(())
    }
    fn ping(&self, sequence: u16) -> Result<Vec<u8>, Error> {
        self.sender
            .binding()
            .outgoing()
            .encode_frame(4, 0x60, sequence, None, &[], self.limits())
    }
    fn control_ack(&self, frame: &Frame<'_>) -> Result<Vec<u8>, Error> {
        self.sender.binding().outgoing().encode_frame(
            frame.kind,
            0x48,
            frame.sequence,
            None,
            &[],
            self.limits(),
        )
    }
    /// Validate every frame/header/transform in the datagram before applying any.
    /// Semantic reassembly failure then closes the endpoint and releases all state.
    /// An error returns no ACK or application delivery to the I/O owner.
    pub fn receive(
        &mut self,
        remote: SocketAddr,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Received, Error> {
        if remote != SocketAddr::V4(self.remote) {
            return Err(Error::State);
        }
        self.advance(now_ms)?;
        if matches!(self.state, State::Closed) {
            return Err(Error::State);
        }
        let incoming = self.sender.binding().incoming();
        let frames = prudp::decode_datagram_for_station(
            bytes,
            self.limits(),
            incoming.source,
            incoming.checksum_seed,
        )?;
        self.receive_frames_checked(&frames, now_ms)
    }

    pub(crate) fn receive_frames(
        &mut self,
        remote: SocketAddr,
        frames: &[Frame<'_>],
        now_ms: u64,
    ) -> Result<Received, Error> {
        if remote != SocketAddr::V4(self.remote) {
            return Err(Error::State);
        }
        self.advance(now_ms)?;
        if matches!(self.state, State::Closed) || frames.is_empty() {
            return Err(Error::State);
        }
        self.receive_frames_checked(frames, now_ms)
    }

    fn receive_frames_checked(
        &mut self,
        frames: &[Frame<'_>],
        now_ms: u64,
    ) -> Result<Received, Error> {
        let incoming = self.sender.binding().incoming();
        let station_key = *self.sender.station_key();
        let max_message = self.receiver.max_message();
        let max_buffered = self.receiver.max_buffered();
        let mut plain = Vec::with_capacity(frames.len());
        let mut total = 0usize;
        for (index, frame) in frames.iter().enumerate() {
            if !incoming.matches(frame) {
                return Err(Error::State);
            }
            let ack = frame.flags & 8 != 0;
            let valid = match (frame.kind, ack) {
                (2..=4, true) => matches!(frame.flags, 8 | 0x48) && frame.payload.is_empty(),
                (2, false) => {
                    matches!(
                        frame.flags,
                        0 | 0x10 | 0x20 | 0x30 | 0x40 | 0x50 | 0x60 | 0x70
                    ) && matches!(self.state, State::Active)
                }
                (3, false) => matches!(frame.flags, 0x30 | 0x70) && index + 1 == frames.len(),
                (4, false) => matches!(frame.flags, 0x20 | 0x60) && frame.payload.is_empty(),
                _ => false,
            };
            if !valid {
                return Err(Error::Unsupported);
            }
            let payload = transport::decode_station_payload(frame, &station_key, max_message)?;
            total = total.checked_add(payload.len()).ok_or(Error::Limit)?;
            if total > max_buffered {
                return Err(Error::Limit);
            }
            if frame.kind == 3 && !ack && payload.len() != self.disconnect_body.expected_len() {
                return Err(Error::Noncanonical);
            }
            plain.push(payload);
        }
        if let State::Linger { sequence, body, .. } = &self.state {
            if frames.len() != 1
                || frames[0].kind != 3
                || frames[0].flags & 8 != 0
                || frames[0].sequence != *sequence
                || plain[0].as_slice() != body.as_slice()
            {
                return Err(Error::State);
            }
            return Ok(Received {
                datagrams: vec![self.control_ack(&frames[0])?],
                disconnected: true,
                ..Received::default()
            });
        }
        let result = self
            .apply(frames, plain, now_ms)
            .inspect_err(|_| self.close())?;
        if frames.iter().any(|f| f.kind != 4 || f.flags & 8 == 0) || result.round_trip_ms.is_some()
        {
            self.last_received = now_ms;
        }
        Ok(result)
    }
    fn apply(
        &mut self,
        frames: &[Frame<'_>],
        plain: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Received, Error> {
        let mut output = Received::default();
        for (frame, payload) in frames.iter().zip(plain) {
            if frame.flags & 8 != 0 {
                if frame.kind == 4 {
                    if let Some(heartbeat) = &mut self.heartbeat
                        && let Some(sample) = heartbeat.acknowledge(frame.sequence, now_ms)
                    {
                        output.round_trip_ms = Some(sample);
                        if let Some(estimate) = heartbeat.estimate() {
                            self.sender.observe_round_trip(estimate);
                        }
                    }
                    continue;
                }
                let retired = self.sender.acknowledge(frame, now_ms)?;
                if frame.kind == 3 && retired {
                    self.close();
                    output.messages.clear();
                    output.disconnected = true;
                    break;
                }
            } else {
                match frame.kind {
                    2 => {
                        let delivery = self.receiver.receive_owned(frame, payload, now_ms)?;
                        if delivery.acknowledge {
                            output
                                .datagrams
                                .push(self.sender.binding().data_ack(frame, self.limits())?);
                        }
                        output.messages.extend(delivery.messages);
                    }
                    3 => {
                        let ack = self.control_ack(frame)?;
                        let ack_len = u8::try_from(ack.len()).map_err(|_| Error::Limit)?;
                        self.sender.close();
                        self.receiver.close();
                        self.heartbeat = None;
                        self.state = State::Linger {
                            until: now_ms.saturating_add(u64::from(self.disconnect_linger_ms)),
                            sequence: frame.sequence,
                            body: payload.first().copied(),
                            ack_len,
                        };
                        output.datagrams.push(ack);
                        output.messages.clear();
                        output.disconnected = true;
                    }
                    4 => output.datagrams.push(self.control_ack(frame)?),
                    _ => return Err(Error::Unsupported),
                }
            }
        }
        Ok(output)
    }
}
