//! One remote connection, from SYN through final DISCONNECT acknowledgement.
//! The caller owns capacity, admission, monotonic time and application dispatch.
use crate::{Error, endpoint, handshake, prudp, reliable};
use handshake::{Admission, Failure};
use std::net::SocketAddr;

#[derive(Clone, Copy)]
pub struct Settings {
    pub handshake: handshake::Settings,
    pub endpoint: endpoint::Settings,
}

enum Phase {
    Pending(endpoint::Settings),
    Established(endpoint::Endpoint),
}

pub struct Connection<H: Copy> {
    handshake: handshake::Handshake<H>,
    phase: Phase,
}

impl<H: Copy> Connection<H> {
    fn endpoint(&self) -> Option<&endpoint::Endpoint> {
        match &self.phase {
            Phase::Established(endpoint) => Some(endpoint),
            Phase::Pending(_) => None,
        }
    }

    fn endpoint_mut(&mut self) -> Option<&mut endpoint::Endpoint> {
        match &mut self.phase {
            Phase::Established(endpoint) => Some(endpoint),
            Phase::Pending(_) => None,
        }
    }

    /// Read-only capacity, not continuing service authority. No budget exists
    /// before establishment or after closure; a new handshake owns a new budget.
    pub fn sequence_budget(&self) -> Option<endpoint::SequenceBudget> {
        self.endpoint()
            .filter(|_| !self.is_closed())
            .map(endpoint::Endpoint::sequence_budget)
    }

    /// Preflight both stages before any service admission can allocate a handle.
    pub fn new(
        settings: Settings,
        remote: SocketAddr,
        cookie: u32,
        session: u8,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let h = settings.handshake;
        let e = settings.endpoint;
        if h.profile != e.profile || h.station_key != e.station_key || h.limits != e.limits {
            return Err(Error::State);
        }
        let direction = |source, destination, checksum_seed| reliable::Direction {
            source,
            destination,
            checksum_seed,
            session: 1,
            field_14: 1,
        };
        endpoint::Endpoint::validate_settings(
            remote,
            reliable::Binding {
                outgoing: direction(h.local_station, h.remote_station, h.local_checksum_seed),
                incoming: direction(h.remote_station, h.local_station, h.remote_checksum_seed),
            },
            e,
            now_ms,
        )?;
        Ok(Self {
            handshake: handshake::Handshake::new(h, remote, cookie, session, now_ms)?,
            phase: Phase::Pending(e),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.handshake.is_closed()
    }

    /// Removal-ready snapshot after the last receive/poll/close. Closed service
    /// admission may still retain a final ACK; continue polling until finished.
    pub fn is_finished(&self) -> bool {
        self.is_closed() && self.endpoint().is_none_or(endpoint::Endpoint::is_finished)
    }

    pub fn buffered_bytes(&self) -> usize {
        self.endpoint()
            .map_or(0, endpoint::Endpoint::buffered_bytes)
    }

    pub fn round_trip(&self) -> Option<crate::heartbeat::RoundTrip> {
        self.endpoint().and_then(endpoint::Endpoint::round_trip)
    }

    /// Required when the owner removes a connection, including shutdown.
    pub fn close<A: Admission<Handle = H>>(&mut self, admission: &mut A) {
        self.handshake.close(admission);
        if let Some(endpoint) = self.endpoint_mut() {
            endpoint.close();
        }
    }

    fn finish<A: Admission<Handle = H>, T>(
        &mut self,
        admission: &mut A,
        result: Result<T, Error>,
    ) -> Result<T, Failure<A::Error>> {
        if self.endpoint().is_some_and(endpoint::Endpoint::is_closed) {
            // Keep only the endpoint's bounded final ACK linger. No live handle.
            self.handshake.close(admission);
        }
        result.map_err(Failure::Wire)
    }

    fn prepare<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        now_ms: u64,
    ) -> Result<(), Failure<A::Error>> {
        if !self.handshake.is_closed() {
            self.handshake
                .poll(admission, now_ms)
                .inspect_err(|_| self.close(admission))?;
        } else if self.endpoint().is_none() {
            return Err(Error::State.into());
        }
        if let Some(endpoint) = self.endpoint_mut() {
            let result = endpoint.advance(now_ms);
            self.finish(admission, result)?;
        }
        Ok(())
    }

    pub fn handle<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        now_ms: u64,
    ) -> Result<H, Failure<A::Error>> {
        self.prepare(admission, now_ms)?;
        self.handshake
            .established()
            .map(|e| e.handle)
            .ok_or_else(|| Error::State.into())
    }

    pub fn receive<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        remote: SocketAddr,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<endpoint::Received, Failure<A::Error>> {
        if remote != self.handshake.remote_addr() {
            return Err(Error::State.into());
        }
        self.prepare(admission, now_ms)?;
        let limits = match &self.phase {
            Phase::Pending(settings) => settings.limits,
            Phase::Established(endpoint) => endpoint.limits(),
        };
        let frames = prudp::decode_datagram_for_station(
            bytes,
            limits,
            self.handshake.remote_station(),
            self.handshake.remote_checksum_seed(),
        )?;
        if frames.iter().any(|f| f.kind < 2) {
            // Do not apply a partial datagram or recreate an endpoint on retries.
            if frames.len() != 1 {
                return Err(Error::State.into());
            }
            let reply = self
                .handshake
                .receive_frame(admission, remote, &frames[0])?;
            if let Phase::Pending(endpoint_settings) = self.phase
                && let Some(e) = reply.established
            {
                let endpoint = endpoint::Endpoint::new(
                    remote,
                    e.binding,
                    e.first_incoming_sequence,
                    e.first_outgoing_sequence,
                    endpoint_settings,
                    now_ms,
                )
                .inspect_err(|_| self.close(admission))?;
                self.phase = Phase::Established(endpoint);
            }
            return Ok(endpoint::Received {
                datagrams: vec![reply.datagram],
                ..endpoint::Received::default()
            });
        }
        let result = self
            .endpoint_mut()
            .ok_or(Error::State)?
            .receive_frames(remote, &frames, now_ms);
        self.finish(admission, result)
    }

    pub fn poll<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, Failure<A::Error>> {
        self.prepare(admission, now_ms)?;
        let result = self
            .endpoint_mut()
            .map_or_else(|| Ok(Vec::new()), |e| e.poll(now_ms));
        self.finish(admission, result)
    }

    pub fn enqueue<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<(), Failure<A::Error>> {
        self.handle(admission, now_ms)?;
        let result = self
            .endpoint_mut()
            .ok_or(Error::State)?
            .enqueue(bytes, now_ms);
        self.finish(admission, result)
    }

    pub fn disconnect<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        reason: Option<u8>,
        now_ms: u64,
    ) -> Result<(), Failure<A::Error>> {
        self.handle(admission, now_ms)?;
        let result = self
            .endpoint_mut()
            .ok_or(Error::State)?
            .disconnect(reason, now_ms);
        self.finish(admission, result)
    }
}

#[cfg(test)]
mod tests;
