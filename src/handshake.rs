//! Shared incoming legacy SYN/CONNECT mechanics. Admission is mandatory and
//! service-owned; an empty CONNECT has no implicit authentication meaning.
use crate::{
    Error, Frame, Limits,
    prudp::{self, ChecksumSeed, ChecksumSeeds, Profile},
    reliable, transport,
};
use sha2::{Digest, Sha256};
use std::net::{SocketAddr, SocketAddrV4};

#[derive(Clone, Copy)]
pub struct Settings {
    pub profile: Profile,
    pub local_station: u8,
    pub remote_station: u8,
    pub local_checksum_seed: ChecksumSeed,
    pub remote_checksum_seed: ChecksumSeed,
    pub station_key: [u8; 5],
    pub limits: Limits,
    pub max_connect_payload: usize,
    pub max_reply_payload: usize,
    pub timeout_ms: u64,
}

#[cfg(test)]
mod tests;
pub struct Connect<'a> {
    pub remote: SocketAddr,
    pub session: u8,
    pub signature: u32,
    pub payload: &'a [u8],
}
pub struct Accepted<H> {
    pub handle: H,
    pub reply: Vec<u8>,
}
/// All methods operate on the same admission authority. Revalidate established
/// retries; release on cancellation, revocation or post-admission encoding error.
/// An admit error must leave no allocated admission state behind.
pub trait Admission {
    type Handle: Copy;
    type Error;
    fn admit(&mut self, request: Connect<'_>) -> Result<Accepted<Self::Handle>, Self::Error>;
    fn validate(&mut self, handle: Self::Handle) -> Result<(), Self::Error>;
    fn release(&mut self, handle: Self::Handle);
}
#[derive(Debug, thiserror::Error)]
pub enum Failure<E> {
    #[error("handshake transport rejected: {0}")]
    Wire(#[from] Error),
    #[error("service admission rejected: {0}")]
    Admission(E),
}
#[derive(Clone, Copy)]
pub struct Established<H> {
    pub handle: H,
    pub binding: reliable::Binding,
    pub first_incoming_sequence: u16,
    pub first_outgoing_sequence: u16,
}
pub struct Reply<H> {
    pub datagram: Vec<u8>,
    pub established: Option<Established<H>>,
}
enum State<H> {
    AwaitSyn {
        created: u64,
    },
    AwaitConnect {
        created: u64,
    },
    Established {
        handle: H,
        remote_signature: u32,
        remote_session: u8,
        digest: [u8; 32],
        reply: Box<[u8]>,
    },
    Closed,
}
pub struct Handshake<H> {
    state: State<H>,
    last_now: u64,
    seeds: ChecksumSeeds,
    remote: SocketAddrV4,
    cookie: u32,
    max_datagram: u16,
    max_payload: u16,
    max_connect_payload: u16,
    max_reply_payload: u16,
    timeout_ms: u16,
    local_station: u8,
    remote_station: u8,
    local_session: u8,
    station_key: [u8; 5],
}
impl<H: Copy> Handshake<H> {
    pub(crate) fn remote_addr(&self) -> SocketAddr {
        SocketAddr::V4(self.remote)
    }

    pub(crate) fn remote_station(&self) -> u8 {
        self.remote_station
    }

    pub(crate) fn remote_checksum_seed(&self) -> ChecksumSeed {
        self.seeds.remote()
    }

    fn single_frame_limits(&self) -> Limits {
        Limits {
            max_datagram: usize::from(self.max_datagram),
            max_frames: 1,
            max_payload: usize::from(self.max_payload),
        }
    }

    fn build_established(
        &self,
        handle: H,
        remote_signature: u32,
        remote_session: u8,
    ) -> Established<H> {
        Established {
            handle,
            binding: reliable::Binding {
                outgoing: reliable::Direction {
                    source: self.local_station,
                    destination: self.remote_station,
                    session: self.local_session,
                    field_14: remote_signature,
                    checksum_seed: self.seeds.local(),
                },
                incoming: reliable::Direction {
                    source: self.remote_station,
                    destination: self.local_station,
                    session: remote_session,
                    field_14: self.cookie,
                    checksum_seed: self.seeds.remote(),
                },
            },
            first_incoming_sequence: 2,
            first_outgoing_sequence: 1,
        }
    }

    /// Snapshot only. Call poll to revalidate authority before using it.
    pub fn established(&self) -> Option<Established<H>> {
        match &self.state {
            State::Established {
                handle,
                remote_signature,
                remote_session,
                ..
            } => Some(self.build_established(*handle, *remote_signature, *remote_session)),
            _ => None,
        }
    }
    /// Identity comes from the owner (e.g. OS randomness), never a default key.
    pub fn new(
        settings: Settings,
        remote: SocketAddr,
        cookie: u32,
        local_session: u8,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let SocketAddr::V4(remote) = remote else {
            return Err(Error::Unsupported);
        };
        let Some(seeds) = ChecksumSeeds::from_pair(
            settings.profile,
            settings.local_checksum_seed,
            settings.remote_checksum_seed,
        ) else {
            return Err(Error::Unsupported);
        };
        if remote.port() == 0
            || cookie == 0
            || local_session == 0
            || !matches!(settings.local_station >> 4, 2 | 3)
            || !matches!(settings.remote_station >> 4, 2 | 3)
        {
            return Err(Error::Unsupported);
        }
        if settings.timeout_ms == 0
            || settings.timeout_ms > 60000
            || settings.max_connect_payload > 65535
            || settings.max_reply_payload > 65534
            || settings.limits.max_payload > 65535
            || settings.limits.max_datagram > 65507
            || settings.limits.max_frames == 0
        {
            return Err(Error::Limit);
        }
        // Preflight the configured maximum ACK (10B base + 4B signature + 2B size
        // + station payload + checksum) before any service state is admitted.
        let max_wire_reply_payload = if settings.max_reply_payload == 0 {
            0
        } else {
            settings.max_reply_payload + 1
        };
        let max_ack_datagram = 16 + max_wire_reply_payload + seeds.wire_len();
        if max_wire_reply_payload > settings.limits.max_payload
            || max_ack_datagram > settings.limits.max_datagram
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            state: State::AwaitSyn { created: now_ms },
            last_now: now_ms,
            seeds,
            remote,
            cookie,
            max_datagram: settings.limits.max_datagram as u16,
            max_payload: settings.limits.max_payload as u16,
            max_connect_payload: settings.max_connect_payload as u16,
            max_reply_payload: settings.max_reply_payload as u16,
            timeout_ms: settings.timeout_ms as u16,
            local_station: settings.local_station,
            remote_station: settings.remote_station,
            local_session,
            station_key: settings.station_key,
        })
    }
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }
    pub fn close<A: Admission<Handle = H>>(&mut self, admission: &mut A) {
        if let State::Established { handle, .. } = &self.state {
            admission.release(*handle);
        }
        self.state = State::Closed;
    }
    pub fn poll<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        now_ms: u64,
    ) -> Result<(), Failure<A::Error>> {
        let timed_out = match &self.state {
            State::AwaitSyn { created } | State::AwaitConnect { created } => {
                now_ms.saturating_sub(*created) >= u64::from(self.timeout_ms)
            }
            State::Established { .. } => false,
            State::Closed => true,
        };
        if now_ms < self.last_now || timed_out {
            self.close(admission);
            return Err(Error::State.into());
        }
        self.last_now = now_ms;
        if let State::Established { handle, .. } = &self.state
            && let Err(error) = admission.validate(*handle)
        {
            self.close(admission);
            return Err(Failure::Admission(error));
        }
        Ok(())
    }
    pub fn receive<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        remote: SocketAddr,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Reply<H>, Failure<A::Error>> {
        if remote != self.remote_addr() {
            return Err(Error::State.into());
        }
        self.poll(admission, now_ms)?;
        let f = prudp::decode_single_frame_for_station(
            bytes,
            self.single_frame_limits(),
            self.remote_station,
            self.seeds.remote(),
        )?;
        self.receive_frame_checked(admission, remote, &f)
    }

    pub(crate) fn receive_frame<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        remote: SocketAddr,
        f: &Frame<'_>,
    ) -> Result<Reply<H>, Failure<A::Error>> {
        if remote != self.remote_addr() || self.is_closed() {
            return Err(Error::State.into());
        }
        self.receive_frame_checked(admission, remote, f)
    }

    fn receive_frame_checked<A: Admission<Handle = H>>(
        &mut self,
        admission: &mut A,
        remote: SocketAddr,
        f: &Frame<'_>,
    ) -> Result<Reply<H>, Failure<A::Error>> {
        if f.source != self.remote_station || f.destination != self.local_station {
            return Err(Error::State.into());
        }
        if f.kind == 0 {
            let created = match self.state {
                State::AwaitSyn { created } | State::AwaitConnect { created }
                    if f.is_canonical_syn() =>
                {
                    created
                }
                _ => return Err(Error::State.into()),
            };
            let datagram = self.ack(0, 0, 0, self.cookie, &[])?;
            self.state = State::AwaitConnect { created };
            return Ok(Reply {
                datagram,
                established: None,
            });
        }
        if f.kind != 1
            || !matches!(
                self.state,
                State::AwaitConnect { .. } | State::Established { .. }
            )
            || !matches!(f.flags, 0x30 | 0x70)
            || f.session == 0
            || f.sequence != 1
            || f.field_14 != self.cookie
        {
            return Err(Error::State.into());
        }
        let signature = f.connection_signature.ok_or(Error::State)?;
        let payload = transport::decode_station_payload(
            f,
            &self.station_key,
            usize::from(self.max_connect_payload),
        )?;
        let digest: [u8; 32] = Sha256::new()
            .chain_update([f.session])
            .chain_update(signature.to_le_bytes())
            .chain_update(&payload)
            .finalize()
            .into();
        if let State::Established {
            handle,
            remote_signature,
            remote_session,
            digest: old,
            reply,
        } = &self.state
        {
            if digest != *old {
                return Err(Error::State.into());
            }
            return Ok(Reply {
                datagram: reply.to_vec(),
                established: Some(self.build_established(
                    *handle,
                    *remote_signature,
                    *remote_session,
                )),
            });
        }
        let accepted = admission
            .admit(Connect {
                remote,
                session: f.session,
                signature,
                payload: &payload,
            })
            .map_err(Failure::Admission)?;
        let wire = if accepted.reply.len() > usize::from(self.max_reply_payload) {
            Err(Error::Limit)
        } else {
            self.ack(1, self.local_session, signature, 0, &accepted.reply)
        };
        let datagram = wire.inspect_err(|_| admission.release(accepted.handle))?;
        let value = self.build_established(accepted.handle, signature, f.session);
        self.state = State::Established {
            handle: accepted.handle,
            remote_signature: signature,
            remote_session: f.session,
            digest,
            reply: Box::from(datagram.as_slice()),
        };
        Ok(Reply {
            datagram,
            established: Some(value),
        })
    }
    fn ack(
        &self,
        kind: u8,
        session: u8,
        field_14: u32,
        signature: u32,
        plain: &[u8],
    ) -> Result<Vec<u8>, Error> {
        prudp::encode_station_frame(
            &Frame {
                source: self.local_station,
                destination: self.remote_station,
                kind,
                flags: 0x48,
                session,
                field_14,
                sequence: u16::from(kind == 1),
                connection_signature: Some(signature),
                fragment: None,
                payload: plain,
            },
            &self.station_key,
            self.single_frame_limits(),
            self.seeds.local(),
        )
    }
}
