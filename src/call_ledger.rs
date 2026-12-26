//! Shared generic inbound/outgoing RPC call ledgers backing both
//! `online_sdk::calls` and `hermes_rv::calls`.
use crate::Error;
use sha2::{Digest, Sha256};
use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug)]
pub struct InboundPolicy {
    /// Concurrent unfinished requests, not a connection lifetime quota.
    pub max_pending: usize,
    /// Maximum RPC body, excluding its four-byte length prefix.
    pub max_message: usize,
    pub pending_timeout_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    New,
    Pending,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OneWayAdmission {
    New,
    Pending,
}

/// Owned `(protocol, call_id)` key for byte-string RV inbound ledgers with
/// zero-allocation borrowed `(&[u8], u32)` lookups.
pub(crate) struct BytesCallKey(pub(crate) Box<[u8]>, pub(crate) u32);

pub(crate) trait BytesKeyLookup {
    fn key_parts(&self) -> (&[u8], u32);
}

impl BytesKeyLookup for BytesCallKey {
    fn key_parts(&self) -> (&[u8], u32) {
        (&self.0, self.1)
    }
}

impl BytesKeyLookup for (&[u8], u32) {
    fn key_parts(&self) -> (&[u8], u32) {
        *self
    }
}

impl<'a> Borrow<dyn BytesKeyLookup + 'a> for BytesCallKey {
    fn borrow(&self) -> &(dyn BytesKeyLookup + 'a) {
        self
    }
}

impl PartialEq for dyn BytesKeyLookup + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn BytesKeyLookup + '_ {}

impl PartialOrd for dyn BytesKeyLookup + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn BytesKeyLookup + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key_parts().cmp(&other.key_parts())
    }
}

impl PartialEq for BytesCallKey {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for BytesCallKey {}

impl PartialOrd for BytesCallKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BytesCallKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key_parts().cmp(&other.key_parts())
    }
}

struct InboundEntry<M> {
    request_hash: [u8; 32],
    response_method: Option<M>,
    created: u64,
}

pub(crate) struct InboundLedger<K, M> {
    entries: BTreeMap<K, InboundEntry<M>>,
    pending_timeout_ms: u64,
    last_now: u64,
    max_pending: u32,
    max_message: u32,
    closed: bool,
}

impl<K: Ord, M> InboundLedger<K, M> {
    pub(crate) fn new(
        policy: InboundPolicy,
        min_max_message: usize,
        now_ms: u64,
    ) -> Result<Self, Error> {
        if policy.max_pending == 0
            || policy.max_pending > 65_536
            || policy.max_message < min_max_message
            || policy.max_message > 16 * 1024 * 1024
            || policy.pending_timeout_ms == 0
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            pending_timeout_ms: policy.pending_timeout_ms,
            last_now: now_ms,
            max_pending: policy.max_pending as u32,
            max_message: policy.max_message as u32,
            closed: false,
        })
    }

    pub(crate) fn max_message(&self) -> usize {
        self.max_message as usize
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.entries.is_empty()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn close(&mut self) {
        self.entries.clear();
        self.closed = true;
    }

    pub(crate) fn poll(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.closed
            || now_ms < self.last_now
            || self
                .entries
                .values()
                .any(|e| now_ms.saturating_sub(e.created) >= self.pending_timeout_ms)
        {
            self.close();
            return Err(Error::State);
        }
        self.last_now = now_ms;
        Ok(())
    }

    pub(crate) fn claim_parsed<'a, Q, R>(
        &mut self,
        lookup: &Q,
        make_key: impl FnOnce() -> K,
        request_hash: [u8; 32],
        response_method: Option<&'a R>,
        make_method: impl FnOnce(&'a R) -> M,
        now_ms: u64,
    ) -> Result<bool, Error>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        M: Borrow<R>,
        R: Eq + ?Sized,
    {
        if let Some(e) = self.entries.get(lookup) {
            let methods_match = match (&e.response_method, response_method) {
                (Some(existing), Some(incoming)) => existing.borrow() == incoming,
                (None, None) => true,
                _ => false,
            };
            if e.request_hash != request_hash || !methods_match {
                return Err(Error::State);
            }
            return Ok(false);
        }
        if self.entries.len() >= self.max_pending as usize {
            return Err(Error::Limit);
        }
        self.entries.insert(
            make_key(),
            InboundEntry {
                request_hash,
                response_method: response_method.map(make_method),
                created: now_ms,
            },
        );
        Ok(true)
    }

    pub(crate) fn complete_one_way<Q>(&mut self, lookup: &Q, hash: [u8; 32]) -> Result<(), Error>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let e = self.entries.get(lookup).ok_or(Error::State)?;
        if e.request_hash != hash || e.response_method.is_some() {
            return Err(Error::State);
        }
        self.entries.remove(lookup);
        Ok(())
    }

    pub(crate) fn require_pending<Q>(&mut self, lookup: &Q, hash: [u8; 32]) -> Result<(), Error>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let e = self.entries.get(lookup).ok_or(Error::State)?;
        (e.request_hash == hash).then_some(()).ok_or(Error::State)
    }

    pub(crate) fn complete<Q, R>(&mut self, lookup: &Q, method: Option<&R>) -> Result<(), Error>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
        M: Borrow<R>,
        R: Eq + ?Sized,
    {
        let e = self.entries.get(lookup).ok_or(Error::State)?;
        if e.response_method
            .as_ref()
            .is_none_or(|expected| method.is_some_and(|m| expected.borrow() != m))
        {
            return Err(Error::State);
        }
        self.entries.remove(lookup);
        Ok(())
    }

    pub(crate) fn cancel<Q>(&mut self, lookup: &Q, now_ms: u64) -> Result<(), Error>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.poll(now_ms)?;
        self.entries.remove(lookup).map(|_| ()).ok_or(Error::State)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OutgoingPolicy {
    /// Total issued identities, including completed/cancelled/one-way calls.
    pub max_calls: usize,
    pub max_pending: usize,
    pub max_message: usize,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call<P> {
    pub protocol: P,
    pub id: u32,
}

/// Request bodies can contain credentials; this type deliberately has no Debug.
pub struct Started<P> {
    pub call: Call<P>,
    pub wire: Vec<u8>,
}

#[derive(PartialEq, Eq)]
pub enum Reply<'a, P> {
    Success {
        call: Call<P>,
        body: &'a [u8],
    },
    Failure {
        call: Call<P>,
        error: u32,
    },
    Duplicate(Call<P>),
    /// Correctly correlated but cancelled or timed out; never deliver the body.
    Late(Call<P>),
}

pub(crate) enum DecodedReply<'a, P, R> {
    Success {
        protocol: P,
        call_id: u32,
        method: R,
        body: &'a [u8],
    },
    Failure {
        protocol: P,
        call_id: u32,
        error: u32,
    },
}

pub(crate) trait OutgoingProtocol: Sized {
    type Public;
    type Ref<'a>: Copy;

    fn from_ref(r: Self::Ref<'_>) -> Self;
    fn to_public(&self) -> Self::Public;
    fn ref_to_public(r: Self::Ref<'_>) -> Self::Public;
    fn matches_ref(&self, r: Self::Ref<'_>) -> bool;
}

impl OutgoingProtocol for u16 {
    type Public = u16;
    type Ref<'a> = u16;

    fn from_ref(r: u16) -> Self {
        r
    }

    fn to_public(&self) -> u16 {
        *self
    }

    fn ref_to_public(r: u16) -> u16 {
        r
    }

    fn matches_ref(&self, r: u16) -> bool {
        *self == r
    }
}

impl OutgoingProtocol for Box<[u8]> {
    type Public = Vec<u8>;
    type Ref<'a> = &'a [u8];

    fn from_ref(r: &[u8]) -> Self {
        Box::from(r)
    }

    fn to_public(&self) -> Vec<u8> {
        self.to_vec()
    }

    fn ref_to_public(r: &[u8]) -> Vec<u8> {
        r.to_vec()
    }

    fn matches_ref(&self, r: &[u8]) -> bool {
        self.as_ref() == r
    }
}

pub(crate) trait OutgoingMethod<R> {
    fn matches(&self, incoming: &R) -> bool;
}

impl OutgoingMethod<u32> for u32 {
    fn matches(&self, incoming: &u32) -> bool {
        self == incoming
    }
}

impl OutgoingMethod<&[u8]> for Box<[u8]> {
    fn matches(&self, incoming: &&[u8]) -> bool {
        self.as_ref() == *incoming
    }
}

enum OutgoingState {
    Pending { deadline: u64 },
    Completed([u8; 32]),
    Cancelled,
    TimedOut,
    OneWay,
}

struct OutgoingEntry<P, M> {
    protocol: P,
    response_method: Option<M>,
    state: OutgoingState,
}

pub(crate) struct OutgoingLedger<P: OutgoingProtocol, M> {
    expired: VecDeque<Call<P::Public>>,
    entries: BTreeMap<u32, OutgoingEntry<P, M>>,
    timeout_ms: u64,
    last_now: u64,
    max_calls: u32,
    max_pending: u32,
    max_message: u32,
    pending: u32,
    next_id: Option<NonZeroU32>,
    closed: bool,
}

impl<P: OutgoingProtocol, M> OutgoingLedger<P, M> {
    pub(crate) fn new(
        policy: OutgoingPolicy,
        first_id: u32,
        min_max_message: usize,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let Some(first_id) = NonZeroU32::new(first_id) else {
            return Err(Error::Limit);
        };
        if policy.max_calls == 0
            || policy.max_calls > 65_536
            || policy.max_pending == 0
            || policy.max_pending > policy.max_calls
            || policy.max_message < min_max_message
            || policy.max_message > 16 * 1024 * 1024
            || policy.timeout_ms == 0
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            expired: VecDeque::new(),
            entries: BTreeMap::new(),
            timeout_ms: policy.timeout_ms,
            last_now: now_ms,
            max_calls: policy.max_calls as u32,
            max_pending: policy.max_pending as u32,
            max_message: policy.max_message as u32,
            pending: 0,
            next_id: Some(first_id),
            closed: false,
        })
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.pending as usize
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn close(&mut self) {
        self.entries.clear();
        self.expired.clear();
        self.pending = 0;
        self.next_id = None;
        self.closed = true;
    }

    fn advance(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.closed || now_ms < self.last_now {
            self.close();
            return Err(Error::State);
        }
        self.last_now = now_ms;
        for (&id, entry) in &mut self.entries {
            if matches!(entry.state, OutgoingState::Pending { deadline } if now_ms >= deadline) {
                entry.state = OutgoingState::TimedOut;
                self.pending -= 1;
                self.expired.push_back(Call {
                    protocol: entry.protocol.to_public(),
                    id,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn poll(&mut self, now_ms: u64) -> Result<Vec<Call<P::Public>>, Error> {
        self.advance(now_ms)?;
        Ok(self.expired.drain(..).collect())
    }

    pub(crate) fn start<'a, R: ?Sized>(
        &mut self,
        protocol: P::Ref<'_>,
        response_method: Option<&'a R>,
        make_method: impl FnOnce(&'a R) -> M,
        now_ms: u64,
        encode: impl FnOnce(u32, usize) -> Result<Vec<u8>, Error>,
    ) -> Result<Started<P::Public>, Error> {
        self.advance(now_ms)?;
        let expects_reply = response_method.is_some();
        if self.entries.len() >= self.max_calls as usize
            || (expects_reply && self.pending >= self.max_pending)
        {
            return Err(Error::Limit);
        }
        let id = self.next_id.ok_or(Error::Limit)?;
        let state = if expects_reply {
            OutgoingState::Pending {
                deadline: now_ms.checked_add(self.timeout_ms).ok_or(Error::Limit)?,
            }
        } else {
            OutgoingState::OneWay
        };
        // Encode before claiming capacity/ID so malformed or oversized inputs
        // cannot leave an undeliverable pending call behind.
        let wire = encode(id.get(), self.max_message as usize)?;
        self.entries.insert(
            id.get(),
            OutgoingEntry {
                protocol: P::from_ref(protocol),
                response_method: response_method.map(make_method),
                state,
            },
        );
        self.pending += u32::from(expects_reply);
        self.next_id = id.checked_add(1);
        Ok(Started {
            call: Call {
                protocol: P::ref_to_public(protocol),
                id: id.get(),
            },
            wire,
        })
    }

    pub(crate) fn receive<'a, R>(
        &mut self,
        wire: &'a [u8],
        now_ms: u64,
        decode: impl FnOnce(&'a [u8], usize) -> Result<DecodedReply<'a, P::Ref<'a>, R>, Error>,
    ) -> Result<Reply<'a, P::Public>, Error>
    where
        M: OutgoingMethod<R>,
    {
        self.advance(now_ms)?;
        enum Outcome<'a> {
            Success(&'a [u8]),
            Failure(u32),
        }
        let (protocol, call_id, method, outcome) = match decode(wire, self.max_message as usize)? {
            DecodedReply::Success {
                protocol,
                call_id,
                method,
                body,
            } => (protocol, call_id, Some(method), Outcome::Success(body)),
            DecodedReply::Failure {
                protocol,
                call_id,
                error,
            } => (protocol, call_id, None, Outcome::Failure(error)),
        };
        let entry = self.entries.get_mut(&call_id).ok_or(Error::State)?;
        if !entry.protocol.matches_ref(protocol)
            || entry
                .response_method
                .as_ref()
                .is_none_or(|expected| method.as_ref().is_some_and(|m| !expected.matches(m)))
        {
            return Err(Error::State);
        }
        let hash: [u8; 32] = Sha256::digest(wire).into();
        match &entry.state {
            OutgoingState::Completed(old) if old == &hash => {
                return Ok(Reply::Duplicate(Call {
                    protocol: P::ref_to_public(protocol),
                    id: call_id,
                }));
            }
            OutgoingState::Completed(_) | OutgoingState::OneWay => return Err(Error::State),
            OutgoingState::Cancelled | OutgoingState::TimedOut => {
                return Ok(Reply::Late(Call {
                    protocol: P::ref_to_public(protocol),
                    id: call_id,
                }));
            }
            OutgoingState::Pending { .. } => {}
        }
        entry.state = OutgoingState::Completed(hash);
        self.pending -= 1;
        let call = Call {
            protocol: P::ref_to_public(protocol),
            id: call_id,
        };
        Ok(match outcome {
            Outcome::Success(body) => Reply::Success { call, body },
            Outcome::Failure(error) => Reply::Failure { call, error },
        })
    }

    pub(crate) fn cancel(
        &mut self,
        protocol: P::Ref<'_>,
        id: u32,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.advance(now_ms)?;
        let entry = self.entries.get_mut(&id).ok_or(Error::State)?;
        if !entry.protocol.matches_ref(protocol)
            || !matches!(entry.state, OutgoingState::Pending { .. })
        {
            return Err(Error::State);
        }
        entry.state = OutgoingState::Cancelled;
        self.pending -= 1;
        Ok(())
    }
}
