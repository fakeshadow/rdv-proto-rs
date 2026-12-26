//! Match replies to pending incoming Hermes-JD string RV requests on one
//! connection. Completed and cancelled calls are released immediately; PRUDP
//! owns packet retransmission and duplicate packet suppression.
use crate::{
    Error,
    call_ledger::{BytesCallKey, BytesKeyLookup, InboundLedger},
    hermes_rv::rv,
};
use sha2::{Digest, Sha256};

pub mod outgoing;
pub use crate::call_ledger::{Admission, InboundPolicy as Policy, OneWayAdmission};

type ParsedRequest<'a> = ((&'a [u8], u32), &'a [u8], [u8; 32]);

pub struct Inbound {
    inner: InboundLedger<BytesCallKey, Box<[u8]>>,
}

impl Inbound {
    pub fn new(policy: Policy, now_ms: u64) -> Result<Self, Error> {
        Ok(Self {
            inner: InboundLedger::new(policy, 17, now_ms)?,
        })
    }
    pub fn has_pending(&self) -> bool {
        self.inner.has_pending()
    }
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    pub fn close(&mut self) {
        self.inner.close();
    }
    /// Unfinished requests have a deadline. Completed requests retain no state.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)
    }
    fn request<'a>(&self, wire: &'a [u8]) -> Result<ParsedRequest<'a>, Error> {
        let rv::MessageMeta::Request {
            protocol,
            call_id,
            method,
            ..
        } = rv::decode_one_meta(wire, self.inner.max_message())?
        else {
            return Err(Error::State);
        };
        Ok(((protocol, call_id), method, Sha256::digest(wire).into()))
    }
    /// Admits an incoming request expecting a success reply for the same method
    /// name (Hermes-JD standard `"<method>*"`) or an RV failure.
    pub fn begin(&mut self, wire: &[u8], now_ms: u64) -> Result<Admission, Error> {
        self.inner.poll(now_ms)?;
        let (key, method, hash) = self.request(wire)?;
        let lookup: &dyn BytesKeyLookup = &key;
        Ok(
            if self.inner.claim_parsed(
                lookup,
                || BytesCallKey(Box::from(key.0), key.1),
                hash,
                Some(method),
                Box::from,
                now_ms,
            )? {
                Admission::New
            } else {
                Admission::Pending
            },
        )
    }
    /// Admits an incoming request with an explicit expected base response method.
    pub fn begin_with_response_method(
        &mut self,
        wire: &[u8],
        response_method: &[u8],
        now_ms: u64,
    ) -> Result<Admission, Error> {
        self.inner.poll(now_ms)?;
        rv::validate_response_method(response_method)?;
        let (key, _, hash) = self.request(wire)?;
        let lookup: &dyn BytesKeyLookup = &key;
        Ok(
            if self.inner.claim_parsed(
                lookup,
                || BytesCallKey(Box::from(key.0), key.1),
                hash,
                Some(response_method),
                Box::from,
                now_ms,
            )? {
                Admission::New
            } else {
                Admission::Pending
            },
        )
    }
    /// Only for a service contract which expects no response.
    pub fn begin_one_way(&mut self, wire: &[u8], now_ms: u64) -> Result<OneWayAdmission, Error> {
        self.inner.poll(now_ms)?;
        let (key, _, hash) = self.request(wire)?;
        let lookup: &dyn BytesKeyLookup = &key;
        Ok(
            if self.inner.claim_parsed(
                lookup,
                || BytesCallKey(Box::from(key.0), key.1),
                hash,
                None::<&[u8]>,
                Box::from,
                now_ms,
            )? {
                OneWayAdmission::New
            } else {
                OneWayAdmission::Pending
            },
        )
    }
    pub fn complete_one_way(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, _, hash) = self.request(wire)?;
        let lookup: &dyn BytesKeyLookup = &key;
        self.inner.complete_one_way(lookup, hash)
    }
    /// Handlers must act only on the unchanged request delivered to them.
    pub fn require_pending(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, _, hash) = self.request(wire)?;
        let lookup: &dyn BytesKeyLookup = &key;
        self.inner.require_pending(lookup, hash)
    }
    /// Match a Hermes-JD RV response to its pending request, then release the entry.
    pub fn complete(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, method) = match rv::decode_one_meta(wire, self.inner.max_message())? {
            rv::MessageMeta::Success {
                protocol,
                call_id,
                method,
                ..
            } => ((protocol, call_id), Some(method)),
            rv::MessageMeta::Failure {
                protocol, call_id, ..
            } => ((protocol, call_id), None),
            _ => return Err(Error::State),
        };
        let lookup: &dyn BytesKeyLookup = &key;
        self.inner.complete(lookup, method)
    }
    /// Local cancellation releases the request and emits no wire packet.
    pub fn cancel(&mut self, protocol: &[u8], call_id: u32, now_ms: u64) -> Result<(), Error> {
        let key = (protocol, call_id);
        let lookup: &dyn BytesKeyLookup = &key;
        self.inner.cancel(lookup, now_ms)
    }
}

#[cfg(test)]
mod tests;
