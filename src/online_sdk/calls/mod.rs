//! Match replies to pending incoming numeric RMC requests on one connection.
//! Completed and cancelled calls are released immediately. Reliable packet
//! delivery and duplicate packet suppression belong to PRUDP.
use crate::{Error, call_ledger::InboundLedger, online_sdk::rmc};
use sha2::{Digest, Sha256};

pub mod outgoing;
pub use crate::call_ledger::{Admission, InboundPolicy as Policy, OneWayAdmission};

type Key = (u16, u32);

pub struct Inbound {
    inner: InboundLedger<Key, u32>,
}

impl Inbound {
    pub fn new(policy: Policy, now_ms: u64) -> Result<Self, Error> {
        Ok(Self {
            inner: InboundLedger::new(policy, 10, now_ms)?,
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
    fn request(&self, wire: &[u8]) -> Result<(Key, [u8; 32]), Error> {
        let rmc::Message::Request { header, .. } = rmc::decode_one(wire, self.inner.max_message())?
        else {
            return Err(Error::State);
        };
        Ok((
            (header.protocol, header.call_context),
            Sha256::digest(wire).into(),
        ))
    }
    pub fn begin(
        &mut self,
        wire: &[u8],
        response_method: u32,
        now_ms: u64,
    ) -> Result<Admission, Error> {
        Ok(if self.claim(wire, Some(response_method), now_ms)? {
            Admission::New
        } else {
            Admission::Pending
        })
    }
    /// Only for a service contract which expects no response.
    pub fn begin_one_way(&mut self, wire: &[u8], now_ms: u64) -> Result<OneWayAdmission, Error> {
        Ok(if self.claim(wire, None, now_ms)? {
            OneWayAdmission::New
        } else {
            OneWayAdmission::Pending
        })
    }
    fn claim(
        &mut self,
        wire: &[u8],
        response_method: Option<u32>,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.inner.poll(now_ms)?;
        let (key, hash) = self.request(wire)?;
        self.inner
            .claim_parsed(&key, || key, hash, response_method.as_ref(), |&m| m, now_ms)
    }
    pub fn complete_one_way(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, hash) = self.request(wire)?;
        self.inner.complete_one_way(&key, hash)
    }
    /// Handlers must act only on the unchanged request delivered to them.
    pub fn require_pending(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, hash) = self.request(wire)?;
        self.inner.require_pending(&key, hash)
    }
    /// Match a response to its pending request, then release the entry.
    /// The owner enqueues it in PRUDP; no application reply is cached.
    pub fn complete(&mut self, wire: &[u8], now_ms: u64) -> Result<(), Error> {
        self.inner.poll(now_ms)?;
        let (key, method) = match rmc::decode_one(wire, self.inner.max_message())? {
            rmc::Message::Success {
                protocol,
                call_id,
                method,
                ..
            } => ((protocol, call_id), Some(method)),
            rmc::Message::Failure {
                protocol, call_id, ..
            } => ((protocol, call_id), None),
            _ => return Err(Error::State),
        };
        self.inner.complete(&key, method.as_ref())
    }
    /// Local cancellation releases the request and emits no wire packet.
    pub fn cancel(&mut self, protocol: u16, call_id: u32, now_ms: u64) -> Result<(), Error> {
        self.inner.cancel(&(protocol, call_id), now_ms)
    }
}

#[cfg(test)]
mod tests;
