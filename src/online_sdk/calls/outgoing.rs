//! Outgoing numeric RMC ownership for one admitted transport incarnation.
//! PRUDP owns delivery/retransmission; this ledger never repeats an application
//! operation or interprets a transport ACK as an RMC result.
use crate::{
    Error,
    call_ledger::{DecodedReply, OutgoingLedger},
    online_sdk::rmc,
};

pub use crate::call_ledger::OutgoingPolicy as Policy;
pub type Call = crate::call_ledger::Call<u16>;
pub type Started = crate::call_ledger::Started<u16>;
pub type Reply<'a> = crate::call_ledger::Reply<'a, u16>;

pub struct Outgoing {
    inner: OutgoingLedger<u16, u32>,
}

impl Outgoing {
    /// The owner must create a fresh ledger only for a new transport binding.
    /// Zero is reserved by this allocator; no ID is reused, including on error
    /// after issuance. Numeric wrap or lifetime capacity requires renewal.
    pub fn new(policy: Policy, first_id: u32, now_ms: u64) -> Result<Self, Error> {
        Ok(Self {
            inner: OutgoingLedger::new(policy, first_id, 12, now_ms)?,
        })
    }
    pub fn pending_count(&self) -> usize {
        self.inner.pending_count()
    }
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    pub fn close(&mut self) {
        self.inner.close();
    }
    /// Drive without traffic. Expiries observed during begin/receive/cancel are
    /// retained here too; each uncertain outcome is reported once. A timeout
    /// releases pending capacity but never its identity or permits a retry.
    pub fn poll(&mut self, now_ms: u64) -> Result<Vec<Call>, Error> {
        self.inner.poll(now_ms)
    }
    pub fn begin(
        &mut self,
        protocol: u16,
        method: u32,
        body: &[u8],
        response_method: u32,
        now_ms: u64,
    ) -> Result<Started, Error> {
        self.inner.start(
            protocol,
            Some(&response_method),
            |&m| m,
            now_ms,
            |id, max| rmc::request(protocol, id, method, body, max),
        )
    }
    /// Only for a service method whose contract explicitly requires no reply.
    /// Uses the ordinary recovered request envelope, with no invented wire flag.
    /// Delivery/ACK and any durable application receipt remain owner concerns.
    pub fn begin_one_way(
        &mut self,
        protocol: u16,
        method: u32,
        body: &[u8],
        now_ms: u64,
    ) -> Result<Started, Error> {
        self.inner.start(
            protocol,
            None::<&u32>,
            |&m| m,
            now_ms,
            |id, max| rmc::request(protocol, id, method, body, max),
        )
    }
    /// Correlates exactly one complete reply. The caller retains the borrowed
    /// bytes only if needed; the ledger stores a digest, never the response body.
    pub fn receive<'a>(&mut self, wire: &'a [u8], now_ms: u64) -> Result<Reply<'a>, Error> {
        self.inner
            .receive(wire, now_ms, |raw, max| match rmc::decode_one(raw, max)? {
                rmc::Message::Success {
                    protocol,
                    call_id,
                    method,
                    body,
                } => Ok(DecodedReply::Success {
                    protocol,
                    call_id,
                    method,
                    body,
                }),
                rmc::Message::Failure {
                    protocol,
                    call_id,
                    error,
                } => Ok(DecodedReply::Failure {
                    protocol,
                    call_id,
                    error,
                }),
                _ => Err(Error::State),
            })
    }
    /// Local cancellation, including failed enqueue. It emits no wire cancel
    /// and cannot undo an operation which the remote may already have executed.
    pub fn cancel(&mut self, call: Call, now_ms: u64) -> Result<(), Error> {
        self.inner.cancel(call.protocol, call.id, now_ms)
    }
}

#[cfg(test)]
mod tests;
