//! Outgoing Hermes-JD string RV ownership (e.g. server-to-client
//! `NotificationProtocol::ProcessNotificationEvent_V1`) for one admitted
//! transport incarnation. PRUDP owns delivery/retransmission.
use crate::{
    Error,
    call_ledger::{DecodedReply, OutgoingLedger},
    hermes_rv::rv::{self, ClassVersion},
};

pub use crate::call_ledger::OutgoingPolicy as Policy;
pub type Call = crate::call_ledger::Call<Vec<u8>>;
pub type Started = crate::call_ledger::Started<Vec<u8>>;
pub type Reply<'a> = crate::call_ledger::Reply<'a, Vec<u8>>;

pub struct Outgoing {
    inner: OutgoingLedger<Box<[u8]>, Box<[u8]>>,
}

impl Outgoing {
    /// The owner must create a fresh ledger only for a new transport binding.
    /// Zero is reserved by this allocator; no ID is reused, including on error
    /// after issuance.
    pub fn new(policy: Policy, first_id: u32, now_ms: u64) -> Result<Self, Error> {
        Ok(Self {
            inner: OutgoingLedger::new(policy, first_id, 17, now_ms)?,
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
    pub fn poll(&mut self, now_ms: u64) -> Result<Vec<Call>, Error> {
        self.inner.poll(now_ms)
    }
    /// Starts an outgoing Hermes-JD RV request expecting a `"<method>*"` success
    /// reply or an RV failure.
    pub fn begin(
        &mut self,
        protocol: &[u8],
        method: &[u8],
        class_versions: &[ClassVersion<'_>],
        body: &[u8],
        now_ms: u64,
    ) -> Result<Started, Error> {
        self.start(protocol, method, class_versions, body, Some(method), now_ms)
    }
    /// Starts an outgoing Hermes-JD RV request with an explicit expected base
    /// response method.
    pub fn begin_with_response_method(
        &mut self,
        protocol: &[u8],
        method: &[u8],
        class_versions: &[ClassVersion<'_>],
        body: &[u8],
        response_method: &[u8],
        now_ms: u64,
    ) -> Result<Started, Error> {
        rv::validate_response_method(response_method)?;
        self.start(
            protocol,
            method,
            class_versions,
            body,
            Some(response_method),
            now_ms,
        )
    }
    /// Only for a service method whose contract explicitly requires no reply.
    pub fn begin_one_way(
        &mut self,
        protocol: &[u8],
        method: &[u8],
        class_versions: &[ClassVersion<'_>],
        body: &[u8],
        now_ms: u64,
    ) -> Result<Started, Error> {
        self.start(protocol, method, class_versions, body, None, now_ms)
    }
    fn start(
        &mut self,
        protocol: &[u8],
        method: &[u8],
        class_versions: &[ClassVersion<'_>],
        body: &[u8],
        response_method: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<Started, Error> {
        self.inner
            .start(protocol, response_method, Box::from, now_ms, |id, max| {
                rv::request(protocol, id, method, class_versions, body, max)
            })
    }
    pub fn receive<'a>(&mut self, wire: &'a [u8], now_ms: u64) -> Result<Reply<'a>, Error> {
        self.inner.receive(wire, now_ms, |raw, max| {
            match rv::decode_one_meta(raw, max)? {
                rv::MessageMeta::Success {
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
                rv::MessageMeta::Failure {
                    protocol,
                    call_id,
                    error,
                } => Ok(DecodedReply::Failure {
                    protocol,
                    call_id,
                    error,
                }),
                _ => Err(Error::State),
            }
        })
    }
    pub fn cancel(&mut self, call: &Call, now_ms: u64) -> Result<(), Error> {
        self.inner.cancel(&call.protocol, call.id, now_ms)
    }
}

#[cfg(test)]
mod tests;
