//! Optional legacy PING scheduling. Timing and estimator initialization are
//! explicit server policy; probes never allocate reliable DATA sequence numbers.
use crate::Error;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub interval_ms: u64,
    /// A late response is ignored. Missing probes do not extend the endpoint's
    /// idle deadline or close an otherwise active DATA connection by themselves.
    pub response_timeout_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundTrip {
    pub latest_ms: u64,
    pub smoothed_ms: u64,
    pub variation_ms: u64,
    pub samples: u32,
}
pub(crate) struct State {
    policy: Policy,
    next_due: u64,
    pending_sent: u64,
    estimate: RoundTrip,
    sent: u32,
    has_pending: bool,
}
impl State {
    pub(crate) fn validate(policy: Policy, idle_ms: u64, now: u64) -> Result<u64, Error> {
        if policy.response_timeout_ms == 0
            || policy.response_timeout_ms > policy.interval_ms
            || policy.interval_ms >= idle_ms
        {
            return Err(Error::Limit);
        }
        now.checked_add(policy.interval_ms).ok_or(Error::Limit)
    }
    pub(crate) fn new(policy: Policy, idle_ms: u64, now: u64) -> Result<Self, Error> {
        let next_due = Self::validate(policy, idle_ms, now)?;
        Ok(Self {
            policy,
            next_due,
            pending_sent: 0,
            estimate: RoundTrip {
                latest_ms: 0,
                smoothed_ms: 0,
                variation_ms: 0,
                samples: 0,
            },
            sent: 0,
            has_pending: false,
        })
    }
    pub(crate) fn expire(&mut self, now: u64) {
        if self.has_pending
            && now.saturating_sub(self.pending_sent) >= self.policy.response_timeout_ms
        {
            self.has_pending = false;
        }
    }
    pub(crate) fn poll(&mut self, now: u64) -> Result<Option<u16>, Error> {
        self.expire(now);
        if now < self.next_due || self.has_pending {
            return Ok(None);
        }
        // One complete traversal prevents an old ACK matching a reused probe.
        // Connection renewal, rather than resetting this counter, is required.
        if self.sent == 65536 {
            return Err(Error::State);
        }
        self.next_due = now
            .checked_add(self.policy.interval_ms)
            .ok_or(Error::Limit)?;
        self.sent += 1;
        let sequence = self.sent as u16;
        self.pending_sent = now;
        self.has_pending = true;
        Ok(Some(sequence))
    }
    pub(crate) fn acknowledge(&mut self, sequence: u16, now: u64) -> Option<u64> {
        self.expire(now);
        if !self.has_pending || (self.sent as u16) != sequence || now < self.pending_sent {
            return None;
        }
        self.has_pending = false;
        let sample = now - self.pending_sent;
        self.estimate = if self.estimate.samples == 0 {
            RoundTrip {
                latest_ms: sample,
                smoothed_ms: sample,
                variation_ms: sample / 2,
                samples: 1,
            }
        } else {
            let old = self.estimate;
            RoundTrip {
                latest_ms: sample,
                smoothed_ms: ((u128::from(old.smoothed_ms) * 7 + u128::from(sample)) / 8) as u64,
                variation_ms: ((u128::from(old.variation_ms) * 3
                    + u128::from(old.smoothed_ms.abs_diff(sample)))
                    / 4) as u64,
                samples: old.samples + 1,
            }
        };
        Some(sample)
    }
    pub(crate) fn estimate(&self) -> Option<RoundTrip> {
        (self.estimate.samples != 0).then_some(self.estimate)
    }
}

#[cfg(test)]
mod tests;
