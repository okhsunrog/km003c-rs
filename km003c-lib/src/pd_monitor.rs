//! Everything a front end follows while the meter monitors USB PD.

use crate::pd::{PdEvent, PdEventData, PdStatus};
use crate::pd_connection::PdConnectionTracker;
use crate::pd_contract::PdContract;
use crate::pd_log::{PdLogEntry, PdLogger};
use crate::runtime::Instant;

/// Follows the PD events and status updates of one meter: describes each
/// event for the log, detects whether a sink is attached and tracks the power
/// contract.
#[derive(Debug, Clone, Default)]
pub struct PdMonitor {
    logger: PdLogger,
    sink: PdConnectionTracker,
    contract: PdContract,
}

impl PdMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Follow one event and describe it for the log.
    pub fn observe_event(&mut self, event: &PdEvent, now: Instant) -> PdLogEntry {
        match event.data {
            PdEventData::Connect { .. } => self.sink.observe_event(true, now),
            PdEventData::Disconnect { .. } => self.sink.observe_event(false, now),
            PdEventData::PdMessage { .. } | PdEventData::Link(_) | PdEventData::UnknownStatus { .. } => {}
        }
        let (decoded, entry) = self.logger.decode_and_log(event);
        self.contract.observe(&decoded);
        entry
    }

    /// Follow a status update: its CC voltages tell whether a sink is
    /// attached until the first Connect or Disconnect event arrives.
    pub fn observe_status(&mut self, status: &PdStatus, now: Instant) {
        self.sink.observe_status(status, now);
        self.update(now);
    }

    /// Settle the debounced sink detection; a detached sink ends the contract.
    pub fn update(&mut self, now: Instant) {
        self.sink.update(now);
        self.contract.observe_sink(self.sink.connected());
    }

    /// The meter was connected again. Decoding and sink detection start over;
    /// the contract is kept, marked as seen before, since a sink that stayed
    /// plugged in does not negotiate again.
    pub fn device_connected(&mut self) {
        self.device_disconnected();
        self.contract.device_reconnected();
    }

    /// The meter went away: forget the decoding state and the sink, keep the
    /// contract.
    pub fn device_disconnected(&mut self) {
        self.logger.reset();
        self.sink = PdConnectionTracker::default();
    }

    /// Forget everything, as for a different meter.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub const fn contract(&self) -> &PdContract {
        &self.contract
    }

    /// Whether a sink is attached; `None` until detection settles.
    pub fn sink_attached(&self) -> Option<bool> {
        self.sink.connected()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pd::{CcLine, Sop};
    use crate::{DeviceTime, PdContractStage};

    fn message(wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: DeviceTime::from_millis(0),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire_hex).unwrap().into(),
            },
        }
    }

    #[test]
    fn a_negotiation_after_attach_is_followed_and_survives_a_meter_reconnect() {
        let now = Instant::now();
        let mut monitor = PdMonitor::new();
        monitor.observe_event(
            &PdEvent {
                timestamp: DeviceTime::from_millis(0),
                sent_by_meter: false,
                data: PdEventData::Connect { cc: CcLine::Cc1 },
            },
            now,
        );
        for wire in [
            "a1612c9101082cd102002cc103002cb10400454106003c21dcc0",
            "8210dc700323",
            "a305",
            "a607",
        ] {
            monitor.observe_event(&message(wire), now);
        }
        monitor.update(now + std::time::Duration::from_millis(200));

        assert_eq!(monitor.sink_attached(), Some(true));
        assert_eq!(monitor.contract().stage(), PdContractStage::Active);
        assert_eq!(
            monitor.contract().request().map(crate::PdRequest::object_position),
            Some(2)
        );

        monitor.device_connected();
        assert_eq!(monitor.sink_attached(), None);
        assert!(monitor.contract().is_carried_over());
        monitor.clear();
        assert_eq!(monitor.contract().stage(), PdContractStage::None);
    }
}
