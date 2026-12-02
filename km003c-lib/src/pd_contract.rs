//! The power contract a USB PD negotiation establishes.
//!
//! [`PdContract`] follows the negotiation in a stream of decoded events, as
//! [`PdMonitor`] passes them on: Source_Capabilities, Request, Accept or
//! Reject, then PS_RDY. The KM003C only
//! reports messages it saw while a host was reading it, so a contract
//! negotiated before the meter was reconnected is kept and marked as carried
//! over, until a new negotiation or a detach replaces it.
//!
//! [`PdMonitor`]: crate::PdMonitor

use std::fmt;

use usbpd::protocol_layer::message::Payload;
use usbpd::protocol_layer::message::data::Data;
use usbpd::protocol_layer::message::data::source_capabilities::PowerDataObject;
use usbpd::protocol_layer::message::extended::Extended;
use usbpd::protocol_layer::message::header::{ControlMessageType, MessageType};

use crate::pd::PdLinkEvent;
use crate::pd_decode::DecodedPdEvent;
use crate::pd_log::PdRequest;

/// How far the negotiation of the current contract got.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdContractStage {
    /// No negotiation seen.
    #[default]
    None,
    /// The source advertised its capabilities.
    Offered,
    /// The sink sent a Request.
    Requested,
    /// The source accepted the request and is changing its output.
    Accepted,
    /// The source rejected the request.
    Rejected,
    /// The source reported PS_RDY: the contract is in effect.
    Active,
}

/// The contract negotiated between the source and the sink.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct PdContract {
    /// The SPR capabilities the source offered last.
    offered: Vec<PowerDataObject>,
    request: Option<PdRequest>,
    stage: PdContractStage,
    carried_over: bool,
}

impl PdContract {
    /// Follow one decoded event. Connect, Disconnect, Soft_Reset and Hard
    /// Reset clear the contract; the negotiation messages advance it.
    pub fn observe(&mut self, event: &DecodedPdEvent) {
        let message = match event {
            DecodedPdEvent::Connect { .. }
            | DecodedPdEvent::Disconnect { .. }
            | DecodedPdEvent::Link {
                event: PdLinkEvent::HardReset,
                ..
            } => return *self = Self::default(),
            DecodedPdEvent::Message(message) => message,
            _ => return,
        };
        // SOP' and SOP'' address the cable plugs. Their resets and control
        // responses do not negotiate the source/sink power contract on SOP.
        if !message.sop.is_port() {
            return;
        }
        match &message.message.payload {
            Some(Payload::Data(Data::SourceCapabilities(capabilities))) => {
                *self = Self {
                    offered: capabilities.pdos().to_vec(),
                    stage: PdContractStage::Offered,
                    ..Self::default()
                };
            }
            Some(Payload::Extended(Extended::EprSourceCapabilities(_))) => {
                // EPR requests carry their PDO, so the SPR offer stays.
                *self = Self {
                    offered: std::mem::take(&mut self.offered),
                    stage: PdContractStage::Offered,
                    ..Self::default()
                };
            }
            Some(Payload::Data(Data::Request(request))) => {
                self.request = Some(PdRequest::new(*request, &self.offered));
                self.stage = PdContractStage::Requested;
                self.carried_over = false;
            }
            Some(_) => {}
            None => {
                if let MessageType::Control(control) = message.message.header.message_type() {
                    self.observe_control(control);
                }
            }
        }
    }

    fn observe_control(&mut self, control: ControlMessageType) {
        use PdContractStage::{Accepted, Active, Rejected, Requested};
        match (control, self.stage) {
            (ControlMessageType::SoftReset, _) => *self = Self::default(),
            (ControlMessageType::Accept, Requested) => self.stage = Accepted,
            (ControlMessageType::Reject, Requested) => self.stage = Rejected,
            (ControlMessageType::PsRdy, Accepted) => self.stage = Active,
            _ => {}
        }
    }

    /// The meter was reconnected: messages sent in the meantime were missed,
    /// so the contract may be out of date.
    pub fn device_reconnected(&mut self) {
        if self.stage != PdContractStage::None {
            self.carried_over = true;
        }
    }

    /// Follow the sink detection of a [`PdConnectionTracker`]. A detached sink
    /// ends any contract.
    ///
    /// [`PdConnectionTracker`]: crate::PdConnectionTracker
    pub fn observe_sink(&mut self, connected: Option<bool>) {
        if connected == Some(false) && self.stage != PdContractStage::None {
            *self = Self::default();
        }
    }

    pub const fn stage(&self) -> PdContractStage {
        self.stage
    }

    /// The request of the current negotiation; its `Display` reads, for
    /// example, `PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A`.
    pub const fn request(&self) -> Option<&PdRequest> {
        self.request.as_ref()
    }

    /// Whether the contract was negotiated before the meter was reconnected.
    pub const fn is_carried_over(&self) -> bool {
        self.carried_over
    }
}

impl fmt::Display for PdContract {
    /// One line for display, `—` when there is no contract.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let request: &dyn fmt::Display = match &self.request {
            Some(request) => request,
            None => &"request",
        };
        match self.stage {
            PdContractStage::None => f.write_str("—")?,
            PdContractStage::Offered => f.write_str("source capabilities offered")?,
            PdContractStage::Requested => write!(f, "{request} · requested")?,
            PdContractStage::Accepted => write!(f, "{request} · accepted, waiting for PS_RDY")?,
            PdContractStage::Rejected => write!(f, "{request} · rejected")?,
            PdContractStage::Active => write!(f, "{request}")?,
        }
        if self.carried_over {
            f.write_str(" · seen before reconnecting")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PdSessionDecoder;
    use crate::pd::{CcLine, PdEvent, PdEventData};

    fn message(wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: crate::DeviceTime::from_millis(0),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: crate::pd::Sop::from_index(0),
                wire_data: hex::decode(wire_hex).unwrap().into(),
            },
        }
    }

    fn follow(contract: &mut PdContract, decoder: &mut PdSessionDecoder, events: &[PdEvent]) {
        for event in events {
            contract.observe(&decoder.decode_event(event));
        }
    }

    fn negotiation() -> [PdEvent; 4] {
        [
            message("a1612c9101082cd102002cc103002cb10400454106003c21dcc0"), // Source_Capabilities
            message("8210dc700323"),                                         // Request PDO#2
            message("a305"),                                                 // Accept
            message("a607"),                                                 // PS_RDY
        ]
    }

    #[test]
    fn a_negotiation_ends_in_an_active_contract() {
        let (mut contract, mut decoder) = (PdContract::default(), PdSessionDecoder::new());
        follow(&mut contract, &mut decoder, &negotiation());

        assert_eq!(contract.stage(), PdContractStage::Active);
        assert_eq!(contract.to_string(), "PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A");
    }

    #[test]
    fn cable_messages_cannot_advance_or_reset_the_sop_power_contract() {
        for sop in [1, 2] {
            let (mut contract, mut decoder) = (PdContract::default(), PdSessionDecoder::new());
            let messages = negotiation();
            follow(&mut contract, &mut decoder, &messages[..2]);
            for hex in ["a305", "a607", "a405", "ad05"] {
                let mut event = message(hex);
                if let PdEventData::PdMessage { sop: address, .. } = &mut event.data {
                    *address = crate::pd::Sop::from_index(sop);
                }
                follow(&mut contract, &mut decoder, &[event]);
                assert_eq!(contract.stage(), PdContractStage::Requested);
            }
            follow(&mut contract, &mut decoder, &messages[2..]);
            assert_eq!(contract.stage(), PdContractStage::Active);
            let mut cable_reset = message("ad05");
            if let PdEventData::PdMessage { sop: address, .. } = &mut cable_reset.data {
                *address = crate::pd::Sop::from_index(sop);
            }
            follow(&mut contract, &mut decoder, &[cable_reset]);
            assert_eq!(contract.stage(), PdContractStage::Active);
            follow(&mut contract, &mut decoder, &[message("ad05")]);
            assert_eq!(contract.stage(), PdContractStage::None);
        }
    }

    #[test]
    fn a_disconnect_clears_the_contract() {
        let (mut contract, mut decoder) = (PdContract::default(), PdSessionDecoder::new());
        follow(&mut contract, &mut decoder, &negotiation());
        follow(
            &mut contract,
            &mut decoder,
            &[PdEvent {
                timestamp: crate::DeviceTime::from_millis(0),
                sent_by_meter: false,
                data: PdEventData::Disconnect { cc: CcLine::Cc1 },
            }],
        );

        assert_eq!(contract.stage(), PdContractStage::None);
        assert_eq!(contract.to_string(), "—");
    }

    #[test]
    fn a_reconnect_keeps_the_contract_until_the_sink_detaches() {
        let (mut contract, mut decoder) = (PdContract::default(), PdSessionDecoder::new());
        follow(&mut contract, &mut decoder, &negotiation());

        contract.device_reconnected();
        assert!(contract.is_carried_over());
        assert!(contract.to_string().ends_with("· seen before reconnecting"));

        contract.observe_sink(None);
        assert_eq!(contract.stage(), PdContractStage::Active);
        contract.observe_sink(Some(false));
        assert_eq!(contract.stage(), PdContractStage::None);
    }

    #[test]
    fn a_new_request_after_reconnecting_is_current() {
        let (mut contract, mut decoder) = (PdContract::default(), PdSessionDecoder::new());
        follow(&mut contract, &mut decoder, &negotiation());
        contract.device_reconnected();

        let mut decoder = PdSessionDecoder::new();
        follow(&mut contract, &mut decoder, &negotiation());

        assert!(!contract.is_carried_over());
        assert_eq!(contract.stage(), PdContractStage::Active);
    }
}
