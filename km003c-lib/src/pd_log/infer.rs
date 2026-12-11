//! Source_Capabilities for the Requests of a recording that came without
//! them.
//!
//! The meter reports only the messages it saw: plugged in or started
//! mid-negotiation, it can miss the source's Source_Capabilities, and a
//! Request then selects a PDO of unknown type, which usbpd cannot read. A
//! recording often holds the same source's capabilities elsewhere: before a
//! Hard Reset or a reconnection, or after the Request, when the sink asks
//! again. [`RequestCapabilities`] finds them, by this rule:
//!
//! 1. Capabilities offered earlier on the same attachment, before a Hard
//!    Reset, the latest first.
//! 2. Capabilities offered later on the same attachment, the earliest first.
//! 3. Capabilities from an earlier attachment, the latest first.
//! 4. Capabilities from a later attachment, the earliest first.
//!
//! An attachment runs from one Connect or Disconnect to the next. Only
//! capabilities with a PDO of a known type at the requested position count,
//! and for a PPS or AVS PDO the requested voltage must lie in its range.
//! Requests read this way say so ([`PdRequest::inferred_from`]).

use usbpd::protocol_layer::message::Payload;
use usbpd::protocol_layer::message::data::Data;
use usbpd::protocol_layer::message::data::request::PowerSource;
use usbpd::protocol_layer::message::data::source_capabilities::PowerDataObject;

use super::request::{Inferred, PdRequest};
use crate::pd::PdEvent;
use crate::pd_decode::{DecodedPdEvent, PdSessionDecoder};

/// The Requests of a sequence of PD events that came without
/// Source_Capabilities, read against capabilities from elsewhere in it.
#[derive(Debug, Clone, Default)]
pub struct RequestCapabilities {
    /// By event index, in order.
    requests: Vec<(usize, PdRequest)>,
}

impl RequestCapabilities {
    /// Find capabilities for every Request in `events` that has none.
    pub fn infer(events: &[PdEvent]) -> Self {
        let mut decoder = PdSessionDecoder::new();
        let mut attachment = 0usize;
        let mut offers: Vec<(usize, usize, Vec<PowerDataObject>)> = Vec::new();
        let mut unknown: Vec<(usize, usize, u32)> = Vec::new();
        for (index, event) in events.iter().enumerate() {
            match decoder.decode_event(event) {
                DecodedPdEvent::Connect { .. } | DecodedPdEvent::Disconnect { .. } => attachment += 1,
                DecodedPdEvent::Message(message) if message.sop.is_port() => match &message.message.payload {
                    Some(Payload::Data(Data::SourceCapabilities(capabilities))) => {
                        offers.push((index, attachment, capabilities.pdos().to_vec()));
                    }
                    Some(Payload::Data(Data::Request(PowerSource::Unknown(rdo)))) => {
                        unknown.push((index, attachment, rdo.0));
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        let requests = unknown
            .into_iter()
            .filter_map(|(index, attachment, rdo)| {
                let read = |offer: &(usize, usize, Vec<PowerDataObject>)| {
                    let from = if offer.0 < index {
                        Inferred::Earlier
                    } else {
                        Inferred::Later
                    };
                    PdRequest::inferred(rdo, &offer.2, from)
                };
                let same = |offer: &&(usize, usize, Vec<PowerDataObject>)| offer.1 == attachment;
                let before = || offers.iter().filter(|offer| offer.0 < index).rev();
                let after = || offers.iter().filter(|offer| offer.0 > index);
                before()
                    .filter(same)
                    .find_map(read)
                    .or_else(|| after().filter(same).find_map(read))
                    .or_else(|| before().find_map(read))
                    .or_else(|| after().find_map(read))
                    .map(|request| (index, request))
            })
            .collect();
        Self { requests }
    }

    /// The Request at event `index`, read against inferred capabilities.
    pub fn get(&self, index: usize) -> Option<&PdRequest> {
        self.requests
            .binary_search_by_key(&index, |(at, _)| *at)
            .ok()
            .map(|found| &self.requests[found].1)
    }

    /// Every Request read against inferred capabilities, by event index.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &PdRequest)> {
        self.requests.iter().map(|(index, request)| (*index, request))
    }

    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}
