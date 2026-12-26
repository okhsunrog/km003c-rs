//! What went wrong in the PD negotiations of a capture: requests the
//! source turned down, and resets.

use std::ops::RangeInclusive;

use super::contracts::{Requested, requested};
use crate::capture::Capture;
use crate::pd_log::{PdLogKind, RequestCapabilities};
use crate::pd_tracks::{EntryFilter, Lane, PdLinks, sender};
use crate::usbpd::protocol_layer::message::header::{ControlMessageType, DataMessageType, MessageType};
use crate::{PdContract, PdLinkEvent, PdSessionDecoder, Sop, Timeline};

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProblemKind {
    /// The source answered a Request with Reject.
    Rejected,
    /// The source answered a Request with Wait.
    Wait,
    /// The source answered a Request with Not_Supported.
    NotSupported,
    /// The source sent Soft_Reset.
    SourceSoftReset,
    /// The sink sent Soft_Reset.
    SinkSoftReset,
    /// A Hard Reset; the meter does not tell who sent it.
    HardReset,
}

impl ProblemKind {
    /// `rejected`, `wait`, `not_supported`, `source_soft_reset`,
    /// `sink_soft_reset` or `hard_reset`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Wait => "wait",
            Self::NotSupported => "not_supported",
            Self::SourceSoftReset => "source_soft_reset",
            Self::SinkSoftReset => "sink_soft_reset",
            Self::HardReset => "hard_reset",
        }
    }
}

/// A problem, with every time it came: a sink that asks again and again for
/// what it does not get makes one.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Problem {
    pub kind: ProblemKind,
    /// What the source turned down; `None` for a reset.
    pub requested: Option<Requested>,
    pub count: usize,
    /// When it came first and last, on the timeline's axis.
    pub first_ms: u64,
    pub last_ms: u64,
}

impl Problem {
    /// What happened, for reading, without when and how often.
    pub fn text(&self) -> String {
        let requested = self
            .requested
            .as_ref()
            .map_or_else(|| "a request".to_owned(), Requested::what);
        match self.kind {
            ProblemKind::Rejected => format!("the charger refused {requested}"),
            ProblemKind::Wait => format!("the charger asked to wait with {requested}"),
            ProblemKind::NotSupported => format!("the charger does not support {requested}"),
            ProblemKind::SourceSoftReset => "the charger started the negotiation over (Soft_Reset)".to_owned(),
            ProblemKind::SinkSoftReset => "the device started the negotiation over (Soft_Reset)".to_owned(),
            ProblemKind::HardReset => "the connection was reset (Hard Reset)".to_owned(),
        }
    }

    fn same(&self, kind: ProblemKind, requested: Option<&Requested>) -> bool {
        self.kind == kind
            && match (&self.requested, requested) {
                (Some(own), Some(other)) => own.same_supply(other),
                (None, None) => true,
                _ => false,
            }
    }
}

/// The problems of a capture whose time lies in `range` on the timeline's
/// axis, in the order they first came.
pub fn problems(
    capture: &Capture,
    timeline: &Timeline,
    range: &RangeInclusive<u64>,
) -> Result<Vec<Problem>, crate::error::KMError> {
    let events = capture.pd_events()?;
    let inferred = RequestCapabilities::infer(&events);
    let links = PdLinks::new(
        timeline,
        EntryFilter {
            good_crc: false,
            diagnostics: false,
        },
    );
    let mut decoder = PdSessionDecoder::new();
    let mut contract = PdContract::default();
    // The latest Request on SOP: its event and what it asked for.
    let mut request: Option<(usize, Requested)> = None;
    let mut found: Vec<Problem> = Vec::new();
    for (index, (event, entry)) in events.iter().zip(timeline.pd_entries()).enumerate() {
        contract.observe(&decoder.decode_event(event));
        // The cable's plugs have their own resets and answers.
        let message = match entry.value.kind {
            PdLogKind::Message(message) if entry.value.sop.is_some_and(Sop::is_port) => Some(message),
            _ => None,
        };
        if message == Some(MessageType::Data(DataMessageType::Request)) {
            request = requested(&contract, &decoder, inferred.get(index)).map(|requested| (index, requested));
            continue;
        }
        let kind = match (entry.value.kind, message) {
            (PdLogKind::Link(PdLinkEvent::HardReset), _) => ProblemKind::HardReset,
            (_, Some(MessageType::Control(control))) => match (control, sender(&entry.value)) {
                (ControlMessageType::SoftReset, Lane::Sink) => ProblemKind::SinkSoftReset,
                (ControlMessageType::SoftReset, _) => ProblemKind::SourceSoftReset,
                (ControlMessageType::Reject, _) => ProblemKind::Rejected,
                (ControlMessageType::Wait, _) => ProblemKind::Wait,
                (ControlMessageType::NotSupported, _) => ProblemKind::NotSupported,
                _ => continue,
            },
            _ => continue,
        };
        let refused = match kind {
            ProblemKind::Rejected | ProblemKind::Wait | ProblemKind::NotSupported => {
                // These answer other questions too, a role swap or a VDM.
                let answers = links.link(index).and_then(|link| link.reply_to);
                match (&request, answers) {
                    (Some((asked, requested)), Some((to, _))) if *asked == to => Some(requested),
                    _ => continue,
                }
            }
            _ => None,
        };
        if !range.contains(&entry.time_ms) {
            continue;
        }
        match found.iter_mut().find(|problem| problem.same(kind, refused)) {
            Some(problem) => {
                problem.count += 1;
                problem.last_ms = entry.time_ms;
                if let (Some(own), Some(other)) = (&mut problem.requested, refused) {
                    own.absorb(other);
                }
            }
            None => found.push(Problem {
                kind,
                requested: refused.cloned(),
                count: 1,
                first_ms: entry.time_ms,
                last_ms: entry.time_ms,
            }),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Instant;
    use crate::summary::contracts::tests::{SOURCE_CAPABILITIES, capture_of, message, negotiation};
    use crate::{PdEvent, SampleRate, Timeline};

    fn found(events: &[PdEvent], range: RangeInclusive<u64>) -> Vec<Problem> {
        let samples: Vec<_> = (0..600)
            .map(|n| super::super::test_sample(n * 100, 9.0, -1.0))
            .collect();
        let mut timeline = Timeline::default();
        timeline.push_samples(&samples, SampleRate::Sps10);
        timeline.push_pd_events(events, Instant::now());
        problems(&capture_of(events), &timeline, &range).unwrap()
    }

    /// `kind count first last` of each.
    fn told(problems: &[Problem]) -> Vec<(&'static str, usize, u64, u64)> {
        problems
            .iter()
            .map(|problem| (problem.kind.name(), problem.count, problem.first_ms, problem.last_ms))
            .collect()
    }

    /// 9 V refused twice and put off once, PPS at two voltages refused, a
    /// reset from each side.
    fn quarrel() -> Vec<PdEvent> {
        let mut events = vec![message(1_000, SOURCE_CAPABILITIES)];
        for (at, rdo, answer) in [
            (2_000, "dc700323", "a403"), // PDO#2, Reject
            (3_000, "dc700323", "ac03"), // Wait
            (4_000, "2c840353", "a403"), // PPS PDO#5 at 9.00 V, Reject
            (5_000, "1e6e0353", "a403"), // at 8.78 V
            (6_000, "dc700323", "a403"),
        ] {
            events.push(message(at, &format!("8210{rdo}")));
            events.push(message(at + 5, answer));
        }
        events.push(message(7_000, "8d00")); // Soft_Reset from the sink
        events.push(message(7_005, "a303"));
        events.push(message(8_000, "ad03")); // and from the source
        events
    }

    #[test]
    fn refusals_of_the_same_supply_and_resets_make_a_line_each() {
        let problems = found(&quarrel(), 0..=u64::MAX);
        assert_eq!(
            told(&problems),
            [
                ("rejected", 2, 2_005, 6_005),
                ("wait", 1, 3_005, 3_005),
                ("rejected", 2, 4_005, 5_005),
                ("sink_soft_reset", 1, 7_000, 7_000),
                ("source_soft_reset", 1, 8_000, 8_000),
            ]
        );
        assert_eq!(
            problems[0].text(),
            "the charger refused PDO#2 Fixed 9V @ 3.0A (27W), operating current 2.20 A"
        );
        assert_eq!(
            problems[2].text(),
            "the charger refused PDO#5 PPS 5.0-11.0V @ 3.0A (33W), requested 8.78–9.00 V at 1.50–2.20 A"
        );
        assert_eq!(
            told(&found(&quarrel(), 5_000..=7_000)),
            [
                ("rejected", 1, 5_005, 5_005),
                ("rejected", 1, 6_005, 6_005),
                ("sink_soft_reset", 1, 7_000, 7_000),
            ],
            "only those in the interval"
        );
    }

    #[test]
    fn a_negotiation_that_went_well_has_no_problems() {
        let mut events = vec![message(1_000, SOURCE_CAPABILITIES)];
        events.extend(negotiation(2_000, "dc700323"));
        // A role swap turned down says nothing about power.
        events.push(message(3_000, "8900"));
        events.push(message(3_005, "a403"));
        assert_eq!(found(&events, 0..=u64::MAX), []);
    }
}
