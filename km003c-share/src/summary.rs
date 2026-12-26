//! What the service tells about a capture without the file: duration,
//! sample rates, PD message counts, identities and source capabilities.
//!
//! The summary is computed once at upload and stored as JSON next to the
//! capture. [`ANALYZER_VERSION`] says which version of this code produced
//! it; `km003c-share admin reanalyze` recomputes older summaries.
//!
//! The meter's serial number and UUID are in a file only when its recorder
//! chose to store them. They are never part of a summary.

use std::collections::{BTreeMap, BTreeSet};

use km003c_lib::capture::{Capture, CaptureError, ReadLimits};
use km003c_lib::pd_log::message_type_name;
use km003c_lib::pd_vdm::{discover_identity_from_wire, product_type_name, vendor_name};
use km003c_lib::{PdLogEntry, PdLogKind, Timeline};
use serde::{Deserialize, Serialize};
use usbpd::protocol_layer::message::data::vendor_defined::IdentityResponder;
use usbpd::protocol_layer::message::header::{
    DataMessageType, ExtendedMessageType, Header, MessageType, SpecificationRevision,
};

/// Version of the summary code. Raise it when a summary field is added or
/// computed differently, so `admin reanalyze` knows what to redo.
pub const ANALYZER_VERSION: i32 = 1;

/// The program that analyzes captures, as shown in the metadata.
pub const ANALYZER_NAME: &str = concat!("km003c-share ", env!("CARGO_PKG_VERSION"));

/// Distinct source capability sets kept in a summary; a capture with more
/// renegotiations lists the first ones.
const MAX_CAPABILITY_SETS: usize = 8;
/// Distinct Discover Identity answers kept in a summary.
const MAX_IDENTITIES: usize = 8;

/// Why a file was not accepted as a capture.
#[derive(Debug, thiserror::Error)]
pub enum AnalyzeError {
    #[error("not a valid .km003c recording: {0}")]
    Invalid(#[from] CaptureError),
    #[error("the recording's PD packets do not decode: {0}")]
    Pd(String),
    #[error("the recording holds no samples and no PD data")]
    Empty,
    #[error("the recording holds more data than an upload may")]
    TooLarge,
}

/// A summary of one capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub title: Option<String>,
    pub note: Option<String>,
    /// Meter model, such as `KM003C`.
    pub model: String,
    pub firmware: String,
    pub hardware: String,
    /// The program that recorded the capture, such as `km003c-rs 0.4.0`.
    pub software: String,
    /// Host time when recording started, in Unix milliseconds; zero when
    /// the recorder did not know.
    pub started_unix_ms: u64,
    /// The file ended early and was read up to its last complete chunk.
    pub truncated: bool,
    /// From the first to the last sample, status block or PD event.
    pub duration_ms: u64,
    /// Measurements after repeated samples are dropped.
    pub sample_count: usize,
    pub sample_rates: Vec<SampleRateCount>,
    /// PD status blocks: VBUS, IBUS and CC at the PD packet rate.
    pub pd_status_count: usize,
    pub pd: PdSummary,
}

/// AdcQueue samples recorded at one rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleRateCount {
    pub samples_per_second: u32,
    pub samples: usize,
}

/// The PD traffic of a capture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdSummary {
    /// Every PD log entry: messages, connects, resets and errors.
    pub event_count: usize,
    /// Wire messages, by the name the USB PD specification gives the type,
    /// such as `Request` or `GoodCRC`.
    pub messages: BTreeMap<String, u64>,
    /// Everything that is not a wire message: `Connect`, `Hard Reset`,
    /// receive errors, chunk progress, messages that did not decode.
    pub other_events: BTreeMap<String, u64>,
    /// Specification revisions in the message headers, such as `3.x`.
    pub revisions: Vec<String>,
    /// Discover Identity answers.
    pub identities: Vec<IdentitySummary>,
    /// Distinct source capability sets, in the order first seen.
    pub source_capabilities: Vec<CapabilitySet>,
}

/// One Discover Identity answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySummary {
    /// `port partner` (SOP) or `cable plug` (SOP', SOP'').
    pub responder: String,
    pub sop: String,
    /// USB vendor ID as `0x1234`.
    pub vid: String,
    /// USB product ID as `0x1234`.
    pub pid: String,
    /// The vendor's name from the USB ID Repository, when listed.
    pub vendor: Option<String>,
    /// Such as `Passive cable` or `Power brick`.
    pub product_type: String,
}

/// One Source_Capabilities or EPR_Source_Capabilities message's PDOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySet {
    /// `SPR` or `EPR`.
    pub range: String,
    /// One line per PDO, such as `PDO[2]: Fixed 9V @ 3.0A (27W)`.
    pub pdos: Vec<String>,
}

/// How far an uploaded file may expand when read: about an hour at 1000
/// SPS, beyond any upload the duration limit lets through, yet small enough
/// to decode without trouble. A crafted file that declares more is refused
/// before it is decoded.
pub const READ_LIMITS: ReadLimits = ReadLimits { max_rows: 4 << 20 };

/// Parse a capture and summarize it.
pub fn analyze(bytes: &[u8]) -> Result<CaptureSummary, AnalyzeError> {
    let capture = Capture::read_with_limits(bytes, READ_LIMITS).map_err(|error| match error {
        CaptureError::TooLarge { .. } => AnalyzeError::TooLarge,
        error => AnalyzeError::Invalid(error),
    })?;
    summarize(&capture)
}

/// Summarize a parsed capture.
pub fn summarize(capture: &Capture) -> Result<CaptureSummary, AnalyzeError> {
    let timeline = Timeline::from_capture(capture).map_err(|error| AnalyzeError::Pd(error.to_string()))?;
    let Some(range) = timeline.time_range_ms() else {
        return Err(AnalyzeError::Empty);
    };
    let mut rates = BTreeMap::new();
    for block in &capture.adc_blocks {
        *rates.entry(block.rate.hz()).or_insert(0) += block.samples.len();
    }
    let metadata = &capture.metadata;
    Ok(CaptureSummary {
        title: metadata.title.clone(),
        note: metadata.note.clone(),
        model: metadata.model.clone(),
        firmware: metadata.firmware.clone(),
        hardware: metadata.hardware.clone(),
        software: metadata.software.clone(),
        started_unix_ms: metadata.started_unix_ms,
        truncated: capture.truncated,
        duration_ms: range.end() - range.start(),
        sample_count: timeline.samples().len(),
        sample_rates: rates
            .into_iter()
            .map(|(samples_per_second, samples)| SampleRateCount {
                samples_per_second,
                samples,
            })
            .collect(),
        pd_status_count: timeline.statuses().len(),
        pd: summarize_pd(timeline.pd_entries().iter().map(|timed| &timed.value)),
    })
}

fn summarize_pd<'a>(entries: impl Iterator<Item = &'a PdLogEntry>) -> PdSummary {
    let mut summary = PdSummary::default();
    let mut revisions = BTreeSet::new();
    for entry in entries {
        summary.event_count += 1;
        let message_type = match entry.kind {
            PdLogKind::Message(message_type) => message_type,
            PdLogKind::Chunk(extended) => {
                let name = format!("{} chunk", message_type_name(MessageType::Extended(extended)));
                *summary.other_events.entry(name).or_default() += 1;
                continue;
            }
            PdLogKind::ParseError => {
                *summary.other_events.entry("Undecoded message".into()).or_default() += 1;
                continue;
            }
            PdLogKind::Connect { .. }
            | PdLogKind::Disconnect { .. }
            | PdLogKind::Link(_)
            | PdLogKind::UnknownStatus { .. } => {
                *summary.other_events.entry(entry.title.clone()).or_default() += 1;
                continue;
            }
        };
        *summary
            .messages
            .entry(message_type_name(message_type).to_string())
            .or_default() += 1;
        if let Some(revision) = revision(entry) {
            revisions.insert(revision);
        }
        match message_type {
            MessageType::Data(DataMessageType::SourceCapabilities) => add_capabilities(&mut summary, "SPR", entry),
            MessageType::Extended(ExtendedMessageType::EprSourceCapabilities) => {
                add_capabilities(&mut summary, "EPR", entry);
            }
            MessageType::Data(DataMessageType::VendorDefined) => add_identity(&mut summary, entry),
            _ => {}
        }
    }
    summary.revisions = revisions.into_iter().collect();
    summary
}

/// The specification revision in a wire message's header.
fn revision(entry: &PdLogEntry) -> Option<String> {
    let bytes = entry.raw.get(..2)?;
    let header = Header(u16::from_le_bytes([bytes[0], bytes[1]]));
    Some(
        match header.spec_revision().ok()? {
            SpecificationRevision::R1_0 => "1.0",
            SpecificationRevision::R2_0 => "2.0",
            SpecificationRevision::R3_X => "3.x",
        }
        .to_string(),
    )
}

fn add_capabilities(summary: &mut PdSummary, range: &str, entry: &PdLogEntry) {
    // The first detail line is a heading such as `[SPR Source Capabilities]`.
    let pdos: Vec<String> = entry
        .details
        .iter()
        .filter(|line| !line.starts_with('['))
        .cloned()
        .collect();
    let set = CapabilitySet {
        range: range.to_string(),
        pdos,
    };
    if !set.pdos.is_empty()
        && summary.source_capabilities.len() < MAX_CAPABILITY_SETS
        && !summary.source_capabilities.contains(&set)
    {
        summary.source_capabilities.push(set);
    }
}

fn add_identity(summary: &mut PdSummary, entry: &PdLogEntry) {
    let Some(sop) = entry.sop else { return };
    let Some(ack) = discover_identity_from_wire(sop, &entry.raw) else {
        return;
    };
    let vid = ack.id_header.usb_vendor_id();
    let identity = IdentitySummary {
        responder: match ack.responder {
            IdentityResponder::PortPartner => "port partner",
            IdentityResponder::CablePlug => "cable plug",
        }
        .to_string(),
        sop: sop.to_string(),
        vid: format!("0x{vid:04X}"),
        pid: format!("0x{:04X}", ack.product.usb_product_id()),
        vendor: vendor_name(vid).map(str::to_string),
        product_type: product_type_name(&ack),
    };
    if summary.identities.len() < MAX_IDENTITIES && !summary.identities.contains(&identity) {
        summary.identities.push(identity);
    }
}

/// Message types worth naming in a link preview, in the order shown.
const NOTABLE_MESSAGES: [&str; 6] = [
    "Request",
    "EPR_Request",
    "Reject",
    "Wait",
    "Not_Supported",
    "Soft_Reset",
];

impl CaptureSummary {
    /// A short title for link previews, such as
    /// `phone-live · 22 s · 3× Request, 1× Reject`.
    pub fn headline(&self, name: Option<&str>) -> String {
        let label = self
            .title
            .as_deref()
            .or(name)
            .filter(|label| !label.trim().is_empty())
            .unwrap_or("KM003C recording");
        let mut parts = vec![label.trim().to_string(), format_duration(self.duration_ms)];
        let mut counts: Vec<String> = NOTABLE_MESSAGES
            .iter()
            .filter_map(|&name| self.pd.messages.get(name).map(|count| format!("{count}× {name}")))
            .collect();
        if let Some(count) = self.pd.other_events.get("Hard Reset") {
            counts.push(format!("{count}× Hard Reset"));
        }
        counts.truncate(4);
        if !counts.is_empty() {
            parts.push(counts.join(", "));
        }
        parts.join(" · ")
    }

    /// A longer line for link previews: meter, samples and offered power.
    pub fn description(&self) -> String {
        let mut parts = vec![format!(
            "USB PD recording from a {} (firmware {})",
            self.model, self.firmware
        )];
        let messages: u64 = self.pd.messages.values().sum();
        parts.push(format!("{messages} PD messages, {} samples", self.sample_count));
        if let Some(identity) = self
            .pd
            .identities
            .iter()
            .find(|identity| identity.responder == "port partner")
        {
            let vendor = identity.vendor.as_deref().unwrap_or(&identity.vid);
            parts.push(format!("{} from {vendor}", identity.product_type));
        }
        if let Some(set) = self.pd.source_capabilities.first() {
            let offers: Vec<&str> = set
                .pdos
                .iter()
                .map(|line| line.split_once(": ").map_or(line.as_str(), |(_, pdo)| pdo))
                .collect();
            parts.push(format!("Source offers {}", offers.join(", ")));
        }
        if let Some(note) = &self.note {
            parts.push(note.clone());
        }
        parts.join(". ")
    }
}

/// `850 ms`, `22 s` or `3 min 5 s`.
pub fn format_duration(duration_ms: u64) -> String {
    let seconds = (duration_ms + 500) / 1000;
    match seconds {
        0 => format!("{duration_ms} ms"),
        1..60 => format!("{seconds} s"),
        _ if seconds.is_multiple_of(60) => format!("{} min", seconds / 60),
        _ => format!("{} min {} s", seconds / 60, seconds % 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEGOTIATION: &[u8] = include_bytes!("../tests/fixtures/negotiation.km003c");
    const PHONE: &[u8] = include_bytes!("../tests/fixtures/phone-live.km003c");

    #[test]
    fn summarizes_the_synthetic_negotiation() {
        let summary = analyze(NEGOTIATION).unwrap();
        assert_eq!(summary.title.as_deref(), Some("synthetic negotiation"));
        assert_eq!(summary.model, "KM003C");
        assert_eq!(summary.firmware, "2.0.7");
        assert_eq!(summary.hardware, "2.1");
        assert!(!summary.truncated);
        assert_eq!(summary.duration_ms, 29_999);
        assert_eq!(
            summary.sample_rates,
            vec![SampleRateCount {
                samples_per_second: 1000,
                samples: 30_000
            }]
        );
        let messages = &summary.pd.messages;
        assert_eq!(messages.get("Source_Capabilities"), Some(&1));
        assert_eq!(messages.get("Request"), Some(&2));
        assert_eq!(messages.get("Accept"), Some(&1));
        assert_eq!(messages.get("PS_RDY"), Some(&1));
        assert_eq!(messages.get("Reject"), Some(&1));
        assert_eq!(messages.get("Soft_Reset"), Some(&1));
        assert_eq!(messages.get("GoodCRC"), Some(&4));
        assert_eq!(summary.pd.event_count, 11);
        assert_eq!(summary.pd.source_capabilities.len(), 1);
        let pdos = &summary.pd.source_capabilities[0].pdos;
        assert_eq!(pdos.len(), 6);
        assert_eq!(pdos[1], "PDO[2]: Fixed 9V @ 3.0A (27W)");
        assert!(summary.pd.identities.is_empty());
        assert_eq!(
            summary.headline(None),
            "synthetic negotiation · 30 s · 2× Request, 1× Reject, 1× Soft_Reset"
        );
    }

    #[test]
    fn summarizes_the_phone_negotiation() {
        let summary = analyze(PHONE).unwrap();
        assert_eq!(summary.title, None);
        assert_eq!(summary.duration_ms, 22_284);
        assert_eq!(
            summary.sample_rates,
            vec![SampleRateCount {
                samples_per_second: 50,
                samples: 1114
            }]
        );
        assert_eq!(summary.pd.other_events.get("Connect"), Some(&1));
        assert_eq!(summary.pd.messages.get("Request"), Some(&16));
        assert_eq!(summary.pd.messages.get("Accept"), Some(&16));
        assert_eq!(summary.pd.messages.get("GoodCRC"), Some(&57));
        assert_eq!(summary.pd.messages.get("Not_Supported"), Some(&2));
        assert!(summary.pd.revisions.contains(&"3.x".to_string()));

        let cable = summary
            .pd
            .identities
            .iter()
            .find(|identity| identity.responder == "cable plug")
            .unwrap();
        assert_eq!(cable.vid, "0x060F");
        assert_eq!(cable.sop, "SOP'");
        assert_eq!(cable.product_type, "Passive cable");
        let brick = summary
            .pd
            .identities
            .iter()
            .find(|identity| identity.responder == "port partner")
            .unwrap();
        assert_eq!((brick.vid.as_str(), brick.pid.as_str()), ("0x29CF", "0x7209"));
        assert_eq!(brick.product_type, "Power brick");

        let spr = &summary.pd.source_capabilities[0];
        assert_eq!(spr.range, "SPR");
        assert_eq!(spr.pdos[4], "PDO[5]: Fixed 20V @ 5.0A (100W)");
        assert!(summary.headline(Some("phone-live")).starts_with("phone-live · 22 s · "));
        assert!(summary.description().contains("Power brick"));
    }

    #[test]
    fn summaries_never_carry_the_meter_identity() {
        let mut capture = Capture::read(PHONE).unwrap();
        capture.metadata.serial = Some("SERIAL-0123456789".into());
        capture.metadata.uuid = Some("UUID-0123456789".into());
        let mut writer =
            km003c_lib::capture::CaptureWriter::new(std::io::Cursor::new(Vec::new()), &capture.metadata, false)
                .unwrap();
        writer.write_capture(&capture).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert_eq!(
            Capture::read(&bytes).unwrap().metadata.serial.as_deref(),
            Some("SERIAL-0123456789")
        );

        let json = serde_json::to_string(&analyze(&bytes).unwrap()).unwrap();
        assert!(!json.contains("0123456789"), "{json}");
        assert!(!json.contains("serial"));
        assert!(!json.contains("uuid"));
    }

    #[test]
    fn rejects_files_that_are_not_captures() {
        assert!(matches!(analyze(b"hello"), Err(AnalyzeError::Invalid(_))));
        assert!(matches!(analyze(&NEGOTIATION[..64]), Err(AnalyzeError::Invalid(_))));
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(450), "450 ms");
        assert_eq!(format_duration(22_284), "22 s");
        assert_eq!(format_duration(120_000), "2 min");
        assert_eq!(format_duration(185_400), "3 min 5 s");
    }
}
