//! Choosing which PD messages text shows: by type (`--type`), and runs of
//! identical exchanges, such as a PPS sink's Request repeated every few
//! seconds with its Accept and PS_RDY, folded into one line (`--collapse`).

use km003c_lib::pd_log::message_type_name;
use km003c_lib::usbpd::protocol_layer::message::header::{
    ControlMessageType, DataMessageType, ExtendedMessageType, MessageType,
};
use km003c_lib::{PdLinkEvent, PdLogEntry, PdLogKind};

/// The kinds of PD log entries that are not messages, as `PdRecord::kind`
/// names them.
const EVENT_KINDS: [&str; 8] = [
    "connect",
    "disconnect",
    "hard_reset",
    "cable_reset",
    "transmit_retry",
    "receive_error",
    "unknown_status",
    "parse_error",
];

/// Every name `--type` takes: the message types as the USB PD specification
/// spells them, then the other entries' kinds.
pub fn type_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    for code in 0..32u8 {
        for message_type in [
            MessageType::Control(ControlMessageType::from(code)),
            MessageType::Data(DataMessageType::from(code)),
            MessageType::Extended(ExtendedMessageType::from(code)),
        ] {
            let name = message_type_name(message_type);
            if name != "Reserved" && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names.extend(EVENT_KINDS);
    names
}

/// Case, `_` and `-` do not matter in a type name.
fn normalized(name: &str) -> String {
    name.chars()
        .filter(|character| !matches!(character, '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// A `--type` value as the name [`entry_type`] gives, such as `PS_RDY` for
/// `ps-rdy`.
pub fn parse_type(name: &str) -> Result<String, String> {
    let wanted = normalized(name);
    type_names()
        .into_iter()
        .find(|known| normalized(known) == wanted)
        .map(str::to_owned)
        .ok_or_else(|| format!("unknown PD message type `{name}`; known: {}", type_names().join(", ")))
}

/// The type of a PD log entry: its message type, such as `Request`, or for
/// the other entries their kind, such as `connect`.
pub fn entry_type(entry: &PdLogEntry) -> &'static str {
    match entry.kind {
        PdLogKind::Message(message_type) => message_type_name(message_type),
        PdLogKind::Chunk(extended) => message_type_name(MessageType::Extended(extended)),
        PdLogKind::Connect { .. } => "connect",
        PdLogKind::Disconnect { .. } => "disconnect",
        PdLogKind::Link(PdLinkEvent::HardReset) => "hard_reset",
        PdLogKind::Link(PdLinkEvent::CableReset) => "cable_reset",
        PdLogKind::Link(PdLinkEvent::TransmitRetry) => "transmit_retry",
        PdLogKind::Link(PdLinkEvent::ReceiveError(_)) => "receive_error",
        PdLogKind::UnknownStatus { .. } => "unknown_status",
        PdLogKind::ParseError => "parse_error",
    }
}

/// Whether `entry` is one of `types`; every entry is when none are given.
pub fn type_matches(types: &[String], entry: &PdLogEntry) -> bool {
    types.is_empty() || types.iter().any(|name| name == entry_type(entry))
}

/// What makes two messages the same within a run: who sent what to whom,
/// with the same bytes apart from the message ID, which counts up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    sop: Option<String>,
    sent_by_meter: bool,
    title: String,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn new(entry: &PdLogEntry) -> Self {
        let mut bytes = entry.raw.to_vec();
        if matches!(
            entry.kind,
            PdLogKind::Message(_) | PdLogKind::Chunk(_) | PdLogKind::ParseError
        ) && bytes.len() >= 2
        {
            // MessageID is bits 9..=11 of the little-endian header.
            bytes[1] &= !0b0000_1110;
        }
        Self {
            sop: entry.sop.map(|sop| sop.to_string()),
            sent_by_meter: entry.sent_by_meter,
            title: entry.title.clone(),
            bytes,
        }
    }
}

/// What [`Collapser`] lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown<T> {
    /// Show this message.
    Item(T),
    /// The exchange shown last came `count` more times, the first of them
    /// at `first_ms` and the last ending at `last_ms`.
    Repeats {
        count: usize,
        first_ms: u64,
        last_ms: u64,
        /// The title of the exchange's first message, such as `Request`.
        title: String,
        /// Whether the exchange has more than one message shown.
        exchange: bool,
    },
}

impl<T> Shown<T> {
    /// The repeats line after the time, as text shows it.
    pub fn repeats_text(count: usize, title: &str, exchange: bool, until: &str) -> String {
        let what = if exchange { " exchange" } else { "" };
        if count == 1 {
            format!("… the same {title}{what} once more")
        } else {
            format!("… the same {title}{what} {count} more times, until {until}")
        }
    }
}

/// Folds runs of identical exchanges: the first is shown whole, the rest
/// become one [`Shown::Repeats`] when the run ends.
///
/// An exchange starts with a message that answers none before it, such as
/// a Request, and goes on with the answers, such as Accept and PS_RDY. It
/// works as messages arrive, so it serves a live stream as well as a
/// capture: an exchange that starts like the last one is held back until it
/// either completes the same way, and joins the run, or turns out
/// different, and is shown.
#[derive(Debug)]
pub struct Collapser<T> {
    /// The exchange shown last, by message.
    shown: Vec<Signature>,
    title: String,
    /// The exchange that so far matches it, held back with the times.
    held: Option<Vec<(T, u64)>>,
    /// The run of repeats so far: how many, the first time and the last.
    run: Option<(usize, u64, u64)>,
}

impl<T> Default for Collapser<T> {
    fn default() -> Self {
        Self {
            shown: Vec::new(),
            title: String::new(),
            held: None,
            run: None,
        }
    }
}

impl<T> Collapser<T> {
    /// Take the next message shown, at `time_ms`; `starts` tells whether it
    /// begins an exchange rather than answering the one before.
    pub fn push(&mut self, item: T, time_ms: u64, signature: Signature, starts: bool, out: &mut Vec<Shown<T>>) {
        if starts {
            self.close(out);
            if self.shown.first() == Some(&signature) {
                self.held = Some(vec![(item, time_ms)]);
            } else {
                self.end_run(out);
                self.title.clone_from(&signature.title);
                self.shown = vec![signature];
                out.push(Shown::Item(item));
            }
            return;
        }
        match self.held.take() {
            None => {
                if self.shown.is_empty() {
                    self.title.clone_from(&signature.title);
                }
                self.shown.push(signature);
                out.push(Shown::Item(item));
            }
            Some(mut held) => {
                if self.shown.get(held.len()) == Some(&signature) {
                    held.push((item, time_ms));
                    self.held = Some(held);
                } else {
                    // Different after all: show what was held back and this.
                    self.shown.truncate(held.len());
                    self.shown.push(signature);
                    self.end_run(out);
                    out.extend(held.into_iter().map(|(item, _)| Shown::Item(item)));
                    out.push(Shown::Item(item));
                }
            }
        }
    }

    /// End the stream: an exchange held back and a run come out.
    pub fn finish(&mut self, out: &mut Vec<Shown<T>>) {
        self.close(out);
        self.end_run(out);
    }

    /// The exchange held back ends: it joins the run if it was whole, else
    /// it is shown.
    fn close(&mut self, out: &mut Vec<Shown<T>>) {
        let Some(held) = self.held.take() else { return };
        let (Some(&(_, first)), Some(&(_, last))) = (held.first(), held.last()) else {
            return;
        };
        if held.len() == self.shown.len() {
            let run = self.run.get_or_insert((0, first, last));
            run.0 += 1;
            run.2 = last;
        } else {
            self.shown.truncate(held.len());
            self.end_run(out);
            out.extend(held.into_iter().map(|(item, _)| Shown::Item(item)));
        }
    }

    fn end_run(&mut self, out: &mut Vec<Shown<T>>) {
        if let Some((count, first_ms, last_ms)) = self.run.take() {
            out.push(Shown::Repeats {
                count,
                first_ms,
                last_ms,
                title: self.title.clone(),
                exchange: self.shown.len() > 1,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use km003c_lib::{DeviceTime, PdEvent, PdEventData, PdLogger, Sop};

    fn entry(wire_hex: &str) -> PdLogEntry {
        PdLogger::new().log_event(&PdEvent {
            timestamp: DeviceTime::from_millis(0),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire_hex).unwrap().into(),
            },
        })
    }

    #[test]
    fn type_names_are_the_specifications() {
        let names = type_names();
        for name in [
            "Request",
            "Source_Capabilities",
            "PS_RDY",
            "GoodCRC",
            "EPR_Request",
            "connect",
        ] {
            assert!(names.contains(&name), "{name}");
        }
        assert!(!names.contains(&"Reserved"));
        assert_eq!(parse_type("ps-rdy").unwrap(), "PS_RDY");
        assert_eq!(parse_type("source_capabilities").unwrap(), "Source_Capabilities");
        assert_eq!(parse_type("HARD_RESET").unwrap(), "hard_reset");
        assert!(parse_type("Requests").is_err());
    }

    #[test]
    fn types_select_entries() {
        let request = entry("8210dc700323");
        let accept = entry("a303");
        let types = vec!["Request".to_owned(), "Source_Capabilities".to_owned()];
        assert!(type_matches(&types, &request));
        assert!(!type_matches(&types, &accept));
        assert!(type_matches(&[], &accept));
        assert_eq!(entry_type(&accept), "Accept");
    }

    #[test]
    fn the_message_id_does_not_tell_messages_apart() {
        // Accept with IDs 1 and 2; PPS Requests for 9.08 V and 9.10 V.
        assert_eq!(Signature::new(&entry("a303")), Signature::new(&entry("a305")));
        assert_eq!(
            Signature::new(&entry("82162c840353")),
            Signature::new(&entry("821a2c840353"))
        );
        assert_ne!(
            Signature::new(&entry("821c208c0353")),
            Signature::new(&entry("8212208e0353"))
        );
    }

    /// Run messages given as (time, wire, starts) through a collapser.
    fn collapse(messages: &[(u64, &str, bool)]) -> Vec<Shown<u64>> {
        let mut collapser = Collapser::default();
        let mut out = Vec::new();
        for &(time, wire, starts) in messages {
            collapser.push(time, time, Signature::new(&entry(wire)), starts, &mut out);
        }
        collapser.finish(&mut out);
        out
    }

    /// A PPS keep-alive: Request for 9.08 V / 1.60 A, Accept, PS_RDY, with
    /// the message IDs counting up.
    fn keep_alive(at: u64, id: u8) -> [(u64, String, bool); 3] {
        let id = u16::from(id % 8) << 9;
        let header = |base: u16| hex::encode((base | id).to_le_bytes());
        [
            (at, format!("{}208c0353", header(0x1082)), true),
            (at + 12, header(0x01a3), false),
            (at + 35, header(0x01a6), false),
        ]
    }

    #[test]
    fn identical_exchanges_fold_into_one_line() {
        let mut owned = Vec::new();
        for n in 0..5u8 {
            owned.extend(keep_alive(1_000 + u64::from(n) * 8_000, n * 2));
        }
        // A different request ends the run.
        owned.push((50_000, "8212208e0353".to_owned(), true));
        let messages: Vec<_> = owned
            .iter()
            .map(|(time, wire, starts)| (*time, wire.as_str(), *starts))
            .collect();
        let out = collapse(&messages);
        assert_eq!(
            out,
            [
                Shown::Item(1_000),
                Shown::Item(1_012),
                Shown::Item(1_035),
                Shown::Repeats {
                    count: 4,
                    first_ms: 9_000,
                    last_ms: 33_035,
                    title: "Request".to_owned(),
                    exchange: true,
                },
                Shown::Item(50_000),
            ]
        );
    }

    #[test]
    fn an_exchange_that_ends_differently_is_shown() {
        let mut owned = Vec::new();
        owned.extend(keep_alive(1_000, 0));
        owned.extend(keep_alive(9_000, 2));
        // The same Request, rejected this time.
        owned.push((17_000, "8218208c0353".to_owned(), true));
        owned.push((17_012, "a409".to_owned(), false));
        // And one cut short: no PS_RDY.
        owned.push((25_000, "821c208c0353".to_owned(), true));
        owned.push((25_012, "a30b".to_owned(), false));
        let messages: Vec<_> = owned
            .iter()
            .map(|(time, wire, starts)| (*time, wire.as_str(), *starts))
            .collect();
        let times: Vec<_> = collapse(&messages)
            .into_iter()
            .map(|shown| match shown {
                Shown::Item(time) => time,
                Shown::Repeats { count, .. } => 1_000_000 + count as u64,
            })
            .collect();
        assert_eq!(times, [1_000, 1_012, 1_035, 1_000_001, 17_000, 17_012, 25_000, 25_012]);
    }

    #[test]
    fn single_messages_fold_too() {
        let out = collapse(&[(1, "a303", true), (2, "a305", true), (3, "a307", true)]);
        assert_eq!(out.len(), 2);
        assert!(matches!(
            &out[1],
            Shown::Repeats {
                count: 2,
                first_ms: 2,
                last_ms: 3,
                exchange: false,
                ..
            }
        ));
        assert_eq!(
            Shown::<u64>::repeats_text(2, "Accept", false, "[3.000s]"),
            "… the same Accept 2 more times, until [3.000s]"
        );
        assert_eq!(
            Shown::<u64>::repeats_text(1, "Request", true, "[3.000s]"),
            "… the same Request exchange once more"
        );
    }
}
