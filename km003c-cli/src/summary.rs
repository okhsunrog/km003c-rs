//! What `km003c inspect` sums up from a capture: VBUS, current and power,
//! charge and energy over the whole capture, and the same for each PD
//! contract in turn.
//!
//! A contract runs from an accepted Request to the next Request accepted
//! for a different PDO, or to a Disconnect, Hard Reset or Soft_Reset. A
//! PPS sink requests again every few seconds and moves the voltage in
//! 20 mV steps: that stays one contract while the same PDO stays selected,
//! with the range of what it requested.

use std::collections::VecDeque;
use std::ops::Range;

use km003c_lib::capture::Capture;
use km003c_lib::pd_log::{Inferred, RdoKind, RdoReading, RequestCapabilities, format_pdo};
use km003c_lib::uom::si::electric_current::milliampere;
use km003c_lib::uom::si::electric_potential::millivolt;
use km003c_lib::uom::si::power::milliwatt;
use km003c_lib::usbpd::protocol_layer::message::data::request::{Avs, FixedVariableSupply, PowerSource};
use km003c_lib::usbpd::protocol_layer::message::data::source_capabilities::PowerDataObject;
use km003c_lib::usbpd::protocol_layer::message::header::{ControlMessageType, DataMessageType, MessageType};
use km003c_lib::{
    DecodedPdEvent, MeasurementSample, PdContract, PdContractStage, PdLinkEvent, PdRequest, PdSessionDecoder, Timed,
    Timeline,
};
use serde_json::{Value, json};

use crate::time::Clock;

/// The longest interval integrated, as `MeasurementAccumulator` does: past
/// it the samples on either side say too little about what flowed between.
const MAX_INTEGRATED_GAP_US: u64 = 32_767_000;
const MICROSECONDS_PER_HOUR: f64 = 3.6e9;

/// The lowest, mean and highest value of a quantity, in µ-units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spread {
    pub min: i64,
    pub mean: f64,
    pub max: i64,
}

impl Spread {
    fn json(self) -> Value {
        json!({"min": self.min, "mean": self.mean, "max": self.max})
    }

    /// `min 8.950  mean 8.974  max 9.002 V`, from µ-units.
    pub fn text(self, unit: &str) -> String {
        format!(
            "min {:.3}  mean {:.3}  max {:.3} {unit}",
            self.min as f64 / 1e6,
            self.mean / 1e6,
            self.max as f64 / 1e6
        )
    }
}

/// VBUS, current and power over a stretch of samples, with what flowed.
///
/// Means are over time: charge, energy and VBUS integrate with the
/// trapezoidal rule over the meter's clock, the way the recordings'
/// cumulative columns do, so the mean power times the duration is the
/// energy. Signs are as measured: net charge and energy are negative when
/// the current is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stats {
    pub samples: usize,
    /// From the first sample to the one closing the stretch.
    pub duration_us: u64,
    pub vbus_uv: Spread,
    pub ibus_ua: Spread,
    pub power_uw: Spread,
    pub charge_uah: f64,
    pub energy_uwh: f64,
    pub charge_throughput_uah: f64,
    pub energy_throughput_uwh: f64,
    /// Means over time of CC1, CC2, D+ and D−, in µV.
    pub lines_uv: [f64; 4],
}

impl Stats {
    /// The samples at `range` of `samples`. Each interval between two
    /// samples belongs to the stretch of its first, so the stretches of
    /// consecutive ranges add up to the whole: the sample after the range,
    /// when there is one, closes its last interval.
    pub fn over(samples: &VecDeque<Timed<MeasurementSample>>, range: Range<usize>) -> Option<Self> {
        let first = samples.get(range.start)?;
        let end = range.end.min(samples.len());
        if end <= range.start {
            return None;
        }
        let closing = range.end.min(samples.len() - 1);
        let mut spreads = [(i64::MAX, i64::MIN); 3];
        for sample in samples.range(range.start..end) {
            let values = [sample.value.vbus_uv, sample.value.ibus_ua, sample.value.power_uw];
            for (spread, value) in spreads.iter_mut().zip(values) {
                *spread = (spread.0.min(value), spread.1.max(value));
            }
        }
        // ∫ value dt in µ-units × µs, and the time integrated: VBUS, IBUS,
        // power, CC1, CC2, D+ and D−.
        let values = |sample: &MeasurementSample| {
            [
                sample.vbus_uv,
                sample.ibus_ua,
                sample.power_uw,
                sample.cc1_uv,
                sample.cc2_uv,
                sample.dp_uv,
                sample.dm_uv,
            ]
        };
        let mut integrals = [0.0f64; 7];
        let mut integrated_us = 0u64;
        for index in range.start..closing {
            let (a, b) = (&samples[index].value, &samples[index + 1].value);
            let dt = b.elapsed_us.saturating_sub(a.elapsed_us);
            if dt == 0 || dt > MAX_INTEGRATED_GAP_US {
                continue;
            }
            integrated_us += dt;
            for (integral, (left, right)) in integrals.iter_mut().zip(values(a).into_iter().zip(values(b))) {
                *integral += (left + right) as f64 / 2.0 * dt as f64;
            }
        }
        let last = &samples[closing].value;
        let first = &first.value;
        let count = end - range.start;
        let mean = |index: usize, values: &mut dyn Iterator<Item = i64>| {
            if integrated_us > 0 {
                integrals[index] / integrated_us as f64
            } else {
                values.map(|value| value as f64).sum::<f64>() / count as f64
            }
        };
        let window = || samples.range(range.start..end).map(|sample| &sample.value);
        let spread = |index: usize, mean: f64| Spread {
            min: spreads[index].0,
            mean,
            max: spreads[index].1,
        };
        Some(Self {
            samples: count,
            duration_us: last.elapsed_us.saturating_sub(first.elapsed_us),
            vbus_uv: spread(0, mean(0, &mut window().map(|sample| sample.vbus_uv))),
            ibus_ua: spread(1, mean(1, &mut window().map(|sample| sample.ibus_ua))),
            power_uw: spread(2, mean(2, &mut window().map(|sample| sample.power_uw))),
            charge_uah: integrals[1] / MICROSECONDS_PER_HOUR,
            energy_uwh: integrals[2] / MICROSECONDS_PER_HOUR,
            charge_throughput_uah: last.charge_throughput_uah - first.charge_throughput_uah,
            energy_throughput_uwh: last.energy_throughput_uwh - first.energy_throughput_uwh,
            lines_uv: [3, 4, 5, 6].map(|index| mean(index, &mut window().map(|sample| values(sample)[index]))),
        })
    }

    pub fn json(&self) -> Value {
        json!({
            "samples": self.samples,
            "duration_us": self.duration_us,
            "vbus_uv": self.vbus_uv.json(),
            "ibus_ua": self.ibus_ua.json(),
            "power_uw": self.power_uw.json(),
            "charge_uah": self.charge_uah,
            "energy_uwh": self.energy_uwh,
            "charge_throughput_uah": self.charge_throughput_uah,
            "energy_throughput_uwh": self.energy_throughput_uwh,
        })
    }

    /// Whether current flowed both ways, so that the throughput differs
    /// from the net amount.
    pub fn both_ways(&self) -> bool {
        (self.charge_throughput_uah - self.charge_uah.abs()).abs() > 1e-3 * self.charge_throughput_uah.max(1.0)
    }

    /// The means and what flowed, on one line: `8.974 V, -0.714 A, -6.411 W
    /// on average; -5.230 mAh, -0.0470 Wh`.
    pub fn line(&self) -> String {
        format!(
            "{:.3} V, {:.3} A, {:.3} W on average; {:.3} mAh, {:.4} Wh",
            self.vbus_uv.mean / 1e6,
            self.ibus_ua.mean / 1e6,
            self.power_uw.mean / 1e6,
            self.charge_uah / 1e3,
            self.energy_uwh / 1e6
        )
    }
}

/// The lowest and highest of a value seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub min: u32,
    pub max: u32,
}

impl Extent {
    const fn of(value: u32) -> Self {
        Self { min: value, max: value }
    }

    fn widen(&mut self, value: u32) {
        self.min = self.min.min(value);
        self.max = self.max.max(value);
    }

    fn widen_with(this: &mut Option<Self>, other: Option<Self>) {
        match (this.as_mut(), other) {
            (Some(this), Some(other)) => {
                this.widen(other.min);
                this.widen(other.max);
            }
            (None, other) => *this = other,
            (Some(_), None) => {}
        }
    }

    /// `8.44–9.42 V`, or `9.00 V`, from milli-units.
    fn text(self, unit: &str) -> String {
        if self.min == self.max {
            format!("{:.2} {unit}", f64::from(self.min) / 1e3)
        } else {
            format!(
                "{:.2}–{:.2} {unit}",
                f64::from(self.min) / 1e3,
                f64::from(self.max) / 1e3
            )
        }
    }

    fn json(this: Option<Self>) -> Value {
        this.map_or(Value::Null, |extent| json!([extent.min, extent.max]))
    }
}

/// What a sink asked for during a contract: one PDO, requested once or many
/// times.
#[derive(Debug, Clone, PartialEq)]
pub struct Requested {
    /// The PDO's 1-based position in the source's capabilities.
    pub position: u8,
    /// `fixed`, `variable`, `battery`, `pps`, `avs`, `epr` or `unknown`.
    pub kind: &'static str,
    pub pdo: Option<PowerDataObject>,
    pub requests: usize,
    /// The voltages requested, for PPS and AVS, in mV.
    pub voltage_mv: Option<Extent>,
    /// The operating currents requested, in mA.
    pub current_ma: Option<Extent>,
    /// The operating power requested from a battery supply, in mW.
    pub power_mw: Option<Extent>,
    /// Where the capabilities that typed the PDO came from, when they were
    /// not offered before the Request.
    pub inferred: Option<Inferred>,
    /// For a PDO of unknown type, what the requests would ask of each type.
    pub readings: Vec<Readings>,
}

/// What requests for a PDO of unknown type would ask if it were of one
/// type: the range of voltages and currents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Readings {
    pub kind: RdoKind,
    pub voltage_mv: Option<Extent>,
    pub current_ma: Extent,
    pub max_current_ma: Option<Extent>,
    /// Whether every request was well formed as this type.
    pub plausible: bool,
}

impl Readings {
    fn of(reading: RdoReading) -> Self {
        Self {
            kind: reading.kind,
            voltage_mv: reading.voltage_mv.map(Extent::of),
            current_ma: Extent::of(reading.current_ma),
            max_current_ma: reading.max_current_ma.map(Extent::of),
            plausible: reading.plausible,
        }
    }

    fn absorb(&mut self, other: &Self) {
        Extent::widen_with(&mut self.voltage_mv, other.voltage_mv);
        self.current_ma.widen(other.current_ma.min);
        self.current_ma.widen(other.current_ma.max);
        Extent::widen_with(&mut self.max_current_ma, other.max_current_ma);
        self.plausible &= other.plausible;
    }

    /// `as PPS 9.00–9.64 V at 1.75–2.45 A`, `as Fixed/Variable 2.21–2.41 A
    /// (max 0.35–5.61 A), unlikely`.
    fn text(&self) -> String {
        let mut text = format!("as {} ", self.kind.label());
        match (self.voltage_mv, self.max_current_ma) {
            (Some(voltage), _) => text.push_str(&format!("{} at {}", voltage.text("V"), self.current_ma.text("A"))),
            (None, Some(max)) => text.push_str(&format!("{} (max {})", self.current_ma.text("A"), max.text("A"))),
            (None, None) => text.push_str(&self.current_ma.text("A")),
        }
        if !self.plausible {
            text.push_str(", unlikely");
        }
        text
    }

    fn json(&self) -> Value {
        json!({
            "kind": self.kind.name(),
            "voltage_mv": Extent::json(self.voltage_mv),
            "current_ma": Extent::json(Some(self.current_ma)),
            "max_current_ma": Extent::json(self.max_current_ma),
            "plausible": self.plausible,
        })
    }
}

impl Requested {
    /// A request read against the capabilities the source offered.
    fn new(request: &PdRequest, offered: &[PowerDataObject]) -> Self {
        let position = request.object_position();
        let pdo = request.pdo().copied().or_else(|| {
            usize::from(position)
                .checked_sub(1)
                .and_then(|index| offered.get(index).copied())
        });
        let ma = |current: km003c_lib::usbpd::units::ElectricCurrent| Extent::of(current.get::<milliampere>());
        let mv = |voltage: km003c_lib::usbpd::units::ElectricPotential| Extent::of(voltage.get::<millivolt>());
        let (kind, voltage_mv, current_ma, power_mw) = match request.power_source() {
            PowerSource::FixedVariableSupply(rdo) => (
                if matches!(pdo, Some(PowerDataObject::VariableSupply(_))) {
                    "variable"
                } else {
                    "fixed"
                },
                None,
                Some(ma(rdo.operating_current())),
                None,
            ),
            PowerSource::Battery(rdo) => (
                "battery",
                None,
                None,
                Some(Extent::of(rdo.operating_power().get::<milliwatt>())),
            ),
            PowerSource::Pps(rdo) => (
                "pps",
                Some(mv(rdo.output_voltage())),
                Some(ma(rdo.operating_current())),
                None,
            ),
            PowerSource::Avs(rdo) => (
                "avs",
                Some(mv(rdo.output_voltage())),
                Some(ma(rdo.operating_current())),
                None,
            ),
            PowerSource::EprRequest(epr) => match epr.pdo {
                PowerDataObject::FixedSupply(_) | PowerDataObject::VariableSupply(_) => (
                    "epr",
                    None,
                    Some(ma(FixedVariableSupply(epr.rdo).operating_current())),
                    None,
                ),
                PowerDataObject::Augmented(_) => {
                    let rdo = Avs(epr.rdo);
                    (
                        "epr",
                        Some(mv(rdo.output_voltage())),
                        Some(ma(rdo.operating_current())),
                        None,
                    )
                }
                _ => ("epr", None, None, None),
            },
            PowerSource::Unknown(_) => ("unknown", None, None, None),
        };
        Self {
            position,
            kind,
            pdo,
            requests: 1,
            voltage_mv,
            current_ma,
            power_mw,
            inferred: request.inferred_from(),
            readings: request
                .readings()
                .unwrap_or_default()
                .into_iter()
                .map(Readings::of)
                .collect(),
        }
    }

    /// Whether `other` selects the same supply, so the contract goes on.
    fn same_supply(&self, other: &Self) -> bool {
        self.position == other.position && self.kind == other.kind && self.pdo == other.pdo
    }

    fn absorb(&mut self, other: &Self) {
        self.requests += other.requests;
        Extent::widen_with(&mut self.voltage_mv, other.voltage_mv);
        Extent::widen_with(&mut self.current_ma, other.current_ma);
        Extent::widen_with(&mut self.power_mw, other.power_mw);
        self.inferred = self.inferred.or(other.inferred);
        for reading in &other.readings {
            match self.readings.iter_mut().find(|own| own.kind == reading.kind) {
                Some(own) => own.absorb(reading),
                None => self.readings.push(*reading),
            }
        }
        self.readings.sort_by_key(|reading| !reading.plausible);
    }

    /// `PDO#5 PPS 5.0-11.0V @ 3.0A (33W), requested 8.44–9.42 V at
    /// 1.50–2.20 A; 434 requests`.
    pub fn text(&self) -> String {
        let pdo = match (&self.pdo, self.kind) {
            (Some(pdo), _) => format_pdo(pdo),
            (None, "unknown") => {
                let readings: Vec<_> = self.readings.iter().map(Readings::text).collect();
                format!(
                    "of unknown type (no Source_Capabilities in the capture), requested {}",
                    readings.join(" or ")
                )
            }
            (None, kind) => kind.to_uppercase(),
        };
        let mut text = format!("PDO#{} {pdo}", self.position);
        match self.inferred {
            Some(Inferred::Earlier) => text.push_str(" (type from Source_Capabilities before a reset or reconnect)"),
            Some(Inferred::Later) => text.push_str(" (type from later Source_Capabilities)"),
            None => {}
        }
        match (self.voltage_mv, self.current_ma, self.power_mw) {
            (Some(voltage), Some(current), _) => {
                text.push_str(&format!(", requested {} at {}", voltage.text("V"), current.text("A")));
            }
            (None, Some(current), _) => text.push_str(&format!(", operating current {}", current.text("A"))),
            (_, _, Some(power)) => text.push_str(&format!(", requested {}", power.text("W"))),
            _ => {}
        }
        if self.requests > 1 {
            text.push_str(&format!("; {} requests", self.requests));
        }
        text
    }

    fn json(&self) -> Value {
        json!({
            "object_position": self.position,
            "kind": self.kind,
            "pdo": self.pdo.as_ref().map(format_pdo),
            "requests": self.requests,
            "voltage_mv": Extent::json(self.voltage_mv),
            "current_ma": Extent::json(self.current_ma),
            "power_mw": Extent::json(self.power_mw),
            "inferred_from": self.inferred.map(Inferred::name),
            "readings": (!self.readings.is_empty())
                .then(|| self.readings.iter().map(Readings::json).collect::<Vec<_>>()),
        })
    }
}

/// Why a contract ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// A Request for another supply was accepted.
    Request,
    Disconnect,
    /// A Connect without a Disconnect before it.
    Connect,
    HardReset,
    SoftReset,
    /// The capture ended first.
    Capture,
    /// It went on past the end of the interval asked for.
    Interval,
}

impl End {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Disconnect => "disconnect",
            Self::Connect => "connect",
            Self::HardReset => "hard_reset",
            Self::SoftReset => "soft_reset",
            Self::Capture => "capture_end",
            Self::Interval => "interval_end",
        }
    }
}

/// One contract and what flowed while it lasted.
#[derive(Debug, Clone, PartialEq)]
pub struct Contract {
    /// When it began, on the timeline's axis: the Accept, or the start of
    /// the capture for a contract made before it.
    pub start_ms: u64,
    pub end_ms: u64,
    /// `None` for a contract made before the capture, whose Request was not
    /// seen.
    pub requested: Option<Requested>,
    pub ended_by: End,
    pub stats: Option<Stats>,
}

impl Contract {
    pub fn requested_text(&self) -> String {
        self.requested.as_ref().map_or_else(
            || "made before the capture began (no Request seen)".to_owned(),
            Requested::text,
        )
    }

    /// The part of the contract between `from_ms` and `to_ms` on the axis,
    /// with the measurements of that part; `None` when it lies outside.
    pub fn within(
        mut self,
        from_ms: Option<i64>,
        to_ms: Option<i64>,
        samples: &VecDeque<Timed<MeasurementSample>>,
    ) -> Option<Self> {
        if from_ms.is_none() && to_ms.is_none() {
            return Some(self);
        }
        let from = from_ms.map_or(self.start_ms, |from| from.max(0) as u64);
        let to = to_ms.map_or(self.end_ms, |to| to.max(0) as u64);
        if self.end_ms < from || self.start_ms > to || (self.end_ms == from && self.end_ms > self.start_ms) {
            return None;
        }
        let ends_inside = self.end_ms <= to;
        self.start_ms = self.start_ms.max(from);
        self.end_ms = self.end_ms.min(to);
        let ended_by = if ends_inside { self.ended_by } else { End::Interval };
        if !ends_inside {
            self.ended_by = End::Interval;
        }
        let range = samples_between(samples, self.start_ms, self.end_ms, ended_by);
        self.stats = Stats::over(samples, range);
        Some(self)
    }

    pub fn json(&self, timeline: &Timeline, clock: &Clock) -> Value {
        json!({
            "start_elapsed_us": (timeline.seconds(self.start_ms) * 1e6).round() as i64,
            "start_device_time_ms": timeline.device_ms(self.start_ms),
            "start_unix_ms": clock.unix_ms(timeline, self.start_ms),
            "duration_ms": self.end_ms - self.start_ms,
            "requested": self.requested.as_ref().map(Requested::json),
            "ended_by": self.ended_by.name(),
            "measurements": self.stats.as_ref().map(Stats::json),
        })
    }
}

/// The contracts of a capture in turn, with the measurements of each.
///
/// The capture's PD events and the timeline's PD entries are the same, in
/// the same order; the events give the decoded requests, the entries their
/// times on the axis.
pub fn contracts(capture: &Capture, timeline: &Timeline) -> Result<Vec<Contract>, km003c_lib::error::KMError> {
    let events = capture.pd_events()?;
    let entries = timeline.pd_entries();
    let samples = timeline.samples();
    let Some(range) = timeline.time_range_ms() else {
        return Ok(Vec::new());
    };
    let start_ms = samples.front().map_or(*range.start(), |sample| sample.time_ms);
    let end_ms = *range.end();

    let inferred = RequestCapabilities::infer(&events);
    let mut decoder = PdSessionDecoder::new();
    let mut contract = PdContract::default();
    // The event of the latest Request on SOP, to read it against inferred
    // capabilities.
    let mut request_event = None;
    let mut found = Vec::new();
    let mut current: Option<Contract> = None;
    // Whether anything told what held before the first event: a Connect
    // says nothing did.
    let mut settled = false;
    for (index, (event, entry)) in events.iter().zip(entries).enumerate() {
        let time_ms = entry.time_ms;
        let decoded = decoder.decode_event(event);
        if let DecodedPdEvent::Message(message) = &decoded
            && message.sop.is_port()
            && message.message.header.message_type() == MessageType::Data(DataMessageType::Request)
        {
            request_event = Some(index);
        }
        let before = contract.stage();
        contract.observe(&decoded);
        let after = contract.stage();
        let ended_by = match &decoded {
            DecodedPdEvent::Connect { .. } => Some(End::Connect),
            DecodedPdEvent::Disconnect { .. } => Some(End::Disconnect),
            DecodedPdEvent::Link {
                event: PdLinkEvent::HardReset,
                ..
            } => Some(End::HardReset),
            DecodedPdEvent::Message(message)
                if message.sop.is_port()
                    && message.message.header.message_type() == MessageType::Control(ControlMessageType::SoftReset) =>
            {
                Some(End::SoftReset)
            }
            _ => None,
        };
        if let Some(ended_by) = ended_by {
            if !settled && ended_by != End::Connect {
                found.push(before_capture(start_ms, time_ms, ended_by));
            }
            settled = true;
            if let Some(mut open) = current.take() {
                open.end_ms = time_ms;
                open.ended_by = ended_by;
                found.push(open);
            }
            continue;
        }
        let accepted = before == PdContractStage::Requested && after == PdContractStage::Accepted;
        let Some(request) = contract.request().filter(|_| accepted) else {
            continue;
        };
        let offered = decoder
            .source_capabilities()
            .map(|capabilities| capabilities.pdos().to_vec())
            .unwrap_or_default();
        let request = request_event
            .and_then(|index| inferred.get(index))
            .filter(|_| request.readings().is_some())
            .unwrap_or(request);
        let requested = Requested::new(request, &offered);
        if !settled {
            found.push(before_capture(start_ms, time_ms, End::Request));
            settled = true;
        }
        match current.as_mut().and_then(|open| open.requested.as_mut()) {
            Some(open) if open.same_supply(&requested) => open.absorb(&requested),
            _ => {
                if let Some(mut open) = current.take() {
                    open.end_ms = time_ms;
                    open.ended_by = End::Request;
                    found.push(open);
                }
                current = Some(Contract {
                    start_ms: time_ms,
                    end_ms,
                    requested: Some(requested),
                    ended_by: End::Capture,
                    stats: None,
                });
            }
        }
    }
    // PD was recorded, but no event came: the contract held throughout.
    if !settled && !capture.pd_statuses.is_empty() {
        found.push(before_capture(start_ms, end_ms, End::Capture));
    }
    found.extend(current);
    found.retain(|contract| contract.end_ms > contract.start_ms || contract.requested.is_some());
    for contract in &mut found {
        let range = samples_between(samples, contract.start_ms, contract.end_ms, contract.ended_by);
        contract.stats = Stats::over(samples, range);
    }
    Ok(found)
}

/// A contract made before the capture, from its start to `end_ms`.
fn before_capture(start_ms: u64, end_ms: u64, ended_by: End) -> Contract {
    Contract {
        start_ms,
        end_ms: end_ms.max(start_ms),
        requested: None,
        ended_by,
        stats: None,
    }
}

/// The samples from `start_ms` up to `end_ms`; including it for a contract
/// that lasted to the end of the capture.
fn samples_between(
    samples: &VecDeque<Timed<MeasurementSample>>,
    start_ms: u64,
    end_ms: u64,
    ended_by: End,
) -> Range<usize> {
    let start = samples.partition_point(|sample| sample.time_ms < start_ms);
    let end = if ended_by == End::Capture {
        samples.len()
    } else {
        samples.partition_point(|sample| sample.time_ms < end_ms)
    };
    start..end.max(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::tests::sample;
    use km003c_lib::runtime::Instant;
    use km003c_lib::{CcLine, DeviceTime, PdEvent, PdEventData, SampleRate, Sop};

    fn timeline_of(samples: &[km003c_lib::AdcQueueSample], rate: SampleRate) -> Timeline {
        let mut timeline = Timeline::default();
        timeline.push_samples(samples, rate);
        timeline
    }

    #[test]
    fn a_steady_hour_sums_to_its_charge_and_energy() {
        // 5 V at 1 A for an hour at 10 SPS: 1000 mAh, 5 Wh.
        let samples: Vec<_> = (0..=36_000).map(|n| sample(10_000 + n * 100, 5.0, 1.0)).collect();
        let timeline = timeline_of(&samples, SampleRate::Sps10);
        let stats = Stats::over(timeline.samples(), 0..timeline.samples().len()).unwrap();
        assert_eq!(stats.samples, 36_001);
        assert_eq!(stats.duration_us, 3_600_000_000);
        assert!((stats.charge_uah - 1_000_000.0).abs() < 1e-6, "{}", stats.charge_uah);
        assert!((stats.energy_uwh - 5_000_000.0).abs() < 1e-3, "{}", stats.energy_uwh);
        assert_eq!(stats.vbus_uv.mean, 5_000_000.0);
        assert!(!stats.both_ways());
    }

    #[test]
    fn means_are_over_time_and_agree_with_the_recordings() {
        // A ramp from 0 to 2 A at 9 V, then a gap of four missing samples.
        let mut samples: Vec<_> = (0..=20)
            .map(|n| sample(1_000 + n * 100, 9.0, -0.1 * f64::from(n)))
            .collect();
        samples.push(sample(3_500, 9.0, -2.0));
        let timeline = timeline_of(&samples, SampleRate::Sps10);
        let all = timeline.samples();
        let stats = Stats::over(all, 0..all.len()).unwrap();
        let last = &all.back().unwrap().value;
        // The same integration as the cumulative columns of the recordings.
        assert!((stats.charge_uah - last.charge_uah).abs() < 1e-6);
        assert!((stats.energy_uwh - last.energy_uwh).abs() < 1e-6);
        assert!((stats.charge_throughput_uah + stats.charge_uah).abs() < 1e-6);
        assert_eq!((stats.ibus_ua.min, stats.ibus_ua.max), (-2_000_000, 0));
        // 2 s of ramp averaging -1 A, then 0.5 s at -2 A.
        assert!((stats.ibus_ua.mean + 1.2e6).abs() < 1.0, "{}", stats.ibus_ua.mean);
        assert!((stats.power_uw.mean - stats.energy_uwh * 3.6e9 / 2.5e6).abs() < 1e-3);

        // Two stretches that split the samples add up to the whole.
        let first = Stats::over(all, 0..10).unwrap();
        let second = Stats::over(all, 10..all.len()).unwrap();
        assert!((first.charge_uah + second.charge_uah - stats.charge_uah).abs() < 1e-9);
        assert_eq!(first.duration_us + second.duration_us, stats.duration_us);
        assert_eq!(first.samples + second.samples, stats.samples);
        assert!(Stats::over(all, 5..5).is_none());
    }

    fn message(time_ms: u32, wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: DeviceTime::from_millis(time_ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire_hex).unwrap().into(),
            },
        }
    }

    /// The source in the captures: 5, 9, 15 and 20 V fixed, PPS 5–11 V and
    /// 4.5–21 V.
    const SOURCE_CAPABILITIES: &str = "a1612c9181082cd102002cb104002c4106003c32dcc03c2da4c1";

    /// A Request with the given RDO, accepted and followed by PS_RDY.
    fn negotiation(at: u32, rdo_hex: &str) -> [PdEvent; 3] {
        [
            message(at, &format!("8210{rdo_hex}")),
            message(at + 10, "a303"),
            message(at + 30, "a605"),
        ]
    }

    /// A capture's worth of a phone charging: Fixed 9 V, then a PPS
    /// session on PDO 5 moving its voltage, then Fixed 9 V again, and a
    /// Disconnect.
    fn session() -> (Timeline, Vec<PdEvent>) {
        let mut events = vec![
            PdEvent {
                timestamp: DeviceTime::from_millis(1_000),
                sent_by_meter: false,
                data: PdEventData::Connect { cc: CcLine::Cc2 },
            },
            message(1_100, SOURCE_CAPABILITIES),
        ];
        events.extend(negotiation(1_200, "dc700323")); // PDO#2 at 2.2 A
        // PPS PDO#5 at 9.00 V / 2.20 A, 8.78 V / 1.50 A, 9.08 V / 1.60 A.
        for (at, rdo) in [(5_000, "2c840353"), (13_000, "1e6e0353"), (21_000, "208c0353")] {
            events.extend(negotiation(at, rdo));
        }
        events.extend(negotiation(30_000, "dc700323"));
        events.push(PdEvent {
            timestamp: DeviceTime::from_millis(40_000),
            sent_by_meter: false,
            data: PdEventData::Disconnect { cc: CcLine::Cc2 },
        });
        let samples: Vec<_> = (0..500)
            .map(|n| {
                let time = n * 100;
                let volts = if (5_000..30_000).contains(&time) { 8.8 } else { 9.0 };
                let volts = if time >= 40_000 { 0.0 } else { volts };
                sample(time, volts, -1.5)
            })
            .collect();
        let mut timeline = timeline_of(&samples, SampleRate::Sps10);
        timeline.push_pd_events(&events, Instant::now());
        (timeline, events)
    }

    fn capture_of(events: &[PdEvent]) -> Capture {
        // One PD packet per event: the status block, then the event record.
        let mut capture = Capture::default();
        for event in events {
            let time = event.timestamp.as_millis();
            let mut payload = time.to_le_bytes().to_vec();
            payload.extend([0x28, 0x23, 0, 0, 0, 0, 0, 0]);
            match &event.data {
                PdEventData::PdMessage { wire_data, .. } => {
                    payload.push(0x80 | (wire_data.len() as u8 + 5));
                    payload.extend(time.to_le_bytes());
                    payload.push(0x00);
                    payload.extend(wire_data.iter());
                }
                PdEventData::Connect { .. } | PdEventData::Disconnect { .. } => {
                    // CC2 in the high nibble, Connect 1 or Disconnect 2 in the low.
                    let code = if matches!(event.data, PdEventData::Connect { .. }) {
                        0x21
                    } else {
                        0x22
                    };
                    payload.push(0x05);
                    payload.extend(time.to_le_bytes());
                    payload.push(code);
                }
                _ => unreachable!(),
            }
            capture.pd_packets.push(km003c_lib::capture::CapturedPayload {
                time_ms: u64::from(time),
                payload: payload.into(),
            });
        }
        capture
    }

    #[test]
    fn a_pps_session_is_one_contract_with_the_range_it_requested() {
        let (timeline, events) = session();
        let capture = capture_of(&events);
        // The synthetic packets decode back to the same events.
        assert_eq!(capture.pd_events().unwrap(), events);
        let contracts = contracts(&capture, &timeline).unwrap();
        let described: Vec<_> = contracts
            .iter()
            .map(|contract| {
                (
                    contract.start_ms,
                    contract.end_ms,
                    contract.ended_by,
                    contract.requested_text(),
                )
            })
            .collect();
        assert_eq!(
            described,
            [
                (
                    1_210,
                    5_010,
                    End::Request,
                    "PDO#2 Fixed 9V @ 3.0A (27W), operating current 2.20 A".to_owned()
                ),
                (
                    5_010,
                    30_010,
                    End::Request,
                    "PDO#5 PPS 5.0-11.0V @ 3.0A (33W), requested 8.78–9.08 V at 1.50–2.20 A; 3 requests".to_owned()
                ),
                (
                    30_010,
                    40_000,
                    End::Disconnect,
                    "PDO#2 Fixed 9V @ 3.0A (27W), operating current 2.20 A".to_owned()
                ),
            ]
        );
        let pps = contracts[1].stats.unwrap();
        // 25 s at -1.5 A: 10.4 mAh; the samples from 5.1 s to 30.0 s.
        assert_eq!(pps.samples, 250);
        assert!(
            (pps.charge_uah + 1.5e6 * 25.0 / 3600.0).abs() < 1.0,
            "{}",
            pps.charge_uah
        );
        // 24.8 s at 8.8 V, the step to 9.0 V and the interval the next
        // contract's first sample closes, over 25 s.
        let expected = (24.8 * 8.8 + 0.1 * 8.9 + 0.1 * 9.0) / 25.0 * 1e6;
        assert!((pps.vbus_uv.mean - expected).abs() < 1.0, "{}", pps.vbus_uv.mean);
        let requested = contracts[1].requested.as_ref().unwrap();
        assert_eq!(requested.kind, "pps");
        assert_eq!(requested.voltage_mv, Some(Extent { min: 8_780, max: 9_080 }));
    }

    #[test]
    fn requests_without_capabilities_are_read_against_later_ones_or_both_ways() {
        let connect = PdEvent {
            timestamp: DeviceTime::from_millis(1_000),
            sent_by_meter: false,
            data: PdEventData::Connect { cc: CcLine::Cc2 },
        };
        // The meter missed the capabilities: PPS PDO#5 at 9.00 V / 2.20 A,
        // then the source offers them and the sink asks for 9 V fixed.
        let mut events = vec![connect];
        events.extend(negotiation(1_200, "2c840353"));
        events.push(message(20_000, SOURCE_CAPABILITIES));
        events.extend(negotiation(20_100, "dc700323"));
        let samples: Vec<_> = (0..300).map(|n| sample(n * 100, 9.0, -1.5)).collect();
        let mut timeline = timeline_of(&samples, SampleRate::Sps10);
        timeline.push_pd_events(&events, Instant::now());
        let found = contracts(&capture_of(&events), &timeline).unwrap();
        let requested = found[0].requested.as_ref().unwrap();
        assert_eq!(requested.kind, "pps");
        assert_eq!(requested.inferred, Some(Inferred::Later));
        assert_eq!(
            requested.text(),
            "PDO#5 PPS 5.0-11.0V @ 3.0A (33W) (type from later Source_Capabilities), requested 9.00 V at 2.20 A"
        );
        assert_eq!(found[1].requested.as_ref().unwrap().inferred, None);

        // Without them anywhere, both readings, the well-formed one first.
        let events = &events[..4];
        let mut timeline = timeline_of(&samples, SampleRate::Sps10);
        timeline.push_pd_events(events, Instant::now());
        let found = contracts(&capture_of(events), &timeline).unwrap();
        let requested = found[0].requested.as_ref().unwrap();
        assert_eq!(requested.kind, "unknown");
        assert_eq!(
            requested.text(),
            "PDO#5 of unknown type (no Source_Capabilities in the capture), requested as PPS 9.00 V at 2.20 A \
             or as Fixed/Variable 2.25 A (max 0.44 A), unlikely"
        );
        assert_eq!(requested.json()["readings"][0]["kind"], "pps");
    }

    #[test]
    fn a_capture_that_starts_mid_contract_says_so() {
        let (_, events) = session();
        // Without the Connect and the first negotiation, nor the
        // capabilities: the requests' PDOs are unknown.
        let late = &events[5..];
        let capture = capture_of(late);
        let mut timeline = Timeline::default();
        let samples: Vec<_> = (0..500).map(|n| sample(n * 100, 9.0, -1.5)).collect();
        timeline.push_samples(&samples, SampleRate::Sps10);
        timeline.push_pd_events(late, Instant::now());
        let contracts = contracts(&capture, &timeline).unwrap();
        assert_eq!(contracts.len(), 3);
        assert_eq!(contracts[0].requested, None);
        assert_eq!((contracts[0].start_ms, contracts[0].end_ms), (0, 5_010));
        assert_eq!(contracts[0].stats.unwrap().samples, 51);
        assert_eq!(contracts[1].requested.as_ref().unwrap().requests, 3);
        assert_eq!(contracts[2].ended_by, End::Disconnect);

        // PD recorded without a single event: one contract throughout.
        let mut quiet = Capture::default();
        let sample = sample(0, 9.0, -1.5);
        quiet.pd_statuses.push(km003c_lib::PdStatus {
            timestamp: sample.timestamp,
            vbus: sample.vbus,
            ibus: sample.ibus,
            cc1: sample.cc1,
            cc2: sample.cc2,
        });
        let mut timeline = Timeline::default();
        timeline.push_samples(&samples, SampleRate::Sps10);
        let contracts = super::contracts(&quiet, &timeline).unwrap();
        assert_eq!(contracts.len(), 1);
        assert_eq!(contracts[0].ended_by, End::Capture);
        assert_eq!(contracts[0].stats.unwrap().samples, 500);
    }
}
