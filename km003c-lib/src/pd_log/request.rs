//! A sink's power request and the PDO it selects.

use std::fmt;

use usbpd::protocol_layer::message::data::request::{
    Avs, Battery, FixedVariableSupply, PowerSource, Pps, RawDataObject,
};
use usbpd::protocol_layer::message::data::source_capabilities::{Augmented, PowerDataObject};

use super::format::{Amps, Volts, Watts, format_pdo};

/// Where the Source_Capabilities a Request was read against came from,
/// when they were not the ones offered before it on the same connection:
/// the meter missed them, as when it is plugged in mid-negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inferred {
    /// Offered earlier, before a reset, a reconnection or an attach.
    Earlier,
    /// Offered later in the same recording.
    Later,
}

impl Inferred {
    /// `earlier` or `later`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Earlier => "earlier",
            Self::Later => "later",
        }
    }
}

/// A Request or EPR_Request, with the PDO it selects when that is known.
///
/// An EPR_Request carries a copy of the PDO. For a fixed-supply or
/// unrecognised SPR request the PDO comes from the Source_Capabilities offered
/// before it; for the other kinds the request alone is described.
#[derive(Debug, Clone, Copy)]
pub struct PdRequest {
    request: PowerSource,
    pdo: Option<PowerDataObject>,
    inferred: Option<Inferred>,
}

impl PdRequest {
    /// Read `request` against the SPR capabilities the source offered.
    pub fn new(request: PowerSource, offered: &[PowerDataObject]) -> Self {
        let pdo = match request {
            PowerSource::EprRequest(request) => Some(request.pdo),
            PowerSource::FixedVariableSupply(_) | PowerSource::Unknown(_) => {
                let position = RawDataObject(raw_rdo(&request)).object_position();
                usize::from(position)
                    .checked_sub(1)
                    .and_then(|index| offered.get(index))
                    .copied()
            }
            PowerSource::Battery(_) | PowerSource::Pps(_) | PowerSource::Avs(_) => None,
        };
        Self {
            request,
            pdo,
            inferred: None,
        }
    }

    /// Read an RDO that came without Source_Capabilities against
    /// `capabilities` offered at another time, typed by the PDO at its
    /// position; `None` when there is no PDO of a known type there, or a
    /// PPS or AVS voltage lies outside its range.
    pub fn inferred(rdo: u32, capabilities: &[PowerDataObject], from: Inferred) -> Option<Self> {
        let position = RawDataObject(rdo).object_position();
        let pdo = *capabilities.get(usize::from(position).checked_sub(1)?)?;
        let mv = |voltage: usbpd::units::ElectricPotential| voltage.get::<uom::si::electric_potential::millivolt>();
        let request = match pdo {
            PowerDataObject::FixedSupply(_) | PowerDataObject::VariableSupply(_) => {
                PowerSource::FixedVariableSupply(FixedVariableSupply(rdo))
            }
            PowerDataObject::Battery(_) => PowerSource::Battery(Battery(rdo)),
            PowerDataObject::Augmented(Augmented::Spr(pps)) => {
                let request = Pps(rdo);
                let range = mv(pps.min_voltage())..=mv(pps.max_voltage());
                if !range.contains(&mv(request.output_voltage())) {
                    return None;
                }
                PowerSource::Pps(request)
            }
            PowerDataObject::Augmented(Augmented::Epr(avs)) => {
                let request = Avs(rdo);
                let range = mv(avs.min_voltage())..=mv(avs.max_voltage());
                if !range.contains(&mv(request.output_voltage())) {
                    return None;
                }
                PowerSource::Avs(request)
            }
            _ => return None,
        };
        Some(Self {
            request,
            pdo: Some(pdo),
            inferred: Some(from),
        })
    }

    /// Where the capabilities it was read against came from, when they
    /// were not offered before it on the same connection.
    pub const fn inferred_from(&self) -> Option<Inferred> {
        self.inferred
    }

    /// What the RDO would ask of each type of PDO, when the type of the
    /// one it selects is unknown; `None` when it is known.
    pub fn readings(&self) -> Option<Vec<RdoReading>> {
        matches!(self.request, PowerSource::Unknown(_)).then(|| RdoReading::all(self.rdo()))
    }

    /// The request as usbpd decoded it.
    pub const fn power_source(&self) -> &PowerSource {
        &self.request
    }

    /// The selected PDO, when known.
    pub const fn pdo(&self) -> Option<&PowerDataObject> {
        self.pdo.as_ref()
    }

    /// The request data object as sent.
    pub fn rdo(&self) -> u32 {
        raw_rdo(&self.request)
    }

    /// The selected PDO's 1-based position in the capabilities.
    pub fn object_position(&self) -> u8 {
        RawDataObject(self.rdo()).object_position()
    }
}

impl PartialEq for PdRequest {
    fn eq(&self, other: &Self) -> bool {
        std::mem::discriminant(&self.request) == std::mem::discriminant(&other.request)
            && self.rdo() == other.rdo()
            && self.pdo == other.pdo
            && self.inferred == other.inferred
    }
}

fn raw_rdo(request: &PowerSource) -> u32 {
    match request {
        PowerSource::FixedVariableSupply(rdo) => rdo.0,
        PowerSource::Battery(rdo) => rdo.0,
        PowerSource::Pps(rdo) => rdo.0,
        PowerSource::Avs(rdo) => rdo.0,
        PowerSource::EprRequest(request) => request.rdo,
        PowerSource::Unknown(rdo) => rdo.0,
    }
}

impl fmt::Display for PdRequest {
    /// The request on one line, such as `PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A`,
    /// with `(PDO type from later Source_Capabilities)` when they were not
    /// offered before it, and `PDO#6 of unknown type (Raw=0x6303842C)`
    /// without any; [`Self::readings`] tells what that could mean.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_request(f)?;
        match self.inferred {
            Some(Inferred::Earlier) => f.write_str(" (PDO type from Source_Capabilities before a reset or reconnect)"),
            Some(Inferred::Later) => f.write_str(" (PDO type from later Source_Capabilities)"),
            None => Ok(()),
        }
    }
}

impl PdRequest {
    fn fmt_request(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let position = self.object_position();
        match (&self.request, &self.pdo) {
            (PowerSource::FixedVariableSupply(request), Some(pdo)) => write!(
                f,
                "PDO#{position} ({}) @ {:.1}A",
                format_pdo(pdo),
                request.operating_current().amps()
            ),
            (PowerSource::FixedVariableSupply(request), None) => write!(
                f,
                "PDO#{position} @ {:.1}A (Max {:.1}A)",
                request.operating_current().amps(),
                request.max_operating_current().amps()
            ),
            // usbpd keeps this one in whole watts, so it is already rounded
            // down to the watt.
            (PowerSource::Battery(request), _) => write!(
                f,
                "Battery PDO#{position} @ {}W",
                request.operating_power().get::<uom::si::power::watt>()
            ),
            (PowerSource::Pps(request), _) => write!(
                f,
                "PPS PDO#{position} @ {:.2}V / {:.2}A",
                request.output_voltage().volts(),
                request.operating_current().amps()
            ),
            (PowerSource::Avs(request), _) => write!(
                f,
                "AVS PDO#{position} @ {:.2}V / {:.2}A",
                request.output_voltage().volts(),
                request.operating_current().amps()
            ),
            (PowerSource::EprRequest(request), _) => fmt_epr(f, position, request.rdo, request.pdo),
            (PowerSource::Unknown(raw), Some(pdo)) => write!(
                f,
                "PDO#{position} ({}) @ {:.1}A",
                format_pdo(pdo),
                FixedVariableSupply(raw.0).operating_current().amps()
            ),
            (PowerSource::Unknown(raw), None) => write!(f, "PDO#{position} of unknown type (Raw=0x{:08X})", raw.0),
        }
    }
}

/// What an RDO asks for if the PDO it selects is of one type: the
/// readings of a Request whose PDO type is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdoReading {
    pub kind: RdoKind,
    /// The voltage asked for, of a PPS or AVS.
    pub voltage_mv: Option<u32>,
    /// The operating current.
    pub current_ma: u32,
    /// The maximum operating current, of a fixed or variable supply.
    pub max_current_ma: Option<u32>,
    /// Whether the RDO is well formed as this type: its reserved bits are
    /// clear and its values in range, such as a fixed supply's operating
    /// current not above its maximum without GiveBack.
    pub plausible: bool,
}

/// A type of PDO an RDO may select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdoKind {
    FixedVariable,
    Pps,
    Avs,
}

impl RdoKind {
    /// `fixed_variable`, `pps` or `avs`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FixedVariable => "fixed_variable",
            Self::Pps => "pps",
            Self::Avs => "avs",
        }
    }

    /// `Fixed/Variable`, `PPS` or `AVS`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::FixedVariable => "Fixed/Variable",
            Self::Pps => "PPS",
            Self::Avs => "AVS",
        }
    }
}

impl RdoReading {
    /// The readings of `rdo`: as a fixed or variable supply and as PPS,
    /// and as AVS where that is well formed; the plausible ones first.
    pub fn all(rdo: u32) -> Vec<Self> {
        let bits = |low: u32, count: u32| (rdo >> low) & ((1 << count) - 1);
        let fixed = FixedVariableSupply(rdo);
        let op_ma = u32::from(fixed.raw_operating_current()) * 10;
        let max_ma = u32::from(fixed.raw_max_operating_current()) * 10;
        let giveback = bits(27, 1) == 1;
        let pps = Pps(rdo);
        let pps_mv = u32::from(pps.raw_output_voltage()) * 20;
        let pps_ma = u32::from(pps.raw_operating_current()) * 50;
        // PPS and AVS keep bits 27, 21 and 8..7 reserved.
        let augmented_reserved = bits(27, 1) | bits(21, 1) | bits(7, 2);
        let avs_raw = u32::from(Avs(rdo).raw_output_voltage());
        let avs_mv = avs_raw * 25;
        let mut readings = vec![
            Self {
                kind: RdoKind::FixedVariable,
                voltage_mv: None,
                current_ma: op_ma,
                max_current_ma: Some(max_ma),
                plausible: bits(20, 2) == 0 && op_ma > 0 && (giveback || op_ma <= max_ma),
            },
            Self {
                kind: RdoKind::Pps,
                voltage_mv: Some(pps_mv),
                current_ma: pps_ma,
                max_current_ma: None,
                plausible: augmented_reserved == 0 && (3_000..=21_500).contains(&pps_mv) && pps_ma > 0,
            },
        ];
        // AVS steps by 100 mV: the two lowest bits of its voltage are zero.
        let avs = Self {
            kind: RdoKind::Avs,
            voltage_mv: Some(avs_mv),
            current_ma: pps_ma,
            max_current_ma: None,
            plausible: augmented_reserved == 0 && avs_raw & 3 == 0 && (9_000..=48_000).contains(&avs_mv) && pps_ma > 0,
        };
        if avs.plausible {
            readings.push(avs);
        }
        readings.sort_by_key(|reading| !reading.plausible);
        readings
    }

    /// The readings on one line: `as PPS: 9.00V / 2.20A; as
    /// Fixed/Variable: 2.25A (Max 0.44A), unlikely`.
    pub fn text(readings: &[Self]) -> String {
        readings.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    }
}

impl fmt::Display for RdoReading {
    /// `as PPS: 9.00V / 2.20A`, `as Fixed/Variable: 2.25A (Max 0.44A), unlikely`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let amps = |ma: u32| f64::from(ma) / 1e3;
        write!(f, "as {}: ", self.kind.label())?;
        match (self.voltage_mv, self.max_current_ma) {
            (Some(mv), _) => write!(f, "{:.2}V / {:.2}A", f64::from(mv) / 1e3, amps(self.current_ma))?,
            (None, Some(max)) => write!(f, "{:.2}A (Max {:.2}A)", amps(self.current_ma), amps(max))?,
            (None, None) => write!(f, "{:.2}A", amps(self.current_ma))?,
        }
        if !self.plausible {
            f.write_str(", unlikely")?;
        }
        Ok(())
    }
}

fn fmt_epr(f: &mut fmt::Formatter<'_>, position: u8, rdo: u32, pdo: PowerDataObject) -> fmt::Result {
    match pdo {
        PowerDataObject::FixedSupply(fixed) => {
            let request = FixedVariableSupply(rdo);
            write!(
                f,
                "EPR Fixed PDO#{position} ({:.1}V) @ {:.2}A (Max {:.2}A)",
                fixed.voltage().volts(),
                request.operating_current().amps(),
                request.max_operating_current().amps()
            )
        }
        PowerDataObject::Augmented(Augmented::Spr(pps)) => {
            let request = Avs(rdo);
            write!(
                f,
                "EPR PPS PDO#{position} ({:.1}-{:.1}V) @ {:.2}V / {:.2}A",
                pps.min_voltage().volts(),
                pps.max_voltage().volts(),
                request.output_voltage().volts(),
                request.operating_current().amps()
            )
        }
        PowerDataObject::Augmented(Augmented::Epr(avs)) => {
            let request = Avs(rdo);
            write!(
                f,
                "EPR AVS PDO#{position} ({:.1}-{:.1}V @ {:.0}W) @ {:.2}V / {:.2}A",
                avs.min_voltage().volts(),
                avs.max_voltage().volts(),
                avs.pd_power().watts(),
                request.output_voltage().volts(),
                request.operating_current().amps()
            )
        }
        PowerDataObject::Augmented(_) => write!(f, "EPR Augmented PDO#{position} (Raw=0x{rdo:08X})"),
        _ => write!(f, "EPR PDO#{position} (Raw=0x{rdo:08X}, PDO={pdo:?})"),
    }
}
