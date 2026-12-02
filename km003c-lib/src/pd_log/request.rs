//! A sink's power request and the PDO it selects.

use std::fmt;

use usbpd::protocol_layer::message::data::request::{Avs, FixedVariableSupply, PowerSource, RawDataObject};
use usbpd::protocol_layer::message::data::source_capabilities::{Augmented, PowerDataObject};

use super::format::{Amps, Volts, Watts, format_pdo};

/// A Request or EPR_Request, with the PDO it selects when that is known.
///
/// An EPR_Request carries a copy of the PDO. For a fixed-supply or
/// unrecognised SPR request the PDO comes from the Source_Capabilities offered
/// before it; for the other kinds the request alone is described.
#[derive(Debug, Clone, Copy)]
pub struct PdRequest {
    request: PowerSource,
    pdo: Option<PowerDataObject>,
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
        Self { request, pdo }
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
    /// The request on one line, such as `PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
            (PowerSource::EprRequest(request), _) => fmt_epr(f, position, request.rdo, &request.pdo),
            (PowerSource::Unknown(raw), Some(pdo)) => write!(
                f,
                "PDO#{position} ({}) @ {:.1}A",
                format_pdo(pdo),
                FixedVariableSupply(raw.0).operating_current().amps()
            ),
            (PowerSource::Unknown(raw), None) => write!(f, "PDO#{position} (Raw=0x{:08X})", raw.0),
        }
    }
}

fn fmt_epr(f: &mut fmt::Formatter<'_>, position: u8, rdo: u32, pdo: &PowerDataObject) -> fmt::Result {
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
