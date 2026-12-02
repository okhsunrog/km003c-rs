//! Firmware versions and the protocol layouts that depend on them.
//!
//! Some payloads changed between firmware releases: the tail of the ADC
//! reply, PdTrace timestamps and markers, and Type-C state names. Parsing
//! takes a [`ParseContext`] naming the firmware, and [`FirmwareVersion::layout`]
//! maps a version to the layout of the nearest verified release.

use std::fmt;
use std::str::FromStr;

use crate::adcqueue::SampleRate;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// A firmware version as the meter reports it, such as `2.0.7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct FirmwareVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
}

impl FirmwareVersion {
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self { major, minor, patch }
    }

    /// The layout of the newest verified release that is not newer than this
    /// version, or of the oldest verified release for anything older.
    ///
    /// Behaviour persists until a release changes it, so an unverified version
    /// between two verified ones most likely behaves like the older one.
    pub fn layout(self) -> LayoutMatch {
        let mut chosen = VERIFIED_RELEASES[0];
        for release in VERIFIED_RELEASES {
            if release.0 <= self {
                chosen = release;
            }
        }
        LayoutMatch {
            layout: chosen.1,
            reference: chosen.0,
            exact: chosen.0 == self,
        }
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Why a firmware version string could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a firmware version: {0:?}")]
pub struct ParseFirmwareVersionError(String);

impl FromStr for FirmwareVersion {
    type Err = ParseFirmwareVersionError;

    /// Reads `2.0.7`, `V2.0.7` or `2.0.7 beta`: three numbers, an optional
    /// leading `V`, anything after whitespace ignored.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = || ParseFirmwareVersionError(text.to_string());
        let core = text.split_whitespace().next().ok_or_else(error)?;
        let core = core.strip_prefix(['V', 'v']).unwrap_or(core);
        let mut parts = core.split('.').map(|part| part.parse::<u8>().map_err(|_| error()));
        let version = Self::new(
            parts.next().ok_or_else(error)??,
            parts.next().ok_or_else(error)??,
            parts.next().ok_or_else(error)??,
        );
        if parts.next().is_some() {
            return Err(error());
        }
        Ok(version)
    }
}

/// Payload layouts that differ between firmware generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum FirmwareLayout {
    /// Firmware up to 1.9.9: ADC reply bytes 38-43 hold the CC2, D+ and D-
    /// averages; PdTrace timestamps are whole seconds and its receive markers
    /// are 0x82/0x83.
    V1,
    /// Firmware 2.0.0 and later: ADC reply bytes 39-43 hold other device values;
    /// PdTrace timestamps are milliseconds and its receive markers are
    /// 0x86/0x87.
    V2,
}

/// Releases whose layout was checked on a meter (HW 2.1), oldest first: the
/// ADC reply tail, the GetData mask served without authentication, PdTrace
/// timestamps and the LogMetadata CRC. 1.9.9 and 2.0.7 were also read in
/// their disassembly. No public release lies between 1.9.9 and 2.0.0, so the
/// change happened there.
pub const VERIFIED_RELEASES: [(FirmwareVersion, FirmwareLayout); 8] = [
    (FirmwareVersion::new(1, 8, 6), FirmwareLayout::V1),
    (FirmwareVersion::new(1, 9, 5), FirmwareLayout::V1),
    (FirmwareVersion::new(1, 9, 9), FirmwareLayout::V1),
    (FirmwareVersion::new(2, 0, 0), FirmwareLayout::V2),
    (FirmwareVersion::new(2, 0, 1), FirmwareLayout::V2),
    (FirmwareVersion::new(2, 0, 5), FirmwareLayout::V2),
    (FirmwareVersion::new(2, 0, 6), FirmwareLayout::V2),
    (FirmwareVersion::new(2, 0, 7), FirmwareLayout::V2),
];

/// The layout chosen for a firmware version and the release it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutMatch {
    pub layout: FirmwareLayout,
    /// The verified release whose layout was taken.
    pub reference: FirmwareVersion,
    /// Whether the version is that release itself.
    pub exact: bool,
}

/// What a parser needs to know beyond the bytes of a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParseContext {
    /// Firmware of the meter that produced the response. Without it the
    /// newest verified layout is assumed, as new meters ship with it.
    pub firmware: Option<FirmwareVersion>,
    /// Rate selected with StartGraph; AdcQueue's auxiliary voltages use
    /// rate-dependent units, so without it AdcQueue samples stay raw.
    pub graph_rate: Option<SampleRate>,
}

impl ParseContext {
    pub const fn new() -> Self {
        Self {
            firmware: None,
            graph_rate: None,
        }
    }

    pub const fn with_firmware(mut self, firmware: FirmwareVersion) -> Self {
        self.firmware = Some(firmware);
        self
    }

    pub const fn with_graph_rate(mut self, rate: SampleRate) -> Self {
        self.graph_rate = Some(rate);
        self
    }

    /// The payload layout to parse with.
    pub fn layout(&self) -> FirmwareLayout {
        match self.firmware {
            Some(version) => version.layout().layout,
            None => VERIFIED_RELEASES[VERIFIED_RELEASES.len() - 1].1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> FirmwareVersion {
        text.parse().unwrap()
    }

    #[test]
    fn parses_reported_version_strings() {
        assert_eq!(version("2.0.7"), FirmwareVersion::new(2, 0, 7));
        assert_eq!(version("V1.9.9"), FirmwareVersion::new(1, 9, 9));
        assert_eq!(version("1.9.5 beta"), FirmwareVersion::new(1, 9, 5));
        for bad in ["", "2.0", "2.0.7.1", "x.0.7", "2.0.300"] {
            assert!(bad.parse::<FirmwareVersion>().is_err(), "{bad}");
        }
    }

    #[test]
    fn picks_the_nearest_older_verified_release() {
        let exact = version("2.0.7").layout();
        assert_eq!((exact.layout, exact.exact), (FirmwareLayout::V2, true));

        // Between verified releases: the older one.
        let between = version("2.0.3").layout();
        assert_eq!(between.layout, FirmwareLayout::V2);
        assert_eq!(between.reference, version("2.0.1"));
        assert!(!between.exact);
        assert_eq!(version("1.9.7").layout().reference, version("1.9.5"));

        // The change sits between 1.9.9 and 2.0.0.
        assert_eq!(version("1.9.9").layout().layout, FirmwareLayout::V1);
        assert_eq!(version("2.0.0").layout().layout, FirmwareLayout::V2);

        // Newer than all: the newest. Older than all: the oldest.
        assert_eq!(version("2.1.0").layout().layout, FirmwareLayout::V2);
        assert_eq!(version("1.7.9").layout().reference, version("1.8.6"));
    }

    #[test]
    fn an_unknown_firmware_assumes_the_newest_layout() {
        assert_eq!(ParseContext::new().layout(), FirmwareLayout::V2);
        assert_eq!(
            ParseContext::new().with_firmware(version("1.9.9")).layout(),
            FirmwareLayout::V1
        );
    }
}
