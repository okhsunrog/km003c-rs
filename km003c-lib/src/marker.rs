//! Markers: notes on a recording's time axis, by the user, while it runs or
//! later, or by the recorder itself, such as where the meter went away and
//! came back.

use std::fmt;

/// What a marker records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum MarkerKind {
    /// A note the user added.
    Note,
    /// The meter stopped answering or went away; the recording waits for it.
    Disconnected,
    /// The meter answers again after a [`Self::Disconnected`].
    Reconnected,
}

impl MarkerKind {
    /// `note`, `disconnected` or `reconnected`, as captures store it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Disconnected => "disconnected",
            Self::Reconnected => "reconnected",
        }
    }

    /// The kind a capture names; a kind from a newer writer reads as a note.
    pub fn from_name(name: &str) -> Self {
        match name {
            "disconnected" => Self::Disconnected,
            "reconnected" => Self::Reconnected,
            _ => Self::Note,
        }
    }
}

impl fmt::Display for MarkerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A marker: what, and when on the host's clock. Where it lies in a
/// recording is told apart from it, in the meter's time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Marker {
    pub kind: MarkerKind,
    pub text: String,
    /// The host's time of the moment it marks, in Unix milliseconds.
    pub unix_ms: u64,
}

impl Marker {
    /// A marker added now.
    pub fn now(kind: MarkerKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            unix_ms: crate::runtime::SystemTime::now()
                .duration_since(crate::runtime::SystemTime::UNIX_EPOCH)
                .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
        }
    }
}
