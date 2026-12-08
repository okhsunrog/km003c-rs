//! Settings the front ends remember between runs.
//!
//! The app keeps [`Preferences`] as JSON in a file of its choice, so the
//! sample rate, the chart and the PD filters stay as the user left them.
//! Unknown fields are ignored and missing ones take their defaults, so older
//! and newer versions can share a file.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::adcqueue::SampleRate;
use crate::measurement::Metric;
use crate::recording::RecordingFormat;

/// How the chart's value axes follow the data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlotScaleMode {
    /// Round steps from zero up to the highest value held, so the axis
    /// changes only when the data outgrows it.
    #[default]
    #[serde(alias = "stepped")]
    Stable,
    /// Fitted to the data in view.
    Fit,
    /// Set by the user, kept in [`Preferences::y_ranges`].
    Manual,
}

/// The app's colour theme. System follows the operating system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppearanceTheme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Preferences {
    pub theme: AppearanceTheme,
    /// Zoom of the whole UI, on top of the display's scale factor, from 0.8
    /// to 1.5.
    pub ui_scale: f32,
    pub sample_rate: SampleRate,
    /// Width of the time window the chart follows the meter with, `None` for
    /// all data.
    pub time_window_seconds: Option<f64>,
    pub recording_format: RecordingFormat,
    /// Also read the firmware's Type-C and protocol-engine trace.
    pub pd_trace_enabled: bool,
    /// Leave GoodCRC acknowledgements out of the PD log.
    pub pd_hide_good_crc: bool,
    /// The series the chart shows.
    pub chart_series: Vec<Metric>,
    /// Record `.km003c` captures rather than tables in
    /// [`Self::recording_format`].
    pub record_captures: bool,
    /// Captures include the meter's serial number and UUID.
    pub identify_in_captures: bool,
    /// How the chart's value axes follow the data.
    pub y_scale: PlotScaleMode,
    /// The range of each value axis in [`PlotScaleMode::Manual`], by unit
    /// such as "V".
    pub y_ranges: std::collections::BTreeMap<String, [f64; 2]>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: AppearanceTheme::System,
            ui_scale: 1.0,
            sample_rate: SampleRate::Sps50,
            time_window_seconds: Some(30.0),
            recording_format: RecordingFormat::Parquet,
            pd_trace_enabled: false,
            pd_hide_good_crc: true,
            chart_series: vec![Metric::Voltage, Metric::Current],
            record_captures: true,
            identify_in_captures: false,
            y_scale: PlotScaleMode::Stable,
            y_ranges: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PreferencesError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid preferences file: {0}")]
    Json(#[from] serde_json::Error),
}

impl Preferences {
    /// Read `path`, or the defaults when it is missing or unreadable.
    pub fn load(path: &Path) -> Self {
        match Self::try_load(path) {
            Ok(preferences) => preferences,
            Err(PreferencesError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => {
                warn!("Using default preferences; {} is unusable: {error}", path.display());
                Self::default()
            }
        }
    }

    /// Read `path`. A field this version cannot read, such as an enum value
    /// from a newer version, keeps its default instead of discarding every
    /// other setting.
    pub fn try_load(path: &Path) -> Result<Self, PreferencesError> {
        Self::from_json(&std::fs::read(path)?)
    }

    /// Read preferences stored as JSON, such as in a browser's storage, the
    /// way [`Self::try_load`] reads a file: a field this version cannot read
    /// keeps its default.
    pub fn from_json(json: &[u8]) -> Result<Self, PreferencesError> {
        let stored: serde_json::Value = serde_json::from_slice(json)?;
        let serde_json::Value::Object(fields) = stored else {
            return Ok(serde_json::from_value::<Self>(stored)?.sanitized());
        };
        let mut merged = serde_json::to_value(Self::default())?;
        for (key, value) in fields {
            // Fields this version does not know are left out, rather than
            // carried into every attempt below.
            if merged.get(key.as_str()).is_none() {
                continue;
            }
            let mut candidate = merged.clone();
            candidate[key.as_str()] = value;
            if serde_json::from_value::<Self>(candidate.clone()).is_ok() {
                merged = candidate;
            } else {
                warn!("Ignoring unreadable preference {key:?}");
            }
        }
        Ok(serde_json::from_value::<Self>(merged)?.sanitized())
    }

    /// The zoom of the UI the app offers, as a fraction of the system's.
    pub const UI_SCALE: std::ops::RangeInclusive<f32> = 0.8..=1.5;
    /// The longest time window the chart follows the meter with, in seconds.
    pub const MAX_TIME_WINDOW_SECONDS: f64 = 3600.0;

    /// The preferences with every value in its range: a hand-edited or
    /// corrupted file must not reach the UI as a negative time window or an
    /// infinite zoom. Values out of range take their defaults or the nearest
    /// allowed value.
    pub fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        self.time_window_seconds = match self.time_window_seconds {
            Some(seconds) if seconds.is_finite() && seconds > 0.0 => {
                Some(seconds.clamp(0.01, Self::MAX_TIME_WINDOW_SECONDS))
            }
            Some(_) => defaults.time_window_seconds,
            None => None,
        };
        self.ui_scale = if self.ui_scale.is_finite() {
            self.ui_scale.clamp(*Self::UI_SCALE.start(), *Self::UI_SCALE.end())
        } else {
            defaults.ui_scale
        };
        self.y_ranges
            .retain(|_, [low, high]| low.is_finite() && high.is_finite() && low < high);
        self
    }

    /// The preferences as JSON, as [`Self::save`] writes them.
    pub fn to_json(&self) -> Result<String, PreferencesError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Write `path`, creating its directory. The file is replaced whole, so a
    /// crash mid-write leaves the previous version.
    pub fn save(&self, path: &Path) -> Result<(), PreferencesError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut partial = path.as_os_str().to_os_string();
        partial.push(format!(".{}.partial", std::process::id()));
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&partial)?;
            file.write_all(self.to_json()?.as_bytes())?;
            // On disk before the rename, so a power loss cannot leave an
            // empty file under the real name.
            file.sync_all()?;
        }
        std::fs::rename(&partial, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip_through_a_file() {
        let dir = std::env::temp_dir().join(format!("km003c-preferences-{}", std::process::id()));
        let path = dir.join("nested/preferences.json");
        let preferences = Preferences {
            sample_rate: SampleRate::Sps1000,
            time_window_seconds: None,
            recording_format: RecordingFormat::Csv,
            pd_trace_enabled: true,
            pd_hide_good_crc: false,
            chart_series: vec![Metric::Power, Metric::Cc1],
            y_scale: PlotScaleMode::Manual,
            y_ranges: [("V".to_owned(), [4.5, 9.5])].into(),
            theme: AppearanceTheme::Light,
            ui_scale: 1.25,
            ..Preferences::default()
        };

        preferences.save(&path).unwrap();

        assert_eq!(Preferences::try_load(&path).unwrap(), preferences);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_fields_take_their_defaults_and_unknown_ones_are_ignored() {
        let preferences: Preferences = serde_json::from_str(r#"{"sample_rate": "Sps10", "added_later": 1}"#).unwrap();

        assert_eq!(preferences.sample_rate, SampleRate::Sps10);
        assert_eq!(preferences.chart_series, Preferences::default().chart_series);
    }

    #[test]
    fn one_unreadable_field_keeps_the_others() {
        let path = std::env::temp_dir().join(format!("km003c-newer-preferences-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{"sample_rate": "Sps10", "theme": "AddedLater", "pd_hide_good_crc": false, "y_scale": "stepped"}"#,
        )
        .unwrap();

        let preferences = Preferences::try_load(&path).unwrap();
        assert_eq!(preferences.sample_rate, SampleRate::Sps10);
        assert_eq!(preferences.theme, Preferences::default().theme);
        assert!(!preferences.pd_hide_good_crc);
        assert_eq!(
            preferences.y_scale,
            PlotScaleMode::Stable,
            "the older name is still read"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn values_out_of_range_are_sanitized() {
        let preferences = Preferences::from_json(
            br#"{"time_window_seconds": -5, "ui_scale": 40, "y_ranges": {"V": [5, 1], "A": [0, 3]}}"#,
        )
        .unwrap();
        assert_eq!(
            preferences.time_window_seconds,
            Preferences::default().time_window_seconds
        );
        assert_eq!(preferences.ui_scale, 1.5);
        assert_eq!(preferences.y_ranges.len(), 1, "the reversed range is dropped");
        let huge = Preferences::from_json(br#"{"time_window_seconds": 1e300}"#).unwrap();
        assert_eq!(huge.time_window_seconds, Some(Preferences::MAX_TIME_WINDOW_SECONDS));
    }

    #[test]
    fn preferences_round_trip_through_json() {
        let preferences = Preferences {
            sample_rate: SampleRate::Sps2,
            chart_series: vec![Metric::Voltage],
            ..Preferences::default()
        };
        let json = preferences.to_json().unwrap();
        assert_eq!(Preferences::from_json(json.as_bytes()).unwrap(), preferences);
        assert!(Preferences::from_json(b"not json").is_err());
    }

    #[test]
    fn an_unreadable_file_gives_the_defaults() {
        let path = std::env::temp_dir().join(format!("km003c-bad-preferences-{}.json", std::process::id()));
        std::fs::write(&path, "not json").unwrap();

        assert_eq!(Preferences::load(&path), Preferences::default());
        assert_eq!(
            Preferences::load(Path::new("/nonexistent/km003c.json")),
            Preferences::default()
        );
        std::fs::remove_file(path).unwrap();
    }
}
