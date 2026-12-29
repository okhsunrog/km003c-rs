//! Time bases for text output and for `--from` and `--to`: the meter's
//! clock, seconds since the recording started, and the host's wall clock.
//!
//! A capture keeps the meter's millisecond clock, on which PD messages and
//! samples line up, and the host time when it started (`started_unix_ms`),
//! read just before the streams start. The wall-clock time of anything in it
//! is that start time plus how far it lies from the anchor: the first
//! AdcQueue sample, or without AdcQueue the first PD status block, both from
//! the first polls. That places it within a few tens of milliseconds of the
//! host's clock; the meter's clock does not drift from it noticeably over a
//! capture.

use std::str::FromStr;

use chrono::{DateTime, Days, FixedOffset, Local, NaiveDateTime, NaiveTime, TimeZone, Utc};
use clap::ValueEnum;
use km003c_lib::Timeline;

/// How times are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TimeBase {
    /// The meter's own clock, in seconds since it started
    Meter,
    /// Seconds since the recording started, at its first sample
    Elapsed,
    /// The host's local time of day, with milliseconds
    Local,
    /// The host's time in UTC, as ISO 8601 with milliseconds
    Utc,
}

impl TimeBase {
    pub const fn is_wall_clock(self) -> bool {
        matches!(self, Self::Local | Self::Utc)
    }
}

/// Times on a timeline's axis as a [`TimeBase`] shows them.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    pub base: TimeBase,
    started_unix_ms: u64,
    /// The time on the axis that `started_unix_ms` stands for, once known.
    anchor_ms: Option<u64>,
    /// Whether the anchor is the first sample rather than the first status
    /// block.
    samples: bool,
}

impl Clock {
    /// A clock for a stream that started at `started_unix_ms`, anchored at
    /// its first sample when it has AdcQueue (`samples`), else at its first
    /// status block. [`Self::observe`] finds the anchor.
    pub const fn new(base: TimeBase, started_unix_ms: u64, samples: bool) -> Self {
        Self {
            base,
            started_unix_ms,
            anchor_ms: None,
            samples,
        }
    }

    /// A clock for a whole timeline, such as a capture's.
    pub fn of(base: TimeBase, started_unix_ms: u64, timeline: &Timeline) -> Self {
        let mut clock = Self::new(base, started_unix_ms, !timeline.samples().is_empty());
        clock.observe(timeline);
        clock
    }

    /// Fix the anchor once the timeline holds it; it stays when the anchor
    /// drops off a live timeline.
    pub fn observe(&mut self, timeline: &Timeline) {
        if self.anchor_ms.is_none() {
            self.anchor_ms = if self.samples {
                timeline.samples().front().map(|sample| sample.time_ms)
            } else {
                timeline.statuses().front().map(|status| status.time_ms)
            };
        }
    }

    fn anchor_ms(&self, timeline: &Timeline) -> i64 {
        self.anchor_ms.unwrap_or_else(|| timeline.origin_ms()) as i64
    }

    /// The host's Unix time in milliseconds for a time on the axis.
    pub fn unix_ms(&self, timeline: &Timeline, time_ms: u64) -> i64 {
        self.started_unix_ms as i64 + time_ms as i64 - self.anchor_ms(timeline)
    }

    /// The time on the axis for a Unix time in milliseconds.
    fn axis_ms(&self, timeline: &Timeline, unix_ms: i64) -> i64 {
        self.anchor_ms(timeline) + unix_ms - self.started_unix_ms as i64
    }

    /// A time on the axis in this base: `854.119`, `12.345`,
    /// `20:25:30.474` or `2026-12-09T17:25:30.474Z`.
    pub fn stamp(&self, timeline: &Timeline, time_ms: u64) -> String {
        match self.base {
            TimeBase::Meter => format!("{:.3}", meter_ms(timeline, time_ms) as f64 / 1000.0),
            TimeBase::Elapsed => format!("{:.3}", timeline.seconds(time_ms)),
            TimeBase::Local | TimeBase::Utc => wall_clock(self.base, self.unix_ms(timeline, time_ms)),
        }
    }

    /// The stamp as the PD log brackets it: `[854.119s]`, `[20:25:30.474]`.
    pub fn bracketed(&self, timeline: &Timeline, time_ms: u64) -> String {
        let stamp = self.stamp(timeline, time_ms);
        if self.base.is_wall_clock() {
            format!("[{stamp}]")
        } else {
            format!("[{stamp}s]")
        }
    }

    /// The width of a stamp in a column.
    pub const fn width(&self) -> usize {
        match self.base {
            TimeBase::Meter | TimeBase::Elapsed => 9,
            TimeBase::Local => 12,
            TimeBase::Utc => 24,
        }
    }

    /// The heading of a column of stamps, with the unit.
    pub const fn heading(&self) -> &'static str {
        match self.base {
            TimeBase::Meter => "meter [s]",
            TimeBase::Elapsed => "t [s]",
            TimeBase::Local => "local time",
            TimeBase::Utc => "UTC time",
        }
    }
}

/// The meter's own milliseconds for a time on the axis.
fn meter_ms(timeline: &Timeline, time_ms: u64) -> u64 {
    timeline.device_ms(time_ms).unwrap_or(time_ms)
}

/// A Unix time in milliseconds on the wall clock: the local time of day, or
/// the UTC date and time.
pub fn wall_clock(base: TimeBase, unix_ms: i64) -> String {
    let Some(time) = DateTime::from_timestamp_millis(unix_ms) else {
        return format!("{unix_ms} ms");
    };
    match base {
        TimeBase::Utc => time.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        _ => time.with_timezone(&Local).format("%H:%M:%S%.3f").to_string(),
    }
}

/// A Unix time in milliseconds as the local date and time with its offset,
/// `2026-12-09 20:25:30.474 +03:00`.
pub fn local_date_time(unix_ms: i64) -> String {
    DateTime::from_timestamp_millis(unix_ms).map_or_else(
        || format!("{unix_ms} ms"),
        |time| {
            time.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S%.3f %:z")
                .to_string()
        },
    )
}

/// A Unix time in milliseconds as the local date and time in a file name,
/// `2026-12-09-202530`: files sort by it.
pub fn file_stamp(unix_ms: u64) -> String {
    i64::try_from(unix_ms)
        .ok()
        .and_then(DateTime::from_timestamp_millis)
        .map_or_else(
            || unix_ms.to_string(),
            |time| time.with_timezone(&Local).format("%Y-%m-%d-%H%M%S").to_string(),
        )
}

/// A time given on the command line, placed on a timeline by
/// [`Self::resolve`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TimeSpec {
    /// Seconds: on the meter's clock with `--time meter`, else since the
    /// recording started.
    Seconds(f64),
    /// A time of day, on the day that puts it nearest the capture.
    TimeOfDay(NaiveTime),
    /// A date and time without an offset.
    DateTime(NaiveDateTime),
    /// A date and time with `Z` or an offset.
    Zoned(DateTime<FixedOffset>),
}

impl FromStr for TimeSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if let Ok(seconds) = text.strip_suffix('s').unwrap_or(text).trim_end().parse::<f64>()
            && seconds.is_finite()
        {
            return Ok(Self::Seconds(seconds));
        }
        if let Ok(time) = DateTime::parse_from_rfc3339(text) {
            return Ok(Self::Zoned(time));
        }
        for format in [
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M",
        ] {
            if let Ok(time) = NaiveDateTime::parse_from_str(text, format) {
                return Ok(Self::DateTime(time));
            }
        }
        for format in ["%H:%M:%S%.f", "%H:%M"] {
            if let Ok(time) = NaiveTime::parse_from_str(text, format) {
                return Ok(Self::TimeOfDay(time));
            }
        }
        Err(format!(
            "`{text}` is neither seconds (854.1), a time of day (20:25:30.5) nor a date and time \
             (2026-12-09 20:25:30, or ISO 8601 with Z or an offset)"
        ))
    }
}

impl TimeSpec {
    /// The time on `timeline`'s axis in milliseconds. A time of day or a
    /// date and time without an offset is in UTC with `--time utc` and local
    /// otherwise; seconds are on the meter's clock with `--time meter` and
    /// since the recording started otherwise.
    pub fn resolve(self, clock: &Clock, timeline: &Timeline) -> Option<i64> {
        match self {
            Self::Seconds(seconds) => {
                let millis = (seconds * 1000.0).round() as i64;
                Some(match clock.base {
                    TimeBase::Meter => millis + meter_offset(timeline)?,
                    _ => timeline.origin_ms() as i64 + millis,
                })
            }
            Self::Zoned(time) => Some(clock.axis_ms(timeline, time.timestamp_millis())),
            Self::DateTime(time) => Some(clock.axis_ms(timeline, unix_ms_in(clock.base, time)?)),
            Self::TimeOfDay(time) => {
                let range = timeline.time_range_ms()?;
                let (first, last) = (
                    clock.unix_ms(timeline, *range.start()),
                    clock.unix_ms(timeline, *range.end()),
                );
                let day = DateTime::from_timestamp_millis(first)?;
                let day = match clock.base {
                    TimeBase::Utc => day.date_naive(),
                    _ => day.with_timezone(&Local).date_naive(),
                };
                let distance = |unix_ms: i64| {
                    if unix_ms < first {
                        first - unix_ms
                    } else {
                        unix_ms.saturating_sub(last).max(0)
                    }
                };
                [
                    day.checked_sub_days(Days::new(1)),
                    Some(day),
                    day.checked_add_days(Days::new(1)),
                ]
                .into_iter()
                .flatten()
                .filter_map(|day| unix_ms_in(clock.base, day.and_time(time)))
                .min_by_key(|&unix_ms| distance(unix_ms))
                .map(|unix_ms| clock.axis_ms(timeline, unix_ms))
            }
        }
    }
}

/// A duration on the command line: `500ms`, `1s`, `2.5s`, `5m` or
/// `5min`, `1h`, or bare seconds; at least a millisecond.
pub fn parse_duration(text: &str) -> Result<std::time::Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let scale = match unit.trim() {
        "ms" => 1e-3,
        "" | "s" | "sec" => 1.0,
        "m" | "min" => 60.0,
        "h" => 3600.0,
        _ => f64::NAN,
    };
    let seconds = number.parse::<f64>().map(|number| number * scale);
    match seconds {
        Ok(seconds) if (1e-3..1e9).contains(&seconds) => Ok(std::time::Duration::from_secs_f64(seconds)),
        _ => Err(format!(
            "`{text}` is not a duration: give a number with ms, s, m or h, such as 500ms, 1s or 5m"
        )),
    }
}

/// What the axis adds to the meter's clock, in the timeline's latest epoch.
fn meter_offset(timeline: &Timeline) -> Option<i64> {
    let end = *timeline.time_range_ms()?.end();
    Some(end as i64 - timeline.device_ms(end)? as i64)
}

/// A date and time without an offset as Unix milliseconds: UTC for the UTC
/// base, local otherwise.
fn unix_ms_in(base: TimeBase, time: NaiveDateTime) -> Option<i64> {
    match base {
        TimeBase::Utc => Some(Utc.from_utc_datetime(&time).timestamp_millis()),
        _ => Local
            .from_local_datetime(&time)
            .earliest()
            .map(|time| time.timestamp_millis()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use km003c_lib::uom::si::electric_current::ampere;
    use km003c_lib::uom::si::electric_potential::volt;
    use km003c_lib::uom::si::f64::{ElectricCurrent, ElectricPotential};
    use km003c_lib::{AdcQueueSample, DeviceTime, SampleRate};

    /// 2026-12-09T17:25:30.474Z
    pub const STARTED_UNIX_MS: u64 = 1_796_837_130_474;

    pub fn sample(time_ms: u32, volts: f64, amps: f64) -> AdcQueueSample {
        let vbus = ElectricPotential::new::<volt>(volts);
        let ibus = ElectricCurrent::new::<ampere>(amps);
        AdcQueueSample {
            timestamp: DeviceTime::from_millis(time_ms),
            vbus,
            ibus,
            power: vbus * ibus,
            cc1: ElectricPotential::new::<volt>(0.0),
            cc2: ElectricPotential::new::<volt>(0.0),
            vdp: ElectricPotential::new::<volt>(0.0),
            vdm: ElectricPotential::new::<volt>(0.0),
        }
    }

    /// Ten seconds at 10 SPS, from meter time 854 s.
    fn timeline() -> Timeline {
        let mut timeline = Timeline::default();
        let samples: Vec<_> = (0..100).map(|n| sample(854_000 + n * 100, 9.0, -1.0)).collect();
        timeline.push_samples(&samples, SampleRate::Sps10);
        timeline
    }

    #[test]
    fn times_parse_as_seconds_times_of_day_and_dates() {
        let parse = |text: &str| text.parse::<TimeSpec>().unwrap();
        assert_eq!(parse("854.1"), TimeSpec::Seconds(854.1));
        assert_eq!(parse("-2s"), TimeSpec::Seconds(-2.0));
        assert_eq!(
            parse("20:25:30.5"),
            TimeSpec::TimeOfDay(NaiveTime::from_hms_milli_opt(20, 25, 30, 500).unwrap())
        );
        assert_eq!(
            parse("20:25"),
            TimeSpec::TimeOfDay(NaiveTime::from_hms_opt(20, 25, 0).unwrap())
        );
        let date_time = NaiveDateTime::parse_from_str("2026-12-09 20:25:30", "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(parse("2026-12-09 20:25:30"), TimeSpec::DateTime(date_time));
        assert_eq!(parse("2026-12-09T20:25:30"), TimeSpec::DateTime(date_time));
        assert!(matches!(parse("2026-12-09T17:25:30.474Z"), TimeSpec::Zoned(_)));
        assert!(matches!(parse("2026-12-09T20:25:30+03:00"), TimeSpec::Zoned(_)));
        assert!("soon".parse::<TimeSpec>().is_err());
        assert!("nan".parse::<TimeSpec>().is_err());
    }

    #[test]
    fn durations_parse_with_their_units() {
        let ms = |text: &str| parse_duration(text).map(|duration| duration.as_millis());
        assert_eq!(ms("500ms"), Ok(500));
        assert_eq!(ms("1s"), Ok(1_000));
        assert_eq!(ms("2.5"), Ok(2_500));
        assert_eq!(ms("5m"), Ok(300_000));
        assert_eq!(ms("5min"), Ok(300_000));
        assert_eq!(ms("1h"), Ok(3_600_000));
        for bad in ["", "0", "0.1ms", "-1s", "1d", "s", "1.2.3s"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_base_stamps_the_same_moment() {
        let timeline = timeline();
        let at = timeline.samples()[25].time_ms;
        let clock = |base| Clock::of(base, STARTED_UNIX_MS, &timeline);
        assert_eq!(clock(TimeBase::Meter).stamp(&timeline, at), "856.500");
        assert_eq!(clock(TimeBase::Elapsed).stamp(&timeline, at), "2.500");
        assert_eq!(clock(TimeBase::Utc).stamp(&timeline, at), "2026-12-09T17:25:32.974Z");
        assert_eq!(
            clock(TimeBase::Utc).unix_ms(&timeline, at),
            STARTED_UNIX_MS as i64 + 2_500
        );
        let local = DateTime::from_timestamp_millis(STARTED_UNIX_MS as i64 + 2_500)
            .unwrap()
            .with_timezone(&Local)
            .format("%H:%M:%S%.3f")
            .to_string();
        assert_eq!(clock(TimeBase::Local).stamp(&timeline, at), local);
        assert_eq!(clock(TimeBase::Meter).bracketed(&timeline, at), "[856.500s]");
        assert_eq!(
            clock(TimeBase::Utc).bracketed(&timeline, at),
            "[2026-12-09T17:25:32.974Z]"
        );
    }

    #[test]
    fn a_live_clock_keeps_its_first_anchor() {
        let mut timeline = Timeline::live(km003c_lib::TimelineCapacity {
            samples: 10,
            statuses: 10,
            pd_entries: 10,
            trace_entries: 10,
        });
        let mut clock = Clock::new(TimeBase::Utc, STARTED_UNIX_MS, true);
        timeline.push_samples(&[sample(1_000, 5.0, 0.0)], SampleRate::Sps10);
        clock.observe(&timeline);
        let samples: Vec<_> = (1..50).map(|n| sample(1_000 + n * 100, 5.0, 0.0)).collect();
        timeline.push_samples(&samples, SampleRate::Sps10);
        clock.observe(&timeline);
        let last = timeline.samples().back().unwrap().time_ms;
        assert_eq!(clock.unix_ms(&timeline, last), STARTED_UNIX_MS as i64 + 4_900);
    }

    #[test]
    fn command_line_times_land_on_the_axis() {
        let timeline = timeline();
        let origin = timeline.origin_ms() as i64;
        let resolve = |base, text: &str| {
            text.parse::<TimeSpec>()
                .unwrap()
                .resolve(&Clock::of(base, STARTED_UNIX_MS, &timeline), &timeline)
                .unwrap()
        };
        assert_eq!(resolve(TimeBase::Elapsed, "2.5"), origin + 2_500);
        assert_eq!(resolve(TimeBase::Local, "2.5"), origin + 2_500);
        assert_eq!(resolve(TimeBase::Meter, "856.5"), origin + 2_500);
        assert_eq!(resolve(TimeBase::Meter, "2026-12-09T17:25:32.974Z"), origin + 2_500);
        assert_eq!(resolve(TimeBase::Utc, "2026-12-09 17:25:32.974"), origin + 2_500);
        assert_eq!(resolve(TimeBase::Utc, "17:25:32.974"), origin + 2_500);
        // The time of day is taken on the day nearest the capture.
        assert_eq!(resolve(TimeBase::Utc, "17:25:20"), origin - 10_474);
    }

    #[test]
    fn a_time_of_day_after_midnight_is_on_the_next_day() {
        // A capture that starts at 23:59:55 UTC.
        let started = STARTED_UNIX_MS - (17 * 3600 + 25 * 60 + 30) * 1000 - 474 + (23 * 3600 + 59 * 60 + 55) * 1000;
        let timeline = timeline();
        let clock = Clock::of(TimeBase::Utc, started, &timeline);
        let at = "00:00:01"
            .parse::<TimeSpec>()
            .unwrap()
            .resolve(&clock, &timeline)
            .unwrap();
        assert_eq!(at, timeline.origin_ms() as i64 + 6_000);
    }
}
