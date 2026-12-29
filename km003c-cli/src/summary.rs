//! The sums of `km003c inspect` as JSON; `km003c_lib::summary` works them
//! out.

use km003c_lib::pd_log::{Inferred, format_pdo};
use km003c_lib::summary::{BatterySummary, Contract, Extent, Problem, Readings, Requested, Spread, Stats};
use km003c_lib::{BatterySource, Timeline};
use serde_json::{Value, json};

use crate::time::Clock;

pub fn stats_json(stats: &Stats) -> Value {
    let spread = |spread: Spread| json!({"min": spread.min, "mean": spread.mean, "max": spread.max});
    json!({
        "samples": stats.samples,
        "duration_us": stats.duration_us,
        "vbus_uv": spread(stats.vbus_uv),
        "ibus_ua": spread(stats.ibus_ua),
        "power_uw": spread(stats.power_uw),
        "charge_uah": stats.charge_uah,
        "energy_uwh": stats.energy_uwh,
        "charge_throughput_uah": stats.charge_throughput_uah,
        "energy_throughput_uwh": stats.energy_throughput_uwh,
    })
}

pub fn contract_json(contract: &Contract, timeline: &Timeline, clock: &Clock) -> Value {
    json!({
        "start_elapsed_us": (timeline.seconds(contract.start_ms) * 1e6).round() as i64,
        "start_device_time_ms": timeline.device_ms(contract.start_ms),
        "start_unix_time_ms": clock.unix_ms(timeline, contract.start_ms),
        "duration_ms": contract.end_ms - contract.start_ms,
        "requested": contract.requested.as_ref().map(requested_json),
        "ended_by": contract.ended_by.name(),
        "measurements": contract.stats.as_ref().map(stats_json),
    })
}

pub fn battery_json(summary: &BatterySummary, timeline: &Timeline, source: Option<&BatterySource>) -> Value {
    let elapsed_us = |time_ms| (timeline.seconds(time_ms) * 1e6).round() as i64;
    let degrees = |[low, high]: [i32; 2]| json!({"min": f64::from(low) / 1e3, "max": f64::from(high) / 1e3});
    let mut battery = json!({
        "readings": summary.readings,
        "level_percent": [summary.first.level_percent, summary.last.level_percent],
        "temperature_c": summary.temperature_mc.map(degrees),
        "skin_temperature_c": summary.skin_temperature_mc.map(degrees),
        "mean_power_uw": summary.mean_power_uw(),
        "charge_uah": summary.charge_uah,
        "energy_uwh": summary.energy_uwh,
        "charging": summary.charging.as_ref().map(|charging| json!({
            "start_elapsed_us": elapsed_us(charging.from_ms),
            "duration_ms": charging.to_ms - charging.from_ms,
            "energy_uwh": charging.energy_uwh,
            "from_charger_uwh": charging.from_charger_uwh,
            "efficiency": charging.efficiency(),
            "reached": charging.reached.iter().map(|&(level, after_ms)| json!({
                "level_percent": level,
                "after_ms": after_ms,
            })).collect::<Vec<_>>(),
        })),
    });
    if let Some(source) = source {
        battery["source"] = json!({
            "device": source.device,
            "method": source.method,
            "full_charge_uah": source.full_charge_uah,
            "design_charge_uah": source.design_charge_uah,
            "cycles": source.cycles,
        });
    }
    battery
}

pub fn problem_json(problem: &Problem, timeline: &Timeline, clock: &Clock) -> Value {
    let at = |time_ms| {
        json!({
            "elapsed_us": (timeline.seconds(time_ms) * 1e6).round() as i64,
            "device_time_ms": timeline.device_ms(time_ms),
            "unix_time_ms": clock.unix_ms(timeline, time_ms),
        })
    };
    json!({
        "kind": problem.kind.name(),
        "requested": problem.requested.as_ref().map(requested_json),
        "count": problem.count,
        "first": at(problem.first_ms),
        "last": at(problem.last_ms),
    })
}

fn requested_json(requested: &Requested) -> Value {
    json!({
        "object_position": requested.position,
        "kind": requested.kind,
        "pdo": requested.pdo.as_ref().map(format_pdo),
        "requests": requested.requests,
        "voltage_mv": extent_json(requested.voltage_mv),
        "current_ma": extent_json(requested.current_ma),
        "power_mw": extent_json(requested.power_mw),
        "inferred_from": requested.inferred.map(Inferred::name),
        "readings": (!requested.readings.is_empty())
            .then(|| requested.readings.iter().map(readings_json).collect::<Vec<_>>()),
    })
}

fn readings_json(readings: &Readings) -> Value {
    json!({
        "kind": readings.kind.name(),
        "voltage_mv": extent_json(readings.voltage_mv),
        "current_ma": extent_json(Some(readings.current_ma)),
        "max_current_ma": extent_json(readings.max_current_ma),
        "plausible": readings.plausible,
    })
}

fn extent_json(extent: Option<Extent>) -> Value {
    extent.map_or(Value::Null, |extent| json!([extent.min, extent.max]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::TimeBase;
    use km003c_lib::capture::Capture;

    #[test]
    fn a_contract_as_json_has_what_was_requested_and_what_flowed() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../km003c-share/tests/fixtures/phone-live.km003c"
        );
        let capture = Capture::read(&std::fs::read(path).unwrap()).unwrap();
        let timeline = Timeline::from_capture(&capture).unwrap();
        let clock = Clock::of(TimeBase::Meter, capture.metadata.started_unix_ms, &timeline);
        let contracts = km003c_lib::summary::contracts(&capture, &timeline).unwrap();
        let pps = contracts
            .iter()
            .find(|contract| {
                contract
                    .requested
                    .as_ref()
                    .is_some_and(|requested| requested.kind == "pps")
            })
            .unwrap();
        let json = contract_json(pps, &timeline, &clock);
        assert_eq!(json["requested"]["object_position"], 6);
        assert_eq!(json["requested"]["voltage_mv"], json!([8980, 9340]));
        assert_eq!(json["requested"]["power_mw"], Value::Null);
        assert_eq!(json["duration_ms"], pps.end_ms - pps.start_ms);
        assert_eq!(json["measurements"]["samples"], pps.stats.unwrap().samples);
        assert!(json["measurements"]["vbus_uv"]["mean"].as_f64().unwrap() > 8.9e6);
    }

    #[test]
    fn a_problem_as_json_says_what_was_refused_and_when() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../km003c-slint/tests/fixtures/negotiation.km003c"
        );
        let capture = Capture::read(&std::fs::read(path).unwrap()).unwrap();
        let timeline = Timeline::from_capture(&capture).unwrap();
        let clock = Clock::of(TimeBase::Elapsed, capture.metadata.started_unix_ms, &timeline);
        let problems = km003c_lib::summary::problems(&capture, &timeline, &(0..=u64::MAX)).unwrap();
        let json: Vec<_> = problems
            .iter()
            .map(|problem| problem_json(problem, &timeline, &clock))
            .collect();
        assert_eq!(json.len(), 2);
        assert_eq!(json[0]["kind"], "rejected");
        assert_eq!(json[0]["requested"]["object_position"], 2);
        assert_eq!(json[0]["first"]["elapsed_us"], 20_004_000);
        assert_eq!(json[1]["kind"], "source_soft_reset");
        assert_eq!(json[1]["requested"], Value::Null);
        assert_eq!(json[1]["count"], 1);
    }
}
