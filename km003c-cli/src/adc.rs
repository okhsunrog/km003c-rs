use crate::Result;
use clap::{Args, Subcommand, ValueEnum};
use km003c_lib::uom::si::electric_current::ampere;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::uom::si::f64::Frequency;
use km003c_lib::uom::si::frequency::hertz;
use km003c_lib::uom::si::power::watt;
use km003c_lib::uom::si::thermodynamic_temperature::degree_celsius;
use km003c_lib::{
    DeviceTime, KM003C, SampleRate,
    adc::AdcReplyTail,
    packet::{Attribute, AttributeSet},
};
use std::time::Duration;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Read one set of ADC measurements.
    Read,
    /// Stream ADC measurements at a fixed sample rate.
    Stream(StreamArgs),
}

#[derive(Debug, Args)]
pub struct StreamArgs {
    /// Sample rate in samples per second.
    #[arg(short, long, value_enum, default_value = "50")]
    pub rate: RateArg,
    /// Capture duration in seconds.
    #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: u64,
    /// Print every N-th sample; defaults depend on the sample rate.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub every: Option<u64>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RateArg {
    #[value(name = "2")]
    Sps2,
    #[value(name = "10")]
    Sps10,
    #[value(name = "50")]
    Sps50,
    #[value(name = "1000")]
    Sps1000,
}

impl From<RateArg> for SampleRate {
    fn from(rate: RateArg) -> Self {
        match rate {
            RateArg::Sps2 => Self::Sps2,
            RateArg::Sps10 => Self::Sps10,
            RateArg::Sps50 => Self::Sps50,
            RateArg::Sps1000 => Self::Sps1000,
        }
    }
}

pub async fn read(device: &mut KM003C) -> Result {
    // Request ADC data
    println!("📊 Requesting ADC data...");
    let adc_data = device.request_adc_data().await?;

    // Display the ADC data with nice formatting
    println!("\n{}", "=".repeat(50));
    println!("📈 ADC Measurements");
    println!("{}", "=".repeat(50));

    // Main measurements
    println!("\n⚡ Power Measurements:");
    println!("  VBUS:        {:>8.3} V", adc_data.vbus.get::<volt>());
    println!("  IBUS:        {:>8.3} A", adc_data.ibus.get::<ampere>());
    println!("  IBUS (abs):  {:>8.3} A", adc_data.current_abs().get::<ampere>());
    println!("  Power:       {:>8.3} W", adc_data.power.get::<watt>());
    println!("  Power (abs): {:>8.3} W", adc_data.power_abs().get::<watt>());

    // Averaged measurements
    println!("\n📊 Averaged:");
    println!("  VBUS avg:    {:>8.3} V", adc_data.vbus_average.get::<volt>());
    println!("  IBUS avg:    {:>8.3} A", adc_data.ibus_average.get::<ampere>());

    // Temperature
    println!("\n🌡️  Temperature:");
    match adc_data.temperature {
        Some(temperature) => println!("  Device:      {:>8.1} °C", temperature.get::<degree_celsius>()),
        None => println!("  Device:      not measured at this sample rate"),
    }

    // USB data lines
    println!("\n🔌 USB Data Lines:");
    println!("  D+:          {:>8.3} V", adc_data.vdp.get::<volt>());
    println!("  D-:          {:>8.3} V", adc_data.vdm.get::<volt>());
    if let AdcReplyTail::V1 {
        vdp_average,
        vdm_average,
        ..
    } = adc_data.tail
    {
        println!("  D+ avg:      {:>8.3} V", vdp_average.get::<volt>());
        println!("  D- avg:      {:>8.3} V", vdm_average.get::<volt>());
    }

    // USB-C CC lines
    println!("\n🔗 USB-C CC Lines:");
    println!("  CC1:         {:>8.3} V", adc_data.cc1.get::<volt>());
    println!("  CC2:         {:>8.3} V", adc_data.cc2.get::<volt>());
    if let AdcReplyTail::V1 { cc2_average, .. } = adc_data.tail {
        println!("  CC2 avg:     {:>8.3} V", cc2_average.get::<volt>());
    }

    // Sample rate and internal voltage
    println!("\n⚙️  Device Info:");
    println!("  Sample Rate: {}", adc_data.sample_rate);
    if let AdcReplyTail::V2 {
        i2c_0x19,
        capacity_permille,
        ..
    } = adc_data.tail
    {
        println!("  I2C 0x19:    0x{i2c_0x19:02x} (likely the accelerometer)");
        println!("  Capacity:    {capacity_permille} ‰ (likely a battery gauge)");
    }
    println!("  Internal VDD: {:>7.3} V", adc_data.internal_vdd.get::<volt>());

    println!("\n{}", "=".repeat(50));

    Ok(())
}

/// Delivery statistics on the device clock that stamps samples.
#[derive(Debug, Default)]
struct TimeStatistics {
    previous: Option<DeviceTime>,
    intervals: u64,
    elapsed_ms: u64,
    missing_samples: u64,
    repeats: u64,
}

/// What one sample's time says about the stream.
#[derive(Debug, PartialEq, Eq)]
enum Arrival {
    /// The next sample, after `missing` skipped ones.
    New { missing: u32 },
    /// A sample at or before the last one: the meter sent it again.
    Repeat,
}

impl TimeStatistics {
    fn observe(&mut self, rate: SampleRate, timestamp: DeviceTime) -> Arrival {
        let Some(previous) = self.previous else {
            self.previous = Some(timestamp);
            return Arrival::New { missing: 0 };
        };
        match timestamp.since(previous) {
            Some(elapsed) if elapsed > 0 => {
                let missing = rate.missing_samples(previous, timestamp);
                self.previous = Some(timestamp);
                self.intervals += 1;
                self.elapsed_ms += u64::from(elapsed);
                self.missing_samples += u64::from(missing);
                Arrival::New { missing }
            }
            // The ring holds 64 samples, so a repeat lies at most that far
            // back; further back, the meter's clock started over.
            None if previous.since(timestamp).is_some_and(|back| back > 64 * rate.step_ms()) => {
                self.previous = Some(timestamp);
                Arrival::New { missing: 0 }
            }
            _ => {
                self.repeats += 1;
                Arrival::Repeat
            }
        }
    }

    fn delivered_sample_rate(&self) -> Option<Frequency> {
        (self.elapsed_ms > 0).then(|| {
            Frequency::new::<hertz>(
                self.intervals as f64 * SampleRate::device_clock_frequency().get::<hertz>() / self.elapsed_ms as f64,
            )
        })
    }
}

pub async fn stream(device: &mut KM003C, args: StreamArgs) -> Result {
    let rate = SampleRate::from(args.rate);
    let print_interval = args.every.unwrap_or(match rate {
        SampleRate::Sps2 | SampleRate::Sps10 => 1,
        SampleRate::Sps50 => 5,
        SampleRate::Sps1000 => 50,
    });
    // Check authentication
    if !device.adcqueue_enabled() {
        return Err("Authentication failed - AdcQueue not enabled".into());
    }

    let state = device.state().expect("device initialized");
    println!("{}\n", state);

    println!("Init complete!\n");

    // Start graph mode using library API
    println!(
        "Starting AdcQueue streaming at {} SPS (rate_index={})...",
        rate.frequency().get::<hertz>(),
        rate as u16
    );
    device.start_graph_mode(rate).await?;
    println!("Streaming started\n");

    // Brief warmup - start polling quickly to avoid large initial batch
    let warmup_ms: u64 = 200;
    println!("Brief warmup {}ms...\n", warmup_ms);
    tokio::time::sleep(Duration::from_millis(warmup_ms)).await;

    println!("{}", "=".repeat(90));
    println!(
        "{:>10} {:>10} {:>10} {:>10} {:>8} {:>8} {:>8} {:>8}",
        "Time", "VBUS", "IBUS", "Power", "CC1", "CC2", "D+", "D-"
    );
    println!(
        "{:>10} {:>10} {:>10} {:>10} {:>8} {:>8} {:>8} {:>8}",
        "(ms)", "(V)", "(A)", "(W)", "(V)", "(V)", "(V)", "(V)"
    );
    println!("{}", "=".repeat(90));

    let start_time = std::time::Instant::now();
    let mut total_samples = 0;
    let mut packet_count = 0;
    let mut time_statistics = TimeStatistics::default();

    let interrupted = {
        let collect = async {
            while start_time.elapsed() < Duration::from_secs(args.duration) {
                // Request AdcQueue data using library API
                let mask = AttributeSet::single(Attribute::AdcQueue);
                let packet = match device.request_data(mask).await {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::debug!("Request error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                // Extract AdcQueue data from the parsed packet
                let queue_data = match packet.get_adc_queue() {
                    Some(data) => data,
                    None => {
                        tracing::debug!("No AdcQueue data in response");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };

                if queue_data.samples.is_empty() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }

                packet_count += 1;

                if let Some((first, last)) = queue_data.time_range() {
                    tracing::debug!(
                        "Packet {} - {} samples, {} to {}",
                        packet_count,
                        queue_data.samples.len(),
                        first,
                        last
                    );
                }

                for sample in &queue_data.samples {
                    match time_statistics.observe(rate, sample.timestamp) {
                        Arrival::Repeat => {
                            tracing::debug!("Dropping a repeated sample at {}", sample.timestamp);
                            continue;
                        }
                        Arrival::New { missing } if missing > 0 => {
                            tracing::warn!("{missing} samples missing before {}", sample.timestamp);
                        }
                        Arrival::New { .. } => {}
                    }

                    total_samples += 1;

                    if (total_samples - 1) % print_interval == 0 {
                        println!(
                            "{:>10} {:>10.3} {:>10.3} {:>10.3} {:>8.3} {:>8.3} {:>8.3} {:>8.3}",
                            sample.timestamp.as_millis(),
                            sample.vbus.get::<volt>(),
                            sample.ibus.get::<ampere>(),
                            sample.power.get::<watt>(),
                            sample.cc1.get::<volt>(),
                            sample.cc2.get::<volt>(),
                            sample.vdp.get::<volt>(),
                            sample.vdm.get::<volt>()
                        );
                    }
                }

                // Minimal delay - device needs time to buffer samples
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        };
        tokio::select! {
            () = collect => Ok(()),
            signal = tokio::signal::ctrl_c() => signal,
        }
    };

    println!("{}", "=".repeat(90));
    println!("\nStopping streaming...");

    // Stop graph mode using library API
    let stopped = device.stop_graph_mode().await;
    interrupted?;
    stopped?;
    println!("Stopped\n");

    // Statistics
    let elapsed = start_time.elapsed().as_secs_f64();
    println!("Statistics:");
    println!("  Duration: {:.1}s", elapsed);
    println!("  Packets received: {}", packet_count);
    println!("  Total samples: {}", total_samples);
    if packet_count > 0 {
        println!(
            "  Average samples/packet: {:.1}",
            total_samples as f64 / packet_count as f64
        );
    }
    if let Some(rate) = time_statistics.delivered_sample_rate() {
        println!("  Delivered sample rate (device clock): {:.1} SPS", rate.get::<hertz>());
    } else {
        println!("  Delivered sample rate (device clock): insufficient samples");
    }
    println!("  Missing samples: {}", time_statistics.missing_samples);
    println!("  Repeats dropped: {}", time_statistics.repeats);
    println!("  Expected rate: {} SPS", rate.frequency().get::<hertz>());

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_uses_the_device_clock() {
        let mut statistics = TimeStatistics::default();
        for time in [100, 120, 140] {
            statistics.observe(SampleRate::Sps50, DeviceTime::from_millis(time));
        }

        assert_eq!(statistics.delivered_sample_rate().unwrap().get::<hertz>(), 50.0);
        assert_eq!(statistics.missing_samples, 0);
    }

    #[test]
    fn rate_handles_the_counter_wrap_and_missing_samples() {
        let mut wrap = TimeStatistics::default();
        wrap.observe(SampleRate::Sps2, DeviceTime::from_millis(u32::MAX - 235));
        wrap.observe(SampleRate::Sps2, DeviceTime::from_millis(264));
        assert_eq!(wrap.delivered_sample_rate().unwrap().get::<hertz>(), 2.0);

        let mut gap = TimeStatistics::default();
        gap.observe(SampleRate::Sps50, DeviceTime::from_millis(100));
        assert_eq!(
            gap.observe(SampleRate::Sps50, DeviceTime::from_millis(140)),
            Arrival::New { missing: 1 }
        );
        assert_eq!(gap.delivered_sample_rate().unwrap().get::<hertz>(), 25.0);
        assert_eq!(gap.missing_samples, 1);
    }

    #[test]
    fn repeats_are_reported_and_not_counted() {
        let mut statistics = TimeStatistics::default();
        for time in 1_000..=1_010 {
            statistics.observe(SampleRate::Sps1000, DeviceTime::from_millis(time));
        }
        for time in 995..=1_010 {
            assert_eq!(
                statistics.observe(SampleRate::Sps1000, DeviceTime::from_millis(time)),
                Arrival::Repeat
            );
        }
        assert_eq!(
            statistics.observe(SampleRate::Sps1000, DeviceTime::from_millis(1_011)),
            Arrival::New { missing: 0 }
        );
        assert_eq!(statistics.repeats, 16);
        assert_eq!(statistics.missing_samples, 0);
    }
}
