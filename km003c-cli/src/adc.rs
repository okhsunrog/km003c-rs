use crate::Result;
use clap::ValueEnum;
use km003c_lib::uom::si::electric_current::ampere;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::uom::si::power::watt;
use km003c_lib::uom::si::thermodynamic_temperature::degree_celsius;
use km003c_lib::{KM003C, SampleRate, adc::AdcReplyTail};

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

/// `km003c measure`: one ADC reading.
pub async fn read(device: &mut KM003C) -> Result {
    let adc_data = device.request_adc_data().await?;

    println!("{}", "=".repeat(50));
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
