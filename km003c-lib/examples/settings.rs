use km003c_lib::{DeviceConfig, KM003C};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut device = KM003C::new(DeviceConfig::vendor().skip_reset()).await?;
    let settings = device.request_settings().await?;

    for (name, value) in settings.described() {
        println!("{name}: {value}");
    }
    println!("Selected main page: {}", settings.selected_main_page());

    Ok(())
}
