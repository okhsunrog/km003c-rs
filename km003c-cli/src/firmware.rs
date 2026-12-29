use crate::{Result, cli::ConnectionOptions};
use clap::{Args, Subcommand};
use km003c_lib::firmware::catalog::FirmwareCatalogClient;
use km003c_lib::firmware::{
    FirmwareDeviceCheck, FirmwareImage, FirmwareInstallProgress, PreparedFirmwareUpdate, check_firmware_device,
};
use km003c_lib::{DeviceSelector, error::KMError};
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Validate a local .mencrypt package and show release notes, without USB.
    Inspect(PackageArgs),
    /// Check package and attached device, without rebooting or writing flash.
    Check(PackageArgs),
    /// Install a release or a package file, newer, older or the same again.
    Install {
        /// A version or build ID of the catalog, or a .mencrypt file; a file
        /// named otherwise needs a path, as ./name. Without it, the latest
        /// release.
        #[arg(value_name = "VERSION|FILE")]
        firmware: Option<String>,
        /// Save the installed application here first. Optional: official
        /// releases can be downloaded again.
        #[arg(long)]
        backup: Option<PathBuf>,
        /// Confirm erasing and flashing the selected meter.
        #[arg(long, required = true)]
        yes: bool,
    },
    /// List archived manufacturer releases and descriptions, without USB.
    List,
    /// Download and validate a release from the public mirror, without USB.
    Download {
        /// Catalog version or build ID (required when a version has multiple builds).
        version: String,
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct PackageArgs {
    /// ChargerLAB .mencrypt package.
    pub file: PathBuf,
}

/// Whether `firmware install` was given a file rather than a version: by its
/// name alone, so that a mistyped file is not looked up in the catalog, nor
/// a version taken for a file that happens to be there.
fn names_file(firmware: &str) -> bool {
    firmware.contains(['/', '\\'])
        || Path::new(firmware)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("mencrypt"))
}

fn read_image(path: &Path) -> Result<FirmwareImage> {
    Ok(FirmwareImage::read(std::fs::File::open(path)?)?)
}

pub async fn run(connection: ConnectionOptions, command: Command) -> Result {
    let (image, update) = match command {
        Command::List => return list().await,
        Command::Download { version, output } => return download(&version, &output).await,
        Command::Inspect(package) => {
            describe(&read_image(&package.file)?);
            return Ok(());
        }
        Command::Check(package) => (read_image(&package.file)?, None),
        Command::Install {
            firmware: Some(file),
            backup,
            yes: _,
        } if names_file(&file) => (read_image(Path::new(&file))?, Some(backup)),
        Command::Install {
            firmware: version,
            backup,
            yes: _,
        } => {
            let client = FirmwareCatalogClient::new()?;
            let package = if let Some(version) = version {
                client.download_selected(&version).await?
            } else {
                let catalog = client.fetch().await?;
                if let Some(reason) = catalog.fallback_reason() {
                    eprintln!("Official catalog unavailable: {reason}; using the archive mirror.");
                }
                let release = catalog.latest_release()?;
                println!("Selected latest release {} (build ID: {})", release.version, release.id);
                client.download(release).await?
            };
            println!(
                "Downloaded and validated package (source: {}; SHA256 {})",
                package.source().label(),
                hex::encode(package.sha256())
            );
            if let Some(reason) = package.fallback_reason() {
                eprintln!("Official download unavailable: {reason}; used the archive mirror.");
            }
            let (_, image) = package.into_parts();
            (image, Some(backup))
        }
    };
    describe(&image);
    let selector = connection.serial.map(DeviceSelector::SerialNumber).unwrap_or_default();
    let Some(backup_path) = update else {
        let check = check_firmware_device(&image, selector).await?;
        describe_device(&check, &image.metadata().version);
        println!("Package and device checks passed. No reboot or flash write performed.");
        return Ok(());
    };
    // The backup is never written over an existing file: say so before two
    // full reads of the application, not after.
    if let Some(path) = &backup_path
        && path.exists()
    {
        return Err(format!("{} exists already; choose a new file for the backup", path.display()).into());
    }
    let prepared = if backup_path.is_some() {
        PreparedFirmwareUpdate::prepare(image, selector, progress).await
    } else {
        PreparedFirmwareUpdate::prepare_without_backup(image, selector, progress).await
    }
    .inspect_err(|_| eprintln!())?;
    eprintln!();
    describe_device(prepared.device(), &prepared.image().metadata().version);
    if backup_path.is_some() && prepared.backup().is_none() {
        eprintln!(
            "The meter is in its bootloader (DFU): there is no installed application to back up, so no backup is saved."
        );
    }
    let install = prepared.install(
        move |backup| async move {
            // Called only when a backup was read, which needs --backup.
            let path = backup_path.ok_or_else(|| KMError::Protocol("no --backup path for the backup".into()))?;
            save_new(&path, backup.data())?;
            println!("Verified backup saved to {}", path.display());
            Ok(())
        },
        progress,
    );
    tokio::pin!(install);
    // Ctrl+C would stop the process with the flash half written and the
    // meter in its bootloader: it only gets a warning until the end.
    let installed = loop {
        tokio::select! {
            result = &mut install => break result,
            _ = tokio::signal::ctrl_c() => eprintln!(
                "\nThe firmware is being written; stopping now would leave the meter in its bootloader. \
                 Wait for the installation to finish."
            ),
        }
    }
    // End the progress line, so the result or the error starts its own.
    .inspect_err(|_| eprintln!())?;
    eprintln!();
    println!(
        "Verified installed firmware {} by full readback ({} bytes, including committed size and CRC).",
        installed.firmware.version, installed.bytes_verified
    );
    Ok(())
}

fn progress(p: FirmwareInstallProgress) {
    eprint!("\r{}: {}/{} bytes           ", p.stage, p.bytes_done, p.total_bytes);
}
fn describe_device(check: &FirmwareDeviceCheck, target: &str) {
    println!(
        "Device: serial {}, mode {:?}",
        check.usb.serial_number.as_deref().unwrap_or("unavailable"),
        check.usb.mode
    );
    println!(
        "Hardware: {}; current firmware: {}; target: {}",
        check.info.hw_version,
        check
            .installed
            .as_ref()
            .map_or("unavailable in DFU", |i| i.version.as_str()),
        target
    );
}

async fn list() -> Result {
    let catalog = FirmwareCatalogClient::new()?.fetch().await?;
    println!("Source: {}", catalog.source().label());
    if let Some(reason) = catalog.fallback_reason() {
        eprintln!("Official catalog unavailable: {reason}; using the archive mirror.");
    }
    match catalog.latest_release() {
        Ok(release) => println!("Default installation: {} (build ID: {})", release.version, release.id),
        Err(error) => eprintln!("Cannot select a default release: {error}"),
    }
    for release in catalog.releases() {
        println!(
            "{}  {}  {} bytes  CRC32 {:08X}{}{}\n  Build ID: {}",
            release.version,
            release.date,
            release.size,
            release.crc32,
            if release.latest { "  latest" } else { "" },
            if release.stable { "  stable" } else { "" },
            release.id,
        );
        if !release.notes_en.is_empty() {
            println!("{}", release.notes_en);
        }
        if !release.notes_zh.is_empty() {
            println!("{}", release.notes_zh);
        }
        println!();
    }
    Ok(())
}
async fn download(version: &str, output: &Path) -> Result {
    let client = FirmwareCatalogClient::new()?;
    let package = client.download_selected(version).await?;
    save_new(output, package.package())?;
    println!(
        "Downloaded and validated {} to {} (source: {}; SHA256 {})",
        package.image().metadata().version,
        output.display(),
        package.source().label(),
        hex::encode(package.sha256())
    );
    if let Some(reason) = package.fallback_reason() {
        eprintln!("Official download unavailable: {reason}; used the archive mirror.");
    }
    Ok(())
}

fn describe(image: &FirmwareImage) {
    let m = image.metadata();
    println!(
        "Firmware: {} {} ({})\nImage: {} bytes; CRC32 {:08X}; ciphertext: {} bytes; outer trailer: {} bytes",
        m.model,
        m.version,
        m.date,
        m.size,
        m.crc32,
        image.encrypted_data().len(),
        image.trailer().len()
    );
    if !m.notes_en.is_empty() {
        println!("\n{}", m.notes_en);
    }
    if !m.notes_zh.is_empty() {
        println!("\n{}", m.notes_zh);
    }
}

fn save_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut output = OpenOptions::new().write(true).create_new(true).open(path)?;
    output.write_all(bytes)?;
    output.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_and_a_file_are_told_apart_by_name() {
        for file in [
            "KM003C_V2.0.7.mencrypt",
            "old.MENCRYPT",
            "./package",
            "/tmp/2.0.7",
            "C:\\fw\\package",
        ] {
            assert!(names_file(file), "{file}");
        }
        for version in ["2.0.7", "1.9.9", "20261104", "2.0.7-beta"] {
            assert!(!names_file(version), "{version}");
        }
    }
}
