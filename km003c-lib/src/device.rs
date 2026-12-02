//! KM003C USB device communication
//!
//! # KM003C USB Interfaces
//!
//! The KM003C provides multiple USB interfaces for communication.
//! All interfaces support the same protocol commands (4-byte packets).
//!
//! ## Interface 0: Vendor Specific (Primary Protocol)
//! - **Transfer Type**: Bulk
//! - **Endpoints**: 0x01 OUT, 0x81 IN
//! - **Max Packet Size**: 64 bytes
//! - **Throughput**: ~200 KB/s (official spec)
//! - **Latency**: ~0.6 ms (measured)
//! - **Linux Driver**: `powerz` (hwmon)
//! - **Use Case**: Best performance, same as kernel driver
//! - **Note**: Requires detaching kernel driver on Linux
//!
//! ## Interface 1+2: CDC (Virtual Serial Port)
//! - **Transfer Type**: Bulk (Interface 2) + Interrupt (Interface 1)
//! - **Endpoints**: 0x02 OUT, 0x82 IN (data), 0x83 IN (control)
//! - **Throughput**: ~200 KB/s (official spec)
//! - **Linux Driver**: `cdc_acm`
//! - **Use Case**: Serial port compatibility
//! - **Note**: Not currently implemented in this library
//!
//! ## Interface 3: HID (Human Interface Device)
//! - **Transfer Type**: Interrupt
//! - **Endpoints**: 0x05 OUT, 0x85 IN
//! - **Max Packet Size**: 64 bytes
//! - **Throughput**: ~60 KB/s (official spec)
//! - **Latency**: ~3.8 ms (measured)
//! - **Linux Driver**: `usbhid`
//! - **Use Case**: Most compatible, no driver installation needed
//! - **Note**: Works on all platforms without custom drivers. Requests whose
//!   reply exceeds one 64-byte report are unsafe: the meter has been reported
//!   to reboot, so use it for ADC polling only (a PD reply with events grows
//!   past 64 bytes).
//!
//! ## Performance Comparison
//! Based on real device measurements:
//! - **Interface 0 (Bulk)**: 0.6 ms latency - **6x faster** ⚡
//! - **Interface 3 (Interrupt)**: 3.8 ms latency - most compatible
//!
//! ## Recommendation
//! - Use **Interface 0** for performance-critical applications (same as kernel driver)
//! - Use **Interface 3** for maximum compatibility across platforms

use crate::adc::AdcDataSimple;
use crate::adcqueue::SampleRate;
use crate::auth::{
    AuthCredential, CALIBRATION_ADDRESS, DeviceInfo, HardwareId, PREFERRED_CALIBRATION_ADDRESS,
    STREAMING_AUTH_CREDENTIAL_SIZE, StreamingAuthResult,
};
use crate::error::KMError;
use crate::firmware_version::{FirmwareVersion, ParseContext};
use crate::message::{Command, Packet};
use crate::offline::{LogMetadata, LogMetadataResponse, OfflineLog};
use crate::packet::{Attribute, AttributeSet, PacketPeek, PacketType, RawPacket};
use crate::pd::{PdEventStream, PdStatus};
use crate::runtime::timeout;
use crate::settings::Settings;
use bytes::Bytes;
use nusb::Interface;
use nusb::io::{EndpointRead, EndpointWrite};
use nusb::transfer::{Bulk, Interrupt};
use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, trace, warn};

fn calibration_record_is_erased(record: &[u8]) -> bool {
    record.starts_with(&[0xff; 4])
}

/// Device state populated by initialization
///
/// Contains all information gathered during device init:
/// - Device info (model, versions, serials)
/// - Hardware ID (used for authentication)
/// - Authentication state
#[derive(Debug, Clone)]
pub struct DeviceState {
    /// Device information (model, firmware, serials, etc.)
    pub info: DeviceInfo,
    /// Hardware ID used for authentication
    pub hardware_id: HardwareId,
    /// Authentication level (0 = not authenticated, 1+ = authenticated)
    pub auth_level: u8,
    /// Whether AdcQueue streaming is enabled
    pub adcqueue_enabled: bool,
}

impl DeviceState {
    /// Check if device is authenticated
    pub fn is_authenticated(&self) -> bool {
        self.auth_level > 0
    }

    /// The firmware version, if the reported string is readable.
    pub fn firmware(&self) -> Option<FirmwareVersion> {
        self.info.fw_version.parse().ok()
    }

    /// Get device model name
    pub fn model(&self) -> &str {
        &self.info.model
    }

    /// Get firmware version
    pub fn firmware_version(&self) -> &str {
        &self.info.fw_version
    }
}

impl fmt::Display for DeviceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const W: usize = 58; // inner width between │ and │

        // Helper to create a content line with label and value
        fn line(label: &str, value: &str) -> String {
            let content = format!(" {}: {}", label, value);
            format!("│{:<W$}│", content, W = W)
        }

        let sep = format!("├{:─<W$}┤", "", W = W);

        writeln!(f, "┌{:─<W$}┐", "", W = W)?;
        writeln!(f, "│{:^W$}│", "POWER-Z KM003C Device Information", W = W)?;
        writeln!(f, "{}", sep)?;
        writeln!(f, "{}", line("Model", &self.info.model))?;
        writeln!(f, "{}", line("Hardware Version", &self.info.hw_version))?;
        writeln!(f, "{}", line("Mfg Date", &self.info.mfg_date))?;
        writeln!(f, "{}", sep)?;
        writeln!(f, "{}", line("Firmware Version", &self.info.fw_version))?;
        writeln!(f, "{}", line("Firmware Date", &self.info.fw_date))?;
        writeln!(f, "{}", sep)?;
        writeln!(f, "{}", line("Serial ID", &self.info.serial_id))?;
        writeln!(f, "{}", line("UUID", &self.info.uuid))?;
        writeln!(f, "{}", line("Hardware ID", &format!("{}", self.hardware_id)))?;
        writeln!(f, "{}", sep)?;
        writeln!(f, "{}", line("Auth Level", &format!("{}", self.auth_level)))?;
        writeln!(f, "{}", line("AdcQueue Enabled", &format!("{}", self.adcqueue_enabled)))?;
        write!(f, "└{:─<W$}┘", "", W = W)
    }
}

/// USB device identification constants
pub const VID: u16 = 0x5FC9; // ChargerLAB vendor ID
pub const PID: u16 = 0x0063; // KM003C product ID

/// Interface 0 (Vendor Specific): Bulk transfers, fastest (~0.6ms)
pub const INTERFACE_VENDOR: u8 = 0;
pub const ENDPOINT_OUT_VENDOR: u8 = 0x01;
pub const ENDPOINT_IN_VENDOR: u8 = 0x81;

/// Interface 3 (HID): Interrupt transfers, most compatible (~3.8ms)
pub const INTERFACE_HID: u8 = 3;
pub const ENDPOINT_OUT_HID: u8 = 0x05;
pub const ENDPOINT_IN_HID: u8 = 0x85;

// Default timeout for USB operations
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const BULK_TRANSFER_SIZE: usize = 2048;
const INTERRUPT_TRANSFER_SIZE: usize = 64;
const MAX_PENDING_RESPONSES: usize = 256;

/// Find one attached KM003C matching `selector`.
async fn find_device(selector: &DeviceSelector) -> Result<nusb::DeviceInfo, KMError> {
    nusb::list_devices()
        .await?
        .find(|device| device.vendor_id() == VID && device.product_id() == PID && selector.matches(device))
        .ok_or(KMError::DeviceNotFound)
}

fn response_matches(bytes: &[u8], id: u8, packet_type: PacketType) -> bool {
    PacketPeek::from_bytes(bytes).is_some_and(|peek| peek.id == id && peek.packet_type == packet_type)
}

fn response_type_matches(bytes: &[u8], packet_type: PacketType) -> bool {
    PacketPeek::from_bytes(bytes).is_some_and(|peek| peek.packet_type == packet_type)
}

/// A Disconnect from the meter. The host never asks the meter to send one,
/// so it always ends a session the meter closed on its own.
fn is_unsolicited_disconnect(bytes: &[u8]) -> bool {
    PacketPeek::from_bytes(bytes).is_some_and(|peek| peek.packet_type == PacketType::Disconnect)
}

fn control_response_matches(bytes: &[u8], id: u8) -> bool {
    PacketPeek::from_bytes(bytes).is_some_and(|peek| peek.is_ctrl() && peek.id == id)
}

fn memory_confirmation_matches(bytes: &[u8], id: u8) -> bool {
    PacketPeek::from_bytes(bytes).is_some_and(|peek| {
        peek.id == id
            && matches!(
                peek.packet_type,
                PacketType::MemoryRead | PacketType::Rejected | PacketType::NotReadable
            )
    })
}

/// Transfer type for USB communication
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferType {
    Bulk,
    Interrupt,
}

/// Connection mode determined by interface type
///
/// - **Basic**: HID interface - ADC polling only, no initialization needed
/// - **Full**: Vendor interface - all features including AdcQueue streaming
#[derive(Debug, Clone)]
pub enum ConnectionMode {
    /// Basic mode (HID interface) - ADC polling only
    Basic,
    /// Full mode (Vendor interface) - all features, includes device state
    Full(DeviceState),
}

fn ensure_adcqueue_available(mode: &ConnectionMode) -> Result<(), KMError> {
    match mode {
        ConnectionMode::Basic => Err(KMError::RequiresFullMode {
            operation: "AdcQueue streaming",
        }),
        ConnectionMode::Full(state) if !state.adcqueue_enabled => Err(KMError::Protocol(
            "StreamingAuth did not enable AdcQueue streaming".to_string(),
        )),
        ConnectionMode::Full(_) => Ok(()),
    }
}

/// Configuration for KM003C device communication
///
/// Specifies which USB interface to use. The interface determines the connection mode:
/// - **Vendor** (Interface 0): Full mode - all features including AdcQueue
/// - **HID** (Interface 3): Basic mode - ADC polling only
///
/// # Examples
///
/// ```no_run
/// use km003c_lib::{KM003C, DeviceConfig};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // Full mode with vendor interface (fastest, all features)
/// let device = KM003C::new(DeviceConfig::vendor()).await?;
///
/// // Basic mode with HID interface (most compatible, ADC only)
/// let device = KM003C::new(DeviceConfig::hid()).await?;
///
/// // With options
/// let device = KM003C::new(DeviceConfig::vendor().skip_reset()).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    /// USB interface number (0 or 3)
    interface: u8,
    /// OUT endpoint address
    endpoint_out: u8,
    /// IN endpoint address
    endpoint_in: u8,
    /// Transfer type (Bulk or Interrupt)
    transfer_type: TransferType,
    /// Skip initial USB reset
    skip_reset: bool,
    /// Which attached KM003C to open
    selector: DeviceSelector,
}

/// Which KM003C to open when several are attached.
///
/// A USB reset re-enumerates the device, so the selector is also what makes the
/// post-reset reopen land on the same unit rather than on whichever KM003C the
/// OS happens to list first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DeviceSelector {
    /// Open the first KM003C the OS reports.
    #[default]
    First,
    /// Open the KM003C with this USB serial number string.
    SerialNumber(String),
    /// Open the KM003C at this bus and device address (unavailable on WebUSB/Android).
    ///
    /// The address changes across a USB reset, so prefer
    /// [`DeviceSelector::SerialNumber`] together with `skip_reset()`.
    BusAddress { bus_id: String, device_address: u8 },
    /// Physical port, stable when rebooting between application and bootloader.
    /// Available on Linux, macOS and Windows.
    PortPath { bus_id: String, port_chain: Vec<u8> },
}

impl DeviceSelector {
    pub(crate) fn matches(&self, device: &nusb::DeviceInfo) -> bool {
        match self {
            Self::First => true,
            Self::SerialNumber(serial) => device.serial_number() == Some(serial.as_str()),
            #[cfg(not(any(target_os = "android", target_arch = "wasm32")))]
            Self::BusAddress { bus_id, device_address } => {
                device.bus_id() == bus_id && device.device_address() == *device_address
            }
            #[cfg(not(any(target_os = "android", target_arch = "wasm32")))]
            Self::PortPath { bus_id, port_chain } => device.bus_id() == bus_id && device.port_chain() == port_chain,
            // Android and WebUSB expose no bus topology.
            #[cfg(any(target_os = "android", target_arch = "wasm32"))]
            Self::BusAddress { .. } | Self::PortPath { .. } => false,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::First => "the first attached KM003C".to_string(),
            Self::SerialNumber(serial) => format!("KM003C with serial {serial}"),
            Self::BusAddress { bus_id, device_address } => format!("KM003C at bus {bus_id} address {device_address}"),
            Self::PortPath { bus_id, port_chain } => format!("KM003C at bus {bus_id} port {port_chain:?}"),
        }
    }
}

impl DeviceConfig {
    /// Vendor interface (Interface 0) - Full mode with all features
    ///
    /// This is the **fastest option** with ~0.6ms latency (6x faster than HID).
    /// Enables all features including AdcQueue streaming.
    ///
    /// **Performance**:
    /// - Latency: ~600 µs per request
    /// - Throughput: ~200 KB/s
    ///
    /// **Features**: Full mode - ADC, PD, AdcQueue, device info, authentication
    ///
    /// **Note**: On Linux, requires detaching the `powerz` kernel driver,
    /// which this library handles automatically.
    pub fn vendor() -> Self {
        Self {
            interface: INTERFACE_VENDOR,
            endpoint_out: ENDPOINT_OUT_VENDOR,
            endpoint_in: ENDPOINT_IN_VENDOR,
            transfer_type: TransferType::Bulk,
            skip_reset: false,
            selector: DeviceSelector::First,
        }
    }

    /// HID interface (Interface 3) - Basic mode for ADC polling
    ///
    /// This is the **most compatible option** that works on all platforms
    /// without custom drivers. Keep requests to ADC: a reply longer than one
    /// 64-byte report has been reported to reboot the meter, and PD replies
    /// carrying events are longer.
    ///
    /// **Performance**:
    /// - Latency: ~3.8 ms per request
    /// - Throughput: ~60 KB/s
    ///
    /// **Features**: Basic mode - ADC polling (no AdcQueue, no device info)
    ///
    /// **Advantages**:
    /// - Works without driver installation on Windows/Mac/Linux
    /// - Uses standard HID protocol
    /// - No permission issues
    pub fn hid() -> Self {
        Self {
            interface: INTERFACE_HID,
            endpoint_out: ENDPOINT_OUT_HID,
            endpoint_in: ENDPOINT_IN_HID,
            transfer_type: TransferType::Interrupt,
            skip_reset: false,
            selector: DeviceSelector::First,
        }
    }

    /// Skip USB reset during connection
    ///
    /// Some systems (particularly MacOS) may have issues with USB reset.
    /// Use this if device connection fails with reset errors.
    pub fn skip_reset(mut self) -> Self {
        self.skip_reset = true;
        self
    }

    /// Open a specific KM003C instead of the first one found.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use km003c_lib::{DeviceConfig, DeviceSelector, KM003C};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = DeviceConfig::vendor()
    ///     .select(DeviceSelector::SerialNumber("007965".to_string()))
    ///     .skip_reset();
    /// let device = KM003C::new(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn select(mut self, selector: DeviceSelector) -> Self {
        self.selector = selector;
        self
    }

    /// Which KM003C this config opens.
    pub fn selector(&self) -> &DeviceSelector {
        &self.selector
    }

    /// Check if this config uses vendor interface (full mode)
    pub fn is_vendor(&self) -> bool {
        self.interface == INTERFACE_VENDOR
    }

    /// Check if this config uses HID interface (basic mode)
    pub fn is_hid(&self) -> bool {
        self.interface == INTERFACE_HID
    }
}

/// Endpoint reader wrapper to handle both Bulk and Interrupt types
enum EndpointReaderType {
    Bulk(EndpointRead<Bulk>),
    Interrupt(EndpointRead<Interrupt>),
}

/// Endpoint writer wrapper to handle both Bulk and Interrupt types
enum EndpointWriterType {
    Bulk(EndpointWrite<Bulk>),
    Interrupt(EndpointWrite<Interrupt>),
}

pub struct KM003C {
    /// Kept alive for RAII - dropping this releases the USB interface claim
    #[allow(dead_code)]
    interface: Interface,
    transaction_id: u8,
    reader: EndpointReaderType,
    writer: EndpointWriterType,
    pending_responses: VecDeque<Vec<u8>>,
    /// Firmware and StartGraph rate, which decide how responses decode.
    parse_context: ParseContext,
    /// Connection mode: Basic (HID) or Full (Vendor with device state)
    mode: ConnectionMode,
}

impl KM003C {
    /// Claim the vendor interface without application initialization or USB reset.
    ///
    /// Used for firmware maintenance, including when application commands are
    /// unavailable in DFU. This does not send Connect or change device mode.
    pub async fn open_maintenance(selector: DeviceSelector) -> Result<Self, KMError> {
        Self::connect(DeviceConfig::vendor().skip_reset().select(selector)).await
    }

    pub(crate) fn firmware_transport_available(&self) -> bool {
        matches!(self.writer, EndpointWriterType::Bulk(_))
            && matches!(self.mode, ConnectionMode::Basic)
            && self.pending_responses.is_empty()
    }
    /// Connect to device with the given configuration
    ///
    /// The config determines the connection mode:
    /// - **`DeviceConfig::vendor()`**: Full mode - runs init sequence, all features enabled
    /// - **`DeviceConfig::hid()`**: Basic mode - no init, ADC/PD polling only
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use km003c_lib::{KM003C, DeviceConfig};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Full mode (vendor interface) - all features
    /// let device = KM003C::new(DeviceConfig::vendor()).await?;
    /// println!("Model: {}", device.state().unwrap().model());
    /// println!("AdcQueue enabled: {}", device.adcqueue_enabled());
    ///
    /// // Basic mode (HID interface) - ADC/PD polling only
    /// let mut device = KM003C::new(DeviceConfig::hid()).await?;
    /// let adc = device.request_adc_data().await?;
    ///
    /// // With options
    /// let device = KM003C::new(DeviceConfig::vendor().skip_reset()).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn new(config: DeviceConfig) -> Result<Self, KMError> {
        let is_vendor = config.is_vendor();
        let mut device = Self::connect(config).await?;

        if is_vendor {
            // Full mode: run init sequence
            device.run_init().await?;
        }
        // HID mode: stays in Basic mode, no init needed

        Ok(device)
    }

    /// Internal: Connect to USB device without initialization
    async fn connect(config: DeviceConfig) -> Result<Self, KMError> {
        info!("Searching for {}...", config.selector.describe());
        let device_info = find_device(&config.selector).await?;

        #[cfg(not(any(target_os = "android", target_arch = "wasm32")))]
        info!(
            "Found device on bus {} addr {}",
            device_info.bus_id(),
            device_info.device_address()
        );
        #[cfg(any(target_os = "android", target_arch = "wasm32"))]
        info!("Found device {:?}", device_info.id());

        // A reset re-enumerates the device, so reopening must target the same
        // unit. Addresses are not stable across a reset, so fall back to the
        // serial number of the device that was just reset.
        let reopen_selector = match &config.selector {
            DeviceSelector::SerialNumber(_) | DeviceSelector::PortPath { .. } => config.selector.clone(),
            _ => device_info
                .serial_number()
                .map(|serial| DeviceSelector::SerialNumber(serial.to_string()))
                .unwrap_or(DeviceSelector::First),
        };

        let mut device = timeout(DEFAULT_TIMEOUT, async { device_info.open().await }).await??;

        // Optionally reset device (skip on MacOS if having issues)
        if !config.skip_reset {
            info!("Resetting device...");
            device.reset().await?;
            // CRITICAL: Device needs 1.5 seconds to fully initialize after reset
            // (validated through protocol research - 100ms is insufficient for AdcQueue)
            crate::runtime::sleep(Duration::from_millis(1500)).await;
            // Re-enumerate and reopen after reset (old handle may be invalid).
            device = timeout(DEFAULT_TIMEOUT, async {
                find_device(&reopen_selector).await?.open().await.map_err(KMError::from)
            })
            .await??;
        } else {
            debug!("Skipping USB reset (skip_reset=true)");
        }

        Self::attach(device, &config).await
    }

    /// Initialize a device the caller has already opened.
    ///
    /// This is the entry point where enumeration is unavailable, such as on
    /// Android: open the device through `UsbManager`, then wrap its file
    /// descriptor with [`nusb::Device::from_fd`]. The device is not reset and
    /// [`DeviceConfig::select`] is ignored.
    pub async fn from_device(device: nusb::Device, config: DeviceConfig) -> Result<Self, KMError> {
        let is_vendor = config.is_vendor();
        let mut device = Self::attach(device, &config).await?;
        if is_vendor {
            device.run_init().await?;
        }
        Ok(device)
    }

    /// Internal: claim the configured interface of an open device.
    async fn attach(device: nusb::Device, config: &DeviceConfig) -> Result<Self, KMError> {
        // Detach kernel drivers from ALL interfaces
        // All 4 interfaces have kernel drivers on Linux:
        //   Interface 0: powerz (hwmon)
        //   Interface 1+2: cdc_acm (serial)
        //   Interface 3: usbhid (HID generic)
        // Detaching all prevents re-binding and ensures clean access
        #[cfg(not(target_arch = "wasm32"))]
        for interface_num in 0..4 {
            if let Err(e) = device.detach_kernel_driver(interface_num) {
                // Ignore errors - driver may already be detached
                trace!("Could not detach interface {}: {}", interface_num, e);
            } else {
                debug!("Detached kernel driver from interface {}", interface_num);
            }
        }

        // Browsers can expose an opened, but not yet configured device.
        #[cfg(target_arch = "wasm32")]
        if device.active_configuration().is_err() {
            let value = device
                .configurations()
                .next()
                .ok_or_else(|| KMError::Protocol("USB device has no configuration".into()))?
                .configuration_value();
            crate::runtime::timeout(DEFAULT_TIMEOUT, async { device.set_configuration(value).await }).await??;
        }

        // Claim the configured interface
        let interface = crate::runtime::timeout(DEFAULT_TIMEOUT, async {
            device.claim_interface(config.interface).await
        })
        .await??;
        info!("Interface {} claimed successfully", config.interface);

        // Create persistent endpoints based on transfer type
        // Using 4 concurrent transfers for better throughput
        // A bulk response can span multiple 2048-byte transfers. receive_raw()
        // joins transfers until the device terminates the response with a short packet.
        let (reader, writer) = match config.transfer_type {
            TransferType::Bulk => {
                let ep_in = interface.endpoint::<Bulk, _>(config.endpoint_in)?;
                let ep_out = interface.endpoint::<Bulk, _>(config.endpoint_out)?;
                (
                    EndpointReaderType::Bulk(ep_in.reader(BULK_TRANSFER_SIZE).with_num_transfers(4)),
                    EndpointWriterType::Bulk(ep_out.writer(INTERRUPT_TRANSFER_SIZE).with_num_transfers(4)),
                )
            }
            TransferType::Interrupt => {
                let ep_in = interface.endpoint::<Interrupt, _>(config.endpoint_in)?;
                let ep_out = interface.endpoint::<Interrupt, _>(config.endpoint_out)?;
                (
                    EndpointReaderType::Interrupt(ep_in.reader(INTERRUPT_TRANSFER_SIZE).with_num_transfers(4)),
                    EndpointWriterType::Interrupt(ep_out.writer(INTERRUPT_TRANSFER_SIZE).with_num_transfers(4)),
                )
            }
        };

        let km003c = Self {
            interface,
            transaction_id: 0,
            reader,
            writer,
            pending_responses: VecDeque::new(),
            parse_context: ParseContext::new(),
            mode: ConnectionMode::Basic,
        };

        info!("USB connection established");
        Ok(km003c)
    }

    /// Get the next transaction ID (internal use)
    fn next_transaction_id(&mut self) -> u8 {
        let id = self.transaction_id;
        self.transaction_id = self.transaction_id.wrapping_add(1);
        // A buffered response predates this new request, even if its eight-bit
        // transaction ID happens to match after rollover.
        self.pending_responses
            .retain(|response| !PacketPeek::from_bytes(response).is_some_and(|peek| peek.id == id));
        id
    }

    /// Get the next transaction ID (for auth module and external use)
    pub fn next_tid(&mut self) -> u8 {
        self.next_transaction_id()
    }

    /// Set the transaction ID counter (for protocol research/sync purposes)
    pub fn set_transaction_id(&mut self, id: u8) {
        self.transaction_id = id;
    }

    /// Send a high-level packet without waiting for or correlating its response.
    ///
    /// This is a low-level protocol-research API. Prefer command-specific methods
    /// such as [`Self::request_data`] and [`Self::read_memory_block`] for normal use.
    ///
    /// StartGraph and StopGraph update the rate used to decode AdcQueue, as
    /// the dedicated methods do, and MemoryRead is refused while streaming.
    pub async fn send(&mut self, command: Command) -> Result<(), KMError> {
        match &command {
            Command::MemoryRead { .. } if self.parse_context.graph_rate.is_some() => {
                return Err(KMError::StreamingActive);
            }
            Command::StartGraph { rate } => self.parse_context.graph_rate = Some(*rate),
            Command::StopGraph => self.parse_context.graph_rate = None,
            _ => {}
        }
        self.send_tracked(command).await.map(|_| ())
    }

    /// Send a high-level packet and return the transaction ID placed on the wire.
    ///
    /// `MemoryRead` and `StreamingAuth` need no special casing here: their
    /// vendor header layout is produced by `Packet::to_raw_packet` like every
    /// other command.
    pub(crate) async fn send_tracked(&mut self, command: Command) -> Result<u8, KMError> {
        let id = self.next_transaction_id();
        let raw_packet = command.to_raw_packet(id)?;
        self.send_raw_packet(raw_packet).await?;
        Ok(id)
    }

    /// Send a raw packet to the device
    async fn send_raw_packet(&mut self, packet: RawPacket) -> Result<(), KMError> {
        let (reserved_flag, has_logical_packets) = match &packet {
            RawPacket::Ctrl { header, .. } => (header.reserved_flag(), false),
            RawPacket::SimpleData { header, .. } => (header.reserved_flag(), false),
            RawPacket::Data {
                header,
                logical_packets,
            } => (header.reserved_flag(), !logical_packets.is_empty()),
        };

        debug!(
            "Sending packet: type={:?}, reserved_flag={}, has_logical_packets={}, id={}",
            packet.packet_type(),
            reserved_flag,
            has_logical_packets,
            packet.id(),
        );

        let message_bytes = Bytes::from(packet);
        let message = message_bytes.to_vec();
        trace!("TX [{} bytes]: {:02x?}", message.len(), message);

        // Use the persistent writer
        match &mut self.writer {
            EndpointWriterType::Bulk(writer) => {
                timeout(DEFAULT_TIMEOUT, writer.write_all(&message)).await??;
                timeout(DEFAULT_TIMEOUT, writer.flush_end_async()).await??;
            }
            EndpointWriterType::Interrupt(writer) => {
                timeout(DEFAULT_TIMEOUT, writer.write_all(&message)).await??;
                timeout(DEFAULT_TIMEOUT, writer.flush_end_async()).await??;
            }
        }

        debug!("Sent successfully");
        Ok(())
    }

    /// Send raw bytes to the device (for protocol research/testing)
    pub async fn send_raw(&mut self, data: &[u8]) -> Result<(), KMError> {
        trace!("TX [{} bytes]: {:02x?}", data.len(), data);
        match &mut self.writer {
            EndpointWriterType::Bulk(writer) => {
                timeout(DEFAULT_TIMEOUT, writer.write_all(data)).await??;
                timeout(DEFAULT_TIMEOUT, writer.flush_end_async()).await??;
            }
            EndpointWriterType::Interrupt(writer) => {
                timeout(DEFAULT_TIMEOUT, writer.write_all(data)).await??;
                timeout(DEFAULT_TIMEOUT, writer.flush_end_async()).await??;
            }
        }
        Ok(())
    }

    /// Read one complete response directly from the USB endpoint.
    async fn read_raw_from_usb(&mut self) -> Result<Vec<u8>, KMError> {
        self.read_raw_with_timeout(DEFAULT_TIMEOUT).await
    }

    pub(crate) async fn read_raw_with_timeout(&mut self, duration: Duration) -> Result<Vec<u8>, KMError> {
        let mut buffer = Vec::new();
        let bytes_read = match &mut self.reader {
            EndpointReaderType::Bulk(reader) => {
                // Bulk messages are delimited by a short USB packet. Reading through
                // this adapter preserves one complete protocol response even when it
                // is larger than either the caller's buffer or one 2048-byte transfer.
                let mut message = reader.until_short_packet();
                let bytes_read = timeout(duration, message.read_to_end(&mut buffer)).await??;
                message
                    .consume_end()
                    .map_err(|_| KMError::Protocol("Bulk response ended without a short packet".to_string()))?;
                bytes_read
            }
            EndpointReaderType::Interrupt(reader) => {
                buffer.resize(INTERRUPT_TRANSFER_SIZE, 0);
                let bytes_read = timeout(duration, reader.read(&mut buffer)).await??;
                buffer.truncate(bytes_read);
                bytes_read
            }
        };
        trace!("RX [{} bytes]: {:02x?}", bytes_read, buffer);
        Ok(buffer)
    }

    fn queue_pending_response(&mut self, response: Vec<u8>) {
        if self.pending_responses.len() == MAX_PENDING_RESPONSES {
            warn!("Dropping oldest unmatched response because the pending queue is full");
            self.pending_responses.pop_front();
        }
        self.pending_responses.push_back(response);
    }

    async fn receive_matching_raw<F>(&mut self, mut predicate: F) -> Result<Vec<u8>, KMError>
    where
        F: FnMut(&[u8]) -> bool,
    {
        if let Some(index) = self.pending_responses.iter().position(|response| predicate(response)) {
            return Ok(self
                .pending_responses
                .remove(index)
                .expect("pending response index is valid"));
        }

        let deadline = crate::runtime::Instant::now() + DEFAULT_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(crate::runtime::Instant::now());
            if remaining.is_zero() {
                return Err(KMError::Protocol(
                    "Timed out waiting for a correlated response".to_string(),
                ));
            }

            let response = timeout(remaining, self.read_raw_from_usb()).await??;
            if is_unsolicited_disconnect(&response) {
                // The meter ends an idle session on its own (firmware 2.0.7:
                // after about 10 s without commands). The packet can wait in
                // the endpoint until the next session reads it, where it would
                // pass for the reply to a command with the same ID.
                info!("Discarding the Disconnect the meter sent to end an idle session");
                continue;
            }
            if predicate(&response) {
                return Ok(response);
            }

            if let Some(peek) = PacketPeek::from_bytes(&response) {
                debug!(
                    "Queueing unmatched response: type={:?}, id={}, len={}",
                    peek.packet_type,
                    peek.id,
                    response.len()
                );
            } else {
                debug!("Queueing unframed response: len={}", response.len());
            }
            self.queue_pending_response(response);
        }
    }

    /// Receive raw bytes without transaction correlation.
    ///
    /// This is a low-level protocol-research API. Previously received
    /// out-of-order responses are returned first.
    pub async fn receive_raw(&mut self) -> Result<Vec<u8>, KMError> {
        if let Some(response) = self.pending_responses.pop_front() {
            return Ok(response);
        }
        self.read_raw_from_usb().await
    }

    fn parse_response(raw_bytes: Vec<u8>, context: ParseContext) -> Result<Packet, KMError> {
        if raw_bytes.is_empty() {
            return Err(KMError::Protocol("Received 0 bytes".to_string()));
        }

        let raw_packet = RawPacket::try_from(Bytes::from(raw_bytes))?;
        Packet::from_raw_with_context(raw_packet, context)
    }

    /// How responses are decoded: the meter's firmware, once known, and the
    /// rate selected with StartGraph.
    pub fn parse_context(&self) -> ParseContext {
        self.parse_context
    }

    /// Receive the next framed high-level packet without transaction correlation.
    ///
    /// Unframed transfers such as encrypted MemoryRead data cannot be parsed by
    /// this method. Use [`Self::read_memory_block`] for device memory reads.
    pub async fn receive(&mut self) -> Result<Packet, KMError> {
        let raw_bytes = self.receive_raw().await?;
        Self::parse_response(raw_bytes, self.parse_context)
    }

    async fn receive_control_response(&mut self, id: u8) -> Result<Packet, KMError> {
        let raw_bytes = self
            .receive_matching_raw(|bytes| control_response_matches(bytes, id))
            .await?;
        Self::parse_response(raw_bytes, self.parse_context)
    }

    pub(crate) async fn expect_accept(&mut self, id: u8, command: &'static str) -> Result<(), KMError> {
        match self.receive_control_response(id).await? {
            Packet::Accept { .. } => Ok(()),
            Packet::Reject { .. } => Err(KMError::Rejected { command }),
            Packet::NotReadable { .. } => Err(KMError::Rejected { command }),
            other => Err(KMError::UnexpectedResponse {
                expected: "Accept",
                got: format!("{other:?}"),
            }),
        }
    }

    /// Request data with a specific attribute set
    pub async fn request_data(&mut self, mask: AttributeSet) -> Result<Packet, KMError> {
        let id = self.send_tracked(Command::GetData { attributes: mask }).await?;
        let raw_bytes = self
            .receive_matching_raw(|bytes| response_matches(bytes, id, PacketType::PutData))
            .await?;
        let raw_packet = RawPacket::try_from(Bytes::from(raw_bytes))?;
        raw_packet.validate_correlation(mask)?;
        Packet::from_raw_with_context(raw_packet, self.parse_context)
    }

    /// Request ADC data only
    pub async fn request_adc_data(&mut self) -> Result<AdcDataSimple, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::Adc)).await?;
        packet.get_adc().cloned().ok_or(KMError::MissingPayload {
            attribute: Attribute::Adc,
        })
    }

    /// Request and parse the two read-only settings blocks.
    pub async fn request_settings(&mut self) -> Result<Settings, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::Settings)).await?;
        packet.get_settings().cloned().ok_or(KMError::MissingPayload {
            attribute: Attribute::Settings,
        })
    }

    /// Request and drain the internal USB PD state-machine trace queues.
    pub async fn request_pd_trace(&mut self) -> Result<crate::pd_trace::PdTrace, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::PdTrace)).await?;
        packet.get_pd_trace().cloned().ok_or(KMError::MissingPayload {
            attribute: Attribute::PdTrace,
        })
    }

    /// Request metadata for the offline log currently selected on the device.
    ///
    /// Returns an empty vector when no offline log is available.
    pub async fn request_log_metadata(&mut self) -> Result<Vec<LogMetadata>, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::LogMetadata)).await?;
        match packet.get_log_metadata() {
            Some(LogMetadataResponse::Empty) => Ok(Vec::new()),
            Some(LogMetadataResponse::Available(metadata)) => Ok(metadata.clone()),
            None => Err(KMError::MissingPayload {
                attribute: Attribute::LogMetadata,
            }),
        }
    }

    /// Download the offline samples described by previously requested metadata.
    pub async fn download_offline_log(&mut self, metadata: LogMetadata) -> Result<OfflineLog, KMError> {
        let data = self
            .read_memory_block(metadata.data_address()?, metadata.data_size())
            .await?;
        OfflineLog::from_bytes(metadata, &data)
    }

    /// Request PD data (returns full packet as it can contain PdStatus OR PdEventStream)
    ///
    /// The response depends on the device state:
    /// - If payload is 12 bytes: returns PdStatus (use packet.get_pd_status())
    /// - If payload > 12 bytes: returns PdEventStream (use packet.get_pd_events())
    ///
    /// Use `request_adc_with_pd()` to get ADC + PdStatus together (68 bytes).
    pub async fn request_pd_data(&mut self) -> Result<Packet, KMError> {
        self.request_data(AttributeSet::single(Attribute::PdPacket)).await
    }

    /// Request both ADC and PD data in a single request
    ///
    /// This typically returns ADC + PdStatus (68 bytes total).
    /// Use packet.get_adc() and packet.get_pd_status() to extract data.
    pub async fn request_adc_with_pd(&mut self) -> Result<Packet, KMError> {
        let mask = AttributeSet::single(Attribute::Adc).with(Attribute::PdPacket);
        self.request_data(mask).await
    }

    /// Helper: Try to get PD status from a packet
    ///
    /// Returns Some if the packet contains PdStatus (12-byte payload),
    /// None otherwise. Useful after request_pd_data() or request_adc_with_pd().
    pub fn extract_pd_status(packet: &Packet) -> Option<&PdStatus> {
        packet.get_pd_status()
    }

    /// Helper: Try to get PD event stream from a packet
    ///
    /// Returns Some if the packet contains PdEventStream (>12 bytes),
    /// None otherwise. Useful after request_pd_data().
    pub fn extract_pd_events(packet: &Packet) -> Option<&PdEventStream> {
        packet.get_pd_events()
    }

    /// Send EnablePdMonitor (0x10), as the vendor's Mtools does before polling
    /// PD data.
    ///
    /// PD event capture does not depend on it: the meter always records PD
    /// events, and [`Self::request_pd_data`] returns them without this. In
    /// firmware V1.9.9 the command sets a session flag that shows a status
    /// icon on the meter and **discards the PD events buffered so far**. A
    /// second Enable without [`Self::disable_pd_monitor`] in between is
    /// rejected, which this reports as an error; Connect clears the flag.
    ///
    /// Returns Ok(()) on Accept, error otherwise.
    pub async fn enable_pd_monitor(&mut self) -> Result<(), KMError> {
        let id = self.send_tracked(Command::EnablePdMonitor).await?;
        self.expect_accept(id, "EnablePdMonitor").await
    }

    /// Send DisablePdMonitor (0x11), clearing the flag
    /// [`Self::enable_pd_monitor`] sets. It neither stops PD event capture
    /// nor clears the buffer.
    ///
    /// Returns Ok(()) on Accept, error otherwise.
    pub async fn disable_pd_monitor(&mut self) -> Result<(), KMError> {
        let id = self.send_tracked(Command::DisablePdMonitor).await?;
        self.expect_accept(id, "DisablePdMonitor").await
    }

    /// Internal: Run initialization sequence for vendor interface (Full mode)
    ///
    /// Performs the full initialization sequence:
    /// 1. Connect to device
    /// 2. Read DeviceInfo (0x420)
    /// 3. Read FirmwareInfo (0x4420)
    /// 4. Read Calibration (0x3000C00)
    /// 5. Read HardwareID (0x40010450)
    /// 6. StreamingAuth (authenticate for AdcQueue)
    ///
    /// After successful init, mode is set to Full(DeviceState).
    async fn run_init(&mut self) -> Result<(), KMError> {
        use crate::auth::{HARDWARE_ID_ADDRESS, HARDWARE_ID_SIZE};

        // 1. Connect (with retries - sometimes device responds with Disconnect on first try)
        const MAX_CONNECT_RETRIES: u8 = 3;
        let mut last_error = None;
        for attempt in 1..=MAX_CONNECT_RETRIES {
            let result = match self.send_tracked(Command::Connect).await {
                Ok(id) => self.expect_accept(id, "Connect").await,
                Err(err) => Err(err),
            };
            match result {
                Ok(()) => {
                    last_error = None;
                    break;
                }
                Err(err) => last_error = Some(err),
            }
            if attempt < MAX_CONNECT_RETRIES {
                debug!("Connect attempt {} failed, retrying...", attempt);
                crate::runtime::sleep(Duration::from_millis(100)).await;
            }
        }
        if let Some(err) = last_error {
            return Err(err);
        }

        // Identity is informative; authentication below decides success.
        let info = self.read_device_info_blocks().await.unwrap_or_default();

        // 5. Read HardwareID. A short read must fail rather than authenticate
        // with a zero-filled credential.
        let data = self
            .read_memory_block(HARDWARE_ID_ADDRESS, HARDWARE_ID_SIZE as u32)
            .await
            .map_err(|error| {
                KMError::Protocol(format!(
                    "Failed to read HardwareID - required for authentication: {error}"
                ))
            })?;
        let hardware_id_bytes: [u8; HARDWARE_ID_SIZE] = data.as_slice().try_into().map_err(|_| {
            KMError::Protocol(format!(
                "HardwareID read returned {} bytes, expected {HARDWARE_ID_SIZE}",
                data.len()
            ))
        })?;
        let hardware_id = HardwareId::from_bytes(hardware_id_bytes);

        // 6. StreamingAuth
        let auth = self.perform_streaming_auth(AuthCredential::from(&hardware_id)).await?;

        // Store device state in Full mode
        let state = DeviceState {
            info,
            hardware_id,
            auth_level: auth.auth_level,
            adcqueue_enabled: auth.adcqueue_enabled(),
        };

        info!("Device initialized: {} (auth_level={})", state.model(), auth.auth_level);
        match state.firmware() {
            Some(version) => {
                let layout = version.layout();
                if !layout.exact {
                    warn!(
                        "Firmware {version} has not been verified; decoding it like {} ({:?} layout)",
                        layout.reference, layout.layout
                    );
                }
                self.parse_context.firmware = Some(version);
            }
            None => warn!(
                "Unreadable firmware version {:?}; assuming the newest verified layout",
                state.firmware_version()
            ),
        }

        self.mode = ConnectionMode::Full(state);

        Ok(())
    }

    async fn perform_streaming_auth(&mut self, credential: AuthCredential) -> Result<StreamingAuthResult, KMError> {
        self.send_tracked(Command::StreamingAuth { credential }).await?;
        let response = self
            // StreamingAuth is the documented exception to normal transaction
            // correlation: captured device responses always carry ID 0.
            .receive_matching_raw(|bytes| response_type_matches(bytes, PacketType::StreamingAuth))
            .await?;

        match Self::parse_response(response, self.parse_context)? {
            Packet::StreamingAuthResponse(result) => Ok(result),
            other => Err(KMError::Protocol(format!(
                "Expected StreamingAuthResponse, got {other:?}"
            ))),
        }
    }

    /// Get the current connection mode
    ///
    /// - `ConnectionMode::Basic` - HID interface, ADC/PD polling only
    /// - `ConnectionMode::Full(state)` - Vendor interface, all features
    pub fn mode(&self) -> &ConnectionMode {
        &self.mode
    }

    /// Check if device is in full mode (vendor interface)
    pub fn is_full_mode(&self) -> bool {
        matches!(self.mode, ConnectionMode::Full(_))
    }

    /// Check if device is in basic mode (HID interface)
    pub fn is_basic_mode(&self) -> bool {
        matches!(self.mode, ConnectionMode::Basic)
    }

    /// Get device state (only available in Full mode)
    ///
    /// Returns `Some` when connected via vendor interface (Full mode).
    /// Returns `None` when connected via HID interface (Basic mode).
    pub fn state(&self) -> Option<&DeviceState> {
        match &self.mode {
            ConnectionMode::Full(state) => Some(state),
            ConnectionMode::Basic => None,
        }
    }

    /// Check if device is authenticated (Full mode only)
    ///
    /// Returns `false` in Basic mode or if authentication failed.
    pub fn is_authenticated(&self) -> bool {
        self.state().map(|s| s.is_authenticated()).unwrap_or(false)
    }

    /// Check if AdcQueue streaming is enabled (Full mode only)
    ///
    /// Returns `false` in Basic mode or if not authenticated for streaming.
    pub fn adcqueue_enabled(&self) -> bool {
        self.state().map(|s| s.adcqueue_enabled).unwrap_or(false)
    }

    /// Authenticate with the device's calibration credential and enter auth level 2.
    ///
    /// KM003C firmware V1.9.9 prefers the first 12 bytes at `0x03000D80`.
    /// When that record starts with `0xFFFFFFFF`, it falls back to
    /// `0x03000C00`. This method only reads those known addresses and sends a
    /// StreamingAuth request; it does not write settings or flash memory.
    pub async fn authenticate_calibration(&mut self) -> Result<StreamingAuthResult, KMError> {
        if !self.is_full_mode() {
            return Err(KMError::Protocol(
                "Calibration authentication requires the vendor interface".to_string(),
            ));
        }

        let preferred = self
            .read_memory_block(PREFERRED_CALIBRATION_ADDRESS, STREAMING_AUTH_CREDENTIAL_SIZE as u32)
            .await?;
        let selected = if calibration_record_is_erased(&preferred) {
            self.read_memory_block(CALIBRATION_ADDRESS, STREAMING_AUTH_CREDENTIAL_SIZE as u32)
                .await?
        } else {
            preferred
        };
        let credential = AuthCredential::from_bytes(
            selected
                .as_slice()
                .try_into()
                .map_err(|_| KMError::Protocol("Calibration credential has the wrong length".to_string()))?,
        );
        let result = self.perform_streaming_auth(credential).await?;

        if result.auth_level != 2 {
            return Err(KMError::Protocol(format!(
                "Calibration authentication returned level {} instead of 2",
                result.auth_level
            )));
        }

        if let ConnectionMode::Full(state) = &mut self.mode {
            state.auth_level = result.auth_level;
            state.adcqueue_enabled = result.adcqueue_enabled();
        }

        Ok(result)
    }

    /// Read memory using bounded, individually confirmed transactions.
    ///
    /// Requests at most 2528 bytes at a time and follows each confirmation's
    /// encryption flag. This avoids firmware 2.0.5's mixed encrypted/plaintext
    /// large responses. Returns exactly `size` bytes, removing transport padding
    /// from each response. An empty read still validates a zero-length request.
    /// Requests larger than 4,000,000 bytes or overflowing the padded address
    /// range fail before any USB traffic.
    ///
    /// # Errors
    ///
    /// The encrypted payload arrives unframed, so a response still in flight
    /// from another request would be consumed as ciphertext. AdcQueue
    /// streaming must therefore be stopped first; calling this while graph
    /// mode is active returns an error instead of corrupting the read.
    pub async fn read_memory_block(&mut self, address: u32, size: u32) -> Result<Vec<u8>, KMError> {
        if self.parse_context.graph_rate.is_some() {
            return Err(KMError::StreamingActive);
        }

        crate::memory::read(self, address, size).await
    }

    /// Read device information from memory
    ///
    /// Reads and parses:
    /// - DeviceInfo1 (0x420): model, hw_version, mfg_date
    /// - FirmwareInfo (0x4420): fw_version, fw_date
    /// - CalibrationData (0x3000C00): serial_id, uuid
    ///
    /// **Note:** Requires Connect to be sent first. Only works in Full mode.
    /// When using `DeviceConfig::vendor()`, this info is already available via `state()`.
    ///
    /// # Example
    /// ```no_run
    /// # use km003c_lib::{KM003C, DeviceConfig};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // In Full mode, device info is already available
    /// let device = KM003C::new(DeviceConfig::vendor()).await?;
    /// println!("Model: {}", device.state().unwrap().model());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Fails only when none of the three blocks can be read; a block that
    /// fails alone leaves its fields empty and is logged.
    pub async fn get_device_info(&mut self) -> Result<crate::auth::DeviceInfo, KMError> {
        self.read_device_info_blocks().await
    }

    /// Internal: Read DeviceInfo, FirmwareInfo, and CalibrationData blocks
    ///
    /// Used by both `run_init()` and `get_device_info()`. Non-critical reads
    /// are logged as warnings on failure but don't prevent initialization.
    async fn read_device_info_blocks(&mut self) -> Result<crate::auth::DeviceInfo, KMError> {
        use crate::auth::{
            CALIBRATION_ADDRESS, DEVICE_INFO_ADDRESS, DeviceInfo, FIRMWARE_INFO_ADDRESS, INFO_BLOCK_SIZE,
        };
        use tracing::warn;

        let mut info = DeviceInfo::default();
        let mut failures = Vec::new();

        match self
            .read_memory_block(DEVICE_INFO_ADDRESS, INFO_BLOCK_SIZE as u32)
            .await
        {
            Ok(data) => info.parse_device_info(&data),
            Err(e) => {
                warn!("Failed to read DeviceInfo at 0x{:08X}: {}", DEVICE_INFO_ADDRESS, e);
                failures.push(e);
            }
        }

        match self
            .read_memory_block(FIRMWARE_INFO_ADDRESS, INFO_BLOCK_SIZE as u32)
            .await
        {
            Ok(data) => info.parse_firmware_info(&data),
            Err(e) => {
                warn!("Failed to read FirmwareInfo at 0x{:08X}: {}", FIRMWARE_INFO_ADDRESS, e);
                failures.push(e);
            }
        }

        match self
            .read_memory_block(CALIBRATION_ADDRESS, INFO_BLOCK_SIZE as u32)
            .await
        {
            Ok(data) => info.parse_calibration(&data),
            Err(e) => {
                warn!("Failed to read CalibrationData at 0x{:08X}: {}", CALIBRATION_ADDRESS, e);
                failures.push(e);
            }
        }

        match failures.len() {
            3 => Err(failures.pop().expect("three failures")),
            _ => Ok(info),
        }
    }

    /// Start AdcQueue graph/streaming mode with specified sample rate
    ///
    /// # Arguments
    /// * `rate` - Sample rate (use SampleRate enum)
    ///
    /// **Requires Full mode** (vendor interface) and successful StreamingAuth.
    ///
    /// Rate values:
    /// - `SampleRate::Sps2` = 2 samples per second
    /// - `SampleRate::Sps10` = 10 SPS
    /// - `SampleRate::Sps50` = 50 SPS
    /// - `SampleRate::Sps1000` = 1000 SPS
    ///
    /// After calling this, poll with `request_data(AttributeSet::single(Attribute::AdcQueue))`
    /// to receive buffered samples.
    ///
    /// # Example
    /// ```no_run
    /// # use km003c_lib::{KM003C, DeviceConfig, SampleRate};
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut device = KM003C::new(DeviceConfig::vendor()).await?;
    ///
    /// // Start 1000 SPS streaming
    /// device.start_graph_mode(SampleRate::Sps1000).await?;
    ///
    /// // Poll for data...
    ///
    /// // Stop when done
    /// device.stop_graph_mode().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start_graph_mode(&mut self, rate: SampleRate) -> Result<(), KMError> {
        ensure_adcqueue_available(&self.mode)?;

        let id = self.send_tracked(Command::StartGraph { rate }).await?;
        self.expect_accept(id, "StartGraph").await?;
        self.parse_context.graph_rate = Some(rate);
        Ok(())
    }

    /// Stop AdcQueue graph/streaming mode
    ///
    /// **Requires Full mode** (vendor interface). Will return error in Basic mode.
    ///
    /// Returns device to normal ADC polling mode.
    ///
    /// The firmware rejects StopGraph when it is not streaming, for example
    /// after it stopped on its own because nobody polled it. That rejection is
    /// treated as already stopped.
    pub async fn stop_graph_mode(&mut self) -> Result<(), KMError> {
        if self.is_basic_mode() {
            return Err(KMError::RequiresFullMode {
                operation: "AdcQueue streaming",
            });
        }

        let id = self.send_tracked(Command::StopGraph).await?;
        match self.receive_control_response(id).await? {
            Packet::Accept { .. } => {}
            Packet::Reject { .. } => debug!("StopGraph rejected, the device was not streaming"),
            other => {
                return Err(KMError::Protocol(format!(
                    "Expected Accept for StopGraph, got {other:?}"
                )));
            }
        }
        self.parse_context.graph_rate = None;
        Ok(())
    }
}

impl crate::memory::MemoryReadIo for KM003C {
    async fn begin_read(&mut self, address: u32, size: u32) -> Result<(u8, RawPacket), KMError> {
        let id = self.send_tracked(Command::MemoryRead { address, size }).await?;
        let bytes = self
            .receive_matching_raw(|bytes| memory_confirmation_matches(bytes, id))
            .await?;
        Ok((id, RawPacket::try_from(Bytes::from(bytes))?))
    }

    async fn next_transfer(&mut self) -> Result<Vec<u8>, KMError> {
        self.read_raw_from_usb().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_auth_falls_back_only_for_an_erased_preferred_record() {
        assert!(calibration_record_is_erased(&[0xff; STREAMING_AUTH_CREDENTIAL_SIZE]));
        assert!(!calibration_record_is_erased(b"007965 CDFDD"));
        assert!(!calibration_record_is_erased(&[0xff, 0xff, 0xff]));
    }

    #[test]
    fn response_matching_uses_the_typed_header_parser() {
        assert!(response_matches(&[0xc1, 7, 0, 0], 7, PacketType::PutData));
    }

    #[test]
    fn graph_mode_requires_streaming_auth_permission() {
        assert!(ensure_adcqueue_available(&ConnectionMode::Basic).is_err());

        let state = DeviceState {
            info: DeviceInfo::default(),
            hardware_id: HardwareId::from_bytes([0; 12]),
            auth_level: 0,
            adcqueue_enabled: false,
        };
        assert!(ensure_adcqueue_available(&ConnectionMode::Full(state.clone())).is_err());

        let enabled = DeviceState {
            auth_level: 1,
            adcqueue_enabled: true,
            ..state
        };
        assert!(ensure_adcqueue_available(&ConnectionMode::Full(enabled)).is_ok());
    }

    #[test]
    fn response_matching_requires_type_and_transaction_id() {
        assert!(!response_matches(&[0xc1, 8, 0, 0], 7, PacketType::PutData));
        assert!(!response_matches(&[0xc0, 7, 0, 0], 7, PacketType::PutData));
        assert!(!response_matches(&[0xc1], 7, PacketType::PutData));
    }

    #[test]
    fn response_type_matching_supports_fixed_id_protocol_exceptions() {
        assert!(response_type_matches(&[0x4c, 0, 3, 2], PacketType::StreamingAuth));
    }
}
