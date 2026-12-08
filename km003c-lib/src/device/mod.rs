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
    AuthCredential, CALIBRATION_ADDRESS, HardwareId, PREFERRED_CALIBRATION_ADDRESS, STREAMING_AUTH_CREDENTIAL_SIZE,
    StreamingAuthResult,
};
use crate::error::KMError;
use crate::firmware_version::ParseContext;
use crate::message::{Command, Packet};
use crate::offline::{LogMetadata, LogMetadataResponse, OfflineLog};
use crate::packet::{Attribute, AttributeSet, PacketPeek, PacketType, RawPacket};
use crate::runtime::timeout;
use crate::settings::Settings;
use bytes::Bytes;
use nusb::Interface;
use nusb::io::{EndpointRead, EndpointWrite};
use nusb::transfer::{Bulk, Interrupt};
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, trace, warn};

mod config;
mod requests;
mod state;

pub use config::*;
pub use state::{ConnectionMode, DeviceState};
use state::{calibration_record_is_erased, ensure_adcqueue_available};

// Default timeout for USB operations
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const BULK_TRANSFER_SIZE: usize = 2048;
const INTERRUPT_TRANSFER_SIZE: usize = 64;
const MAX_PENDING_RESPONSES: usize = 256;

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
        Self::connect(DeviceConfig::vendor().skip_reset().select(selector), Bootloader::Allow).await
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
        let mut device = Self::connect(config, Bootloader::Refuse).await?;

        if is_vendor {
            // Full mode: run init sequence
            device.run_init().await?;
        }
        // HID mode: stays in Basic mode, no init needed

        Ok(device)
    }

    /// Internal: Connect to USB device without initialization
    async fn connect(config: DeviceConfig, bootloader: Bootloader) -> Result<Self, KMError> {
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
            _ => device_info.serial_number().map_or(DeviceSelector::First, |serial| {
                DeviceSelector::SerialNumber(serial.to_string())
            }),
        };

        let mut device = timeout(DEFAULT_TIMEOUT, async { device_info.open().await }).await??;
        if bootloader == Bootloader::Refuse {
            refuse_bootloader(&device).await?;
        }

        // Optionally reset device (skip on MacOS if having issues)
        if config.skip_reset {
            debug!("Skipping USB reset (skip_reset=true)");
        } else {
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
        refuse_bootloader(&device).await?;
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
                return Err(KMError::ResponseTimeout);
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

    /// Send a command and wait for the meter to accept it.
    pub(crate) async fn command_accepted(&mut self, command: Command) -> Result<(), KMError> {
        let name = command.name();
        let id = self.send_tracked(command).await?;
        self.expect_accept(id, name).await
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
    use crate::auth::DeviceInfo;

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

/// Refuse a KM003C that runs its bootloader. The bootloader shares the
/// application's VID and PID, so during a firmware update discovery would
/// find it, reset it and send it application commands, and the installer
/// would lose the meter. USB string descriptor 2 says APP or DFU; where it
/// cannot be read, as on some platforms, the meter is taken as it is.
/// Whether opening a meter that sits in its bootloader is an error: it is
/// for measuring, not for the firmware installer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bootloader {
    Refuse,
    Allow,
}

async fn refuse_bootloader(device: &nusb::Device) -> Result<(), KMError> {
    let language = match device
        .get_string_descriptor_supported_languages(Duration::from_secs(1))
        .await
    {
        Ok(mut languages) => languages.next().unwrap_or(0x0409),
        Err(_) => return Ok(()),
    };
    let Some(index) = std::num::NonZeroU8::new(2) else {
        return Ok(());
    };
    match device
        .get_string_descriptor(index, language, Duration::from_secs(1))
        .await
    {
        Ok(raw) if crate::firmware::parse_mode_string(&raw).1 == crate::firmware::FirmwareUsbMode::Dfu => {
            Err(KMError::InBootloader)
        }
        _ => Ok(()),
    }
}
