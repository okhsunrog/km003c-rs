//! Which USB interface and which meter to open.

use crate::error::KMError;

/// ChargerLAB's USB vendor ID.
pub const VID: u16 = 0x5FC9;
/// The KM003C's USB product ID, in the application and in DFU mode.
pub const PID: u16 = 0x0063;

/// Interface 0 (Vendor Specific): Bulk transfers, fastest (~0.6ms)
pub const INTERFACE_VENDOR: u8 = 0;
pub const ENDPOINT_OUT_VENDOR: u8 = 0x01;
pub const ENDPOINT_IN_VENDOR: u8 = 0x81;

/// Interface 3 (HID): Interrupt transfers, most compatible (~3.8ms)
pub const INTERFACE_HID: u8 = 3;
pub const ENDPOINT_OUT_HID: u8 = 0x05;
pub const ENDPOINT_IN_HID: u8 = 0x85;

/// Find one attached KM003C matching `selector`.
pub(super) async fn find_device(selector: &DeviceSelector) -> Result<nusb::DeviceInfo, KMError> {
    let mut matching = nusb::list_devices()
        .await?
        .filter(|device| device.vendor_id() == VID && device.product_id() == PID && selector.matches(device));
    let device = matching.next().ok_or(KMError::DeviceNotFound)?;
    if *selector == DeviceSelector::Only {
        let others = matching.count();
        if others > 0 {
            return Err(KMError::SeveralDevices(others + 1));
        }
    }
    Ok(device)
}

/// Transfer type for USB communication
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferType {
    Bulk,
    Interrupt,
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
    pub(super) interface: u8,
    /// OUT endpoint address
    pub(super) endpoint_out: u8,
    /// IN endpoint address
    pub(super) endpoint_in: u8,
    /// Transfer type (Bulk or Interrupt)
    pub(super) transfer_type: TransferType,
    /// Skip initial USB reset
    pub(super) skip_reset: bool,
    /// Which attached KM003C to open
    pub(super) selector: DeviceSelector,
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
    /// Open the KM003C attached, refusing to guess when there are several:
    /// for writes and commands a user runs at one meter in particular.
    Only,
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
            Self::First | Self::Only => true,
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

    pub(super) fn describe(&self) -> String {
        match self {
            Self::First => "the first attached KM003C".to_string(),
            Self::Only => "the attached KM003C".to_string(),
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
