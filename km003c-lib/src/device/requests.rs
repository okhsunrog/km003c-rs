//! Requests built on the transport: data, offline logs, PD monitoring,
//! initialization and authentication, memory reads and graph mode.

use super::*;

impl KM003C {
    /// Request data with a specific attribute set
    pub async fn request_data(&mut self, mask: AttributeSet) -> Result<Packet, KMError> {
        let raw_packet = RawPacket::try_from(self.request_frame(mask).await?)?;
        raw_packet.validate_correlation(mask)?;
        Packet::from_raw_with_context(raw_packet, self.parse_context)
    }

    /// Request data and return the response frame as the meter sent it,
    /// unparsed, as captures store it. Parse it with [`RawPacket::try_from`]
    /// and [`Packet::from_raw_with_context`] with [`Self::parse_context`].
    pub async fn request_frame(&mut self, mask: AttributeSet) -> Result<Bytes, KMError> {
        let id = self.send_tracked(Command::GetData { attributes: mask }).await?;
        self.receive_matching_raw(|bytes| response_matches(bytes, id, PacketType::PutData))
            .await
            .map(Bytes::from)
    }

    /// Request ADC data only
    pub async fn request_adc_data(&mut self) -> Result<AdcDataSimple, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::Adc)).await?;
        packet.into_adc().ok_or(KMError::MissingPayload {
            attribute: Attribute::Adc,
        })
    }

    /// Request and parse the two read-only settings blocks.
    pub async fn request_settings(&mut self) -> Result<Settings, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::Settings)).await?;
        packet.into_settings().ok_or(KMError::MissingPayload {
            attribute: Attribute::Settings,
        })
    }

    /// Change settings of the meter and read them back, so the caller sees
    /// what it stored. The meter answers Finished and saves at once, without a
    /// restart; its screen shows a new value once that menu item is redrawn.
    pub async fn write_settings(&mut self, changes: &[crate::settings::SettingChange]) -> Result<Settings, KMError> {
        let operations = crate::settings::setting_operations(changes)?;
        // Nothing to change: no SET_DATA, just the settings as they are.
        if operations.is_empty() {
            return self.request_settings().await;
        }
        let id = self.send_tracked(Command::SetData { operations }).await?;
        match self.receive_control_response(id).await? {
            Packet::Generic(raw) if raw.packet_type() == PacketType::Finished => {}
            Packet::Reject { .. } => return Err(KMError::Rejected { command: "SetData" }),
            other => {
                return Err(KMError::UnexpectedResponse {
                    expected: "Finished",
                    got: format!("{other:?}"),
                });
            }
        }
        self.request_settings().await
    }

    /// Request and drain the internal USB PD state-machine trace queues.
    pub async fn request_pd_trace(&mut self) -> Result<crate::pd_trace::PdTrace, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::PdTrace)).await?;
        packet.into_pd_trace().ok_or(KMError::MissingPayload {
            attribute: Attribute::PdTrace,
        })
    }

    /// Request metadata for the offline log currently selected on the device.
    ///
    /// Returns an empty vector when no offline log is available.
    pub async fn request_log_metadata(&mut self) -> Result<Vec<LogMetadata>, KMError> {
        let packet = self.request_data(AttributeSet::single(Attribute::LogMetadata)).await?;
        match packet.into_log_metadata() {
            Some(LogMetadataResponse::Empty) => Ok(Vec::new()),
            Some(LogMetadataResponse::Available(metadata)) => Ok(metadata),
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
        self.command_accepted(Command::EnablePdMonitor).await
    }

    /// Send DisablePdMonitor (0x11), clearing the flag
    /// [`Self::enable_pd_monitor`] sets. It neither stops PD event capture
    /// nor clears the buffer.
    ///
    /// Returns Ok(()) on Accept, error otherwise.
    pub async fn disable_pd_monitor(&mut self) -> Result<(), KMError> {
        self.command_accepted(Command::DisablePdMonitor).await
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
    pub(super) async fn run_init(&mut self) -> Result<(), KMError> {
        use crate::auth::{HARDWARE_ID_ADDRESS, HARDWARE_ID_SIZE};

        // 1. Connect (with retries - sometimes device responds with Disconnect on first try)
        const MAX_CONNECT_RETRIES: u8 = 3;
        let mut last_error = None;
        for attempt in 1..=MAX_CONNECT_RETRIES {
            match self.command_accepted(Command::Connect).await {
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
            .await?;
        let hardware_id_bytes: [u8; HARDWARE_ID_SIZE] =
            data.as_slice().try_into().map_err(|_| KMError::WrongLength {
                what: "HardwareID",
                expected: HARDWARE_ID_SIZE,
                actual: data.len(),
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

    pub(super) async fn perform_streaming_auth(
        &mut self,
        credential: AuthCredential,
    ) -> Result<StreamingAuthResult, KMError> {
        self.send_tracked(Command::StreamingAuth { credential }).await?;
        let response = self
            // StreamingAuth is the documented exception to normal transaction
            // correlation: captured device responses always carry ID 0.
            .receive_matching_raw(|bytes| response_type_matches(bytes, PacketType::StreamingAuth))
            .await?;

        match Self::parse_response(response, self.parse_context)? {
            Packet::StreamingAuthResponse(result) => Ok(result),
            other => Err(KMError::UnexpectedResponse {
                expected: "StreamingAuth response",
                got: format!("{other:?}"),
            }),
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
        self.state().is_some_and(DeviceState::is_authenticated)
    }

    /// Check if AdcQueue streaming is enabled (Full mode only)
    ///
    /// Returns `false` in Basic mode or if not authenticated for streaming.
    pub fn adcqueue_enabled(&self) -> bool {
        self.state().is_some_and(|s| s.adcqueue_enabled)
    }

    /// Authenticate with the device's calibration credential and enter auth level 2.
    ///
    /// KM003C firmware V1.9.9 prefers the first 12 bytes at `0x03000D80`.
    /// When that record starts with `0xFFFFFFFF`, it falls back to
    /// `0x03000C00`. This method only reads those known addresses and sends a
    /// StreamingAuth request; it does not write settings or flash memory.
    pub async fn authenticate_calibration(&mut self) -> Result<StreamingAuthResult, KMError> {
        if !self.is_full_mode() {
            return Err(KMError::RequiresFullMode {
                operation: "calibration authentication",
            });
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
        let credential =
            AuthCredential::from_bytes(selected.as_slice().try_into().map_err(|_| KMError::WrongLength {
                what: "calibration credential",
                expected: crate::auth::STREAMING_AUTH_CREDENTIAL_SIZE,
                actual: selected.len(),
            })?);
        let result = self.perform_streaming_auth(credential).await?;

        if result.auth_level != 2 {
            return Err(KMError::AuthLevel {
                expected: 2,
                actual: result.auth_level,
            });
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
    pub(super) async fn read_device_info_blocks(&mut self) -> Result<crate::auth::DeviceInfo, KMError> {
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

        self.command_accepted(Command::StartGraph { rate }).await?;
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
                return Err(KMError::UnexpectedResponse {
                    expected: "Accept",
                    got: format!("{other:?}"),
                });
            }
        }
        self.parse_context.graph_rate = None;
        Ok(())
    }
}
