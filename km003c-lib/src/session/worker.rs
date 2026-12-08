//! The task behind a [`Session`]: discovery, connection, streaming and the
//! commands it serves between polls.

use super::*;

/// Consecutive request failures that end a streaming session.
const MAX_ERRORS: u32 = 10;

/// How long streaming may go without AdcQueue samples before it is restarted.
/// The firmware stops streaming on its own when it is not polled for a while,
/// such as while a phone sleeps, yet keeps answering PD requests. At the
/// slowest rate a sample is due every 0.5 s.
const STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// The session task, run by [`Session::spawn`]. It refuses to connect while
/// `reserved` is set by a [`super::UsbReservation`].
pub(super) async fn run(
    tx: mpsc::UnboundedSender<SessionEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    reserved: Arc<AtomicBool>,
) {
    info!("Session task started, waiting for a connect command");

    while let Some(command) = cmd_rx.recv().await {
        let connects = matches!(
            command,
            SessionCommand::Connect { .. }
                | SessionCommand::ConnectSelected { .. }
                | SessionCommand::ConnectDevice { .. }
        );
        if connects && reserved.load(Ordering::Acquire) {
            let _ = tx.send(SessionEvent::ConnectionFailed {
                error: "the meter is reserved for maintenance, such as a firmware update".to_string(),
                retry_when_present: false,
            });
            continue;
        }
        match command {
            SessionCommand::Connect { rate, usb_reset } => {
                debug!("Connect command received, rate={rate:?}, reset={usb_reset}");
                if let Some((device, rate)) =
                    discover_and_open(&tx, &mut cmd_rx, rate, usb_reset, DeviceSelector::First).await
                {
                    stream(device, &tx, &mut cmd_rx, rate).await;
                }
            }
            SessionCommand::ConnectSelected {
                rate,
                usb_reset,
                selector,
            } => {
                if let Some((device, rate)) = discover_and_open(&tx, &mut cmd_rx, rate, usb_reset, selector).await {
                    stream(device, &tx, &mut cmd_rx, rate).await;
                }
            }
            SessionCommand::ConnectDevice { device, rate } => {
                debug!("Connecting to a caller-opened device, rate={rate:?}");
                match KM003C::from_device(device, DeviceConfig::vendor()).await {
                    Ok(device) => {
                        if let Some(device) = announce(device, &tx) {
                            stream(device, &tx, &mut cmd_rx, rate).await;
                        }
                    }
                    Err(error) => report_connection_failure(&tx, &error),
                }
            }
            SessionCommand::Disconnect => {
                let _ = tx.send(SessionEvent::Disconnected {
                    retry_when_present: false,
                });
            }
            SessionCommand::AwaitIdle(reply) => {
                let _ = reply.send(());
            }
            SessionCommand::RequestOfflineCatalog | SessionCommand::DownloadOfflineLog(_) => {
                // A UI waits for an answer to these; never drop them silently.
                let _ = tx.send(SessionEvent::OfflineOperationFailed(
                    "the meter is not connected".to_string(),
                ));
            }
            SessionCommand::RequestSettings | SessionCommand::WriteSettings(_) => {
                let _ = tx.send(SessionEvent::SettingsFailed("the meter is not connected".to_string()));
            }
            command => debug!("Ignoring command while disconnected: {command:?}"),
        }
    }
    warn!("Command channel closed");
}

/// Subscribe before enumerating so an attachment cannot fall between the two.
/// No device handles are opened and no periodic probes run while waiting.
pub(super) async fn wait_for_device(
    tx: &mpsc::UnboundedSender<SessionEvent>,
    selector: &DeviceSelector,
) -> Result<(), KMError> {
    let is_km003c = |vendor_id: u16, product_id: u16| vendor_id == VID && product_id == PID;
    let mut watch = nusb::watch_devices()?;
    let mut announced = false;
    loop {
        if nusb::list_devices()
            .await?
            .any(|device| is_km003c(device.vendor_id(), device.product_id()) && selector.matches(&device))
        {
            return Ok(());
        }
        if !announced {
            let _ = tx.send(SessionEvent::WaitingForDevice);
            announced = true;
        }
        loop {
            match watch.next().await {
                Some(nusb::hotplug::HotplugEvent::Connected(device))
                    if is_km003c(device.vendor_id(), device.product_id()) && selector.matches(&device) =>
                {
                    // Let interface creation and device permissions settle.
                    crate::runtime::sleep(Duration::from_millis(300)).await;
                    break;
                }
                Some(_) => {}
                None => return Err(KMError::Protocol("USB hotplug watcher closed".to_string())),
            }
        }
    }
}

/// Whether an error means the device went away rather than misbehaved.
pub fn is_device_disconnect(error: &KMError) -> bool {
    match error {
        KMError::DeviceNotFound => true,
        KMError::Usb(error) => error.kind() == nusb::ErrorKind::Disconnected,
        KMError::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::NotConnected | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

pub(super) fn report_connection_failure(tx: &mpsc::UnboundedSender<SessionEvent>, error: &KMError) {
    if is_device_disconnect(error) {
        debug!("Device removed during connection: {error}");
    } else {
        error!("Failed to connect: {error}");
    }
    let _ = tx.send(SessionEvent::ConnectionFailed {
        retry_when_present: is_device_disconnect(error),
        error: error.to_string(),
    });
}

/// Wait for the device, then open it. Returns `None` when the session ended
/// or the connection failed; the reason has already been reported.
pub(super) async fn discover_and_open(
    tx: &mpsc::UnboundedSender<SessionEvent>,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    mut rate: SampleRate,
    mut usb_reset: bool,
    mut selector: DeviceSelector,
) -> Option<(KM003C, SampleRate)> {
    loop {
        tokio::select! {
            biased;
            command = cmd_rx.recv() => match command {
                Some(SessionCommand::Disconnect) | None => {
                    let _ = tx.send(SessionEvent::Disconnected { retry_when_present: false });
                    return None;
                }
                Some(SessionCommand::Connect { rate: new_rate, usb_reset: reset }) => {
                    rate = new_rate;
                    usb_reset = reset;
                }
                Some(SessionCommand::ConnectSelected { rate: new_rate, usb_reset: reset, selector: selected }) => {
                    rate = new_rate;
                    usb_reset = reset;
                    selector = selected;
                }
                Some(SessionCommand::SetSampleRate(new_rate)) => rate = new_rate,
                Some(SessionCommand::RequestOfflineCatalog | SessionCommand::DownloadOfflineLog(_)) => {
                    let _ = tx.send(SessionEvent::OfflineOperationFailed(
                        "the meter is not connected yet".to_string(),
                    ));
                }
                Some(SessionCommand::RequestSettings | SessionCommand::WriteSettings(_)) => {
                    let _ = tx.send(SessionEvent::SettingsFailed("the meter is not connected yet".to_string()));
                }
                Some(_) => {}
            },
            _ = tx.closed() => return None,
            result = wait_for_device(tx, &selector) => {
                if let Err(error) = result {
                    error!("USB discovery failed: {error}");
                    let _ = tx.send(SessionEvent::ConnectionFailed {
                        error: error.to_string(),
                        retry_when_present: false,
                    });
                    return None;
                }
                break;
            }
        }
    }

    // Vendor interface (Full mode) is required for AdcQueue.
    let config = if usb_reset {
        DeviceConfig::vendor()
    } else {
        DeviceConfig::vendor().skip_reset()
    };
    match KM003C::new(config.select(selector)).await {
        Ok(device) => announce(device, tx).map(|device| (device, rate)),
        Err(error) => {
            report_connection_failure(tx, &error);
            None
        }
    }
}

/// Report the connected device, or refuse one that cannot stream.
pub(super) fn announce(device: KM003C, tx: &mpsc::UnboundedSender<SessionEvent>) -> Option<KM003C> {
    let Some(state) = device.state() else {
        // The session opens the vendor interface, which always initializes.
        error!("Connected device has no state");
        let _ = tx.send(SessionEvent::ConnectionFailed {
            error: "the meter did not initialize".to_string(),
            retry_when_present: false,
        });
        return None;
    };
    info!("Connected to {} (FW {})", state.model(), state.firmware_version());

    if !state.adcqueue_enabled {
        error!("AdcQueue not enabled - authentication may have failed");
        let _ = tx.send(SessionEvent::ConnectionFailed {
            error: "AdcQueue not enabled".to_string(),
            retry_when_present: false,
        });
        return None;
    }

    let _ = tx.send(SessionEvent::Connected(Arc::new(state.clone())));
    Some(device)
}

pub(super) async fn stream(
    mut device: KM003C,
    tx: &mpsc::UnboundedSender<SessionEvent>,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    initial_rate: SampleRate,
) {
    // Initial StopGraph to ensure clean state
    info!("Sending initial StopGraph to ensure clean state");
    let _ = device.stop_graph_mode().await;

    let mut current_rate = initial_rate;
    if let Err(e) = start_streaming(&mut device, current_rate, tx).await {
        error!("Failed to start streaming: {}", e);
        let _ = tx.send(SessionEvent::Disconnected {
            retry_when_present: is_device_disconnect(&e),
        });
        if !is_device_disconnect(&e) {
            let _ = tx.send(SessionEvent::Error(format!("Start failed: {e}")));
        }
        return;
    }

    let mut error_count = 0;
    let mut pd_trace_enabled = false;
    let mut forward_frames = false;
    let mut reconnect_when_present = false;
    let mut terminal_error = None;
    let mut last_samples = Instant::now();
    let mut acquiring = true;

    loop {
        // Check for commands from the UI (non-blocking)
        match cmd_rx.try_recv() {
            Ok(SessionCommand::SetStreaming(enabled)) => {
                if enabled != acquiring {
                    let result = if enabled {
                        start_streaming(&mut device, current_rate, tx).await
                    } else {
                        device.stop_graph_mode().await
                    };
                    if let Err(error) = result {
                        reconnect_when_present = is_device_disconnect(&error);
                        terminal_error = Some(format!("Could not change acquisition state: {error}"));
                        break;
                    }
                    acquiring = enabled;
                    last_samples = Instant::now();
                    if !enabled {
                        let _ = tx.send(SessionEvent::StreamingStopped);
                    }
                }
            }
            Ok(SessionCommand::SetSampleRate(new_rate)) => {
                if new_rate != current_rate {
                    info!("Changing sample rate to {:?}", new_rate);

                    if acquiring && let Err(e) = restart_streaming(&mut device, new_rate, tx).await {
                        error!("Failed to restart streaming: {}", e);
                        reconnect_when_present = is_device_disconnect(&e);
                        terminal_error = Some(format!("Restart failed: {e}"));
                        break;
                    }
                    current_rate = new_rate;
                    last_samples = Instant::now();
                }
            }
            Ok(SessionCommand::SetFrameForwarding(enabled)) => forward_frames = enabled,
            Ok(SessionCommand::SetPdTraceEnabled(enabled)) => {
                pd_trace_enabled = enabled;
                info!(
                    "Firmware PD trace collection {}",
                    if enabled { "enabled" } else { "disabled" }
                );
            }
            Ok(SessionCommand::RequestSettings) => {
                let _ = tx.send(match device.request_settings().await {
                    Ok(settings) => SessionEvent::Settings(Box::new(settings)),
                    Err(error) => SessionEvent::SettingsFailed(format!("Could not read the settings: {error}")),
                });
            }
            Ok(SessionCommand::WriteSettings(changes)) => {
                info!(?changes, "Changing settings");
                let _ = tx.send(match device.write_settings(&changes).await {
                    Ok(settings) => SessionEvent::Settings(Box::new(settings)),
                    Err(error) => SessionEvent::SettingsFailed(format!("Could not change the settings: {error}")),
                });
            }
            Ok(SessionCommand::RequestOfflineCatalog) => {
                info!("Loading offline recording catalog");
                if acquiring && let Err(error) = device.stop_graph_mode().await {
                    let _ = tx.send(SessionEvent::OfflineOperationFailed(format!(
                        "Could not pause streaming for offline catalog access: {error}"
                    )));
                    continue;
                }
                if acquiring {
                    let _ = tx.send(SessionEvent::StreamingStopped);
                }
                match device.request_log_metadata().await {
                    Ok(catalog) => {
                        let _ = tx.send(SessionEvent::OfflineCatalog(catalog));
                    }
                    Err(error) => {
                        let _ = tx.send(SessionEvent::OfflineOperationFailed(format!(
                            "Failed to load offline catalog: {error}"
                        )));
                    }
                }
                if acquiring && let Err(error) = start_streaming(&mut device, current_rate, tx).await {
                    reconnect_when_present = is_device_disconnect(&error);
                    terminal_error = Some(format!(
                        "Failed to resume streaming after loading offline catalog: {error}"
                    ));
                    break;
                }
                last_samples = Instant::now();
            }
            Ok(SessionCommand::DownloadOfflineLog(metadata)) => {
                info!(
                    filename = %metadata.filename_lossy(),
                    samples = metadata.sample_count,
                    "Downloading offline recording"
                );
                if acquiring && let Err(error) = device.stop_graph_mode().await {
                    let _ = tx.send(SessionEvent::OfflineOperationFailed(format!(
                        "Could not pause streaming for offline download: {error}"
                    )));
                    continue;
                }
                if acquiring {
                    let _ = tx.send(SessionEvent::StreamingStopped);
                }
                match device.download_offline_log(metadata).await {
                    Ok(log) => {
                        let _ = tx.send(SessionEvent::OfflineLogDownloaded(log));
                    }
                    Err(error) => {
                        let _ = tx.send(SessionEvent::OfflineOperationFailed(format!(
                            "Failed to download offline recording: {error}"
                        )));
                    }
                }
                if acquiring && let Err(error) = start_streaming(&mut device, current_rate, tx).await {
                    reconnect_when_present = is_device_disconnect(&error);
                    terminal_error = Some(format!("Failed to resume streaming after offline download: {error}"));
                    break;
                }
                last_samples = Instant::now();
            }
            Ok(SessionCommand::Disconnect) => {
                info!("Disconnect command received");
                reconnect_when_present = false;
                break;
            }
            Ok(SessionCommand::AwaitIdle(_)) => {
                // A competing connection consumed Disconnect. Fail the barrier
                // instead of letting maintenance race this live USB handle.
            }
            Ok(
                command @ (SessionCommand::Connect { .. }
                | SessionCommand::ConnectDevice { .. }
                | SessionCommand::ConnectSelected { .. }),
            ) => {
                debug!("Ignoring {command:?} while already streaming");
            }
            Err(mpsc::error::TryRecvError::Empty) => {}
            Err(mpsc::error::TryRecvError::Disconnected) => {
                warn!("Command channel disconnected");
                reconnect_when_present = false;
                break;
            }
        }

        // Request the regular streams and the opt-in firmware trace.
        let mask = acquisition_attribute_mask(acquiring, pd_trace_enabled);
        let response = device.request_frame(mask).await.and_then(|frame| {
            if forward_frames {
                let _ = tx.send(SessionEvent::Frame {
                    frame: frame.clone(),
                    rate: current_rate,
                });
            }
            let raw = RawPacket::try_from(frame)?;
            raw.validate_correlation(mask)?;
            Packet::from_raw_with_context(raw, device.parse_context())
        });
        match response {
            Ok(packet) => {
                error_count = 0;

                let mut samples = Vec::new();
                let mut pd_events = None;
                let mut pd_status = None;
                let mut pd_trace = None;
                for payload in packet.into_payloads() {
                    match payload {
                        PayloadData::AdcQueue(queue) if samples.is_empty() => samples = queue.samples,
                        PayloadData::PdEvents(stream) if pd_events.is_none() => pd_events = Some(stream),
                        PayloadData::PdStatus(status) if pd_status.is_none() => pd_status = Some(status),
                        PayloadData::PdTrace(trace) if pd_trace.is_none() => pd_trace = Some(trace),
                        _ => {}
                    }
                }

                if acquiring && !samples.is_empty() {
                    debug!("Received {} samples", samples.len());
                    last_samples = Instant::now();
                    if tx.send(SessionEvent::Samples(samples)).is_err() {
                        warn!("UI closed, stopping");
                        break;
                    }
                } else if acquiring && last_samples.elapsed() >= STALL_TIMEOUT {
                    warn!(
                        "No AdcQueue samples for {:.1} s, restarting streaming",
                        last_samples.elapsed().as_secs_f32()
                    );
                    if let Err(e) = restart_streaming(&mut device, current_rate, tx).await {
                        // After a phone sleep the firmware rejects StartGraph
                        // too; a fresh connection authenticates again.
                        warn!("Failed to restart stalled streaming, reconnecting: {e}");
                        reconnect_when_present = true;
                        break;
                    }
                    last_samples = Instant::now();
                }

                if let Some(stream) = pd_events {
                    let _ = tx.send(SessionEvent::PdStatusUpdate(stream.preamble));
                    let _ = tx.send(SessionEvent::PdEvents(stream.events));
                }
                if let Some(status) = pd_status {
                    let _ = tx.send(SessionEvent::PdStatusUpdate(status));
                }
                if let Some(trace) = pd_trace
                    && (!trace.state_events.is_empty() || !trace.protocol_events.is_empty())
                {
                    let _ = tx.send(SessionEvent::PdTrace(trace));
                }
            }
            Err(e) => {
                error_count += 1;
                debug!("Request error: {}", e);
                if is_device_disconnect(&e) {
                    reconnect_when_present = true;
                    break;
                }
                if error_count >= MAX_ERRORS {
                    terminal_error = Some(format!("Streaming failed after {MAX_ERRORS} errors: {e}"));
                    break;
                }
            }
        }

        // Poll often enough that the device queue never overflows.
        let delay_ms = if acquiring {
            match current_rate {
                SampleRate::Sps2 => 200,  // 5 requests/sec for 2 SPS
                SampleRate::Sps10 => 50,  // 20 requests/sec for 10 SPS
                SampleRate::Sps50 => 20,  // 50 requests/sec for 50 SPS
                SampleRate::Sps1000 => 5, // 200 requests/sec for 1000 SPS
            }
        } else {
            100
        };
        crate::runtime::sleep(Duration::from_millis(delay_ms)).await;
    }

    info!("Stopping streaming");
    let _ = device.stop_graph_mode().await;
    drop(device);
    let _ = tx.send(SessionEvent::Disconnected {
        retry_when_present: reconnect_when_present,
    });
    if !reconnect_when_present && let Some(error) = terminal_error {
        let _ = tx.send(SessionEvent::Error(error));
    }
}

pub(super) fn acquisition_attribute_mask(acquiring: bool, pd_trace_enabled: bool) -> AttributeSet {
    let mask = AttributeSet::single(Attribute::PdPacket);
    let mask = if acquiring {
        mask.with(Attribute::AdcQueue)
    } else {
        mask
    };
    if pd_trace_enabled {
        mask.with(Attribute::PdTrace)
    } else {
        mask
    }
}

pub(super) async fn start_streaming(
    device: &mut KM003C,
    rate: SampleRate,
    tx: &mpsc::UnboundedSender<SessionEvent>,
) -> Result<(), KMError> {
    info!("Starting AdcQueue streaming at {:?}", rate);
    device.start_graph_mode(rate).await?;
    let _ = tx.send(SessionEvent::StreamingStarted(rate));
    Ok(())
}

pub(super) async fn restart_streaming(
    device: &mut KM003C,
    rate: SampleRate,
    tx: &mpsc::UnboundedSender<SessionEvent>,
) -> Result<(), KMError> {
    device.stop_graph_mode().await?;
    let _ = tx.send(SessionEvent::StreamingStopped);
    start_streaming(device, rate, tx).await
}
