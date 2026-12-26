//! A long-running streaming session for graphical front ends.
//!
//! [`Session::spawn`] starts a task that finds the device, authenticates it,
//! keeps AdcQueue and PD streaming, and pauses streaming around offline-log
//! access. The front end sends commands through the [`Session`] handle and
//! receives [`SessionEvent`]s on a channel, so it never blocks on USB I/O.
//!
//! Where enumeration is unavailable, such as on Android, open the device
//! yourself and hand it over with [`Session::connect_device`].
//! [`Session::replay`] plays a capture back instead of a meter.

use crate::runtime::Instant;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

use crate::device::{PID, VID};
use crate::error::KMError;
use crate::message::{Packet, PayloadData};
use crate::packet::{Attribute, AttributeSet};
use crate::pd::{PdEvent, PdStatus};
use crate::{
    AdcQueueSample, DeviceConfig, DeviceSelector, DeviceState, KM003C, LogMetadata, OfflineLog, PdTrace, SampleRate,
};

#[cfg(feature = "capture")]
mod replay;
mod worker;

#[cfg(feature = "capture")]
pub use replay::{POLL_MS as REPLAY_POLL_MS, ReplayOptions};
pub use worker::is_device_disconnect;

/// What the session task reports to the front end.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SessionEvent {
    /// Discovery is waiting for a USB hotplug event.
    WaitingForDevice,
    /// Device connected and initialized.
    Connected(Arc<DeviceState>),
    /// Connection failed.
    ConnectionFailed { error: String, retry_when_present: bool },
    /// New AdcQueue samples.
    Samples(Vec<AdcQueueSample>),
    /// PD events from the device's PD monitor.
    PdEvents(Vec<PdEvent>),
    /// PD status (CC line voltages).
    PdStatusUpdate(PdStatus),
    /// Firmware Type-C and protocol-engine trace.
    PdTrace(PdTrace),
    /// A response as the meter sent it, recorded with AdcQueue at `rate`;
    /// sent only while [`Session::set_frame_forwarding`] is on, for
    /// recording captures.
    Frame { frame: Bytes, rate: SampleRate },
    /// The list of the logs stored on the meter.
    OfflineCatalog(Vec<LogMetadata>),
    /// The log asked for, complete.
    OfflineLogDownloaded(OfflineLog),
    /// An offline catalog or download operation failed.
    OfflineOperationFailed(String),
    /// The meter's settings, as asked for with [`Session::request_settings`].
    Settings(Box<crate::settings::Settings>),
    /// Reading the settings failed.
    SettingsFailed(String),
    /// Streaming started at the given rate.
    StreamingStarted(SampleRate),
    /// Streaming stopped.
    StreamingStopped,
    /// Error during streaming.
    Error(String),
    /// Streaming ended. Reconnect only after an unexpected transport loss.
    Disconnected { retry_when_present: bool },
}

/// A request to the session task. Front ends normally use the [`Session`]
/// methods; the type is public so tests can inspect what a UI sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionCommand {
    /// Find the device, connect and start streaming.
    Connect { rate: SampleRate, usb_reset: bool },
    /// Discover a particular previously authorized device (no permission prompt).
    ConnectSelected {
        rate: SampleRate,
        usb_reset: bool,
        selector: DeviceSelector,
    },
    /// Connect to a device the caller has already opened, and start streaming.
    ConnectDevice { device: nusb::Device, rate: SampleRate },
    /// Change the sample rate (restarts streaming).
    SetSampleRate(SampleRate),
    /// Start or stop acquisition while retaining the initialized USB session.
    SetStreaming(bool),
    /// Enable or disable firmware PD trace collection.
    SetPdTraceEnabled(bool),
    /// Send every response as [`SessionEvent::Frame`] as well.
    SetFrameForwarding(bool),
    /// Fetch the catalog of recordings stored by the device.
    RequestOfflineCatalog,
    /// Download one catalog entry from device memory.
    DownloadOfflineLog(LogMetadata),
    /// Read the meter's settings; answered with [`SessionEvent::Settings`].
    RequestSettings,
    /// Change settings; answered with [`SessionEvent::Settings`] as the
    /// meter stored them.
    WriteSettings(Vec<crate::settings::SettingChange>),
    /// Stop streaming and disconnect.
    Disconnect,
    /// An idle-loop barrier used after Disconnect. Never acknowledges an open session.
    #[doc(hidden)]
    AwaitIdle(oneshot::Sender<()>),
}

/// The session task has stopped, so the command was not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the KM003C session task has stopped")]
pub struct SessionClosed;

/// The meter is reserved by [`Session::reserve_usb`] already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReserveError {
    #[error("the KM003C session task has stopped")]
    Closed,
    #[error("the meter is reserved for another operation already")]
    Reserved,
}

impl From<SessionClosed> for ReserveError {
    fn from(_: SessionClosed) -> Self {
        Self::Closed
    }
}

/// Keeps a session from connecting while something else, such as a firmware
/// update, uses the meter; see [`Session::reserve_usb`]. Dropping it lets
/// the session connect again.
#[derive(Debug)]
pub struct UsbReservation {
    reserved: Arc<AtomicBool>,
}

impl Drop for UsbReservation {
    fn drop(&mut self) {
        self.reserved.store(false, Ordering::Release);
    }
}

/// Handle for sending commands to a session task.
#[derive(Debug, Clone)]
pub struct Session {
    commands: mpsc::UnboundedSender<SessionCommand>,
    /// Set while a [`UsbReservation`] exists; the task refuses to connect.
    reserved: Arc<AtomicBool>,
}

impl Session {
    /// Spawn on Tokio on desktop, or on the browser local executor on wasm32.
    ///
    /// # Panics
    ///
    /// On desktop, panics when called outside a Tokio runtime.
    pub fn spawn() -> (Self, mpsc::UnboundedReceiver<SessionEvent>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let reserved = Arc::new(AtomicBool::new(false));
        crate::runtime::spawn(worker::run(event_tx, command_rx, reserved.clone()));
        (
            Self {
                commands: command_tx,
                reserved,
            },
            event_rx,
        )
    }

    /// A session that plays `capture` back as if its meter were connected,
    /// with the capture's timing, for trying a front end without a KM003C.
    /// It connects at once and answers commands as a session does: what a
    /// replay cannot do, such as settings or the meter's own recordings,
    /// fails as with a disconnected meter.
    #[cfg(feature = "capture")]
    pub fn replay(
        capture: crate::capture::Capture,
        options: ReplayOptions,
    ) -> (Self, mpsc::UnboundedReceiver<SessionEvent>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        crate::runtime::spawn(replay::run(Arc::new(capture), options, event_tx, command_rx));
        (
            Self {
                commands: command_tx,
                reserved: Arc::default(),
            },
            event_rx,
        )
    }

    /// A handle with no task behind it; commands go to the returned receiver.
    ///
    /// Use it to drive a front end in tests without a device.
    pub fn detached() -> (Self, mpsc::UnboundedReceiver<SessionCommand>) {
        let (commands, receiver) = mpsc::unbounded_channel();
        (
            Self {
                commands,
                reserved: Arc::default(),
            },
            receiver,
        )
    }

    fn send(&self, command: SessionCommand) -> Result<(), SessionClosed> {
        self.commands.send(command).map_err(|_| SessionClosed)
    }

    /// Find the device, connect and start streaming. Discovery waits for the
    /// device to be plugged in.
    pub fn connect(&self, rate: SampleRate, usb_reset: bool) -> Result<(), SessionClosed> {
        self.send(SessionCommand::Connect { rate, usb_reset })
    }

    /// Reconnect to a specific device without selecting a different attached meter.
    pub fn connect_selected(
        &self,
        rate: SampleRate,
        usb_reset: bool,
        selector: DeviceSelector,
    ) -> Result<(), SessionClosed> {
        self.send(SessionCommand::ConnectSelected {
            rate,
            usb_reset,
            selector,
        })
    }

    /// Connect to an already opened device and start streaming.
    pub fn connect_device(&self, device: nusb::Device, rate: SampleRate) -> Result<(), SessionClosed> {
        self.send(SessionCommand::ConnectDevice { device, rate })
    }

    /// Read the meter's settings, between polls without pausing the stream.
    pub fn request_settings(&self) -> Result<(), SessionClosed> {
        self.send(SessionCommand::RequestSettings)
    }

    /// Change settings of the meter, between polls without pausing the stream.
    pub fn write_settings(&self, changes: Vec<crate::settings::SettingChange>) -> Result<(), SessionClosed> {
        self.send(SessionCommand::WriteSettings(changes))
    }

    pub fn set_sample_rate(&self, rate: SampleRate) -> Result<(), SessionClosed> {
        self.send(SessionCommand::SetSampleRate(rate))
    }

    pub fn set_streaming(&self, enabled: bool) -> Result<(), SessionClosed> {
        self.send(SessionCommand::SetStreaming(enabled))
    }

    pub fn set_pd_trace_enabled(&self, enabled: bool) -> Result<(), SessionClosed> {
        self.send(SessionCommand::SetPdTraceEnabled(enabled))
    }

    /// Send every response as [`SessionEvent::Frame`] too, to record a
    /// capture. A new connection starts with forwarding off.
    pub fn set_frame_forwarding(&self, enabled: bool) -> Result<(), SessionClosed> {
        self.send(SessionCommand::SetFrameForwarding(enabled))
    }

    pub fn request_offline_catalog(&self) -> Result<(), SessionClosed> {
        self.send(SessionCommand::RequestOfflineCatalog)
    }

    pub fn download_offline_log(&self, metadata: LogMetadata) -> Result<(), SessionClosed> {
        self.send(SessionCommand::DownloadOfflineLog(metadata))
    }

    pub fn disconnect(&self) -> Result<(), SessionClosed> {
        self.send(SessionCommand::Disconnect)
    }

    /// Disconnect and wait until discovery/streaming has returned and released USB.
    ///
    /// Frontends must stop sending connection commands until maintenance completes.
    /// A competing connection fails the barrier rather than granting USB ownership.
    pub async fn disconnect_and_wait(&self) -> Result<(), SessionClosed> {
        let (tx, rx) = oneshot::channel();
        self.disconnect()?;
        self.send(SessionCommand::AwaitIdle(tx))?;
        rx.await.map_err(|_| SessionClosed)
    }

    /// Disconnect, wait until USB is released, and keep the session from
    /// connecting until the returned reservation drops. Connection commands
    /// sent meanwhile fail with [`SessionEvent::ConnectionFailed`] and no
    /// retry, so a pending reconnection cannot take the meter during a
    /// firmware update.
    pub async fn reserve_usb(&self) -> Result<UsbReservation, ReserveError> {
        if self.reserved.swap(true, Ordering::AcqRel) {
            return Err(ReserveError::Reserved);
        }
        let reservation = UsbReservation {
            reserved: self.reserved.clone(),
        };
        self.disconnect_and_wait().await?;
        Ok(reservation)
    }

    /// Whether a [`UsbReservation`] keeps the session from connecting.
    pub fn is_reserved(&self) -> bool {
        self.reserved.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::worker::*;
    use super::*;

    #[tokio::test]
    async fn maintenance_waits_for_the_idle_acknowledgement() {
        let (session, mut commands) = Session::detached();
        let release = tokio::spawn(async move { session.disconnect_and_wait().await });
        assert!(matches!(commands.recv().await, Some(SessionCommand::Disconnect)));
        let Some(SessionCommand::AwaitIdle(reply)) = commands.recv().await else {
            panic!("missing idle barrier")
        };
        assert!(!release.is_finished(), "disconnect alone must not grant USB ownership");
        reply.send(()).unwrap();
        assert_eq!(release.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn lost_idle_barrier_fails_maintenance_closed() {
        let (session, mut commands) = Session::detached();
        let release = tokio::spawn(async move { session.disconnect_and_wait().await });
        assert!(matches!(commands.recv().await, Some(SessionCommand::Disconnect)));
        drop(commands.recv().await);
        assert_eq!(release.await.unwrap(), Err(SessionClosed));
    }

    #[tokio::test]
    async fn idle_worker_releases_without_discovering_hardware() {
        let (session, mut events) = Session::spawn();
        session.disconnect_and_wait().await.unwrap();
        assert!(matches!(
            events.try_recv(),
            Ok(SessionEvent::Disconnected {
                retry_when_present: false
            })
        ));
    }

    #[test]
    fn firmware_trace_is_only_requested_when_enabled() {
        let disabled = acquisition_attribute_mask(true, false);
        assert!(disabled.contains(Attribute::AdcQueue));
        assert!(disabled.contains(Attribute::PdPacket));
        assert!(!disabled.contains(Attribute::PdTrace));

        let enabled = acquisition_attribute_mask(true, true);
        assert!(enabled.contains(Attribute::AdcQueue));
        assert!(enabled.contains(Attribute::PdPacket));
        assert!(enabled.contains(Attribute::PdTrace));
        let stopped = acquisition_attribute_mask(false, false);
        assert!(!stopped.contains(Attribute::AdcQueue));
        assert!(stopped.contains(Attribute::PdPacket));
    }

    #[test]
    fn selected_reconnect_keeps_the_meter_identity() {
        let (session, mut commands) = Session::detached();
        let selector = DeviceSelector::SerialNumber("meter-2".into());
        session
            .connect_selected(SampleRate::Sps1000, false, selector.clone())
            .unwrap();
        match commands.try_recv().unwrap() {
            SessionCommand::ConnectSelected {
                rate,
                usb_reset,
                selector: received,
            } => {
                assert_eq!(rate, SampleRate::Sps1000);
                assert!(!usb_reset);
                assert_eq!(received, selector);
            }
            command => panic!("wrong command: {command:?}"),
        }
    }

    #[tokio::test]
    async fn disconnect_while_idle_does_not_start_discovery() {
        let (tx, mut events) = mpsc::unbounded_channel();
        let (session, commands) = Session::detached();
        session.disconnect().unwrap();
        drop(session);
        run(tx, commands, Arc::default()).await;
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::Disconnected {
                retry_when_present: false
            })
        ));
        assert!(events.recv().await.is_none());
    }

    #[tokio::test]
    async fn a_reserved_session_refuses_to_connect_until_released() {
        let (session, mut events) = Session::spawn();
        let reservation = session.reserve_usb().await.unwrap();
        assert!(session.is_reserved());
        assert_eq!(session.reserve_usb().await.unwrap_err(), ReserveError::Reserved);
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::Disconnected {
                retry_when_present: false
            })
        ));
        session.connect(SampleRate::Sps1000, false).unwrap();
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::ConnectionFailed {
                retry_when_present: false,
                ..
            })
        ));
        drop(reservation);
        assert!(!session.is_reserved());
        drop(session.reserve_usb().await.unwrap());
    }

    #[test]
    fn detached_session_forwards_commands() {
        let (session, mut commands) = Session::detached();
        session.set_sample_rate(SampleRate::Sps1000).unwrap();

        assert!(matches!(
            commands.try_recv(),
            Ok(SessionCommand::SetSampleRate(SampleRate::Sps1000))
        ));
        session.set_streaming(false).unwrap();
        session.set_streaming(true).unwrap();
        assert!(matches!(commands.try_recv(), Ok(SessionCommand::SetStreaming(false))));
        assert!(matches!(commands.try_recv(), Ok(SessionCommand::SetStreaming(true))));
        drop(commands);
        assert_eq!(session.disconnect(), Err(SessionClosed));
    }
}
