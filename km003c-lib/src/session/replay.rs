//! A session that plays a capture back as if its meter were connected: for
//! trying the apps, demos and tests without a KM003C.
//!
//! The capture keeps what the meter sent: AdcQueue samples, PdPacket and
//! trace payloads. The replay builds PutData responses of them again, about
//! as the meter answers a poll every [`POLL_MS`] of its clock, decodes them
//! the way a stream does and sends the same events, [`SessionEvent::Frame`]
//! included, so a front end records and shows a replay as it would the
//! meter. It keeps the capture's timing, scaled by
//! [`ReplayOptions::speed`]; looped, it plays as the meter connecting again.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::{debug, info};

use super::worker::report;
use super::{SessionCommand, SessionEvent};
use crate::DeviceState;
use crate::adcqueue::{AdcQueueRawData, AdcQueueSampleRaw, SampleRate};
use crate::auth::{DeviceInfo, HARDWARE_ID_SIZE, HardwareId};
use crate::capture::Capture;
use crate::packet::{Attribute, AttributeSet, DataHeader, LogicalPacket, PacketType, RawPacket};
use crate::runtime::Instant;
use crate::stream::decode_frame;

/// Meter time each built response covers, as a 25 Hz poll of a stream.
pub const POLL_MS: u64 = 40;

/// How a capture plays.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReplayOptions {
    /// Times faster than recorded; 1 is as recorded.
    pub speed: f64,
    /// Start over at the end, as the meter connecting again; otherwise the
    /// session disconnects.
    pub looped: bool,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            speed: 1.0,
            looped: true,
        }
    }
}

/// One built response: what the meter sent within a poll.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Poll {
    /// The capture's time of the poll, in milliseconds.
    pub(crate) time_ms: u64,
    pub(crate) rate: SampleRate,
    pub(crate) samples: Vec<AdcQueueSampleRaw>,
    pub(crate) pd: Option<Bytes>,
    pub(crate) trace: Option<Bytes>,
}

impl Poll {
    fn new(time_ms: u64, rate: SampleRate) -> Self {
        Self {
            time_ms,
            rate,
            samples: Vec::new(),
            pd: None,
            trace: None,
        }
    }

    /// The attributes the response holds.
    pub(crate) fn mask(&self) -> AttributeSet {
        let mut mask = AttributeSet::empty();
        if !self.samples.is_empty() {
            mask = mask.with(Attribute::AdcQueue);
        }
        if self.pd.is_some() {
            mask = mask.with(Attribute::PdPacket);
        }
        if self.trace.is_some() {
            mask = mask.with(Attribute::PdTrace);
        }
        mask
    }

    /// The response as the meter would send it.
    pub(crate) fn frame(&self, id: u8) -> Bytes {
        // AdcQueue counts its samples in `chunk`, with `size` the bytes of
        // one; the others take `size` as their length.
        let mut payloads: Vec<(Attribute, u8, u16, Bytes)> = Vec::new();
        if !self.samples.is_empty() {
            let raw = AdcQueueRawData {
                samples: self.samples.clone(),
            };
            let count = u8::try_from(self.samples.len()).unwrap_or(u8::MAX);
            payloads.push((Attribute::AdcQueue, count, 20, Bytes::from(raw.to_bytes())));
        }
        for (attribute, payload) in [(Attribute::PdPacket, &self.pd), (Attribute::PdTrace, &self.trace)] {
            if let Some(payload) = payload {
                let size = u16::try_from(payload.len()).unwrap_or(u16::MAX);
                payloads.push((attribute, 0, size, payload.clone()));
            }
        }
        let count = payloads.len();
        let logical_packets = payloads
            .into_iter()
            .enumerate()
            .map(|(index, (attribute, chunk, size, payload))| LogicalPacket {
                attribute,
                next: index + 1 < count,
                chunk,
                size,
                payload,
            })
            .collect();
        RawPacket::Data {
            header: DataHeader::new()
                .with_packet_type(PacketType::PutData.into())
                .with_id(id),
            logical_packets,
        }
        .into()
    }
}

/// The capture's samples on its own time axis: the meter's clock, extended
/// past the 32-bit wrap and continued across restarts as the capture's
/// payload times are.
fn sample_times(capture: &Capture) -> Vec<(u64, SampleRate, AdcQueueSampleRaw)> {
    let mut timed = Vec::with_capacity(capture.adc_sample_count());
    let mut restarts = capture.clock_restarts.iter().peekable();
    let (mut offset, mut wraps, mut previous) = (0_u64, 0_u64, None::<u32>);
    for block in &capture.adc_blocks {
        for &sample in &block.samples {
            if restarts.peek().is_some_and(|restart| restart.samples == timed.len()) {
                offset = restarts.next().map_or(offset, |restart| restart.offset_ms);
                (wraps, previous) = (0, None);
            }
            let raw = sample.timestamp.as_millis();
            if previous.is_some_and(|previous| raw < previous && previous - raw > u32::MAX / 2) {
                wraps += 1;
            }
            previous = Some(raw);
            timed.push((offset + (wraps << 32) + u64::from(raw), block.rate, sample));
        }
    }
    timed
}

/// The capture as responses to polls, in time order: the samples of each
/// [`POLL_MS`] window, and a response of its own for each PD or trace
/// payload beyond the first in a window.
pub(crate) fn polls(capture: &Capture) -> Vec<Poll> {
    let samples = sample_times(capture);
    let rate = samples.first().map_or(SampleRate::Sps50, |&(_, rate, _)| rate);
    let window = |time_ms: u64| time_ms / POLL_MS;
    let mut polls: Vec<Poll> = Vec::new();
    for (time_ms, rate, sample) in samples {
        match polls.last_mut() {
            Some(poll) if window(poll.time_ms) == window(time_ms) && poll.rate == rate => {
                poll.samples.push(sample);
                poll.time_ms = time_ms;
            }
            _ => {
                let mut poll = Poll::new(time_ms, rate);
                poll.samples.push(sample);
                polls.push(poll);
            }
        }
    }
    // Payloads go to the poll that covers their time, or to one of their
    // own, never before the payload of their kind that came before them.
    let mut place = |time_ms: u64, payload: &Bytes, trace: bool, after: &mut Option<usize>| {
        let earliest = after.map_or(0, |index| index + 1);
        let at = polls
            .partition_point(|poll| window(poll.time_ms) < window(time_ms))
            .max(earliest);
        if let Some(poll) = polls.get_mut(at).filter(|poll| window(poll.time_ms) == window(time_ms))
            && slot(poll, trace).is_none()
        {
            *slot(poll, trace) = Some(payload.clone());
            *after = Some(at);
            return;
        }
        let rate = polls.get(at.saturating_sub(1)).map_or(rate, |poll| poll.rate);
        let mut poll = Poll::new(time_ms, rate);
        *slot(&mut poll, trace) = Some(payload.clone());
        let at = polls.partition_point(|other| other.time_ms <= time_ms).max(earliest);
        polls.insert(at, poll);
        *after = Some(at);
    };
    let mut after = None;
    for payload in &capture.pd_packets {
        place(payload.time_ms, &payload.payload, false, &mut after);
    }
    let mut after = None;
    for payload in &capture.pd_traces {
        place(payload.time_ms, &payload.payload, true, &mut after);
    }
    polls
}

/// Where a poll holds a PD or a trace payload.
fn slot(poll: &mut Poll, trace: bool) -> &mut Option<Bytes> {
    if trace { &mut poll.trace } else { &mut poll.pd }
}

/// The meter a capture came from, as a connection would describe it.
fn device_state(capture: &Capture) -> DeviceState {
    let metadata = &capture.metadata;
    DeviceState {
        info: DeviceInfo {
            model: metadata.model.clone(),
            hw_version: metadata.hardware.clone(),
            fw_version: metadata.firmware.clone(),
            serial_id: metadata.serial.clone().unwrap_or_else(|| "replay".to_string()),
            uuid: metadata.uuid.clone().unwrap_or_default(),
            ..DeviceInfo::default()
        },
        hardware_id: HardwareId::from_bytes([0; HARDWARE_ID_SIZE]),
        auth_level: 1,
        adcqueue_enabled: true,
    }
}

/// How often commands are looked at while waiting for the next poll.
const COMMAND_CHECK: Duration = Duration::from_millis(50);

pub(super) async fn run(
    capture: Arc<Capture>,
    options: ReplayOptions,
    tx: mpsc::UnboundedSender<SessionEvent>,
    mut commands: mpsc::UnboundedReceiver<SessionCommand>,
) {
    let polls = polls(&capture);
    info!(
        "Replaying a capture of {} responses at {}× speed",
        polls.len(),
        options.speed
    );
    // A replay starts as if a front end had asked to connect.
    let mut connect = true;
    loop {
        if connect {
            if !play(&capture, &polls, options, &tx, &mut commands).await {
                return;
            }
            connect = false;
            continue;
        }
        let Some(command) = commands.recv().await else { return };
        match command {
            SessionCommand::Connect { .. }
            | SessionCommand::ConnectSelected { .. }
            | SessionCommand::ConnectDevice { .. } => connect = true,
            SessionCommand::AwaitIdle(reply) => {
                let _ = reply.send(());
            }
            command => answer_unsupported(command, &tx),
        }
    }
}

/// Answer what a replay cannot do, as a disconnected meter would.
fn answer_unsupported(command: SessionCommand, tx: &mpsc::UnboundedSender<SessionEvent>) {
    match command {
        SessionCommand::RequestOfflineCatalog => {
            let _ = tx.send(SessionEvent::OfflineCatalog(Vec::new()));
        }
        SessionCommand::DownloadOfflineLog(_) => {
            let _ = tx.send(SessionEvent::OfflineOperationFailed(
                "a replay has no recordings stored on a meter".to_string(),
            ));
        }
        SessionCommand::RequestSettings | SessionCommand::WriteSettings(_) => {
            let _ = tx.send(SessionEvent::SettingsFailed(
                "a replay has no meter settings".to_string(),
            ));
        }
        command => debug!("Replay ignores {command:?}"),
    }
}

/// Play the capture until it ends or the front end disconnects; `false`
/// when the front end has gone.
async fn play(
    capture: &Capture,
    polls: &[Poll],
    options: ReplayOptions,
    tx: &mpsc::UnboundedSender<SessionEvent>,
    commands: &mut mpsc::UnboundedReceiver<SessionCommand>,
) -> bool {
    let speed = if options.speed.is_finite() && options.speed > 0.0 {
        options.speed
    } else {
        1.0
    };
    let state = Arc::new(device_state(capture));
    loop {
        if tx.send(SessionEvent::Connected(state.clone())).is_err() {
            return false;
        }
        let mut rate = polls.first().map_or(SampleRate::Sps50, |poll| poll.rate);
        let _ = tx.send(SessionEvent::StreamingStarted(rate));
        let (mut forward, mut trace, mut acquiring) = (false, false, true);
        let first_ms = polls.first().map_or(0, |poll| poll.time_ms);
        let mut started = Instant::now();
        let mut paused_at = None;
        let mut id = 0_u8;
        let mut next = 0;
        while next < polls.len() {
            while let Ok(command) = commands.try_recv() {
                match command {
                    SessionCommand::Disconnect => {
                        let _ = tx.send(SessionEvent::Disconnected {
                            retry_when_present: false,
                        });
                        return true;
                    }
                    SessionCommand::SetFrameForwarding(enabled) => forward = enabled,
                    SessionCommand::SetPdTraceEnabled(enabled) => trace = enabled,
                    SessionCommand::SetStreaming(enabled) if enabled != acquiring => {
                        acquiring = enabled;
                        // Paused, the capture waits rather than running on.
                        if enabled {
                            if let Some(paused) = paused_at.take() {
                                started += Instant::now().duration_since(paused);
                            }
                            let _ = tx.send(SessionEvent::StreamingStarted(rate));
                        } else {
                            paused_at = Some(Instant::now());
                            let _ = tx.send(SessionEvent::StreamingStopped);
                        }
                    }
                    // The capture's rate is the rate.
                    SessionCommand::SetSampleRate(_) => {
                        let _ = tx.send(SessionEvent::StreamingStarted(rate));
                    }
                    SessionCommand::AwaitIdle(_) => {}
                    command => answer_unsupported(command, tx),
                }
            }
            if paused_at.is_some() {
                crate::runtime::sleep(COMMAND_CHECK).await;
                continue;
            }
            let poll = &polls[next];
            let due = Duration::from_secs_f64(poll.time_ms.saturating_sub(first_ms) as f64 / 1000.0 / speed);
            let elapsed = started.elapsed();
            if elapsed < due {
                crate::runtime::sleep((due - elapsed).min(COMMAND_CHECK)).await;
                continue;
            }
            next += 1;
            if poll.rate != rate {
                rate = poll.rate;
                let _ = tx.send(SessionEvent::StreamingStopped);
                let _ = tx.send(SessionEvent::StreamingStarted(rate));
            }
            let mut poll = poll.clone();
            if !trace {
                poll.trace = None;
            }
            let mask = poll.mask();
            if mask.is_empty() {
                continue;
            }
            id = id.wrapping_add(1);
            let frame = poll.frame(id);
            if forward {
                let _ = tx.send(SessionEvent::Frame {
                    frame: frame.clone(),
                    rate,
                });
            }
            match decode_frame(frame, mask, capture.parse_context().with_graph_rate(rate)) {
                Ok(packet) => {
                    if report(packet, true, tx).is_none() {
                        return false;
                    }
                }
                Err(error) => debug!("A replayed response did not decode: {error}"),
            }
        }
        let _ = tx.send(SessionEvent::Disconnected {
            retry_when_present: false,
        });
        if !options.looped {
            return true;
        }
        info!("The replay starts over");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture() -> Capture {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../km003c-share/tests/fixtures/phone-live.km003c"
        ))
        .unwrap();
        Capture::read(&bytes).unwrap()
    }

    #[test]
    fn polls_hold_everything_the_capture_did() {
        let capture = capture();
        let polls = polls(&capture);
        // Samples in time order; PD packets keep the order they came in,
        // which their status blocks' times do not always follow.
        let sample_times: Vec<_> = polls
            .iter()
            .filter(|poll| !poll.samples.is_empty())
            .map(|poll| poll.time_ms)
            .collect();
        assert!(sample_times.is_sorted());
        let samples: usize = polls.iter().map(|poll| poll.samples.len()).sum();
        assert_eq!(samples, capture.adc_sample_count());
        assert_eq!(
            polls.iter().filter(|poll| poll.pd.is_some()).count(),
            capture.pd_packets.len()
        );
        // About a poll's worth of samples each, as a 25 Hz stream gets.
        assert!(polls.iter().all(|poll| poll.samples.len() <= 64));
    }

    #[test]
    fn a_capture_of_the_replayed_responses_is_the_capture_again() {
        let capture = capture();
        let mut writer =
            crate::capture::CaptureWriter::new(std::io::Cursor::new(Vec::new()), &capture.metadata, false).unwrap();
        for (index, poll) in polls(&capture).iter().enumerate() {
            writer.record(&poll.frame(index as u8), poll.rate).unwrap();
        }
        let again = Capture::read(&writer.finish().unwrap().into_inner()).unwrap();
        assert_eq!(again.adc_blocks, capture.adc_blocks);
        assert_eq!(
            again.pd_packets.iter().map(|p| &p.payload).collect::<Vec<_>>(),
            capture.pd_packets.iter().map(|p| &p.payload).collect::<Vec<_>>()
        );
        assert!(again.raw_responses.is_empty(), "every response parsed");
    }

    #[tokio::test]
    async fn a_replay_connects_streams_and_ends() {
        let (session, mut events) = super::super::Session::replay(
            capture(),
            ReplayOptions {
                speed: 1000.0,
                looped: false,
            },
        );
        session.set_frame_forwarding(true).unwrap();
        let (mut connected, mut samples, mut pd, mut frames) = (false, 0, 0, 0);
        while let Some(event) = events.recv().await {
            match event {
                SessionEvent::Connected(state) => {
                    assert_eq!(state.model(), "KM003C");
                    connected = true;
                }
                SessionEvent::Samples(batch) => samples += batch.len(),
                SessionEvent::PdEvents(batch) => pd += batch.len(),
                SessionEvent::Frame { .. } => frames += 1,
                SessionEvent::Disconnected { .. } => break,
                _ => {}
            }
        }
        assert!(connected);
        assert_eq!(samples, capture().adc_sample_count());
        assert!(pd > 100, "{pd} PD events");
        assert!(frames > 0);
        // Settings are answered, not left waiting.
        session.request_settings().unwrap();
        assert!(matches!(events.recv().await, Some(SessionEvent::SettingsFailed(_))));
    }
}
