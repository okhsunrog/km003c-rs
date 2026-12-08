//! Streaming from a meter the caller holds, one poll at a time: what
//! `km003c watch` and `km003c record` run, with the policies of the
//! [`Session`](crate::Session) task: how often to poll, how many failed
//! requests in a row end the stream, and restarting AdcQueue when its
//! samples stop.
//!
//! ```no_run
//! # async fn example(device: &mut km003c_lib::KM003C) -> Result<(), km003c_lib::error::KMError> {
//! use km003c_lib::SampleRate;
//! use km003c_lib::stream::{LiveStream, StreamPlan};
//!
//! let plan = StreamPlan { adc: Some(SampleRate::Sps50), pd: true, trace: false };
//! let mut stream = LiveStream::start(device, plan).await?;
//! for _ in 0..100 {
//!     stream.wait().await;
//!     match stream.poll().await {
//!         Ok(Some(frame)) => println!("{} bytes", frame.frame.len()),
//!         Ok(None) => {} // a failed request, already logged
//!         Err(error) => { let _ = stream.stop().await; return Err(error) }
//!     }
//! }
//! stream.stop().await
//! # }
//! ```

use std::time::Duration;

use bytes::Bytes;
use tracing::{info, warn};

use crate::error::KMError;
use crate::message::Packet;
use crate::packet::{Attribute, AttributeSet, RawPacket};
use crate::runtime::Instant;
use crate::session::is_device_disconnect;
use crate::{KM003C, ParseContext, SampleRate};

/// Failed requests in a row that end a stream.
pub const MAX_FAILURES: u32 = 10;

/// How long AdcQueue may go without samples before it is started again.
/// After a phone sleep, for one, the meter keeps answering without them.
pub const STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// What to stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamPlan {
    /// AdcQueue samples at this rate.
    pub adc: Option<SampleRate>,
    /// PD messages and connection events.
    pub pd: bool,
    /// The firmware's Type-C and protocol-engine trace.
    pub trace: bool,
}

impl StreamPlan {
    /// Whether there is nothing to stream.
    pub const fn is_empty(self) -> bool {
        self.adc.is_none() && !self.pd && !self.trace
    }

    /// The attributes each poll asks for.
    pub fn mask(self) -> AttributeSet {
        let mut mask = AttributeSet::empty();
        if self.adc.is_some() {
            mask = mask.with(Attribute::AdcQueue);
        }
        if self.pd {
            mask = mask.with(Attribute::PdPacket);
        }
        if self.trace {
            mask = mask.with(Attribute::PdTrace);
        }
        mask
    }

    /// How often to poll: often enough that the meter's 64-sample ring
    /// never overflows, and for PD alone as often as ChargerLAB's app.
    pub const fn poll_interval(self) -> Duration {
        Duration::from_millis(match self.adc {
            Some(rate) => poll_interval_ms(rate),
            None => 40,
        })
    }
}

/// The poll interval for AdcQueue at `rate`.
pub(crate) const fn poll_interval_ms(rate: SampleRate) -> u64 {
    match rate {
        SampleRate::Sps2 => 200,
        SampleRate::Sps10 => 50,
        SampleRate::Sps50 => 20,
        SampleRate::Sps1000 => 5,
    }
}

/// One response: the bytes as the meter sent them, for a capture, and
/// what they decode to.
#[derive(Debug)]
pub struct LiveFrame {
    pub frame: Bytes,
    /// The decoded response, or why it did not decode; a capture keeps the
    /// frame whole either way.
    pub packet: Result<Packet, KMError>,
}

/// Decode a response to a request for `mask`, checking that it answers it.
pub fn decode_frame(frame: Bytes, mask: AttributeSet, context: ParseContext) -> Result<Packet, KMError> {
    let raw = RawPacket::try_from(frame)?;
    raw.validate_correlation(mask)?;
    Packet::from_raw_with_context(raw, context)
}

/// A running stream. Call [`Self::stop`] when done, after an error too: a
/// dropped stream leaves the meter streaming until it is told otherwise.
pub struct LiveStream<'d> {
    device: &'d mut KM003C,
    plan: StreamPlan,
    failures: u32,
    last_samples: Instant,
    last_poll: Option<Instant>,
}

impl<'d> LiveStream<'d> {
    /// Start what `plan` asks for. Nothing is left running when it fails.
    pub async fn start(device: &'d mut KM003C, plan: StreamPlan) -> Result<Self, KMError> {
        if plan.is_empty() {
            return Err(KMError::Protocol("nothing to stream".into()));
        }
        if plan.adc.is_some() && !device.adcqueue_enabled() {
            return Err(KMError::AdcQueueNotEnabled);
        }
        if plan.pd {
            device.enable_pd_monitor().await?;
        }
        if let Some(rate) = plan.adc {
            // A stream an earlier program left running would refuse a new start.
            let _ = device.stop_graph_mode().await;
            info!("Starting AdcQueue at {rate:?}");
            if let Err(error) = device.start_graph_mode(rate).await {
                if plan.pd {
                    let _ = device.disable_pd_monitor().await;
                }
                return Err(error);
            }
        }
        Ok(Self {
            device,
            plan,
            failures: 0,
            last_samples: Instant::now(),
            last_poll: None,
        })
    }

    pub const fn plan(&self) -> StreamPlan {
        self.plan
    }

    pub fn device(&self) -> &KM003C {
        self.device
    }

    /// Wait until the next poll is due. It only sleeps, so it can be
    /// abandoned, for a Ctrl+C, without upsetting the meter.
    pub async fn wait(&self) {
        let Some(last) = self.last_poll else { return };
        let due = self.plan.poll_interval().saturating_sub(last.elapsed());
        if !due.is_zero() {
            crate::runtime::sleep(due).await;
        }
    }

    /// Ask for the next response. `Ok(None)` is a failed request, logged
    /// and counted; an error ends the stream: the meter went away, or
    /// [`MAX_FAILURES`] requests in a row failed. Let a poll finish rather
    /// than abandon it, or its response arrives as the next one's.
    pub async fn poll(&mut self) -> Result<Option<LiveFrame>, KMError> {
        self.last_poll = Some(Instant::now());
        let mask = self.plan.mask();
        let frame = match self.device.request_frame(mask).await {
            Ok(frame) => frame,
            Err(error) if is_device_disconnect(&error) => return Err(error),
            Err(error) => {
                self.count_failure(&error)?;
                return Ok(None);
            }
        };
        let packet = decode_frame(frame.clone(), mask, self.device.parse_context());
        match &packet {
            Ok(packet) => {
                self.failures = 0;
                self.check_stall(packet).await?;
            }
            Err(error) => self.count_failure(error)?,
        }
        Ok(Some(LiveFrame { frame, packet }))
    }

    fn count_failure(&mut self, error: &KMError) -> Result<(), KMError> {
        self.failures += 1;
        warn!("request failed: {error}");
        if self.failures >= MAX_FAILURES {
            return Err(KMError::Protocol(format!(
                "stopped after {} failed requests in a row; the last: {error}",
                self.failures
            )));
        }
        Ok(())
    }

    async fn check_stall(&mut self, packet: &Packet) -> Result<(), KMError> {
        let Some(rate) = self.plan.adc else { return Ok(()) };
        if packet.get_adc_queue().is_some_and(|queue| !queue.samples.is_empty()) {
            self.last_samples = Instant::now();
        } else if self.last_samples.elapsed() >= STALL_TIMEOUT {
            warn!(
                "no AdcQueue samples for {:.1} s; starting AdcQueue again",
                self.last_samples.elapsed().as_secs_f32()
            );
            self.device.stop_graph_mode().await?;
            self.device.start_graph_mode(rate).await?;
            self.last_samples = Instant::now();
        }
        Ok(())
    }

    /// Stop what [`Self::start`] started, trying each part even when one
    /// fails; the first error is returned.
    pub async fn stop(self) -> Result<(), KMError> {
        let graph = if self.plan.adc.is_some() {
            self.device.stop_graph_mode().await
        } else {
            Ok(())
        };
        let monitor = if self.plan.pd {
            self.device.disable_pd_monitor().await
        } else {
            Ok(())
        };
        graph.and(monitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plan_asks_for_what_it_streams() {
        let all = StreamPlan {
            adc: Some(SampleRate::Sps1000),
            pd: true,
            trace: true,
        };
        assert!(
            all.mask()
                .contains_all([Attribute::AdcQueue, Attribute::PdPacket, Attribute::PdTrace])
        );
        assert_eq!(all.poll_interval(), Duration::from_millis(5));

        let pd = StreamPlan {
            pd: true,
            ..StreamPlan::default()
        };
        assert!(!pd.mask().contains(Attribute::AdcQueue));
        assert_eq!(pd.poll_interval(), Duration::from_millis(40));
        assert!(StreamPlan::default().is_empty());
    }
}
