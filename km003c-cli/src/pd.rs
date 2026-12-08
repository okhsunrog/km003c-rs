//! `km003c debug trace`: read the firmware's PD trace queues a few times.
//! `watch --trace` streams them along with everything else.

use std::time::Duration;

use clap::Args;
use km003c_lib::KM003C;

use crate::Result;

#[derive(Debug, Args)]
pub struct TraceArgs {
    /// Number of trace requests.
    #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub polls: u64,
    /// Delay between requests in milliseconds.
    #[arg(short, long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval_ms: u64,
}

pub async fn trace(device: &mut KM003C, args: TraceArgs) -> Result {
    for poll in 0..args.polls {
        let trace = device.request_pd_trace().await?;
        println!(
            "poll {}: {} state events, {} protocol events",
            poll + 1,
            trace.state_events.len(),
            trace.protocol_events.len()
        );
        for entry in trace.entries() {
            println!("  {}", entry.summary());
        }

        if poll + 1 < args.polls {
            tokio::time::sleep(Duration::from_millis(args.interval_ms)).await;
        }
    }

    Ok(())
}
