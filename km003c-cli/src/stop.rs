//! Stopping streaming commands: Ctrl+C, and on Unix SIGTERM and SIGHUP. The
//! first asks the stream to stop, which it does between polls, after
//! telling the meter and finishing the capture; a second quits at once.
//!
//! Installed before connecting, so a signal while the meter initializes or
//! the streams start is not lost: the command stops as soon as they run,
//! instead of leaving them running on the meter.
//!
//! SIGHUP is caught only where the process can tell that it was not told to
//! ignore it, as `nohup` does: on Linux, from `/proc/self/status`.

use tokio::sync::watch;

#[derive(Clone)]
pub struct Stop(watch::Receiver<bool>);

impl Stop {
    pub fn install() -> Self {
        let (sender, receiver) = watch::channel(false);
        // The handlers are in place before this returns.
        let mut signals = Signals::new();
        tokio::spawn(async move {
            while let Some(name) = signals.next().await {
                if sender.send_replace(true) {
                    crate::prompt::close();
                    eprintln!("\nStopped without telling the meter; it streams until the next connection.");
                    std::process::exit(130);
                }
                // The terminal shows ^C where the cursor is, but not on the line
                // marks are typed on.
                let own = if crate::prompt::is_open() { "" } else { "\n" };
                crate::prompt::note(format_args!(
                    "{own}Stopping on {name}… (another Ctrl+C or signal quits at once)"
                ));
            }
        });
        Self(receiver)
    }

    pub fn requested(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns once a stop was asked for.
    pub async fn wait(&mut self) {
        let _ = self.0.wait_for(|stop| *stop).await;
    }
}

/// The signals that stop a stream.
struct Signals {
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                interrupt: signal(SignalKind::interrupt()).ok(),
                terminate: signal(SignalKind::terminate()).ok(),
                hangup: (!ignored(SIGHUP).unwrap_or(true))
                    .then(|| signal(SignalKind::hangup()).ok())
                    .flatten(),
            }
        }
        #[cfg(not(unix))]
        Self {}
    }

    /// The name of the next signal; `None` once none can come.
    async fn next(&mut self) -> Option<&'static str> {
        #[cfg(unix)]
        {
            async fn recv(signal: Option<&mut tokio::signal::unix::Signal>) -> Option<()> {
                match signal {
                    Some(signal) => signal.recv().await,
                    None => std::future::pending().await,
                }
            }
            tokio::select! {
                Some(()) = recv(self.interrupt.as_mut()) => Some("Ctrl+C"),
                Some(()) = recv(self.terminate.as_mut()) => Some("SIGTERM"),
                Some(()) = recv(self.hangup.as_mut()) => Some("SIGHUP"),
                else => None,
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await.ok().map(|()| "Ctrl+C")
    }
}

#[cfg(unix)]
const SIGHUP: u32 = 1;

/// Whether the process inherited `signal` as ignored, when that can be
/// told; `nohup` starts a command with SIGHUP ignored.
#[cfg(unix)]
fn ignored(signal: u32) -> Option<bool> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    ignored_in(&status, signal)
}

/// Whether the `SigIgn` mask of a `/proc/PID/status` text has `signal`.
#[cfg(unix)]
fn ignored_in(status: &str, signal: u32) -> Option<bool> {
    let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"))?;
    let mask = u64::from_str_radix(mask.trim(), 16).ok()?;
    Some(mask & (1 << (signal - 1)) != 0)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_ignored_mask_tells_nohup() {
        let status = "Name:\tkm003c\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000001001\nSigCgt:\t0\n";
        assert_eq!(ignored_in(status, SIGHUP), Some(true));
        assert_eq!(ignored_in(status, 15), Some(false));
        assert_eq!(ignored_in(status, 13), Some(true));
        assert_eq!(ignored_in("Name:\tkm003c\n", SIGHUP), None);
    }
}
