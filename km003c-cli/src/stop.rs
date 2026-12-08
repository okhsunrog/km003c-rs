//! Ctrl+C for streaming commands: the first asks the stream to stop, which
//! it does between polls, after telling the meter; a second quits at once.
//!
//! Installed before connecting, so a Ctrl+C while the meter initializes or
//! the streams start is not lost: the command stops as soon as they run,
//! instead of leaving them running on the meter.

use tokio::sync::watch;

#[derive(Clone)]
pub struct Stop(watch::Receiver<bool>);

impl Stop {
    pub fn install() -> Self {
        let (sender, receiver) = watch::channel(false);
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                if sender.send_replace(true) {
                    eprintln!("\nStopped without telling the meter; it streams until the next connection.");
                    std::process::exit(130);
                }
                eprintln!("\nStopping… (Ctrl+C again quits at once)");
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
