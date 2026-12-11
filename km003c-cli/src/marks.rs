//! Markers while recording: SIGUSR1 adds one, and so does each line read
//! from stdin, which `record` reads when it is not a terminal (a pipe or a
//! FIFO a script writes to) or with `--stdin-marks`.
//!
//! The handlers are installed before connecting: SIGUSR1 would otherwise
//! end the process. Stdin is read on a thread of its own, which a blocked
//! read cannot keep from exiting.

use std::io::BufRead;

use km003c_lib::{Marker, MarkerKind};
use tokio::sync::mpsc;

pub struct Marks {
    receiver: mpsc::UnboundedReceiver<Marker>,
    /// Whether every source has ended.
    closed: bool,
}

impl Marks {
    /// Listen for SIGUSR1, and with `stdin` read markers from it.
    pub fn install(stdin: bool) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        #[cfg(unix)]
        if let Ok(mut signal) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()) {
            let sender = sender.clone();
            tokio::spawn(async move {
                while signal.recv().await.is_some() {
                    if sender.send(Marker::now(MarkerKind::Note, "SIGUSR1")).is_err() {
                        break;
                    }
                }
            });
        }
        if stdin {
            let sender = sender.clone();
            let spawned = std::thread::Builder::new()
                .name("stdin-marks".into())
                .spawn(move || read_marks(std::io::stdin().lock(), &sender));
            if let Err(error) = spawned {
                eprintln!("Cannot read markers from stdin: {error}");
            }
        }
        drop(sender);
        Self {
            receiver,
            closed: false,
        }
    }

    /// The next marker; never returns once every source has ended.
    pub async fn next(&mut self) -> Marker {
        if !self.closed {
            match self.receiver.recv().await {
                Some(marker) => return marker,
                None => self.closed = true,
            }
        }
        std::future::pending().await
    }
}

/// Send a note for each non-empty line of `input` until it ends.
fn read_marks(input: impl BufRead, sender: &mpsc::UnboundedSender<Marker>) {
    for line in input.lines() {
        let Ok(line) = line else { break };
        let text = line.trim();
        if !text.is_empty() && sender.send(Marker::now(MarkerKind::Note, text)).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_line_is_a_note() {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        read_marks(&b"phone plugged in\r\n\n  \ncharger swapped\n"[..], &sender);
        let texts: Vec<_> = std::iter::from_fn(|| receiver.try_recv().ok())
            .map(|marker| (marker.kind, marker.text))
            .collect();
        assert_eq!(
            texts,
            [
                (MarkerKind::Note, "phone plugged in".to_owned()),
                (MarkerKind::Note, "charger swapped".to_owned())
            ]
        );
    }
}
