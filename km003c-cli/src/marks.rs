//! Markers while recording: SIGUSR1 adds one, and so does each line of
//! stdin, typed on a terminal or written to a pipe or a FIFO by a script.
//!
//! The handlers are installed before connecting: SIGUSR1 would otherwise
//! end the process. Stdin is read on a thread of its own, which a blocked
//! read cannot keep from exiting.

use std::io::{BufRead, IsTerminal};

use km003c_lib::{Marker, MarkerKind};
use tokio::sync::mpsc;

pub struct Marks {
    receiver: mpsc::UnboundedReceiver<Marker>,
    /// Whether every source has ended.
    closed: bool,
}

impl Marks {
    /// Listen for SIGUSR1 and read stdin.
    pub fn install() -> Self {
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
        let spawned = std::thread::Builder::new().name("stdin-marks".into()).spawn(move || {
            #[cfg(unix)]
            if std::io::stdin().is_terminal() {
                return read_marks(std::io::BufReader::new(terminal::Typed), &sender);
            }
            read_marks(std::io::stdin().lock(), &sender);
        });
        if let Err(error) = spawned {
            eprintln!("Cannot read markers from stdin: {error}");
        }
        Self {
            receiver,
            closed: false,
        }
    }

    /// Whether the user can type markers on a terminal.
    pub fn typed() -> bool {
        #[cfg(unix)]
        let ours = terminal::ours();
        #[cfg(not(unix))]
        let ours = true;
        std::io::stdin().is_terminal() && ours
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

/// Reading a terminal other jobs of the shell use too.
#[cfg(unix)]
mod terminal {
    use std::io::{Error, Read, Result};
    use std::time::Duration;

    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;
    use rustix::stdio::stdin;

    /// How often it looks whether the terminal is this command's again.
    const PAUSE: Duration = Duration::from_millis(500);

    /// Whether the command runs in the foreground, so that what is typed is
    /// for it.
    pub fn ours() -> bool {
        rustix::termios::tcgetpgrp(stdin()).is_ok_and(|group| group == rustix::process::getpgrp())
    }

    /// What is typed while the command has the terminal. The system stops a
    /// command that reads it from the background, as after `record … &` or
    /// Ctrl+Z and `bg`, and the recording with it, so this reads only what is
    /// there to read, and only in the foreground.
    pub struct Typed;

    impl Read for Typed {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
            let pause = Timespec::try_from(PAUSE).map_err(Error::other)?;
            loop {
                if !ours() {
                    std::thread::sleep(PAUSE);
                    continue;
                }
                match poll(&mut [PollFd::new(&stdin(), PollFlags::IN)], Some(&pause)) {
                    Ok(0) | Err(Errno::INTR) => continue,
                    Ok(_) if !ours() => continue,
                    Ok(_) => {}
                    Err(error) => return Err(error.into()),
                }
                match rustix::io::read(stdin(), &mut *buffer) {
                    Err(Errno::INTR) => {}
                    read => return Ok(read?),
                }
            }
        }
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
