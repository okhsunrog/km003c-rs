//! The line at the bottom of the terminal where marks are typed while a
//! recording runs, and what is printed above it.
//!
//! The terminal hands over a line only when Enter is pressed and shows what
//! is typed wherever the cursor is, in the middle of the output. So while the
//! line is open this module reads the keys itself, and everything printed
//! goes through [`Above`] or [`note`], which take the line away and put it
//! back below. Ctrl+C and Ctrl+Z stay the system's.
//!
//! There is no such line without a terminal to print on, in the background,
//! or on Windows, where the terminal's own editing has to do.

use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const LABEL: &str = "Mark: ";
const HINT: &str = "type a note, Enter marks the moment";

static LINE: Mutex<Option<Line>> = Mutex::new(None);

fn line() -> MutexGuard<'static, Option<Line>> {
    LINE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Show the line, or without one say that marks can be typed.
pub fn open() {
    #[cfg(unix)]
    if terminal::fit() {
        let mut open = line();
        if open.is_none()
            && let Ok(saved) = terminal::take_keys()
        {
            open.insert(Line::new(saved)).draw();
            tokio::spawn(step_aside_on_suspend());
            return;
        }
    }
    if crate::marks::Marks::typed() {
        note(format_args!("Type a note and press Enter to mark the moment."));
    }
}

/// Take the line away for good, and give the terminal back as it was.
pub fn close() {
    if let Some(mut line) = line().take() {
        line.erase();
        #[cfg(unix)]
        terminal::give_back(&line.saved);
    }
}

/// Closes the line when dropped, however the recording ends.
pub struct Closing;

impl Drop for Closing {
    fn drop(&mut self) {
        close();
    }
}

/// Say something on stderr, above the line. It cannot panic: `watch 2>&1 |
/// head` closes stderr too, and the stream must still stop on the meter.
pub fn note(text: std::fmt::Arguments<'_>) {
    let _ = Above(io::stderr()).write_all(format!("{text}\n").as_bytes());
}

/// Whether the line shows, so that what is typed leaves no trace of its own.
pub fn is_open() -> bool {
    line().is_some()
}

/// Prints above the line.
pub struct Above<W>(pub W);

impl<W: Write> Write for Above<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut line = line();
        let Some(line) = line.as_mut() else {
            return self.0.write(bytes);
        };
        line.erase();
        self.0.write_all(bytes)?;
        // Not into the middle of a line still being printed.
        if bytes.ends_with(b"\n") {
            self.0.flush()?;
            line.draw();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Take in what was typed; the notes ended with Enter, or `None` when the
/// line is not open and the terminal edits.
#[cfg(unix)]
pub fn typed(bytes: &[u8]) -> Option<Vec<String>> {
    let mut line = line();
    let line = line.as_mut()?;
    let notes = line.type_in(bytes);
    line.draw();
    Some(notes)
}

/// Put the line back after another program had the terminal, as a shell after
/// Ctrl+Z.
#[cfg(unix)]
pub fn refresh() {
    if let Some(line) = line().as_mut()
        && terminal::ours()
        && terminal::edits()
        && terminal::take_keys().is_ok()
    {
        line.draw();
    }
}

/// Give the terminal back before the shell takes it on Ctrl+Z: not every
/// shell puts it right itself.
#[cfg(unix)]
async fn step_aside_on_suspend() {
    use rustix::process::{Signal, getpgrp, getpid, getsid, kill_process};
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut suspend) = signal(SignalKind::from_raw(Signal::TSTP.as_raw())) else {
        return;
    };
    while suspend.recv().await.is_some() {
        // Started without a shell to go on with it, as by a terminal's own
        // command: the system ignores Ctrl+Z then.
        if getsid(None).is_ok_and(|session| session == getpgrp()) {
            continue;
        }
        if let Some(line) = line().as_mut() {
            line.erase();
            terminal::give_back(&line.saved);
        }
        let _ = kill_process(getpid(), Signal::STOP);
        // Going on, in the foreground or not.
        refresh();
    }
}

struct Line {
    typed: String,
    /// The start of a character whose other bytes are still to come.
    partial: Vec<u8>,
    drawn: bool,
    /// The terminal's settings before.
    #[cfg(unix)]
    saved: rustix::termios::Termios,
}

impl Line {
    #[cfg(unix)]
    const fn new(saved: rustix::termios::Termios) -> Self {
        Self {
            typed: String::new(),
            partial: Vec::new(),
            drawn: false,
            saved,
        }
    }

    fn erase(&mut self) {
        if std::mem::take(&mut self.drawn) {
            let _ = io::stderr().write_all(b"\r\x1b[K");
        }
    }

    fn draw(&mut self) {
        #[cfg(unix)]
        if terminal::ours() {
            let shown = shown(&self.typed, terminal::columns());
            let _ = io::stderr().write_all(format!("\r\x1b[K{shown}").as_bytes());
            self.drawn = true;
        }
    }

    /// Edit the text as the keys say.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn type_in(&mut self, bytes: &[u8]) -> Vec<String> {
        edit(&mut self.typed, &mut self.partial, bytes)
    }
}

/// Edit `typed` by the keys in `bytes`, and return the notes Enter ended.
/// `partial` holds the start of a character between calls.
#[cfg_attr(not(unix), allow(dead_code))]
fn edit(typed: &mut String, partial: &mut Vec<u8>, bytes: &[u8]) -> Vec<String> {
    partial.extend_from_slice(bytes);
    let whole = match std::str::from_utf8(partial) {
        Ok(text) => text.len(),
        // The rest of the last character comes with the next bytes.
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        Err(_) => partial.len(),
    };
    let rest = partial.split_off(whole);
    let text = String::from_utf8_lossy(&std::mem::replace(partial, rest)).into_owned();
    let mut notes = Vec::new();
    let mut keys = text.chars().peekable();
    while let Some(key) = keys.next() {
        match key {
            '\r' | '\n' => {
                let note = std::mem::take(typed);
                if !note.trim().is_empty() {
                    notes.push(note.trim().to_owned());
                }
            }
            '\x7f' | '\x08' => delete_character(typed),
            // Ctrl+U and Ctrl+W, as the terminal's own editing has them.
            '\x15' => typed.clear(),
            '\x17' => {
                typed.truncate(typed.trim_end().len());
                let word = typed.rfind(char::is_whitespace);
                typed.truncate(word.map_or(0, |space| space + 1));
            }
            // Arrows and other special keys do nothing.
            '\x1b' => match keys.next() {
                Some('[') => while keys.next().is_some_and(|key| !('@'..='~').contains(&key)) {},
                Some('O') => drop(keys.next()),
                _ => {}
            },
            '\t' => typed.push(' '),
            key if key.is_control() => {}
            key => typed.push(key),
        }
    }
    notes
}

/// Remove the last character with what combines with it.
#[cfg_attr(not(unix), allow(dead_code))]
fn delete_character(typed: &mut String) {
    while let Some(last) = typed.pop() {
        if last.width().unwrap_or(0) > 0 {
            break;
        }
    }
}

/// The line as it shows in a terminal `columns` wide, on one row: the end of
/// a long text, with the cursor after it, or without any a hint.
#[cfg_attr(not(unix), allow(dead_code))]
fn shown(typed: &str, columns: usize) -> String {
    // The last column stays free: the cursor stands there.
    let room = columns.saturating_sub(LABEL.len() + 1);
    if typed.is_empty() {
        return if HINT.len() <= room {
            // Dim, and the cursor goes back to its start.
            format!("{LABEL}\x1b[2m{HINT}\x1b[0m\x1b[{}D", HINT.len())
        } else {
            LABEL.to_owned()
        };
    }
    if typed.width() <= room {
        return format!("{LABEL}{typed}");
    }
    let mut left = room.saturating_sub(1);
    let start = typed
        .char_indices()
        .rev()
        .take_while(|(_, character)| {
            let width = character.width().unwrap_or(0);
            let fits = width <= left;
            left = left.saturating_sub(width);
            fits
        })
        .last()
        .map_or(typed.len(), |(index, _)| index);
    format!("{LABEL}…{}", &typed[start..])
}

/// The terminal's settings, and whose it is.
#[cfg(unix)]
pub mod terminal {
    use std::io::{self, IsTerminal};

    use rustix::stdio::{stderr, stdin};
    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcgetpgrp, tcgetwinsize, tcsetattr,
    };

    /// Whether the command runs in the foreground, so that what is typed is
    /// for it.
    pub fn ours() -> bool {
        tcgetpgrp(stdin()).is_ok_and(|group| group == rustix::process::getpgrp())
    }

    /// Whether the line can show: everything printed goes to the terminal
    /// typed on, and that can move its cursor.
    pub(super) fn fit() -> bool {
        io::stdin().is_terminal()
            && io::stdout().is_terminal()
            && io::stderr().is_terminal()
            && ours()
            && std::env::var_os("TERM").is_some_and(|term| term != "dumb")
    }

    pub(super) fn columns() -> usize {
        match tcgetwinsize(stderr()) {
            Ok(size) if size.ws_col > 0 => usize::from(size.ws_col),
            _ => 80,
        }
    }

    /// Whether the terminal edits lines itself.
    pub(super) fn edits() -> bool {
        tcgetattr(stdin()).is_ok_and(|settings| settings.local_modes.contains(LocalModes::ICANON))
    }

    /// Get every key as it is pressed, unseen; the settings before.
    pub(super) fn take_keys() -> rustix::io::Result<Termios> {
        let before = tcgetattr(stdin())?;
        let mut keys = before.clone();
        keys.local_modes
            .remove(LocalModes::ICANON | LocalModes::ECHO | LocalModes::IEXTEN);
        keys.special_codes[SpecialCodeIndex::VMIN] = 1;
        keys.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(stdin(), OptionalActions::Now, &keys)?;
        Ok(before)
    }

    /// The system stops a command that does this from the background, whose
    /// terminal is another's anyway.
    pub(super) fn give_back(settings: &Termios) {
        if ours() {
            let _ = tcsetattr(stdin(), OptionalActions::Now, settings);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_all(parts: &[&[u8]]) -> (String, Vec<String>) {
        let (mut typed, mut partial, mut notes) = (String::new(), Vec::new(), Vec::new());
        for part in parts {
            notes.extend(edit(&mut typed, &mut partial, part));
        }
        (typed, notes)
    }

    #[test]
    fn keys_edit_the_line_and_enter_ends_a_note() {
        let notes = |parts: &[&[u8]]| type_all(parts).1;
        assert_eq!(notes(&[b"20%\n"]), ["20%"]);
        assert_eq!(notes(&[b"scrn", b"\x7f", b"een on\r"]), ["screen on"]);
        assert_eq!(notes(&[b"first\nsecond\n\n  \nthird"]), ["first", "second"]);
        assert_eq!(notes(&[b"wrong\x15right\n"]), ["right"]);
        assert_eq!(notes(&[b"screen very bright \x17on\n"]), ["screen very on"]);
        // Arrows, Home and a function key do nothing.
        assert_eq!(notes(&[b"a\x1b[D\x1b[1;5C\x1bOHb\x1b[15~c\n"]), ["abc"]);
        assert_eq!(type_all(&[b"abc\x1b", b"d"]).0, "abcd", "Escape alone neither");
    }

    #[test]
    fn a_character_may_come_in_pieces_and_is_removed_whole() {
        let bytes = "заряд\n".as_bytes();
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(type_all(&pieces).1, ["заряд"]);
        assert_eq!(type_all(&["ёж\x7f".as_bytes()]).0, "ё");
        assert_eq!(type_all(&["cafe\u{301}\x7f".as_bytes()]).0, "caf");
        assert_eq!(type_all(&[b"\xff!\n"]).1, ["\u{fffd}!"], "what is no text at all");
    }

    #[test]
    fn a_long_note_shows_its_end_on_one_row() {
        assert_eq!(shown("20%", 80), "Mark: 20%");
        let long = "0123456789".repeat(10);
        for columns in [20, 40, 79] {
            let row = shown(&long, columns);
            assert!(row.width() < columns, "{row}");
            assert!(row.starts_with("Mark: …") && long.ends_with(row.trim_start_matches("Mark: …")));
        }
        // Wide characters count twice.
        let row = shown(&"電".repeat(40), 21);
        assert!(row.width() < 21, "{row}");
        assert!(shown("", 80).contains(HINT));
        assert_eq!(shown("", 20), "Mark: ");
        assert_eq!(shown("text", 3), "Mark: …");
    }
}
