//! "Save as": what the chart shows, or the part of it selected, as a file.
//! A recording just made, one opened, the meter's own and the live data all
//! go through here; `km003c export` writes its tables with the same code.

use std::io::{Seek, Write};

use km003c_lib::export::{Table, TableOptions, write_table};
use km003c_lib::table::write_stored;
use km003c_lib::{TableError, TableFormat};

use super::*;
use crate::recordings::unix_seconds;

/// Where a file is written: a file, or memory in the browser.
pub trait Sink: Write + Seek + Send {}
impl<T: Write + Seek + Send> Sink for T {}

/// Writes a file and tells what it wrote, such as "1114 measurements".
pub type WriteFile = Box<dyn FnOnce(&mut dyn Sink) -> Result<String, String> + Send>;

/// A file to save. Writing it may take a while and needs nothing of the UI,
/// so a platform with threads does it off the UI thread.
pub struct SaveFile {
    /// The name to offer.
    pub name: String,
    /// All of a recording rather than a part; the browser's list then says
    /// that it is saved.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub whole: bool,
    pub write: WriteFile,
}

/// Saves a file the platform's way: where the user chooses, in the
/// recordings folder, or as a download.
pub(super) type Saver = Rc<dyn Fn(&App, SaveFile)>;

/// Set how files are saved.
pub fn set_saver(state: &Shared, save: impl Fn(&App, SaveFile) + 'static) {
    state.borrow_mut().save = Some(Rc::new(save));
}

/// What to save, in the order of the dialog's choice.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SaveAs {
    /// The `.km003c` file.
    Recording,
    Measurements,
    Pd,
}

impl SaveAs {
    fn at(index: i32) -> Self {
        match index {
            1 => Self::Measurements,
            2 => Self::Pd,
            _ => Self::Recording,
        }
    }
}

/// The table formats, in the order of the dialog's choice.
pub const TABLE_FORMATS: [TableFormat; 2] = [TableFormat::Csv, TableFormat::Parquet];

/// Ask how to save what is shown, or the selected part of it.
pub(super) fn ask(app: &App, s: &State, selected: bool) {
    let Some(doc) = s.current() else { return };
    let ui = app.global::<Chart>();
    ui.set_save_part(if selected {
        ui.get_selection_text()
    } else {
        SharedString::default()
    });
    // The meter's own recordings hold measurements only.
    ui.set_save_measurements_only(doc.borrow().stored.is_some());
    ui.set_save_open(true);
}

/// Save what the dialog says.
pub(super) fn confirm(app: &App, s: &State) {
    let ui = app.global::<Chart>();
    ui.set_save_open(false);
    let (Some(doc), Some(save)) = (s.current(), s.save.clone()) else {
        return;
    };
    let range = if ui.get_save_part().is_empty() {
        None
    } else {
        s.selection
    };
    let what = if ui.get_save_measurements_only() {
        SaveAs::Measurements
    } else {
        SaveAs::at(ui.get_save_what())
    };
    let format = TABLE_FORMATS
        .get(ui.get_save_format().max(0) as usize)
        .copied()
        .unwrap_or(TableFormat::Csv);
    let stem = match ui.get_name().as_str() {
        "" => format!("km003c-{}", unix_seconds()),
        name => name
            .trim_end_matches(".km003c")
            .replace(['/', '\\', ':'], "-")
            .replace(" · ", "-"),
    };
    let file = doc.borrow().file_to_save(what, format, range, &stem);
    match file {
        Ok(file) => {
            if what == SaveAs::Recording && range.is_none() {
                doc.borrow_mut().marks_saved();
            }
            save(app, file);
        }
        Err(error) => ui.set_status(error.into()),
    }
}

impl Document {
    /// What is held, or the part between two times in seconds, as a file.
    fn file_to_save(
        &self,
        what: SaveAs,
        format: TableFormat,
        range: Option<[f64; 2]>,
        stem: &str,
    ) -> Result<SaveFile, String> {
        let part = if range.is_some() { "-part" } else { "" };
        let file = |suffix: &str, extension: &'static str, write: WriteFile| SaveFile {
            name: format!("{stem}{part}{suffix}.{extension}"),
            whole: range.is_none(),
            write,
        };
        let text = |error: TableError| error.to_string();
        if let Some((view, metadata)) = &self.stored {
            let (view, metadata) = (view.clone(), metadata.clone());
            let samples = range.map_or(0..view.samples.len(), |range| self.samples_between(range));
            let write: WriteFile = Box::new(move |out| {
                let (_, rows) = write_stored(out, format, &metadata, &view, samples).map_err(text)?;
                Ok(format!("{rows} measurements"))
            });
            return Ok(file("", format.extension(), write));
        }
        let (table, suffix, rows_are) = match what {
            SaveAs::Recording => {
                let write: WriteFile = match (range, self.whole()) {
                    // As it was recorded or opened, byte for byte but for
                    // marks added since.
                    (None, Some(whole)) => Box::new(move |out| {
                        out.write_all(&whole.into_bytes()?).map_err(|error| error.to_string())?;
                        Ok("the recording".to_string())
                    }),
                    (None, None) => return Err("Select a range of the meter's data to save it".into()),
                    (Some(range), _) => {
                        let part = self.part(range)?;
                        Box::new(move |out| {
                            encode_to(out, &part)?;
                            Ok(format!(
                                "{} samples and {} PD packets",
                                part.adc_sample_count(),
                                part.pd_packets.len()
                            ))
                        })
                    }
                };
                return Ok(file("", km003c_lib::capture::CAPTURE_EXTENSION, write));
            }
            SaveAs::Measurements => (Table::Measurements, "", "measurements"),
            SaveAs::Pd => (Table::Pd, "-pd", "PD messages"),
        };
        // Shared rather than copied: it may hold hours of samples.
        let (timeline, metadata) = (self.timeline.clone(), self.capture.metadata.clone());
        let options = TableOptions {
            range: range.map(|[from, to]| timeline.time_ms_at(from)..=timeline.time_ms_at(to)),
            ..TableOptions::new(table, format)
        };
        let write: WriteFile = Box::new(move |out| match write_table(out, &timeline, &metadata, &options) {
            Ok((_, rows)) => Ok(format!("{rows} {rows_are}")),
            Err(TableError::NoRows) => Err(format!("there are no {rows_are} here")),
            Err(error) => Err(error.to_string()),
        });
        Ok(file(suffix, format.extension(), write))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/negotiation.km003c");

    fn save(doc: &Document, what: SaveAs, range: Option<[f64; 2]>) -> (String, bool, Result<String, String>, Vec<u8>) {
        let file = doc.file_to_save(what, TableFormat::Csv, range, "run").unwrap();
        let mut out = Cursor::new(Vec::new());
        let written = (file.write)(&mut out);
        (file.name, file.whole, written, out.into_inner())
    }

    #[test]
    fn a_recording_saves_as_it_is_or_as_a_table() {
        let doc = Document::decode(FIXTURE, EntryFilter::default()).unwrap().0;
        let (name, whole, written, bytes) = save(&doc, SaveAs::Recording, None);
        assert_eq!((name.as_str(), whole), ("run.km003c", true));
        assert_eq!(written.unwrap(), "the recording");
        assert_eq!(bytes, FIXTURE, "byte for byte");

        let (name, _, written, bytes) = save(&doc, SaveAs::Measurements, None);
        assert_eq!(
            (name.as_str(), written.unwrap().as_str()),
            ("run.csv", "30000 measurements")
        );
        assert!(bytes.starts_with(b"elapsed_us,"));

        let (name, _, written, bytes) = save(&doc, SaveAs::Pd, None);
        assert_eq!(
            (name.as_str(), written.unwrap().as_str()),
            ("run-pd.csv", "11 PD messages")
        );
        assert!(bytes.starts_with(b"index,"));
    }

    #[test]
    fn a_part_saves_with_the_times_the_chart_shows() {
        let doc = Document::decode(FIXTURE, EntryFilter::default()).unwrap().0;
        let part = Some([10., 11.]);
        let (name, whole, written, bytes) = save(&doc, SaveAs::Measurements, part);
        assert_eq!((name.as_str(), whole), ("run-part.csv", false));
        assert_eq!(written.unwrap(), "1001 measurements");
        assert!(
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .nth(1)
                .unwrap()
                .starts_with("10000000,")
        );
        let (name, _, written, bytes) = save(&doc, SaveAs::Recording, part);
        assert_eq!(name, "run-part.km003c");
        assert_eq!(written.unwrap(), "1001 samples and 1 PD packets");
        assert_eq!(Capture::read(&bytes).unwrap().adc_sample_count(), 1_001);
        let (_, _, written, _) = save(&doc, SaveAs::Pd, Some([1., 2.]));
        assert_eq!(written.unwrap_err(), "there are no PD messages here");
    }
}
