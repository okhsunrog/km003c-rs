//! Opening and saving capture files on the desktop.

use super::saving::SaveFile;
use super::*;

/// Opens a capture file, or asks for one when given none.
pub type Opener = Rc<dyn Fn(Option<std::path::PathBuf>)>;

/// Open captures from files and save to files, on the desktop and Android.
/// Android has no file dialogs: files go to `recordings`, and captures open
/// from the list of that folder.
pub fn install_files(
    app: &App,
    state: &Shared,
    path: Option<std::path::PathBuf>,
    recordings: std::path::PathBuf,
    runtime: &tokio::runtime::Handle,
) -> Opener {
    install_saver(state, recordings, runtime.clone());
    let ui = app.global::<Chart>();
    ui.set_desktop(!cfg!(target_os = "android"));
    // File I/O and decoding run outside the event loop. Only the most recent
    // request may replace the displayed document.
    let generation = Rc::new(std::cell::Cell::new(0u64));
    let open = {
        let runtime = runtime.clone();
        let weak = app.as_weak();
        let state = state.clone();
        let generation = generation.clone();
        move |path: Option<std::path::PathBuf>| {
            let ticket = generation.get() + 1;
            generation.set(ticket);
            let generation = generation.clone();
            let weak = weak.clone();
            let state = state.clone();
            let Some(app) = weak.upgrade() else { return };
            let filter = State::entry_filter(&app);
            let runtime = runtime.clone();
            let task = runtime.spawn_blocking(move || {
                #[cfg(not(target_os = "android"))]
                let path = path.or_else(|| {
                    rfd::FileDialog::new()
                        .add_filter("KM003C recording", &["km003c"])
                        .pick_file()
                });
                let path = path?;
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let result = std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| Document::decode(&bytes, filter));
                Some((path, name, result))
            });
            slint::spawn_local(async move {
                let (Ok(Some((path, name, result))), Some(app)) = (task.await, weak.upgrade()) else {
                    return;
                };
                if generation.get() != ticket {
                    return;
                }
                match result {
                    Ok((doc, truncated)) => {
                        open_capture(&app, &state, &name, doc, truncated, Some(keep_in(path, runtime)));
                    }
                    Err(error) => app
                        .global::<Chart>()
                        .set_status(format!("Could not open {name}: {error}").into()),
                }
            })
            .expect("called on the Slint event loop");
        }
    };
    let open: Opener = Rc::new(open);
    if let Some(path) = path {
        open(Some(path));
    }
    {
        let open = open.clone();
        ui.on_open(move || open(None));
    }
    open
}

/// Keep a recording's marks in the file it was opened from.
fn keep_in(path: std::path::PathBuf, runtime: tokio::runtime::Handle) -> Keep {
    Arc::new(move |app, whole, done| {
        let path = path.clone();
        let task = runtime.spawn_blocking(move || {
            let marks = whole.marks.unwrap_or_default();
            crate::files::replace_marks(&path, Some(&whole.bytes), &marks).map(Arc::from)
        });
        let weak = app.as_weak();
        slint::spawn_local(async move {
            let result = task.await.unwrap_or_else(|error| Err(error.to_string()));
            if let Some(app) = weak.upgrade() {
                done(&app, result);
            }
        })
        .expect("called on the Slint event loop");
    })
}

/// Save files where the user chooses; on Android, which has no such dialog,
/// and in tests, which set `KM003C_SAVE_DIR`, in a folder.
fn install_saver(state: &Shared, recordings: std::path::PathBuf, runtime: tokio::runtime::Handle) {
    let folder = if cfg!(target_os = "android") {
        Some(recordings.clone())
    } else {
        std::env::var_os("KM003C_SAVE_DIR").map(std::path::PathBuf::from)
    };
    set_saver(state, move |app, file| {
        let (recordings, folder) = (recordings.clone(), folder.clone());
        let task = runtime.spawn_blocking(move || {
            let path = match folder {
                Some(folder) => crate::files::unused_path(&folder, &file.name),
                None => ask_where(&recordings, &file)?,
            };
            let mut written = String::new();
            let saved = km003c_lib::write_atomically(&path, |partial| {
                let mut out = std::io::BufWriter::new(std::fs::File::create(partial)?);
                written = (file.write)(&mut out).map_err(std::io::Error::other)?;
                std::io::Write::flush(&mut out)?;
                Ok(())
            });
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            Some(match saved {
                Ok(()) => format!("Saved {written} to {name}"),
                Err(error) => format!("Could not save {name}: {error}"),
            })
        });
        let weak = app.as_weak();
        slint::spawn_local(async move {
            let (Ok(Some(status)), Some(app)) = (task.await, weak.upgrade()) else {
                return;
            };
            app.global::<Chart>().set_status(status.into());
            app.global::<crate::FilesTab>().invoke_captures_refresh();
        })
        .expect("called on the Slint event loop");
    });
}

/// Where to save `file`, asked with the system's dialog.
#[cfg(not(target_os = "android"))]
fn ask_where(recordings: &std::path::Path, file: &SaveFile) -> Option<std::path::PathBuf> {
    let _ = std::fs::create_dir_all(recordings);
    let extension = std::path::Path::new(&file.name).extension()?.to_string_lossy();
    rfd::FileDialog::new()
        .add_filter(format!(".{extension}"), &[&extension])
        .set_directory(recordings)
        .set_file_name(&file.name)
        .save_file()
}

#[cfg(target_os = "android")]
fn ask_where(_: &std::path::Path, _: &SaveFile) -> Option<std::path::PathBuf> {
    None
}
