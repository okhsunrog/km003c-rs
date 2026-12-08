//! Opening and saving capture files on the desktop.

use super::*;

/// Opens a capture file, or asks for one when given none.
pub type Opener = Rc<dyn Fn(Option<std::path::PathBuf>)>;

/// Open captures from files and save selected parts to files, on the desktop
/// and Android. Android has no file dialogs: parts go to `recordings`, and
/// captures open from the list of that folder.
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
            let task = runtime.spawn_blocking(move || {
                #[cfg(not(target_os = "android"))]
                let path = path.or_else(|| {
                    rfd::FileDialog::new()
                        .add_filter("KM003C capture", &["km003c"])
                        .pick_file()
                });
                let path = path?;
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let result = std::fs::read(path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| Document::decode(&bytes, filter));
                Some((name, result))
            });
            slint::spawn_local(async move {
                let (Ok(Some((name, result))), Some(app)) = (task.await, weak.upgrade()) else {
                    return;
                };
                if generation.get() != ticket {
                    return;
                }
                match result {
                    Ok((doc, truncated)) => open_capture(&app, &state, &name, doc, truncated),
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

pub(super) fn install_saver(state: &Shared, recordings: std::path::PathBuf, runtime: tokio::runtime::Handle) {
    set_saver(state, move |app, part| {
        #[cfg(not(target_os = "android"))]
        let name = crate::files::capture_file_name("km003c-part");
        let recordings = recordings.clone();
        let task = runtime.spawn_blocking(move || {
            #[cfg(not(target_os = "android"))]
            let path = rfd::FileDialog::new()
                .add_filter("KM003C capture", &[km003c_lib::capture::CAPTURE_EXTENSION])
                .set_directory(&recordings)
                .set_file_name(&name)
                .save_file()?;
            // Android has no save dialog: a new file in the recordings
            // folder, never one already there.
            #[cfg(target_os = "android")]
            let result = crate::files::create_capture_file(&recordings, "km003c-part")
                .and_then(|(path, file)| crate::files::write_capture_file(file, &part).map(|()| path));
            #[cfg(not(target_os = "android"))]
            let result = crate::files::write_capture(&path, &part).map(|()| path);
            let result = result.map(|path| {
                format!(
                    "Saved {} samples and {} PD packets to {}",
                    part.adc_sample_count(),
                    part.pd_packets.len(),
                    path.file_name().unwrap_or_default().to_string_lossy()
                )
            });
            Some(result)
        });
        let weak = app.as_weak();
        slint::spawn_local(async move {
            let (Ok(Some(result)), Some(app)) = (task.await, weak.upgrade()) else {
                return;
            };
            app.global::<Chart>()
                .set_status(result.unwrap_or_else(|error| format!("Could not save: {error}")).into());
            app.global::<crate::FilesTab>().invoke_captures_refresh();
        })
        .expect("called on the Slint event loop");
    });
}
