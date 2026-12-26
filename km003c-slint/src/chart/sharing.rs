//! Sharing a capture by link and opening shared links.

use super::*;

/// Called back on the UI thread with a request's outcome.
pub type Done<T> = Box<dyn FnOnce(&App, Result<T, String>)>;

/// Makes the bytes of a file to upload.
pub type Prepare = Box<dyn FnOnce() -> Result<Vec<u8>, String> + Send>;

/// The requests to the sharing service, made the platform's way. Each
/// answers on the UI thread.
pub trait Sharer {
    /// The service's address, shown to the user.
    fn server(&self) -> String;
    fn info(&self, app: &App, done: Done<crate::share::Info>);
    fn upload(
        &self,
        app: &App,
        capture: Vec<u8>,
        terms_version: String,
        name: String,
        done: Done<crate::share::Shared>,
    );
    fn download(&self, app: &App, id: String, done: Done<Vec<u8>>);
    /// Do `work`, which makes the file to upload. Compressing a long part
    /// takes a while, so a platform with threads does it off the UI thread;
    /// this default does it here.
    fn prepare(&self, app: &App, work: Prepare, done: Done<Vec<u8>>) {
        done(app, work());
    }
}

/// The steps of the share dialog, as `Chart.share-step` shows them.
#[derive(Clone, Copy)]
pub(super) enum ShareStep {
    Closed = 0,
    Asking = 1,
    Confirm = 2,
    Uploading = 3,
    Done = 4,
    Failed = 5,
}

pub(super) fn show_share_step(app: &App, step: ShareStep, text: impl Into<SharedString>) {
    let ui = app.global::<Chart>();
    ui.set_share_step(step as i32);
    ui.set_share_text(text.into());
}

/// Write a capture as a file.
pub(super) fn encode_to(out: &mut dyn saving::Sink, capture: &Capture) -> Result<(), String> {
    let mut writer =
        km003c_lib::capture::CaptureWriter::new(out, &capture.metadata, false).map_err(|error| error.to_string())?;
    writer.write_capture(capture).map_err(|error| error.to_string())?;
    writer.finish().map(|_| ()).map_err(|error| error.to_string())
}

/// Set how the app talks to the sharing service.
pub fn set_sharer(state: &Shared, sharer: impl Sharer + 'static) {
    state.borrow_mut().sharer = Some(Rc::new(sharer));
}

/// Ask to share the selected range, or the whole capture shown.
pub(super) fn share_shown(app: &App, state: &Shared, selected: bool) {
    let mut s = state.borrow_mut();
    let (Some(doc), Some(sharer)) = (s.current().cloned(), s.sharer.clone()) else {
        return;
    };
    let doc = doc.borrow();
    if doc.stored.is_some() {
        show_share_step(
            app,
            ShareStep::Failed,
            "A log from the meter holds measurements only: save it as a table to send it.",
        );
        return;
    }
    let whole = &doc.capture;
    let (samples, packets, prepare): (_, _, Prepare) = match (selected, s.selection, &doc.file) {
        (true, Some(range), _) => match doc.part(range) {
            Ok(part) => (
                part.adc_sample_count(),
                part.pd_packets.len(),
                Box::new(move || {
                    let mut out = std::io::Cursor::new(Vec::new());
                    encode_to(&mut out, &part)?;
                    Ok(out.into_inner())
                }),
            ),
            Err(error) => return show_share_step(app, ShareStep::Failed, error),
        },
        // As it was recorded or opened, byte for byte.
        (false, _, Some(bytes)) => {
            let bytes = bytes.clone();
            (
                whole.adc_sample_count(),
                whole.pd_packets.len(),
                Box::new(move || Ok(bytes.to_vec())),
            )
        }
        _ => return,
    };
    let identified = whole.metadata.serial.is_some();
    let ui = app.global::<Chart>();
    let name = match ui.get_name().as_str() {
        "" => "KM003C live".to_string(),
        name => name.trim_end_matches(".km003c").to_string(),
    };
    s.pending_share = None;
    s.share_terms = None;
    s.share_ticket += 1;
    let ticket = s.share_ticket;
    let server = sharer.server();
    show_share_step(app, ShareStep::Asking, "Preparing the recording…");
    drop(doc);
    drop(s);
    let state = state.clone();
    let preparer = sharer.clone();
    preparer.prepare(
        app,
        prepare,
        Box::new(move |app, bytes| {
            // Closed, or replaced by another share, while it was prepared.
            if state.borrow().share_ticket != ticket {
                return;
            }
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(error) => {
                    return show_share_step(
                        app,
                        ShareStep::Failed,
                        format!("Could not prepare the recording: {error}"),
                    );
                }
            };
            let size = bytes.len();
            state.borrow_mut().pending_share = Some((bytes, name.clone()));
            show_share_step(app, ShareStep::Asking, format!("Asking {server}…"));
            let shared = Shared::clone(&state);
            sharer.info(
                app,
                Box::new(move |app, info| {
                    let state = shared;
                    // Closed, or replaced by another request, while the
                    // service answered: the answer is about bytes no longer
                    // offered.
                    if state.borrow().share_ticket != ticket {
                        return;
                    }
                    let info = match info {
                        Ok(info) => info,
                        Err(error) => {
                            return show_share_step(
                                app,
                                ShareStep::Failed,
                                format!("Could not reach {server}: {error}"),
                            );
                        }
                    };
                    if size as u64 > info.max_upload_bytes {
                        return show_share_step(
                            app,
                            ShareStep::Failed,
                            format!(
                                "The recording takes {:.1} MB; {server} takes up to {:.1} MB. Select a shorter range.",
                                size as f64 / 1e6,
                                info.max_upload_bytes as f64 / 1e6
                            ),
                        );
                    }
                    let mut text = format!(
                        "Upload {name} ({samples} samples, {packets} PD packets, {:.0} KB) to {server}? \
                         Anyone with the link can open it, for as long as the service keeps it.",
                        size as f64 / 1024.
                    );
                    text += if identified {
                        " It includes the meter's serial number."
                    } else {
                        " The meter's serial number is left out."
                    };
                    if let Some(url) = &info.terms_url {
                        text += &format!(" Uploading accepts the terms at {url}.");
                    }
                    state.borrow_mut().share_terms = Some(info.terms_version);
                    show_share_step(app, ShareStep::Confirm, text);
                }),
            );
        }),
    );
}

pub(super) fn upload_pending(app: &App, state: &Shared) {
    let s = state.borrow();
    let (Some((bytes, name)), Some(terms), Some(sharer)) =
        (s.pending_share.clone(), s.share_terms.clone(), s.sharer.clone())
    else {
        return;
    };
    drop(s);
    show_share_step(app, ShareStep::Uploading, "Uploading…");
    sharer.upload(
        app,
        bytes,
        terms,
        name,
        Box::new(|app, shared| match shared {
            Ok(shared) => {
                let ui = app.global::<Chart>();
                ui.set_share_link(shared.url.into());
                ui.set_share_delete_code(shared.delete_token.into());
                show_share_step(
                    app,
                    ShareStep::Done,
                    "Anyone with this link can open the recording. The code deletes it: keep it if you may want to, \
                     as it is shown only now.",
                );
            }
            Err(error) => show_share_step(app, ShareStep::Failed, format!("The upload failed: {error}")),
        }),
    );
}

/// Open a shared capture from its link, and show `time` in it if given.
pub fn open_link(app: &App, state: &Shared, link: &str, time: Option<f64>) {
    let ui = app.global::<Chart>();
    let Some(id) = crate::share::link_id(link) else {
        ui.set_status(format!("Not a link to a shared recording: {link}").into());
        return;
    };
    let Some(sharer) = state.borrow().sharer.clone() else {
        return;
    };
    ui.set_status("Downloading the shared recording…".into());
    let state = state.clone();
    sharer.download(
        app,
        id.clone(),
        Box::new(move |app, bytes| {
            let opened = bytes.and_then(|bytes| Document::decode(&bytes, State::entry_filter(app)));
            match opened {
                Ok((doc, truncated)) => {
                    open_capture(app, &state, &format!("Shared recording {id}"), doc, truncated);
                    if let Some(time) = time {
                        show_time(app, &state, time);
                    }
                }
                Err(error) => app
                    .global::<Chart>()
                    .set_status(format!("Could not open the shared recording: {error}").into()),
            }
        }),
    );
}

/// Centre the view on `time`, in seconds, a few seconds wide.
pub fn show_time(app: &App, state: &Shared, time: f64) {
    let mut s = state.borrow_mut();
    let span = s
        .current()
        .and_then(|doc| doc.borrow().full())
        .map_or(4., |[a, b]| (b - a).clamp(0.002, 4.));
    s.view.history = Some([time - span / 2., time + span / 2.]);
    s.focus = None;
    s.refresh(app);
}
