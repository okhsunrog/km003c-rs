use std::cell::RefCell;

use std::io::Cursor;
use std::time::Duration;

use crate::live::{self, FilesUpdate, Host, Pump, RecordAs};
use crate::{App, CAPACITY, Chart, FilesTab, Meter, chart};
use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CaptureMetadata, CaptureWriter};
use km003c_lib::runtime::{Instant, SystemTime};
use km003c_lib::{
    DeviceState, LogMetadata, MeasurementSample, OfflineLog, RecordingFormat, SampleRate, Session, Timeline,
    TimelineCapacity,
};
use slint::{ComponentHandle, Model};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = "
export function open_capture_picker() { document.getElementById('file').click(); }
export function download(name, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = Object.assign(document.createElement('a'), { href: url, download: name });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export async function http_request(method, url, body) {
    const init = { method, mode: 'cors', credentials: 'omit' };
    if (body) {
        init.body = body;
        init.headers = { 'Content-Type': 'application/octet-stream' };
    }
    const response = await fetch(url, init);
    return [response.status, new Uint8Array(await response.arrayBuffer())];
}")]
extern "C" {
    fn open_capture_picker();
    fn download(name: &str, bytes: &[u8]);
    /// Resolves to `[status, bytes]`, or rejects when the server is not reached.
    fn http_request(method: &str, url: &str, body: Option<Vec<u8>>) -> js_sys::Promise;
}

thread_local! {
    /// The sharing service; `?server=` in the page's address sets another.
    static SHARE_SERVER: RefCell<String> = RefCell::new(crate::share::SERVER.to_string());
}

async fn request(method: &str, url: String, body: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
    let reply = wasm_bindgen_futures::JsFuture::from(http_request(method, &url, body))
        .await
        .map_err(|_| "could not reach the service".to_string())?;
    let reply = js_sys::Array::from(&reply);
    let status = reply.get(0).as_f64().unwrap_or(0.) as u16;
    let bytes = js_sys::Uint8Array::new(&reply.get(1)).to_vec();
    if (200..300).contains(&status) {
        Ok(bytes)
    } else {
        Err(crate::share::refusal(status, &bytes))
    }
}

/// Percent-encode a query value.
fn query_value(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(byte).to_string(),
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

/// Requests to the sharing service with the browser's `fetch`.
struct FetchSharer;

impl FetchSharer {
    fn run<T: 'static>(
        app: &App,
        request: impl std::future::Future<Output = Result<T, String>> + 'static,
        done: chart::Done<T>,
    ) {
        let weak = app.as_weak();
        wasm_bindgen_futures::spawn_local(async move {
            let result = request.await;
            if let Some(app) = weak.upgrade() {
                done(&app, result);
            }
        });
    }
}

impl chart::Sharer for FetchSharer {
    fn server(&self) -> String {
        SHARE_SERVER.with_borrow(|server| crate::share::host(server).to_string())
    }

    fn info(&self, app: &App, done: chart::Done<crate::share::Info>) {
        let url = SHARE_SERVER.with_borrow(|server| format!("{server}/api/v1/info"));
        Self::run(
            app,
            async move {
                let bytes = request("GET", url, None).await?;
                serde_json::from_slice(&bytes).map_err(|error| error.to_string())
            },
            done,
        );
    }

    fn upload(
        &self,
        app: &App,
        capture: Vec<u8>,
        terms_version: String,
        name: String,
        done: chart::Done<crate::share::Shared>,
    ) {
        let url = SHARE_SERVER.with_borrow(|server| {
            format!(
                "{server}/api/v1/captures?terms_version={}&name={}",
                query_value(&terms_version),
                query_value(&name)
            )
        });
        Self::run(
            app,
            async move {
                let bytes = request("POST", url, Some(capture)).await?;
                serde_json::from_slice(&bytes).map_err(|error| error.to_string())
            },
            done,
        );
    }

    fn download(&self, app: &App, id: String, done: chart::Done<Vec<u8>>) {
        let url = SHARE_SERVER.with_borrow(|server| format!("{server}/api/v1/captures/{id}"));
        Self::run(app, request("GET", url, None), done);
    }
}

/// Save selected parts as browser downloads.
fn install_downloads(state: &chart::Shared) {
    chart::set_saver(state, |app, part| {
        let sink = std::io::Cursor::new(Vec::new());
        let written = km003c_lib::capture::CaptureWriter::new(sink, &part.metadata, false).and_then(|mut writer| {
            writer.write_capture(&part)?;
            writer.finish()
        });
        match written {
            Ok(sink) => download("km003c-part.km003c", &sink.into_inner()),
            Err(error) => app
                .global::<Chart>()
                .set_status(format!("Could not save: {error}").into()),
        }
    });
}

/// A capture recorded in memory, downloaded when it stops.
struct CaptureRecording {
    writer: CaptureWriter<Cursor<Vec<u8>>>,
    name: String,
    responses: u64,
    started: Instant,
}

impl CaptureRecording {
    fn finish(self) -> String {
        match self.writer.finish() {
            Ok(sink) => {
                download(&self.name, &sink.into_inner());
                format!("Downloaded {} responses as {}", self.responses, self.name)
            }
            Err(error) => format!("Saving {} failed: {error}", self.name),
        }
    }
}

/// The browser's side of the meter's data: captures recorded in memory and
/// downloaded, recordings stored on the meter opened on the chart, and the
/// meter found again among those the page may already use.
#[derive(Default)]
struct BrowserHost {
    capture: Option<CaptureRecording>,
    catalog: Vec<LogMetadata>,
    offline_busy: bool,
}

impl Host for BrowserHost {
    fn start_recording(
        &mut self,
        record_as: RecordAs,
        identify: bool,
        device: Option<&DeviceState>,
        _origin: Option<MeasurementSample>,
    ) -> FilesUpdate {
        let Some(device) = device else {
            return FilesUpdate::status("Connect the KM003C before recording");
        };
        if self.capture.is_some() {
            return FilesUpdate::default();
        }
        if record_as != RecordAs::Capture {
            return FilesUpdate::status("The browser records .km003c captures; Parquet and CSV need the desktop app");
        }
        let unix_seconds = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let name = format!("km003c-live-{unix_seconds}.km003c");
        match CaptureWriter::new(
            Cursor::new(Vec::new()),
            &CaptureMetadata::from_device(device, identify),
            false,
        ) {
            Ok(writer) => {
                self.capture = Some(CaptureRecording {
                    writer,
                    name,
                    responses: 0,
                    started: Instant::now(),
                });
                FilesUpdate {
                    recording: Some(true),
                    progress: Some("0 responses".to_string()),
                    status: Some("Recording in memory; stopping downloads the capture".to_string()),
                    ..FilesUpdate::default()
                }
            }
            Err(error) => FilesUpdate::status(format!("Could not start recording: {error}")),
        }
    }

    fn stop_recording(&mut self) -> FilesUpdate {
        let Some(capture) = self.capture.take() else {
            return FilesUpdate::default();
        };
        FilesUpdate {
            recording: Some(false),
            progress: Some(String::new()),
            status: Some(capture.finish()),
            ..FilesUpdate::default()
        }
    }

    fn push(&mut self, _samples: &[MeasurementSample]) -> FilesUpdate {
        FilesUpdate::default()
    }

    fn record_frame(&mut self, frame: &Bytes, rate: SampleRate) -> FilesUpdate {
        let Some(capture) = &mut self.capture else {
            return FilesUpdate::default();
        };
        match capture.writer.record(frame, rate) {
            Ok(()) => {
                capture.responses += 1;
                FilesUpdate::default()
            }
            Err(error) => {
                let saved = self.capture.take().map(CaptureRecording::finish).unwrap_or_default();
                FilesUpdate {
                    recording: Some(false),
                    progress: Some(String::new()),
                    status: Some(format!("Recording stopped: {error}. {saved}")),
                    ..FilesUpdate::default()
                }
            }
        }
    }

    fn request_catalog(&mut self, session: &Session, connected: bool) -> FilesUpdate {
        if self.offline_busy || self.capture.is_some() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to load its recordings", false);
        }
        self.offline_busy = true;
        if session.request_offline_catalog().is_err() {
            self.offline_busy = false;
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        FilesUpdate::offline_status("Loading the catalog…", true)
    }

    fn catalog(&mut self, catalog: Vec<LogMetadata>) -> FilesUpdate {
        self.offline_busy = false;
        let status = match catalog.len() {
            0 => "No recordings stored on the meter".to_string(),
            1 => "1 recording".to_string(),
            count => format!("{count} recordings"),
        };
        let rows = catalog.iter().map(live::offline_row).collect();
        self.catalog = catalog;
        FilesUpdate {
            offline_rows: Some(rows),
            ..FilesUpdate::offline_status(status, false)
        }
    }

    fn download(
        &mut self,
        index: usize,
        format: Option<RecordingFormat>,
        session: &Session,
        connected: bool,
    ) -> FilesUpdate {
        if format.is_some() {
            return FilesUpdate::offline_status(
                "Exporting tables needs the desktop app; Open shows the recording here",
                false,
            );
        }
        if self.offline_busy || self.capture.is_some() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to read its recordings", false);
        }
        let Some(metadata) = self.catalog.get(index).cloned() else {
            return FilesUpdate::default();
        };
        let name = metadata.filename_lossy().into_owned();
        self.offline_busy = true;
        if session.download_offline_log(metadata).is_err() {
            self.offline_busy = false;
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        FilesUpdate::offline_status(format!("Downloading {name}…"), true)
    }

    fn downloaded(&mut self, log: OfflineLog, _device: Option<&DeviceState>) -> FilesUpdate {
        self.offline_busy = false;
        live::open_on_chart(log)
    }

    fn offline_failed(&mut self, error: String) -> FilesUpdate {
        self.offline_busy = false;
        FilesUpdate::offline_status(error, false)
    }

    fn device_disconnected(&mut self) -> FilesUpdate {
        let mut update = self.stop_recording();
        if self.offline_busy {
            self.offline_busy = false;
            update.offline_busy = Some(false);
            update.offline_status = Some("The meter disconnected".to_string());
        }
        self.catalog.clear();
        update.offline_rows = Some(Vec::new());
        update
    }

    fn poll(&mut self) -> FilesUpdate {
        let Some(capture) = &self.capture else {
            return FilesUpdate::default();
        };
        let elapsed = capture.started.elapsed();
        FilesUpdate {
            elapsed_seconds: Some(elapsed.as_secs().min(i32::MAX as u64) as i32),
            progress: Some(format!(
                "{} responses · {:.1} s",
                capture.responses,
                elapsed.as_secs_f64()
            )),
            ..FilesUpdate::default()
        }
    }

    fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        wait_for_meter(session, rate);
    }
}

/// Wait for the meter among those the page may use and connect to it;
/// replugging it needs no new permission.
fn wait_for_meter(session: &Session, rate: SampleRate) {
    if RECONNECTING.replace(true) {
        return;
    }
    let session = session.clone();
    let chosen = CHOSEN.get();
    wasm_bindgen_futures::spawn_local(async move {
        loop {
            km003c_lib::runtime::sleep(Duration::from_secs(1)).await;
            // Picked in the browser's dialog meanwhile: connected already.
            if CHOSEN.get() != chosen {
                break;
            }
            if let Some(device) = open_permitted().await {
                if CHOSEN.get() == chosen {
                    let _ = session.connect_device(device, rate);
                }
                break;
            }
        }
        RECONNECTING.set(false);
    });
}

thread_local! {
    /// Lets the next disconnection start waiting for the meter again.
    static RECONNECTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Counts meters picked in the browser's dialog, so waiting for the
    /// permitted one stops instead of connecting a second time.
    static CHOSEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The KM003C among the devices the page already has permission for, opened.
async fn open_permitted() -> Option<nusb::Device> {
    let info = nusb::list_devices()
        .await
        .ok()?
        .find(|d| d.vendor_id() == km003c_lib::device::VID && d.product_id() == km003c_lib::device::PID)?;
    km003c_lib::runtime::timeout(Duration::from_secs(10), async { info.open().await })
        .await
        .ok()?
        .ok()
}

/// Ask the browser for a KM003C, open it and connect. Called from a click:
/// the browser shows its device dialog only during a user gesture.
fn choose_meter(session: Session, rate: SampleRate, app: slint::Weak<App>) {
    wasm_bindgen_futures::spawn_local(async move {
        let filters = [nusb::DeviceSelector::all().with_vid_pid(km003c_lib::device::VID, km003c_lib::device::PID)];
        let opened = async {
            let info = nusb::request_device(&filters)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "No meter chosen".to_string())?;
            km003c_lib::runtime::timeout(Duration::from_secs(10), async { info.open().await })
                .await
                .map_err(|_| "The meter did not open in time".to_string())?
                .map_err(|error| error.to_string())
        }
        .await;
        match opened {
            Ok(device) => {
                live::show_status(&app, "Connecting…");
                CHOSEN.set(CHOSEN.get() + 1);
                let _ = session.connect_device(device, rate);
            }
            Err(error) => live::show_status(&app, error),
        }
    });
}

thread_local! {
    static APP: RefCell<Option<(App, chart::Shared)>> = const { RefCell::new(None) };
    /// Stores the settings while the page is open.
    static KEEPER: RefCell<Option<crate::preferences::Keeper>> = const { RefCell::new(None) };
}

// The settings live in localStorage, as the JSON the desktop keeps in a file.
// A browser that refuses storage, as in some private modes, keeps none.
#[wasm_bindgen(inline_js = "
const KEY = 'km003c-preferences';
export function loadPreferences() {
    try { return localStorage.getItem(KEY); } catch (_) { return null; }
}
export function savePreferences(json) {
    try { localStorage.setItem(KEY, json); return true; } catch (_) { return false; }
}
export function warn(message) { console.warn(message); }
")]
extern "C" {
    #[wasm_bindgen(js_name = loadPreferences)]
    fn load_preferences() -> Option<String>;
    #[wasm_bindgen(js_name = savePreferences)]
    fn store_preferences(json: &str) -> bool;
    #[wasm_bindgen(js_name = warn)]
    fn web_sys_warn(message: &str);
}

/// The settings kept from an earlier visit; the first visit gets the dark
/// theme, as the page always had.
fn stored_preferences() -> km003c_lib::Preferences {
    load_preferences()
        .and_then(|json| km003c_lib::Preferences::from_json(json.as_bytes()).ok())
        .unwrap_or_else(|| {
            let mut preferences = km003c_lib::Preferences::default();
            preferences.theme = km003c_lib::AppearanceTheme::Dark;
            preferences
        })
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    console_error_panic_hook::set_once();
    slint::BackendSelector::new()
        .require_wgpu_31(slint::wgpu_31::WGPUConfiguration::Automatic(
            slint_realtime_plot::required_wgpu_settings(CAPACITY, chart::SERIES.len()),
        ))
        .select()
        .map_err(|e| e.to_string())?;
    let app = App::new().map_err(|e| e.to_string())?;
    app.set_gpu_charts_available(true);
    let ui = app.global::<Chart>();
    ui.set_browser(true);
    ui.set_desktop(true);
    let preferences = stored_preferences();
    crate::preferences::apply(&app, &preferences);
    crate::about::install(&app, &SHARE_SERVER.with_borrow(Clone::clone));
    let live = Timeline::live(TimelineCapacity {
        samples: chart::LIVE_SAMPLES,
        ..TimelineCapacity::default()
    });
    let state = chart::install(&app, Some(live), &preferences);
    live::set_chart(state.clone());
    install_downloads(&state);
    chart::set_sharer(&state, FetchSharer);
    ui.on_open(open_capture_picker);
    app.global::<FilesTab>().set_tables_available(false);
    // The browser records captures only.
    app.global::<FilesTab>().set_recording_format_index(0);
    let keeper = crate::preferences::Keeper::new(&app, &state, preferences.clone(), |preferences| {
        match preferences.to_json() {
            Ok(json) if store_preferences(&json) => {}
            _ => web_sys_warn("Could not keep the settings in localStorage"),
        }
    });
    KEEPER.with(|cell| *cell.borrow_mut() = Some(keeper));

    // The meter: the session runs on the page's own executor.
    let (session, events) = Session::spawn();
    let (commands, command_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump = Pump::new(
        session.clone(),
        app.as_weak(),
        BrowserHost::default(),
        preferences.sample_rate,
        preferences.pd_trace_enabled,
        preferences.identify_in_captures,
    );
    km003c_lib::runtime::spawn(pump.run(events, command_rx));
    live::install_controls(&app, &session, &commands, &state);
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.global::<Meter>().on_reconnect(move || {
            let rate = weak
                .upgrade()
                .and_then(|app| {
                    SampleRate::ALL
                        .get(app.global::<Meter>().get_rate_index().max(0) as usize)
                        .copied()
                })
                .unwrap_or(SampleRate::Sps50);
            let _ = session.disconnect();
            choose_meter(session.clone(), rate, weak.clone());
        });
    }
    {
        let session = session.clone();
        let weak = app.as_weak();
        crate::firmware::install(
            &app,
            &session.clone(),
            std::rc::Rc::new(move || {
                let rate = weak
                    .upgrade()
                    .and_then(|app| {
                        SampleRate::ALL
                            .get(app.global::<Meter>().get_rate_index().max(0) as usize)
                            .copied()
                    })
                    .unwrap_or(SampleRate::Sps50);
                wait_for_meter(&session, rate);
            }),
        );
    }
    // A meter the page was allowed to use before connects without asking.
    {
        let session = session.clone();
        let weak = app.as_weak();
        let rate = preferences.sample_rate;
        wasm_bindgen_futures::spawn_local(async move {
            match open_permitted().await {
                Some(device) => {
                    live::show_status(&weak, "Connecting…");
                    let _ = session.connect_device(device, rate);
                }
                None => live::show_status(&weak, "Connect a KM003C to measure"),
            }
        });
    }
    let weak = app.as_weak();
    let chart = state.clone();
    let mut cache = None;
    app.window()
        .set_rendering_notifier(move |phase, gpu| {
            if matches!(phase, slint::RenderingState::BeforeRendering)
                && let Some(app) = weak.upgrade()
            {
                chart.borrow().render(&app, gpu, &mut cache);
            }
        })
        .map_err(|e| format!("{e:?}"))?;
    app.show().map_err(|e| e.to_string())?;
    APP.with(|slot| *slot.borrow_mut() = Some((app, state)));
    slint::run_event_loop().map_err(|e| e.to_string().into())
}
#[wasm_bindgen]
pub fn load_capture(name: &str, bytes: &[u8]) -> Result<(), JsValue> {
    APP.with(|slot| {
        let chart = slot.borrow();
        let (app, state) = chart.as_ref().ok_or("Chart is not ready")?;
        chart::load(app, state, name, bytes).map_err(Into::into)
    })
}
/// Tell the app whether the browser reaches USB devices (WebUSB); without
/// it the app opens captures and shared links only, and says so.
#[wasm_bindgen]
pub fn set_webusb(available: bool) {
    APP.with(|slot| {
        if let Some((app, _)) = slot.borrow().as_ref() {
            app.global::<Chart>().set_notice(if available {
                "".into()
            } else {
                "Limited mode: this browser cannot reach USB devices (it has no WebUSB), so it opens captures \
                 and shared links but cannot connect to a KM003C. Use Chrome, Edge or another Chromium-based \
                 browser to connect to the meter."
                    .into()
            });
        }
    });
}

/// Use another sharing service, such as a local test server.
#[wasm_bindgen]
pub fn set_share_server(server: &str) {
    if server.starts_with("http://") || server.starts_with("https://") {
        let server = server.trim_end_matches('/').to_string();
        APP.with(|slot| {
            if let Some((app, _)) = slot.borrow().as_ref() {
                crate::about::set_sharing(app, &server);
            }
        });
        SHARE_SERVER.with_borrow_mut(|current| *current = server);
    }
}

/// Open a shared capture from its link or id, and show `time` in it.
#[wasm_bindgen]
pub fn open_share(link: &str, time: Option<f64>) -> Result<(), JsValue> {
    APP.with(|slot| {
        let chart = slot.borrow();
        let (app, state) = chart.as_ref().ok_or("Chart is not ready")?;
        chart::open_link(app, state, link, time);
        Ok(())
    })
}

#[wasm_bindgen]
pub fn stats() -> String {
    APP.with(|slot| {
        let chart = slot.borrow();
        let Some((app, _)) = chart.as_ref() else {
            return String::new();
        };
        let ui = app.global::<Chart>();
        format!(
            "{} marks={} packets={} selected={} panel={} texture={:?} ticks={:?}",
            ui.get_name(),
            ui.get_marks().row_count(),
            ui.get_packets().row_count(),
            ui.get_selected_row(),
            ui.get_panel_open(),
            ui.get_waveform().size(),
            ui.get_ticks().iter().collect::<Vec<_>>()
        )
    })
}
