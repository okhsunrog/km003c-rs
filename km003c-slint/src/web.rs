use std::cell::RefCell;
use std::io::Cursor;
use std::time::Duration;

use crate::live::{self, Pump};
use crate::recordings::{Host, unix_seconds};
use crate::{App, CAPACITY, Chart, FilesTab, Meter, OfflineRow, chart};
use km003c_lib::capture::CAPTURE_EXTENSION;
use km003c_lib::runtime::UnloadGuard;
use km003c_lib::{SampleRate, Session, Timeline, TimelineCapacity};
use slint::{ComponentHandle, Model};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = "
export function open_capture_picker() { document.getElementById('file').click(); }
export function on_page_hide(callback) {
    // Mobile browsers may close a hidden page without a pagehide.
    addEventListener('pagehide', () => callback());
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'hidden') callback();
    });
}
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
    /// Call `callback` whenever the page is hidden or left.
    fn on_page_hide(callback: &Closure<dyn FnMut()>);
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

/// Save files as downloads.
fn install_downloads(state: &chart::Shared) {
    chart::set_saver(state, |app, file| {
        let ui = app.global::<Chart>();
        ui.set_status(format!("Writing {}…", file.name).into());
        let shown = ui.get_name();
        let weak = app.as_weak();
        wasm_bindgen_futures::spawn_local(async move {
            // Let the page show that before the work holds it.
            km003c_lib::runtime::sleep(Duration::from_millis(50)).await;
            let mut out = Cursor::new(Vec::new());
            let status = match (file.write)(&mut out) {
                Ok(written) => {
                    download(&file.name, &out.into_inner());
                    format!("Downloaded {written} as {}", file.name)
                }
                Err(error) => format!("Could not save {}: {error}", file.name),
            };
            let Some(app) = weak.upgrade() else { return };
            app.global::<Chart>().set_status(status.into());
            if file.whole {
                KEPT.with_borrow_mut(|kept| {
                    if let Some(kept) = kept.iter_mut().find(|kept| kept.name == shown.as_str()) {
                        kept.unsaved = None;
                    }
                });
                app.global::<FilesTab>().invoke_captures_refresh();
            }
        });
    });
}

/// A capture recorded since the page opened, which only the page has until
/// it is saved.
struct Kept {
    name: String,
    bytes: Vec<u8>,
    /// Has the browser ask before the page closes.
    unsaved: Option<UnloadGuard>,
}

thread_local! {
    /// The captures recorded since the page opened, the newest last.
    static KEPT: RefCell<Vec<Kept>> = const { RefCell::new(Vec::new()) };
}

/// The Files tab's list of the captures the page keeps.
fn install_capture_list(app: &App) {
    let files = app.global::<FilesTab>();
    let weak = app.as_weak();
    files.on_captures_refresh(move || {
        let Some(app) = weak.upgrade() else { return };
        let rows: Vec<_> = KEPT.with_borrow(|kept| {
            kept.iter()
                .rev()
                .map(|kept| OfflineRow {
                    name: kept.name.as_str().into(),
                    detail: format!(
                        "{:.1} KB · {}",
                        kept.bytes.len() as f64 / 1024.,
                        if kept.unsaved.is_some() {
                            "not saved yet"
                        } else {
                            "saved"
                        }
                    )
                    .into(),
                })
                .collect()
        });
        app.global::<FilesTab>()
            .set_capture_rows(slint::ModelRc::new(slint::VecModel::from(rows)));
    });
    files.on_recorded(|name| show_kept(|kept| kept.iter().find(|kept| kept.name == name.as_str())));
    let weak = app.as_weak();
    files.on_capture_open(move |index| {
        show_kept(|kept| kept.iter().rev().nth(index.max(0) as usize));
        if let Some(app) = weak.upgrade() {
            app.set_tab(0);
        }
    });
}

/// Show a capture the page keeps on the chart.
fn show_kept(find: impl FnOnce(&[Kept]) -> Option<&Kept>) {
    KEPT.with_borrow(|kept| {
        if let Some(kept) = find(kept) {
            APP.with(|slot| {
                if let Some((app, state)) = slot.borrow().as_ref() {
                    let _ = chart::load(app, state, &kept.name, &kept.bytes, Some(keep_in_page(&kept.name)));
                }
            });
        }
    });
}

/// Keep a recording's marks in the one the page keeps, which then needs
/// saving again.
fn keep_in_page(name: &str) -> chart::Keep {
    let name = name.to_string();
    std::sync::Arc::new(move |app, whole, done| {
        let result = whole.into_bytes().and_then(|bytes| {
            KEPT.with_borrow_mut(|kept| {
                let kept = kept.iter_mut().find(|kept| kept.name == name);
                let kept = kept.ok_or("the page does not have it any more")?;
                kept.bytes = bytes.to_vec();
                kept.unsaved = Some(UnloadGuard::new());
                Ok(bytes)
            })
        });
        done(app, result);
    })
}

/// Recordings in memory, and the meter found again among those the page may
/// already use.
struct BrowserHost;

impl Host for BrowserHost {
    type Sink = Cursor<Vec<u8>>;

    fn create(&mut self) -> Result<(String, Self::Sink), String> {
        let name = format!("km003c-live-{}.{CAPTURE_EXTENSION}", unix_seconds());
        Ok((name, Cursor::default()))
    }

    fn keep(&mut self, name: &str, sink: Self::Sink, responses: u64) -> Result<String, String> {
        KEPT.with_borrow_mut(|kept| {
            kept.push(Kept {
                name: name.to_string(),
                bytes: sink.into_inner(),
                unsaved: Some(UnloadGuard::new()),
            });
        });
        Ok(format!(
            "Recorded {responses} responses; save them before you close the page"
        ))
    }

    fn mark_again(&mut self, name: &str, marks: &[km003c_lib::capture::CapturedMarker]) -> Result<(), String> {
        KEPT.with_borrow_mut(|kept| {
            let Some(kept) = kept.iter_mut().find(|kept| kept.name == name) else {
                return Err("the page does not have it any more".to_string());
            };
            kept.bytes = km003c_lib::capture::replace_markers(&kept.bytes, marks).map_err(|error| error.to_string())?;
            Ok(())
        })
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
    install_capture_list(&app);
    chart::set_sharer(&state, FetchSharer);
    ui.on_open(open_capture_picker);
    let keeper = crate::preferences::Keeper::new(&app, &state, preferences.clone(), |preferences| {
        match preferences.to_json() {
            Ok(json) if store_preferences(&json) => {}
            _ => web_sys_warn("Could not keep the settings in localStorage"),
        }
    });
    KEEPER.with(|cell| *cell.borrow_mut() = Some(keeper));
    // The keeper stores changes every two seconds; a tab closed sooner
    // would lose them, so they are stored as the page goes away too.
    let store = Closure::<dyn FnMut()>::new(|| {
        KEEPER.with(|cell| {
            if let Some(keeper) = cell.borrow().as_ref() {
                keeper.store_now();
            }
        });
    });
    on_page_hide(&store);
    store.forget();

    // The meter: the session runs on the page's own executor. A demo plays
    // a capture the page fetched in its place.
    let replay = demo_capture();
    let replaying = replay.is_some();
    if replaying {
        app.global::<Meter>().set_replay("Demo".into());
    }
    let (session, events) = match replay {
        Some(capture) => Session::replay(capture, km003c_lib::session::ReplayOptions::default()),
        None => Session::spawn(),
    };
    let (commands, command_rx) = tokio::sync::mpsc::unbounded_channel();
    let pump = Pump::new(
        session.clone(),
        app.as_weak(),
        BrowserHost,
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
            if replaying {
                // A demo starts over.
                let _ = session.connect(rate, false);
            } else {
                choose_meter(session.clone(), rate, weak.clone());
            }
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
    if !replaying {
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
/// The capture the page fetched for a demo (`window.km003cReplay`), if it
/// did and it reads.
fn demo_capture() -> Option<km003c_lib::capture::Capture> {
    let window = web_sys_window()?;
    let replay = js_sys::Reflect::get(&window, &"km003cReplay".into()).ok()?;
    if replay.is_undefined() {
        return None;
    }
    let bytes = js_sys::Reflect::get(&replay, &"bytes".into()).ok()?;
    let bytes = js_sys::Uint8Array::new(&bytes).to_vec();
    match km003c_lib::capture::Capture::read(&bytes) {
        Ok(capture) => Some(capture),
        Err(error) => {
            web_sys_warn(&format!("The demo recording does not read: {error}"));
            None
        }
    }
}

fn web_sys_window() -> Option<JsValue> {
    js_sys::Reflect::get(&js_sys::global(), &"window".into())
        .ok()
        .filter(|window| !window.is_undefined())
}

#[wasm_bindgen]
pub fn load_capture(name: &str, bytes: &[u8]) -> Result<(), JsValue> {
    APP.with(|slot| {
        let chart = slot.borrow();
        let (app, state) = chart.as_ref().ok_or("Chart is not ready")?;
        chart::load(app, state, name, bytes, None).map_err(Into::into)
    })
}
/// Tell the app whether the browser reaches USB devices (WebUSB); without
/// it the app opens captures and shared links only, and says so.
#[wasm_bindgen]
pub fn set_webusb(available: bool) {
    APP.with(|slot| {
        if let Some((app, _)) = slot.borrow().as_ref() {
            let demo = if app.global::<Meter>().get_replay().is_empty() {
                ""
            } else {
                " What plays here is a recorded example, not a meter."
            };
            app.global::<Chart>().set_notice(if available {
                "".into()
            } else {
                format!(
                    "Limited mode: this browser cannot reach USB devices (it has no WebUSB), so it opens recordings \
                     and shared links but cannot connect to a KM003C.{demo} Use Chrome, Edge or another \
                     Chromium-based browser to connect to the meter."
                )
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
