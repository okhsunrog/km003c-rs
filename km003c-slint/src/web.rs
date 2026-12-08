use std::cell::RefCell;

use crate::{App, CAPACITY, Chart, chart};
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

thread_local! {
    static APP: RefCell<Option<(App, chart::Shared)>> = const { RefCell::new(None) };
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
    app.set_pd_hide_good_crc(true);
    app.set_theme_index(2);
    app.set_gpu_charts_available(true);
    let ui = app.global::<Chart>();
    ui.set_browser(true);
    ui.set_desktop(true);
    let state = chart::install(&app, None, &km003c_lib::Preferences::default().chart_series);
    install_downloads(&state);
    chart::set_sharer(&state, FetchSharer);
    ui.on_open(open_capture_picker);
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
        SHARE_SERVER.with_borrow_mut(|current| *current = server.trim_end_matches('/').to_string());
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
#[wasm_bindgen]
pub async fn sample_meter() -> Result<String, JsValue> {
    use km003c_lib::device::{DeviceConfig, KM003C, PID, VID};
    use km003c_lib::uom::si::{electric_current::ampere, electric_potential::volt};
    let filter = nusb::DeviceSelector::all().with_vid_pid(VID, PID);
    let info = nusb::request_device(&[filter])
        .await
        .map_err(|e| e.to_string())?
        .ok_or("No meter selected")?;
    let dev = info.open().await.map_err(|e| e.to_string())?;
    let mut meter = KM003C::from_device(dev, DeviceConfig::vendor())
        .await
        .map_err(|e| e.to_string())?;
    let sample = meter.request_adc_data().await.map_err(|e| e.to_string())?;
    Ok(format!(
        "VBUS {:.3} V · IBUS {:.3} A",
        sample.vbus.get::<volt>(),
        sample.ibus.get::<ampere>()
    ))
}
