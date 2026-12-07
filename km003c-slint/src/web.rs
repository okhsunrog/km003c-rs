use std::cell::RefCell;

use crate::{App, CAPACITY, Viewer, viewer};
use slint::{ComponentHandle, Model};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = "
export function open_capture_picker() { document.getElementById('file').click(); }
export function download(name, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = Object.assign(document.createElement('a'), { href: url, download: name });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}")]
extern "C" {
    fn open_capture_picker();
    fn download(name: &str, bytes: &[u8]);
}

/// Save selected parts as browser downloads.
fn install_downloads(state: &viewer::Shared) {
    viewer::set_saver(state, |app, part| {
        let sink = std::io::Cursor::new(Vec::new());
        let written = km003c_lib::capture::CaptureWriter::new(sink, &part.metadata, false).and_then(|mut writer| {
            writer.write_capture(&part)?;
            writer.finish()
        });
        match written {
            Ok(sink) => download("km003c-part.km003c", &sink.into_inner()),
            Err(error) => app
                .global::<Viewer>()
                .set_status(format!("Could not save: {error}").into()),
        }
    });
}

thread_local! {
    static APP: RefCell<Option<(App, viewer::Shared)>> = const { RefCell::new(None) };
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    console_error_panic_hook::set_once();
    slint::BackendSelector::new()
        .require_wgpu_31(slint::wgpu_31::WGPUConfiguration::Automatic(
            slint_realtime_plot::required_wgpu_settings(CAPACITY, viewer::SERIES.len()),
        ))
        .select()
        .map_err(|e| e.to_string())?;
    let app = App::new().map_err(|e| e.to_string())?;
    app.set_pd_hide_good_crc(true);
    app.set_theme_index(2);
    app.set_gpu_charts_available(true);
    let ui = app.global::<Viewer>();
    ui.set_browser(true);
    ui.set_desktop(true);
    let state = viewer::install(&app, None, &km003c_lib::Preferences::default().chart_series);
    install_downloads(&state);
    ui.on_open(|| open_capture_picker());
    let weak = app.as_weak();
    let viewer = state.clone();
    let mut cache = None;
    app.window()
        .set_rendering_notifier(move |phase, gpu| {
            if matches!(phase, slint::RenderingState::BeforeRendering)
                && let Some(app) = weak.upgrade()
            {
                viewer.borrow().render(&app, gpu, &mut cache);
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
        let viewer = slot.borrow();
        let (app, state) = viewer.as_ref().ok_or("Viewer is not ready")?;
        viewer::load(app, state, name, bytes).map_err(Into::into)
    })
}
#[wasm_bindgen]
pub fn stats() -> String {
    APP.with(|slot| {
        let viewer = slot.borrow();
        let Some((app, _)) = viewer.as_ref() else {
            return String::new();
        };
        let ui = app.global::<Viewer>();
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
