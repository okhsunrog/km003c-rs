//! The About tile: what this build is, what it draws with, and a text of it
//! all for a bug report.

use std::cell::RefCell;
use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{About, App, InfoRow, Meter};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const COMMIT: &str = env!("KM003C_COMMIT");
pub const BUILD_DATE: &str = env!("KM003C_BUILD_DATE");
pub const SLINT: &str = env!("KM003C_SLINT_REV");

thread_local! {
    /// The rows, and the GPU once the chart has its device.
    static ROWS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    static GPU_NOTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Where the app runs.
fn platform() -> String {
    if cfg!(target_arch = "wasm32") {
        "Browser".into()
    } else {
        let os = match std::env::consts::OS {
            "linux" => "Linux",
            "android" => "Android",
            "macos" => "macOS",
            "windows" => "Windows",
            other => other,
        };
        format!("{os} {}", std::env::consts::ARCH)
    }
}

/// What draws the interface, and how the chart reduces its data.
fn rendering() -> (&'static str, &'static str) {
    let interface = if cfg!(target_arch = "wasm32") {
        "FemtoVG on wgpu"
    } else {
        "Skia"
    };
    let chart = if cfg!(feature = "plot-webgl") {
        "WebGL 2 path: the CPU finds each column's extremes"
    } else {
        "GPU compute: min/max envelopes on the GPU"
    };
    (interface, chart)
}

/// Show the build in the About tile, with the share service in use.
pub fn install(app: &App, share_server: &str) {
    let (interface, chart) = rendering();
    let rows = vec![
        ("Version".to_owned(), format!("{VERSION} · {COMMIT} · {BUILD_DATE}")),
        ("Platform".to_owned(), platform()),
        ("Interface".to_owned(), interface.to_owned()),
        ("Chart".to_owned(), chart.to_owned()),
        ("Graphics".to_owned(), "Not drawn yet".to_owned()),
        ("Slint".to_owned(), SLINT.to_owned()),
        ("Sharing".to_owned(), share_server.to_owned()),
    ];
    ROWS.with_borrow_mut(|stored| *stored = rows);
    show(app);
    let weak = app.as_weak();
    app.global::<About>().on_info_text(move || {
        let Some(app) = weak.upgrade() else {
            return SharedString::default();
        };
        info_text(&app).into()
    });
    app.global::<About>().on_open_url(open_url);
}

/// Open a link where Slint's backend cannot: on Android through the
/// activity, as `webbrowser` does.
#[cfg(target_os = "android")]
fn open_url(url: SharedString) -> bool {
    webbrowser::open(&url).is_ok()
}

#[cfg(not(target_os = "android"))]
fn open_url(_url: SharedString) -> bool {
    false
}

/// The share service in use, when it changes after start.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn set_sharing(app: &App, server: &str) {
    ROWS.with_borrow_mut(|rows| {
        if let Some(row) = rows.iter_mut().find(|(label, _)| label == "Sharing") {
            row.1 = server.to_owned();
        }
    });
    show(app);
}

/// Whether the GPU is in the tile already.
pub fn gpu_noted() -> bool {
    GPU_NOTED.get()
}

/// The graphics the chart draws with, the first time it gets its device:
/// wgpu's backend by its name, such as `Vulkan`, and the adapter's.
pub fn note_gpu(app: &App, backend: &str, adapter: &str) {
    if GPU_NOTED.replace(true) {
        return;
    }
    let backend = match backend {
        "BrowserWebGpu" => "WebGPU",
        "Gl" if cfg!(target_arch = "wasm32") => "WebGL 2",
        "Gl" => "OpenGL",
        "Dx12" => "Direct3D 12",
        other => other,
    };
    let graphics = if adapter.is_empty() {
        backend.to_owned()
    } else {
        format!("{backend} · {adapter}")
    };
    ROWS.with_borrow_mut(|rows| {
        if let Some(row) = rows.iter_mut().find(|(label, _)| label == "Graphics") {
            row.1 = graphics;
        }
    });
    show(app);
}

fn show(app: &App) {
    let rows: Vec<InfoRow> = ROWS.with_borrow(|rows| {
        rows.iter()
            .map(|(label, value)| InfoRow {
                label: label.as_str().into(),
                value: value.as_str().into(),
            })
            .collect()
    });
    app.global::<About>()
        .set_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
}

/// Everything in the tile, and the meter when one is connected, as text.
fn info_text(app: &App) -> String {
    let mut text = String::from("km003c-rs\n");
    ROWS.with_borrow(|rows| {
        for (label, value) in rows {
            text.push_str(&format!("{label}: {value}\n"));
        }
    });
    let meter = app.global::<Meter>().get_device();
    if !meter.is_empty() {
        text.push_str(&format!("Meter: {meter}\n"));
    }
    text
}
