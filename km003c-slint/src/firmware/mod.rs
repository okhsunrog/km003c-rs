//! The Firmware tab: choose a package from the catalog or a file, check the
//! meter against it, and install it. The library validates the package,
//! checks the meter, reads the backup and flashes; this module only asks
//! and shows. The session keeps away from the meter meanwhile through a
//! [`km003c_lib::UsbReservation`].

mod io;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use km003c_lib::error::KMError;
use km003c_lib::firmware::catalog::{FirmwareCatalog, FirmwareCatalogClient, FirmwareDownload, FirmwareRelease};
use km003c_lib::firmware::{
    FirmwareDeviceCheck, FirmwareImage, FirmwareInstallProgress, FirmwareInstallResult, PreparedFirmwareUpdate,
    check_firmware_device,
};
use km003c_lib::{DeviceSelector, Session};
use slint::{ComponentHandle, ModelRc, VecModel};

#[cfg(not(target_arch = "wasm32"))]
pub use io::set_runtime;

use crate::{App, FirmwareTab, MenuItem};

/// Connects the session to the meter again after the tab released it.
pub type Reconnect = Rc<dyn Fn()>;

#[derive(Default)]
struct State {
    releases: Vec<FirmwareRelease>,
    image: Option<Arc<FirmwareImage>>,
    /// Where the package came from, for the package card.
    source: String,
    /// The package was opened from a file rather than the catalog.
    from_file: bool,
    check: Option<FirmwareDeviceCheck>,
    /// Counts package changes, so a check that finishes after the package
    /// was replaced is dropped.
    generation: u64,
    /// The serial number of the meter the session last connected to, to
    /// pick it when more than one is attached.
    serial: Option<String>,
    installing: bool,
}

impl State {
    fn selector(&self) -> DeviceSelector {
        self.serial
            .clone()
            .map_or(DeviceSelector::First, DeviceSelector::SerialNumber)
    }

    fn set_image(&mut self, image: FirmwareImage, source: String, from_file: bool) {
        self.image = Some(Arc::new(image));
        self.source = source;
        self.from_file = from_file;
        self.check = None;
        self.generation += 1;
    }
}

thread_local! {
    static STATE: RefCell<Option<Rc<RefCell<State>>>> = const { RefCell::new(None) };
}

/// Remember the meter the session connected to: the tab checks and installs
/// on that one when several are attached. Called on the UI thread.
pub fn set_meter_serial(serial: &str) {
    let serial = serial.trim();
    if serial.is_empty() {
        return;
    }
    STATE.with(|state| {
        if let Some(state) = state.borrow().as_ref() {
            state.borrow_mut().serial = Some(serial.to_owned());
        }
    });
}

/// Set while the installation itself runs on the Tokio runtime. Unlike the
/// UI state, it outlives the window: on Android a theme change recreates the
/// activity and ends the event loop, while the flash goes on.
static INSTALL_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Clears [`INSTALL_RUNNING`] however the installation ends.
struct InstallRunning;

impl InstallRunning {
    fn start() -> Self {
        INSTALL_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

impl Drop for InstallRunning {
    fn drop(&mut self) {
        INSTALL_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Wait, up to `limit`, for an installation to finish before the runtime it
/// runs on shuts down; stopping it halfway would leave the meter in its
/// bootloader with a partial image.
#[cfg(not(target_arch = "wasm32"))]
pub fn wait_for_install(limit: std::time::Duration) {
    let deadline = std::time::Instant::now() + limit;
    while INSTALL_RUNNING.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Whether an installation runs, so the window must stay open.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub fn installing() -> bool {
    STATE.with(|state| state.borrow().as_ref().is_some_and(|state| state.borrow().installing))
}

/// Runs a task of the tab on the UI thread's executor.
fn local(task: impl Future<Output = ()> + 'static) {
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(task);
    #[cfg(not(target_arch = "wasm32"))]
    slint::spawn_local(task).expect("called on the Slint event loop");
}

pub fn install(app: &App, session: &Session, reconnect: Reconnect) {
    let state = Rc::new(RefCell::new(State::default()));
    STATE.with(|cell| *cell.borrow_mut() = Some(state.clone()));
    let tab = app.global::<FirmwareTab>();
    tab.set_files_available(io::HAS_FILES);

    {
        let weak = app.as_weak();
        let state = state.clone();
        tab.on_load_catalog(move || {
            let Some(app) = weak.upgrade() else { return };
            begin(&app, "Loading the firmware catalog…");
            let weak = weak.clone();
            let state = state.clone();
            local(async move {
                let result = io::offload(catalog()).await.unwrap_or_else(stopped);
                let Some(app) = weak.upgrade() else { return };
                match result {
                    Ok(catalog) => {
                        let mut status = format!(
                            "{} firmware builds from the {}",
                            catalog.releases().len(),
                            catalog.source().label()
                        );
                        if let Some(reason) = catalog.fallback_reason() {
                            status.push_str(&format!("; the official catalog is unavailable: {reason}"));
                        }
                        state.borrow_mut().releases = catalog.releases().to_vec();
                        show_releases(&app, &state.borrow().releases);
                        end(&app, status);
                    }
                    Err(error) => end(&app, format!("Could not load the catalog: {error}")),
                }
            });
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        tab.on_release_selected(move |index| {
            let Some(app) = weak.upgrade() else { return };
            let notes = usize::try_from(index)
                .ok()
                .and_then(|index| state.borrow().releases.get(index).map(|r| r.notes().to_owned()))
                .unwrap_or_default();
            app.global::<FirmwareTab>().set_release_notes(notes.into());
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        tab.on_download(move || {
            let Some(app) = weak.upgrade() else { return };
            let index = app.global::<FirmwareTab>().get_release_index();
            let Some(release) = usize::try_from(index)
                .ok()
                .and_then(|index| state.borrow().releases.get(index).cloned())
            else {
                return;
            };
            begin(&app, format!("Downloading and checking {}…", release.version));
            let weak = weak.clone();
            let state = state.clone();
            local(async move {
                let result = io::offload(download(release)).await.unwrap_or_else(stopped);
                let Some(app) = weak.upgrade() else { return };
                match result {
                    Ok(download) => {
                        let mut source = download.source().label().to_owned();
                        let mut status = "Package checked. Check the meter next.".to_owned();
                        if let Some(reason) = download.fallback_reason() {
                            source.push_str(" (fallback)");
                            status.push_str(&format!(" The official download is unavailable: {reason}"));
                        }
                        state.borrow_mut().set_image(download.into_parts().1, source, false);
                        show_package(&app, &state.borrow());
                        end(&app, status);
                    }
                    Err(error) => end(&app, format!("Could not download the package: {error}")),
                }
            });
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        tab.on_open_file(move || {
            let Some(app) = weak.upgrade() else { return };
            begin(&app, "Choose a .mencrypt package");
            let weak = weak.clone();
            let state = state.clone();
            local(async move {
                let result = io::pick_package().await;
                let Some(app) = weak.upgrade() else { return };
                match result {
                    Ok(Some(image)) => {
                        state.borrow_mut().set_image(image, "a file".to_owned(), true);
                        show_package(&app, &state.borrow());
                        end(&app, "Package checked. Check the meter next.");
                    }
                    Ok(None) => end(&app, ""),
                    Err(error) => end(&app, format!("Could not open the package: {error}")),
                }
            });
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        let session = session.clone();
        let reconnect = reconnect.clone();
        tab.on_check(move || {
            let Some(app) = weak.upgrade() else { return };
            let (image, selector, generation) = {
                let state = state.borrow();
                let Some(image) = state.image.clone() else { return };
                (image, state.selector(), state.generation)
            };
            state.borrow_mut().check = None;
            show_package(&app, &state.borrow());
            begin(&app, "Checking the meter…");
            let weak = weak.clone();
            let state = state.clone();
            let session = session.clone();
            let reconnect = reconnect.clone();
            local(async move {
                let result = io::offload(async move {
                    let reservation = session.reserve_usb().await.map_err(|e| e.to_string())?;
                    let check = check_firmware_device(&image, selector).await.map_err(describe);
                    drop(reservation);
                    check
                })
                .await
                .unwrap_or_else(stopped);
                reconnect();
                let Some(app) = weak.upgrade() else { return };
                if state.borrow().generation != generation {
                    end(&app, "");
                    return;
                }
                match result {
                    Ok(check) => {
                        state.borrow_mut().check = Some(check);
                        show_package(&app, &state.borrow());
                        end(&app, "The meter takes this package. Review the installation next.");
                    }
                    Err(error) => end(&app, format!("Check failed: {error}")),
                }
            });
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        let session = session.clone();
        tab.on_install(move || {
            let Some(app) = weak.upgrade() else { return };
            let tab = app.global::<FirmwareTab>();
            tab.set_confirm(false);
            let (image, check) = {
                let state = state.borrow();
                let (Some(image), Some(check)) = (state.image.clone(), state.check.clone()) else {
                    return;
                };
                (image, check)
            };
            let backup_name = check
                .backup_file_name()
                .filter(|_| io::HAS_FILES && tab.get_save_backup());
            state.borrow_mut().installing = true;
            tab.set_installing(true);
            begin(
                &app,
                if backup_name.is_some() {
                    "Choose where to save the backup"
                } else {
                    "Installing…"
                },
            );
            let weak = weak.clone();
            let state = state.clone();
            let session = session.clone();
            let reconnect = reconnect.clone();
            local(async move {
                let result = install_firmware(&weak, session, image, check, backup_name).await;
                state.borrow_mut().installing = false;
                if !matches!(result, Ok(None)) {
                    state.borrow_mut().check = None;
                }
                reconnect();
                let Some(app) = weak.upgrade() else { return };
                app.global::<FirmwareTab>().set_installing(false);
                show_package(&app, &state.borrow());
                end(
                    &app,
                    match result {
                        Ok(Some(result)) => format!(
                            "Installed {} ({}) and verified all {} bytes",
                            result.firmware.version, result.firmware.date, result.bytes_verified
                        ),
                        Ok(None) => "Installation canceled before anything was written".to_owned(),
                        Err(error) => format!("Installation failed: {error}"),
                    },
                );
            });
        });
    }
}

/// Save the backup where the user chooses, then hand the meter to the library:
/// it reads the backup, flashes, restarts the meter and reads the firmware
/// back. `None` when the user cancels choosing the backup's file.
async fn install_firmware(
    app: &slint::Weak<App>,
    session: Session,
    image: Arc<FirmwareImage>,
    check: FirmwareDeviceCheck,
    backup_name: Option<String>,
) -> Result<Option<FirmwareInstallResult>, String> {
    let destination = match backup_name {
        Some(name) => match io::pick_backup(name).await? {
            Some(destination) => Some(destination),
            None => return Ok(None),
        },
        None => None,
    };
    show_status(app, "Installing…");
    let weak = app.clone();
    io::offload(async move {
        let _running = InstallRunning::start();
        let _unload = km003c_lib::runtime::UnloadGuard::new();
        let reservation = session.reserve_usb().await.map_err(|e| e.to_string())?;
        let progress = move |progress: FirmwareInstallProgress| {
            let _ = weak.upgrade_in_event_loop(move |app| show_progress(&app, progress));
        };
        let backup = destination.is_some();
        let prepared = PreparedFirmwareUpdate::prepare_reviewed((*image).clone(), &check, backup, progress.clone())
            .await
            .map_err(describe)?;
        let result = prepared
            .install(
                move |backup| async move {
                    let destination = destination
                        .ok_or_else(|| KMError::Protocol("the meter needs a backup now; check it again".into()))?;
                    destination.save(backup.data()).await.map_err(KMError::Protocol)
                },
                progress,
            )
            .await
            .map_err(describe);
        drop(reservation);
        result.map(Some)
    })
    .await
    .unwrap_or_else(stopped)
}

async fn catalog() -> Result<FirmwareCatalog, String> {
    FirmwareCatalogClient::new()
        .map_err(|e| e.to_string())?
        .fetch()
        .await
        .map_err(|e| e.to_string())
}

async fn download(release: FirmwareRelease) -> Result<FirmwareDownload, String> {
    FirmwareCatalogClient::new()
        .map_err(|e| e.to_string())?
        .download(&release)
        .await
        .map_err(|e| e.to_string())
}

fn stopped<T>() -> Result<T, String> {
    Err("the task stopped".to_owned())
}

fn describe(error: KMError) -> String {
    match error {
        #[cfg(target_arch = "wasm32")]
        KMError::DeviceNotFound => {
            "no KM003C found. Connect it once first, so the browser lets the page use it".to_owned()
        }
        error => error.to_string(),
    }
}

fn begin(app: &App, status: impl Into<slint::SharedString>) {
    let tab = app.global::<FirmwareTab>();
    tab.set_busy(true);
    tab.set_has_progress(false);
    tab.set_status(status.into());
}

fn end(app: &App, status: impl Into<slint::SharedString>) {
    let tab = app.global::<FirmwareTab>();
    tab.set_busy(false);
    tab.set_has_progress(false);
    tab.set_status(status.into());
}

fn show_status(app: &slint::Weak<App>, status: &'static str) {
    if let Some(app) = app.upgrade() {
        app.global::<FirmwareTab>().set_status(status.into());
    }
}

fn show_progress(app: &App, progress: FirmwareInstallProgress) {
    let tab = app.global::<FirmwareTab>();
    tab.set_has_progress(true);
    tab.set_stage(progress.stage.to_string().into());
    tab.set_progress(if progress.total_bytes == 0 {
        0.0
    } else {
        (progress.bytes_done as f32 / progress.total_bytes as f32).clamp(0.0, 1.0)
    });
    tab.set_progress_text(format!("{} of {} bytes", progress.bytes_done, progress.total_bytes).into());
}

fn show_releases(app: &App, releases: &[FirmwareRelease]) {
    let items: Vec<MenuItem> = releases
        .iter()
        .map(|release| MenuItem {
            text: format!("{} · {}", release.version, release.date).into(),
            trailing_text: match (release.latest, release.stable) {
                (true, _) => "latest",
                (false, true) => "stable",
                _ => "",
            }
            .into(),
            enabled: true,
            ..Default::default()
        })
        .collect();
    let tab = app.global::<FirmwareTab>();
    tab.set_releases(ModelRc::new(VecModel::from(items)));
    let index = if releases.is_empty() { -1 } else { 0 };
    tab.set_release_index(index);
    tab.invoke_release_selected(index);
}

fn show_package(app: &App, state: &State) {
    let tab = app.global::<FirmwareTab>();
    match &state.image {
        Some(image) => {
            let metadata = image.metadata();
            tab.set_package_title(format!("{} {} · {}", metadata.model, metadata.version, metadata.date).into());
            tab.set_package_details(
                format!(
                    "{} bytes · CRC32 {:08X} · from {}",
                    metadata.size, metadata.crc32, state.source
                )
                .into(),
            );
            // A catalog build's notes show under the build list already.
            let notes = if state.from_file { metadata.notes().trim() } else { "" };
            tab.set_package_notes(notes.into());
        }
        None => {
            tab.set_package_title("".into());
            tab.set_package_details("".into());
            tab.set_package_notes("".into());
        }
    }
    match (&state.check, &state.image) {
        (Some(check), Some(image)) => {
            tab.set_checked(true);
            tab.set_meter_text(format!("Meter {} · hardware {}", check.serial(), check.info.hw_version).into());
            tab.set_change_text(check.change_label(image.metadata()).into());
            tab.set_backup_possible(io::HAS_FILES && check.installed.is_some());
        }
        _ => {
            tab.set_checked(false);
            tab.set_meter_text("".into());
            tab.set_change_text("".into());
            tab.set_backup_possible(false);
        }
    }
}
