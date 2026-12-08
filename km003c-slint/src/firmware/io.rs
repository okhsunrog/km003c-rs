//! Where packages come from and backups go: file dialogs on the desktop, the
//! browser's file pickers on the web. The checks and the installation are
//! the library's.

use km003c_lib::firmware::FirmwareImage;

/// Runs the work of a task: on the Tokio runtime on the desktop and Android,
/// so the UI thread stays free, and on the page's executor in the browser.
/// `None` when the runtime dropped the task.
#[cfg(not(target_arch = "wasm32"))]
pub async fn offload<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> Option<T> {
    RUNTIME
        .with(|runtime| runtime.get().cloned())
        .expect("firmware::set_runtime is called at start")
        .spawn(work)
        .await
        .ok()
}

#[cfg(target_arch = "wasm32")]
pub async fn offload<T: 'static>(work: impl Future<Output = T> + 'static) -> Option<T> {
    Some(work.await)
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static RUNTIME: std::cell::OnceCell<tokio::runtime::Handle> = const { std::cell::OnceCell::new() };
}

/// The runtime tasks of the Firmware tab run on.
#[cfg(not(target_arch = "wasm32"))]
pub fn set_runtime(runtime: tokio::runtime::Handle) {
    RUNTIME.with(|cell| {
        let _ = cell.set(runtime);
    });
}

/// Whether a package can be opened from a file and a backup saved to one.
/// Android has no file dialogs; it installs from the catalog only.
pub const HAS_FILES: bool = !cfg!(target_os = "android");

/// Ask for a `.mencrypt` package and read it. `None` when the user cancels.
#[cfg(all(not(target_arch = "wasm32"), not(target_os = "android")))]
pub async fn pick_package() -> Result<Option<FirmwareImage>, String> {
    offload(async {
        tokio::task::spawn_blocking(|| {
            let Some(path) = rfd::FileDialog::new()
                .add_filter("Firmware package", &["mencrypt"])
                .pick_file()
            else {
                return Ok(None);
            };
            let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
            FirmwareImage::read(file).map(Some).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    })
    .await
    .unwrap_or(Ok(None))
}

#[cfg(target_os = "android")]
pub async fn pick_package() -> Result<Option<FirmwareImage>, String> {
    Err("Opening a package from a file needs the desktop app or the browser".into())
}

/// Where a backup of the installed application goes.
#[cfg(not(target_arch = "wasm32"))]
pub struct BackupDestination(std::path::PathBuf);

/// Ask where to save the backup named `name`. `None` when the user cancels.
#[cfg(all(not(target_arch = "wasm32"), not(target_os = "android")))]
pub async fn pick_backup(name: String) -> Result<Option<BackupDestination>, String> {
    offload(async move {
        tokio::task::spawn_blocking(move || {
            rfd::FileDialog::new()
                .set_title("Save a backup of the installed firmware")
                .set_file_name(&name)
                .add_filter("Application backup", &["bin"])
                .save_file()
                .map(BackupDestination)
        })
        .await
        .ok()
        .flatten()
    })
    .await
    .flatten()
    .map_or(Ok(None), |destination| Ok(Some(destination)))
}

#[cfg(target_os = "android")]
pub async fn pick_backup(_name: String) -> Result<Option<BackupDestination>, String> {
    Err("Saving a backup needs the desktop app or the browser".into())
}

#[cfg(not(target_arch = "wasm32"))]
impl BackupDestination {
    /// Write the backup to a new file; an existing file is never replaced.
    pub async fn save(self, bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.0)
            .map_err(|e| format!("Cannot create the backup (choose a new file name): {e}"))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("Cannot save the backup: {e}"))
    }
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::*;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    // The pickers must start from the click. The save picker returns a
    // writable handle: a download link could not tell whether the backup
    // was stored.
    #[wasm_bindgen(inline_js = "
export function firmwareOpen() {
    return new Promise((resolve, reject) => {
        const input = document.createElement('input'); input.type = 'file'; input.accept = '.mencrypt';
        input.oncancel = () => resolve(null);
        input.onchange = async () => {
            try {
                const file = input.files[0];
                if (!file) return resolve(null);
                if (file.size > 2097152) throw new Error('The package is larger than 2 MiB');
                resolve(new Uint8Array(await file.arrayBuffer()));
            } catch (e) { reject(e); }
        };
        input.click();
    });
}
export async function firmwareBackupPicker(name) {
    if (!window.showSaveFilePicker) throw new Error('Saving a backup needs a Chromium-based browser or the desktop app.');
    try {
        return await window.showSaveFilePicker({suggestedName: name, types: [{description: 'Application backup', accept: {'application/octet-stream': ['.bin']}}]});
    } catch (e) { if (e.name === 'AbortError') return null; throw e; }
}
export async function firmwareSave(handle, bytes) {
    const copy = new Uint8Array(bytes);
    const stream = await handle.createWritable();
    try { await stream.write(copy); await stream.close(); }
    catch (e) { try { await stream.abort(); } catch (_) {} throw e; }
}
")]
    extern "C" {
        #[wasm_bindgen(js_name = firmwareOpen)]
        fn open() -> js_sys::Promise;
        #[wasm_bindgen(js_name = firmwareBackupPicker)]
        fn picker(name: &str) -> js_sys::Promise;
        #[wasm_bindgen(js_name = firmwareSave)]
        fn save(handle: &JsValue, bytes: &[u8]) -> js_sys::Promise;
    }

    fn error(value: JsValue) -> String {
        js_sys::Error::from(value).message().into()
    }

    pub async fn pick_package() -> Result<Option<FirmwareImage>, String> {
        let value = JsFuture::from(open()).await.map_err(error)?;
        if value.is_null() {
            return Ok(None);
        }
        FirmwareImage::parse(&js_sys::Uint8Array::new(&value).to_vec())
            .map(Some)
            .map_err(|e| e.to_string())
    }

    pub struct BackupDestination(JsValue);

    pub async fn pick_backup(name: String) -> Result<Option<BackupDestination>, String> {
        let value = JsFuture::from(picker(&name)).await.map_err(error)?;
        Ok((!value.is_null()).then_some(BackupDestination(value)))
    }

    impl BackupDestination {
        pub async fn save(self, bytes: &[u8]) -> Result<(), String> {
            JsFuture::from(save(&self.0, bytes)).await.map_err(error)?;
            Ok(())
        }
    }
}
#[cfg(target_arch = "wasm32")]
pub use browser::{pick_backup, pick_package};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_backup_never_replaces_an_existing_file() {
        let path = std::env::temp_dir().join(format!("km003c-slint-backup-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&path);
        BackupDestination(path.clone())
            .save(b"verified application")
            .await
            .unwrap();
        assert!(BackupDestination(path.clone()).save(b"replacement").await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"verified application");
        std::fs::remove_file(path).unwrap();
    }
}
