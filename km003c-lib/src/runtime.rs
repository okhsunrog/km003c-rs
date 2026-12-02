//! Platform execution and clocks; protocol and session code stay shared.
use std::future::Future;
mod unload;
#[cfg(target_arch = "wasm32")]
use std::time::Duration;
pub use unload::UnloadGuard;

#[cfg(not(target_arch = "wasm32"))]
pub use std::time::{Instant, SystemTime};
#[cfg(not(target_arch = "wasm32"))]
pub use tokio::time::{sleep, timeout};
#[cfg(target_arch = "wasm32")]
pub use web_time::{Instant, SystemTime};
#[cfg(not(target_arch = "wasm32"))]
pub type Elapsed = tokio::time::error::Elapsed;

#[cfg(target_arch = "wasm32")]
#[derive(Debug, thiserror::Error)]
#[error("operation deadline elapsed")]
pub struct Elapsed;

#[cfg(target_arch = "wasm32")]
pub async fn sleep(duration: Duration) {
    let millis = u32::try_from(duration.as_millis()).unwrap_or(u32::MAX);
    gloo_timers::future::TimeoutFuture::new(millis).await;
}

#[cfg(target_arch = "wasm32")]
pub async fn timeout<F: Future>(duration: Duration, future: F) -> Result<F::Output, Elapsed> {
    use futures_util::future::{Either, select};
    let future = std::pin::pin!(future);
    let timer = std::pin::pin!(sleep(duration));
    match select(future, timer).await {
        Either::Left((output, _)) => Ok(output),
        Either::Right(_) => Err(Elapsed),
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn spawn(future: impl Future<Output = ()> + Send + 'static) {
    tokio::spawn(future);
}
#[cfg(target_arch = "wasm32")]
pub fn spawn(future: impl Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(future);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn deadline_drops_the_pending_operation() {
        use std::{
            future::pending,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
        };
        struct Guard(Arc<AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Guard(dropped.clone());
        let operation = async move {
            let _guard = guard;
            pending::<()>().await;
        };
        assert!(timeout(Duration::from_millis(5), operation).await.is_err());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn completed_operation_preserves_its_result() {
        assert_eq!(timeout(Duration::from_secs(1), async { 42 }).await.unwrap(), 42);
    }
}

/// Offer `bytes` to the user as a download named `name`.
#[cfg(all(target_arch = "wasm32", feature = "browser"))]
pub async fn download(name: &str, bytes: &[u8]) -> Result<(), String> {
    use wasm_bindgen::JsCast;

    let result = (|| -> Result<_, wasm_bindgen::JsValue> {
        let array = js_sys::Uint8Array::from(bytes);
        let parts = js_sys::Array::new();
        parts.push(&array);
        let blob = web_sys::Blob::new_with_u8_array_sequence(&parts)?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)?;
        let document = web_sys::window()
            .ok_or("No browser window")?
            .document()
            .ok_or("No document")?;
        let anchor = document.create_element("a")?.dyn_into::<web_sys::HtmlAnchorElement>()?;
        anchor.set_href(&url);
        anchor.set_download(name);
        document.body().ok_or("No document body")?.append_child(&anchor)?;
        anchor.click();
        anchor.remove();
        Ok(url)
    })();
    let url = result.map_err(|e| format!("Download failed: {e:?}"))?;
    // Give the browser time to consume the object URL before releasing it.
    wasm_bindgen_futures::spawn_local(async move {
        crate::runtime::sleep(Duration::from_secs(30)).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    Ok(())
}
