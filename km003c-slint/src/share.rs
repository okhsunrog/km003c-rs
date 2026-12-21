//! Sharing captures by link through the `km003c-share` service.
//!
//! The protocol lives here: the service's address, its replies and the form
//! of its links. Desktop and Android talk HTTP with `ureq`; the browser uses
//! `fetch` (see `web.rs`).

use serde::Deserialize;

/// The service the app shares with. `KM003C_SHARE_SERVER` points the
/// desktop and Android apps at another one, such as a local test server.
pub const SERVER: &str = "https://pd.okhsunrog.dev";

/// The service's address, without a trailing slash.
#[cfg(not(target_arch = "wasm32"))]
pub fn server() -> String {
    std::env::var("KM003C_SHARE_SERVER")
        .ok()
        .filter(|server| server.starts_with("http://") || server.starts_with("https://"))
        .unwrap_or_else(|| SERVER.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// What the service accepts, asked before an upload.
#[derive(Debug, Clone, Deserialize)]
pub struct Info {
    pub terms_version: String,
    pub terms_url: Option<String>,
    pub max_upload_bytes: u64,
}

/// A capture the service took.
#[derive(Debug, Clone, Deserialize)]
pub struct Shared {
    /// The link to give out: a page that opens the web app on the capture.
    pub url: String,
    /// Deletes the capture again; only its owner has it.
    pub delete_token: String,
}

/// The service's reply to a request it refused.
#[derive(Debug, Deserialize)]
struct Refusal {
    error: String,
}

/// The error text of a refused request, from its JSON body when it has one.
pub fn refusal(status: u16, body: &[u8]) -> String {
    match serde_json::from_slice::<Refusal>(body) {
        Ok(refusal) => refusal.error,
        Err(_) if status == 404 => "the capture was deleted or never existed".to_string(),
        Err(_) => format!("the service answered {status}"),
    }
}

/// Whether `id` has the form of a capture id: 13 characters of base32, the
/// first of them below `q`.
pub fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 13
        && (b'a'..=b'p').contains(&bytes[0])
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(b))
}

/// The capture id in a link, as given out (`…/c/<id>`), as the web app opens
/// it (`…?share=<id>`), or bare.
pub fn link_id(link: &str) -> Option<String> {
    let link = link.trim();
    let link = link.split('#').next().unwrap_or_default();
    let candidate = if let Some((_, query)) = link.split_once('?') {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("share="))
            .unwrap_or_default()
    } else if let Some((_, id)) = link.rsplit_once("/c/") {
        id.trim_end_matches('/')
    } else {
        link
    };
    valid_id(candidate).then(|| candidate.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
mod http {
    use super::{Info, Shared, refusal};
    use std::time::Duration;

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into()
    }

    fn body(response: &mut ureq::http::Response<ureq::Body>, limit: u64) -> Result<Vec<u8>, String> {
        response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|error| error.to_string())
    }

    /// The bytes of a successful reply, or the service's reason for refusing.
    fn answer(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>, limit: u64) -> Result<Vec<u8>, String> {
        let mut response = response.map_err(|error| format!("could not reach the service: {error}"))?;
        let status = response.status().as_u16();
        let bytes = body(&mut response, limit)?;
        if (200..300).contains(&status) {
            Ok(bytes)
        } else {
            Err(refusal(status, &bytes))
        }
    }

    pub fn info(server: &str) -> Result<Info, String> {
        let bytes = answer(agent().get(format!("{server}/api/v1/info")).call(), 1 << 16)?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    }

    pub fn upload(server: &str, capture: &[u8], terms_version: &str, name: &str) -> Result<Shared, String> {
        let response = agent()
            .post(format!("{server}/api/v1/captures"))
            .query("terms_version", terms_version)
            .query("name", name)
            .header("Content-Type", "application/octet-stream")
            .send(capture);
        let bytes = answer(response, 1 << 16)?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    }

    pub fn download(server: &str, id: &str) -> Result<Vec<u8>, String> {
        answer(agent().get(format!("{server}/api/v1/captures/{id}")).call(), 64 << 20)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use http::{download, info, upload};

/// The service's address without its scheme, as shown to the user.
pub fn host(server: &str) -> &str {
    server.split_once("://").map_or(server, |(_, host)| host)
}

/// Requests to the service over HTTP, on the runtime's blocking threads.
#[cfg(not(target_arch = "wasm32"))]
pub struct HttpSharer {
    pub runtime: tokio::runtime::Handle,
    pub server: String,
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpSharer {
    fn run<T: Send + 'static>(
        &self,
        app: &crate::App,
        request: impl FnOnce(&str) -> Result<T, String> + Send + 'static,
        done: crate::chart::Done<T>,
    ) {
        use slint::ComponentHandle as _;
        let server = self.server.clone();
        let task = self.runtime.spawn_blocking(move || request(&server));
        let weak = app.as_weak();
        slint::spawn_local(async move {
            let result = task.await.unwrap_or_else(|error| Err(error.to_string()));
            if let Some(app) = weak.upgrade() {
                done(&app, result);
            }
        })
        .expect("called on the Slint event loop");
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl crate::chart::Sharer for HttpSharer {
    fn server(&self) -> String {
        host(&self.server).to_string()
    }

    fn info(&self, app: &crate::App, done: crate::chart::Done<Info>) {
        self.run(app, info, done);
    }

    fn upload(
        &self,
        app: &crate::App,
        capture: Vec<u8>,
        terms_version: String,
        name: String,
        done: crate::chart::Done<Shared>,
    ) {
        self.run(app, move |server| upload(server, &capture, &terms_version, &name), done);
    }

    fn download(&self, app: &crate::App, id: String, done: crate::chart::Done<Vec<u8>>) {
        self.run(app, move |server| download(server, &id), done);
    }

    fn prepare(&self, app: &crate::App, capture: km003c_lib::capture::Capture, done: crate::chart::Done<Vec<u8>>) {
        self.run(app, move |_| crate::chart::encode(&capture), done);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_in_every_form_give_their_id() {
        let id = "bcdefghijk234";
        assert!(valid_id(id));
        assert_eq!(link_id(id).as_deref(), Some(id));
        assert_eq!(link_id("https://pd.okhsunrog.dev/c/bcdefghijk234").as_deref(), Some(id));
        assert_eq!(
            link_id(" https://pd.okhsunrog.dev/c/bcdefghijk234/#t=12.5 ").as_deref(),
            Some(id)
        );
        assert_eq!(
            link_id("https://okhsunrog.github.io/km003c-rs/?renderer=webgl&share=bcdefghijk234#msg=4").as_deref(),
            Some(id)
        );
        for bad in [
            "",
            "qbcdefghijk23",
            "bcdefghijk2341",
            "bcdefghijk2a1",
            "https://example.com/x",
        ] {
            assert_eq!(link_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_refusal_reads_the_service_reason() {
        assert_eq!(
            refusal(
                400,
                br#"{"error":"the capture runs 11 min; the limit is 10 min","code":"capture_too_long"}"#
            ),
            "the capture runs 11 min; the limit is 10 min"
        );
        assert_eq!(refusal(404, b"Not Found"), "the capture was deleted or never existed");
        assert_eq!(refusal(502, b""), "the service answered 502");
    }
}
