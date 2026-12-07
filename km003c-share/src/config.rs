//! Settings of a running server.

use std::net::IpAddr;
use std::time::Duration;

/// What the server needs to know besides the database and the storage.
#[derive(Debug, Clone)]
pub struct ShareConfig {
    /// Public address of the service, without a trailing slash, such as
    /// `https://pd.okhsunrog.dev`. Links in responses start with it.
    pub base_url: String,
    /// The web viewer that opens shared captures; link pages send visitors
    /// to `{viewer_url}?share={id}`.
    pub viewer_url: String,
    /// Largest accepted upload in bytes.
    pub max_upload_bytes: usize,
    /// Longest accepted capture, from its first to its last data point.
    pub max_duration: Duration,
    /// Uploads are refused while the storage filesystem has less free space.
    pub min_free_bytes: u64,
    /// Upload attempts allowed per client address in 24 hours.
    pub uploads_per_day: u32,
    /// Mixed into the hash of the uploader's address, so stored hashes
    /// cannot be matched against a list of addresses.
    pub ip_salt: String,
    /// Proxies whose `X-Forwarded-For` header names the client. Requests
    /// from any other address are attributed to that address.
    pub trusted_proxies: Vec<IpAddr>,
    /// Version of the terms an upload must accept.
    pub terms_version: String,
    /// Where the terms can be read, shown by `/api/v1/info`.
    pub terms_url: Option<String>,
    /// Requests running longer are answered with 408.
    pub request_timeout: Duration,
    /// Uploads parsed at the same time; parsing a large capture takes
    /// memory and CPU, so more wait their turn.
    pub max_concurrent_analyses: usize,
}

impl ShareConfig {
    /// Defaults for a server at `base_url`, as the command line uses them.
    pub fn new(base_url: impl Into<String>, ip_salt: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            viewer_url: DEFAULT_VIEWER_URL.to_string(),
            max_upload_bytes: 10 * 1024 * 1024,
            max_duration: Duration::from_secs(600),
            min_free_bytes: 1024 * 1024 * 1024,
            uploads_per_day: 30,
            ip_salt: ip_salt.into(),
            trusted_proxies: Vec::new(),
            terms_version: "1".to_string(),
            terms_url: None,
            request_timeout: Duration::from_secs(60),
            max_concurrent_analyses: 2,
        }
    }

    /// The link page of a capture: `{base_url}/c/{id}`.
    pub fn page_url(&self, id: &str) -> String {
        format!("{}/c/{id}", self.base_url)
    }

    /// The file of a capture: `{base_url}/api/v1/captures/{id}`.
    pub fn file_url(&self, id: &str) -> String {
        format!("{}/api/v1/captures/{id}", self.base_url)
    }

    /// The summary of a capture: `{base_url}/api/v1/captures/{id}/meta`.
    pub fn meta_url(&self, id: &str) -> String {
        format!("{}/meta", self.file_url(id))
    }

    /// Where the link page sends visitors: `{viewer_url}?share={id}`, or
    /// `&share={id}` when the viewer URL has a query already.
    pub fn viewer_link(&self, id: &str) -> String {
        let separator = if self.viewer_url.contains('?') { '&' } else { '?' };
        format!("{}{separator}share={id}", self.viewer_url)
    }
}

/// The browser viewer published from this repository.
pub const DEFAULT_VIEWER_URL: &str = "https://okhsunrog.github.io/km003c-rs/";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_links() {
        let mut config = ShareConfig::new("https://pd.example/", "salt");
        assert_eq!(config.page_url("abc"), "https://pd.example/c/abc");
        assert_eq!(config.file_url("abc"), "https://pd.example/api/v1/captures/abc");
        assert_eq!(config.meta_url("abc"), "https://pd.example/api/v1/captures/abc/meta");
        assert_eq!(
            config.viewer_link("abc"),
            "https://okhsunrog.github.io/km003c-rs/?share=abc"
        );
        config.viewer_url = "https://viewer.example/?renderer=webgl".into();
        assert_eq!(
            config.viewer_link("abc"),
            "https://viewer.example/?renderer=webgl&share=abc"
        );
    }
}
