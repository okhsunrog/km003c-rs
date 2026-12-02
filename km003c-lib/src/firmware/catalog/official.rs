//! ChargerLAB's update server: signed requests and its XML catalog.

use super::*;

pub(super) const ENDPOINT: &str = "https://product-km003c.oss-cn-hangzhou.aliyuncs.com";
pub(super) const BUCKET: &str = "product-km003c";

// Deliberately no Debug or Serialize implementation: never log credentials.
pub(super) struct Credentials {
    pub(super) id: String,
    pub(super) secret: Vec<u8>,
}

impl Credentials {
    pub(super) fn official() -> Self {
        Self {
            id: String::from_utf8(OSS_ACCESS_KEY_ID.to_vec()).expect("embedded OSS ID is UTF-8"),
            secret: OSS_ACCESS_KEY_SECRET.to_vec(),
        }
    }

    pub(super) fn signature(&self, key: &str, date_or_expiry: &str) -> String {
        let mut mac = Hmac::<Sha1>::new_from_slice(&self.secret).expect("HMAC accepts arbitrary key lengths");
        mac.update(format!("GET\n\n\n{date_or_expiry}\n/{BUCKET}/{key}").as_bytes());
        STANDARD.encode(mac.finalize().into_bytes())
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn authorization(&self, key: &str, date: &str) -> String {
        format!("OSS {}:{}", self.id, self.signature(key, date))
    }
}

pub(super) fn parse_catalog(xml: &str) -> Result<Vec<FirmwareRelease>> {
    if xml.len() > MAX_PACKAGE_BYTES {
        return Err("catalog exceeds 2 MiB".into());
    }
    // roxmltree does not fetch external entities; DTDs remain disabled.
    let document = roxmltree::Document::parse(xml).map_err(|e| invalid(e.to_string()))?;
    let root = document.root_element();
    if root.tag_name().name() != "Updateinfo" {
        return Err("unexpected firmware catalog root".into());
    }
    if root
        .children()
        .find(|n| n.has_tag_name("DeviceName"))
        .and_then(|n| n.text())
        != Some("KM003C")
    {
        return Err("catalog is not for KM003C".into());
    }
    let mut releases = Vec::new();
    for title in root.children().filter(|n| n.has_tag_name("Title")) {
        let text = |tag| {
            title
                .children()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let version = title
            .attribute("version")
            .ok_or("catalog release is missing version")?
            .to_owned();
        let key = text("Key");
        validate_key(&key)?;
        if releases.iter().any(|r: &FirmwareRelease| r.key == key) {
            return Err("duplicate firmware build ID in catalog".into());
        }
        let size = text("Size")
            .parse()
            .map_err(|e: std::num::ParseIntError| invalid(e.to_string()))?;
        let crc32 = u32::from_str_radix(&text("Crc"), 16).map_err(|e| invalid(e.to_string()))?;
        releases.push(FirmwareRelease {
            id: key.clone(),
            version,
            key,
            date: text("LastModified"),
            notes_zh: text("Note"),
            notes_en: text("Note2"),
            latest: text("IsLatest") == "true",
            stable: text("IsStable") == "true",
            size,
            crc32,
            mirror: None,
        });
    }
    if releases.is_empty() {
        return Err("firmware catalog contains no releases".into());
    }
    Ok(releases)
}

pub(super) fn validate_key(key: &str) -> Result {
    // Catalog URLs are placeholders in the observed feed. Object keys always
    // refer to this fixed bucket. Never follow server-provided arbitrary URLs.
    if key.is_empty()
        || key.len() > 128
        || !key.ends_with(".mencrypt")
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || key.contains("..")
    {
        return Err("invalid firmware object key".into());
    }
    Ok(())
}
