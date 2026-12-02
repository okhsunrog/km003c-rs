//! Fetching the catalog and packages, from the official server or the mirror.

use super::*;

/// Shared official-first orchestration for native and browser transports.
pub struct FirmwareCatalogClient<T = PlatformFirmwareHttp> {
    pub(super) transport: T,
}
impl FirmwareCatalogClient<PlatformFirmwareHttp> {
    pub fn new() -> Result<Self> {
        Ok(Self::with_transport(PlatformFirmwareHttp::new()?))
    }
}
impl<T: FirmwareHttpTransport> FirmwareCatalogClient<T> {
    /// Supply a frontend HTTP adapter or an offline test transport.
    pub fn with_transport(transport: T) -> Self {
        Self { transport }
    }
    async fn get_bytes(&self, request: FirmwareHttpRequest) -> Result<Vec<u8>> {
        let bytes = self.transport.get(request).await?;
        if bytes.len() > MAX_PACKAGE_BYTES {
            return Err(invalid("firmware download exceeds 2 MiB"));
        }
        Ok(bytes)
    }
    async fn official_catalog(&self) -> Result<FirmwareCatalog> {
        let bytes = self.get_bytes(FirmwareHttpRequest::official("expect.xml")?).await?;
        let xml = std::str::from_utf8(&bytes).map_err(|e| invalid(e.to_string()))?;
        FirmwareCatalog::parse_xml(xml)
    }
    async fn mirror_catalog(&self) -> Result<FirmwareCatalog> {
        let bytes = self.get_bytes(FirmwareHttpRequest::mirror("catalog.json")?).await?;
        let json = std::str::from_utf8(&bytes).map_err(|e| invalid(e.to_string()))?;
        FirmwareCatalog::parse_json(json)
    }
    /// Fetch the official feed first; use the archive if HTTP or parsing fails.
    pub async fn fetch(&self) -> Result<FirmwareCatalog> {
        match self.official_catalog().await {
            Ok(catalog) => Ok(catalog),
            Err(official) => {
                let mut catalog = self
                    .mirror_catalog()
                    .await
                    .map_err(|mirror| fallback_error(&official, &mirror))?;
                catalog.fallback_reason = Some(official.to_string());
                Ok(catalog)
            }
        }
    }
    /// Resolve a build ID/version, including mirror-only archived build IDs.
    pub async fn download_selected(&self, selector: &str) -> Result<FirmwareDownload> {
        let catalog = self.fetch().await?;
        match catalog.select_release(selector) {
            Ok(release) => self.download(release).await,
            Err(official)
                if catalog.source() == FirmwareSource::Official
                    && !catalog.releases().iter().any(|release| release.version == selector) =>
            {
                let mirror = self.mirror_catalog().await.map_err(|e| fallback_error(&official, &e))?;
                let release = mirror
                    .select_release(selector)
                    .map_err(|e| fallback_error(&official, &e))?;
                self.download(release).await
            }
            Err(error) => Err(error),
        }
    }
    /// Try the official object, then the exact matching archived application.
    /// Fallback never changes version, build date, size or firmware CRC.
    pub async fn download(&self, release: &FirmwareRelease) -> Result<FirmwareDownload> {
        match self.official_download(release).await {
            Ok(download) => Ok(download),
            Err(official) => {
                let mut download = self
                    .mirror_download(release)
                    .await
                    .map_err(|mirror| fallback_error(&official, &mirror))?;
                download.fallback_reason = Some(official.to_string());
                Ok(download)
            }
        }
    }
    async fn official_download(&self, wanted: &FirmwareRelease) -> Result<FirmwareDownload> {
        let catalog;
        let release = if wanted.source() == FirmwareSource::Official {
            wanted
        } else {
            catalog = self.official_catalog().await?;
            matching_release(&catalog, wanted)?
        };
        let bytes = self.get_bytes(FirmwareHttpRequest::official(&release.key)?).await?;
        let download = release.validate_package(&bytes)?;
        // Mirror-selected builds retain their whole-container SHA256 requirement.
        let mut download = if wanted.source() == FirmwareSource::Mirror {
            wanted.validate_package(&bytes)?
        } else {
            download
        };
        download.source = FirmwareSource::Official;
        Ok(download)
    }
    async fn mirror_download(&self, wanted: &FirmwareRelease) -> Result<FirmwareDownload> {
        let catalog;
        let release = if wanted.source() == FirmwareSource::Mirror {
            wanted
        } else {
            catalog = self.mirror_catalog().await?;
            matching_release(&catalog, wanted)?
        };
        let bytes = self.get_bytes(FirmwareHttpRequest::mirror(&release.key)?).await?;
        release.validate_package(&bytes)
    }
}

pub(super) fn matching_release<'a>(
    catalog: &'a FirmwareCatalog,
    wanted: &FirmwareRelease,
) -> Result<&'a FirmwareRelease> {
    let mut matches = catalog.releases().iter().filter(|candidate| {
        candidate.version == wanted.version
            && candidate.date == wanted.date
            && candidate.size == wanted.size
            && candidate.crc32 == wanted.crc32
    });
    let release = matches.next().ok_or_else(|| {
        invalid(format!(
            "no matching build for {} ({}) {} bytes CRC32 {:08X}",
            wanted.version, wanted.date, wanted.size, wanted.crc32
        ))
    })?;
    if matches.next().is_some() {
        return Err(invalid("multiple matching builds; select an explicit build ID"));
    }
    Ok(release)
}

pub(super) fn fallback_error(official: &FirmwareCatalogError, mirror: &FirmwareCatalogError) -> FirmwareCatalogError {
    FirmwareCatalogError::Fallback {
        official: official.to_string(),
        mirror: mirror.to_string(),
    }
}
