//! Uploaded captures: their rows in Postgres and their files in storage.
//!
//! Each upload is a row with its own id and delete token. Uploads of the
//! same bytes share one stored file; deleting an upload removes the file
//! once no other upload refers to it. Storing and deleting hold a
//! transaction-scoped advisory lock on the file's hash, so a delete never
//! removes a file that a concurrent upload of the same bytes relies on.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::id::{CaptureId, DeleteToken};
use crate::storage::{Storage, StorageError};
use crate::summary::{ANALYZER_VERSION, AnalyzeError, CaptureSummary, analyze};

/// The migrations in `migrations/`, built into the binary.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("database migration: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("storage: {0}")]
    Storage(#[from] StorageError),
    #[error("summary: {0}")]
    Summary(#[from] serde_json::Error),
}

/// A capture's row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CaptureRecord {
    pub id: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub uploaded_at: DateTime<Utc>,
    pub terms_version: String,
    pub name: Option<String>,
    /// The summary as stored; see [`CaptureRecord::summary`].
    pub summary: serde_json::Value,
    pub analyzer_version: i32,
    pub delete_token_hash: Vec<u8>,
    pub uploader_ip_hash: Option<String>,
    pub last_opened_at: Option<DateTime<Utc>>,
}

impl CaptureRecord {
    /// The stored summary, or `None` when an older analyzer wrote a shape
    /// this version does not read; `admin reanalyze` brings it up to date.
    pub fn summary(&self) -> Option<CaptureSummary> {
        serde_json::from_value(self.summary.clone()).ok()
    }
}

/// An upload that passed the checks, ready to store.
#[derive(Debug, Clone)]
pub struct NewCapture {
    pub bytes: Bytes,
    pub sha256: String,
    pub summary: CaptureSummary,
    pub terms_version: String,
    pub name: Option<String>,
    pub uploader_ip_hash: Option<String>,
}

/// What [`CaptureStore::search`] looks for; empty fields match everything.
#[derive(Debug, Clone, Default)]
pub struct CaptureFilter {
    pub uploaded_after: Option<DateTime<Utc>>,
    pub uploaded_before: Option<DateTime<Utc>>,
    /// Matched case-insensitively against the id, hash, name, uploader
    /// hash and the summary JSON.
    pub text: Option<String>,
    pub limit: i64,
}

/// Outcome of [`CaptureStore::reanalyze`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReanalyzeReport {
    pub updated: usize,
    /// Captures whose file is missing or no longer parses, with the reason.
    pub failed: Vec<(String, String)>,
}

/// Rows and files of uploaded captures.
#[derive(Debug, Clone)]
pub struct CaptureStore {
    pool: PgPool,
    storage: Storage,
}

const SELECT_RECORD: &str = "SELECT id, sha256, size_bytes, uploaded_at, terms_version, name, summary, \
     analyzer_version, delete_token_hash, uploader_ip_hash, last_opened_at FROM captures";

impl CaptureStore {
    pub fn new(pool: PgPool, storage: Storage) -> Self {
        Self { pool, storage }
    }

    /// Connect to `database_url` and bring the schema up to date.
    pub async fn connect(database_url: &str, storage: Storage) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new().max_connections(10).connect(database_url).await?;
        MIGRATOR.run(&pool).await?;
        Ok(Self::new(pool, storage))
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Store an upload under a new id; returns the id and the delete token,
    /// which is shown to the uploader once and kept only as a hash.
    pub async fn insert(&self, capture: NewCapture) -> Result<(CaptureId, DeleteToken), StoreError> {
        let id = CaptureId::random();
        let token = DeleteToken::random();
        let summary = serde_json::to_value(&capture.summary)?;
        let mut transaction = self.pool.begin().await?;
        lock_hash(&mut transaction, &capture.sha256).await?;
        sqlx::query(
            "INSERT INTO captures (id, sha256, size_bytes, terms_version, name, summary, analyzer_version, \
             delete_token_hash, uploader_ip_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(id.as_str())
        .bind(&capture.sha256)
        .bind(i64::try_from(capture.bytes.len()).unwrap_or(i64::MAX))
        .bind(&capture.terms_version)
        .bind(&capture.name)
        .bind(summary)
        .bind(ANALYZER_VERSION)
        .bind(token.hash())
        .bind(&capture.uploader_ip_hash)
        .execute(&mut *transaction)
        .await?;
        // The row commits only once the file is in place.
        self.storage.put(&capture.sha256, capture.bytes).await?;
        transaction.commit().await?;
        Ok((id, token))
    }

    pub async fn find(&self, id: &CaptureId) -> Result<Option<CaptureRecord>, StoreError> {
        let query = select_records("WHERE id = $1");
        Ok(sqlx::query_as(query)
            .bind(id.as_str())
            .fetch_optional(&self.pool)
            .await?)
    }

    /// The file of a capture.
    pub async fn file(&self, record: &CaptureRecord) -> Result<Bytes, StoreError> {
        Ok(self.storage.get(&record.sha256).await?)
    }

    /// Note that a capture was opened; at most one write per hour each.
    pub async fn touch(&self, id: &CaptureId) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE captures SET last_opened_at = now() WHERE id = $1 \
             AND (last_opened_at IS NULL OR last_opened_at < now() - interval '1 hour')",
        )
        .bind(id.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Delete a capture, and its file when no other upload shares it.
    /// Returns whether the capture existed.
    pub async fn delete(&self, id: &CaptureId) -> Result<bool, StoreError> {
        let Some(sha256) = sqlx::query_scalar::<_, String>("SELECT sha256 FROM captures WHERE id = $1")
            .bind(id.as_str())
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(false);
        };
        let mut transaction = self.pool.begin().await?;
        lock_hash(&mut transaction, &sha256).await?;
        let deleted = sqlx::query("DELETE FROM captures WHERE id = $1")
            .bind(id.as_str())
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        let shared: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM captures WHERE sha256 = $1)")
            .bind(&sha256)
            .fetch_one(&mut *transaction)
            .await?;
        if deleted > 0 && !shared {
            self.storage.delete(&sha256).await?;
        }
        transaction.commit().await?;
        Ok(deleted > 0)
    }

    /// Captures matching `filter`, newest first.
    pub async fn search(&self, filter: &CaptureFilter) -> Result<Vec<CaptureRecord>, StoreError> {
        let query = select_records(
            "WHERE ($1::timestamptz IS NULL OR uploaded_at >= $1) \
             AND ($2::timestamptz IS NULL OR uploaded_at < $2) \
             AND ($3::text IS NULL OR id ILIKE $3 OR sha256 ILIKE $3 OR name ILIKE $3 \
                  OR uploader_ip_hash ILIKE $3 OR summary::text ILIKE $3) \
             ORDER BY uploaded_at DESC, id LIMIT $4",
        );
        let pattern = filter.text.as_ref().map(|text| format!("%{}%", escape_like(text)));
        Ok(sqlx::query_as(query)
            .bind(filter.uploaded_after)
            .bind(filter.uploaded_before)
            .bind(pattern)
            .bind(filter.limit.max(1))
            .fetch_all(&self.pool)
            .await?)
    }

    /// Recompute summaries written by an older analyzer, or every summary
    /// when `all` is set.
    pub async fn reanalyze(&self, all: bool) -> Result<ReanalyzeReport, StoreError> {
        let stale: Vec<(String, String)> =
            sqlx::query_as("SELECT id, sha256 FROM captures WHERE $1 OR analyzer_version < $2 ORDER BY uploaded_at")
                .bind(all)
                .bind(ANALYZER_VERSION)
                .fetch_all(&self.pool)
                .await?;
        let mut report = ReanalyzeReport::default();
        for (id, sha256) in stale {
            let bytes = match self.storage.get(&sha256).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    report.failed.push((id, error.to_string()));
                    continue;
                }
            };
            let summary = match tokio::task::spawn_blocking(move || analyze(&bytes)).await {
                Ok(Ok(summary)) => summary,
                Ok(Err(error)) => {
                    report.failed.push((id, error.to_string()));
                    continue;
                }
                Err(error) => {
                    report
                        .failed
                        .push((id, AnalyzeError::Pd(error.to_string()).to_string()));
                    continue;
                }
            };
            sqlx::query("UPDATE captures SET summary = $2, analyzer_version = $3 WHERE id = $1")
                .bind(&id)
                .bind(serde_json::to_value(&summary)?)
                .bind(ANALYZER_VERSION)
                .execute(&self.pool)
                .await?;
            report.updated += 1;
        }
        Ok(report)
    }

    /// Whether the database answers.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

/// Serialize work on one file hash until the transaction ends.
async fn lock_hash(transaction: &mut sqlx::PgTransaction<'_>, sha256: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(sha256)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// `SELECT … FROM captures` followed by `rest`. The statements are built
/// from constants only; values are always bound.
fn select_records(rest: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("{SELECT_RECORD} {rest}"))
}

/// Make `%`, `_` and `\` in search text match themselves.
fn escape_like(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::escape_like;

    #[test]
    fn escapes_like_patterns() {
        assert_eq!(escape_like("50%_a\\b"), "50\\%\\_a\\\\b");
    }
}
