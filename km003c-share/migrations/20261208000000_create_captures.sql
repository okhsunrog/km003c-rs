-- One row per upload. Uploads of identical bytes share one stored file
-- (`sha256`), but each keeps its own id and delete token.
CREATE TABLE captures (
    -- Public id: 13 lowercase base32 characters, 64 random bits.
    id                text        PRIMARY KEY,
    -- SHA-256 of the file, lowercase hex; names the stored file.
    sha256            text        NOT NULL,
    size_bytes        bigint      NOT NULL,
    uploaded_at       timestamptz NOT NULL DEFAULT now(),
    -- Version of the terms the uploader accepted.
    terms_version     text        NOT NULL,
    -- Optional display name given at upload, such as the file name.
    name              text,
    -- The summary JSON and the version of the code that computed it.
    summary           jsonb       NOT NULL,
    analyzer_version  integer     NOT NULL,
    -- SHA-256 of the delete token; the token itself is never stored.
    delete_token_hash bytea       NOT NULL,
    -- SHA-256 of a configured salt and the uploader's IP address, hex.
    uploader_ip_hash  text,
    -- When the file or its link page was last opened, to the hour.
    last_opened_at    timestamptz
);

CREATE INDEX captures_sha256_idx ON captures (sha256);
CREATE INDEX captures_uploaded_at_idx ON captures (uploaded_at);
CREATE INDEX captures_uploader_ip_hash_idx ON captures (uploader_ip_hash);
CREATE INDEX captures_analyzer_version_idx ON captures (analyzer_version);
