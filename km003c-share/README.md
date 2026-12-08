# km003c-share

A web service that stores `.km003c` captures and serves them by unguessable
link. A user uploads a capture and sends the link, for example to a
charger vendor's support: "open this link: it lands on the Reject with the
VBUS drop". Anyone with the link can view the capture. Captures are not
listed anywhere, and they are not encrypted.

The service is one binary. `km003c-share serve` runs the HTTP server, and
`km003c-share admin …` manages captures directly in the database and the
storage directory. Rows live in Postgres. Files live in a local directory
(through the `object_store` crate), named by their SHA-256.

## API

All JSON. Errors are `{"error": "<message>", "code": "<code>"}` with
`Cache-Control: no-store`. CORS allows any origin, without credentials, for
`GET`, `HEAD`, `POST` and `DELETE`, so a viewer on another origin (GitHub
Pages) can fetch captures.

A capture id is 13 characters from `a`–`z` and `2`–`7`: 64 random bits in
base32. Ids are not sequential and cannot be guessed.

### `POST /api/v1/captures?terms_version=<version>[&name=<name>]`

Upload a capture. The body is the raw `.km003c` file; the content type is
not checked.

- `terms_version` (required): the version of the terms the uploader
  accepted. It must equal the server's current version (`--terms-version`,
  reported by `GET /api/v1/info`). It is stored with the upload.
- `name` (optional): a display name such as the file name without its
  extension. The link preview uses it when the capture has no title. Control
  characters are removed and it is cut to 100 characters.

The checks, in order:

| Status | `code` | When |
|---|---|---|
| 413 | — | `Content-Length` is over the size limit (answered by the body limit layer, before the handler runs) |
| 400 | `terms_required` | no `terms_version` |
| 400 | `terms_outdated` | `terms_version` is not the current version |
| 429 | `rate_limited` | the client is over its daily upload limit; `Retry-After` gives the seconds until its window ends |
| 507 | `storage_full` | the storage filesystem has less free space than `--min-free-bytes` |
| 413 | `too_large` | the body grew past the size limit while it was read (reading stops at the limit) |
| 400 | `empty` | empty body |
| 400 | `invalid_capture` | the body is not a capture `km003c_lib::capture::Capture::read` accepts, or its PD packets do not decode |
| 400 | `empty_capture` | the capture holds no samples, status blocks or PD events |
| 400 | `capture_too_long` | the capture runs longer than `--max-duration-secs`, from its first to its last data point, or declares more rows than an upload may hold |

On success, `201 Created`:

```json
{
  "id": "prmerocv5v7n5",
  "url": "https://pd.okhsunrog.dev/c/prmerocv5v7n5",
  "file_url": "https://pd.okhsunrog.dev/api/v1/captures/prmerocv5v7n5",
  "meta_url": "https://pd.okhsunrog.dev/api/v1/captures/prmerocv5v7n5/meta",
  "delete_token": "7oii6zdlc3j3eigd27n3zamfpg2khswf",
  "sha256": "daa97967…",
  "size_bytes": 11032
}
```

`url` is the link to share. `delete_token` is shown only in this response.
The database stores only its SHA-256.

Every upload counts against the rate limit, including rejected ones.

**Identical files.** Uploads with the same SHA-256 share one stored file.
Each upload still gets its own row, id, delete token, terms version and
name. Uploading a file twice gives two links, and either uploader can
delete only their own.

```sh
curl --data-binary @negotiation.km003c \
  'http://127.0.0.1:8080/api/v1/captures?terms_version=1&name=negotiation'
```

### `GET /api/v1/captures/{id}`

The file, byte for byte as uploaded.

- `200` with `Content-Type: application/octet-stream`,
  `Cache-Control: public, max-age=31536000, immutable`, `ETag: "<sha256>"`
  and `Content-Disposition: attachment; filename="<id>.km003c"`.
- `304` for a matching `If-None-Match`.
- `404` (`not_found`) for an id that does not exist, was deleted, or does not
  have the shape of an id.

`HEAD` works too. The file contains the meter's serial number and UUID only
if the recorder chose to store them, and then they are served with it. The
summary and the link page never show them.

### `GET /api/v1/captures/{id}/meta`

A summary of the capture, cached for 5 minutes (`Cache-Control: public,
max-age=300`; `admin reanalyze` can change it):

```json
{
  "id": "prmerocv5v7n5",
  "url": "https://pd.okhsunrog.dev/c/prmerocv5v7n5",
  "file_url": "https://pd.okhsunrog.dev/api/v1/captures/prmerocv5v7n5",
  "name": "negotiation",
  "size_bytes": 11032,
  "sha256": "daa97967…",
  "uploaded_at": "2026-12-07T23:24:40.970087Z",
  "analyzer": "km003c-share 0.4.0",
  "analyzer_version": 1,
  "summary": {
    "title": "synthetic negotiation", "note": null,
    "model": "KM003C", "firmware": "2.0.7", "hardware": "2.1",
    "software": "km003c-rs 0.4.0", "started_unix_ms": 1796592849311,
    "truncated": false,
    "duration_ms": 29999,
    "sample_count": 30000,
    "sample_rates": [{"samples_per_second": 1000, "samples": 30000}],
    "pd_status_count": 3000,
    "pd": {
      "event_count": 11,
      "messages": {"Accept": 1, "GoodCRC": 4, "PS_RDY": 1, "Reject": 1, "Request": 2, "Soft_Reset": 1, "Source_Capabilities": 1},
      "other_events": {},
      "revisions": ["2.0", "3.x"],
      "identities": [],
      "source_capabilities": [
        {"range": "SPR", "pdos": ["PDO[1]: Fixed 5V @ 3.0A (15W) [UP]", "PDO[2]: Fixed 9V @ 3.0A (27W)", "…"]}
      ]
    }
  }
}
```

- `messages` counts wire messages by their USB PD type name, GoodCRC
  included.
- `other_events` counts everything else: `Connect`, `Disconnect`,
  `Hard Reset`, receive errors, chunk progress (`<type> chunk`) and
  `Undecoded message`.
- `revisions` lists the specification revisions found in message headers.
- `identities` lists Discover Identity answers. Each has `responder`
  (`port partner` or `cable plug`), `sop`, `vid` and `pid` as `0x1234`,
  `vendor` from the USB ID Repository, and `product_type`.
- `source_capabilities` lists the distinct SPR and EPR capability sets in
  the order first seen, up to eight.
- `summary` is `null` when a newer analyzer wrote a summary this version
  cannot read.

The summary never includes the meter's serial number or UUID, the uploader's
address hash, the terms version or the delete token.

### `DELETE /api/v1/captures/{id}`

Send the delete token as `Authorization: Bearer <delete_token>`.

| Status | `code` | When |
|---|---|---|
| 204 | — | deleted |
| 401 | `token_required` | no bearer token |
| 404 | `not_found` | no such capture |
| 403 | `wrong_token` | the token does not match (compared by hash, in constant time) |

**Deletion stops the service from serving the capture.** The row is
removed, and so is the stored file unless another upload of the same bytes
still refers to it. Copies can outlive it elsewhere: in browsers (for up to
a year, because the file route is immutable), in the nginx cache (for as
long as `proxy_cache_valid`, see below), and in snapshots or backups of the
storage and the database, until they expire.

### `GET /c/{id}`

The link to share: a small HTML page whose Open Graph and Twitter tags give
chat apps a preview, such as
`phone-live · 22 s · 16× Request, 2× Not_Supported`. The description names
the meter and its firmware, the PD message and sample counts, the port
partner from Discover Identity, the offered PDOs, and the capture's note.

Browsers are sent on to the viewer at `{viewer_url}?share={id}` with
`location.replace`. The script appends the link's fragment, so
`https://pd.okhsunrog.dev/c/prmerocv5v7n5#t=21.0` opens
`{viewer_url}?share=prmerocv5v7n5#t=21.0`. Without scripts, a meta refresh
goes to the viewer without the fragment. If `viewer_url` already has a query,
`&share=` is appended instead. An unknown id gives a 404 HTML page.

### `GET /api/v1/info`

The current terms and limits, for clients to check before uploading:

```json
{"terms_version": "1", "terms_url": null, "max_upload_bytes": 10485760,
 "max_duration_secs": 600, "uploads_per_day": 30,
 "analyzer": "km003c-share 0.4.0", "analyzer_version": 1}
```

### `GET /healthz`

`200 ok` when the database answers; `503` otherwise.

## What the web viewer must do

The viewer is not part of this crate; the Slint web viewer
(`km003c-slint/web`) does this, and the Slint app uploads with **Share…**.
To open shared captures, a viewer must:

1. Read `share` from its query string, opened as
   `{viewer_url}?share=<id>` and possibly with a fragment.
2. Check that the id matches `^[a-p][a-z2-7]{12}$`, and ignore the
   parameter otherwise.
3. Fetch `GET https://pd.okhsunrog.dev/api/v1/captures/<id>` with
   `fetch(url, {mode: "cors", credentials: "omit"})`. The service's base
   URL is a constant of the viewer build; the link carries only the id.
   The body is the `.km003c` file, which it opens like a local file
   (`Capture::read`). A `404` means the capture was deleted or never
   existed.
4. Optionally fetch `…/api/v1/captures/<id>/meta` for a title before the
   file has arrived.
5. Interpret the fragment (`#t=…`, `#msg=…`) itself. The link page passes it
   through unchanged, and the server never sees it.

## Configuration

Every option is a flag and an environment variable. `--database-url` and
`--storage` apply to every command.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--database-url` | `DATABASE_URL` | — (required) | Postgres connection string, such as `postgres://km003c_share:secret@127.0.0.1/km003c_share` |
| `--storage` | `KM003C_SHARE_STORAGE` | `data` | Directory of the capture files; created if missing |
| `serve --listen` | `KM003C_SHARE_LISTEN` | `127.0.0.1:8080` | Address to listen on, such as the WireGuard address |
| `serve --base-url` | `KM003C_SHARE_BASE_URL` | `http://<listen>` | Public address used in returned links, such as `https://pd.okhsunrog.dev` |
| `serve --viewer-url` | `KM003C_SHARE_VIEWER_URL` | `https://okhsunrog.github.io/km003c-rs/` | Viewer that link pages send visitors to |
| `serve --ip-salt` | `KM003C_SHARE_IP_SALT` | — (required) | Secret salt for the stored uploader address hashes; keep it stable |
| `serve --trusted-proxy` | `KM003C_SHARE_TRUSTED_PROXIES` | none | Proxy addresses whose `X-Forwarded-For` is believed (flag repeated, or comma separated in the variable) |
| `serve --max-upload-bytes` | `KM003C_SHARE_MAX_UPLOAD_BYTES` | `10485760` (10 MiB) | Largest upload |
| `serve --max-duration-secs` | `KM003C_SHARE_MAX_DURATION_SECS` | `600` | Longest capture |
| `serve --min-free-bytes` | `KM003C_SHARE_MIN_FREE_BYTES` | `1073741824` (1 GiB) | Refuse uploads below this much free space on the storage filesystem |
| `serve --uploads-per-day` | `KM003C_SHARE_UPLOADS_PER_DAY` | `30` | Upload attempts per client address per 24 hours |
| `serve --terms-version` | `KM003C_SHARE_TERMS_VERSION` | `1` | Terms version uploads must accept |
| `serve --terms-url` | `KM003C_SHARE_TERMS_URL` | none | Where the terms are, reported by `/api/v1/info` |
| `serve --request-timeout-secs` | `KM003C_SHARE_REQUEST_TIMEOUT_SECS` | `60` | Requests running longer get 408 |
| `serve --max-concurrent-analyses` | `KM003C_SHARE_MAX_CONCURRENT_ANALYSES` | `2` | Uploads parsed at the same time; others wait |

`RUST_LOG` sets the log filter (default `info`). Logs go to stderr.

**Client address.** A request whose peer address is in the trusted proxy
list is attributed to the right-most `X-Forwarded-For` address that is not
itself a trusted proxy. Every other request is attributed to its peer
address, whatever its headers say. With no trusted proxies (the default),
`X-Forwarded-For` is ignored. IPv6 clients are rate limited by their /64
network. The rate limiter is in memory, so a restart resets it.

**Uploader address.** Each row stores `SHA-256(salt + "\n" + address)`,
which lets the admin find all uploads from one address
(`admin list --search <hash>`). The address itself is not stored.

**Free space.** Before reading an upload body, the server compares the free
space (`statvfs` available blocks) of the filesystem holding the storage
directory with `--min-free-bytes`. On a ZFS dataset with a quota, that is
what is left of the quota. The service itself makes no ZFS calls.

**Database.** The service runs the migrations in `migrations/` at startup
(`km003c-share migrate` runs them alone). The Postgres connection has no
TLS support built in, so keep the database on the same host or a private
network.

## Admin commands

```sh
km003c-share admin list [--since 2026-12-01] [--until 2026-12-08T12:00:00Z] [--search Reject] [--limit 50] [--json]
km003c-share admin show <id>        # the row and summary as JSON, without the token hash
km003c-share admin delete <id>...   # like DELETE, without a token
km003c-share admin reanalyze [--all]
```

`--search` matches case-insensitively in the id, hash, name, uploader hash
and summary JSON, so `0x29CF`, `Hard Reset`, `2.0.7` or a title all work.
`reanalyze` recomputes summaries written by an older `ANALYZER_VERSION`, or
all of them with `--all`. Raise `ANALYZER_VERSION` in `src/summary.rs`
whenever a summary field is added or computed differently.

## Running locally

```sh
just share-db                 # Postgres 17 in Docker on 127.0.0.1:54329
export DATABASE_URL=postgres://postgres:km003c@127.0.0.1:54329/postgres
cargo run -p km003c-share -- serve --ip-salt dev --storage /tmp/km003c-share
curl --data-binary @km003c-share/tests/fixtures/negotiation.km003c \
  'http://127.0.0.1:8080/api/v1/captures?terms_version=1'
just share-db-stop
```

## Tests

`cargo test -p km003c-share` runs the unit tests, which include summaries of
the fixtures in `tests/fixtures/`:

- `negotiation.km003c`: synthetic, from `km003c-egui`.
- `phone-live.km003c`: a phone negotiating PPS with a power brick through an
  e-marked cable, recorded on firmware 2.0.7.

The API tests in `tests/api.rs` need a Postgres server where the user may
create databases. Each test creates its own database and drops it when it
passes. Without `DATABASE_URL`, these tests return early and pass without
running anything. To run them:

```sh
just share-test
# or, against any server:
DATABASE_URL=postgres://postgres:km003c@127.0.0.1:54329/postgres cargo test -p km003c-share
```

CI runs them in the `km003c-share with Postgres` job, with a `postgres:17`
service container.

## Deployment shape

The planned setup: the service runs on a home server and listens on its
WireGuard address. nginx on a VPS terminates TLS for `pd.okhsunrog.dev` and
proxies over WireGuard. The storage directory is a ZFS dataset with a quota
(20–50 GB). Below, `10.8.0.2` is the home server's WireGuard address and
`10.8.0.1` the VPS's.

`/etc/km003c-share/env` (mode 0600):

```sh
DATABASE_URL=postgres://km003c_share:CHANGE_ME@127.0.0.1/km003c_share
KM003C_SHARE_STORAGE=/tank/km003c-share
KM003C_SHARE_LISTEN=10.8.0.2:8080
KM003C_SHARE_BASE_URL=https://pd.okhsunrog.dev
KM003C_SHARE_VIEWER_URL=https://okhsunrog.github.io/km003c-rs/
KM003C_SHARE_TRUSTED_PROXIES=10.8.0.1
KM003C_SHARE_IP_SALT=CHANGE_ME_TO_A_LONG_RANDOM_STRING
KM003C_SHARE_MIN_FREE_BYTES=2147483648
KM003C_SHARE_TERMS_VERSION=1
```

`/etc/systemd/system/km003c-share.service`:

```ini
[Unit]
Description=km003c-share capture sharing service
# The listen address exists only once WireGuard is up.
After=network-online.target wg-quick@wg0.service postgresql.service
Wants=network-online.target
Requires=wg-quick@wg0.service

[Service]
Type=simple
User=km003c-share
Group=km003c-share
EnvironmentFile=/etc/km003c-share/env
ExecStart=/usr/local/bin/km003c-share serve
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/tank/km003c-share
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

nginx on the VPS. The file route is cached at the proxy for a day, not for
the year the response allows. That way a deleted capture stops being served
by the VPS within a day; browsers that already have it keep it.

```nginx
proxy_cache_path /var/cache/nginx/km003c-share levels=1:2
                 keys_zone=km003c_share:10m max_size=2g inactive=7d use_temp_path=off;

server {
    listen 443 ssl;
    http2 on;
    server_name pd.okhsunrog.dev;
    # ssl_certificate …;

    # Slightly above --max-upload-bytes, so the service, not nginx, answers
    # oversized uploads.
    client_max_body_size 11m;

    proxy_set_header Host $host;
    # Replace, not append: the service takes the right-most untrusted address.
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    # Capture files: immutable, cached at the proxy. DELETE passes through
    # uncached (only GET and HEAD are cached).
    location ~ ^/api/v1/captures/[a-z2-7]{13}$ {
        proxy_pass http://10.8.0.2:8080;
        proxy_cache km003c_share;
        proxy_cache_key $uri;
        proxy_cache_methods GET HEAD;
        # Use the times below for the proxy cache. The client still gets
        # the service's Cache-Control (one year, immutable).
        proxy_ignore_headers Cache-Control Expires;
        proxy_cache_valid 200 1d;
        proxy_cache_valid 404 1m;
        proxy_cache_lock on;
        add_header X-Cache-Status $upstream_cache_status always;
    }

    location / {
        proxy_pass http://10.8.0.2:8080;
    }
}
```

To remove a deleted capture from the proxy cache before the day is over,
delete its cache file on the VPS or clear `/var/cache/nginx/km003c-share`.

## Limits and known gaps

- Captures are parsed in memory. The AdcQueue and status columns are
  pco-compressed, so a small file can declare far more rows than its size
  suggests; MCAP chunks are stored uncompressed, and km003c-lib reads no
  compressed ones. Uploads are read with `READ_LIMITS` (about 4 million rows,
  an hour at 1000 SPS): every column's row count is checked against it
  before the column is decoded, and a file declaring more is refused as
  `capture_too_long` without being expanded.
- If the service stops between writing a new file and committing its row,
  the file stays in storage without a row. It is harmless, and nothing
  removes such files yet.
- The rate limit counts per process and is forgotten on restart.
