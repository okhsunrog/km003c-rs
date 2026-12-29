# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **App.** `km003c-slint` replaces `km003c-egui`, for Linux, Windows and
  macOS, for Android from source, and with nothing to install in
  [the browser](https://okhsunrog.github.io/km003c-rs/) (WebUSB):
  - One chart of VBUS, current, power, CC1, CC2, D+ and D−, live or from a
    file, with the USB PD messages drawn over it and listed beside it: who
    sent each, its decoded fields and what it answers. A selected range is
    summed up (means, extremes, charge and energy), and can be saved or
    shared.
  - Records everything the meter sends, and goes on when it was unplugged
    for a while. A recording, a selected range or a log the meter stored
    itself saves as a file of its own, or as a CSV or Parquet table of its
    measurements or its PD messages.
  - Marks moments with notes, while it records or later on the chart, and
    keeps them in the recording.
  - Shows and changes the meter's settings, and installs its firmware.
  - Shares a recording by link through `km003c-share`, a service you can also
    host yourself.
  - `--replay FILE` plays a recording as if its meter were connected.
- **Recordings.** A `.km003c` file keeps what the meter sent, samples and PD
  messages on one time axis, about 3 KB/s at 1000 SPS, so decoding improves
  with the software that opens it. One cut short by a crash opens up to its
  last seconds.
- **CLI.** One `km003c` command, in the release archives too:
  - `record` writes recordings, rides out a meter that goes away and comes
    back, and takes marks while it runs; `watch` shows the same stream as
    text or JSON Lines.
  - `record --battery adb` adds the battery of the Android phone being
    charged, over Wi-Fi, and `inspect` then tells how much of the charger's
    energy reached it.
  - `inspect` sums a recording up: statistics over all of it, an interval or
    windows, the PD contracts in turn, requests refused and resets, and the
    PD messages, as text or JSON.
    `export` makes a CSV or Parquet table of its measurements, its PD
    messages or its marks.
  - `settings` shows and changes the meter's settings, `firmware` lists,
    downloads and installs firmware, and `cable` reads a cable's e-marker.
- **Firmware 2.x.** Replies are decoded by the meter's firmware version.
  Releases 1.8.6 to 2.0.7 were checked on a meter with hardware 2.1.
- **Firmware installation** (experimental), newer, older or the same again,
  verified by reading it back; see [FIRMWARE.md](FIRMWARE.md).
- **PD decoding.** Vendor defined messages in words, among them Discover
  Identity, SVIDs and modes, DisplayPort and Thunderbolt; Status,
  PPS_Status, Revision, Manufacturer_Info and
  Source_Capabilities_Extended; Hard Reset, Cable Reset and receive errors;
  and which messages the meter sent itself.
- **Library.**
  - `Session` runs a connection for a front end, with reconnection, settings
    and downloads; `LiveStream` runs a stream from a meter the caller holds.
  - `Timeline` puts measurements and PD messages on one time axis,
    `MeasurementAccumulator` integrates charge and energy, `PdLogger`
    describes PD messages, `PdContract` follows the power contract, and
    `summary` works out statistics and contracts.
  - `Settings` names what it decodes and covers the offline recorder and the
    display; `KM003C::write_settings` changes it. `firmware` has the
    installer.
  - Features: `capture`, `tables` (Parquet and CSV), `export`,
    `preferences`, `firmware-catalog` and `usb-ids` (vendor names). It also
    builds for WebAssembly.
- **Python.** One wheel per platform for every CPython from 3.8 up, and a
  source distribution. `parse_packet`, `parse_packet_with_graph_rate` and
  `parse_raw_adc_data` take the meter's `firmware` version.

### Changed

- **Breaking:** the CLI's six programs are one: `adc_simple` is `km003c
  measure`, `adc_queue_simple` and `test_usbpd` are `km003c watch` and
  `record`, `offline-log` is `km003c logs`, `pd_trace` is `km003c
  debug trace` and `memory_scan` is `km003c debug memory`. The meter's logs
  download as CSV or Parquet tables only, no longer as JSON.
- **Breaking:** Parquet and CSV tables of measurements have 22 columns:
  `device_time_ms`, the meter's own clock, replaces `sequence` and `marker`,
  and `discarded_repeats` and `cumulative_discarded_repeats` replace the
  `discarded_sequence_samples` pair. The CLI writes the meter's logs in the same
  columns.
- **Breaking:** one `SampleRate` replaces `GraphSampleRate` and
  `adc::SampleRate`; in Python its `hz` is a float. The 10 kSPS rate and
  `Attribute::AdcQueue10k`, which the firmware does not have, are gone.
- **Breaking:** times are a `DeviceTime`, the meter's millisecond clock with
  its wrap handled, instead of a `uom` `Time`: in `PdStatus`, `PdEvent`, the
  decoded PD events and `PdTrace`. AdcQueue samples have it as `timestamp`
  in place of `sequence` and `marker`; `sequence_range` is `time_range`, and
  `DeviceTime::since` does what `sequence_elapsed` did. Python has
  milliseconds as an int.
- **Breaking:** `PdEventData::Connect` and `Disconnect` carry the CC line,
  status records that are neither are `Link` and `UnknownStatus` instead of
  an empty `PdMessage`, and `sop` is a `Sop`. The `PD_CONNECTION_*`
  constants are `PD_EVENT_CODE_*`.
- **Breaking:** `AdcDataSimple::temperature` is `None` when the meter did not
  measure it, `sample_rate` is no longer an `Option`, and the CC2, D+ and D−
  averages are in `tail`, which only firmware 1.x fills with them.
  `reserved_36` replaces `vendor_flags`, and `AdcDataSimple::decode`
  replaces `From<AdcDataRaw>`.
- **Breaking:** `KM003C::send` takes a `Command` rather than any `Packet`.
  `Packet::from_raw_with_context` replaces `from_raw_with_graph_rate`, and
  `PdTrace::from_bytes` takes the firmware's layout; a protocol event it
  called `Unknown` is a `State` with its code.
- **Breaking:** `LogMetadata` names its fields: `completion_marker`,
  `max_samples`, `reserved_0x16`, `reserved_0x28` and `checksum` replace
  `unknown_0x10`, `flags` and `reserved_tail`. In `Settings`, `language`
  replaces `language_selection`, `saved_sample_rate` replaces
  `mtools_device_mode`, `record_max_samples` replaces `sample_interval`, and
  `screen_orientation` returns a `ScreenOrientation`.
- **Breaking:** payloads and wire bytes are `bytes::Bytes` rather than
  `Vec<u8>`. Python is unchanged in this, and its classes and stubs follow
  the rest.
- **Breaking:** `KMError` tells more apart: `Truncated`, `WrongLength`,
  `Rejected`, `NotReadable`, `StreamingActive` and others replace
  `InsufficientData`, `ParseError` and many `Protocol` and `InvalidPacket`
  texts.
- **Breaking:** quantities are `uom-ng` 0.40 types, the crate `usbpd` 3 uses,
  re-exported as `km003c_lib::uom`; `usbpd` is 3.1. The key constants in
  `auth` are `LazyLock`s. Rust 1.99.1 is required.

### Fixed

- The app plotted samples twice that the meter sends twice, up to 63 at a
  time at 1000 SPS, and could count them twice in charge and energy.
- The firmware trace named most Type-C states wrongly.
- `AdcDataSimple::sample_rate` always said 2 SPS, and the real rate was mixed
  into the CC2 average.
- PD connection events were shown hours early once the meter had run for
  4.66 hours.
- `LogMetadata::interval` read a log's sample limit, which gave the
  interval only for the usual 10 000 samples at 10 s.
- The meter's logs failed to download when the meter's total was a little
  ahead of the last sample, as firmware 2.0.6 writes it. Long reads of the
  meter's memory, those downloads included, follow each reply's encryption
  flag and are split where firmware 2.0.5 mixes plain and encrypted data.
- Reading the settings failed on firmware 2.x once streaming was authorized.
- A PD message cut short or damaged could crash the decoder, and a reply
  whose last part announced another was refused.
- Serializing a packet too large for its header panicked; it is an error.
- `get_device_info` reported success with empty fields when nothing could be
  read.

### Removed

- `km003c-egui`; use the app above. Its three plots, among them charge and
  energy over time, are one chart without those two.
- `KM003C::extract_pd_status` and `extract_pd_events`; use
  `Packet::get_pd_status` and `get_pd_events`.

## [0.4.0] - 2026-09-22

### Added

- `DeviceSelector` and `DeviceConfig::select()` open a specific KM003C by USB
  serial number or bus address. A USB reset now reopens the same unit instead
  of whichever KM003C the OS lists first.
- `PacketPeek` reads a framed response's type and transaction ID from the
  header bytes alone, without parsing the body.
- `Packet::find_payload()` for selecting a payload the typed accessors do not
  cover.
- `auth::MemoryReadConfirmation` and `auth::parse_memory_read_confirmation()`
  expose the confirmation layout that was previously private to the device
  layer.
- Python bindings for the authenticated commands, so host tooling no longer has
  to re-implement the AES keys, CRC layout and header framing:
  `build_memory_read_packet()`, `decrypt_memory_payload()`,
  `parse_memory_read_confirmation()`, `build_streaming_auth_packet()`,
  `parse_streaming_auth_response()`, `parse_log_metadata()` and
  `parse_offline_log_samples()`.
- Python constants for the USB interfaces/endpoints, the documented device
  memory map, `ATT_PD_TRACE`, `ATT_LOG_METADATA` and the PD-monitor,
  MemoryRead and StreamingAuth command codes.
- `PdTrace`, `PdTraceStateEvent`, `PdTraceProtocolEvent` and `LogMetadata` are
  registered with the Python module.

### Fixed

- `EnablePdMonitor` (0x10) and `DisablePdMonitor` (0x11) parsed back as
  `Packet::Generic`, so captures of the library's own traffic were left
  unclassified. Both now round-trip.
- `LogMetadata` was exposed to Python as a class with no readable attributes.
  It now has getters for every field.
- Every request parsed its response twice: once inside the correlation
  predicate and once for real. Correlation now peeks at the header instead of
  copying the transfer and allocating a `Vec` per logical packet.
- A short HardwareID read no longer authenticates with a zero-filled
  credential; it fails instead.
- `read_memory_block()` rejects a call made while AdcQueue streaming is active
  rather than consuming an in-flight response as ciphertext.
- GUI: the accepted forward sequence step is now derived from the configured
  rate. A stall longer than ~33 s at 2 SPS used to be classified as an
  out-of-order sample, after which every following sample was discarded until
  the counter wrapped. A run of rejected samples now restarts continuity.
- `AttributeSet::from_raw()` masks bit 15, which the 15-bit wire field cannot
  carry, and `AttributeSet::iter()` no longer scans it.
- `PdStatusRaw` re-encodes by rounding rather than truncating, matching
  `AdcDataRaw`.

### Changed

- `usbpd` comes from its 2.0.0 crates.io release instead of a git revision of a
  fork. The EPR and chunked-message work that revision carried was upstreamed
  and released, so the fork only held a pre-review snapshot of it. Published
  builds of `km003c-lib` already resolved `usbpd` from the registry, so this
  also removes a difference between what CI tested and what users got.
- **Breaking:** `Packet::GetData` carries an `attributes: AttributeSet` instead
  of `attribute_mask: u16`, and `Packet::StartGraph` carries a typed
  `rate: GraphSampleRate` instead of `rate_index: u16`. A `StartGraph` header
  with an undocumented rate index now parses as `Packet::Generic` rather than
  being coerced. The Python dictionary keys `attribute_mask` and `rate_index`
  are unchanged.
- **Breaking:** `RawPacket::validate_correlation()` takes an `AttributeSet`.
- **Breaking:** `PdEventData::Connect` and `PdEventData::Disconnect` are unit
  variants. In Python they were both indistinguishable from `None`; they are
  now `{"Connect": None}` and `{"Disconnect": None}`, and a PD message is
  `{"PdMessage": {"sop": ..., "wire_data": ...}}`.
- **Breaking:** `PdEventStream::pd_messages()` yields `&[u8]` instead of
  `&Vec<u8>`, `HardwareId::bytes` is private behind `as_bytes()`, and
  `DeviceConfig` is `Clone` rather than `Copy`.
- `auth::build_memory_read_packet()` and `auth::build_streaming_auth_packet()`
  delegate to `Packet::to_raw_packet()`, so the vendor header layout has one
  definition. The device layer no longer special-cases these two commands.
- `Settings` implements `Serialize`/`Deserialize` under the `serde` feature.

## [0.3.0] - 2026-07-22

### Added

- Shared stateful USB PD decoding, including chunked EPR messages.
- Typed offline-log catalogs and samples, including high-level encrypted
  downloads and final-accumulator validation.
- `offline-log` CLI with metadata inspection and CSV/JSON export.
- Explicit-rate AdcQueue decoding in Python through
  `AdcQueueRawData.decode()` and `parse_packet_with_graph_rate()`.
- Level-2 calibration authentication through
  `KM003C::authenticate_calibration()`.
- `AuthCredential` distinguishes the StreamingAuth credential from a device
  `HardwareId`.
- Lossless, CRC-validated, read-only Settings parsing with typed accessors for
  firmware-confirmed fields and `KM003C::request_settings()`.
- Typed firmware PD state traces, including confirmed Type-C and
  protocol-engine events.
- Configurable GUI plots for voltage, signed and absolute current/power,
  charge, energy, CC1/CC2, and D+/D-.
- GUI recording and plot-buffer export to Parquet or CSV, with missing-sample
  quality data and separate signed net and positive-throughput accumulators.
- A combined GUI timeline for wire-level USB PD messages and firmware state
  traces, with independent filters for both sources.
- GUI browsing, download, plotting, and Parquet/CSV export for recordings
  stored on the KM003C.

### Changed

- `Packet::StreamingAuth` and its Python dictionary representation now name
  their 12-byte value `credential` instead of incorrectly assuming it is
  always a HardwareID.
- Context-free AdcQueue parsing now returns `AdcQueueRawData`; use
  `decode(GraphSampleRate)` when the `StartGraph` rate is known.
- `AdcQueueData` stores its configured `rate`, and
  `has_dropped_samples()` uses that rate directly.
- `AdcDataSimple::sample_rate` is now `Option<SampleRate>` so unknown wire
  indices are not misreported as 2 SPS. The original index is available as
  `sample_rate_raw`.
- `KM003C::read_memory_block()` returns exactly the requested number of bytes
  instead of exposing AES block padding.
- The Python package version is derived from the Rust crate version.
- PD status and event measurements share one representation, and the stateful
  decoder resets negotiation state on connection changes.
- The GUI distinguishes signed charge/energy from positive transferred totals
  and excludes duplicate, stale, and invalid-sequence samples from integration.

### Fixed

- Multi-transfer and non-block-aligned memory reads.
- Lossless ADC and AdcQueue parsing, including marker, flags, and unknown rates.
- PD timestamps, connection-state resets, and connection-status stability.
- Semantic round-trips for authentication and protocol packets.
- StartGraph validation when StreamingAuth does not grant AdcQueue access.
- StreamingAuth response decoding now preserves firmware auth levels 0, 1,
  and 2 instead of treating the level field as a Boolean flag.
- Parsing of populated zero-count firmware trace responses.
- Debounced GUI Type-C connection state during attach and detach transitions.

### Removed

- `KM003C::receive_memory_read_data()` and the synthetic
  `Packet::MemoryReadResponse` variant. Use `KM003C::read_memory_block()` for
  correlated device reads, or `auth::decrypt_memory_read_response()` for
  captured ciphertext.

## [0.2.0] - 2026-07-19

### Added

- Type-safe `uom` quantities for measurements, timestamps, and sample rates.
- Correlated USB request/response handling and complete bulk-frame reads.
- Recorded-capture tests for ADC, AdcQueue, authentication, and PD events.
- Cross-platform CI, MSRV checks, and Python binding validation.
- A single Rust 1.97 minimum supported version for the workspace.

### Fixed

- Rate-dependent AdcQueue scaling for CC1, CC2, D+, and D- measurements.
- Streaming-rate reporting now uses the device sequence clock.
- Validation of memory-read confirmations and streaming-auth failures.
- Parsing of chained AdcQueue/PD responses and legacy PD connection events.

[Unreleased]: https://github.com/okhsunrog/km003c-rs/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/okhsunrog/km003c-rs/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/okhsunrog/km003c-rs/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/okhsunrog/km003c-rs/releases/tag/v0.2.0
