# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `km003c_lib::summary`, what `km003c inspect` sums up, for every front
  end: `Timeline::stats` and `OfflineRecordingView::stats` give VBUS,
  current and power (minimum, mean over time, maximum), charge and energy
  over a range of samples, and `contracts` the PD contracts of a capture in
  turn with the same for each.
- A range selected on the Slint app's chart is summed up above it: the
  means of VBUS, current and power over time with their extremes, and the
  charge and energy that flowed.

- `Settings::choices` and `SettingChange::chosen`: the changeable settings
  as positions in the lists of the meter's menus (`Choice`, `Choices`,
  `Language::ALL`, `ThemeColor::CHOOSABLE`, `ScreenOrientation::ALL`), so a
  front end's controls map to the meter without knowing its order. The
  Slint app uses them instead of its own tables.
- `just android-check` runs Clippy on the Android build.

- `Session::replay` plays a capture as if its meter were connected: it
  builds the meter's responses again from the capture's payloads, keeps
  their timing (`ReplayOptions::speed`, looping by default) and sends the
  session's events, responses included, so a front end shows and records a
  replay as it would the meter; settings and stored recordings answer as
  with no meter. The Slint app plays one with `--replay FILE [--speed N]
  [--once]`, the web app with `?demo` (or `?demo=name.km003c`), and without
  WebUSB the web app now shows the demo where it showed a still capture.
  The MCP smoke test records a replay as CSV and checks the capture and
  both tables, so recording is tested without a meter.

- PD exports of a capture (`km003c_lib::export`, the `export` feature):
  the PD table, `pd/1`, one row per entry with the fields of `PdRecord`
  and on the measurements' time axis, in Parquet or CSV; the PD messages
  as text, as the app copies them, with what each answers; as JSON; and a
  zip bundle of the capture, its measurements, its PD messages and a
  manifest. They write to any `Write`, so the browser can use them too.
  `km003c export -o run.parquet` now writes `run.pd.parquet` beside the
  measurements (`--no-pd` leaves it out), `-o run.txt`, `-o run.json` and
  `-o run.zip` write the others, and `record run.parquet` exports the PD
  table too. The table encoder takes text columns, quoted in CSV, and
  `write_atomically` is public.

- `MeasurementColumns`: measurements as a vector per column, named and
  typed as the recording columns, from `from_samples`, `from_offline` or a
  file; the columns a recording stored on the meter lacks are `None`.
  `into_named` gives each as `ColumnValues`, which a data frame library
  takes in a few lines (the crate's README shows polars).
  `read_recording_bytes` reads a Parquet or CSV recording from memory, also
  in the browser, as a `RecordingFile`: the columns, `unix_time_ms` when
  the file has it, and the Parquet metadata.

- `record` rides out USB trouble. At the start it tries again every second
  for up to `--connect-timeout` (30 s) while the meter cannot be reached,
  as while it is being plugged in, saying so once. When the meter goes
  away or stops answering during a recording, it is marked in the capture
  (a `disconnected` marker), the file stays open, and `record` connects
  again every second for up to `--reconnect-timeout` (5 min); once the
  meter is back the recording goes on into the same capture with a
  `reconnected` marker, and the time away is a gap in the measurements
  (`missing_samples`, `gap_duration_us`). The text, JSON and the final
  summary say when the meter went and came back. Only a meter that does
  not come back in time ends the command with an error, with the capture
  finished. A meter whose clock started over meanwhile (it lost power) is
  told apart: the capture's times go on from where its old clock would
  have been, and `Capture::clock_restarts` tells readers where its clock
  started over (`CaptureWriter::reconnected`,
  `Timeline::device_reconnected_after`, `Timeline::restart_clock`,
  `MeasurementAccumulator::resume_after`).
- Markers: while `record` runs, SIGUSR1 adds one, and so does each line
  read from stdin when it is a pipe or a FIFO (or a terminal, with
  `--stdin-marks`): `echo "phone plugged in" > fifo`. A marker is stored
  in the capture at the meter's latest time with the host's time and
  shown at once (`mark` in text, a `marker` record in JSON). `inspect`
  lists them after the contracts and among the PD messages (`** MARK **`),
  with `markers` in JSON, and `export --markers markers.csv` writes them
  out. Captures get a `/marker` channel; the format stays
  `km003c-capture/1`, since readers skip channels they do not know, so
  older versions read new captures without their markers
  (`CaptureWriter::mark`, `Capture::markers`, `Timeline::markers`).
- Statistics over an interval and in windows: `inspect --from` and `--to`
  now select the measurements and the contracts too (cut to the interval,
  `ended_by: interval_end` for one that went on), so `inspect run.km003c
  --time local --from 19:22:30 --to 19:25` gives VBUS, current and power
  (mean over time, minimum, maximum), charge and energy for those minutes.
  `inspect --every 1s` adds a table with the same for each window (JSON
  `windows`), from `--from` or the first sample; `export --resample 1s`
  writes one row per window in the recording schema, the electrical
  columns as means over time, the cumulative ones at the window's end and
  the gap columns summed. Durations take `ms`, `s`, `m` and `h`.
- Requests that come without Source_Capabilities, as when the meter is
  plugged in mid-negotiation, are no longer shown as a raw RDO. A capture
  reads them against the same source's capabilities from elsewhere in it:
  offered earlier on the same attachment (before a Hard Reset), then later
  on it, then on an earlier attachment, then on a later one; the PDO at
  the position must be of a known type and hold a PPS or AVS voltage. The
  text says where they came from, `RDO: PPS PDO#6 @ 9.00V / 2.20A (PDO type
  from later Source_Capabilities)`; `watch` and `record` use those seen
  before. Without any, the RDO is read every way, `as PPS: 9.00V / 2.20A;
  as Fixed/Variable: 2.25A (Max 0.44A), unlikely` (and as AVS where that
  is well formed), the plausible reading first. The contracts of `inspect`
  do the same, with `inferred_from` and `readings` in JSON
  (`RequestCapabilities`, `PdRequest::inferred`, `RdoReading`,
  `Timeline::infer_requests`).
- What a PD message answers follows every message still waiting for an
  answer, on each SOP and from each end: a VDM REQ waits for its ACK, NAK,
  BUSY or Not_Supported, a Get_* message for its reply, a swap or
  Soft_Reset for Accept, a Request for Accept, Reject or Wait. A message
  that answered something else no longer drops a waiting query, so a
  charger's Not_Supported to a sink's Discover SVIDs, sent while the
  sink's Request was in flight, is no longer taken for the answer to the
  Request (seen with Linux's tcpm), and the Accept after it is. When a
  reply could answer either of two waiting messages, the text says so,
  `+4 ms after Discover SVIDs REQ (or Request PPS PDO#6 …)`, and PD records
  get `reply_or`. `inspect --pd` shows what each message answers too.
- `km003c export --force` replaces an existing output file, through a new
  file renamed over it, so a failed export leaves the old one; it still
  refuses to write over the capture it reads.
- Time bases in the CLI: `--time elapsed|meter|local|utc` shows samples, PD
  messages and contracts as seconds since the recording started, on the
  meter's clock, or as the host's wall-clock time (local time of day or
  UTC ISO 8601, with milliseconds), placed from the capture's start time.
  `watch` and `record` default to `elapsed` and `inspect` to `meter`, as
  before. JSON records gain `unix_time_ms`, and `export --unix-time` adds a
  `unix_time_ms` column (`write_measurement_recording_with_unix_time`).
- `km003c inspect` sums a capture up: VBUS, current and power (minimum,
  time-weighted mean, maximum), net charge and energy, and every PD
  contract in turn, from its accepted Request to the next one for another
  PDO or a Disconnect or reset, with what was requested (a PPS session is
  one contract with its range of voltages and currents), its duration,
  means, charge and energy. `--json` has the same under `summary`.
- PD filters: `--type Request,Source_Capabilities` in `inspect` and in the
  text of `watch` and `record`, `--from` and `--to` in `inspect`, and
  `--collapse`, which folds a run of identical exchanges, such as a PPS
  keep-alive Request with its Accept and PS_RDY, into one line with the
  count and the time span.
- `watch` and `record` repeat their column headings, now with units in
  brackets, every 50 lines of text (`--header-every N`, 0 for once).
- `watch` and `record` stop on SIGTERM, and on SIGHUP unless it is ignored
  (Linux), as cleanly as on Ctrl+C: the meter's streams stop and the
  capture is finished. SIGTERM used to kill the process, leaving the meter
  streaming and the capture cut at its last ten-second block.

- `km003c watch` and `km003c record`, one stream with one set of flags:
  AdcQueue samples and PD messages together by default (`--no-adc`,
  `--no-pd`, `--trace`, `--rate`, `--duration`). Text shows each PD message
  with its direction and what it answers (`+2 ms after Request`); `--json`
  prints JSON Lines whose `sample` records have the recording columns and
  whose `pd` records have the PD table's fields. `record` shows the stream
  as it records, and `record run.parquet` (or `.csv`) records `run.km003c`
  and exports the table when it stops. `km003c inspect FILE --json` prints a
  capture's summary and PD messages as one document.
- `km003c_lib::stream`: `LiveStream` and `StreamPlan` run a stream from a
  meter the caller holds, with the session's policies (poll interval,
  failures in a row, AdcQueue restart after a stall), and stop it whole.
  The session task now takes its policies from there.
- `PdRecord`, a PD log entry as a row of the `pd/1` table: sender, message
  type, ID and roles from the header, label, details, bytes, its exchange
  and what it answers, and the nearest VBUS and IBUS.
- `MeasurementRow` is public, with `serde`, and `Timeline::push_packet` adds
  a whole stream response.

- The Slint app's **Firmware** tab: a build from ChargerLAB's catalog or a
  `.mencrypt` file, checked against the meter, installed and read back, on
  the desktop, in the browser and on Android.
- `Session::reserve_usb` and `UsbReservation`: while one exists the session
  refuses to connect, so a firmware update cannot lose the meter to a
  pending reconnection. `PreparedFirmwareUpdate::prepare_reviewed` refuses a
  meter that changed since the check; `FirmwareDeviceCheck` gains
  `serial`, `installed_label`, `change_label`, `backup_file_name` and
  `same_meter`, `FirmwareInstallStage` a `Display`, and `FirmwareRelease`
  and `FirmwareMetadata` `notes` (and the release a `label`).
- A phone layout for the Slint app: a navigation rail on a phone on its
  side, with the readings on one line; held upright, chips on one scrolling
  line, the packet list in the chart's place, the sample rate and Reconnect
  behind ⋮, settings labels above their controls and larger packet rows.
  Android's back gesture (and Escape on the desktop) steps back through
  dialogs, the selection, the packet list and an opened capture before
  leaving the app, and never leaves it during a firmware installation.
  Dialogs cover the whole window and stay above an on-screen keyboard.
  Checked on a Pixel 8 Pro with a KM003C, upright and on its side.
- On Android the firmware catalog and sharing reach the network: the app
  declares the INTERNET permission, and the catalog client uses Mozilla's
  roots (`webpki-root-certs`) there instead of rustls-platform-verifier,
  which needs a JNI setup the app does not do.
- The Android build needs NDK r30: skia-bindings 0.157's prebuilt Skia
  links a libc++ function older NDKs lack, and the app closed at start.
- A `desktop-femtovg` feature builds the Slint desktop app with FemtoVG on
  wgpu, the browser build's renderer, instead of Skia, for comparing the
  two.
- An About tile on the Slint app's Settings tab: version, commit and its
  date, platform, the interface and chart renderers with the wgpu backend
  and GPU, the Slint revision and the share service, links, the license and
  the "Made with Slint" attribution, and a button that copies it all with
  the connected meter for a bug report.
- The packet list shows who sent each message to whom and joins the
  messages of an exchange with a bracket, each answer with its delay and a
  note where an answer never came; selecting a packet highlights its
  exchange in the list and on the chart, and copied text keeps the links.
  From `pd_tracks::direction` and `PdLinks` (`link`, `note`), built on the
  exchange detection the chart's labels already used.
- The interface size on the Slint app's Settings tab: a slider with stops
  from 80 to 150 % of the system's scale, and Ctrl+=, Ctrl+− and Ctrl+0 on
  the desktop, applied at once and kept in `Preferences::ui_scale`. The
  browser keeps its own zoom.
- The web app keeps its settings in localStorage, as the JSON the desktop
  keeps in a file (`Preferences::from_json`, `to_json`); applying and
  storing them is shared by every build of the app.
- The Slint chart's cursor, showing the time and the value of every shown
  series under the pointer; value axes that are stable, fitted to the data
  in view or set by hand by scrolling and dragging them
  (`Preferences::y_scale`, `y_ranges`); and copying PD packets as text,
  from `pd_tracks::entry_text` and `trace_text`.

- `km003c-share`, a web service that stores uploaded `.km003c` captures and
  serves them by unguessable link: upload with size, duration, free-space
  and per-address limits; the file, cacheable forever and readable from other
  origins; a JSON summary of the PD traffic (message counts, revisions,
  Discover Identity, source capabilities) that never includes the meter's
  serial number or UUID; deletion with a per-upload token; and `/c/{id}`
  link pages with Open Graph previews that send browsers on to the web app.
  Postgres keeps the rows, a local directory the files, stored once per
  content. `km003c-share admin` lists, searches, deletes and re-analyzes
  captures.
- `Sop` names the start-of-packet ordered set of a PD message (SOP, SOP',
  SOP'', and the two debug sets) instead of a bare index; logs print `SOP'`
  where they printed `SOP1`. Python keeps the index.
- `PdLogEntry::kind` (`PdLogKind`) says what an entry records — connect,
  link event, message type, chunk, parse error — so code can act on entries
  without matching their display titles. `PdContract` and `is_good_crc` use it.

- Responses decode by firmware version. `FirmwareVersion` and `ParseContext`
  (`Packet::from_raw_with_context`, set by `KM003C` from the meter's reported
  version) pick the layout of the nearest older release checked on a meter;
  an unknown version gets the newest layout. Firmware 1.8.6, 1.9.5, 1.9.9,
  2.0.0, 2.0.1, 2.0.5, 2.0.6 and 2.0.7 were installed and probed on HW 2.1:
  the layout changes between 1.9.9 and 2.0.0. The device logs a warning for
  an unchecked version. The Python `parse_packet`, `parse_packet_with_graph_rate`
  and `parse_raw_adc_data` take an optional `firmware` string.
- `DeviceTime`, the meter's millisecond clock with wrap-aware `since`, is the
  timestamp of PD status blocks, PD events, decoded PD messages, AdcQueue
  samples, measurements and PdTrace records.
- `LogMetadata::checksum` and `checksum_matches`: firmware 2.x stores a CRC-32
  of the entry in bytes 0x2C-0x2F (formerly part of `reserved_tail`, now
  `reserved_0x28` plus `checksum`).
- `PreparedFirmwareUpdate::prepare_without_backup`.

- `Settings` exposes the offline recorder's configuration and the display
  timeouts, read from the firmware's settings accessors: `record_interval`,
  `record_start_threshold`, `record_stop_threshold`, `record_max_samples`,
  `record_file_letter`, `record_data_offset`, `auto_dim_timeout`,
  `screen_saver_timeout` and `theme_color`.
- `PdEvent::sent_by_meter` (bit 6 of a PD record's flag) tells what the
  meter sent from what it received: 0xC0 marks a message it transmitted
  itself, such as the Discover Identity requests and GoodCRCs of its eMarker
  module, and 0x45 a status record it generated. The PD log and `pd capture`
  show `SOP1 (sent by meter)`, and `km003c cable` skips the meter's own
  requests when looking for the cable's answer.
- PD status records with events 4, 5 and 6 decode as `PdEventData::Link`
  (`PdLinkEvent`): Hard Reset and Cable Reset, sent by the meter or received,
  a transmission the meter retries for want of a GoodCRC (0x96), and the eight
  receive errors of its PD decoder (`PdReceiveError`), instead of `Device
  status 0x..`. A Hard Reset clears the decoder state and the shown contract.
  The PD log gets a `Reset` category with its own colour.

- `AdcQueueSampleRaw::timestamp_ms` and `AdcQueueSample::timestamp_ms` give a
  sample's full device time: the firmware stamps samples with the low 32 bits
  of its millisecond uptime counter, the clock of the PD timestamps, split
  into `sequence` (bits 0-15) and `marker` (bits 16-31).

- `km003c cable` waits for the seated cable's Discover Identity answer and
  prints its vendor, product, USB speed, VBUS current and voltage rating,
  latency, termination and EPR capability, as text or `--json`. The meter
  sends the request on SOP' itself while its *USB-C eMarker* module runs
  (observed with firmware 1.9.5 and 2.0.7); the host only listens. A cable
  without an e-marker answers nothing, and the timeout message says so. Based
  on the decoder proposed in #67.
- `pd_vdm` describes vendor defined messages for display: the structured VDM
  header, and for Discover Identity ACKs the port partner's UFP/DFP VDOs or the
  cable plug's passive, active (VDO 1 and 2) or VPD VDO. `PdLogger`, the GUIs'
  PD log and `pd capture` show these lines instead of raw `Data` debug output.
  Product type VDOs in a layout usbpd does not decode, such as the SVDM 1.0
  answers the eMarker module also asks for, are listed raw with the reason.
- The PD log and `pd capture` describe Get_Manufacturer_Info and
  Manufacturer_Info, which the eMarker module sends to the cable plug, the
  SVIDs of a Discover SVIDs ACK, and the modes of a Discover Modes ACK, with
  Thunderbolt 3 cable and device modes and DisplayPort capabilities in words.
  DisplayPort Status Update, Attention and Configure, Source_Capabilities_Extended,
  Status (a port's on SOP, a cable plug's on SOP'/SOP''), PPS_Status and Revision
  are described too. Identity answers show the connector type, `no XID` when
  the Cert Stat VDO is zero, and SVDM 1.0 answers in PD 3.x messages are
  decoded like SVDM 2.x ones.
- With the new `usb-ids` feature, enabled in the CLI and the desktop GUIs,
  vendor IDs carry their names from the USB ID Repository, such as
  `0x060F (Joinsoon Electronics Mfg. Co., Ltd)`.

- Simultaneous PD and ADC capture in `km003c pd capture --adc`, with selectable
  sample rates, console decimation and optional CSV output containing every
  accepted ADC sample, device timing, auxiliary voltages and gap counts.
- An official-first firmware client shared by CLI, desktop and browser GUI,
  with archive fallback after HTTP, catalog or package validation errors.
  Fallback matches version, build date, size and CRC; callers can inspect the
  actual source and failure reason. Browser requests use OSS V1 signed URLs.
- Named encrypted-value records and standard CBC decoding for embedded keys,
  preserving their values and lazy initialization. The Nix shell automatically
  selects a CA bundle for Python/OpenSSL without disabling TLS verification.

- An egui Firmware tab for catalog/local packages, upgrades, downgrades and
  reinstalls, with device checks, confirmation, verified backup storage and
  library progress. Browser backups await a File System Access write and close.
- `Session::disconnect_and_wait()` releases the measurement USB handle before
  another operation takes ownership.
- A pinned Nix development shell with desktop GUI runtime libraries and paths.

- `InstalledFirmwareInfo::validate_application()` checks saved application
  bytes against their vectors, embedded identity and original CRC, normalizing
  the bootloader's committed size/CRC fields during CRC calculation.
- A public firmware mirror in `km003c-resources`, with 21 validated manufacturer
  packages, release notes and unique build IDs. Native and browser library users
  can parse the JSON catalog and validate complete package SHA-256/size as well
  as firmware CRC and identity. Version-only selection rejects ambiguous builds.
- Experimental firmware package and bootloader APIs, with unified CLI commands
  for official release listing/download, local inspection, device checks and
  installation of newer, older or same-version images. Updates preserve an
  application backup, use a stable USB port across DFU transitions, and verify
  full readback including the bootloader's final metadata patch. The complete
  1.9.9 -> 2.0.7 -> original 1.9.9 cycle passed on hardware 2.1, with matching
  final application bytes and an unchanged acquired bootloader region.
- The release workflow builds `km003c` wheels for Linux, macOS and Windows on
  both x86-64 and arm64 plus a source distribution, and uploads them to PyPI
  through trusted publishing, so `pip install km003c` no longer requires a Rust
  toolchain. A manual run publishes only when asked for.
- A `polars` feature for recording and export, moved from `km003c-egui` so
  every front end shares it:
  - `OfflineExport` and `write_offline_recording` write downloaded offline
    logs in the same 23-column schema.
  - `measurements_to_dataframe`, `OfflineRecordingView::to_dataframe`,
    `read_recording` and `recording_schema` work with polars `DataFrame`s.
    The crate re-exports `polars`, whose version is part of this feature's
    API.
- `OfflineRecordingView` places a downloaded offline log on a time axis in the
  units of live measurements and derives transferred charge and energy.
- `PdContract` follows a USB PD negotiation to the power contract in effect
  (`usbpd` feature). A contract survives a reconnect of the meter, marked as
  seen before it, until a new negotiation or a detached sink replaces it.
- `PdTrace::entries()` describes the firmware trace for display as
  `PdTraceEntry` values.
- A `preferences` feature with `Preferences`, the settings the GUIs share,
  saved as JSON.
- `Metric` implements serde's traits with the `serde` feature.
- `PdMonitor` follows a meter's PD activity for a front end: it describes
  each event for the log, detects an attached sink and tracks the contract.
  The egui and Slint apps use it instead of wiring `PdLogger`,
  `PdConnectionTracker` and `PdContract` together themselves.
- `PdRequest` is a Request or EPR_Request with the PDO it selects. It prints
  the `RDO:` line of the log and the contract line; `PdContract::request`
  returns it.
- `PdLogEntry::raw` holds the wire message or unknown status record behind an
  entry, and `pd_log::format_hex` prints bytes as `45 34 12`.
- `Packet::into_payloads` and an `into_*` twin for each `get_*` accessor
  (`into_pd_events`, `into_settings`, ...) move payloads out of a packet.
- `SampleRate::ALL`, `hz` and `label`; the egui and Slint apps drop their
  own rate lists and the egui `SampleRateOption` copy of the enum.
- `LogMetadata::export_stem` names exports of an offline recording
  (`km003c-A01`). The CLI, egui and Slint used three different names
  (`A01.d.csv`, `A01.d-<time>`, `km003c-A01-<time>`).
- `.km003c` captures (feature `capture`) and `km003c capture record`, `info`
  and `export`. A capture is an MCAP file of what the meter sent: PD event
  records whole, every PD status block and AdcQueue sample column by column
  in pco (about 3 KB/s at 1000 SPS), optional PD trace and ADC snapshots, and
  responses that did not parse, on the meter's millisecond clock.
  `CaptureWriter` writes one as responses arrive; `Capture::read` reads it
  back, up to the last complete block of a capture that was cut short, and
  decodes PD events and measurements. `KM003C::request_frame` returns a
  response unparsed, and `recording::write_measurement_recording` writes
  measurements in the recording schema.
- The egui app records `.km003c` captures (Record Capture in Live Capture):
  to a file on the desktop, to a download in the browser. The session sends
  each response as `SessionEvent::Frame` while
  `Session::set_frame_forwarding` is on, and `runtime::download` offers bytes
  as a browser download.
- `Timeline` puts measurements, PD status blocks and described PD events on
  one axis, the meter's clock extended past restarts and the wrap. It fills
  from a live session (bounded by `TimelineCapacity`) or from a capture
  (`Timeline::from_capture`) and answers time lookups for a chart with PD
  markers and a linked message list.
- The egui app opens `.km003c` captures with Open capture… or a path on the
  command line. The chart shows exchange summaries and time-aligned packet
  lanes. Click an exchange to zoom to its packets, then a packet to inspect
  its decoded fields, wire bytes and nearby VBUS/IBUS readings.
  `CaptureMetadata::new` builds metadata without a connected meter.
- A range selected on the egui charts (Shift-drag) is shaded on every chart,
  limits the message list to it, and can be zoomed to or saved as a new
  `.km003c` capture, live or from an opened one. The app keeps the live
  responses as a capture in memory for this. `Capture::push_frame`,
  `slice` and `trim_before` build and cut a capture in memory, and
  `CaptureWriter::write_capture` saves one.

- `Capture::read` refuses files that would expand past `ReadLimits` (about
  33 million rows by default; `Capture::read_with_limits` sets others) with
  `CaptureError::TooLarge`, checking every compressed column's row count
  before decoding it and never decoding past it, so a small crafted file
  cannot take gigabytes of memory. `km003c-share` reads uploads with a
  limit of about 4 million rows.

### Changed

- The Slint app does less on its UI thread while streaming: the view, its
  axes and markers, is rebuilt at most once a frame rather than for every
  batch of samples (about 200 a second at 1000 SPS); the PD markers and
  exchanges are built when first needed after new PD data, once for a
  burst, and for an opened capture off the UI thread; a share link's
  capture is compressed off it on the desktop; and the browser shows that
  it prepares a recording's zip before building it. Measured with a replay
  at 1000 SPS, the app takes about a fifth of one core, nearly all of it
  Slint drawing the window at the display's rate (about 53 frames a
  second, the chart's own part 0.23 ms a frame), and 0.1 % when idle.

- The Slint app records a Parquet or CSV table as a capture and exports it
  when the recording stops: `NAME.parquet` with the measurements,
  `NAME.pd.parquet` with the PD messages, and `NAME.km003c` kept beside
  them. A crash costs the capture's last few seconds rather than the
  table, and the table follows the "identify" setting: the serial goes in
  only when captures store it. In the browser a table
  recording downloads as one zip of the tables, the PD messages as text
  and JSON and the capture, and the meter's own recordings export as
  Parquet or CSV there too.

- Parquet and CSV are written by one encoder on every platform, the
  `parquet` crate the browser already used, in place of polars: the
  `tables` feature replaces `polars` (and `browser` includes it), and
  `read_recording` returns a `RecordingFile` rather than a `DataFrame`. The
  files keep their columns, types and metadata keys, and files polars wrote
  read back. Parquet is zstd at level 3 on the desktop and Android, as
  before, and Snappy in the browser, where zstd would need a C compiler for
  wasm; without dictionary encoding, a recording comes out within about 5 %
  of the size polars wrote. Exports go through in chunks of 8192 rows
  rather than as one table in memory. Without polars the CLI's release
  binary went from 46 to 17 MB and builds from clean in 155 s instead of
  206, and the library with tables has 118 dependencies instead of 201.

- `inspect --from` and `--to` no longer imply `--pd`: they select an
  interval for everything `inspect` shows, the PD messages listed with
  `--pd`, `--type` or `--collapse`. The interval runs from `--from` up to,
  for measurements not including, `--to`.
- The CLI's commands follow what they do: `watch` and `record` replace `adc
  stream`, `pd capture` and `capture record`; `measure` replaces `adc read`,
  `inspect` and `export` replace `capture info` and `capture export`,
  `recordings` replaces `logs` and `debug trace` replaces `pd trace`. The
  old names still work for one release, with a note on stderr. Streaming
  commands write data to stdout and everything else to stderr.

- `PlotScaleMode::Stepped` is now `PlotScaleMode::Stable`; files saying
  `stepped` still load.
- `km003c-slint` is a member of the main workspace instead of an experiment
  with its own: it shares the lock file, takes its version from the
  workspace, and the workspace pins the Slint snapshot and patches `nusb`
  (the Android branch, which leaves the desktop backends unchanged).
  `cargo run -p km003c-slint` starts it; CI tests, lints and documents the
  Slint crates in their own job.
- The Slint web app draws with WebGPU only in Chromium browsers and with
  WebGL 2 elsewhere: Firefox's WebGPU shows half-drawn frames or, with
  readback, draws slowly. `?renderer=webgpu` or `?renderer=webgl` overrides
  the choice, `?capture=name.km003c` opens a capture served next to the page,
  and an unknown value is reported instead of falling back silently.
- The web pages of both apps show the KM003C logo as their favicon.
- The Slint app has one chart for the meter's data and opened captures alike,
  with the PD packets drawn over it. Its chips switch VBUS, IBUS, power, CC1,
  CC2, D+ and D− on and off (`Preferences::chart_series`); series of one unit
  share a Y axis of round steps. The view follows the newest data, keeps
  following through a zoom, and stops when dragged back. The three charts,
  their focus switch, the pause buttons and the PD tab are gone: the packet
  list holds the PD messages and the firmware trace, the sink, contract and
  CC lines sit under the readings, and the PD settings moved to View. The
  readings and the chart show |IBUS| and unsigned power.
- `Timeline` counts time from its first measurement, the start of the
  session, rather than from the earliest event: PD events the meter kept from
  before the session no longer push the start back hours.
- The Slint app records `.km003c` captures with its record button by
  default (`Preferences::record_captures`; Parquet and CSV remain), lists the
  captures in its recordings folder in the Files tab to open them, Android
  included, and saves a range selected on the chart (Shift-drag, or Select
  on a touch screen) as a capture: from an opened capture, or from the
  meter's responses, which it keeps for as long as their samples are shown.
- The Slint app opens the recordings stored on the meter in its chart, next
  to exporting them, and leaves the meter's serial number and UUID out of
  captures unless View says otherwise (`Preferences::identify_in_captures`).
- The Slint chart's time axis labels round times, in seconds or as a clock
  (`12:30`, `1:02:00`) for long spans, and its grid follows them.
- The Slint app shares a selected range or an opened capture by link through
  `km003c-share` (Share…), after showing what is uploaded and the service's
  terms, and opens shared links from View, the command line, or the web
  web app's `?share=<id>` with `#t=` for a moment in it.
- The Slint app pauses and resumes the measurements from its top bar, keeping
  a running recording's file. Its tooltips draw above every panel in the
  theme's colours, the chart's background and frame come from the palette,
  the Y axes follow a theme change, and packet labels keep the pointer's
  hover and take clicks while the meter's data streams in.
- GitHub Pages publishes the Slint web app instead of the egui one. In
  browsers with WebUSB it streams from the meter like the desktop app,
  choosing it once in the browser's dialog and reconnecting on its own after;
  captures record in memory and download. Without WebUSB it says it runs in
  a limited mode, opening captures and shared links, with a capture from a
  real meter to start with. The session's handling, readouts, chart feeding
  and recording are shared between the desktop, Android and the browser
  (`live.rs`), each platform supplying its files and reconnection.
- `km003c-share` sends its own address to the web app, and calls it that:
  `--web-app-url` (`KM003C_SHARE_WEB_APP_URL`) replaces `--viewer-url`.
- The Slint chart follows the newest sample rather than the newest event, so
  pausing the measurements holds it still while PD status keeps arriving.
  The chart's module and global are named `chart` and `Chart`.
- The Slint app has a Settings tab: the theme, the PD options and the
  meter's serial in captures (moved out of View), what the meter tells about
  itself (model, firmware and its date, hardware, manufacture date, serial,
  Hardware ID, authorization level), and the meter's settings, read without
  pausing the stream (`Session::request_settings`, `SessionEvent::Settings`).
- `Settings` names what it decodes: `language()`, `theme()` and
  `screen_orientation()` return `Language`, `ThemeColor` and
  `ScreenOrientation` instead of raw indices, and `described()` lists every
  setting as a name and a value for front ends to show alike. The Python
  dictionary has `language`, `theme_color` as names and
  `screen_orientation_degrees`.
- Settings of the meter can be changed over the vendor bulk interface, with
  the `SET_DATA` packet (0x48) and no authentication: language, brightness,
  dim and screen-saver delays, colour theme and saved orientation
  (`SettingChange`, `setting_operations`, `KM003C::write_settings`, which
  reads them back; `Session::write_settings`). Checked on firmware 2.0.7,
  where saving also repairs a stale settings-A checksum. `km003c settings
  show` and `km003c settings set` use it, and the Slint Settings tab has a
  control for each. `DIM_DELAYS` and `SCREEN_SAVER_DELAYS` list the delays
  the meter offers; `Settings::described_changeable` and `described_fixed`
  split `described`.
- `PacketStairs` borrows the timeline instead of owning a copy, so a live
  timeline can be laid out again as it grows. `Timeline` numbers firmware
  trace entries like PD entries (`first_trace_number`, `trace_index`).
- The egui app shares its device-time charts and collapsible PD log between
  live data and opened captures. The chart layout, metrics, Y scales and PD
  filters are in View. Device contains the firmware trace switch. The sink,
  CC readings and contract appear below the readings.
- `Timeline` numbers its samples and PD entries stably across trimming,
  keeps the firmware trace, has an origin (the earliest time) with
  `seconds`/`time_ms_at`, returns the measurements `push_samples` added and
  can be cloned, so a paused view shares it until the next change.
- The largest modules are split by concern; public paths are unchanged.
  `device` into the transport, `config`, `state` and `requests`; `auth`
  into `crypto`, `memory_read` and `streaming`; `session` into the handle
  and its `worker`; `pd_vdm` into `identity`, `displayport` and
  `thunderbolt`; the firmware catalog into `official` and `client`; and the
  egui app's `main.rs` into `events`, `saving`, `offline` and `panels`.
- The workspace enables a set of clippy lints (inlined format arguments,
  `From` for lossless casts, `let ... else`, pass-by-value for small `Copy`
  types and by reference for unconsumed arguments, and others) and forbids
  `unsafe` outside the Slint app, whose Android code calls JNI.
- The egui WebUSB filters use `device::VID` and `device::PID` instead of
  literals.
- `FirmwareImage::parse` performs every installability check, so a
  `FirmwareImage` can always be installed. `validate_for_update` is gone,
  along with the checks the updater repeated before each step, and
  `installed_data` no longer returns a `Result`. `parse` refuses packages
  over `firmware::MAX_PACKAGE_BYTES` (2 MiB), and `FirmwareImage::read`
  reads a package from any reader without reading past that limit; the CLI,
  the egui app and the catalog download share the limit.
- The recording schema is one table in `recording/row.rs`. The row type, the
  polars frames, the offline export's empty columns and
  the browser's Parquet schema and CSV header all come from it, where each
  spelled out the 22 columns itself.
- `RecordingError`, `RecordingEvent` and `OfflineExportEvent` are one set of
  types on the desktop and in the browser. The browser's errors are the
  `MemoryLimit` and `Browser` variants rather than a `RecordingError(String)`
  of their own.
- Packet and PD byte fields are `bytes::Bytes` (re-exported as
  `km003c_lib::bytes`): `RawPacket` and `LogicalPacket` payloads,
  `PayloadData::Unknown::data`, `PdEventData` `wire_data` and `raw`,
  `PdDecodeFailure::wire_data` and `PdLogEntry::raw`. Parsing slices them out
  of the received buffer instead of copying each one, and the session moves
  samples and PD events out of the packet instead of cloning them. Python
  still sees `bytes`.
- `PdContract::observe` takes a `DecodedPdEvent` (as `PdLogger::decode_and_log`
  returns it) and keeps the offered PDOs itself, instead of reading the
  request back out of the log entry's `RDO:` text.
- `PdLogEntry::timestamp` and `PdTraceEntry::timestamp` are `DeviceTime`
  (were `timestamp_seconds: f64`). `PdTraceEntry::layout` and `time_label`
  print trace stamps at the firmware's resolution: whole seconds on 1.x,
  milliseconds on 2.x, where the Slint app showed whole seconds for both.
- Requests in the log and the contract line drop the word `Requesting`
  (`Battery PDO#1 @ 15W`), and raw bytes print as `45 34 12` rather than as
  a Rust list.
- `km003c pd capture` prints through `PdLogger`, so its request lines keep
  fractional amperes (2.2 A printed as 2.0 A), and `km003c pd trace` names
  states as the installed firmware does.
- The egui PD timeline groups repeated errors by their bytes and repeated
  unknown status records by their flags byte, rather than by detail text.
- `pd_log` is split into submodules; its public functions stay at
  `km003c_lib::pd_log`.
- `KM003C::send` takes a `Command` (Connect, GetData, StartGraph, MemoryRead,
  StreamingAuth and the other host commands) instead of any `Packet`, so a
  reply cannot be sent to the meter. `Packet` stays the wire model for both
  directions; `Command` converts into it.
- Memory reads report `KMError::MemoryRead(MemoryReadError)` (size limit,
  address overflow, wrong response size, confirmation echo, magic and CRC);
  new `AdcQueueNotEnabled`, `AuthLevel`, `ResponseTimeout`,
  `InvalidPdEventSize`, `PdTraceQueueTooLarge`, `TrailingBytes` and
  `OfflineLogMismatch` replace the remaining common string errors, and the
  lossy `From<TryFromSliceError>` is gone.
- Errors carry structure instead of only text: `Truncated`, `WrongLength`
  and `NotAMultiple` for malformed payloads, `Rejected { command }`,
  `NotReadable { address }`, `UnexpectedResponse`, `MissingPayload` and
  `RequiresFullMode`. `InsufficientData` and the unused `ParseError` are gone;
  `Protocol` and `InvalidPacket` remain for the other cases.

- Firmware installation makes no backup by default, in the CLI and the GUI:
  official releases can be downloaded again. `--backup PATH` (an unchecked
  option in the GUI) still saves the installed application first.
- One `SampleRate` replaces `adc::SampleRate` and `GraphSampleRate`; it is
  the Python `SampleRate` class too, with `hz`, `index` and `name`.
- `AdcDataSimple`: `sample_rate` is no longer an `Option` and
  `sample_rate_raw` is gone (every two-bit index names a rate); the CC2, D+
  and D- averages moved into `tail: AdcReplyTail`, which is `V1` with those
  averages or `V2` with the 2.x values, and `tail_raw` keeps bytes 38-43.
  `AdcDataSimple::decode(raw, layout)` replaces `From<AdcDataRaw>`. Python's
  `cc2_avg_v`, `vdp_avg_v` and `vdm_avg_v` are `None` on 2.x.
- `PdTrace::from_bytes` takes the firmware layout and `PdTrace` records it;
  protocol events keep their raw `code`, and `PdProtocolTraceEventKind`
  names markers per firmware (`State(code)` replaces `Unknown`).
  `PdTypeCState::firmware_name` gives the firmware's own state names.
- `Packet::from_raw_with_graph_rate` is replaced by `from_raw_with_context`.

- Names that described what fields were guessed to be now say what they are:
  - AdcQueue samples carry one `timestamp_ms: u32`, the meter's time,
    instead of `sequence` and `marker`; it is bytes 0-3 of the sample.
    `sequence_range` is `time_range`, `GraphSampleRate::sequence_step` is
    `step_ms`, `from_sequence_step` is `from_step_ms`,
    `sequence_counter_frequency` is `device_clock_frequency`, and
    `sequence_elapsed` is `device_elapsed` / `device_elapsed_ms` (which
    return `None` for a sample before the previous one).
    `MeasurementSample` has `timestamp_ms` too, and its
    `discarded_sequence_samples` counters are `discarded_repeats` and
    `cumulative_discarded_repeats`.
  - The recording schema is version 2 with 22 columns: `device_time_ms`
    replaces `sequence` and `marker`, and the discard columns are
    `discarded_repeats` / `cumulative_discarded_repeats`. `pd capture
    --adc-output` writes `device_time_ms` as well.
  - `PdEventData::DeviceStatus` and `DecodedPdEvent::DeviceStatus` are
    `UnknownStatus`: with the known events decoded, only status records with
    an unrecognised code remain. The PD log calls them `Unknown status record`.
  - `AdcDataRaw::status_word` and `AdcDataSimple::status_word` are
    `reserved_36`: a constant 0x8000 the firmware never reads.

- `AdcDataSimple::temperature` is an `Option`: `None` when the meter reports
  raw -32768, which it does while streaming at 1000 SPS and for one sample
  period after a rate change, where -256 °C used to be shown. Python's
  `temp_c` returns `None` then.
- `MeasurementAccumulator` follows the full 32-bit sample time rather than
  its low 16 bits. A forward step of any size is accepted, rounded to whole
  sample periods; gaps over 32.8 s advance the timeline but are left out of
  the charge and energy integrals. A step back of more than 64 periods means
  the meter clock restarted and begins a new run.

- `usbpd` comes from the `feat/discover-identity` branch of
  `okhsunrog/usbpd` (3.1 plus Discover Identity decoding), and `uom` is now
  `uom-ng` 0.40, the units crate `usbpd` 3 uses. `km003c_lib::uom` re-exports
  it, so quantities from the library and from `usbpd` are the same types.

- Firmware listing and downloads use the public mirror without authorization.
  The official OSS backend and encrypted credentials remain in the library,
  disabled from default paths while the vendor credential is inactive. Original
  applications, manuals and historical `orig_app` snapshots are archived as
  `km003c-resources` Release assets, outside the current source tree.
- Protocol AES keys and official catalog credentials are stored as encrypted
  embedded values and decoded once in memory, without external files. The
  wrapping key is bundled too; this conceals plaintext literals rather than
  preventing extraction. The public `auth` key constants are now
  `LazyLock<[u8; 16]>` statics: borrow with `&MEMORY_READ_KEY`, or use
  `&*MEMORY_READ_KEY` where a generic conversion requires the array reference.
- One clap-based `km003c` executable replaces the six CLI binaries, with
  `info`, `adc`, `logs`, `pd`, and `debug memory` commands and shared USB,
  device-selection, and logging options. Existing scripts must use the new
  subcommands. `logs download` requires `--index` or `--latest`; `--latest`
  selects the highest numbered `A<number>.d` filename. CSV export now uses
  the shared 23-column recording schema, Parquet export is available, and
  the output extension selects the format unless `--format` is supplied.
- The Python extension is built against the stable ABI (`abi3-py38`). One wheel
  per platform now covers every CPython from 3.8 up, and a new interpreter
  release needs no rebuild.

### Fixed

- `inspect` counted charge and energy for up to 33 s while the meter was
  away and its clock started over, as if the current had gone on, and then
  showed them as flowing both ways; it now leaves out the time the
  cumulative columns leave out.
- Closing the Slint app while it recorded lost what was recorded since the
  capture's last block, up to ten seconds or all of a short recording, left
  a file that looked complete and wrote no table. The app now finishes the
  capture and its tables before it ends, also a table still being written.
- A part saved or shared from a capture kept the start time of the whole,
  so its wall-clock times (`inspect --time local`, `unix_time_ms`) were off
  by where it began. `Capture::slice` moves `started_unix_ms` to the part's
  first sample, and the app's live data starts when its first sample came,
  not when the meter connected or its metadata last changed.
- `km003c export --force` with `--markers` naming the output or its PD
  table wrote the markers over them and succeeded; it now refuses two
  outputs to one file, and writes the markers through a new file renamed
  into place like the other outputs.

- From the reviews, the rest:
  - A reopened capture showed no firmware trace, and counted a change of
    sample rate as missing or repeated samples; it loads the trace and
    starts each rate afresh, as the live view does.
  - The packet markers could index past what they were built from when
    newer PD entries reached the timeline first, and panic.
  - The web app kept settings changed in the last two seconds before the
    tab closed only by chance; they are stored as the page goes away.
  - Clippy on the Android build passes: Android's entry point and the
    About tile's link opener follow the workspace lints, and a lint that
    misreads Android's thread locals is off there.

- A gap longer than 65 535 samples (about a minute at 1000 SPS) had its
  `gap_duration_us` cut to that many sample periods and
  `cumulative_missing_samples` undercounted; both now count the whole gap,
  while `missing_samples` still saturates at 65 535.
- From the CLI review, through the new stream:
  - A Ctrl+C while the meter connected or the streams started could leave
    them running; it now stops the command once they run, after telling
    the meter.
  - `adc stream` retried failed requests without end; every stream now
    ends after ten failures in a row, and at once when the meter goes away.
  - Output into a closed pipe (`| head`) panicked; streams stop cleanly, and
    other commands end quietly.
- Parquet and CSV exports and recordings were readable by their owner only
  (the 0600 of their temporary file); they now get the mode of an ordinary
  file.

- Firmware installation is harder to break:
  - Measuring refuses a meter in its bootloader with
    `KMError::InBootloader`, instead of sending application commands to
    it; the firmware installer still opens it.
  - Before switching to the bootloader, the installer connects again and
    re-reads the installed application's info, and stops if it is not the
    one it checked.
  - Settings are sent as a checked `SettingOperations` list; an empty list
    only reads the settings back.
  - The Slint app keeps running until an installation finishes, even after
    its window closes, and Reconnect and Connect… are off while one runs.
    In the browser, choosing another meter stops the wait for the
    previous one.
  - `km003c firmware install` checks the backup path before it touches
    the meter, warns that a meter already in DFU has no backup to read,
    and keeps going on Ctrl-C, with a warning that stopping now would leave
    the meter in its bootloader.
- From the reviews of the app and the CLI:
  - "Clear the meter's data" could leave the old waveform in the GPU buffer
    for minutes: the buffer now knows which document its frames came from.
  - A share reply that came after the dialog was closed, or replaced by
    another share, reopened it or described the wrong bytes.
  - The interface size and the meter's brightness set with the keyboard or
    an assistive technology were not applied: the slider fires `released`.
  - Two captures saved within one second replaced each other.
  - Axis labels were rebuilt on every refresh.
  - `km003c` commands picked the first meter when several were attached;
    they need `--serial` then (`DeviceSelector::Only`,
    `KMError::SeveralDevices`).
  - `firmware update --backup` said nothing when the meter was in DFU and
    no backup could be read, and found an existing backup path only after
    reading the application twice; a failed install ends its progress line.
  - `capture export --format csv -o x.parquet` wrote CSV into the .parquet
    file; `logs download` wrote an unknown extension as CSV and replaced
    existing files.
  - `capture record` left an empty file when starting failed, printed
    "Saved" after a failure, ignored `--rate` with `--no-adc`, and refused a
    trace-only recording; `settings set` took any delay until it reached the
    meter; `logs list` stopped at one unreadable entry.
- A corrupted PD frame no longer crashes the decoder. Firmware 2.0.7 logs
  frames with bad CRCs as ordinary records, and an extended message cut
  before its extended header, or an EPR_Mode with an undefined action,
  panicked inside usbpd — live, and when opening a capture. Fixed in the
  usbpd fork: truncated frames are errors, undefined values `Reserved`.
- The timeline's axis no longer runs backwards when the meter restarts
  within a minute: the first event after a reconnect that steps back
  starts a new epoch for every stream, the sample clock treats any step
  back as a restart, and all streams share one offset. `Timeline::epoch`
  and `device_ms` give the meter's own time in the current epoch; the app
  starts its kept responses over at a new epoch, so saving or sharing a
  live range after a restart no longer mixes the two clocks.
- `Preferences` keeps every value in its range (`sanitized`): a negative
  or huge time window, an infinite zoom or a reversed manual axis from a
  hand-edited file take their defaults or the nearest allowed value, and
  `TimeView::pan` ignores a reversed or non-finite view instead of
  panicking. Unknown keys no longer make loading quadratic.
- The web app drew the chart's lines much darker than the palette: FemtoVG
  shows a texture's bytes without the sRGB decode Skia applies, so the
  linear colours written for Skia came out dark. Under FemtoVG the chart
  now renders to a plain RGBA texture with the palette's colours.
- The meter's brightness slider in the Slint app set 10 % less than the
  point clicked: the vendored Material slider ignored its minimum. It also
  snaps to its stops from the minimum now, and its thumb no longer reaches
  over the rows around it.
- The web app no longer panics when it starts within a quarter second of
  the page loading, as in a fast or headless browser: the meter's pump
  subtracted an interval from a clock that starts with the page.
- Serializing a packet whose payload or word count exceeds its header field
  panicked; `Packet::to_raw_packet` and the new `RawPacket::to_bytes` return
  `KMError::FieldOverflow` (`From<RawPacket> for Bytes` documents its panic
  for hand-built packets). AdcQueue payloads serialize with their sample count
  in the chunk field, so they parse back when another packet follows. Python's
  `create_packet` raises `ValueError` for out-of-range values.
- A serialized StreamingAuth response was a control packet with a data type,
  so it did not parse back to the same raw packet.
- `KM003C::send` with StartGraph or StopGraph left AdcQueue undecoded, and with
  MemoryRead it could read ciphertext into a running stream; it now tracks
  the rate and refuses MemoryRead while streaming (`KMError::StreamingActive`).
- The PD log's "Flags" line for an unknown status record showed a timestamp
  byte instead of the record's flag.
- Offline logs recorded at intervals over 65 s failed the accumulator check.
- CSV and Parquet output could be renamed as complete after a lost final
  flush; the writers now write the file directly.
- A recording kept accepting samples after the writer fell behind, reusing
  sample indexes and hiding the gap; it now stops and saves what it has.
- `get_device_info` reported success with empty fields when no block could be
  read, and Connect retries returned their errors as text.
- `km003c debug memory scan` counted refused and unreadable addresses as
  errors; a device-supplied RDO position of 0 underflowed in `pd capture`.
- The session answers offline catalog and download requests made while it is
  not connected instead of dropping them, and no longer panics on a device
  without state.
- Preferences: a value written by a newer version resets only that setting,
  and saving syncs the file before replacing the old one.
- egui opens save dialogs without blocking its window, and the Start button
  works again after the first connection attempt fails. Slint stops redrawing
  while the plots do not change, and no longer panics on a texture failure or
  a stale row index.

- `Settings::mtools_device_mode` was the meter's saved AdcQueue sample rate
  (the firmware passes settings-B bits 2-3 to the rate setter at boot) and is
  now `saved_sample_rate`. New `auto_rotate` for settings-A bit 27, which makes
  the screen follow the accelerometer. Both as open-powerz observed on the
  meter.

- Reading settings failed on firmware 2.x after StreamingAuth: the meter
  stores its clock base at settings-A offset 0x10 at run time without updating
  the block's CRC. `Settings` no longer rejects the reply; it reports
  `settings_a_checksum_matches`/`settings_b_checksum_matches` and exposes
  `clock_base_unix_seconds`. Found through open-powerz's notes.
- `DeviceConfig::hid()` documented PD polling, but replies longer than one
  64-byte HID report have been reported to reboot the meter; the docs now
  limit HID to ADC.

- On firmware 2.x the ADC reply's bytes 38-43 were decoded as CC2/D+/D-
  averages (reading, for example, a 61 V CC2 average), PdTrace millisecond
  stamps as seconds, and receive markers 0x86/0x87 as unknown states.
- A Disconnect the meter sends after about 10 s of idling (firmware 2.x) could
  wait in the endpoint and pass for the answer to the next session's Connect,
  failing `firmware update` with "application did not accept Connect". Such a
  Disconnect is now discarded, and the firmware flow correlates Connect by ID.

- `km003c adc stream` printed and counted the AdcQueue samples the meter
  sends a second time. It now drops them, reports how many, and shows each
  sample's device time in milliseconds instead of its low 16 bits.

- PdTrace Type-C states had the wrong names: the table followed a string blob
  rather than the firmware's pointer table (V1.9.9 image `0x69d10`). A
  recorded disconnect now reads `Unattached` (was `AttachedResistance`) and a
  connect `TryWaitSink`, `AttachWaitMonitor`, `AttachedMonitor`; code 0x25 is
  `CableCross`.
- `LogMetadata` read byte 0x10-0x11 as one unknown word and 0x14 as the
  interval in milliseconds. Byte 0x10 is the completion marker (0x45 once a
  recording stops, `is_finished`), byte 0x11 the interval in seconds, and 0x14
  the sample limit (`max_samples`); 0x16 (`reserved_0x16`, formerly `flags`)
  is never written. Durations were right only because recordings so far used
  10 s and 10000 samples. Exports write `km003c.offline.max_samples` and
  `km003c.offline.finished` instead of `km003c.offline.flags`.
- `Settings::sample_interval` was the recording's sample limit and is
  replaced by `record_max_samples`.
- `enable_pd_monitor` documents what the command does: it discards buffered
  PD events and is rejected when sent twice; capture does not need it.

- The meter re-sends up to 63 AdcQueue samples when a poll drains its ring
  buffer in the same millisecond a sample is written (46 repeats were seen at
  1000 SPS). `MeasurementAccumulator` restarted continuity after 8 rejected
  samples and took the rest as new, so they were plotted twice and counted
  twice in charge and energy. Every sample at or before the last accepted
  time is now dropped.
- A PutData response whose last logical packet still has `next` set, which
  the firmware sends when a request names an attribute it does not serve, is
  accepted instead of failing with "Insufficient bytes for extended header".

- PD status records (connect, disconnect, firmware status) carry a full 32-bit
  millisecond timestamp in bytes 1-4. Byte 4, read as reserved, is the top
  byte, so after 4.66 hours of meter uptime connection events were shown
  hours early. Records whose first byte is 0x05 are recognized as well.
- The status record code's high nibble is the active CC line, not a firmware
  generation: `PdEventData::Connect` and `Disconnect` (and the decoded events)
  now carry a `CcLine`, codes 0x11/0x12 mean CC1 and 0x21/0x22 CC2, and the PD
  log and `pd capture` show the line. The constants for the old 0x45 and
  "legacy" codes are replaced by `PD_EVENT_MESSAGE_FLAG` and the
  `PD_EVENT_CODE_*` nibbles.
- The ADC reply's sample rate is the low two bits of payload bytes 38-39, the
  CC2 average in millivolts. Byte 36 was always zero, so `sample_rate` always
  read 2 SPS, and the rate polluted the CC2 average. Bytes 36-37 are a status
  word (`status_word`, observed 0x8000), replacing `vendor_flags`.
- `SampleRate::Sps10000` is gone: firmware V1.9.9 accepts rate indexes 0-3
  only and does not handle attribute 0x0004.

- Concurrent recording exports use separate temporary files and replace completed
  files atomically, preserving the destination when a write or replacement fails.
- Live measurements, integrals and PD history reset when a different meter or
  firmware build connects; buffer exports retain their source metadata across detach.
- Cable-addressed PD messages no longer advance or clear the SOP power contract.
- Browser recordings and exports hold a shared navigation warning until their
  work completes, independently of firmware installation.
- Every attribute-set constructor masks unknown attributes to the 15-bit wire
  field, avoiding serialization panics for out-of-range values.
- MemoryRead follows each confirmation's encryption flag and splits requests at
  2528 bytes. The inspected 2.0.5 application marks responses plaintext while
  encrypting complete 2544-byte blocks; bounded requests avoid that mixed path
  for initialization, offline logs and application backup/readback. Invalid
  ranges are rejected before USB traffic; no version-based decoding guesses
  are made.
- Firmware preparation validates backup vectors, identity and normalized CRC
  before exposing a backup or entering DFU. Two identically corrupted reads no
  longer qualify as a verified application backup.
- The PD Status contract keeps a fixed two-line row inside the sidebar column.
  Longer negotiation text is elided and shown on hover, so the sections below
  no longer jump and the label does not widen the panel.
- Offline recordings whose catalog charge and energy lead the last sample by
  at most one logging interval now download. Firmware 2.0.6 writes those header
  totals when recording stops, and the previous exact comparison rejected the
  recording.
- The source distribution now contains the two license files it names in its
  metadata. PyPI rejects an sdist whose `License-File` entries are missing from
  the archive, which is why 0.4.0 reached PyPI as wheels only.

### Removed

- The live table recorder (`Recorder`, `RecordingEvent`,
  `RecordingSummary`), its crash journal and `recover_interrupted`, which no
  release had: the app and the CLI record captures and export tables from
  them. Journals a build from `main` left after a crash are no longer
  converted.
- The `polars` feature and what it brought: `measurements_to_dataframe`,
  `OfflineRecordingView::to_dataframe`, `recording_schema`, the
  `km003c_lib::polars` re-export and `RecordingError::Polars`. Use
  `MeasurementColumns` instead, which ties the crate to no data frame
  library or its version.

- `km003c-egui`. The Slint app (`km003c-slint`) replaces it on the desktop,
  in the browser and on Android, with the same library underneath, and
  releases ship it with the CLI. Its preferences that only egui used
  (`plot_metrics`, `combine_charts`, `visible_channels`, `pd_overlay`,
  `plot_scales`, `PlotScaleSettings`, `last_device_serial`,
  `pd_packet_view`) are gone; older files still load. `realtime-plot-wgpu30`,
  the renderer built against egui's wgpu, and the Trunk build went with it.
- `km003c pd capture --adc-output`; `km003c capture record` saves the
  samples together with the PD traffic.
- `KM003C::extract_pd_status` and `extract_pd_events`; use
  `Packet::get_pd_status` and `get_pd_events`.
- `Attribute::AdcQueue10k` and Python's `ATT_ADC_QUEUE_10K`. The firmware
  serves no such attribute: asked for it alone, it answers with no logical
  packets, and no 10 kSPS rate exists.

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
