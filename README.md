<p align="center"><img alt="km003c-rs logo" src="assets/km003c-logo.svg" width="128"></p>

<h1 align="center">km003c-rs</h1>

<p align="center">An app, a command-line tool, a Rust library and Python bindings for the ChargerLAB POWER-Z KM003C USB-C power analyzer.</p>

<p align="center">
  <img alt="license" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg">
  <a href="https://github.com/okhsunrog/km003c-rs/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/okhsunrog/km003c-rs/actions/workflows/ci.yml/badge.svg"></a>
</p>

<p align="center">
  <img alt="The app with a recording open: VBUS and |IBUS| with the USB PD packets over them, the packet list and the cursor" src="assets/km003c-slint-dark.png" width="49%">
  <img alt="The same in the light theme" src="assets/km003c-slint-light.png" width="49%">
</p>

The KM003C measures VBUS, IBUS, CC1/CC2 and D+/D− up to 1000 times a second
and watches the USB Power Delivery traffic between a charger and what it
charges. This project talks to it over USB without the vendor's software:

- **The app** (`km003c-slint`), on Linux, Windows, macOS, Android and in
  Chromium browsers: live measurements and PD packets on one chart,
  recordings you can share by link, the meter's settings and its firmware.
- **The CLI** (`km003c`): measurements, PD messages, recordings and tables of
  them, the meter's own logs, cable e-markers and the meter's firmware from a
  terminal.
- **The library** (`km003c-lib`): everything the two above do, as typed async
  Rust, with physical values as [`uom`](https://docs.rs/uom) quantities.
- **Python bindings** (`pip install km003c`): the packet parser.
- **`km003c-share`**: the service behind the share links,
  [pd.okhsunrog.dev](https://pd.okhsunrog.dev).

How the protocol works is documented in
[km003c-protocol-research](https://github.com/okhsunrog/km003c-protocol-research).

## Getting it

- **Desktop app and CLI**: archives for Linux, Windows and macOS are attached
  to [GitHub Releases](https://github.com/okhsunrog/km003c-rs/releases).
- **In the browser**: [okhsunrog.github.io/km003c-rs](https://okhsunrog.github.io/km003c-rs/)
  in Chrome, Edge or another browser with WebUSB. Other browsers open
  recordings and shared links only.
- **Android**: build the APK as described in
  [`km003c-slint/README.md`](km003c-slint/README.md#android).
- **Python**: `pip install km003c`.
- **From source**: `cargo run --release -p km003c-slint` for the app and
  `cargo install --path km003c-cli --locked` for the CLI; see
  [Building](#building).

For now new versions are published as GitHub Releases only, not on
crates.io: the workspace depends on a few libraries by git, which crates.io
does not accept — a branch of [`usbpd`](https://github.com/okhsunrog/usbpd)
with Discover Identity decoding, a Slint development snapshot and the
[nusb Android branch](https://github.com/kevinmehall/nusb/pull/150). Once
those changes are released upstream, the crates go back to crates.io. Until
then, use the library from git:

```toml
[dependencies]
km003c-lib = { git = "https://github.com/okhsunrog/km003c-rs", tag = "v0.4.0" }
```

### USB access on Linux

Install the udev rule so the meter is usable without root:

```bash
sudo install -m 0644 71-powerz-km003c.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
```

then replug the meter. It uses the `uaccess` tag, which grants access to the
logged-in user. The browser additionally needs the meter's vendor interface
free of the kernel's `powerz` hwmon driver; see
[the web app's Linux setup](km003c-slint/README.md#linux-setup) for an
optional rule that releases it. On Windows, interface 0 must use WinUSB for
the browser; the desktop app and the CLI need no driver change.

## The app

One chart shows the meter's data, or an opened recording, with the USB PD
packets drawn over it as labels in the order they crossed the wire:

- VBUS, |IBUS|, power, CC1, CC2, D+ and D− at 2, 10, 50 or 1000 SPS, drawn on
  the GPU; one axis per unit, stable, fitted to the view or set by hand.
- Pinch or scroll to zoom, drag back through history, **Live** to follow the
  meter again. The cursor shows the values under the pointer.
- **PD packets** lists them with their decoded fields and raw bytes, and
  copies them as text. Sink detection, CC voltages and the negotiated
  contract show under the readings.
- Record. The recording opens when it stops, and **Save as…** keeps it as a
  `.km003c` file or as a CSV or Parquet table of its measurements or its PD
  messages. The same saves a range selected on the chart, even after the
  moment has passed, and **Share…** makes a link that opens in the web app.
- Mark a moment with a note, while recording or later on the chart; marks are
  kept in the recording.
- Download, plot and save the logs stored on the meter.
- Read and change the meter's settings: language, brightness, screen timeouts,
  theme and orientation.
- Install a newer, older or the same firmware from ChargerLAB's catalog or a
  file, checked against the meter first and read back after.
- Light, dark and system themes; it reconnects on its own when the meter is
  replugged.

The layout follows the window: on a phone the chips scroll on one line, the
packet list takes the chart's place, and on its side the chart keeps the
height with a navigation rail. Android's back gesture steps back through
dialogs, the selection and the packet list before leaving the app.

<p align="center">
  <img alt="The app at phone size, held upright" src="assets/km003c-slint-phone.png" width="30%">
  <img alt="The app at phone size, on its side" src="assets/km003c-slint-landscape.png" width="64%">
</p>

[`km003c-slint/README.md`](km003c-slint/README.md) describes it in full,
with the web app and the Android build.

## The CLI

Three words keep their meaning throughout, in the app too:

- a **recording** is one `.km003c` file with everything the meter sent.
  `record` makes it, and `inspect` answers questions about it, on the screen;
- a **table** is a CSV or Parquet file made of a recording for a spreadsheet
  or Python, by `export`;
- a **log** is what the meter stored itself, without a computer. `logs` lists
  and downloads them.

```bash
km003c watch                                  # measurements and PD messages as they come
km003c watch --no-adc                         # PD only; --no-pd for measurements only
km003c watch --json | jq 'select(.type == "pd")'
km003c record --duration 60 --title "charger ↔ phone"
km003c record --quiet run.km003c &            # until SIGTERM (kill %1), Ctrl+C or SIGHUP
km003c record run.km003c < marks.fifo         # each line written to the FIFO is a mark
km003c record --reconnect-timeout 30m run.km003c  # wait longer for a meter that went away
km003c record --battery adb run.km003c         # with the battery of the phone being charged
km003c measure                                # one measurement
km003c inspect run.km003c                     # summary: V/I/P, mAh, Wh, each PD contract
km003c inspect run.km003c --pd                # or --json
km003c inspect run.km003c --from 60 --to 90   # only that half minute
km003c inspect run.km003c --time local --type Request --collapse
km003c inspect run.km003c --time local --from 19:22:30 --to 19:25 --every 10s
km003c export run.km003c -o power.csv         # its measurements, or .parquet
km003c export run.km003c -o pd.csv --pd       # its PD messages
km003c export run.km003c -o bat.csv --battery # the phone's battery, if it was recorded
km003c logs list                              # what the meter stored itself
km003c logs download --latest --output log.parquet
km003c info                                   # model, firmware, serial, authentication
km003c cable                                  # the seated cable's e-marker, or --json
km003c settings show                          # the meter's settings
km003c settings set --brightness 60 --dim-after 30
km003c firmware list
km003c firmware install 2.0.7 --yes           # or a .mencrypt file, or the latest
km003c debug trace --polls 10                 # read the firmware's PD trace a few times
```

`km003c --help` and `km003c <command> --help` list every option. Connection
flags (`--interface`, `--serial`, `--no-reset`, `--reset`) and `--verbose`
can stand before or after the subcommand. HID works for `measure` only;
everything else uses the vendor interface. Data goes to stdout; messages,
warnings and totals go to stderr.

### Watching and recording

`watch` and `record` stream the same way and take the same flags: AdcQueue
samples (`--rate`, 1000 SPS by default; `--no-adc`), PD messages (`--no-pd`),
the firmware's trace (`--trace`) and `--duration`. Text shows about ten
samples a second (`--every N` changes it) under column headings with their
units, repeated every 50 lines (`--header-every N`, 0 for once), and every
PD message with its direction and what it answers, such as `+2 ms after
Request`, or `+4 ms after Discover SVIDs REQ (or Request …)` when a reply
could answer either of two messages waiting for one; `--good-crc` and `--hex` add acknowledgements and bytes, `--type
Request,Source_Capabilities` keeps only those messages, and `--collapse`
folds a run of identical exchanges, such as a PPS sink's Request repeated
every few seconds with its Accept and PS_RDY, into one line saying how many
more came and until when. `record` shows the PD messages and a line every
five seconds, or nothing with `--quiet`.

`--json` prints JSON Lines for scripts: a `header`, then `sample` records
with the columns of the table of measurements, `pd` records with the
fields of the PD table (`sender`, `message_type`, `reply_to`,
`reply_delay_ms`, `reply_or`, VBUS and IBUS at the message, …), `status`
records without AdcQueue, `mark`, `battery` and `trace` records, and a
`summary` at the end. Every record has
`unix_time_ms` besides `elapsed_us` and `device_time_ms`.

`record` rides out USB trouble. At the start it tries again every second
for up to `--connect-timeout` (30 s) while the meter cannot be reached, as
while it is being plugged in. When the meter goes away or stops answering
during a recording, the file stays open with a mark where it went,
and `record` keeps trying for up to `--reconnect-timeout` (5 min). Once the
meter is back the recording goes on into the same file, with a mark
where it came back; the time away is a gap in the measurements
(`missing_samples`, `gap_duration_us`), as any gap is, and if the meter
lost power and its clock started over, the recording's times still go on
from where its old clock would be. Only a meter that does not come back in
time ends `record` with an error and exit status 1, the file complete
and readable.

While `record` runs, marks note what happened when: SIGUSR1 adds one
(`kill -USR1 PID`), and each line of stdin adds one with that text. In a
terminal the last line is for typing it, with the stream running above; Enter
marks the moment. A script writes lines to a pipe, or to a FIFO it keeps open
(`mkfifo marks; km003c record run.km003c < marks & exec 3>marks; echo "phone
plugged in" >&3`). A mark is placed at the meter's latest time, within a
poll of the moment, keeps the host's time too, and shows in the stream at
once.

`--battery adb` records the battery of an Android phone along with what the
meter measures: its level, voltage, current and temperature, and that of its
surface, every five seconds. The phone's port is on the charger, so it is
read over Wi-Fi: turn on *Wireless debugging* in its developer options and
pair it once with `adb pair IP:PORT CODE`, then `adb connect IP:PORT` with the
port the same screen shows. It need not be rooted, and reading takes it less
than a hundredth of what charges it. The only phone adb sees is taken, or the
only one on Wi-Fi; `--battery adb:pixel_11` names one of several. When the
phone goes away the recording goes on, and its battery too once it is back.
`inspect` then says how far the battery came and how soon, how warm it got,
and how much of the charger's energy reached it.

Without `--duration` a stream runs until Ctrl+C, SIGTERM or SIGHUP (SIGHUP
only where the process can see that it is not ignored, as under `nohup`: on
Linux). Any of them, the time limit or a closed pipe (`watch --json | head`)
stops the streams on the meter and finishes the recording before the command
ends, so `record` started by a script and stopped with `kill` leaves a
complete file; a second signal quits at once.

### Times

Every command counts time from the recording's start: `--from 60 --to 90` is
from one minute in to a minute and a half. `--time` chooses another base, for
what is shown and for the seconds `--from` and `--to` take:

| `--time` | Shows | Example |
|---|---|---|
| `elapsed` | seconds since the recording's first sample, as `elapsed_us` in tables; the default | `67.287` |
| `meter` | the meter's own clock in seconds, as `device_time_ms` in tables | `854.405` |
| `local` | the host's local time of day, with milliseconds | `19:26:37.761` |
| `utc` | the host's time in UTC, ISO 8601 | `2026-12-09T16:26:37.761Z` |

`--from` and `--to` also take a time of day (`19:26:37.5`) or a date and time
(`2026-12-09 19:26:37`, or ISO 8601 with `Z` or an offset).

The meter's millisecond clock lines PD messages and samples up, and a
recording also keeps the host's Unix time when it started. Wall-clock times
are that start time plus the meter's clock since the first sample (or,
without AdcQueue, the first PD status block), within a few tens of
milliseconds of the host's clock, which is what to compare with a kernel log
taken on the same host or an NTP-synchronized one.

### Recordings

`inspect` summarizes a recording: the meter and when it was recorded, the
streams, VBUS, current and power (minimum, mean over time and maximum), net
charge and energy, and the PD contracts in turn. A contract runs from an
accepted Request to the next one for another PDO, or to a Disconnect or a
reset; a PPS sink that requests again every few seconds, 20 mV at a time,
stays one contract with the range of voltages and currents it asked for.
Each has its start, duration, means, charge and energy.

After them come the problems, if there were any, which is where to look when
something charges slowly: requests the charger refused, put off or does not
support, and resets from either side. The same one coming again is one line
that says how many times and when last.

A Request selects a PDO by its position in the source's
Source_Capabilities, and its RDO means something else for a fixed supply
than for PPS or AVS. When the meter missed the capabilities (plugged in or
started mid-negotiation), `inspect` reads the Request against the same
source's capabilities from elsewhere in the recording, in this order: offered earlier
on the same attachment (before a Hard Reset), offered later on it, offered
on an earlier attachment (before a Disconnect), offered on a later one.
The PDO at the position must be of a known type and, for PPS and AVS, hold
the requested voltage. Such a Request says where its PDO type came from:
`RDO: PPS PDO#6 @ 9.00V / 2.20A (PDO type from later Source_Capabilities)`.
`watch` and `record` can only use capabilities seen before. Without any,
the RDO is shown every way it can be read, the well-formed reading first:
`Unknown PDO type, read as PPS: 9.00V / 2.20A; as Fixed/Variable: 2.25A
(Max 0.44A), unlikely` (and as AVS where that is well formed); contracts
give the range of each reading.

`--pd` adds the PD
messages, which `--type` and `--collapse` select as for `watch`; `--json`
puts everything in one document.

`--from` and `--to` narrow all of it to an interval: `--from 60 --to 90`, or
`--time local --from 19:22:30 --to 19:25`, sums up only that time, with each contract cut to them (what it requested stays the whole
contract's). `--every 1s` (or `500ms`, `5m`, `1h`) adds a table with VBUS,
current and power (mean, minimum, maximum), charge and energy for each
window, the first starting at `--from` or at the first sample. Means are
over time, as for the whole recording, and a window without samples says
so. `export --every 1s` writes the same windows as rows of the table of
measurements: VBUS, IBUS, power and the CC and D± lines are means over
the window, the cumulative charge and energy their values at its end, the
gap columns sums over it, and a window without samples is left out.

`record` saves what the meter sends — PD event records, the PD status
block of every poll and AdcQueue samples (1000 SPS by default) — to a
`.km003c` file: an [MCAP](https://mcap.dev) file in which the samples and
status blocks are stored column by column with
[pco](https://github.com/pcodec/pcodec), about 3 KB/s at 1000 SPS. Nothing is
decoded before saving, so a better decoder also reads old recordings better.
All streams use the meter's millisecond clock, so PD messages and samples
line up without host timestamps. `--trace` adds the firmware's PD trace,
`--raw` keeps every response whole, and `--identify` stores the meter's
serial number and UUID, which are left out by default. A recording cut short
reads up to its last ten-second block, and with every mark added before
it stopped. The app records and opens the same files.

`inspect` lists the marks after the contracts and among the PD messages
(`** MARK ** phone plugged in`), and `export --marks -o marks.csv` writes
them as a table: `elapsed_us`, `device_time_ms`, `unix_time_ms` (the host's
time of the moment), `kind` and `text`. The app shows them on the chart, and
adds, changes and removes them in a finished recording. They are kept on a `/marker`
channel of their own; the format stays `km003c-capture/1` because readers
skip channels they do not know, so versions before marks read such
recordings, without them.

### Tables

Tables of measurements, from the app, from `export` and from the meter's
logs, share one 22-column schema: elapsed time, the meter's
own time (`device_time_ms`), VBUS/IBUS/power, CC1/CC2/D+/D−, cumulative
charge and energy, and sample quality. Integer electrical columns carry their
unit in the name (`*_uv`, `*_ua`, `*_uw`). Signed net accumulation is in
`charge_uah` and `energy_uwh`, positive throughput in
`charge_throughput_uah` and `energy_throughput_uwh`. `export --unix-time`
adds a 23rd column, `unix_time_ms`, the host's time of each sample.

`export --battery` writes the readings of the phone's battery instead, one row
each: their time as above, level, voltage, current into the battery, power, the
phone's own count of the charge, temperatures, status, and VBUS and IBUS at
that moment.

`export --pd` writes the PD messages instead, one row each: their time on
the same `elapsed_us` axis and the meter's `device_time_ms`, kind, SOP,
sender, message type, ID and roles, label, details, raw bytes, the exchange
they belong to, which message they answer and how much later, and VBUS and
IBUS at that moment. To read them rather than compute on them, use
`inspect --pd`, or `inspect --json` in a script.

`--from` and `--to` select an interval as for `inspect`. Its rows keep the
times and totals of the whole recording, and PD messages are read with what
came before the interval.

Charge and energy integrate with the trapezoidal rule over the meter's clock.
A missing interval is kept as a linear estimate and marked by
`missing_samples`, `gap_duration_us`, `interpolated` and their cumulative
counterparts; samples the meter sends twice are dropped and counted in
`discarded_repeats`. The meter's logs lack device time, the sample
rate, gap quality, CC and D+/D−; those columns are null rather than zero.

`logs download` picks a log by `--index` or `--latest` (the highest numbered
`A<number>.d`; the meter keeps no dates), and writes CSV or Parquet by the
output's extension; an extension it does not know is refused rather than
written as CSV.

No command writes over an existing file, except `export --force`, which
replaces its output. With several meters attached, a
command needs `--serial` rather than picking one.

### Firmware

```bash
km003c firmware list                          # catalog with release notes
km003c firmware install --yes                 # download and install the latest
km003c firmware install 2.0.7 --yes           # or this one, also from DFU
km003c firmware download 2.0.7 -o KM003C_V2.0.7.mencrypt
km003c firmware inspect KM003C_V2.0.7.mencrypt
km003c --serial 007965 firmware check KM003C_V2.0.7.mencrypt
km003c --serial 007965 firmware install KM003C_V2.0.7.mencrypt --yes [--backup PATH]
```

`list`, `download` and `inspect` do not touch USB. Packages come from the
official catalog first and from the public
[km003c-resources archive](https://okhsunrog.github.io/km003c-resources/)
when that fails; a fallback package must match the version, date, size and
firmware CRC, and archive packages also their SHA-256. `check` reads the
meter without rebooting or writing. `install` switches the meter to DFU,
writes, reboots and reads the whole application back; `--backup` first saves
the installed application, read twice and checked. Older and same versions
install like newer ones.

Firmware installation is experimental. On hardware 2.1, releases 1.8.6,
1.9.5, 1.9.9, 2.0.0, 2.0.1, 2.0.5, 2.0.6 and 2.0.7 were installed and read
back, including a round trip back to the original 1.9.9 that matched its
backup. Recovery from an interrupted update is untested. See
[FIRMWARE.md](FIRMWARE.md) for the protocol and the validation notes.

### Firmware compatibility

Some payloads changed with firmware 2.0.0, so responses decode by the meter's
firmware version (`ParseContext`). Firmware 2.0.0 and later serve AdcQueue,
PdTrace and UFCS without StreamingAuth, fill ADC reply bytes 38–43 with other
values than the CC2/D+/D− averages, stamp PdTrace in milliseconds with new
marker codes, and append a CRC-32 to LogMetadata entries.

| Firmware | Layout | Checked on a meter (HW 2.1) |
|----------|--------|-----------------------------|
| 1.8.6, 1.9.5, 1.9.9 | 1.x | yes |
| 2.0.0, 2.0.1, 2.0.5, 2.0.6, 2.0.7 | 2.x | yes |
| other releases | that of the nearest older checked release | no |

An unchecked version decodes like the nearest older checked release, with a
warning. Without a version, as for a recording with no metadata, the 2.x layout
is assumed. Hardware revisions other than 2.1 are untested.

## The library

```rust
use km003c_lib::uom::si::electric_current::ampere;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::{DeviceConfig, SampleRate, KM003C};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The vendor interface, initialized and authenticated.
    let mut device = KM003C::new(DeviceConfig::vendor()).await?;
    println!("{}", device.state().unwrap());

    let adc = device.request_adc_data().await?;
    println!("{:.3} V, {:.3} A", adc.vbus.get::<volt>(), adc.ibus.get::<ampere>());

    if device.adcqueue_enabled() {
        device.start_graph_mode(SampleRate::Sps50).await?;
        // ... poll for samples ...
        device.stop_graph_mode().await?;
    }
    Ok(())
}
```

What it covers:

- Discovery, initialization and authentication over the vendor (bulk) or HID
  interface, with `nusb` on Linux, Windows, macOS, Android and WebUSB.
- Single ADC readings and AdcQueue streaming at 2–1000 SPS, with the CC and
  D+/D− lines.
- USB PD events and, with the `usbpd` feature, stateful decoding: the PD
  log, SPR/EPR capabilities, chunked messages, the negotiated contract, vendor
  defined messages and a cable e-marker's Discover Identity answer.
- The firmware's Type-C and protocol-engine trace.
- The meter's settings, read and written; device information; memory reads.
- The logs stored on the meter.
- `.km003c` recordings, called captures in the code (`capture` feature), and
  Parquet and CSV tables of them and of the meter's logs (`export` and
  `tables` features), read back as plain columns.
- `Session`, the long-running connection the app is built on: streaming,
  reconnection, offline downloads and settings between polls, and a USB
  reservation for firmware updates.
- Firmware maintenance with progress events and frontend-supplied backup
  storage; the catalog and downloads with `firmware-catalog`.
- The app's preferences (`preferences` feature).

```rust
// Vendor interface: full access, the fastest.
let config = DeviceConfig::vendor();
// HID: ADC and PD polling only.
let config = DeviceConfig::hid();
// Without a USB reset (the default on macOS).
let config = DeviceConfig::vendor().skip_reset();
```

Memory reads are correlated and decrypted for you:

```rust
let hardware_id = device.read_memory_block(0x4001_0450, 12).await?;
```

and `km003c_lib::auth::decrypt_memory_read_response` decrypts captured
ciphertext offline. The meter's logs:

```rust
let catalog = device.request_log_metadata().await?;
if let Some(metadata) = catalog.into_iter().next() {
    let log = device.download_offline_log(metadata).await?;
    println!("downloaded {} samples", log.samples.len());
}
```

## Python

```bash
pip install km003c
```

One stable-ABI wheel per platform covers CPython 3.8 and newer. Values carry
their unit in the name (`vbus_v`, `ibus_a`, `power_w`). AdcQueue's auxiliary
lines depend on the graph rate, so decode them when it is known:

```python
packet = km003c.parse_packet(captured_bytes)
queue = packet["DataResponse"]["payloads"][0].decode(km003c.RATE_50_SPS)
# or
packet = km003c.parse_packet_with_graph_rate(captured_bytes, km003c.RATE_50_SPS)
```

## Building

The repository pins Rust 1.99.1 in `rust-toolchain.toml`. On NixOS, `nix
develop` provides the Wayland, X11 and Vulkan libraries the app needs. Common
tasks are in the [`justfile`](justfile):

```bash
just gui          # run the app
just test         # the offline test suite
just lint         # Clippy with warnings denied
just ci           # format, tests, lint, docs and the Python bindings
just web          # build the web app and serve it on localhost:8080
just slint-mcp-test   # drive the app headless through Slint's MCP server
```

Tests use recorded device traffic and need no meter; hardware recipes such as
`just hardware-stream 50 10` are kept apart. The Python development tools
need Python 3.10 or newer.

| Target | Coverage |
|---|---|
| Linux | Tests, lint, docs, the headless app, and a real KM003C |
| macOS, Windows | Workspace compile check, the CLI on a recording, and the app driven with and without a window |
| Browser | Both web builds linted; recording tests in headless Chrome |
| Python 3.13 | Extension build and binding tests |
| Android | The app on a Pixel 8 Pro with a real KM003C; not built in CI |

## Related projects

- [km003c-protocol-research](https://github.com/okhsunrog/km003c-protocol-research):
  the protocol reference, captures and the remaining gaps.
- [km003c-resources](https://github.com/okhsunrog/km003c-resources): archived
  firmware, official applications and manuals.
- [usbpd](https://crates.io/crates/usbpd): the USB PD protocol library the
  decoding builds on.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. The app uses Slint under its
royalty-free license.
