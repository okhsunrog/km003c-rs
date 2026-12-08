# km003c-slint

[Slint](https://slint.dev) monitor for the ChargerLAB POWER-Z
KM003C. It runs on desktop and on Android phones with USB host support, with
the meter plugged into the phone.

<p align="center">
  <img alt="km003c-slint on Android, charts in the light theme" src="../assets/km003c-slint-android-light.png" width="30%">
  <img alt="km003c-slint on Android, charts in the dark theme" src="../assets/km003c-slint-android-dark.png" width="30%">
</p>

One chart shows the meter's data with the USB PD packets drawn over it, the
same screen as an opened capture. Chips switch its series on and off: VBUS,
IBUS, power, CC1, CC2, D+ and D−. Series of one unit share a Y axis, the first
unit on the left and the others on the right, in four round steps from zero.
Current and power are shown whichever way they flow. Time counts from the
session's first sample; PD events the meter kept from before it come out
negative. The shown series and the time window are remembered between runs.

The AdcQueue stream runs at 2, 10, 50 or 1000 SPS. Samples and PD events go
into a `Timeline` from `km003c-lib`, which keeps the newest 229,376 samples:
3.8 minutes at 1000 SPS or 76 minutes at 50 SPS. The chart reduces them level
by level, keeping each block's extremes at their times, and draws the finest
level that fits the 262,144-frame GPU buffer of the shared
[`realtime-plot`](../realtime-plot) core: anti-aliased line segments when
zoomed in and a min/max envelope when zoomed out. Gaps in the sample sequence
show as breaks in the line rather than being joined across.

- The view follows the newest data. Pinch or scroll to change the time window
  while following; dragging back in time leaves it, **Live** or dragging to the
  newest data returns, and **Fit** shows everything held.
- PD packets stand on the chart as labels in stairs, coloured by sender, with
  counts where they crowd. **PD packets** opens their list: tap a label or a
  row for its time, decoded fields and bytes. GoodCRC is hidden by default,
  and the firmware's Type-C and protocol-engine trace can be listed too, both
  from View. **Clear the meter's data** in View starts the chart over.
- Under the readings, a line shows whether a sink is attached, the power
  contract and the CC1/CC2 voltages. A contract survives a reconnect of the
  meter, marked as seen before it, until the sink is unplugged.
- Light, dark and system themes are available from View and remembered between
  runs. The palette changes both the readings and the GPU lines. A stopped or
  disconnected stream marks its last reading rather than presenting it as live.
- Landscape uses a compact navigation bar and wide desktop windows use a
  navigation rail.
- The device reconnects on its own when it is replugged.
- On Android the screen stays on while the app is in front.

Device handling is the same as in `km003c-egui`: both use the `session`,
`measurement` and `timeline` modules of `km003c-lib`.

The record button in the top bar records from any tab, by default a `.km003c`
capture of every response, PD included, which the chart opens again; Parquet
or CSV tables of the measurements are the alternatives in the Files tab. The
sample rate is locked while it runs, and a table interrupted by a crash is
recovered on the next start. Files go to `~/Documents/KM003C` on the desktop
and to `Android/data/dev.okhsunrog.km003c/files/recordings` on a phone, where
`adb pull` and `adb push` reach them. The Files tab lists the captures there,
newest first, to open. **Load** lists the recordings stored on the meter:
**Open** downloads one into the chart, on its own time axis from zero (the
meter stores no CC or D+/D− lines), and **Export** writes it as Parquet or
CSV. Captures leave out the meter's serial number and UUID unless **Include
the meter's serial** is on in View. Settings are remembered between runs.

Shift-drag on the chart, or turn on **Select** and drag on a touch screen, to
select a range: **Zoom** fits it, **Save…** writes it as a capture of its own,
from the meter's data as much as from an opened capture. The app keeps the
meter's responses for this as long as their samples are shown, so a moment
can be saved after it happened, without a recording running. The desktop asks
where to save; Android saves to the recordings folder and the browser
downloads the file.

**Share…**, on a selected range or an opened capture, uploads it to
[`km003c-share`](../km003c-share) at `pd.okhsunrog.dev` after showing what
goes out and the service's terms, and gives a link that opens the web
web app on it, with a code to delete it again. **Open a shared link…** in
View, a link as the command-line argument, or the web app's
`?share=<id>` (with `#t=<seconds>` for a moment in it) open such a link.
`KM003C_SHARE_SERVER` points the desktop and Android apps at another
service; the web app takes `?server=`.

On desktop, **Open capture** (the folder in the top bar) or a positional
`.km003c` file opens a recording in the same chart, which then shows the whole
capture; **Back to the meter** returns to the live data. Opening a file at
launch skips device discovery.

The **Firmware** tab installs a newer firmware, an older one, or the same
again: choose a build from ChargerLAB's catalog (or open a `.mencrypt` file
on the desktop and in the browser), check the meter against it, then
install. The meter is read back and verified at the end, and measuring
resumes on its own. A backup of the installed firmware can be saved first.
While the tab uses the meter, the session does not connect to it.

## To do

- A cursor on the chart that shows the values under it.
- Y-axis scale modes: stable, fit to the visible data, manual.
- Copying PD messages as text.
- The UI scale, on the Settings tab.
- Keeping the preferences in the browser.
- Selecting and exporting a part of the data, with formats shared with the
  CLI (to be designed).
- A phone layout: back gesture handling, a compact chart toolbar, a
  landscape mode, PD packets in their own pane.
- Low priority: charge and energy on the chart, as `km003c-egui` shows them.

## Desktop

```bash
cargo run --release -p km003c-slint
```

Requires Rust 1.99.1 or newer, matching the main workspace.

The crate pins Slint's upstream `master` snapshot `5be8ace9d0` (1.20 development)
across the application, plot adapter and build compiler. `slint-project.json`
selects edition 1.19 and supplies the import paths to both the compiler and
viewer. Use a viewer built from the same revision:

```bash
slint-viewer --check .
slint-viewer --screenshot preview.png --size 390x844 .
SLINT_EMIT_DEBUG_INFO=1 SLINT_MCP_PORT=9315 cargo run --features mcp --locked
```

The MCP feature is only enabled by the development command. The normal build
does not start an inspection server.

For inspection without a display, select the headless software backend:

```bash
SLINT_BACKEND=headless-software KM003C_AUTO_CONNECT=0 \
SLINT_EMIT_DEBUG_INFO=1 SLINT_MCP_PORT=9315 cargo run --features mcp --locked
```

The app lets Slint initialize that backend automatically, without requesting
WGPU or installing a GPU rendering notifier. Headless mode supports the real
UI, callbacks, settings, and MCP screenshots; custom GPU chart textures require
the windowed backend. The chart labels this limitation. Use a windowed
MCP session to validate GPU chart rendering.

`KM003C_AUTO_CONNECT=0` disables discovery and capture at startup; Reconnect
still connects explicitly. This keeps UI tests from resetting an attached
meter. It does not change the normal startup behaviour.

`query_element_descendants` takes a pipeline of instructions. Each object in
`queryStack` must have exactly one field:

```json
{
  "elementHandle": { "index": "1", "generation": "1" },
  "queryStack": [
    { "matchDescendants": true },
    { "matchElementAccessibleRole": "Button" },
    { "matchElementAccessibleLabel": "View" }
  ],
  "findAll": true
}
```

Obtain the actual root element handle from `get_window_properties`; the handle
above is illustrative. Combining the three instructions in one object is
invalid and causes a `duplicate field` error.

From the repository root, `just slint-mcp` launches the windowed inspector.
`just slint-mcp-test` builds the application and checks headless startup, query
pipelines, theme changes, chart selection, PD filtering, tab navigation,
screenshots and saved preferences. The test isolates HOME/XDG paths and
disables automatic USB discovery. To retain its screenshots and log, run:

```bash
uv run --no-project python km003c-slint/scripts/mcp_smoke.py \
  --binary target/debug/km003c-slint --output-dir /path/to/results
```

The crate is a member of the main workspace and shares its lock file; the
workspace pins the Slint snapshot and patches `nusb` (see Android below). A
dedicated CI job tests, lints and documents the Slint crates and runs the
headless MCP checks. Slint renders plots with wgpu 31.
The egui frontend builds the same renderer and shaders against wgpu 30, the
version used by its texture API.

## Web app

The same app runs in the browser, published from `main` to
[GitHub Pages](https://okhsunrog.github.io/km003c-rs/). In Chrome, Edge and
other browsers with WebUSB it streams from the meter like the desktop app:
**Connect…** picks the KM003C in the browser's dialog once, after which the
page connects to it on its own, also after the meter is plugged in again.
Captures record in memory and download when they stop; Parquet and CSV need
the desktop app, as does exporting the meter's own recordings, which open on
the chart instead. Settings are not kept between visits yet.

It opens captures (**Open capture…**, Ctrl/Cmd+O or a file dropped on the
page) and shared links (`?share=<id>`). Browsers without WebUSB, such as
Firefox and Safari, run it in a limited mode that says so: captures and links
only, with a capture recorded from a meter to start with.

To build and serve it from the repository root, with the WebAssembly Rust
target and the wasm-bindgen CLI version in this workspace's lockfile:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.129 --locked
uv run --no-project python km003c-slint/web/build.py
uv run --no-project python -m http.server 8080 --bind 127.0.0.1 --directory target/web
```

and open <http://127.0.0.1:8080/>.

Chromium browsers draw with WebGPU when a hardware adapter is available; all
other browsers, and Chromium without one, use WebGL 2. Firefox's WebGPU presents
half-drawn frames unless `dom.webgpu.allow-present-without-readback` is off,
and with it off every frame is read back and drawing is slow. Add
`?renderer=webgpu` or `?renderer=webgl` to override the choice, and
`?capture=name.km003c` to open another capture served next to the page, for
example [a capture in WebGL 2](http://127.0.0.1:8080/?capture=negotiation.km003c&renderer=webgl).

## Android

nusb 0.2 has no device enumeration, hotplug or permission requests on
Android. [kevinmehall/nusb#150](https://github.com/kevinmehall/nusb/pull/150)
adds them through JNI; until it is merged, the workspace patches `nusb` to
that branch at a fixed revision. Outside Android the branch only widens a few
items' visibility, so the desktop crates behave as with nusb 0.2.7. The rest of the stack is unchanged: the
session finds the device, opens it and reconnects as on desktop, without a
USB reset, which would need a fresh permission grant.

Build with [cargo-rapk](https://github.com/mlm-games/cargo-rapk), which unlike
cargo-apk compiles the Java in `java/` into the APK. It reads the system's
dynamic colours there, in one JNI call, with names `javac` checks against the
SDK. The USB device filter needs a `meta-data` element with a `resource`,
which cargo-rapk supports from 0.23.0.

```bash
rustup target add aarch64-linux-android
cargo install --locked cargo-rapk

export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/<version>"
# Slint's Android backend compiles its Java helper with -source 8, which JDKs
# after 21 reject.
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk

cd km003c-slint
CARGO_RAPK_RELEASE_KEYSTORE=$HOME/.android/debug.keystore \
CARGO_RAPK_RELEASE_KEYSTORE_PASSWORD=android \
cargo rapk build --release --lib --no-default-features --features android

adb install -r ../target/release/apk/km003c-slint.apk
```

If `~/.cargo/config.toml` sets `build.build-dir`, prefix the build with
`CARGO_BUILD_BUILD_DIR=$PWD/../target`; otherwise packaging fails with a bare
`No such file or directory`.

On Android 14 and later the Material palette follows the system's dynamic
(wallpaper) colours; earlier releases keep the library's default palette.

On first attach Android asks whether to open the app for the KM003C. Tick
"Always": a permission requested at runtime lasts only until the device is
unplugged, while this one covers every later attach.

Logs go to logcat under the `km003c` tag at info level:

```bash
adb logcat 'km003c:V' '*:S'
```

## Licenses

The shared plotting core and the `slint-realtime-plot` adapter are MIT-licensed. Slint is used under its
royalty-free license, which asks for attribution:

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-light.svg)](https://slint.dev)
