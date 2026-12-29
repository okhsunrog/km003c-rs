# km003c-slint

The app for the ChargerLAB POWER-Z KM003C, written with
[Slint](https://slint.dev). The same code runs on the desktop (Linux,
Windows, macOS), on Android phones with the meter plugged into the phone, and
in the browser over WebUSB.

<p align="center">
  <img alt="The app with a recording open, dark theme" src="../assets/km003c-slint-dark.png" width="49%">
  <img alt="The app with a recording open, light theme" src="../assets/km003c-slint-light.png" width="49%">
</p>

Four tabs: **Chart**, **Files**, **Settings** and **Firmware**. The header
shows the connection, the meter and the controls that work from any tab:
open a recording, **View**, pause and resume, record and reconnect.

The layout follows the window, so a phone gets the same app as a desktop:

- Wide windows and phones on their side have a navigation rail on the left;
  narrower ones a bar at the bottom.
- Held upright (narrower than 600 px), the chart's chips stay on one line
  that scrolls sideways, the packet list takes the chart's place instead of
  sharing it, the sample rate and Reconnect move into the menu behind ⋮,
  and setting labels go above their controls.
- On its side (lower than 520 px), the readings shrink to one line, so the
  chart keeps the height.
- Android's back gesture closes a dialog, then clears the selection, closes
  the packet list or an opened recording, then returns to the Chart tab, and
  only then leaves the app; during a firmware installation it never does.
  Escape does the same on the desktop, short of changing tabs.
- Dialogs cover the whole window and move above an on-screen keyboard.

<p align="center">
  <img alt="The app at phone size, held upright, with a recording open and the cursor" src="../assets/km003c-slint-phone.png" width="30%">
  <img alt="The app at phone size, on its side, with the navigation rail" src="../assets/km003c-slint-landscape.png" width="64%">
</p>

## Chart

One chart shows the meter's data with the USB PD packets drawn over it, the
same screen as an opened recording. Chips switch its series on and off: VBUS,
|IBUS|, power, CC1, CC2, D+ and D−. Series of one unit share a Y axis, the
first unit on the left and the others on the right. Current and power are
shown whichever way they flow. Time counts from the session's first sample;
PD events the meter kept from before it come out negative.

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
- The pointer over the plot shows the time and the value of every shown
  series there, with a dot on each line.
- **Value axes** in View: **Stable** takes round steps from zero over all the
  data held, so an axis only grows; **Fit** hugs the data in view;
  **Manual** keeps ranges set by hand. Scrolling an axis zooms it and
  dragging it moves it, which switches to Manual.
- PD packets stand on the chart as labels in stairs, coloured by sender, with
  counts where they crowd. **PD packets** opens their list: tap a label or a
  row for its time, decoded fields and bytes. Each row says who sent it to
  whom (`SRC→SNK`, `SNK→SRC`, `→CBL` and `CBL→` for the cable plug), and a
  bracket joins the messages of one exchange — Source_Capabilities, Request,
  Accept or Reject, PS_RDY; a Discover Identity or Get_Sink_Cap with its
  answer — each answer with how many milliseconds after the message before
  it it came, and a note where the answer never came. Selecting a packet
  highlights its whole exchange, in the list and on the chart. **Copy** copies the listed
  packets as text, Ctrl+C the selected one, and an expanded packet's text
  can be selected. GoodCRC is hidden by default, and the firmware's Type-C
  and protocol-engine trace can be listed too, both on the Settings tab.
  **Clear the meter's data** in View starts the chart over.
- Under the readings, a line shows whether a sink is attached, the power
  contract and the CC1/CC2 voltages. A contract survives a reconnect of the
  meter, marked as seen before it, until the sink is unplugged.
- A stopped or disconnected stream marks its last reading rather than
  presenting it as live.

Shift-drag on the chart, or turn on **Select** and drag on a touch screen, to
select a range. A line above the chart sums it up, as `km003c inspect --from
--to` does: VBUS, current and power as means over time with their extremes,
and the charge and energy that flowed, for the meter's data, an opened
recording and a log from the meter alike. **Zoom** fits it, **Save as…**
writes it, as a recording of its own or as a table, from the meter's data as
much as from an opened recording. The app keeps the meter's responses for this as long as their
samples are shown, so a moment can be saved after it happened, without a
recording running. The desktop asks where to save; Android saves to the
recordings folder and the browser downloads the file.

**Mark** places a note on an opened recording: press it, then the moment on
the chart, or a PD message's label to mark exactly the message. Marks are
dashed lines with a flag at the bottom, and rows of the packet list; a click on
a flag changes its text or removes it. They go straight into the recording's
file, whose measurements stay as they are, and along when it is shared or
saved, as a part too. Where the recording has no file to put them in, opened
from a link or unfinished, they stay in the window until **Save as…**. While
recording, the flag beside the running time marks the moment it is pressed;
the text can follow. The recorder's own marks, where the meter went away and
came back, cannot be changed.

**Share…**, on a selected range or an opened recording, uploads it to
[`km003c-share`](../km003c-share) at `pd.okhsunrog.dev` after showing what
goes out and the service's terms, and gives a link that opens the web app on
it, with a code to delete it again. **Open a shared link…** in View, a link
as the command-line argument, or the web app's `?share=<id>` (with
`#t=<seconds>` for a moment in it) open such a link. `KM003C_SHARE_SERVER`
points the desktop and Android apps at another service; the web app takes
`?server=`.

On desktop, **Open recording** (the folder in the header) or a `.km003c` file
on the command line opens a recording in the same chart, which then shows
all of it; **Back to the meter** returns to the live data. Opening a
file at launch skips device discovery.

Without a graphics card, as in a virtual machine or over a remote desktop,
the app draws on the processor: Windows brings what it takes, Linux needs
Mesa's lavapipe. Without that too it runs, and the chart shows everything but
the lines.

## Without a meter

`km003c-slint --replay run.km003c` plays a recording as if its meter were
connected, with its own timing: the chart, the PD labels and the
packet list follow it, and recording saves it again. `--speed 4` plays it
four times as fast and `--once` stops at its end instead of starting over.
The web app does the same with `?demo`, playing the recording of a phone
charging that is served beside it, or `?demo=name.km003c`; browsers without
WebUSB start with it.

## Files

The record button in the header records from any tab, everything the meter
sends, into a `.km003c` file. When it stops, the recording opens on the
chart, and **Save as…** keeps it as something else: a table of its
measurements or of its PD messages, as CSV or Parquet. The same dialog saves
a file opened, a log from the meter, or a range selected on the chart; `km003c export` writes the same tables. When the meter is unplugged
the recording waits up to five minutes for it and goes on in the same file,
with marks where it left and came back. Closing the app ends a recording as
stopping it does. After a crash the file holds all but its last ten seconds
or so. The sample rate is locked while a recording runs. Files go to
`~/Documents/KM003C` on the desktop and to `Android/data/dev.okhsunrog.km003c/files/recordings` on a phone, where
`adb pull` and `adb push` reach them. The Files tab lists the recordings
there, newest first, to open. **Load** lists the logs the meter stored itself:
**Open** downloads one into the chart, on its own time axis from zero (the
meter stores no CC or D+/D− lines).

## Settings

The app's theme (system, light or dark, which recolours the GPU lines too),
the interface size (80 to 150 % of the system's, also Ctrl+=, Ctrl+− and
Ctrl+0 on the desktop; the browser zooms with its own Ctrl +/−),
the PD list's GoodCRC filter and firmware trace, and whether recordings include
the meter's serial number and UUID (off by default). Below them, what the
meter tells about itself, and its own settings: language, brightness, when
the screen dims and when the screen saver starts, theme and the saved
orientation, written to the meter as they change. Settings are remembered
between runs in the platform's config directory, and in localStorage in the
browser.

The **About** tile at the bottom names the build (version, commit and its
date), the platform, what draws the interface and the chart — the wgpu
backend and the GPU among them — the Slint revision and the share service,
with links to the repository, its issues and the protocol research, the
license and the "Made with Slint" badge. **Copy information** copies all of
it, with the connected meter, for a bug report.

## Firmware

The **Firmware** tab installs a newer firmware, an older one, or the same
again: choose a build from ChargerLAB's catalog (or open a `.mencrypt` file
on the desktop and in the browser), check the meter against it, then
install. The meter is read back and verified at the end, and measuring
resumes on its own. A backup of the installed firmware can be saved first.
While the tab uses the meter, the session does not connect to it. See
[FIRMWARE.md](../FIRMWARE.md).

## To do

- On Android: the share sheet and the system file picker.
- Low priority: charge and energy on the chart.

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

`KM003C_HOME=DIR` keeps the settings and the recordings in `DIR`, and
`KM003C_SAVE_DIR=DIR` saves files to `DIR` without asking where, for tests.
`KM003C_AUTO_CONNECT=0` disables discovery and streaming at startup; Reconnect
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

The vendored Material library in `material/` carries four local changes:
tooltips go through a window-level layer so they show above every panel and
follow the palette, the `Elevation` outer layer has a background so its
drop shadow renders, `DropDownMenu` shows its current item when created
with one, and `Slider` counts its value and its stops from its minimum (a
click on the brightness slider read 10 % low) with a thumb no taller than
the space it takes.

### Skia or FemtoVG

The desktop and Android builds draw the interface with Skia, the browser
build with FemtoVG on wgpu; Slint's Android backend offers only Skia.
`--no-default-features --features desktop-femtovg,plot-compute` builds the
desktop with FemtoVG instead. Compared on Linux (Intel Arc, Vulkan): the
stripped binary is 63.0 MB against Skia's 65.7, a clean release build takes
about as long (Skia comes prebuilt), and live at 1000 SPS both use about 11 %
of a core and 100–110 MB. The layout is the same; FemtoVG draws text a
little heavier. Skia stays the default.

## Web app

The same app runs in the browser, published from `main` to
[GitHub Pages](https://okhsunrog.github.io/km003c-rs/). In Chrome, Edge and
other browsers with WebUSB it streams from the meter like the desktop app:
**Connect…** picks the KM003C in the browser's dialog once, after which the
page connects to it on its own, also after the meter is plugged in again.
Recordings stay in memory, listed on the Files tab, until **Save as…**
downloads them. Settings are kept in the browser's localStorage, as the
same JSON the desktop writes to a file.

It opens recordings (**Open recording…**, Ctrl/Cmd+O or a file dropped on the
page) and shared links (`?share=<id>`). Browsers without WebUSB, such as
Firefox and Safari, run it in a limited mode that says so: recordings and
links only, with one made with a meter to start with.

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
`?capture=name.km003c` to open another recording served next to the page, for
example [one in WebGL 2](http://127.0.0.1:8080/?capture=negotiation.km003c&renderer=webgl).

GitHub Pages serves only the static app: USB, decoding, drawing and
recording run in the page, on the computer the meter is plugged into. The
[Pages workflow](../.github/workflows/pages.yml) builds it with
`web/build.py` on every push to `main`.

In the browser:

- A secure context (HTTPS or localhost) is needed, and the page may use only
  meters the browser allowed. WebUSB cannot detach kernel drivers, so the
  vendor interface must be free (see below), and on Windows interface 0 must
  use WinUSB.
- Recordings stay in memory until they are saved, so the browser asks before
  the tab closes while one runs or is not saved; closing it then loses it.
- Keep the tab in the foreground while measuring: background throttling can
  make the meter's queue overflow, especially at 1000 SPS.

### Linux setup

Install the permissions rule. If the `powerz` kernel driver is present, also
install the optional WebUSB rule, which releases the meter's vendor interface
0 whenever that driver binds to a KM003C:

```sh
sudo install -m 0644 71-powerz-km003c.rules 72-powerz-km003c-webusb.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
```

Replug the meter. The optional rule matches only VID/PID `5fc9:0063`,
interface 0 and driver `powerz`; it leaves the CDC serial and HID interfaces
alone and does not unload the module. While it is installed, the kernel's
`powerz` hwmon readings for the KM003C are unavailable, even with the browser
closed. To apply it to a meter already plugged in, close any session with it
and run:

```sh
sudo udevadm trigger --action=bind --subsystem-match=usb --attr-match=bInterfaceNumber=00
sudo udevadm settle
```

`lsusb -t` then shows interface 0 without a driver, or `usbfs` while the
browser has it. On NixOS add both files through `services.udev.packages` or
`services.udev.extraRules`. To get hwmon back, remove only
`72-powerz-km003c-webusb.rules`, reload the rules and replug the meter.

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
# NDK r30 or newer: the prebuilt Skia of skia-bindings 0.157 needs its libc++.
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/30.0.16248370"
# Slint's Android backend compiles its Java helper with -source 8, which JDKs
# after 21 reject.
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk

cd km003c-slint
CARGO_RAPK_RELEASE_KEYSTORE=$HOME/.android/debug.keystore \
CARGO_RAPK_RELEASE_KEYSTORE_PASSWORD=android \
cargo rapk build --release --lib --no-default-features --features android

adb install -r ../target/release/apk/km003c-slint.apk
```

With an older NDK the APK builds but the app closes at once: logcat shows
`dlopen failed: cannot locate symbol "_ZNSt6__ndk113__hash_memoryEPKvm"`,
a libc++ function Skia was compiled against that NDK r28 and r29 lack.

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
