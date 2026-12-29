"""Exercise the running Slint app through MCP without a display or a meter.

Run with `uv run --no-project python .../mcp_smoke.py --binary ...`.
Only the standard library is needed. Settings and recordings go to a folder of
the test's own.
"""

import argparse
import base64
import json
import os
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import subprocess
import tempfile
import threading
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


class Mcp:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.sequence = 0

    def request(self, method, **params):
        self.sequence += 1
        body = {"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params}
        request = Request(
            self.url,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        )
        with urlopen(request, timeout=10) as response:
            result = json.load(response)
        if "error" in result:
            raise RuntimeError(result["error"])
        return result["result"]

    def call(self, name, **arguments):
        result = self.request("tools/call", name=name, arguments=arguments)
        if result.get("isError"):
            raise RuntimeError(f"{name}: {result}")
        return result

    def data(self, name, **arguments):
        result = self.call(name, **arguments)
        return json.loads(next(block["text"] for block in result["content"] if block["type"] == "text"))

    def find(self, root, label, role):
        result = self.data(
            "query_element_descendants",
            elementHandle=root,
            # These are instructions, not fields of one combined filter.
            queryStack=[
                {"matchDescendants": True},
                {"matchElementAccessibleRole": role},
                {"matchElementAccessibleLabel": label},
            ],
            findAll=True,
        )
        # A component and its base items can match the same query. They share
        # a handle, so count distinct elements rather than query paths.
        handles = list({
            (handle["index"], handle["generation"]): handle
            for handle in result.get("elementHandles", [])
        }.values())
        if len(handles) != 1:
            raise AssertionError(f"Expected one {role} {label!r}, got {handles}")
        return handles[0]

    def find_labelled(self, root, label):
        """The element labelled `label`, of whatever role."""
        result = self.data(
            "query_element_descendants",
            elementHandle=root,
            queryStack=[{"matchDescendants": True}, {"matchElementAccessibleLabel": label}],
            findAll=True,
        )
        handles = list({
            (handle["index"], handle["generation"]): handle
            for handle in result.get("elementHandles", [])
        }.values())
        if not handles:
            raise AssertionError(f"Nothing labelled {label!r}")
        return handles[0]

    def first(self, root, label, role):
        """The first element labelled `label` with `role`; the header's and a
        page's record buttons are the same command."""
        result = self.data(
            "query_element_descendants",
            elementHandle=root,
            queryStack=[
                {"matchDescendants": True},
                {"matchElementAccessibleRole": role},
                {"matchElementAccessibleLabel": label},
            ],
            findAll=True,
        )
        handles = result.get("elementHandles", [])
        if not handles:
            raise AssertionError(f"No {role} {label!r}")
        return handles[0]

    def wait_for(self, root, label, role="Text", timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            try:
                return self.first(root, label, role)
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

    def wait_for_part(self, root, part, role="Button", timeout=15):
        """The first element with `role` whose label contains `part`."""
        deadline = time.monotonic() + timeout
        while True:
            handles = self.data(
                "query_element_descendants",
                elementHandle=root,
                queryStack=[{"matchDescendants": True}, {"matchElementAccessibleRole": role}],
                findAll=True,
            ).get("elementHandles", [])
            for handle in handles:
                label = self.data("get_element_properties", elementHandle=handle).get("accessibleLabel", "")
                if part in label:
                    return handle
            if time.monotonic() >= deadline:
                raise AssertionError(f"No {role} with {part!r}")
            time.sleep(0.1)

    def wait_gone(self, root, label, role="Text", timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.first(root, label, role)
            except AssertionError:
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"{role} {label!r} is still shown")
            time.sleep(0.2)

    def click(self, root, label, role="Button"):
        handle = self.find(root, label, role)
        self.call("click_element", elementHandle=handle)
        return handle

    def screenshot(self, window, path):
        result = self.call("take_screenshot", windowHandle=window)
        image = next(block for block in result["content"] if block["type"] == "image")
        data = base64.b64decode(image["data"], validate=True)
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise AssertionError("MCP did not return a PNG")
        path.write_bytes(data)


class ShareService(BaseHTTPRequestHandler):
    """Stands in for the sharing service: its terms and upload limit, and an
    upload it takes."""

    def do_GET(self):
        if self.path != "/api/v1/info":
            self.send_error(404)
            return
        self.reply({"terms_version": "test", "terms_url": None, "max_upload_bytes": 10_000_000})

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.reply({"url": "https://example.test/c/abc", "delete_token": "delete-me"})

    def reply(self, document):
        body = json.dumps(document).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def exercise(binary, output, backend="headless-software"):
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="km003c-slint-home-") as directory:
        home = Path(directory)
        env = os.environ.copy()
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
            env.pop(key, None)
        env.update({
            "KM003C_HOME": str(home),
            "SLINT_BACKEND": backend,
            "SLINT_MCP_HOST": "127.0.0.1",
            "SLINT_SCALE_FACTOR": "1",
            "KM003C_AUTO_CONNECT": "0",
        })
        share = ThreadingHTTPServer(("127.0.0.1", 0), ShareService)
        threading.Thread(target=share.serve_forever, daemon=True).start()
        env["KM003C_SHARE_SERVER"] = f"http://127.0.0.1:{share.server_address[1]}"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        env["SLINT_MCP_PORT"] = str(port)
        client = Mcp(port)
        with (output / "app.log").open("w") as log:
            fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/negotiation.km003c"
            process = subprocess.Popen([str(binary), str(fixture)], env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 30
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(f"App exited with {process.returncode}; see {output / 'app.log'}")
                    try:
                        windows = client.data("list_windows").get("windowHandles", [])
                        if windows:
                            break
                    except (URLError, ConnectionError, TimeoutError):
                        pass
                    if time.monotonic() >= deadline:
                        raise TimeoutError("MCP did not expose a window within 30 seconds")
                    time.sleep(0.1)
                window = windows[0]
                properties = client.data("get_window_properties", windowHandle=window)
                root = properties["rootElementHandle"]
                assert properties["size"]["width"] > 0 and properties["size"]["height"] > 0

                # File decoding is asynchronous. Wait for its packet model before exercising the UI.
                deadline = time.monotonic() + 15
                while True:
                    try:
                        client.find(root, "Reject", "Button")
                        break
                    except AssertionError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.1)
                # The Reject's packet label on the chart.
                client.click(root, "Reject")
                # Picking a label opens the packet list on that packet.
                rows = client.data(
                    "query_element_descendants",
                    elementHandle=root,
                    queryStack=[{"matchDescendants": True}, {"matchElementAccessibleRole": "ListItem"}],
                    findAll=True,
                ).get("elementHandles", [])
                # A row and its base items share a handle; count labels once.
                selected = {
                    properties["accessibleLabel"]
                    for properties in (client.data("get_element_properties", elementHandle=row) for row in rows)
                    if properties.get("accessibleItemSelected")
                }
                assert selected == {"20.004 s SRC→SNK Reject +4 ms"}, selected
                client.screenshot(window, output / "capture-packet.png")

                # Sharing prepares the capture off the UI thread, asks the
                # service for its terms, then asks before uploading.
                client.call("click_element", elementHandle=client.first(root, "Share…", "Button"))
                client.wait_for(root, "Upload", "Button")
                texts = client.data(
                    "query_element_descendants",
                    elementHandle=root,
                    queryStack=[{"matchDescendants": True}, {"matchElementAccessibleRole": "Text"}],
                    findAll=True,
                ).get("elementHandles", [])
                labels = [client.data("get_element_properties", elementHandle=text).get("accessibleLabel", "") for text in texts]
                question = next((label for label in labels if label.startswith("Upload negotiation")), None)
                assert question and "PD packets" in question and "KB) to 127.0.0.1" in question, labels
                client.click(root, "Cancel")
                # The link and the code that deletes it can both be copied.
                client.call("click_element", elementHandle=client.first(root, "Share…", "Button"))
                client.call("click_element", elementHandle=client.wait_for(root, "Upload", "Button"))
                for label, value in [("Link", "https://example.test/c/abc"), ("Code", "delete-me")]:
                    field = client.wait_for(root, label, "TextInput")
                    assert client.data("get_element_properties", elementHandle=field)["accessibleValue"] == value
                client.click(root, "Close")
                client.click(root, "Back to the meter")

                record = client.find(root, "Start recording", "Button")
                assert client.data("get_element_properties", elementHandle=record)["accessibleLabel"] == "Start recording"
                client.find(root, "Connect the KM003C to start measuring", "Text")
                # What became of it shows on the chart too.
                client.call("click_element", elementHandle=record)
                client.wait_for(root, "Connect the KM003C before recording")
                # And goes away by itself.
                client.wait_gone(root, "Connect the KM003C before recording")
                client.find(root, "The lines need a graphics adapter, and there is none here.", "Text")
                client.click(root, "Settings", "Tab")
                client.find(root, "Connect the KM003C to see what it is and how it is set up.", "Text")
                client.click(root, "Light")
                client.screenshot(window, output / "settings-light.png")
                client.click(root, "Dark")
                client.screenshot(window, output / "settings-dark.png")
                chip = client.find(root, "Hide GoodCRC", "Button")
                checked = client.data("get_element_properties", elementHandle=chip).get("accessibleChecked", False)
                client.click(root, "Hide GoodCRC")
                client.click(root, "Chart", "Tab")

                # One chart: its series are switched on and off.
                power = client.find(root, "Power", "Button")
                assert not client.data("get_element_properties", elementHandle=power).get("accessibleChecked", False)
                client.click(root, "Power")
                assert client.data("get_element_properties", elementHandle=power).get("accessibleChecked", False)
                client.click(root, "Files", "Tab")
                client.find(root, "Recordings appear here, to open and save as something else.", "Text")
                client.screenshot(window, output / "files-dark.png")

                preference_file = home / "preferences.json"
                deadline = time.monotonic() + 5
                while True:
                    if preference_file.exists():
                        preferences = json.loads(preference_file.read_text())
                        if (
                            preferences["theme"] == "dark"
                            and preferences["pd_hide_good_crc"] != checked
                            and "Power" in preferences["chart_series"]
                        ):
                            break
                    if time.monotonic() >= deadline:
                        raise TimeoutError("The changed preferences were not saved")
                    time.sleep(0.1)
                report = {"passed": ["opened capture and selected packet", "recording message on the chart", "share dialog, its link and delete code", "display-free startup", "query pipeline", "settings tab", "theme changes", "chart series", "PD filter", "tab navigation", "PNG screenshots", "saved preferences"], "window": properties}
                (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
                print("MCP smoke test passed:", output)
            finally:
                share.shutdown()
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def start(binary, arguments, home, log, backend, **variables):
    """Start the app with `arguments` under `home`; the MCP client and the
    root element and window, once it shows one."""
    env = os.environ.copy()
    if backend:
        env["SLINT_BACKEND"] = backend
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
            env.pop(key, None)
    env.update({
        "KM003C_HOME": str(home),
        "SLINT_MCP_HOST": "127.0.0.1",
        "SLINT_SCALE_FACTOR": "1",
        "KM003C_AUTO_CONNECT": "0",
        **variables,
    })
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env["SLINT_MCP_PORT"] = str(port)
    process = subprocess.Popen([str(binary), *arguments], env=env, stdout=log, stderr=subprocess.STDOUT)
    client = Mcp(port)
    deadline = time.monotonic() + 30
    while True:
        if process.poll() is not None:
            raise RuntimeError(f"App exited with {process.returncode}")
        try:
            windows = client.data("list_windows").get("windowHandles", [])
            if windows:
                break
        except (URLError, ConnectionError, TimeoutError):
            pass
        if time.monotonic() >= deadline:
            process.kill()
            raise TimeoutError("MCP did not expose a window within 30 seconds")
        time.sleep(0.1)
    window = windows[0]
    root = client.data("get_window_properties", windowHandle=window)["rootElementHandle"]
    return process, client, window, root


def stop(process):
    if os.name == "nt":
        # Without a graphics card the app runs in a process of its own there.
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True)
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def record_replay(binary, output, backend="headless-software"):
    """Replay a capture as a meter and record it; the recording opens when it
    stops, and saves as each of its tables and as itself."""
    with tempfile.TemporaryDirectory(prefix="km003c-slint-replay-") as directory:
        home = Path(directory)
        saved = home / "saved"
        saved.mkdir()
        fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/negotiation.km003c"
        with (output / "replay.log").open("w") as log:
            process, client, window, root = start(
                binary, ["--replay", str(fixture), "--speed", "4"], home, log, backend, KM003C_SAVE_DIR=str(saved)
            )
            try:
                record = client.wait_for(root, "Start recording", "Button")
                # The replay streams once its first samples arrive.
                time.sleep(1)
                client.call("click_element", elementHandle=record)
                # At four times the speed, 4 s are 16 s of the capture, which
                # has a PD exchange every 10 s.
                time.sleep(2)

                def note(text):
                    field = client.wait_for(root, "Note", "TextInput")
                    client.call("set_element_value", elementHandle=field, value=text)
                    client.click(root, "Save")

                # A moment of the recording marked while it runs.
                client.call("click_element", elementHandle=client.wait_for(root, "Mark this moment", "Button"))
                note("phone plugged in")
                client.wait_for_part(root, ": phone plugged in")
                time.sleep(2)
                client.call("click_element", elementHandle=client.wait_for(root, "Stop recording", "Button"))

                # Its marks open with it, change, and more are added, all kept
                # in the recording's own file.
                kept = next(home.rglob("KM003C/km003c-*.km003c"))
                assert b"phone plugged in" in kept.read_bytes()

                def wait_kept(condition):
                    deadline = time.monotonic() + 10
                    while not condition(kept.read_bytes()):
                        if time.monotonic() >= deadline:
                            raise TimeoutError("The marks were not kept in the recording")
                        time.sleep(0.1)

                client.wait_for(root, "Save as…", "Button")
                client.call("click_element", elementHandle=client.wait_for_part(root, ": phone plugged in"))
                note("tablet plugged in")
                wait_kept(lambda file: b"tablet plugged in" in file and b"phone plugged in" not in file)
                client.click(root, "Mark")
                client.call("click_element", elementHandle=client.wait_for_part(root, "Request"))
                note("asks for more")
                wait_kept(lambda file: b"asks for more" in file)
                client.screenshot(window, output / "replay-marks.png")
                client.call("click_element", elementHandle=client.wait_for_part(root, ": asks for more"))
                client.wait_for(root, "Note", "TextInput")
                client.click(root, "Remove")
                wait_kept(lambda file: b"asks for more" not in file)

                def save(kind, suffix, kind_format=None):
                    client.call("click_element", elementHandle=client.wait_for(root, "Save as…", "Button"))
                    client.wait_for(root, "Save", "Button")
                    client.call("click_element", elementHandle=client.find_labelled(root, kind))
                    if kind_format:
                        client.call("click_element", elementHandle=client.find_labelled(root, kind_format))
                    client.click(root, "Save")
                    deadline = time.monotonic() + 15
                    while True:
                        files = sorted(saved.glob("km003c-*" + suffix))
                        if files:
                            return files[0]
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"No {suffix} saved; found {sorted(saved.iterdir())}")
                        time.sleep(0.1)

                measurements = save("Measurements", "[0-9].csv", "CSV")
                client.screenshot(window, output / "replay-recorded.png")
                rows = measurements.read_text().splitlines()
                assert rows[0].startswith("elapsed_us,sample_index,"), rows[0]
                # About 4 s at 1000 SPS.
                assert len(rows) > 2000, len(rows)
                pd_rows = save("PD messages", "-pd.csv").read_text()
                messages = [line for line in pd_rows.splitlines()[1:] if ",message,SOP," in line]
                assert any(",Request," in line for line in messages), pd_rows[:500]
                assert save("PD messages", "-pd.parquet", "Parquet").read_bytes()[:4] == b"PAR1"
                # The recording itself, as the app kept it.
                assert save("Recording", ".km003c").read_bytes() == kept.read_bytes()

                # The capture's 1000 SPS is not the user's choice of rate.
                deadline = time.monotonic() + 5
                while True:
                    path = home / "preferences.json"
                    preferences = json.loads(path.read_text()) if path.exists() else {}
                    if preferences.get("table_format") == "Parquet":
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"The table format was not kept: {preferences}")
                    time.sleep(0.1)
                assert preferences["sample_rate"] == "Sps50", preferences
                return [f"replayed, recorded, marked and saved {len(rows) - 1} samples and the PD negotiation"]
            finally:
                stop(process)


def open_window(binary, output):
    """Open a recording in a real window, with the chart drawn on the GPU."""
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="km003c-slint-window-") as directory:
        fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/negotiation.km003c"
        with (output / "window.log").open("w") as log:
            process, client, window, root = start(binary, [str(fixture)], Path(directory), log, None)
            try:
                client.wait_for(root, "Reject", "Button")
                time.sleep(2)
                client.screenshot(window, output / "window.png")
                client.wait_gone(root, "The lines need a graphics adapter, and there is none here.", timeout=1)
                assert process.poll() is None, "the app ended"
            finally:
                stop(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--backend", choices=("headless", "headless-software", "headless-skia"), default="headless-software")
    parser.add_argument("--windowed", action="store_true", help="only open a recording in a real window")
    args = parser.parse_args()
    binary = args.binary
    if os.name == "nt" and not binary.exists():
        binary = binary.with_suffix(".exe")
    binary = binary.resolve(strict=True)
    if args.windowed:
        output = (args.output_dir or Path("mcp-results")).resolve()
        open_window(binary, output)
        print("Window test passed:", output)
    elif args.output_dir:
        exercise(binary, args.output_dir.resolve(), args.backend)
        print("Replay recording passed:", *record_replay(binary, args.output_dir.resolve(), args.backend))
    else:
        with tempfile.TemporaryDirectory(prefix="km003c-slint-mcp-") as directory:
            exercise(binary, Path(directory), args.backend)
            print("Replay recording passed:", *record_replay(binary, Path(directory), args.backend))


if __name__ == "__main__":
    main()
