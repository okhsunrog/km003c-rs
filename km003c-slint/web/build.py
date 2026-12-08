"""Build the Slint web app: its two WASM modules and the page that picks one."""
import json
from pathlib import Path
from shutil import copyfile
from subprocess import check_output, run

project = Path(__file__).resolve().parents[1]
metadata = check_output(["cargo", "metadata", "--format-version=1", "--no-deps"], cwd=project)
target = Path(json.loads(metadata)["target_directory"])
site = target / "web"
site.mkdir(parents=True, exist_ok=True)
for renderer in ("compute", "webgl"):
    run(
        ["cargo", "build", "--release", "--locked", "--lib", "--target", "wasm32-unknown-unknown",
         "--no-default-features", "--features", f"web,plot-{renderer}"],
        cwd=project, check=True,
    )
    run(
        ["wasm-bindgen", "--target", "web", "--out-dir", site / renderer,
         target / "wasm32-unknown-unknown/release/km003c_slint.wasm"],
        check=True,
    )
copyfile(project / "web/index.html", site / "index.html")
copyfile(project.parent / "assets/km003c-logo.svg", site / "km003c-logo.svg")
# The example opened when the page has no capture of its own to show: a
# phone negotiating with a charger, recorded from a real meter.
copyfile(project.parent / "km003c-share/tests/fixtures/phone-live.km003c", site / "phone-live.km003c")
copyfile(project.parent / "km003c-egui/tests/fixtures/negotiation.km003c", site / "negotiation.km003c")
print(site)
