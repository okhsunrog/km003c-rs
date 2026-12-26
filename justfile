set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Format all Rust sources.
fmt:
    cargo fmt --all

# Verify formatting without changing files.
fmt-check:
    cargo fmt --all -- --check

# Type-check every workspace target and feature.
check:
    cargo check --workspace --all-targets --all-features --locked

# Run the offline test suite, including recorded protocol captures.
test:
    cargo test --workspace --all-targets --all-features --locked

# Treat every Clippy warning as an error.
lint:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Build API documentation with warnings denied.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked

# Verify the publishable library crate contents. Fails while usbpd is a git
# dependency, so `ci` leaves it out until usbpd is released with it.
package:
    cargo package -p km003c-lib --locked

# Build and test the Python extension in the uv environment.
python-test:
    uv sync --locked
    uv run maturin develop
    uv run pytest -q test_bindings.py

# Full offline pre-push gate. Hardware is intentionally excluded.
ci: fmt-check test lint doc python-test

# Read one ADC sample from a connected KM003C.
hardware-adc:
    cargo run -p km003c-cli -- measure

# Stream from a connected KM003C at RATE SPS for DURATION seconds.
hardware-stream rate="50" duration="10":
    cargo run -p km003c-cli -- watch --no-pd --rate {{rate}} --duration {{duration}}

# Capture USB Power Delivery traffic from a connected KM003C.
hardware-pd:
    cargo run -p km003c-cli -- watch --no-adc

# Start the app.
gui:
    cargo run -p km003c-slint --release

# Inspect the running Slint GUI with MCP (normal GPU/window backend).
slint-mcp port="9315":
    SLINT_EMIT_DEBUG_INFO=1 SLINT_MCP_PORT={{port}} cargo run -p km003c-slint --features mcp --locked

# Build and exercise the real Slint application without a display or USB meter.
slint-mcp-test:
    SLINT_EMIT_DEBUG_INFO=1 cargo build -p km003c-slint --features mcp --locked
    uv run --no-project python km003c-slint/scripts/mcp_smoke.py --binary target/debug/km003c-slint

# Clippy on the Android build, with the NDK the project's .envrc selects
# (ANDROID_NDK_HOME); its own code has lints of its own there.
android-check:
    #!/usr/bin/env bash
    set -euo pipefail
    bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
    CC_aarch64_linux_android="$bin/aarch64-linux-android30-clang" \
    AR_aarch64_linux_android="$bin/llvm-ar" \
        cargo clippy -p km003c-slint --lib --target aarch64-linux-android \
        --no-default-features --features android --locked -- -D warnings

# Build the web app into target/web (WebGPU and WebGL builds).
web-build:
    python3 km003c-slint/web/build.py

# Build the web app and serve it on http://localhost:8080.
web: web-build
    python3 -m http.server 8080 --directory target/web

# Check the web app in both of its builds.
web-check:
    cargo clippy -p km003c-slint --lib --target wasm32-unknown-unknown --no-default-features --features web,plot-compute --locked -- -D warnings
    cargo clippy -p km003c-slint --lib --target wasm32-unknown-unknown --no-default-features --features web,plot-webgl --locked -- -D warnings

# Requires matching wasm-bindgen-test-runner and a Chrome/Firefox WebDriver.
web-test:
    CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner cargo test -p km003c-lib --target wasm32-unknown-unknown --features browser --test browser_export --locked

# Start a throwaway Postgres 17 container for the km003c-share tests, on
# 127.0.0.1:54329; `just share-db-stop` removes it.
share-db:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! docker container inspect km003c-share-postgres >/dev/null 2>&1; then
        docker run -d --rm --name km003c-share-postgres -e POSTGRES_PASSWORD=km003c \
            -p 127.0.0.1:54329:5432 postgres:17 >/dev/null
    fi
    until docker exec km003c-share-postgres pg_isready -U postgres -q; do sleep 0.5; done
    echo "DATABASE_URL=postgres://postgres:km003c@127.0.0.1:54329/postgres"

# Stop the km003c-share test database.
share-db-stop:
    docker stop km003c-share-postgres

# Run the km003c-share tests, including those that need Postgres.
share-test: share-db
    DATABASE_URL=postgres://postgres:km003c@127.0.0.1:54329/postgres cargo test -p km003c-share --all-targets --locked
