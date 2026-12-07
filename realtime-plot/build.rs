fn main() {
    println!("cargo::rustc-check-cfg=cfg(wgpu_30)");
    if std::env::var("CARGO_PKG_NAME").as_deref() == Ok("realtime-plot-wgpu30") {
        println!("cargo::rustc-cfg=wgpu_30");
    }
}
