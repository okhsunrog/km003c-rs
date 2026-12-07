fn main() {
    #[cfg(not(target_arch = "wasm32"))]
    km003c_slint::main();
}
