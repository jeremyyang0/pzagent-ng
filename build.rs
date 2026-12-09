fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" || target_env != "msvc" {
        return;
    }

    let manifest_dir = std::path::PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is not set"),
    );
    let thunk_obj = manifest_dir
        .join("third-party")
        .join("yy-thunks")
        .join("x64")
        .join("YY_Thunks_for_Win7.obj");
    if !thunk_obj.is_file() {
        panic!(
            "YY-Thunks Win7 object file not found: {}",
            thunk_obj.display()
        );
    }

    println!("cargo:rerun-if-changed={}", thunk_obj.display());
    println!("cargo:rustc-link-arg={}", thunk_obj.display());
    // 显式锁定 Windows 7 SP1 (NT 6.01) 控制台子系统最低版本
    println!("cargo:rustc-link-arg=/SUBSYSTEM:CONSOLE,6.01");
}
