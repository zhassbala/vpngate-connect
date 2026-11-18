use std::{env, path::PathBuf, process::Command};

fn main() {
    tauri_build::build();
    println!("cargo:rerun-if-env-changed=VPNGATE_TEAM_ID");
    println!("cargo:rerun-if-changed=native/macos.m");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = out.join("macos.o");
    let compiled = Command::new("xcrun")
        .args([
            "clang",
            "-arch",
            "arm64",
            "-mmacosx-version-min=13.0",
            "-fobjc-arc",
            "-fblocks",
            "-c",
            "native/macos.m",
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("compile macOS bridge");
    assert!(compiled.success(), "macOS bridge compilation failed");
    let archive = Command::new("xcrun")
        .args(["ar", "crs"])
        .arg(out.join("libvpngate_macos.a"))
        .arg(object)
        .status()
        .expect("archive macOS bridge");
    assert!(archive.success(), "macOS bridge archive failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=vpngate_macos");
    for framework in [
        "AppKit",
        "Foundation",
        "ServiceManagement",
        "UserNotifications",
        "SystemConfiguration",
        "Security",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
