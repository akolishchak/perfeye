fn main() {
    println!("cargo:rerun-if-changed=src/macos_ktrace.c");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let object = format!("{out_dir}/macos_ktrace.o");
    let archive = format!("{out_dir}/libmacos_ktrace.a");

    let status = std::process::Command::new("xcrun")
        .args([
            "clang",
            "-fblocks",
            "-O2",
            "-Wall",
            "-Wextra",
            "-c",
            "src/macos_ktrace.c",
            "-o",
            &object,
        ])
        .status()
        .expect("failed to invoke clang");
    assert!(
        status.success(),
        "clang failed to compile macOS trace reader"
    );

    let status = std::process::Command::new("ar")
        .args(["crs", &archive, &object])
        .status()
        .expect("failed to invoke ar");
    assert!(status.success(), "ar failed to archive macOS trace reader");

    println!("cargo:rustc-link-search=native={out_dir}");
    let sdk = std::process::Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .expect("failed to locate the macOS SDK");
    assert!(sdk.status.success(), "xcrun could not locate the macOS SDK");
    let sdk = String::from_utf8(sdk.stdout).expect("SDK path is UTF-8");
    println!(
        "cargo:rustc-link-search=framework={}/System/Library/PrivateFrameworks",
        sdk.trim()
    );
    println!("cargo:rustc-link-lib=static=macos_ktrace");
    println!("cargo:rustc-link-lib=framework=ktrace");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
