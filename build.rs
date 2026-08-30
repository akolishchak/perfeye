fn main() {
    println!("cargo:rerun-if-changed=src/macos_ktrace.c");
    println!("cargo:rerun-if-changed=src/macos_mach_ipc.c");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let trace_object = format!("{out_dir}/macos_ktrace.o");
    let ipc_object = format!("{out_dir}/macos_mach_ipc.o");
    let archive = format!("{out_dir}/libmacos_ktrace.a");

    for (source, object) in [
        ("src/macos_ktrace.c", trace_object.as_str()),
        ("src/macos_mach_ipc.c", ipc_object.as_str()),
    ] {
        let status = std::process::Command::new("xcrun")
            .args([
                "clang", "-fblocks", "-O2", "-Wall", "-Wextra", "-c", source, "-o", object,
            ])
            .status()
            .expect("failed to invoke clang");
        assert!(status.success(), "clang failed to compile {source}");
    }

    let status = std::process::Command::new("ar")
        .args(["crs", &archive, &trace_object, &ipc_object])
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
