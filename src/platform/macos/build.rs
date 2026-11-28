pub fn build() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let lab_source = "src/bin/lab/mach_ipc.c";
    for (source, library) in [
        ("src/platform/macos/ktrace.c", "macos_ktrace"),
        (lab_source, "macos_mach_ipc"),
    ] {
        // Cargo's release package omits the lab sources.
        if source == lab_source && !std::path::Path::new(source).is_file() {
            continue;
        }
        println!("cargo:rerun-if-changed={source}");
        let object = format!("{out_dir}/{library}.o");
        let archive = format!("{out_dir}/lib{library}.a");
        let status = std::process::Command::new("xcrun")
            .args([
                "clang", "-fblocks", "-O2", "-Wall", "-Wextra", "-c", source, "-o", &object,
            ])
            .status()
            .expect("failed to invoke clang");
        assert!(status.success(), "clang failed to compile {source}");

        let status = std::process::Command::new("ar")
            .args(["crs", &archive, &object])
            .status()
            .expect("failed to invoke ar");
        assert!(status.success(), "ar failed to archive {library}");
    }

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
