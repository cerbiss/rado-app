fn main() {
    let mut attributes = tauri_build::Attributes::new();
    // Release builds ask for administrator rights at start. Development builds do not, or
    // `npm start` would only work from an administrator terminal.
    println!("cargo:rerun-if-changed=admin.manifest");
    if std::env::var("PROFILE").is_ok_and(|p| p == "release") {
        let windows = tauri_build::WindowsAttributes::new().app_manifest(include_str!("admin.manifest"));
        attributes = attributes.windows_attributes(windows);
    }
    tauri_build::try_build(attributes).expect("the Tauri build script failed");
}
