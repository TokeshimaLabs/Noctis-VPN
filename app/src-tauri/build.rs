fn main() {
    #[cfg(all(target_os = "windows", target_env = "msvc"))]
    {
        // Restrict implicit DLL loads to System32 / AppDir so user-writable PATH/CWD cannot hijack elevated Noctis.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    tauri_build::build()
}
