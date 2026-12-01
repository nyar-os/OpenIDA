//! Real process execution of the minimal images the adapters' owner writes.
//!
//! Each test builds a tiny executable through the binary owner, writes it to a
//! temporary directory and lets the operating-system loader run it. A platform
//! that cannot execute the image shape returns without failing, so the suite
//! stays green on every host while only the native branch asserts behaviour.

#[cfg(windows)]
#[test]
fn native_pe_stub_executable_runs() {
    use data_binary_pe::pe::{NativePeImage, NativePeWriter};

    // `xor eax, eax; ret`: the entry sets a zero exit status.
    let image = NativePeImage {
        text: vec![0x31, 0xC0, 0xC3],
        rdata: Vec::new(),
        idata: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        text_rel32_fixups: Vec::new(),
        is_dll: false,
        entry_point: 0,
    };
    let bytes = NativePeWriter::write_executable(&image).expect("write pe");
    let path = std::env::temp_dir().join(format!("open-ida-native-stub-{}.exe", std::process::id()));
    std::fs::write(&path, &bytes).expect("write pe file");

    let status = std::process::Command::new(&path).status().expect("run pe image");
    let _ = std::fs::remove_file(&path);
    assert!(status.success(), "status={status:?}");
}

#[cfg(not(windows))]
#[test]
fn native_pe_stub_executable_runs() {
    eprintln!("skipping native PE execution: this platform cannot load PE images");
}

#[cfg(target_os = "linux")]
#[test]
fn native_elf_exit_code_runs() {
    use std::os::unix::fs::PermissionsExt;

    use data_binary_pe::elf::{NativeElfImage, NativeElfWriter};

    // `mov eax, 60; mov edi, 42; syscall`: Linux `exit(42)`.
    const EXIT_42: [u8; 12] = [
        0xB8, 0x3C, 0x00, 0x00, 0x00, // mov eax, 60 (SYS_exit)
        0xBF, 0x2A, 0x00, 0x00, 0x00, // mov edi, 42
        0x0F, 0x05, // syscall
    ];

    let image = NativeElfImage { text: EXIT_42.to_vec(), rodata: Vec::new(), entry_point: 0 };
    let bytes = NativeElfWriter::write_executable(&image).expect("write elf");
    let path = std::env::temp_dir().join(format!("open-ida-native-exit-{}", std::process::id()));
    std::fs::write(&path, &bytes).expect("write elf file");
    let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).expect("chmod");

    let status = std::process::Command::new(&path).status().expect("run elf image");
    let _ = std::fs::remove_file(&path);
    assert_eq!(status.code(), Some(42), "entry exit code");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn native_elf_exit_code_runs() {
    eprintln!("skipping native ELF execution: this platform cannot load ELF images");
}
