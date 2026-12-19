use std::collections::HashMap;
use walzer32_bridge::{BionicBridge, BionicFuncId, BIONIC_SVC_MAGIC};
use walzer32_core::{CpuState, FlatMemory, GuestAddr, Memory, Reg};
use walzer32_elf::{LoadedLibrary, SymbolBinding, SymbolInfo, SymbolResolver, RTLD_DEFAULT};

#[test]
fn test_bionic_dlopen_and_dlsym() {
    let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x20_000);
    let mut bridge = BionicBridge::new(
        GuestAddr::new(0x1000_0000),
        GuestAddr::new(0x1000_2000),
        0x10_000,
    );
    bridge.install_stubs(&mut mem).unwrap();

    let mut cpu = CpuState::new();

    // 1. dlopen(NULL) -> RTLD_DEFAULT
    cpu.set_reg(Reg::R0, 0); // NULL
    cpu.set_reg(Reg::R1, 0);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlopen as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), RTLD_DEFAULT);

    // 2. Register mock DSO "libgame.so" with exported symbol "GameInit"
    let mut syms = HashMap::new();
    syms.insert("GameInit".to_string(), GuestAddr::new(0x5000_1000));
    let mut details = HashMap::new();
    details.insert(
        "GameInit".to_string(),
        vec![SymbolInfo {
            name: "GameInit".to_string(),
            addr: GuestAddr::new(0x5000_1000),
            size: 64,
            binding: SymbolBinding::Global,
            version: None,
            is_default_version: true,
        }],
    );
    let lib = LoadedLibrary {
        load_base: GuestAddr::new(0x5000_0000),
        total_size: 0x4000,
        soname: Some("libgame.so".to_string()),
        needed: Vec::new(),
        entry_point: GuestAddr::new(0x5000_0000),
        init_func: None,
        init_array: Vec::new(),
        fini_array: Vec::new(),
        symbols: syms,
        symbol_details: details,
        tls_template: None,
        ..Default::default()
    };
    let lib_handle = bridge.register_library(lib);

    // 3. dlopen("libgame.so") -> should return lib_handle
    let path_addr = GuestAddr::new(0x1000_5000);
    mem.write_bytes(path_addr, b"libgame.so\0").unwrap();
    cpu.set_reg(Reg::R0, path_addr.as_u32());
    cpu.set_reg(Reg::R1, 0);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlopen as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), lib_handle);

    // 4. dlsym(lib_handle, "GameInit") -> 0x5000_1000
    let sym_addr = GuestAddr::new(0x1000_5020);
    mem.write_bytes(sym_addr, b"GameInit\0").unwrap();
    cpu.set_reg(Reg::R0, lib_handle);
    cpu.set_reg(Reg::R1, sym_addr.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlsym as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0x5000_1000);

    // 5. dlsym(RTLD_DEFAULT, "malloc") -> resolves Bionic malloc stub
    let malloc_name_addr = GuestAddr::new(0x1000_5040);
    mem.write_bytes(malloc_name_addr, b"malloc\0").unwrap();
    cpu.set_reg(Reg::R0, RTLD_DEFAULT);
    cpu.set_reg(Reg::R1, malloc_name_addr.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlsym as u32, &mut cpu, &mut mem)
        .unwrap();
    let malloc_addr = cpu.reg(Reg::R0);
    assert_eq!(malloc_addr, 0x1000_0000 + (BionicFuncId::Malloc as u32) * 8);

    // 6. dlsym(lib_handle, "NonExistent") -> 0 and sets dlerror
    let bogus_name_addr = GuestAddr::new(0x1000_5060);
    mem.write_bytes(bogus_name_addr, b"NonExistent\0").unwrap();
    cpu.set_reg(Reg::R0, lib_handle);
    cpu.set_reg(Reg::R1, bogus_name_addr.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlsym as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    // 7. dlerror() -> returns pointer to error string
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlerror as u32, &mut cpu, &mut mem)
        .unwrap();
    let err_ptr = cpu.reg(Reg::R0);
    assert_ne!(err_ptr, 0);

    let mut err_buf = vec![0u8; 32];
    mem.read_bytes(GuestAddr::new(err_ptr), &mut err_buf).unwrap();
    let err_str = String::from_utf8_lossy(&err_buf);
    assert!(err_str.contains("undefined symbol"));

    // 8. Second call to dlerror() returns NULL (cleared)
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlerror as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    // 9. dlclose(lib_handle) -> 0 (success)
    cpu.set_reg(Reg::R0, lib_handle);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlclose as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    // 10. Test BionicBridge as SymbolResolver for dynamic linker
    assert_eq!(
        bridge.resolve("GameInit"),
        Some(GuestAddr::new(0x5000_1000))
    );
    assert_eq!(
        bridge.resolve("malloc"),
        Some(GuestAddr::new(0x1000_0000 + (BionicFuncId::Malloc as u32) * 8))
    );
    assert_eq!(bridge.resolve("NonExistent"), None);
}

#[test]
fn test_bionic_dlclose_silenced_handle_and_fopen_vfs() {
    let mut mem = FlatMemory::new(GuestAddr::new(0x1000_0000), 0x40_000);
    let mut bridge = BionicBridge::new(
        GuestAddr::new(0x1000_0000),
        GuestAddr::new(0x1000_2000),
        0x10_000,
    );
    bridge.install_stubs(&mut mem).unwrap();
    bridge
        .properties
        .load_silence_config("libcrashlytics.so");
    bridge
        .vfs
        .register_file("/assets/config.txt", b"hello_vfs_123".to_vec());

    let mut cpu = CpuState::new();

    // Silenced dlopen -> 0xB100_511E, dlclose(0xB100_511E) -> 0
    let s_addr = GuestAddr::new(0x1000_5000);
    mem.write_bytes(s_addr, b"libcrashlytics.so\0").unwrap();
    cpu.set_reg(Reg::R0, s_addr.as_u32());
    cpu.set_reg(Reg::R1, 0);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlopen as u32, &mut cpu, &mut mem)
        .unwrap();
    let silenced_h = cpu.reg(Reg::R0);
    assert_eq!(silenced_h, 0xB100_511E);

    cpu.set_reg(Reg::R0, silenced_h);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlclose as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    // Invalid dlclose -> -1
    cpu.set_reg(Reg::R0, 0xDEAD_0001);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Dlclose as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), u32::MAX);

    // Read-only fopen -> VFS backing -> fread + fseek + ftell + fwrite(ro=0) + fclose
    let vfs_path = GuestAddr::new(0x1000_5040);
    let mode_r = GuestAddr::new(0x1000_5080);
    mem.write_bytes(vfs_path, b"/assets/config.txt\0").unwrap();
    mem.write_bytes(mode_r, b"rb\0").unwrap();
    cpu.set_reg(Reg::R0, vfs_path.as_u32());
    cpu.set_reg(Reg::R1, mode_r.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Fopen as u32, &mut cpu, &mut mem)
        .unwrap();
    let stream = cpu.reg(Reg::R0);
    assert_ne!(stream, 0);

    let read_buf = GuestAddr::new(0x1000_5100);
    cpu.set_reg(Reg::R0, read_buf.as_u32());
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 5);
    cpu.set_reg(Reg::R3, stream);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Fread as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 5);
    let mut got = [0u8; 5];
    mem.read_bytes(read_buf, &mut got).unwrap();
    assert_eq!(&got, b"hello");

    cpu.set_reg(Reg::R0, stream);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Ftell as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 5);

    // fseek(stream, -3, SEEK_END) -> ftell == 10
    cpu.set_reg(Reg::R0, stream);
    cpu.set_reg(Reg::R1, (-3i32) as u32);
    cpu.set_reg(Reg::R2, 2);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Fseek as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    cpu.set_reg(Reg::R0, stream);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Ftell as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 10);

    // fwrite on read-only stream must return 0 instead of fake nmemb
    cpu.set_reg(Reg::R0, read_buf.as_u32());
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 5);
    cpu.set_reg(Reg::R3, stream);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Fwrite as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);

    cpu.set_reg(Reg::R0, stream);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | BionicFuncId::Fclose as u32, &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);
}
