//! Tests for core libc fixes: memcmp, strcmp, realloc, malloc_usable_size, and EGL AAPCS stack argument

use walzer32_bridge::bionic::{BionicBridge, BionicFuncId, BIONIC_SVC_MAGIC};
use walzer32_bridge::gles::{GlesBridge, GlesFuncId, GLES_SVC_MAGIC, EGL_TRUE};
use walzer32_core::{ArenaMemory, CpuState, GuestAddr, Memory, Reg};

const STUB_BASE: u32 = 0x0001_0000;
const HEAP_START: u32 = 0x0002_0000;

fn setup() -> (BionicBridge, ArenaMemory, CpuState) {
    let mut mem = ArenaMemory::new().expect("arena");
    let stub_base = GuestAddr::new(STUB_BASE);
    let heap_start = GuestAddr::new(HEAP_START);

    mem.commit_range(stub_base, 0x0001_0000).unwrap();
    mem.commit_range(heap_start, 0x0020_0000).unwrap();

    let bridge = BionicBridge::new(stub_base, heap_start, 512 * 1024);
    bridge.install_stubs(&mut mem).unwrap();
    let cpu = CpuState::new();
    (bridge, mem, cpu)
}

#[test]
fn test_bionic_memcmp() {
    let (mut bridge, mut mem, mut cpu) = setup();

    let buf1 = GuestAddr::new(HEAP_START + 0x1000);
    let buf2 = GuestAddr::new(HEAP_START + 0x2000);

    mem.write_bytes(buf1, b"hello world 1234").unwrap();
    mem.write_bytes(buf2, b"hello world 1234").unwrap();

    // Equal memory comparison
    cpu.set_reg(Reg::R0, buf1.as_u32());
    cpu.set_reg(Reg::R1, buf2.as_u32());
    cpu.set_reg(Reg::R2, 16);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Memcmp as u32), &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0) as i32, 0, "Equal buffers must yield 0 in memcmp");

    // Unequal memory comparison (buf1 < buf2)
    mem.write_bytes(buf2, b"hello world 1235").unwrap();
    cpu.set_reg(Reg::R0, buf1.as_u32());
    cpu.set_reg(Reg::R1, buf2.as_u32());
    cpu.set_reg(Reg::R2, 16);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Memcmp as u32), &mut cpu, &mut mem)
        .unwrap();
    assert!(
        (cpu.reg(Reg::R0) as i32) < 0,
        "buf1 < buf2 must yield negative in memcmp"
    );

    // Unequal memory comparison (buf1 > buf2)
    mem.write_bytes(buf2, b"hello world 1233").unwrap();
    cpu.set_reg(Reg::R0, buf1.as_u32());
    cpu.set_reg(Reg::R1, buf2.as_u32());
    cpu.set_reg(Reg::R2, 16);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Memcmp as u32), &mut cpu, &mut mem)
        .unwrap();
    assert!(
        (cpu.reg(Reg::R0) as i32) > 0,
        "buf1 > buf2 must yield positive in memcmp"
    );
}

#[test]
fn test_bionic_strcmp() {
    let (mut bridge, mut mem, mut cpu) = setup();

    let s1 = GuestAddr::new(HEAP_START + 0x3000);
    let s2 = GuestAddr::new(HEAP_START + 0x4000);

    mem.write_bytes(s1, b"libwalzer32.so\0").unwrap();
    mem.write_bytes(s2, b"libwalzer32.so\0").unwrap();

    // Equal strings
    cpu.set_reg(Reg::R0, s1.as_u32());
    cpu.set_reg(Reg::R1, s2.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Strcmp as u32), &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0) as i32, 0, "Equal strings must yield 0 in strcmp");

    // Unequal strings: "libwalzer32.so" vs "libwalzer32.a\0"
    mem.write_bytes(s2, b"libwalzer32.a\0").unwrap();
    cpu.set_reg(Reg::R0, s1.as_u32());
    cpu.set_reg(Reg::R1, s2.as_u32());
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Strcmp as u32), &mut cpu, &mut mem)
        .unwrap();
    assert!(
        (cpu.reg(Reg::R0) as i32) > 0,
        "Different strings must yield non-zero in strcmp"
    );
}

#[test]
fn test_bionic_realloc_and_usable_size() {
    let (mut bridge, mut mem, mut cpu) = setup();

    // 1. realloc(NULL, 64) == malloc(64)
    cpu.set_reg(Reg::R0, 0);
    cpu.set_reg(Reg::R1, 64);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Realloc as u32), &mut cpu, &mut mem)
        .unwrap();
    let ptr = cpu.reg(Reg::R0);
    assert_ne!(ptr, 0, "realloc(NULL, 64) must allocate memory");

    // Write data to verify preservation across realloc
    let test_data = b"Testing realloc data preservation!";
    mem.write_bytes(GuestAddr::new(ptr), test_data).unwrap();

    // Check malloc_usable_size(ptr)
    cpu.set_reg(Reg::R0, ptr);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::MallocUsableSize as u32), &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 64, "malloc_usable_size must return 64");

    // 2. realloc(ptr, 128) - expand
    cpu.set_reg(Reg::R0, ptr);
    cpu.set_reg(Reg::R1, 128);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Realloc as u32), &mut cpu, &mut mem)
        .unwrap();
    let new_ptr = cpu.reg(Reg::R0);
    assert_ne!(new_ptr, 0, "realloc expansion must succeed");

    // Verify data preserved
    let mut read_buf = vec![0u8; test_data.len()];
    mem.read_bytes(GuestAddr::new(new_ptr), &mut read_buf).unwrap();
    assert_eq!(&read_buf, test_data, "Data must be preserved across realloc");

    // 3. realloc(new_ptr, 0) == free(new_ptr)
    cpu.set_reg(Reg::R0, new_ptr);
    cpu.set_reg(Reg::R1, 0);
    bridge
        .handle_svc(BIONIC_SVC_MAGIC | (BionicFuncId::Realloc as u32), &mut cpu, &mut mem)
        .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0, "realloc(ptr, 0) must return 0");
}

#[test]
fn test_egl_choose_config_aapcs_stack() {
    let mut mem = ArenaMemory::new().expect("arena");
    let gles_stubs = GuestAddr::new(0x0005_0000);
    let gles_heap = GuestAddr::new(0x0006_0000);
    mem.commit_range(gles_stubs, 0x0001_0000).unwrap();
    mem.commit_range(gles_heap, 0x0010_0000).unwrap();

    let mut gles = GlesBridge::new(gles_stubs, gles_heap);
    gles.install_stubs(&mut mem).unwrap();

    let mut cpu = CpuState::new();

    let configs_buf = GuestAddr::new(0x0006_1000);
    let num_config_buf = GuestAddr::new(0x0006_2000);
    let sp_addr = GuestAddr::new(0x0006_F000);

    // Initial state: num_config is 0
    mem.write_u32(num_config_buf, 0).unwrap();

    // Place 5th argument (num_config pointer) on the stack [SP, #0]
    mem.write_u32(sp_addr, num_config_buf.as_u32()).unwrap();
    cpu.set_sp(sp_addr.as_u32());

    // Arguments 1..4 in R0..R3:
    cpu.set_reg(Reg::R0, 0x1000); // dpy
    cpu.set_reg(Reg::R1, 0);      // attrib_list
    cpu.set_reg(Reg::R2, configs_buf.as_u32()); // configs
    cpu.set_reg(Reg::R3, 10);     // config_size
    // Set R4 to garbage to prove it is NOT read!
    cpu.set_reg(Reg::R4, 0xDEAD_BEEF);

    gles.handle_svc(GLES_SVC_MAGIC | (GlesFuncId::EglChooseConfig as u32), &mut cpu, &mut mem)
        .unwrap();

    assert_eq!(cpu.reg(Reg::R0), EGL_TRUE);
    assert_eq!(
        mem.read_u32(num_config_buf).unwrap(),
        1,
        "num_config on stack must receive 1"
    );
    assert_eq!(
        mem.read_u32(configs_buf).unwrap(),
        0x2001,
        "configs must receive valid config handle"
    );
}

#[test]
fn test_gles_get_string_is_cached_and_exit_stops_execution() {
    use walzer32_bridge::jni::JniBridge;
    use walzer32_bridge::trampoline::invoke_guest_all;
    use walzer32_core::FlatMemory;
    use walzer32_elf::SymbolResolver;
    use walzer32_rt::DbtEngine;

    let mut mem = ArenaMemory::new().expect("arena");
    let gles_stubs = GuestAddr::new(0x0005_0000);
    let gles_heap = GuestAddr::new(0x0006_0000);
    mem.commit_range(gles_stubs, 0x0001_0000).unwrap();
    mem.commit_range(gles_heap, 0x0010_0000).unwrap();

    let mut gles = GlesBridge::new(gles_stubs, gles_heap);
    gles.install_stubs(&mut mem).unwrap();

    let mut cpu = CpuState::new();
    cpu.set_reg(Reg::R0, 0x1F02); // GL_VERSION
    gles.handle_svc(GLES_SVC_MAGIC | (GlesFuncId::GlGetString as u32), &mut cpu, &mut mem)
        .unwrap();
    let ptr1 = cpu.reg(Reg::R0);
    assert_ne!(ptr1, 0);

    cpu.set_reg(Reg::R0, 0x1F02); // GL_VERSION
    gles.handle_svc(GLES_SVC_MAGIC | (GlesFuncId::GlGetString as u32), &mut cpu, &mut mem)
        .unwrap();
    let ptr2 = cpu.reg(Reg::R0);
    assert_eq!(ptr2, ptr1, "glGetString must cache guest string allocation");

    // Verify ExitStub terminates invoke_guest_all cleanly with exit code
    let mut flat = FlatMemory::new(GuestAddr::new(0x0001_0000), 0x0020_0000);
    let mut bionic = BionicBridge::new(
        GuestAddr::new(0x0002_0000),
        GuestAddr::new(0x0004_0000),
        0x0002_0000,
    );
    bionic.install_stubs(&mut flat).unwrap();
    let mut jni = JniBridge::new(GuestAddr::new(0x0006_0000));
    jni.install(&mut flat).unwrap();

    // Guest code at 0x0001_0000:
    //   mov r0, #42       -> 0xE3A0002A
    //   bl exit_stub      -> compute branch to bionic exit stub
    // If exit does NOT stop execution, subsequent mov r0, #99; bx lr would return 99!
    let code_addr = GuestAddr::new(0x0001_0000);
    let exit_stub = bionic
        .resolve("exit")
        .expect("ExitStub addr");
    let bl_off = ((exit_stub.as_u32() as i32) - (code_addr.as_u32() as i32 + 4 + 8)) >> 2;
    let bl_insn = 0xEB00_0000u32 | ((bl_off as u32) & 0x00FF_FFFF);
    flat.write_u32(code_addr, 0xE3A0_002A).unwrap(); // mov r0, #42
    flat.write_u32(code_addr.add(4), bl_insn).unwrap(); // bl exit
    flat.write_u32(code_addr.add(8), 0xE3A0_0063).unwrap(); // mov r0, #99 (must not reach)
    flat.write_u32(code_addr.add(12), 0xE12F_FF1E).unwrap(); // bx lr

    let mut engine = DbtEngine::new(flat);
    engine.cpu.set_reg(Reg::SP, 0x001F_0000);
    let ret = invoke_guest_all(
        &mut engine,
        &mut bionic,
        &mut jni,
        None,
        None,
        None,
        None,
        None,
        code_addr,
        &[],
    )
    .unwrap();
    assert_eq!(ret, 42, "exit(42) must halt guest execution with code 42");
}
