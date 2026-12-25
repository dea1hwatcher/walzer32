use walzer32_core::{FlatMemory, GuestAddr, Memory};
use walzer32_rt::DbtEngine;
use walzer32_bridge::{
    invoke_guest_full, BionicBridge, GlesBridge, JniBridge,
    GL_TRIANGLES, GL_VERSION,
};

#[test]
fn test_gles_get_string() {
    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);

    let mut bionic = BionicBridge::new(
        GuestAddr::new(0x7000_0000),
        GuestAddr::new(0x7010_0000),
        0x100_000,
    );
    bionic.install_stubs(&mut mem).unwrap();

    let mut jni = JniBridge::new(GuestAddr::new(0x7005_0000));
    jni.install(&mut mem).unwrap();

    let mut gles = GlesBridge::new(
        GuestAddr::new(0x7008_0000),
        GuestAddr::new(0x7009_0000),
    );
    gles.install_stubs(&mut mem).unwrap();

    let mut engine = DbtEngine::new(mem);

    // Write ARM32 code at 0x7002_0000:
    // PUSH {lr}
    // LDR r0, =0x1F02 (GL_VERSION)
    // LDR r1, =glGetString_stub
    // BLX r1
    // POP {lr}
    // BX lr
    let code_addr = GuestAddr::new(0x7002_0000);
    let gl_get_string_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::GlGetString as u32) * 8);

    let insts = [
        0xE52DE004, // STR lr, [sp, #-4]! (PUSH {lr})
        0xE59F000C, // LDR r0, [pc, #12] -> GL_VERSION
        0xE59F100C, // LDR r1, [pc, #12] -> gl_get_string_addr
        0xE12FFF31, // BLX r1
        0xE49DE004, // LDR lr, [sp], #4  (POP {lr})
        0xE12FFF1E, // BX lr
        // Literals at pc+8:
        GL_VERSION,
        gl_get_string_addr.as_u32(),
    ];

    for (i, &word) in insts.iter().enumerate() {
        engine.mem.write_u32(code_addr.add((i * 4) as u32), word).unwrap();
    }

    engine.cpu.set_sp(0x701F_F000);

    let str_ptr = invoke_guest_full(
        &mut engine,
        &mut bionic,
        &mut jni,
        Some(&mut gles),
        code_addr,
        &[],
    ).unwrap();

    assert_ne!(str_ptr, 0);

    // Read string from returned guest address
    let mut str_bytes = Vec::new();
    let mut offset = 0;
    loop {
        let b = engine.mem.read_u8(GuestAddr::new(str_ptr + offset)).unwrap();
        if b == 0 {
            break;
        }
        str_bytes.push(b);
        offset += 1;
    }

    let version_str = String::from_utf8(str_bytes).unwrap();
    assert_eq!(version_str, "OpenGL ES 3.2 Walzer32");
}

#[test]
fn test_gles_draw_calls_and_state() {
    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);

    let mut bionic = BionicBridge::new(
        GuestAddr::new(0x7000_0000),
        GuestAddr::new(0x7010_0000),
        0x100_000,
    );
    bionic.install_stubs(&mut mem).unwrap();

    let mut jni = JniBridge::new(GuestAddr::new(0x7005_0000));
    jni.install(&mut mem).unwrap();

    let mut gles = GlesBridge::new(
        GuestAddr::new(0x7008_0000),
        GuestAddr::new(0x7009_0000),
    );
    gles.install_stubs(&mut mem).unwrap();

    let mut engine = DbtEngine::new(mem);

    // Test glClearColor(0.2, 0.4, 0.6, 1.0)
    // and glViewport(0, 0, 1920, 1080)
    // and glDrawArrays(GL_TRIANGLES, 0, 3)
    // and eglSwapBuffers(0x1000, 0x2000)
    let code_addr = GuestAddr::new(0x7002_0000);
    let clear_color_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::GlClearColor as u32) * 8);
    let viewport_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::GlViewport as u32) * 8);
    let draw_arrays_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::GlDrawArrays as u32) * 8);
    let swap_buffers_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglSwapBuffers as u32) * 8);

    let r_bits = 0.2f32.to_bits();
    let g_bits = 0.4f32.to_bits();
    let b_bits = 0.6f32.to_bits();
    let a_bits = 1.0f32.to_bits();

    // Assembly:
    // PUSH {lr}
    // 1. glClearColor
    // LDR r0, =r_bits
    // LDR r1, =g_bits
    // LDR r2, =b_bits
    // LDR r3, =a_bits
    // LDR r4, =clear_color_addr
    // BLX r4
    //
    // 2. glViewport(0, 0, 1920, 1080)
    // MOV r0, #0
    // MOV r1, #0
    // LDR r2, =1920
    // LDR r3, =1080
    // LDR r4, =viewport_addr
    // BLX r4
    //
    // 3. glDrawArrays(GL_TRIANGLES, 0, 3)
    // MOV r0, #4 (GL_TRIANGLES)
    // MOV r1, #0
    // MOV r2, #3
    // LDR r4, =draw_arrays_addr
    // BLX r4
    //
    // 4. eglSwapBuffers(0x1000, 0x2000)
    // LDR r0, =0x1000
    // LDR r1, =0x2000
    // LDR r4, =swap_buffers_addr
    // BLX r4
    //
    // POP {lr}
    // BX lr
    let insts = [
        0xE52DE004, // STR lr, [sp, #-4]!
        // 1. glClearColor
        0xE59F0054, // LDR r0, [pc, #84] -> r_bits
        0xE59F1054, // LDR r1, [pc, #84] -> g_bits
        0xE59F2054, // LDR r2, [pc, #84] -> b_bits
        0xE59F3054, // LDR r3, [pc, #84] -> a_bits
        0xE59F4054, // LDR r4, [pc, #84] -> clear_color_addr
        0xE12FFF34, // BLX r4
        // 2. glViewport
        0xE3A00000, // MOV r0, #0
        0xE3A01000, // MOV r1, #0
        0xE59F2048, // LDR r2, [pc, #72] -> 1920
        0xE59F3048, // LDR r3, [pc, #72] -> 1080
        0xE59F4048, // LDR r4, [pc, #72] -> viewport_addr
        0xE12FFF34, // BLX r4
        // 3. glDrawArrays
        0xE3A00004, // MOV r0, #4
        0xE3A01000, // MOV r1, #0
        0xE3A02003, // MOV r2, #3
        0xE59F4038, // LDR r4, [pc, #56] -> draw_arrays_addr
        0xE12FFF34, // BLX r4
        // 4. eglSwapBuffers
        0xE59F0034, // LDR r0, [pc, #52] -> 0x1000
        0xE59F1034, // LDR r1, [pc, #52] -> 0x2000
        0xE59F4034, // LDR r4, [pc, #52] -> swap_buffers_addr
        0xE12FFF34, // BLX r4
        // Return
        0xE49DE004, // LDR lr, [sp], #4
        0xE12FFF1E, // BX lr
        // Literals pool:
        r_bits,
        g_bits,
        b_bits,
        a_bits,
        clear_color_addr.as_u32(),
        1920,
        1080,
        viewport_addr.as_u32(),
        draw_arrays_addr.as_u32(),
        0x1000,
        0x2000,
        swap_buffers_addr.as_u32(),
    ];

    for (i, &word) in insts.iter().enumerate() {
        engine.mem.write_u32(code_addr.add((i * 4) as u32), word).unwrap();
    }

    engine.cpu.set_sp(0x701F_F000);

    let res = invoke_guest_full(
        &mut engine,
        &mut bionic,
        &mut jni,
        Some(&mut gles),
        code_addr,
        &[],
    ).unwrap();

    assert_eq!(res, 1); // eglSwapBuffers returns 1 (EGL_TRUE)
    assert_eq!(gles.clear_color, [0.2, 0.4, 0.6, 1.0]);
    assert_eq!(gles.viewport, [0, 0, 1920, 1080]);
    assert_eq!(gles.draw_calls.len(), 1);
    assert_eq!(gles.draw_calls[0].mode, GL_TRIANGLES);
    assert_eq!(gles.draw_calls[0].first, 0);
    assert_eq!(gles.draw_calls[0].count, 3);
    assert_eq!(gles.swap_count, 1);
}

#[test]
fn test_egl_surface_and_context_lifecycle() {
    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);

    let mut bionic = BionicBridge::new(
        GuestAddr::new(0x7000_0000),
        GuestAddr::new(0x7010_0000),
        0x100_000,
    );
    bionic.install_stubs(&mut mem).unwrap();

    let mut jni = JniBridge::new(GuestAddr::new(0x7005_0000));
    jni.install(&mut mem).unwrap();

    let mut gles = GlesBridge::new(
        GuestAddr::new(0x7008_0000),
        GuestAddr::new(0x7009_0000),
    );
    gles.install_stubs(&mut mem).unwrap();

    let mut engine = DbtEngine::new(mem);

    // Assembly sequence to test full EGL lifecycle:
    // 1. eglGetDisplay(0) -> dpy
    // 2. eglInitialize(dpy, 0, 0)
    // 3. eglCreateWindowSurface(dpy, config, 0x3000_0001, 0) -> surface
    // 4. eglCreateContext(dpy, config, 0, 0) -> context
    // 5. eglMakeCurrent(dpy, surface, surface, context)
    // 6. eglQueryString(dpy, 0x3054) -> version string
    let code_addr = GuestAddr::new(0x7002_0000);
    let get_display_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglGetDisplay as u32) * 8);
    let initialize_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglInitialize as u32) * 8);
    let create_surface_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglCreateWindowSurface as u32) * 8);
    let create_context_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglCreateContext as u32) * 8);
    let make_current_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglMakeCurrent as u32) * 8);
    let query_string_addr = gles.stub_base.add((walzer32_bridge::GlesFuncId::EglQueryString as u32) * 8);

    let insts = [
        0xE52DE004, // index 0: PUSH {lr}
        // 1. eglGetDisplay(0)
        0xE3A00000, // index 1: MOV r0, #0
        0xE59F407C, // index 2: LDR r4, [pc, #124] -> get_display_addr (idx 35)
        0xE12FFF34, // index 3: BLX r4
        0xE1A05000, // index 4: MOV r5, r0 (save dpy in r5)
        // 2. eglInitialize(dpy, 0, 0)
        0xE1A00005, // index 5: MOV r0, r5
        0xE3A01000, // index 6: MOV r1, #0
        0xE3A02000, // index 7: MOV r2, #0
        0xE59F4068, // index 8: LDR r4, [pc, #104] -> initialize_addr (idx 36)
        0xE12FFF34, // index 9: BLX r4
        // 3. eglCreateWindowSurface(dpy, config, 0x3000_0001)
        0xE1A00005, // index 10: MOV r0, r5
        0xE3A01000, // index 11: MOV r1, #0
        0xE59F205C, // index 12: LDR r2, [pc, #92] -> 0x3000_0001 (idx 37)
        0xE59F405C, // index 13: LDR r4, [pc, #92] -> create_surface_addr (idx 38)
        0xE12FFF34, // index 14: BLX r4
        0xE1A06000, // index 15: MOV r6, r0 (save surface in r6)
        // 4. eglCreateContext(dpy, config, 0, 0)
        0xE1A00005, // index 16: MOV r0, r5
        0xE3A01000, // index 17: MOV r1, #0
        0xE3A02000, // index 18: MOV r2, #0
        0xE3A03000, // index 19: MOV r3, #0
        0xE59F4044, // index 20: LDR r4, [pc, #68] -> create_context_addr (idx 39)
        0xE12FFF34, // index 21: BLX r4
        0xE1A07000, // index 22: MOV r7, r0 (save context in r7)
        // 5. eglMakeCurrent(dpy, surface, surface, context)
        0xE1A00005, // index 23: MOV r0, r5
        0xE1A01006, // index 24: MOV r1, r6
        0xE1A02006, // index 25: MOV r2, r6
        0xE1A03007, // index 26: MOV r3, r7
        0xE59F402C, // index 27: LDR r4, [pc, #44] -> make_current_addr (idx 40)
        0xE12FFF34, // index 28: BLX r4
        // 6. eglQueryString(dpy, 0x3054)
        0xE1A00005, // index 29: MOV r0, r5
        0xE59F1024, // index 30: LDR r1, [pc, #36] -> 0x3054 (EGL_VERSION, idx 41)
        0xE59F4024, // index 31: LDR r4, [pc, #36] -> query_string_addr (idx 42)
        0xE12FFF34, // index 32: BLX r4
        // Return
        0xE49DE004, // index 33: POP {lr}
        0xE12FFF1E, // index 34: BX lr
        // Literals pool (starting at index 35 = offset 140):
        get_display_addr.as_u32(),      // idx 35
        initialize_addr.as_u32(),       // idx 36
        0x3000_0001,                    // idx 37
        create_surface_addr.as_u32(),   // idx 38
        create_context_addr.as_u32(),   // idx 39
        make_current_addr.as_u32(),     // idx 40
        0x3054,                         // idx 41
        query_string_addr.as_u32(),     // idx 42
    ];

    for (i, &word) in insts.iter().enumerate() {
        engine.mem.write_u32(code_addr.add((i * 4) as u32), word).unwrap();
    }

    engine.cpu.set_sp(0x701F_F000);

    let str_ptr = invoke_guest_full(
        &mut engine,
        &mut bionic,
        &mut jni,
        Some(&mut gles),
        code_addr,
        &[],
    ).unwrap();

    assert_ne!(str_ptr, 0);
    assert_eq!(gles.bound_native_window, 0x3000_0001);
    assert!(gles.active_draw_surface >= 1);
    assert!(gles.active_context >= 1);
}

#[test]
fn test_gles_map_buffer_shader_join_and_query_sizes() {
    use walzer32_bridge::gles::{gl_get_value_count, join_shader_sources, GlesFuncId};
    use walzer32_core::{CpuState, Reg};

    assert_eq!(gl_get_value_count(0x0BA6), 16); // GL_MODELVIEW_MATRIX
    assert_eq!(gl_get_value_count(0x0BA7), 16); // GL_PROJECTION_MATRIX
    assert_eq!(gl_get_value_count(0x0BA8), 16); // GL_TEXTURE_MATRIX
    assert_eq!(gl_get_value_count(0x898D), 16); // GL_MODELVIEW_MATRIX_FLOAT_AS_INT_BITS_OES
    assert_eq!(gl_get_value_count(0x898E), 16); // GL_PROJECTION_MATRIX_FLOAT_AS_INT_BITS_OES
    assert_eq!(gl_get_value_count(0x898F), 16); // GL_TEXTURE_MATRIX_FLOAT_AS_INT_BITS_OES
    assert_eq!(gl_get_value_count(0x92BE), 8);  // GL_PRIMITIVE_BOUNDING_BOX
    assert_eq!(gl_get_value_count(0x0D33), 4);  // default

    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
    let mut gles = GlesBridge::new(GuestAddr::new(0x7008_0000), GuestAddr::new(0x7009_0000));
    gles.install_stubs(&mut mem).unwrap();
    let mut cpu = CpuState::new();

    // Contiguous shader source concatenation with mixed explicit and NUL-terminated lengths
    let s0 = GuestAddr::new(0x7002_0000);
    let s1 = GuestAddr::new(0x7002_0040);
    let arr = GuestAddr::new(0x7002_0080);
    let lens = GuestAddr::new(0x7002_00A0);
    mem.write_bytes(s0, b"void main() {EXTRA").unwrap();
    mem.write_bytes(s1, b"}\0").unwrap();
    mem.write_u32(arr, s0.as_u32()).unwrap();
    mem.write_u32(arr.add(4), s1.as_u32()).unwrap();
    mem.write_u32(lens, 13).unwrap();
    mem.write_u32(lens.add(4), (-1i32) as u32).unwrap();
    let joined = join_shader_sources(&mem, 2, arr, lens.as_u32()).unwrap().unwrap();
    assert_eq!(joined, b"void main() {}");

    // Verify new symbols resolve
    for sym in [
        "glMapBufferOES",
        "glUnmapBufferOES",
        "glMapBufferRange",
        "glGetUniformBlockIndex",
        "glGetActiveUniformBlockiv",
        "glGetActiveUniformBlockName",
        "glGetActiveUniformsiv",
        "glGetFixedv",
    ] {
        assert!(gles.symbol_table.contains_key(sym), "missing symbol {sym}");
    }

    // glBindBuffer -> glBufferData -> glMapBufferOES (READ_WRITE) -> mutate -> glUnmapBufferOES
    use walzer32_bridge::GLES_SVC_MAGIC;
    let svc = |g: &mut GlesBridge, c: &mut CpuState, m: &mut FlatMemory, id: GlesFuncId| {
        assert!(g.handle_svc(GLES_SVC_MAGIC | (id as u32), c, m).unwrap());
    };
    let src = GuestAddr::new(0x7002_0100);
    mem.write_bytes(src, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let target = 0x8892u32; // GL_ARRAY_BUFFER

    // Ensure a context/share group exists so stub BufferState is stored.
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, 0);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglCreateContext);
    let ctx = cpu.reg(Reg::R0);
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 0);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, ctx);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglMakeCurrent);

    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 42);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);

    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 8);
    cpu.set_reg(Reg::R2, src.as_u32());
    cpu.set_reg(Reg::R3, 0x88E4); // GL_STATIC_DRAW
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBufferData);

    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 0x88BA); // GL_READ_WRITE_OES
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlMapBufferOES);
    let mapped = cpu.reg(Reg::R0);
    assert_ne!(mapped, 0);
    assert_eq!(mem.read_u8(GuestAddr::new(mapped)).unwrap(), 1);
    mem.write_u8(GuestAddr::new(mapped + 1), 99).unwrap();

    cpu.set_reg(Reg::R0, target);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnmapBufferOES);
    assert_eq!(cpu.reg(Reg::R0), 1);

    // glMapBufferRange verifies written byte persisted back to buffer state
    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 2);
    cpu.set_reg(Reg::R3, 0x0001); // GL_MAP_READ_BIT
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlMapBufferRange);
    let mapped_range = cpu.reg(Reg::R0);
    assert_ne!(mapped_range, 0);
    assert_eq!(mem.read_u8(GuestAddr::new(mapped_range)).unwrap(), 99);
    assert_eq!(mem.read_u8(GuestAddr::new(mapped_range + 1)).unwrap(), 3);

    // glDeleteBuffers cleans up active mapping cleanly
    let del_ptr = GuestAddr::new(0x7002_0200);
    mem.write_u32(del_ptr, 42).unwrap();
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, del_ptr.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlDeleteBuffers);
    cpu.set_reg(Reg::R0, target);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnmapBufferOES);
    assert_eq!(cpu.reg(Reg::R0), 0);

    // Uniform block query stub returns GL_INVALID_INDEX
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, s1.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetUniformBlockIndex);
    assert_eq!(cpu.reg(Reg::R0), 0xFFFF_FFFF);
}

#[test]
fn test_egl_get_proc_address_stub_ring_and_gles3_entrypoints() {
    use walzer32_bridge::gles::{gl_type_byte_size, GL_HALF_FLOAT_OES, GlesFuncId};
    use walzer32_bridge::GLES_SVC_MAGIC;
    use walzer32_core::{CpuState, Reg};

    assert_eq!(GL_HALF_FLOAT_OES, 0x8D61);
    assert_eq!(gl_type_byte_size(GL_HALF_FLOAT_OES), 2);
    assert_eq!(gl_type_byte_size(0x1406), 4);
    assert_eq!(gl_type_byte_size(0x1401), 1);

    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
    let mut gles = GlesBridge::new(GuestAddr::new(0x7008_0000), GuestAddr::new(0x7009_0000));
    gles.install_stubs(&mut mem).unwrap();
    let mut cpu = CpuState::new();
    let svc = |g: &mut GlesBridge, c: &mut CpuState, m: &mut FlatMemory, id: GlesFuncId| {
        assert!(g.handle_svc(GLES_SVC_MAGIC | (id as u32), c, m).unwrap());
    };

    let name_buf = GuestAddr::new(0x7002_0000);
    let expected_stub = gles.stub_base.add((GlesFuncId::GlUnsupportedExtensionStub as u32) * 8).as_u32();

    // Known symbol resolves directly
    mem.write_bytes(name_buf, b"glBindVertexArray\0").unwrap();
    cpu.set_reg(Reg::R0, name_buf.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglGetProcAddress);
    assert_eq!(
        cpu.reg(Reg::R0),
        gles.stub_base.add((GlesFuncId::GlBindVertexArray as u32) * 8).as_u32()
    );

    // 20 unknown gl* symbols return GlUnsupportedExtensionStub and cap miss ring at first 8 + last 8
    for i in 0..20 {
        let s = format!("glFakeExt{i}\0");
        mem.write_bytes(name_buf, s.as_bytes()).unwrap();
        cpu.set_reg(Reg::R0, name_buf.as_u32());
        svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglGetProcAddress);
        assert_eq!(cpu.reg(Reg::R0), expected_stub);
    }
    // Non-gl* unknown returns 0
    mem.write_bytes(name_buf, b"eglFakeExt\0").unwrap();
    cpu.set_reg(Reg::R0, name_buf.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglGetProcAddress);
    assert_eq!(cpu.reg(Reg::R0), 0);

    let (count, first, last) = gles.egl_proc_misses();
    assert_eq!(count, 21);
    assert_eq!(first.len(), 8);
    assert_eq!(first[0], "glFakeExt0");
    assert_eq!(first[7], "glFakeExt7");
    assert_eq!(last.len(), 8);
    assert_eq!(last[0], "glFakeExt13");
    assert_eq!(last[7], "eglFakeExt");

    // Calling GlUnsupportedExtensionStub returns 0
    cpu.set_reg(Reg::R0, 123);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnsupportedExtensionStub);
    assert_eq!(cpu.reg(Reg::R0), 0);

    // VAO lifecycle
    let vao_out = GuestAddr::new(0x7002_0100);
    cpu.set_reg(Reg::R0, 2);
    cpu.set_reg(Reg::R1, vao_out.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGenVertexArrays);
    let vao1 = mem.read_u32(vao_out).unwrap();
    let vao2 = mem.read_u32(vao_out.add(4)).unwrap();
    assert!(vao1 >= 1 && vao2 > vao1);
    cpu.set_reg(Reg::R0, vao1);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindVertexArray);
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, vao_out.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlDeleteVertexArrays);

    // glGetStringi returns cached extension string for index 0
    cpu.set_reg(Reg::R0, 0x1F03); // GL_EXTENSIONS
    cpu.set_reg(Reg::R1, 0);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetStringi);
    let ext_ptr = cpu.reg(Reg::R0);
    assert_ne!(ext_ptr, 0);
    assert_eq!(mem.read_u8(GuestAddr::new(ext_ptr)).unwrap(), b'G');
    cpu.set_reg(Reg::R0, 0x1F03);
    cpu.set_reg(Reg::R1, 0);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetStringi);
    assert_eq!(cpu.reg(Reg::R0), ext_ptr); // cached pointer

    // Context + buffer + glMapBufferRange + glGetBufferPointerv + glFlushMappedBufferRange
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, 0);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglCreateContext);
    let ctx = cpu.reg(Reg::R0);
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 0);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, ctx);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglMakeCurrent);

    let target = 0x8892u32;
    let src = GuestAddr::new(0x7002_0200);
    mem.write_bytes(src, &[10, 20, 30, 40, 50, 60, 70, 80]).unwrap();
    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 77);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);
    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 8);
    cpu.set_reg(Reg::R2, src.as_u32());
    cpu.set_reg(Reg::R3, 0x88E4);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBufferData);

    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 2);
    cpu.set_reg(Reg::R2, 4);
    cpu.set_reg(Reg::R3, 0x0003 | 0x0010); // READ | WRITE | FLUSH_EXPLICIT
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlMapBufferRange);
    let mapped = cpu.reg(Reg::R0);
    assert_ne!(mapped, 0);

    // glGetBufferPointerv must return the guest staging address
    let out_ptr = GuestAddr::new(0x7002_0300);
    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 0x88BD); // GL_BUFFER_MAP_POINTER_OES
    cpu.set_reg(Reg::R2, out_ptr.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetBufferPointerv);
    assert_eq!(mem.read_u32(out_ptr).unwrap(), mapped);

    // Mutate byte [1] in mapped range (buffer offset 3) and flush only slice [1..2]
    mem.write_u8(GuestAddr::new(mapped + 1), 0xAB).unwrap();
    cpu.set_reg(Reg::R0, target);
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 1);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlFlushMappedBufferRange);
    assert_eq!(
        gles.share_groups[&1].buffers[&77].data.as_deref().unwrap()[3],
        0xAB
    );
    assert_eq!(
        gles.share_groups[&1].buffers[&77].data.as_deref().unwrap()[2],
        30
    );

    // Mutate byte [0] without calling glFlushMappedBufferRange; unmap must NOT
    // overwrite buffer offset 2 because GL_MAP_FLUSH_EXPLICIT_BIT (0x0010) was set.
    mem.write_u8(GuestAddr::new(mapped), 0xFE).unwrap();
    cpu.set_reg(Reg::R0, target);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnmapBufferOES);
    assert_eq!(cpu.reg(Reg::R0), 1);
    assert_eq!(
        gles.share_groups[&1].buffers[&77].data.as_deref().unwrap()[2],
        30
    );
    assert_eq!(
        gles.share_groups[&1].buffers[&77].data.as_deref().unwrap()[3],
        0xAB
    );
}

#[test]
fn test_gles_phase2b_pbo_s3tc_and_extensions() {
    use walzer32_bridge::gles::GlesFuncId;
    use walzer32_bridge::GLES_SVC_MAGIC;
    use walzer32_core::{CpuState, Reg};

    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
    let mut gles = GlesBridge::new(GuestAddr::new(0x7008_0000), GuestAddr::new(0x7009_0000));
    gles.install_stubs(&mut mem).unwrap();
    let mut cpu = CpuState::new();
    let svc = |g: &mut GlesBridge, c: &mut CpuState, m: &mut FlatMemory, id: GlesFuncId| {
        assert!(g.handle_svc(GLES_SVC_MAGIC | (id as u32), c, m).unwrap());
    };

    // Every new Phase 2b symbol resolves
    for sym in [
        "glTexSubImage2D",
        "glCompressedTexSubImage2D",
        "glCopyTexImage2D",
        "glTexStorage2D",
        "glTexStorage2DEXT",
        "glTexImage3D",
        "glCompressedTexImage3D",
        "glGetProgramBinary",
        "glGetProgramBinaryOES",
        "glProgramBinary",
        "glDrawElementsBaseVertexOES",
        "glDrawElementsInstancedBaseVertexOES",
        "glCreateShaderProgramv",
        "glMapBufferRangeEXT",
        "glBlitFramebuffer",
        "glDrawBuffers",
        "glFenceSync",
        "glDeleteSync",
        "glGetVertexAttribPointerv",
        "glIsVertexArray",
        "glTransformFeedbackVaryings",
        "glGetUniformIndices",
        "glMultiDrawElementsEXT",
        "glExtGetBufferPointervQCOM",
        "glGenQueriesEXT",
        "glGetQueryObjectui64vEXT",
        "glDiscardFramebufferEXT",
        "glCopyImageSubDataOES",
        "glPatchParameteriOES",
        "glBlendBarrierKHR",
        "glDebugMessageCallbackKHR",
        "glObjectLabelKHR",
        "glPushDebugGroupKHR",
        "glPopDebugGroupKHR",
    ] {
        assert!(gles.symbol_table.contains_key(sym), "missing symbol {sym}");
    }

    // PBO bindings tracked separately for PACK (0x88EB) and UNPACK (0x88EC)
    cpu.set_reg(Reg::R0, 0x88EB);
    cpu.set_reg(Reg::R1, 11);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);
    cpu.set_reg(Reg::R0, 0x88EC);
    cpu.set_reg(Reg::R1, 22);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);
    assert_eq!(gles.fallback_pixel_pack_buffer, 11);
    assert_eq!(gles.fallback_pixel_unpack_buffer, 22);

    // glGetStringi advertises S3TC fallback extension
    let mut seen_s3tc = false;
    for idx in 0..8u32 {
        cpu.set_reg(Reg::R0, 0x1F03); // GL_EXTENSIONS
        cpu.set_reg(Reg::R1, idx);
        svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetStringi);
        let p = cpu.reg(Reg::R0);
        if p == 0 {
            break;
        }
        let mut s = Vec::new();
        let mut cur = GuestAddr::new(p);
        while let Ok(b) = mem.read_u8(cur) {
            if b == 0 {
                break;
            }
            s.push(b);
            cur = cur.add(1);
        }
        if s == b"GL_EXT_texture_compression_s3tc" {
            seen_s3tc = true;
        }
    }
    assert!(seen_s3tc, "glGetStringi must advertise GL_EXT_texture_compression_s3tc");

    // glDebugMessageCallbackKHR records guest pointer without forwarding to host
    cpu.set_reg(Reg::R0, 0xDEAD_BEEF);
    cpu.set_reg(Reg::R1, 0x1234_5678);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlDebugMessageCallbackKHR);
    assert_eq!(gles.guest_debug_callback, 0xDEAD_BEEF);
    assert_eq!(gles.guest_debug_user_param, 0x1234_5678);

    // glGenQueriesEXT + glGetQueryObjectui64vEXT write valid ID and 64-bit 0
    let qbuf = GuestAddr::new(0x7002_0400);
    cpu.set_reg(Reg::R0, 2);
    cpu.set_reg(Reg::R1, qbuf.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGenQueriesEXT);
    let q0 = mem.read_u32(qbuf).unwrap();
    let q1 = mem.read_u32(qbuf.add(4)).unwrap();
    assert_ne!(q0, 0);
    assert_ne!(q0, q1);
    let out64 = GuestAddr::new(0x7002_0420);
    mem.write_u32(out64, 0xFFFF_FFFF).unwrap();
    mem.write_u32(out64.add(4), 0xFFFF_FFFF).unwrap();
    cpu.set_reg(Reg::R0, q0);
    cpu.set_reg(Reg::R1, 0x8866);
    cpu.set_reg(Reg::R2, out64.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetQueryObjectui64vEXT);
    assert_eq!(mem.read_u32(out64).unwrap(), 0);
    assert_eq!(mem.read_u32(out64.add(4)).unwrap(), 0);

    // glGetProgramBinary writes 0 length on stub backend
    let len_out = GuestAddr::new(0x7002_0440);
    mem.write_u32(len_out, 99).unwrap();
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 64);
    cpu.set_reg(Reg::R2, len_out.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlGetProgramBinary);
    assert_eq!(mem.read_u32(len_out).unwrap(), 0);
}

#[test]
fn test_gles_armbat_v2_storage_egl_blend_and_share_group_isolation() {
    use walzer32_bridge::gles::{GlesFuncId, EGL_CONTEXT_CLIENT_VERSION, EGL_NONE, EGL_TRUE};
    use walzer32_bridge::tex_decode::{
        GL_COMPRESSED_RGBA_S3TC_DXT5_EXT, GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT, GL_ETC1_RGB8_OES,
    };
    use walzer32_bridge::GLES_SVC_MAGIC;
    use walzer32_core::{CpuState, Reg};

    // storage_format_for_compressed maps fallback formats to RGBA8 / SRGB8_ALPHA8
    assert_eq!(GlesBridge::storage_format_for_compressed(GL_ETC1_RGB8_OES, false), 0x8058);
    assert_eq!(GlesBridge::storage_format_for_compressed(GL_COMPRESSED_RGBA_S3TC_DXT5_EXT, false), 0x8058);
    assert_eq!(GlesBridge::storage_format_for_compressed(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT, false), 0x8C43);
    assert_eq!(GlesBridge::storage_format_for_compressed(GL_ETC1_RGB8_OES, true), GL_ETC1_RGB8_OES);

    let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
    let mut gles = GlesBridge::new(GuestAddr::new(0x7008_0000), GuestAddr::new(0x7009_0000));
    gles.install_stubs(&mut mem).unwrap();
    let mut cpu = CpuState::new();
    let svc = |g: &mut GlesBridge, c: &mut CpuState, m: &mut FlatMemory, id: GlesFuncId| {
        assert!(g.handle_svc(GLES_SVC_MAGIC | (id as u32), c, m).unwrap());
    };

    for sym in [
        "eglGetConfigs",
        "eglQueryContext",
        "glBlendFuncSeparate",
        "glBlendFuncSeparateOES",
        "glBlendEquation",
        "glBlendEquationOES",
        "glBlendEquationSeparate",
        "glBlendEquationSeparateOES",
    ] {
        assert!(gles.symbol_table.contains_key(sym), "missing symbol {sym}");
    }

    // eglGetConfigs: query count with NULL configs, then retrieve 1 config
    let num_out = GuestAddr::new(0x7002_0500);
    let cfgs_out = GuestAddr::new(0x7002_0504);
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 0);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, num_out.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglGetConfigs);
    assert_eq!(cpu.reg(Reg::R0), EGL_TRUE);
    assert_eq!(mem.read_u32(num_out).unwrap(), 1);
    cpu.set_reg(Reg::R1, cfgs_out.as_u32());
    cpu.set_reg(Reg::R2, 1);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglGetConfigs);
    assert_eq!(cpu.reg(Reg::R0), EGL_TRUE);
    assert_ne!(mem.read_u32(cfgs_out).unwrap(), 0);

    // Create two unrelated contexts (ES 2 and ES 3) with separate share groups
    let attribs_es2 = GuestAddr::new(0x7002_0520);
    mem.write_u32(attribs_es2, EGL_CONTEXT_CLIENT_VERSION).unwrap();
    mem.write_u32(attribs_es2.add(4), 2).unwrap();
    mem.write_u32(attribs_es2.add(8), EGL_NONE).unwrap();
    cpu.set_reg(Reg::R0, 1);
    cpu.set_reg(Reg::R1, 1);
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, attribs_es2.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglCreateContext);
    let ctx_a = cpu.reg(Reg::R0);

    let attribs_es3 = GuestAddr::new(0x7002_0540);
    mem.write_u32(attribs_es3, EGL_CONTEXT_CLIENT_VERSION).unwrap();
    mem.write_u32(attribs_es3.add(4), 3).unwrap();
    mem.write_u32(attribs_es3.add(8), EGL_NONE).unwrap();
    cpu.set_reg(Reg::R2, 0);
    cpu.set_reg(Reg::R3, attribs_es3.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglCreateContext);
    let ctx_b = cpu.reg(Reg::R0);

    // eglQueryContext reports each context's client version accurately
    let ver_out = GuestAddr::new(0x7002_0560);
    cpu.set_reg(Reg::R1, ctx_a);
    cpu.set_reg(Reg::R2, EGL_CONTEXT_CLIENT_VERSION);
    cpu.set_reg(Reg::R3, ver_out.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglQueryContext);
    assert_eq!(mem.read_u32(ver_out).unwrap(), 2);
    cpu.set_reg(Reg::R1, ctx_b);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglQueryContext);
    assert_eq!(mem.read_u32(ver_out).unwrap(), 3);

    // Both share groups map buffer ID 42 independently without colliding
    let target = 0x8892u32;
    let src_a = GuestAddr::new(0x7002_0600);
    let src_b = GuestAddr::new(0x7002_0620);
    mem.write_bytes(src_a, &[1, 2, 3, 4]).unwrap();
    mem.write_bytes(src_b, &[9, 8, 7, 6]).unwrap();

    // Context A: bind 42, upload, map RW
    cpu.set_reg(Reg::R0, 1); cpu.set_reg(Reg::R1, 0); cpu.set_reg(Reg::R2, 0); cpu.set_reg(Reg::R3, ctx_a);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglMakeCurrent);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 42);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 4); cpu.set_reg(Reg::R2, src_a.as_u32()); cpu.set_reg(Reg::R3, 0x88E4);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBufferData);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 0x88BA);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlMapBufferOES);
    let map_a = cpu.reg(Reg::R0);
    assert_ne!(map_a, 0);
    mem.write_u8(GuestAddr::new(map_a), 0xAA).unwrap();

    // Context B: bind 42, upload, map RW, mutate, unmap
    cpu.set_reg(Reg::R0, 1); cpu.set_reg(Reg::R1, 0); cpu.set_reg(Reg::R2, 0); cpu.set_reg(Reg::R3, ctx_b);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglMakeCurrent);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 42);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBindBuffer);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 4); cpu.set_reg(Reg::R2, src_b.as_u32()); cpu.set_reg(Reg::R3, 0x88E4);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlBufferData);
    cpu.set_reg(Reg::R0, target); cpu.set_reg(Reg::R1, 0x88BA);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlMapBufferOES);
    let map_b = cpu.reg(Reg::R0);
    assert_ne!(map_b, 0);
    assert_ne!(map_a, map_b);
    mem.write_u8(GuestAddr::new(map_b), 0xBB).unwrap();
    cpu.set_reg(Reg::R0, target);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnmapBufferOES);

    // Delete buffer 42 in Context B only -> Context A's mapping and data remain intact
    let del_id = GuestAddr::new(0x7002_0640);
    mem.write_u32(del_id, 42).unwrap();
    cpu.set_reg(Reg::R0, 1); cpu.set_reg(Reg::R1, del_id.as_u32());
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlDeleteBuffers);

    cpu.set_reg(Reg::R0, 1); cpu.set_reg(Reg::R1, 0); cpu.set_reg(Reg::R2, 0); cpu.set_reg(Reg::R3, ctx_a);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::EglMakeCurrent);
    cpu.set_reg(Reg::R0, target);
    svc(&mut gles, &mut cpu, &mut mem, GlesFuncId::GlUnmapBufferOES);
    let gid_a = gles.egl_contexts[&ctx_a].share_group_id;
    assert_eq!(gles.share_groups[&gid_a].buffers[&42].data.as_deref().unwrap(), &[0xAA, 2, 3, 4]);
}
