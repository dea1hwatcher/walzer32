use walzer32_bridge::jni::{MethodDescriptor, TextBitmap, TextBitmapBinding};
use walzer32_bridge::{jni_idx, JniBridge, JNI_SVC_MAGIC};
use walzer32_core::{CpuState, FlatMemory, GuestAddr, Memory, Reg};

#[test]
fn text_bitmap_roundtrip_preserves_guest_stack_and_releases_pixels() {
    let base = GuestAddr::new(0x7000_0000);
    let mut mem = FlatMemory::new(base, 0x20_000);
    let mut jni = JniBridge::new(base);
    jni.install(&mut mem).unwrap();
    let mut cpu = CpuState::new();
    let class = jni.intern_class("app/Bitmap".into());
    let text = jni.intern_string("12".into());
    let font = jni.intern_string("font.ttf".into());
    jni.methods.insert(
        42,
        MethodDescriptor {
            class_handle: class,
            name: "createTextBitmap".into(),
            signature: "(Ljava/lang/String;Ljava/lang/String;IIII)V".into(),
            is_static: true,
        },
    );
    jni.text_bitmap = Some(TextBitmapBinding {
        class: "app/Bitmap",
        callback: GuestAddr::new(0x1235),
        render: Box::new(|text, font, args| {
            assert_eq!((text, font), ("12", "font.ttf"));
            assert_eq!(args, [32, 51, 0, 0]);
            Some(TextBitmap {
                width: 2,
                height: 1,
                pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
            })
        }),
    });
    let sp = base.add(0x10000);
    for (i, value) in [font, 32, 51, 0, 0].into_iter().enumerate() {
        mem.write_u32(sp.add(i as u32 * 4), value).unwrap();
    }
    cpu.set_sp(sp.as_u32());
    cpu.set_lr(0x2469);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, 42);
    cpu.set_reg(Reg::R3, text);
    jni.handle_svc(
        JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD,
        &mut cpu,
        &mut mem,
    )
    .unwrap();
    assert_eq!(cpu.pc(), GuestAddr::new(0x1234));
    assert!(cpu.is_thumb());
    assert_eq!(cpu.reg(Reg::R0), jni.env_ptr.as_u32());
    assert_eq!((cpu.reg(Reg::R2), cpu.reg(Reg::R3)), (2, 1));
    let resume = GuestAddr::new(cpu.lr());
    let frame = cpu.sp();
    assert_eq!(frame + 8, sp.as_u32());
    let handle = mem.read_u32(GuestAddr::new(frame)).unwrap();
    let out = base.add(0x8000);
    cpu.set_sp(frame - 8);
    mem.write_u32(GuestAddr::new(cpu.sp()), out.as_u32())
        .unwrap();
    cpu.set_reg(Reg::R1, handle);
    cpu.set_reg(Reg::R2, 4);
    cpu.set_reg(Reg::R3, 4);
    jni.handle_svc(
        JNI_SVC_MAGIC | jni_idx::GET_BYTE_ARRAY_REGION,
        &mut cpu,
        &mut mem,
    )
    .unwrap();
    assert_eq!(mem.read_u32(out).unwrap(), 0x08070605);
    cpu.set_sp(frame);
    let svc = mem.read_u32(resume).unwrap() & 0x00ff_ffff;
    jni.handle_svc(svc, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.sp(), sp.as_u32());
    assert_eq!(mem.read_u32(sp).unwrap(), font);
    assert_eq!(cpu.lr(), 0x2469);
    cpu.set_reg(Reg::R1, handle);
    jni.handle_svc(
        JNI_SVC_MAGIC | jni_idx::GET_ARRAY_LENGTH,
        &mut cpu,
        &mut mem,
    )
    .unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);
}
