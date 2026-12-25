#[path = "jni_mock/mod.rs"]
mod jni_mock;

use jni_mock::MockJniEnv;
use std::ptr::null_mut;
use walzer32_android::{
    Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesCancel as cancel,
    Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesMove as move_pointers, get_or_init_session,
    parse_jni_export, reset_session,
};
use walzer32_bridge::{JNI_SVC_MAGIC, jni_idx};
use walzer32_core::{GuestAddr, Memory};

#[test]
fn cocos_move_and_cancel_read_arrays_in_arm32_and_reuse_storage() {
    let host = MockJniEnv::new();
    let env = host.env_ptr();
    let ids = host.new_int_array(&[3, 9]);
    let xs = host.new_float_array(&[17.25, 300.75]);
    let ys = host.new_float_array(&[-0.5, 751.125]);
    let timestamp = 0x1234_5678_fedc_ba98i64;
    let entry = GuestAddr::new(0x7110_0000);
    let output = GuestAddr::new(0x7110_1000);
    let svc = |idx| 0xef00_0000 | JNI_SVC_MAGIC | idx;
    // The guest reads the timestamp and uses the same three JNI functions
    // as Cocos2d. The second X coordinate exercises a non-zero region start.
    let code = [
        0xe59f_4000,
        0xea00_0000,
        output.as_u32(), // ldr r4, literal; skip it
        0xe584_0000,     // str r0,[r4] (JNIEnv)
        0xe59d_5008,
        0xe584_5004, // timestamp low
        0xe59d_500c,
        0xe584_5008, // timestamp high
        0xe1a0_5002,
        0xe1a0_6003,
        0xe59d_8000, // save ids, xs, ys
        0xe1a0_1005,
        svc(jni_idx::GET_ARRAY_LENGTH),
        0xe584_000c,
        0xe3a0_2000,
        0xe3a0_3002, // start=0, len=2
        0xe284_9010,
        0xe58d_9000,
        svc(jni_idx::GET_INT_ARRAY_REGION),
        0xe1a0_1008,
        0xe284_9018,
        0xe58d_9000,
        svc(jni_idx::GET_FLOAT_ARRAY_REGION),
        0xe3a0_2001,
        0xe3a0_3001, // start=1, len=1
        0xe1a0_1006,
        0xe284_9020,
        0xe58d_9000,
        svc(jni_idx::GET_FLOAT_ARRAY_REGION),
        0xe12f_ff1e, // bx lr
    ];
    let (heap, first_handle, guest_env) = {
        let mut guard = get_or_init_session().unwrap();
        let session = guard.as_mut().unwrap();
        for (i, word) in code.into_iter().enumerate() {
            session
                .engine
                .mem
                .write_u32(entry.add(i as u32 * 4), word)
                .unwrap();
        }
        for name in ["Move", "Cancel"] {
            let symbol = format!("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouches{name}");
            let info = parse_jni_export(&symbol, entry).unwrap();
            session.jni_registry.methods_by_symbol.insert(symbol, info);
        }
        (
            session.jni.string_heap_cur,
            session.jni.next_handle,
            session.jni.env_ptr,
        )
    };
    unsafe {
        move_pointers(
            env,
            null_mut(),
            ids,
            xs,
            host.new_float_array(&[0.0]),
            timestamp,
        );
        cancel(env, null_mut(), null_mut(), xs, ys, timestamp);
    }
    for (action, callback) in [
        (2, move_pointers as unsafe extern "C" fn(_, _, _, _, _, _)),
        (3, cancel),
    ] {
        unsafe { callback(env, null_mut(), ids, xs, ys, timestamp) };
        let mut guard = get_or_init_session().unwrap();
        let session = guard.as_mut().unwrap();
        let expected = [
            guest_env.as_u32(),
            0xfedc_ba98,
            0x1234_5678,
            2,
            3,
            9,
            (-0.5f32).to_bits(),
            751.125f32.to_bits(),
            300.75f32.to_bits(),
        ];
        for (i, word) in expected.into_iter().enumerate() {
            let at = output.add(i as u32 * 4);
            assert_eq!(session.engine.mem.read_u32(at).unwrap(), word, "word {i}");
            session.engine.mem.write_u32(at, 0).unwrap();
        }
        for (id, x, y) in [(3, 17.25, -0.5), (9, 300.75, 751.125)] {
            let ev = session.surface.pop_touch_event().unwrap();
            assert_eq!((ev.action, ev.pointer_id, ev.x, ev.y), (action, id, x, y));
        }
        assert!(session.surface.pop_touch_event().is_none());
        assert!(session.jni.arrays.is_empty());
        assert_eq!(session.jni.next_handle, first_handle + 3);
        assert_eq!(session.jni.string_heap_cur, heap.add(384));
    }
    reset_session();
}
