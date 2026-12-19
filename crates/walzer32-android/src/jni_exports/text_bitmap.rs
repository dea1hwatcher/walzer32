//! Synchronous text rendering on the Java thread that entered the guest.
use super::{jni_get_byte_array, JClass, JNIEnv, JObject, JString};
use crate::session::Walzer32Session;
use std::cell::Cell;
use std::ffi::{c_char, c_void};
use std::ptr::null_mut;
use walzer32_bridge::jni::{TextBitmap, TextBitmapBinding};

const CLASS: &str = "com/noodlecake/lib/font/NoodleBitmap";

thread_local! {
    // Java calls nativeInitBitmapDC before createTextBitmap returns. Never take
    // the session mutex in that nested callback.
    static CAPTURING: Cell<bool> = const { Cell::new(false) };
    static IMAGE: Cell<Option<TextBitmap>> = const { Cell::new(None) };
}

pub(super) fn install(session: &mut Walzer32Session) {
    let vm = session.host_java_vm;
    let Some(method) = session
        .jni_registry
        .find_by_class_and_method(CLASS, "nativeInitBitmapDC")
    else {
        return;
    };
    if vm == 0 || method.fn_ptr.as_u32() == 0 {
        return;
    }
    let binding = TextBitmapBinding {
        class: CLASS,
        callback: method.fn_ptr,
        render: Box::new(move |text, font, args| {
            // JavaVM is process-wide. JNIEnv belongs to the calling thread.
            unsafe { render(vm as *mut c_void, text, font, args) }
        }),
    };
    if let Some(rt) = &session.active_mt_runtime {
        rt.jni.lock().unwrap().text_bitmap = Some(binding);
    } else {
        session.jni.text_bitmap = Some(binding);
    }
}

pub(super) unsafe fn capture(env: JNIEnv, width: i32, height: i32, pixels: JObject) -> bool {
    if !CAPTURING.get() {
        return false;
    }
    if width > 0 && height > 0 {
        if let Some(pixels) = unsafe { jni_get_byte_array(env, pixels) } {
            IMAGE.set(Some(TextBitmap {
                width: width as u32,
                height: height as u32,
                pixels,
            }));
        }
    }
    true
}

#[repr(C)]
union JValue {
    object: JObject,
    int: i32,
}

unsafe fn render(vm: *mut c_void, text: &str, font: &str, args: [i32; 4]) -> Option<TextBitmap> {
    let vm_table = unsafe { *(vm as *const *const usize) };
    let get_env: unsafe extern "C" fn(*mut c_void, *mut JNIEnv, i32) -> i32 =
        unsafe { std::mem::transmute(*vm_table.add(6)) };
    let mut env = null_mut();
    if unsafe { get_env(vm, &mut env, 0x0001_0006) } != 0 || env.is_null() || CAPTURING.get() {
        return None;
    }
    let table = unsafe { *(env as *const *const usize) };
    let push: unsafe extern "C" fn(JNIEnv, i32) -> i32 =
        unsafe { std::mem::transmute(*table.add(19)) };
    let pop: unsafe extern "C" fn(JNIEnv, JObject) -> JObject =
        unsafe { std::mem::transmute(*table.add(20)) };
    let check: unsafe extern "C" fn(JNIEnv) -> u8 = unsafe { std::mem::transmute(*table.add(228)) };
    let clear: unsafe extern "C" fn(JNIEnv) = unsafe { std::mem::transmute(*table.add(17)) };
    let find: unsafe extern "C" fn(JNIEnv, *const c_char) -> JClass =
        unsafe { std::mem::transmute(*table.add(6)) };
    let lookup: unsafe extern "C" fn(JNIEnv, JClass, *const c_char, *const c_char) -> JObject =
        unsafe { std::mem::transmute(*table.add(113)) };
    let new_string: unsafe extern "C" fn(JNIEnv, *const u16, i32) -> JString =
        unsafe { std::mem::transmute(*table.add(163)) };
    let call: unsafe extern "C" fn(JNIEnv, JClass, JObject, *const JValue) =
        unsafe { std::mem::transmute(*table.add(143)) }; // CallStaticVoidMethodA
    if unsafe { check(env) } != 0 {
        return None;
    }
    if unsafe { push(env, 4) } != 0 {
        unsafe { clear(env) };
        return None;
    }
    let string = |s: &str| {
        let utf16: Vec<_> = s.encode_utf16().collect();
        let value = unsafe { new_string(env, utf16.as_ptr(), utf16.len() as i32) };
        (!value.is_null()).then_some(value)
    };
    let result = (|| {
        let class = unsafe { find(env, c"com/noodlecake/lib/font/NoodleBitmap".as_ptr()) };
        if class.is_null() {
            return None;
        }
        let method = unsafe {
            lookup(
                env,
                class,
                c"createTextBitmap".as_ptr(),
                c"(Ljava/lang/String;Ljava/lang/String;IIII)V".as_ptr(),
            )
        };
        if method.is_null() {
            return None;
        }
        let values = [
            JValue {
                object: string(text)?,
            },
            JValue {
                object: string(font)?,
            },
            JValue { int: args[0] },
            JValue { int: args[1] },
            JValue { int: args[2] },
            JValue { int: args[3] },
        ];
        CAPTURING.set(true);
        unsafe { call(env, class, method, values.as_ptr()) };
        CAPTURING.set(false);
        IMAGE.take()
    })();
    let failed = unsafe { check(env) } != 0;
    if failed {
        unsafe { clear(env) };
        log_e!("Walzer32: Java text rendering failed");
    }
    unsafe { pop(env, null_mut()) };
    if failed {
        None
    } else {
        result
    }
}
