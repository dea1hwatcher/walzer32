use std::ffi::c_void;
#[cfg(target_os = "android")]
mod background_music;
#[cfg(target_os = "android")]
mod frame_pacing;
#[cfg(all(target_os = "android", feature = "systemless"))]
mod text_bitmap;
use walzer32_bridge::{KeyEvent, TouchEvent};
use walzer32_core::{GuestAddr, Memory};
use crate::session::{
    fast_channels, finish_session_guard_with_host_registrations, get_or_init_session,
    reset_session, try_get_or_init_session,
};

unsafe fn jni_get_utf8_string(env: JNIEnv, s: JString) -> Option<String> {
    if env.is_null() || s.is_null() {
        return None;
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return None;
    }
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*vtable.add(17)) };
    let get_utf: unsafe extern "C" fn(JNIEnv, JString, *mut u8) -> *const std::ffi::c_char =
        unsafe { std::mem::transmute(*vtable.add(169)) };
    let release_utf: unsafe extern "C" fn(JNIEnv, JString, *const std::ffi::c_char) =
        unsafe { std::mem::transmute(*vtable.add(170)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(228)) };

    let ptr = unsafe { get_utf(env, s, std::ptr::null_mut()) };
    if unsafe { exception_check(env) } != 0 || ptr.is_null() {
        unsafe { exception_clear(env) };
        return None;
    }
    let out = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { release_utf(env, s, ptr) };
    Some(out)
}

unsafe fn jni_new_utf8_string(env: JNIEnv, text: &str) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return std::ptr::null_mut();
    }
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*vtable.add(17)) };
    let new_utf: unsafe extern "C" fn(JNIEnv, *const std::ffi::c_char) -> JString =
        unsafe { std::mem::transmute(*vtable.add(167)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(228)) };

    let cstr = match std::ffi::CString::new(text) {
        Ok(c) => c,
        Err(_) => {
            let clean = text.replace('\0', "");
            std::ffi::CString::new(clean).unwrap_or_default()
        }
    };
    let res = unsafe { new_utf(env, cstr.as_ptr()) };
    if unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
        return std::ptr::null_mut();
    }
    res
}

unsafe fn jni_get_byte_array(env: JNIEnv, arr: JByteArray) -> Option<Vec<u8>> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return None;
    }
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*vtable.add(17)) };
    let get_len: unsafe extern "C" fn(JNIEnv, JObject) -> JInt =
        unsafe { std::mem::transmute(*vtable.add(171)) };
    let get_region: unsafe extern "C" fn(JNIEnv, JByteArray, JInt, JInt, *mut u8) =
        unsafe { std::mem::transmute(*vtable.add(200)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(228)) };

    let len = unsafe { get_len(env, arr) };
    if unsafe { exception_check(env) } != 0 || len < 0 {
        unsafe { exception_clear(env) };
        return None;
    }
    if len == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; len as usize];
    unsafe { get_region(env, arr, 0, len, buf.as_mut_ptr()) };
    if unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
        return None;
    }
    Some(buf)
}

unsafe fn jni_write_short_array(env: JNIEnv, arr: JShortArray, samples: &[i16]) -> bool {
    if env.is_null() || arr.is_null() {
        return false;
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return false;
    }
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*vtable.add(17)) };
    let get_len: unsafe extern "C" fn(JNIEnv, JObject) -> JInt =
        unsafe { std::mem::transmute(*vtable.add(171)) };
    let set_region: unsafe extern "C" fn(JNIEnv, JShortArray, JInt, JInt, *const i16) =
        unsafe { std::mem::transmute(*vtable.add(210)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(228)) };

    let arr_len = unsafe { get_len(env, arr) };
    if unsafe { exception_check(env) } != 0 || arr_len <= 0 {
        unsafe { exception_clear(env) };
        return false;
    }
    let count = samples.len().min(arr_len as usize);
    if count > 0 {
        unsafe { set_region(env, arr, 0, count as JInt, samples.as_ptr()) };
        if unsafe { exception_check(env) } != 0 {
            unsafe { exception_clear(env) };
            return false;
        }
    }
    true
}

#[cfg(target_os = "android")]
unsafe fn acquire_class_loader_global_ref(env: JNIEnv, obj_or_cls: JObject) -> usize {
    if env.is_null() || obj_or_cls.is_null() {
        return 0;
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return 0;
    }
    let find_class: unsafe extern "C" fn(JNIEnv, *const std::ffi::c_char) -> JClass =
        unsafe { std::mem::transmute(*vtable.add(6)) };
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*vtable.add(17)) };
    let new_global_ref: unsafe extern "C" fn(JNIEnv, JObject) -> JObject =
        unsafe { std::mem::transmute(*vtable.add(21)) };
    let delete_local_ref: unsafe extern "C" fn(JNIEnv, JObject) =
        unsafe { std::mem::transmute(*vtable.add(23)) };
    let get_object_class: unsafe extern "C" fn(JNIEnv, JObject) -> JClass =
        unsafe { std::mem::transmute(*vtable.add(31)) };
    let is_instance_of: unsafe extern "C" fn(JNIEnv, JObject, JClass) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(32)) };
    let get_method_id: unsafe extern "C" fn(
        JNIEnv,
        JClass,
        *const std::ffi::c_char,
        *const std::ffi::c_char,
    ) -> *mut c_void = unsafe { std::mem::transmute(*vtable.add(33)) };
    let call_object_method: unsafe extern "C" fn(JNIEnv, JObject, *mut c_void) -> JObject =
        unsafe { std::mem::transmute(*vtable.add(34)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*vtable.add(228)) };

    let class_cls = unsafe { find_class(env, b"java/lang/Class\0".as_ptr() as _) };
    if class_cls.is_null() || unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
        return 0;
    }
    let mut owned_cls: JClass = std::ptr::null_mut();
    let target_class_obj = if unsafe { is_instance_of(env, obj_or_cls, class_cls) } != 0 {
        obj_or_cls
    } else {
        owned_cls = unsafe { get_object_class(env, obj_or_cls) };
        owned_cls
    };
    if unsafe { exception_check(env) } != 0 || target_class_obj.is_null() {
        unsafe {
            exception_clear(env);
            if !owned_cls.is_null() {
                delete_local_ref(env, owned_cls);
            }
            delete_local_ref(env, class_cls);
        }
        return 0;
    }
    let get_cl_mid = unsafe {
        get_method_id(
            env,
            class_cls,
            b"getClassLoader\0".as_ptr() as _,
            b"()Ljava/lang/ClassLoader;\0".as_ptr() as _,
        )
    };
    let mut global_cl = 0usize;
    if !get_cl_mid.is_null() && unsafe { exception_check(env) } == 0 {
        let cl = unsafe { call_object_method(env, target_class_obj, get_cl_mid) };
        if !cl.is_null() && unsafe { exception_check(env) } == 0 {
            global_cl = unsafe { new_global_ref(env, cl) } as usize;
            unsafe { delete_local_ref(env, cl) };
        }
    }
    if unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
    }
    if !owned_cls.is_null() {
        unsafe { delete_local_ref(env, owned_cls) };
    }
    unsafe { delete_local_ref(env, class_cls) };
    global_cl
}

#[cfg(target_os = "android")]
unsafe fn delete_global_ref_on_env(env: JNIEnv, global_ref: usize) {
    if env.is_null() || global_ref == 0 {
        return;
    }
    let vtable = unsafe { *(env as *const *const usize) };
    if vtable.is_null() {
        return;
    }
    let delete_global_ref: unsafe extern "C" fn(JNIEnv, JObject) =
        unsafe { std::mem::transmute(*vtable.add(22)) };
    unsafe { delete_global_ref(env, global_ref as JObject) };
}

fn query_native_window_dimensions(
    gles: &mut walzer32_bridge::GlesBridge,
    window_ptr: usize,
) -> (u32, u32) {
    #[cfg(target_os = "android")]
    {
        if window_ptr == 0 {
            return (0, 0);
        }
        let mut w = 0u32;
        let mut h = 0u32;
        if let Some(fp) = gles.resolve_host_symbol("ANativeWindow_getWidth") {
            let get_w: unsafe extern "C" fn(*mut c_void) -> i32 =
                unsafe { std::mem::transmute(fp) };
            let val = unsafe { get_w(window_ptr as *mut c_void) };
            if val > 0 {
                w = val as u32;
            }
        }
        if let Some(fp) = gles.resolve_host_symbol("ANativeWindow_getHeight") {
            let get_h: unsafe extern "C" fn(*mut c_void) -> i32 =
                unsafe { std::mem::transmute(fp) };
            let val = unsafe { get_h(window_ptr as *mut c_void) };
            if val > 0 {
                h = val as u32;
            }
        }
        (w, h)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (gles, window_ptr);
        (0, 0)
    }
}

// Standard JNI 64-bit primitive types matching Android NDK
pub type JNIEnv = *mut c_void;
pub type JClass = *mut c_void;
pub type JString = *mut c_void;
pub type JObject = *mut c_void;
pub type JByteArray = *mut c_void;
pub type JShortArray = *mut c_void;
pub type JInt = i32;
pub type JLong = i64;
pub type JFloat = f32;

/// JNI Return codes
pub const JNI_OK: JInt = 0;
pub const JNI_ERR_GENERIC: JInt = -1;
pub const JNI_ERR_NOT_FOUND: JInt = -2;
pub const JNI_ERR_LOAD_FAIL: JInt = -3;

/// Standard JNI lifecycle entrypoint
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JNI_OnLoad(vm: *mut c_void, _reserved: *mut c_void) -> JInt {
    log_i!("Walzer32: JNI_OnLoad called by ART");
    #[allow(unused_mut)]
    let mut host_env_out = 0usize;
    #[cfg(target_os = "android")]
    if !vm.is_null() {
        let vm_table = unsafe { *(vm as *const *const usize) };
        if !vm_table.is_null() {
            let get_env: unsafe extern "C" fn(*mut c_void, *mut *mut c_void, JInt) -> JInt =
                unsafe { std::mem::transmute(*vm_table.add(6)) };
            let mut env_out: *mut c_void = std::ptr::null_mut();
            if unsafe { get_env(vm, &mut env_out, 0x0001_0006) } == 0 && !env_out.is_null() {
                host_env_out = env_out as usize;
            }
        }
    }
    let mut guard = match get_or_init_session() {
        Ok(guard) => guard,
        Err(e) => {
            log_e!("Walzer32: JNI session failed: {e}");
            return -1;
        }
    };
    if let Some(session) = guard.as_mut() {
        session.host_java_vm = vm as usize;
        if host_env_out != 0 {
            session.host_jni_env = host_env_out;
        }
        let loaded = session.ensure_bundled_apk_loaded();
        #[cfg(all(target_os = "android", feature = "systemless"))]
        if !matches!(loaded, Ok(n) if n > 0) {
            log_e!("Walzer32 module: initialization failed: {:?}", loaded);
            guard.take();
            return -1;
        }
        #[cfg(all(target_os = "android", feature = "systemless"))]
        text_bitmap::install(session);
        #[cfg(target_os = "android")]
        background_music::install(session);
        #[cfg(not(all(target_os = "android", feature = "systemless")))]
        if let Err(e) = loaded {
            log_e!("Walzer32: guest load failed: {e}");
        }
    }
    finish_session_guard_with_host_registrations(guard);
    0x0001_0006 // JNI_VERSION_1_6
}

/// Entrypoint invoked by synthesized ARM64 proxy `.so` `JNI_OnLoad` stubs (`DT_NEEDED: libwalzer32.so`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn walzer32_proxy_jni_onload(vm: *mut c_void, reserved: *mut c_void) -> JInt {
    unsafe { JNI_OnLoad(vm, reserved) }
}

/// Automatic ELF .init_array constructor called by Bionic when libwalzer32.so is loaded as DT_NEEDED
#[cfg(all(target_os = "android", not(feature = "systemless")))]
#[used]
#[unsafe(link_section = ".init_array")]
static WALZER32_INIT_ARRAY: unsafe extern "C" fn() = {
    unsafe extern "C" fn init() {
        log_i!("Walzer32: .init_array constructor invoked by Bionic Linker");
        if let Ok(mut guard) = get_or_init_session() {
            if let Some(session) = guard.as_mut() {
                let _ = session.ensure_bundled_apk_loaded();
            }
            finish_session_guard_with_host_registrations(guard);
        }
    }
    init
};

/// JNI Export: Initialize Walzer32 DBT Engine from Android Application
///
/// Java Signature:
///   public static native int nativeInit(String apkPath);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeInit(
    env: JNIEnv,
    _clazz: JClass,
    apk_path: JString,
) -> JInt {
    log_i!("Walzer32: Walzer32Engine.nativeInit called");
    let apk_path_str = unsafe { jni_get_utf8_string(env, apk_path) };
    #[cfg(target_os = "android")]
    let mut candidate_loader = unsafe { acquire_class_loader_global_ref(env, _clazz) };
    #[cfg(not(target_os = "android"))]
    let candidate_loader = 0usize;

    match get_or_init_session() {
        Ok(mut guard) => {
            if let Some(session) = guard.as_mut() {
                if !env.is_null() {
                    session.host_jni_env = env as usize;
                }
                if candidate_loader != 0 && session.host_class_loader == 0 {
                    session.host_class_loader = candidate_loader;
                    #[cfg(target_os = "android")]
                    {
                        candidate_loader = 0;
                    }
                }
                if let Some(ref p) = apk_path_str {
                    if !p.is_empty() && session.jni.apk_path.is_empty() {
                        session.jni.apk_path = p.clone();
                    }
                }
                let _ = session.ensure_bundled_apk_loaded();
            }
            finish_session_guard_with_host_registrations(guard);
            #[cfg(target_os = "android")]
            if candidate_loader != 0 {
                unsafe { delete_global_ref_on_env(env, candidate_loader) };
            }
            let _ = candidate_loader;
            JNI_OK
        }
        Err(e) => {
            #[cfg(target_os = "android")]
            if candidate_loader != 0 {
                unsafe { delete_global_ref_on_env(env, candidate_loader) };
            }
            let _ = candidate_loader;
            log_e!("Walzer32: get_or_init_session failed: {:?}", e);
            JNI_ERR_GENERIC
        }
    }
}

/// JNI Export: Load a 32-bit ELF shared library by raw bytes or name
///
/// Java Signature:
///   public static native int nativeLoadLibraryBytes(String name, byte[] elfBytes);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeLoadLibraryBytes(
    env: JNIEnv,
    _clazz: JClass,
    name: JString,
    elf_bytes: JByteArray,
) -> JInt {
    let Some(lib_name) = (unsafe { jni_get_utf8_string(env, name) }) else {
        return JNI_ERR_GENERIC;
    };
    let Some(elf_vec) = (unsafe { jni_get_byte_array(env, elf_bytes) }) else {
        return JNI_ERR_GENERIC;
    };
    if lib_name.is_empty() || elf_vec.is_empty() {
        return JNI_ERR_GENERIC;
    }

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    let res = match guard.as_mut() {
        Some(session) => match session.load_library_bytes(&lib_name, &elf_vec) {
            Ok(_) => JNI_OK,
            Err(_) => JNI_ERR_LOAD_FAIL,
        },
        None => JNI_ERR_GENERIC,
    };
    finish_session_guard_with_host_registrations(guard);
    res
}

/// JNI Export: Call a 32-bit native guest function by virtual address
///
/// Java Signature:
///   public static native int nativeCallMethod(long fnAddr, int arg0, int arg1, int arg2, int arg3);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeCallMethod(
    _env: JNIEnv,
    _clazz: JClass,
    fn_addr: JLong,
    arg0: JInt,
    arg1: JInt,
    arg2: JInt,
    arg3: JInt,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    let res = match guard.as_mut() {
        Some(session) => {
            let args = [arg0 as u32, arg1 as u32, arg2 as u32, arg3 as u32];
            match session.call_native(GuestAddr::new(fn_addr as u32), &args) {
                Ok(ret) => ret as JInt,
                Err(_) => JNI_ERR_GENERIC,
            }
        }
        None => JNI_ERR_GENERIC,
    };
    finish_session_guard_with_host_registrations(guard);
    res
}

/// JNI Export: Query loaded library count and registered natives
///
/// Java Signature:
///   public static native int nativeGetStatus();
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetStatus(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    let guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    match guard.as_ref() {
        Some(s) => s.loaded_libraries.len() as JInt,
        None => 0,
    }
}

/// JNI Export: Reset and clean up session
///
/// Java Signature:
///   public static native void nativeReset();
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeReset(
    _env: JNIEnv,
    _clazz: JClass,
) {
    reset_objc_selector_caches();
    reset_session();
}

/// JNI Export: SurfaceView created - establishes native window and assigns 32-bit guest handle
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSurfaceCreated(
    env: JNIEnv,
    _clazz: JClass,
    surface: JObject,
    width: JInt,
    height: JInt,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        #[cfg(target_os = "android")]
        let (window_ptr, owns_window) = if !env.is_null() && !surface.is_null() {
            if let Some(fp) = session.gles.resolve_host_symbol("ANativeWindow_fromSurface") {
                let from_surface: unsafe extern "C" fn(JNIEnv, JObject) -> *mut c_void =
                    unsafe { std::mem::transmute(fp) };
                let win = unsafe { from_surface(env, surface) };
                if !win.is_null() {
                    (win as usize, true)
                } else {
                    (surface as usize, false)
                }
            } else {
                (surface as usize, false)
            }
        } else {
            (surface as usize, false)
        };
        #[cfg(not(target_os = "android"))]
        let (window_ptr, owns_window) = {
            let _ = env;
            (surface as usize, false)
        };

        let mut final_w = width.max(0) as u32;
        let mut final_h = height.max(0) as u32;
        if owns_window && window_ptr != 0 && (final_w == 0 || final_h == 0) {
            let (dw, dh) = query_native_window_dimensions(&mut session.gles, window_ptr);
            if dw > 0 {
                final_w = dw;
            }
            if dh > 0 {
                final_h = dh;
            }
        }

        session.on_surface_created(window_ptr, final_w, final_h);
        session.owns_host_window = owns_window;
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: SurfaceView changed - updates viewport dimensions
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSurfaceChanged(
    _env: JNIEnv,
    _clazz: JClass,
    width: JInt,
    height: JInt,
) -> JInt {
    match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.on_surface_changed(width as u32, height as u32);
                JNI_OK
            } else {
                JNI_ERR_GENERIC
            }
        }
        Some(Err(_)) => JNI_ERR_GENERIC,
        None => {
            fast_channels().set_pending_resize(width as u32, height as u32);
            JNI_OK
        }
    }
}

/// JNI Export: SurfaceView destroyed
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSurfaceDestroyed(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        session.on_surface_destroyed();
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Triggers frame render in guest DBT
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeDrawFrame(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        match session.on_draw_frame() {
            Ok(()) => JNI_OK,
            Err(_) => JNI_ERR_GENERIC,
        }
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Forwards touch event to guest touch queue
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeTouchEvent(
    _env: JNIEnv,
    _clazz: JClass,
    action: JInt,
    x: JFloat,
    y: JFloat,
    pointer_id: JInt,
) -> JInt {
    match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.on_touch_event(action as u32, x, y, pointer_id as u32);
                JNI_OK
            } else {
                JNI_ERR_GENERIC
            }
        }
        Some(Err(_)) => JNI_ERR_GENERIC,
        None => {
            fast_channels().push_touch(TouchEvent {
                action: action as u32,
                x,
                y,
                pointer_id: pointer_id as u32,
            });
            JNI_OK
        }
    }
}

/// JNI Export: Forwards key event to guest key queue
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeKeyEvent(
    _env: JNIEnv,
    _clazz: JClass,
    action: JInt,
    key_code: JInt,
) -> JInt {
    match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.on_key_event(action as u32, key_code as u32);
                JNI_OK
            } else {
                JNI_ERR_GENERIC
            }
        }
        Some(Err(_)) => JNI_ERR_GENERIC,
        None => {
            fast_channels().push_key(KeyEvent {
                action: action as u32,
                key_code: key_code as u32,
            });
            JNI_OK
        }
    }
}

/// JNI Export: Query ASCII Telemetry HUD overlay as Java String
///
/// Java Signature:
///   public static native String nativeGetTelemetryHud();
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryHud(
    env: JNIEnv,
    _clazz: JClass,
) -> JString {
    let text = match try_get_or_init_session() {
        Some(Ok(guard)) => match guard.as_ref() {
            Some(session) => session.get_telemetry_hud(),
            None => return std::ptr::null_mut(),
        },
        Some(Err(_)) => return std::ptr::null_mut(),
        None => fast_channels().telemetry_hud_snapshot(),
    };
    unsafe { jni_new_utf8_string(env, &text) }
}

/// JNI Export: Query JSON Telemetry metrics as Java String
///
/// Java Signature:
///   public static native String nativeGetTelemetryJson();
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryJson(
    env: JNIEnv,
    _clazz: JClass,
) -> JString {
    let text = match try_get_or_init_session() {
        Some(Ok(guard)) => match guard.as_ref() {
            Some(session) => session.get_telemetry_json(),
            None => return std::ptr::null_mut(),
        },
        Some(Err(_)) => return std::ptr::null_mut(),
        None => fast_channels().telemetry_json_snapshot(),
    };
    unsafe { jni_new_utf8_string(env, &text) }
}

/// JNI Export: Captures Android Tombstone crash report as Java String
///
/// Java Signature:
///   public static native String nativeGenerateTombstone();
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGenerateTombstone(
    env: JNIEnv,
    _clazz: JClass,
) -> JString {
    let text = {
        let guard = match get_or_init_session() {
            Ok(g) => g,
            Err(_) => return std::ptr::null_mut(),
        };
        let Some(session) = guard.as_ref() else {
            return std::ptr::null_mut();
        };
        let tombstone = session.generate_tombstone(
            walzer32_rt::tombstone::TombstoneSignal::Trap {
                message: "Native tombstone requested via JNI".into(),
            },
            Some("JNI Diagnostic Dump"),
        );
        tombstone.format_tombstone()
    };
    unsafe { jni_new_utf8_string(env, &text) }
}

/// JNI Export: Render Host Audio PCM Frames from Lock-Free Ring Buffer
///
/// Java Signature:
///   public static native int nativeRenderAudioPcm(short[] outBuf, int maxSamples);
/// Fills `out_buf` with 48 kHz stereo 16-bit PCM samples [L0, R0, L1, R1, ...]
/// Returns the number of frames rendered (frames = samples / 2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeRenderAudioPcm(
    env: JNIEnv,
    _clazz: JClass,
    out_buf: JShortArray,
    max_samples: JInt,
) -> JInt {
    if env.is_null() || out_buf.is_null() || max_samples <= 0 {
        return 0;
    }

    let mut pcm = vec![0i16; max_samples as usize];
    let frames = match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.read_audio_frames(&mut pcm) as JInt
            } else {
                return JNI_ERR_GENERIC;
            }
        }
        Some(Err(_)) => return JNI_ERR_GENERIC,
        None => fast_channels().read_audio_frames(&mut pcm) as JInt,
    };
    if frames >= 0 && !unsafe { jni_write_short_array(env, out_buf, &pcm) } {
        return JNI_ERR_GENERIC;
    }
    frames
}

/// JNI Export: Set Audio Volume Level in millibels (-9600 = mute, 0 = max)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSetAudioVolume(
    _env: JNIEnv,
    _clazz: JClass,
    millibels: JInt,
) -> JInt {
    match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.set_audio_volume(millibels);
                JNI_OK
            } else {
                JNI_ERR_GENERIC
            }
        }
        Some(Err(_)) => JNI_ERR_GENERIC,
        None => {
            fast_channels().set_volume_millibels(millibels);
            JNI_OK
        }
    }
}

/// JNI Export: Get Audio Buffer Underrun Count
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetAudioUnderruns(
    _env: JNIEnv,
    _clazz: JClass,
) -> JLong {
    match try_get_or_init_session() {
        Some(Ok(guard)) => guard
            .as_ref()
            .map(|s| s.get_audio_underruns() as JLong)
            .unwrap_or(0),
        Some(Err(_)) => 0,
        None => fast_channels().audio_underruns() as JLong,
    }
}

/// JNI Export: Get Audio Buffer Overrun Count
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetAudioOverruns(
    _env: JNIEnv,
    _clazz: JClass,
) -> JLong {
    match try_get_or_init_session() {
        Some(Ok(guard)) => guard
            .as_ref()
            .map(|s| s.get_audio_overruns() as JLong)
            .unwrap_or(0),
        Some(Err(_)) => 0,
        None => fast_channels().audio_overruns() as JLong,
    }
}

/// JNI Export: Get Current Audio Latency in milliseconds
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetAudioLatencyMs(
    _env: JNIEnv,
    _clazz: JClass,
) -> f32 {
    match try_get_or_init_session() {
        Some(Ok(guard)) => guard
            .as_ref()
            .map(|s| s.get_audio_latency_ms())
            .unwrap_or(0.0),
        Some(Err(_)) => 0.0,
        None => fast_channels().audio_latency_ms(),
    }
}

/// JNI Export: Set Target Audio Latency in milliseconds
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSetTargetAudioLatencyMs(
    _env: JNIEnv,
    _clazz: JClass,
    latency_ms: f32,
) -> JInt {
    match try_get_or_init_session() {
        Some(Ok(mut guard)) => {
            if let Some(session) = guard.as_mut() {
                session.set_target_audio_latency_ms(latency_ms);
                JNI_OK
            } else {
                JNI_ERR_GENERIC
            }
        }
        Some(Err(_)) => JNI_ERR_GENERIC,
        None => {
            fast_channels().set_target_latency_ms(latency_ms);
            JNI_OK
        }
    }
}

/// JNI Export: Get Audio Ring Buffer Watermark Ratio (0.0 .. 1.0)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeGetAudioWatermarkRatio(
    _env: JNIEnv,
    _clazz: JClass,
) -> f32 {
    match try_get_or_init_session() {
        Some(Ok(guard)) => guard
            .as_ref()
            .map(|s| s.get_audio_watermark_ratio())
            .unwrap_or(0.0),
        Some(Err(_)) => 0.0,
        None => fast_channels().audio_watermark_ratio(),
    }
}


/// JNI Export: Set AOT Cache Directory
///
/// Java Signature:
///   public static native int nativeSetAotCacheDir(String dirPath);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSetAotCacheDir(
    env: JNIEnv,
    _clazz: JClass,
    dir_path: JString,
) -> JInt {
    let Some(path_str) = (unsafe { jni_get_utf8_string(env, dir_path) }) else {
        return JNI_ERR_GENERIC;
    };
    if path_str.is_empty() {
        return JNI_ERR_GENERIC;
    }
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        session.set_aot_cache_dir(&path_str);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Precompile Library Ahead-Of-Time
///
/// Java Signature:
///   public static native int nativePrecompileLibrary(String name, int maxBlocks);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativePrecompileLibrary(
    env: JNIEnv,
    _clazz: JClass,
    name: JString,
    max_blocks: JInt,
) -> JInt {
    let Some(name_str) = (unsafe { jni_get_utf8_string(env, name) }) else {
        return JNI_ERR_GENERIC;
    };
    if name_str.is_empty() {
        return JNI_ERR_GENERIC;
    }
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        session.precompile_library(&name_str, (max_blocks.max(1)) as usize) as JInt
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Enable multi-core background asynchronous JIT compilation
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeEnableAsyncJit(
    _env: JNIEnv,
    _clazz: JClass,
    worker_threads: JInt,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        session.enable_async_jit(worker_threads.max(0) as usize);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Disable background asynchronous JIT compilation
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeDisableAsyncJit(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        session.disable_async_jit();
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Flush all pending background JIT compilations
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeFlushAsyncJit(
    _env: JNIEnv,
    _clazz: JClass,
    timeout_ms: JInt,
) -> JInt {
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };
    if let Some(session) = guard.as_mut() {
        let promoted = session.flush_async_jit(std::time::Duration::from_millis(timeout_ms.max(1) as u64));
        promoted as JInt
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Mount an OBB expansion pack into the guest VFS
///
/// Java Signature:
///   public static native int nativeMountObb(String packageName, int version, byte[] obbBytes);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeMountObb(
    env: JNIEnv,
    _clazz: JClass,
    package_name: JString,
    version: JInt,
    obb_bytes: JByteArray,
) -> JInt {
    let Some(pkg) = (unsafe { jni_get_utf8_string(env, package_name) }) else {
        return JNI_ERR_GENERIC;
    };
    let Some(obb_vec) = (unsafe { jni_get_byte_array(env, obb_bytes) }) else {
        return JNI_ERR_GENERIC;
    };
    if pkg.is_empty() || obb_vec.is_empty() {
        return JNI_ERR_GENERIC;
    }

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    if let Some(session) = guard.as_mut() {
        session.mount_obb(&pkg, version as u32, obb_vec);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Mount a patch OBB expansion pack into the guest VFS
///
/// Java Signature:
///   public static native int nativeMountPatchObb(String packageName, int version, byte[] obbBytes);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeMountPatchObb(
    env: JNIEnv,
    _clazz: JClass,
    package_name: JString,
    version: JInt,
    obb_bytes: JByteArray,
) -> JInt {
    let Some(pkg) = (unsafe { jni_get_utf8_string(env, package_name) }) else {
        return JNI_ERR_GENERIC;
    };
    let Some(obb_vec) = (unsafe { jni_get_byte_array(env, obb_bytes) }) else {
        return JNI_ERR_GENERIC;
    };
    if pkg.is_empty() || obb_vec.is_empty() {
        return JNI_ERR_GENERIC;
    }

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    if let Some(session) = guard.as_mut() {
        session.mount_patch_obb(&pkg, version as u32, obb_vec);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Mount an application's private data directory
///
/// Java Signature:
///   public static native int nativeMountAppDataDir(String packageName);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeMountAppDataDir(
    env: JNIEnv,
    _clazz: JClass,
    package_name: JString,
) -> JInt {
    let Some(pkg) = (unsafe { jni_get_utf8_string(env, package_name) }) else {
        return JNI_ERR_GENERIC;
    };
    if pkg.is_empty() {
        return JNI_ERR_GENERIC;
    }

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    if let Some(session) = guard.as_mut() {
        session.mount_app_data_dir(&pkg);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Set or override an Android system property
///
/// Java Signature:
///   public static native int nativeSetSystemProperty(String name, String value);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeSetSystemProperty(
    env: JNIEnv,
    _clazz: JClass,
    name: JString,
    value: JString,
) -> JInt {
    let Some(prop_name) = (unsafe { jni_get_utf8_string(env, name) }) else {
        return JNI_ERR_GENERIC;
    };
    let Some(prop_val) = (unsafe { jni_get_utf8_string(env, value) }) else {
        return JNI_ERR_GENERIC;
    };

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    if let Some(session) = guard.as_mut() {
        session.set_system_property(&prop_name, &prop_val);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}

/// JNI Export: Load Guard Silence configuration to bypass anticheat and override properties
///
/// Java Signature:
///   public static native int nativeLoadSilenceConfig(String config);
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_walzer32_loader_Walzer32Engine_nativeLoadSilenceConfig(
    env: JNIEnv,
    _clazz: JClass,
    config: JString,
) -> JInt {
    let Some(cfg_str) = (unsafe { jni_get_utf8_string(env, config) }) else {
        return JNI_ERR_GENERIC;
    };

    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(_) => return JNI_ERR_GENERIC,
    };

    if let Some(session) = guard.as_mut() {
        session.load_silence_config(&cfg_str);
        JNI_OK
    } else {
        JNI_ERR_GENERIC
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// Game-Specific JNI Bindings (Zombie Road Trip / Cocos2d-x / Apportable)
// ─────────────────────────────────────────────────────────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_noodlenews_NoodlecakeGameActivity_getPlatform(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    0 // Android platform
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_noodlenews_NoodlecakeGameActivity_getVersion(
    _env: JNIEnv,
    _clazz: JClass,
) -> JInt {
    30 // Version 30
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_iapv3_PurchaseWrapperV3_handleMessage(
    _env: JNIEnv,
    _clazz: JClass,
    _msg: JString,
    _code: JInt,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_font_NoodleBitmap_nativeInitBitmapDC(
    env: JNIEnv,
    _clazz: JClass,
    width: JInt,
    height: JInt,
    pixels: JObject,
) {
    #[cfg(all(target_os = "android", feature = "systemless"))]
    if unsafe { text_bitmap::capture(env, width, height, pixels) } {
        return;
    }
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_font_NoodleBitmap_nativeInitBitmapDC") {
                let fn_ptr = info.fn_ptr;
                if !env.is_null() && !pixels.is_null() {
                    let env_table = unsafe { *(env as *const *const usize) };
                    if !env_table.is_null() {
                        let get_len: unsafe extern "C" fn(JNIEnv, JObject) -> JInt =
                            unsafe { std::mem::transmute(*env_table.add(171)) };
                        let len = unsafe { get_len(env, pixels) } as usize;
                        if len > 0 {
                            let get_region: unsafe extern "C" fn(JNIEnv, JObject, JInt, JInt, *mut u8) =
                                unsafe { std::mem::transmute(*env_table.add(200)) };
                            let mut host_buf = vec![0u8; len];
                            unsafe {
                                get_region(env, pixels, 0, len as JInt, host_buf.as_mut_ptr());
                            }
                            if let Ok(guest_addr) = session.alloc_guest_bytes(&host_buf) {
                                let handle = session.jni.next_handle;
                                session.jni.next_handle += 1;
                                session.jni.arrays.insert(handle, (GuestAddr::new(guest_addr), len, 1));
                                let _ = session.call_native(fn_ptr, &[env_ptr, 1, width as u32, height as u32, handle]);
                                session.jni.arrays.remove(&handle);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIAccelerometer_onSensorChanged(
    _env: JNIEnv,
    _clazz: JClass,
    x: JFloat,
    y: JFloat,
    z: JFloat,
    timestamp: JLong,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIAccelerometer_onSensorChanged") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1, x.to_bits(), y.to_bits(), z.to_bits(), timestamp as u32, (timestamp >> 32) as u32]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIAlertView_returnAlertView(
    _env: JNIEnv,
    _clazz: JClass,
    alert_id: JInt,
    button_idx: JInt,
    _text: JString,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIAlertView_returnAlertView") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1, alert_id as u32, button_idx as u32, 0]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appDidBecomeActive(
    _env: JNIEnv,
    _clazz: JClass,
) {
    log_i!("Walzer32: appDidBecomeActive called");
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appDidBecomeActive") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appDidEnterBackground(
    _env: JNIEnv,
    _clazz: JClass,
) {
    log_i!("Walzer32: appDidEnterBackground called");
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appDidEnterBackground") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appDidReceiveMemoryWarning(
    _env: JNIEnv,
    _clazz: JClass,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appDidReceiveMemoryWarning") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appWillEnterForeground(
    _env: JNIEnv,
    _clazz: JClass,
) {
    log_i!("Walzer32: appWillEnterForeground called");
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appWillEnterForeground") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appWillResignActive(
    _env: JNIEnv,
    _clazz: JClass,
) {
    log_i!("Walzer32: appWillResignActive called");
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appWillResignActive") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_lib_uikit_UIApplication_appWillTerminate(
    _env: JNIEnv,
    _clazz: JClass,
) {
    log_i!("Walzer32: appWillTerminate called");
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appWillTerminate") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxBitmap_nativeInitBitmapDC(
    _env: JNIEnv,
    _clazz: JClass,
    _width: JInt,
    _height: JInt,
    _pixels: JObject,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeDeleteBackward(
    _env: JNIEnv,
    _clazz: JClass,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeDeleteBackward") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeGetContentText(
    _env: JNIEnv,
    _clazz: JClass,
) -> JString {
    std::ptr::null_mut()
}

fn objc_get_sel(session: &mut crate::session::Walzer32Session, sel_reg: GuestAddr, name: &[u8]) -> Option<u32> {
    let addr = session.alloc_guest_bytes(name).ok()?;
    session.call_native(sel_reg, &[addr]).ok()
}

fn objc_get_cls(session: &mut crate::session::Walzer32Session, lookup_cls: GuestAddr, name: &[u8]) -> Option<u32> {
    let addr = session.alloc_guest_bytes(name).ok()?;
    session.call_native(lookup_cls, &[addr]).ok()
}

static CACHED_DIRECTOR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_DRAW_SCENE_IMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_RUN_WITH_SCENE_IMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_PUSH_SCENE_IMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_SET_NEXT_SCENE_IMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_SCENE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_VISIT_IMP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_MSG_LOOKUP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static CACHED_SEL_VISIT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
// Runtime-slid ObjC ivar offsets (NSObject isa=4 shifts ELF offsets by +4).
static IVAR_DIR_RUNNING_SCENE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x4c);
static IVAR_DIR_NEXT_SCENE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x54);
static IVAR_DIR_SCENES_STACK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x5c);
static IVAR_DIR_IS_PAUSED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x48);
static IVAR_DIR_DRAW_WHITE_BG: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x18);
static IVAR_DIR_WIN_SIZE_PTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x80);
static IVAR_DIR_WIN_SIZE_PX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x88);
static IVAR_NODE_VISIBLE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x28);
static IVAR_NODE_IS_RUNNING: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0xe0);
static IVAR_NODE_IS_TRANSFORM_DIRTY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0xe8);

fn reset_objc_selector_caches() {
    use std::sync::atomic::Ordering::Relaxed;
    CACHED_DIRECTOR.store(0, Relaxed);
    CACHED_DRAW_SCENE_IMP.store(0, Relaxed);
    CACHED_RUN_WITH_SCENE_IMP.store(0, Relaxed);
    CACHED_PUSH_SCENE_IMP.store(0, Relaxed);
    CACHED_SET_NEXT_SCENE_IMP.store(0, Relaxed);
    CACHED_SCENE.store(0, Relaxed);
    CACHED_VISIT_IMP.store(0, Relaxed);
    CACHED_MSG_LOOKUP.store(0, Relaxed);
    CACHED_SEL_VISIT.store(0, Relaxed);
}

fn resolve_runtime_ivar(session: &crate::session::Walzer32Session, sym_name: &str, default: u32) -> u32 {
    session
        .find_loaded_symbol(sym_name)
        .and_then(|addr| session.engine.mem.read_u32(addr).ok())
        .filter(|&v| v != 0)
        .unwrap_or(default)
}

fn objc_send_msg0(session: &mut crate::session::Walzer32Session, msg_lkp: GuestAddr, recv: u32, sel: u32) -> Option<u32> {
    if recv == 0 || sel == 0 { return None; }
    let imp = session.call_native(msg_lkp, &[recv, sel]).ok()?;
    session.call_native(GuestAddr(imp), &[recv, sel]).ok()
}

fn objc_send_msg1(session: &mut crate::session::Walzer32Session, msg_lkp: GuestAddr, recv: u32, sel: u32, arg1: u32) -> Option<u32> {
    if recv == 0 || sel == 0 { return None; }
    let imp = session.call_native(msg_lkp, &[recv, sel]).ok()?;
    session.call_native(GuestAddr(imp), &[recv, sel, arg1]).ok()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeInit(
    _env: JNIEnv,
    _clazz: JClass,
    width: JInt,
    height: JInt,
) {
    log_i!("Walzer32: Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeInit({}, {}) called", width, height);
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            session.on_surface_created(0, width as u32, height as u32);
            let env_ptr = session.jni.env_ptr.as_u32();
            let mut native_init_ok = false;
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeInit") {
                let fn_ptr = info.fn_ptr;
                log_i!("Walzer32: Invoking guest nativeInit at 0x{:08x}...", fn_ptr.as_u32());
                match session.call_native(fn_ptr, &[env_ptr, 1, width as u32, height as u32]) {
                    Ok(res) => {
                        log_i!("Walzer32: guest nativeInit finished with 0x{:08x}, JIT blocks={}, guest instructions={}, {}",
                            res, session.engine.cache_count(), session.engine.total_insts_executed, session.engine.stats_summary());
                        native_init_ok = true;
                    }
                    Err(e) => log_e!("Walzer32: guest nativeInit error: {:?}", e),
                }
            } else {
                log_i!("Walzer32: Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeInit not found in guest libs");
            }

            // Hook Cocos2D mainLoop into libuikit's nativeRender loop
            let main_loop_sym = session.find_loaded_symbol("mainLoop");
            let set_hook_sym = session.find_loaded_symbol("setMainLoopHook");
            log_i!("Walzer32: mainLoop at {:?}, setMainLoopHook at {:?}", main_loop_sym, set_hook_sym);

            if let (Some(ml), Some(sh)) = (main_loop_sym, set_hook_sym) {
                match session.call_native(sh, &[ml.as_u32()]) {
                    Ok(res) => log_i!("Walzer32: Successfully registered mainLoop (0x{:08x}) via setMainLoopHook (res 0x{:08x})", ml.as_u32(), res),
                    Err(e) => log_e!("Walzer32: setMainLoopHook error: {:?}", e),
                }
            }

            if let Some(gh) = session.find_loaded_symbol("getMainLoopHook") {
                match session.call_native(gh, &[]) {
                    Ok(hook_val) => log_i!("Walzer32: Verified getMainLoopHook() = 0x{:08x}", hook_val),
                    Err(e) => log_e!("Walzer32: getMainLoopHook error: {:?}", e),
                }
            }

            // Look up direct function pointers in libcocos2d.so
            let cocos_base = session.loaded_libraries.get("libcocos2d.so").map(|l| l.load_base.as_u32()).unwrap_or(0);
            log_i!("Walzer32: libcocos2d.so load_base = 0x{:08x}", cocos_base);
            if cocos_base != 0 {
                // Direct thumb entry points in libcocos2d.so:
                let draw_scene_imp = cocos_base + 0x119745; // -[CCDirectorAndroid drawScene]
                let run_with_scene_imp = cocos_base + 0x10d5fd; // -[CCDirector runWithScene:]
                let push_scene_imp = cocos_base + 0x10d6e5; // -[CCDirector pushScene:]
                let set_next_scene_imp = cocos_base + 0x10da89; // -[CCDirector setNextScene]
                let visit_imp = cocos_base + 0x000c28cd; // -[CCNode visit]

                CACHED_DRAW_SCENE_IMP.store(draw_scene_imp, std::sync::atomic::Ordering::Relaxed);
                CACHED_RUN_WITH_SCENE_IMP.store(run_with_scene_imp, std::sync::atomic::Ordering::Relaxed);
                CACHED_PUSH_SCENE_IMP.store(push_scene_imp, std::sync::atomic::Ordering::Relaxed);
                CACHED_SET_NEXT_SCENE_IMP.store(set_next_scene_imp, std::sync::atomic::Ordering::Relaxed);
                CACHED_VISIT_IMP.store(visit_imp, std::sync::atomic::Ordering::Relaxed);
                log_i!("Walzer32: Cached cocos2d IMPs: drawScene=0x{:08x}, runWithScene=0x{:08x}, pushScene=0x{:08x}, setNextScene=0x{:08x}, visit=0x{:08x}",
                    draw_scene_imp, run_with_scene_imp, push_scene_imp, set_next_scene_imp, visit_imp);
            }

            // Inspect and verify Objective-C runtime state (CCDirector, UIApplication, Scene)
            let lookup_class_sym = session.find_loaded_symbol("objc_lookup_class");
            let sel_register_name_sym = session.find_loaded_symbol("sel_registerName");
            let msg_lookup_sym = session.find_loaded_symbol("objc_msg_lookup");

            log_i!("Walzer32: objc_lookup_class: {:?}, sel_registerName: {:?}, objc_msg_lookup: {:?}",
                lookup_class_sym, sel_register_name_sym, msg_lookup_sym);

            if let (Some(lookup_cls), Some(sel_reg), Some(msg_lkp)) = (lookup_class_sym, sel_register_name_sym, msg_lookup_sym) {
                let off_dir_running = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.runningScene_", 0x4c);
                let off_dir_next = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.nextScene_", 0x54);
                let off_dir_stack = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.scenesStack_", 0x5c);
                let off_dir_paused = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.isPaused_", 0x48);
                let off_dir_white = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.drawWhiteBackground_", 0x18);
                let off_dir_win_pts = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.winSizeInPoints_", 0x80);
                let off_dir_win_px = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCDirector.winSizeInPixels_", 0x88);
                let off_node_vis = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCNode.visible_", 0x28);
                let off_node_run = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCNode.isRunning_", 0xe0);
                let off_node_dirty = resolve_runtime_ivar(session, "__objc_ivar_offset_value_CCNode.isTransformDirty_", 0xe8);
                {
                    use std::sync::atomic::Ordering::Relaxed;
                    IVAR_DIR_RUNNING_SCENE.store(off_dir_running, Relaxed);
                    IVAR_DIR_NEXT_SCENE.store(off_dir_next, Relaxed);
                    IVAR_DIR_SCENES_STACK.store(off_dir_stack, Relaxed);
                    IVAR_DIR_IS_PAUSED.store(off_dir_paused, Relaxed);
                    IVAR_DIR_DRAW_WHITE_BG.store(off_dir_white, Relaxed);
                    IVAR_DIR_WIN_SIZE_PTS.store(off_dir_win_pts, Relaxed);
                    IVAR_DIR_WIN_SIZE_PX.store(off_dir_win_px, Relaxed);
                    IVAR_NODE_VISIBLE.store(off_node_vis, Relaxed);
                    IVAR_NODE_IS_RUNNING.store(off_node_run, Relaxed);
                    IVAR_NODE_IS_TRANSFORM_DIRTY.store(off_node_dirty, Relaxed);
                }
                log_i!(
                    "Walzer32: Director ivars running=0x{:x} next=0x{:x} stack=0x{:x} paused=0x{:x} white=0x{:x} pts=0x{:x} px=0x{:x}",
                    off_dir_running, off_dir_next, off_dir_stack, off_dir_paused, off_dir_white, off_dir_win_pts, off_dir_win_px
                );

                CACHED_MSG_LOOKUP.store(msg_lkp.as_u32(), std::sync::atomic::Ordering::Relaxed);
                if let Some(sel_v) = objc_get_sel(session, sel_reg, b"visit\0") {
                    CACHED_SEL_VISIT.store(sel_v, std::sync::atomic::Ordering::Relaxed);
                    log_i!("Walzer32: Cached sel_visit = 0x{:08x}", sel_v);
                }
                if let Some(cls_director) = objc_get_cls(session, lookup_cls, b"CCDirector\0") {
                    let sel_shared_dir = objc_get_sel(session, sel_reg, b"sharedDirector\0").unwrap_or(0);
                    let director = objc_send_msg0(session, msg_lkp, cls_director, sel_shared_dir).unwrap_or(0);
                    if director != 0 {
                        CACHED_DIRECTOR.store(director, std::sync::atomic::Ordering::Relaxed);
                        log_i!("Walzer32: Cached [CCDirector sharedDirector]=0x{:08x}", director);
                        let _ = session.engine.mem.write_u8(GuestAddr::new(director + off_dir_paused), 0);
                        let _ = session.engine.mem.write_u8(GuestAddr::new(director + off_dir_white), 0);
                    }

                    // Attempt app delegate launch first to allow game setup
                    let cls_app = objc_get_cls(session, lookup_cls, b"UIApplication\0").unwrap_or(0);
                    let sel_shared_app = objc_get_sel(session, sel_reg, b"sharedApplication\0").unwrap_or(0);
                    let sel_delegate = objc_get_sel(session, sel_reg, b"delegate\0").unwrap_or(0);
                    let sel_set_delegate = objc_get_sel(session, sel_reg, b"setDelegate:\0").unwrap_or(0);
                    let app = objc_send_msg0(session, msg_lkp, cls_app, sel_shared_app).unwrap_or(0);
                    let mut delegate = objc_send_msg0(session, msg_lkp, app, sel_delegate).unwrap_or(0);
                    log_i!("Walzer32: UIApplication app=0x{:08x}, delegate=0x{:08x}", app, delegate);

                    let mut delegate_created = false;
                    if delegate == 0 {
                        log_i!("Walzer32: Delegate is nil, instantiating BigAirAppDelegate...");
                        if let Some(cls_delegate) = objc_get_cls(session, lookup_cls, b"BigAirAppDelegate\0") {
                            let sel_alloc = objc_get_sel(session, sel_reg, b"alloc\0").unwrap_or(0);
                            let sel_init = objc_get_sel(session, sel_reg, b"init\0").unwrap_or(0);
                            let raw_del = objc_send_msg0(session, msg_lkp, cls_delegate, sel_alloc).unwrap_or(0);
                            delegate = objc_send_msg0(session, msg_lkp, raw_del, sel_init).unwrap_or(0);
                            log_i!("Walzer32: Instantiated BigAirAppDelegate = 0x{:08x}", delegate);
                            if delegate != 0 && app != 0 {
                                let _ = objc_send_msg1(session, msg_lkp, app, sel_set_delegate, delegate);
                            }
                            delegate_created = delegate != 0;
                        }
                    }

                    if delegate != 0 && (!native_init_ok || delegate_created) {
                        let sel_launch = objc_get_sel(session, sel_reg, b"applicationDidFinishLaunching:\0").unwrap_or(0);
                        log_i!("Walzer32: Invoking applicationDidFinishLaunching: (sel=0x{:08x}) on 0x{:08x}...", sel_launch, delegate);
                        let launch_res = objc_send_msg1(session, msg_lkp, delegate, sel_launch, app);
                        log_i!("Walzer32: applicationDidFinishLaunching returned {:?}", launch_res);
                    }

                    // Refresh active director singleton (applicationDidFinishLaunching switches director to CCDirectorAndroid):
                    let active_director = objc_send_msg0(session, msg_lkp, cls_director, sel_shared_dir).unwrap_or(0);
                    log_i!("Walzer32: Active [CCDirector sharedDirector] post-launch = 0x{:08x}", active_director);
                    if active_director != 0 {
                        CACHED_DIRECTOR.store(active_director, std::sync::atomic::Ordering::Relaxed);

                        // Populate winSizeInPoints_ / winSizeInPixels_ only if still zeroed; never clobber delegate_!
                        let cur_pts_w = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_win_pts)).unwrap_or(0);
                        let cur_pts_h = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_win_pts + 4)).unwrap_or(0);
                        let cur_px_w = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_win_px)).unwrap_or(0);
                        let cur_px_h = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_win_px + 4)).unwrap_or(0);
                        log_i!(
                            "Walzer32: Director winSize pts=({:.1}, {:.1}) px=({:.1}, {:.1})",
                            f32::from_bits(cur_pts_w), f32::from_bits(cur_pts_h),
                            f32::from_bits(cur_px_w), f32::from_bits(cur_px_h)
                        );
                        let w_f32 = width as f32;
                        let h_f32 = height as f32;
                        if cur_pts_w == 0 || cur_pts_h == 0 {
                            let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_win_pts), w_f32.to_bits());
                            let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_win_pts + 4), h_f32.to_bits());
                        }
                        if cur_px_w == 0 || cur_px_h == 0 {
                            let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_win_px), w_f32.to_bits());
                            let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_win_px + 4), h_f32.to_bits());
                        }
                        let _ = session.engine.mem.write_u8(GuestAddr::new(active_director + off_dir_paused), 0);
                        let _ = session.engine.mem.write_u8(GuestAddr::new(active_director + off_dir_white), 0);

                        let mut running_scene = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_running)).unwrap_or(0);
                        let next_scene = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_next)).unwrap_or(0);
                        let gl_view = session.engine.mem.read_u32(GuestAddr::new(active_director + 4)).unwrap_or(0);
                        log_i!("Walzer32: Active director 0x{:08x}: runningScene=0x{:08x}, nextScene=0x{:08x}, openGLView=0x{:08x}",
                            active_director, running_scene, next_scene, gl_view);

                        let sel_retain = objc_get_sel(session, sel_reg, b"retain\0").unwrap_or(0);
                        let sel_node = objc_get_sel(session, sel_reg, b"node\0").unwrap_or(0);
                        let sel_on_enter = objc_get_sel(session, sel_reg, b"onEnter\0").unwrap_or(0);
                        let sel_on_enter_finish = objc_get_sel(session, sel_reg, b"onEnterTransitionDidFinish\0").unwrap_or(0);
                        let sel_add_object = objc_get_sel(session, sel_reg, b"addObject:\0").unwrap_or(0);

                        // Only intervene if neither scene is queued nor active!
                        // Normally BigAirAppDelegate already queued NoodleIntroScene in nextScene_, which calls loadTextures/loadFonts then opens MenuScene.
                        if running_scene == 0 && next_scene == 0 {
                            let mut target_scene = 0;
                            if let Some(cls_intro) = objc_get_cls(session, lookup_cls, b"NoodleIntroScene\0") {
                                if sel_node != 0 {
                                    target_scene = objc_send_msg0(session, msg_lkp, cls_intro, sel_node).unwrap_or(0);
                                    log_i!("Walzer32: Fallback [NoodleIntroScene node] = 0x{:08x}", target_scene);
                                }
                            }
                            if target_scene == 0 {
                                if let Some(cls_menu) = objc_get_cls(session, lookup_cls, b"MenuScene\0") {
                                    if sel_node != 0 {
                                        target_scene = objc_send_msg0(session, msg_lkp, cls_menu, sel_node).unwrap_or(0);
                                        log_i!("Walzer32: Fallback [MenuScene node] = 0x{:08x}", target_scene);
                                    }
                                }
                            }
                            if target_scene == 0 {
                                if let Some(cls_scene) = objc_get_cls(session, lookup_cls, b"CCScene\0") {
                                    if sel_node != 0 {
                                        target_scene = objc_send_msg0(session, msg_lkp, cls_scene, sel_node).unwrap_or(0);
                                        log_i!("Walzer32: Fallback [CCScene node] = 0x{:08x}", target_scene);
                                    }
                                }
                            }

                            if target_scene != 0 {
                                if sel_retain != 0 {
                                    let _ = objc_send_msg0(session, msg_lkp, target_scene, sel_retain);
                                }
                                let _ = session.engine.mem.write_u8(GuestAddr::new(target_scene + off_node_vis), 1);
                                let _ = session.engine.mem.write_u8(GuestAddr::new(target_scene + off_node_run), 1);
                                let _ = session.engine.mem.write_u8(GuestAddr::new(target_scene + off_node_dirty), 1);
                                if sel_on_enter != 0 {
                                    let _ = objc_send_msg0(session, msg_lkp, target_scene, sel_on_enter);
                                }
                                if sel_on_enter_finish != 0 {
                                    let _ = objc_send_msg0(session, msg_lkp, target_scene, sel_on_enter_finish);
                                }
                                let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_running), target_scene);
                                let _ = session.engine.mem.write_u32(GuestAddr::new(active_director + off_dir_next), target_scene);
                                let scenes_stack = session.engine.mem.read_u32(GuestAddr::new(active_director + off_dir_stack)).unwrap_or(0);
                                if scenes_stack != 0 && sel_add_object != 0 {
                                    let _ = objc_send_msg1(session, msg_lkp, scenes_stack, sel_add_object, target_scene);
                                }
                                let run_imp = CACHED_RUN_WITH_SCENE_IMP.load(std::sync::atomic::Ordering::Relaxed);
                                if run_imp != 0 {
                                    let res = session.call_native(GuestAddr(run_imp), &[active_director, 0, target_scene]);
                                    log_i!("Walzer32: [CCDirector runWithScene:] returned {:?}", res);
                                }
                                running_scene = target_scene;
                            }
                        } else {
                            let active_sc = if running_scene != 0 { running_scene } else { next_scene };
                            if sel_retain != 0 && active_sc != 0 {
                                let _ = objc_send_msg0(session, msg_lkp, active_sc, sel_retain);
                            }
                        }

                        let active_scene = if running_scene != 0 { running_scene } else { next_scene };
                        if active_scene != 0 {
                            CACHED_SCENE.store(active_scene, std::sync::atomic::Ordering::Relaxed);
                            log_i!("Walzer32: Successfully established CACHED_SCENE = 0x{:08x}", active_scene);
                        }
                    }
                }
            }

            // Also ensure UIApplication appDidBecomeActive is called to transition app state
            if let Some(app_active) = session.jni_registry.find_by_symbol("Java_com_noodlecake_lib_uikit_UIApplication_appDidBecomeActive") {
                log_i!("Walzer32: Triggering appDidBecomeActive at 0x{:08x}...", app_active.fn_ptr.as_u32());
                let _ = session.call_native(app_active.fn_ptr, &[env_ptr, 1]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeInsertText(
    _env: JNIEnv,
    _clazz: JClass,
    _text: JString,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeKeyDown(
    _env: JNIEnv,
    _clazz: JClass,
    key_code: JInt,
) -> JInt {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeKeyDown") {
                let fn_ptr = info.fn_ptr;
                match session.call_native(fn_ptr, &[env_ptr, 1, key_code as u32]) {
                    Ok(r) => return r as JInt,
                    Err(_) => return 0,
                }
            }
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeRender(
    _env: JNIEnv,
    _clazz: JClass,
) {
    static FRAME_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let f = FRAME_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(target_os = "android")]
    let frame_entry_us = frame_pacing::frame_begin();
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            // Once the host activity exists, ask its window for 60 Hz and
            // disable the Java frame limiter; the runtime paces frames itself.
            #[cfg(target_os = "android")]
            {
                use std::sync::atomic::{AtomicU8, Ordering as O8};
                static STATE: AtomicU8 = AtomicU8::new(0); // 0 pending, 1 done, 2 gave up
                if STATE.load(O8::Relaxed) == 0 {
                    if frame_pacing::configure_host_window(session.host_java_vm) {
                        STATE.store(1, O8::Relaxed);
                    } else if f > 300 {
                        STATE.store(2, O8::Relaxed);
                        log_e!("Walzer32: frame pacing: host window setup failed");
                    }
                }
            }
            if f == 0 || f.is_multiple_of(300) {
                log_i!("Walzer32: nativeRender frame {}, total_draw_calls {}, swap_count {}", f, session.gles_total_draw_calls(), session.gles_swap_count());
            }
            let _ = session.on_draw_frame();
            let env_ptr = session.jni.env_ptr.as_u32();
            let calls_before = session.gles_total_draw_calls();

            let director = CACHED_DIRECTOR.load(std::sync::atomic::Ordering::Relaxed);
            let cached_scene = CACHED_SCENE.load(std::sync::atomic::Ordering::Relaxed);
            let off_dir_running = IVAR_DIR_RUNNING_SCENE.load(std::sync::atomic::Ordering::Relaxed);
            let off_dir_next = IVAR_DIR_NEXT_SCENE.load(std::sync::atomic::Ordering::Relaxed);
            let off_dir_paused = IVAR_DIR_IS_PAUSED.load(std::sync::atomic::Ordering::Relaxed);
            let off_dir_white = IVAR_DIR_DRAW_WHITE_BG.load(std::sync::atomic::Ordering::Relaxed);
            let off_node_vis = IVAR_NODE_VISIBLE.load(std::sync::atomic::Ordering::Relaxed);
            let off_node_run = IVAR_NODE_IS_RUNNING.load(std::sync::atomic::Ordering::Relaxed);
            let off_node_dirty = IVAR_NODE_IS_TRANSFORM_DIRTY.load(std::sync::atomic::Ordering::Relaxed);

            if director != 0 && cached_scene != 0 {
                let cur_running = session.engine.mem.read_u32(GuestAddr::new(director + off_dir_running)).unwrap_or(0);
                let cur_next = session.engine.mem.read_u32(GuestAddr::new(director + off_dir_next)).unwrap_or(0);
                // Only promote initial cached_scene once when director has neither running nor next scene
                // (never clobber real scene transitions like NoodleIntroScene -> MenuScene!).
                if cur_running == 0 && cur_next == 0 {
                    log_i!("Walzer32: Frame {}: Director idle, promoting cached_scene 0x{:08x}", f, cached_scene);
                    let _ = session.engine.mem.write_u32(GuestAddr::new(director + off_dir_next), cached_scene);
                    let set_next_imp = CACHED_SET_NEXT_SCENE_IMP.load(std::sync::atomic::Ordering::Relaxed);
                    if set_next_imp != 0 {
                        let res = session.call_native(GuestAddr(set_next_imp), &[director, 0]);
                        log_i!("Walzer32: [CCDirector setNextScene] invoked, res: {:?}", res);
                    }
                    let cur_after = session.engine.mem.read_u32(GuestAddr::new(director + off_dir_running)).unwrap_or(0);
                    if cur_after == 0 {
                        let _ = session.engine.mem.write_u32(GuestAddr::new(director + off_dir_running), cached_scene);
                        let _ = session.engine.mem.write_u32(GuestAddr::new(director + off_dir_next), 0);
                    }
                    let _ = session.engine.mem.write_u8(GuestAddr::new(cached_scene + off_node_vis), 1);
                    let _ = session.engine.mem.write_u8(GuestAddr::new(cached_scene + off_node_run), 1);
                    let _ = session.engine.mem.write_u8(GuestAddr::new(cached_scene + off_node_dirty), 1);
                }
                let _ = session.engine.mem.write_u8(GuestAddr::new(director + off_dir_white), 0);
                if f == 0 {
                    let _ = session.engine.mem.write_u8(GuestAddr::new(director + off_dir_paused), 0);
                }
            }

            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeRender") {
                let fn_ptr = info.fn_ptr;
                match session.call_native(fn_ptr, &[env_ptr, 1]) {
                    Ok(_) => {}
                    Err(e) => {
                        if f.is_multiple_of(300) {
                            log_e!("Walzer32: guest nativeRender error: {:?}", e);
                        }
                    }
                }
            }
            let calls_after_jni = session.gles_total_draw_calls();
            let jni_calls = calls_after_jni.saturating_sub(calls_before);

            let sel_visit = CACHED_SEL_VISIT.load(std::sync::atomic::Ordering::Relaxed);
            let msg_lkp = CACHED_MSG_LOOKUP.load(std::sync::atomic::Ordering::Relaxed);
            let draw_imp = CACHED_DRAW_SCENE_IMP.load(std::sync::atomic::Ordering::Relaxed);

            if director != 0 {
                let running_scene = session.engine.mem.read_u32(GuestAddr::new(director + off_dir_running)).unwrap_or(0);
                let target_scene = if running_scene != 0 { running_scene } else { cached_scene };

                if jni_calls == 0 && running_scene == 0 && target_scene != 0 {
                    // Only drive scene visit directly when guest drawScene had no running scene.
                    let _ = session.engine.mem.write_u8(GuestAddr::new(target_scene + off_node_vis), 1);
                    let _ = session.engine.mem.write_u8(GuestAddr::new(target_scene + off_node_run), 1);

                    let vres = if msg_lkp != 0 && sel_visit != 0 {
                        objc_send_msg0(session, GuestAddr(msg_lkp), target_scene, sel_visit)
                    } else {
                        let visit_imp = CACHED_VISIT_IMP.load(std::sync::atomic::Ordering::Relaxed);
                        if visit_imp != 0 {
                            session.call_native(GuestAddr(visit_imp), &[target_scene, 0]).ok()
                        } else {
                            None
                        }
                    };
                    let calls_after_visit = session.gles_total_draw_calls();
                    let visit_calls = calls_after_visit.saturating_sub(calls_after_jni);
                    if f == 0 || f.is_multiple_of(60) {
                        log_i!("Walzer32: Frame {} [scene 0x{:08x} visit] res: {:?}, visit draw calls: {}, total: {}",
                            f, target_scene, vres, visit_calls, calls_after_visit);
                    }
                } else if jni_calls == 0 && running_scene == 0 && draw_imp != 0 {
                    let res = session.call_native(GuestAddr(draw_imp), &[director, 0]);
                    if f == 0 || f.is_multiple_of(60) {
                        log_i!("Walzer32: Frame {} fallback drawScene res: {:?}, total: {}",
                            f, res, session.gles_total_draw_calls());
                    }
                } else if {
                    static LAST_SEEN_SCENE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                    let prev = LAST_SEEN_SCENE.load(std::sync::atomic::Ordering::Relaxed);
                    let ch = running_scene != 0 && running_scene != prev;
                    if ch {
                        LAST_SEEN_SCENE.store(running_scene, std::sync::atomic::Ordering::Relaxed);
                    }
                    f == 0 || f.is_multiple_of(60) || ch
                } {
                    let next_scene = session.engine.mem.read_u32(GuestAddr::new(director + off_dir_next)).unwrap_or(0);
                    let mut r_name = String::new();
                    let r_isa = session.engine.mem.read_u32(GuestAddr::new(running_scene)).unwrap_or(0);
                    let r_name_ptr = if r_isa != 0 { session.engine.mem.read_u32(GuestAddr::new(r_isa + 8)).unwrap_or(0) } else { 0 };
                    if r_name_ptr != 0 {
                        for i in 0..32 {
                            if let Ok(b) = session.engine.mem.read_u8(GuestAddr::new(r_name_ptr + i)) {
                                if b == 0 { break; }
                                r_name.push(b as char);
                            }
                        }
                    }
                    log_i!("Walzer32: Frame {} driven via guest JNI ({} calls), runningScene=0x{:08x} ({}), nextScene=0x{:08x}, total: {} [{}]",
                        f, jni_calls, running_scene, r_name, next_scene, calls_after_jni, session.engine.stats_summary());
                    // The loader's deep diagnostics call guest XML parsers and
                    // read back the framebuffer on the application's GL thread.
                    #[cfg(not(feature = "systemless"))]
                    if let Some(fp_get_int) = session.gles.resolve_host_symbol("glGetIntegerv") {
                        let gl_get_int: extern "C" fn(u32, *mut i32) = unsafe { std::mem::transmute(fp_get_int) };
                        let mut vp = [0i32; 4];
                        let mut sc = [0i32; 4];
                        let mut fbo = [0i32; 1];
                        let mut tex = [0i32; 1];
                        gl_get_int(0x0ba2, vp.as_mut_ptr()); // GL_VIEWPORT
                        gl_get_int(0x0c10, sc.as_mut_ptr()); // GL_SCISSOR_BOX
                        gl_get_int(0x8ca6, fbo.as_mut_ptr()); // GL_FRAMEBUFFER_BINDING
                        gl_get_int(0x8069, tex.as_mut_ptr()); // GL_TEXTURE_BINDING_2D
                        let err = if let Some(fp_err) = session.gles.resolve_host_symbol("glGetError") {
                            let gl_err: extern "C" fn() -> u32 = unsafe { std::mem::transmute(fp_err) };
                            gl_err()
                        } else { 0 };
                        let mut px = [0u8; 4];
                        if let Some(fp_read) = session.gles.resolve_host_symbol("glReadPixels") {
                            let gl_read: extern "C" fn(i32, i32, i32, i32, u32, u32, *mut u8) = unsafe { std::mem::transmute(fp_read) };
                            gl_read(vp[2] / 2, vp[3] / 2, 1, 1, 0x1908, 0x1401, px.as_mut_ptr()); // center pixel RGBA
                        }
                        log_i!("Walzer32: Frame {} GL State: VP=[{},{},{},{}], Scissor=[{},{},{},{}], FBO={}, Tex={}, Err=0x{:04x}, CenterPixel=({},{},{},{})",
                            f, vp[0], vp[1], vp[2], vp[3], sc[0], sc[1], sc[2], sc[3], fbo[0], tex[0], err, px[0], px[1], px[2], px[3]);
                        static LAST_DUMPED_SCENE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                        let scene_changed = running_scene != 0 && running_scene != LAST_DUMPED_SCENE.load(std::sync::atomic::Ordering::Relaxed);
                        if scene_changed {
                            LAST_DUMPED_SCENE.store(running_scene, std::sync::atomic::Ordering::Relaxed);
                        }
                        if f == 0 || scene_changed {
                            if let Some(fp_str) = session.gles.resolve_host_symbol("glGetString") {
                                let gl_str: extern "C" fn(u32) -> *const std::os::raw::c_char = unsafe { std::mem::transmute(fp_str) };
                                let ver = unsafe {
                                    let p = gl_str(0x1F02);
                                    if p.is_null() { "<null>" } else { std::ffi::CStr::from_ptr(p).to_str().unwrap_or("?") }
                                };
                                let ren = unsafe {
                                    let p = gl_str(0x1F01);
                                    if p.is_null() { "<null>" } else { std::ffi::CStr::from_ptr(p).to_str().unwrap_or("?") }
                                };
                                log_i!("Walzer32: Frame 0 GL_VERSION='{}', GL_RENDERER='{}'", ver, ren);
                            }
                            if let Some(fp_flt) = session.gles.resolve_host_symbol("glGetFloatv") {
                                let gl_flt: extern "C" fn(u32, *mut f32) = unsafe { std::mem::transmute(fp_flt) };
                                let mut proj = [0.0f32; 16];
                                let mut mv = [0.0f32; 16];
                                let mut col = [0.0f32; 4];
                                gl_flt(0x0BA7, proj.as_mut_ptr());
                                gl_flt(0x0BA6, mv.as_mut_ptr());
                                gl_flt(0x0B00, col.as_mut_ptr());
                                log_i!("Walzer32: Frame 0 PROJ={:.3?}", proj);
                                log_i!("Walzer32: Frame 0 MV={:.3?}", mv);
                                log_i!("Walzer32: Frame 0 CUR_COLOR={:.3?}", col);
                            }
                            if let Some(fp_en) = session.gles.resolve_host_symbol("glIsEnabled") {
                                let gl_en: extern "C" fn(u32) -> u8 = unsafe { std::mem::transmute(fp_en) };
                                let mut prog = [0i32; 1];
                                let mut vbo = [0i32; 1];
                                let mut mm = [0i32; 1];
                                let mut cmask = [0i32; 4];
                                gl_get_int(0x8B8D, prog.as_mut_ptr());
                                gl_get_int(0x8894, vbo.as_mut_ptr());
                                gl_get_int(0x0BA0, mm.as_mut_ptr());
                                gl_get_int(0x0C23, cmask.as_mut_ptr());
                                log_i!(
                                    "Walzer32: Frame 0 Enables: TEX2D={}, BLEND={}, ALPHA={}, DEPTH={}, CULL={}, SCISSOR={}, VA={}, CA={}, TA={}, prog={}, vbo={}, matmode=0x{:x}, cmask={:?}",
                                    gl_en(0x0DE1), gl_en(0x0BE2), gl_en(0x0BC0), gl_en(0x0B71), gl_en(0x0B44), gl_en(0x0C11),
                                    gl_en(0x8074), gl_en(0x8076), gl_en(0x8078), prog[0], vbo[0], mm[0], cmask
                                );
                            }
                            let ivar = |s: &mut crate::session::Walzer32Session, name: &str| -> u32 {
                                s.find_loaded_symbol(name)
                                    .and_then(|a| s.engine.mem.read_u32(a).ok())
                                    .unwrap_or(0)
                            };
                            let off_pos = ivar(session, "__objc_ivar_offset_value_CCNode.position_");
                            let off_sz = ivar(session, "__objc_ivar_offset_value_CCNode.contentSize_");
                            let off_anc = ivar(session, "__objc_ivar_offset_value_CCNode.anchorPoint_");
                            let off_ch = ivar(session, "__objc_ivar_offset_value_CCNode.children_");
                            let off_vis = ivar(session, "__objc_ivar_offset_value_CCNode.visible_");
                            let off_rect = ivar(session, "__objc_ivar_offset_value_CCSprite.rect_");
                            let off_tex = ivar(session, "__objc_ivar_offset_value_CCSprite.texture_");
                            let off_ftr = ivar(session, "__objc_ivar_offset_value_CCProgressSprite.fullTextureRect");
                            let off_pb_ps = ivar(session, "__objc_ivar_offset_value_CCProgressBar.progressSprite");
                            let off_pb_bg = ivar(session, "__objc_ivar_offset_value_CCProgressBar.bgSprite");
                            let off_pb_pr = ivar(session, "__objc_ivar_offset_value_CCProgressBar.progressSpriteRect");
                            let off_ccarr = ivar(session, "__objc_ivar_offset_value_CCArray.data");
                            let off_sfc = ivar(session, "__objc_ivar_offset_value_CCSpriteFrameCache.spriteFrames_");
                            log_i!(
                                "Walzer32: IvarOff pos=0x{:x} sz=0x{:x} anc=0x{:x} ch=0x{:x} vis=0x{:x} rect=0x{:x} tex=0x{:x} ftr=0x{:x} pb=({:x},{:x},{:x}) ccarr=0x{:x} sfc=0x{:x}",
                                off_pos, off_sz, off_anc, off_ch, off_vis, off_rect, off_tex, off_ftr, off_pb_ps, off_pb_bg, off_pb_pr, off_ccarr, off_sfc
                            );
                            if let (Some(lk), Some(sr)) = (session.find_loaded_symbol("objc_lookup_class"), session.find_loaded_symbol("sel_registerName")) {
                                if msg_lkp != 0 {
                                    if let Some(sfc_cls) = objc_get_cls(session, lk, b"CCSpriteFrameCache\0") {
                                        let sel_sh = objc_get_sel(session, sr, b"sharedSpriteFrameCache\0").unwrap_or(0);
                                        let sel_cnt = objc_get_sel(session, sr, b"count\0").unwrap_or(0);
                                        let sfc = objc_send_msg0(session, GuestAddr(msg_lkp), sfc_cls, sel_sh).unwrap_or(0);
                                        let dict = if sfc != 0 { session.engine.mem.read_u32(GuestAddr::new(sfc + off_sfc)).unwrap_or(0) } else { 0 };
                                        let cnt = if dict != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), dict, sel_cnt).unwrap_or(0) } else { 0 };
                                        log_i!("Walzer32: SpriteFrameCache=0x{:08x}, spriteFrames_=0x{:08x}, count={}", sfc, dict, cnt);
                                        if cnt == 0 {
                                            if let (Some(ns_cls), Some(fu_cls), Some(nd_cls), Some(da_cls)) = (
                                                objc_get_cls(session, lk, b"NSString\0"),
                                                objc_get_cls(session, lk, b"CCFileUtils\0"),
                                                objc_get_cls(session, lk, b"NSDictionary\0"),
                                                objc_get_cls(session, lk, b"NSData\0"),
                                            ) {
                                                let s_utf8 = objc_get_sel(session, sr, b"stringWithUTF8String:\0").unwrap_or(0);
                                                let s_cstr = objc_get_sel(session, sr, b"UTF8String\0").unwrap_or(0);
                                                let s_fp = objc_get_sel(session, sr, b"fullPathFromRelativePath:\0").unwrap_or(0);
                                                let s_dcf = objc_get_sel(session, sr, b"dictionaryWithContentsOfFile:\0").unwrap_or(0);
                                                let s_data = objc_get_sel(session, sr, b"dataWithContentsOfFile:\0").unwrap_or(0);
                                                let s_len = objc_get_sel(session, sr, b"length\0").unwrap_or(0);
                                                let s_sfb = objc_get_sel(session, sr, b"spriteFrameByName:\0").unwrap_or(0);
                                                let p_plist = session.alloc_guest_bytes(b"menu_01.plist\0").unwrap_or(0);
                                                let p_btn = session.alloc_guest_bytes(b"button_twitter\0").unwrap_or(0);
                                                let ns_pl = if p_plist != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), ns_cls, s_utf8, p_plist).unwrap_or(0) } else { 0 };
                                                let ns_bt = if p_btn != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), ns_cls, s_utf8, p_btn).unwrap_or(0) } else { 0 };
                                                let fp_ns = if ns_pl != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), fu_cls, s_fp, ns_pl).unwrap_or(0) } else { 0 };
                                                let fp_cs = if fp_ns != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), fp_ns, s_cstr).unwrap_or(0) } else { 0 };
                                                let mut fp_s = String::new();
                                                if fp_cs >= 0x1000 {
                                                    for i in 0..256u32 {
                                                        match session.engine.mem.read_u8(GuestAddr::new(fp_cs + i)) {
                                                            Ok(0) | Err(_) => break,
                                                            Ok(b) => fp_s.push(b as char),
                                                        }
                                                    }
                                                }
                                                let d_fu = if ns_pl != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), fu_cls, s_dcf, ns_pl).unwrap_or(0) } else { 0 };
                                                let c_fu = if d_fu != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), d_fu, sel_cnt).unwrap_or(0) } else { 0 };
                                                let d_nd = if fp_ns != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), nd_cls, s_dcf, fp_ns).unwrap_or(0) } else { 0 };
                                                let c_nd = if d_nd != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), d_nd, sel_cnt).unwrap_or(0) } else { 0 };
                                                let dt_ns = if fp_ns != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), da_cls, s_data, fp_ns).unwrap_or(0) } else { 0 };
                                                let l_ns = if dt_ns != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), dt_ns, s_len).unwrap_or(0) } else { 0 };
                                                let dt_fu = if ns_pl != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), fu_cls, s_data, ns_pl).unwrap_or(0) } else { 0 };
                                                let l_fu = if dt_fu != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), dt_fu, s_len).unwrap_or(0) } else { 0 };
                                                let sf = if sfc != 0 && ns_bt != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), sfc, s_sfb, ns_bt).unwrap_or(0) } else { 0 };
                                                let send2 = |sess: &mut crate::session::Walzer32Session, recv: u32, sel: u32, a1: u32, a2: u32| -> u32 {
                                                    if recv == 0 || sel == 0 { return 0; }
                                                    sess.call_native(GuestAddr(msg_lkp), &[recv, sel]).ok()
                                                        .and_then(|imp| sess.call_native(GuestAddr(imp), &[recv, sel, a1, a2]).ok())
                                                        .unwrap_or(0)
                                                };
                                                let read_gs = |sess: &mut crate::session::Walzer32Session, ns: u32| -> String {
                                                    if ns == 0 { return String::new(); }
                                                    let cs = objc_send_msg0(sess, GuestAddr(msg_lkp), ns, s_cstr).unwrap_or(0);
                                                    let mut s = String::new();
                                                    if cs >= 0x1000 {
                                                        for i in 0..256u32 {
                                                            match sess.engine.mem.read_u8(GuestAddr::new(cs + i)) {
                                                                Ok(0) | Err(_) => break,
                                                                Ok(b) => s.push(b as char),
                                                            }
                                                        }
                                                    }
                                                    s
                                                };
                                                let s_alc = objc_get_sel(session, sr, b"alloc\0").unwrap_or(0);
                                                let s_initd = objc_get_sel(session, sr, b"initWithData:encoding:\0").unwrap_or(0);
                                                let s_swcf = objc_get_sel(session, sr, b"stringWithContentsOfFile:\0").unwrap_or(0);
                                                let s_pl = objc_get_sel(session, sr, b"propertyList\0").unwrap_or(0);
                                                let s_init_da = objc_get_sel(session, sr, b"initWithData:\0").unwrap_or(0);
                                                let s_parse = objc_get_sel(session, sr, b"parse\0").unwrap_or(0);
                                                let s_perr = objc_get_sel(session, sr, b"parserError\0").unwrap_or(0);
                                                let s_ldesc = objc_get_sel(session, sr, b"localizedDescription\0").unwrap_or(0);
                                                let s_line = objc_get_sel(session, sr, b"lineNumber\0").unwrap_or(0);
                                                let s_col = objc_get_sel(session, sr, b"columnNumber\0").unwrap_or(0);
                                                let s_fc = if fp_ns != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), ns_cls, s_swcf, fp_ns).unwrap_or(0) } else { 0 };
                                                let l_sfc = if s_fc != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), s_fc, s_len).unwrap_or(0) } else { 0 };
                                                let a_u8 = objc_send_msg0(session, GuestAddr(msg_lkp), ns_cls, s_alc).unwrap_or(0);
                                                let s_u8 = if dt_ns != 0 { send2(session, a_u8, s_initd, dt_ns, 4) } else { 0 };
                                                let l_su8 = if s_u8 != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), s_u8, s_len).unwrap_or(0) } else { 0 };
                                                let p_fc = if s_fc != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), s_fc, s_pl).unwrap_or(0) } else { 0 };
                                                let p_u8 = if s_u8 != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), s_u8, s_pl).unwrap_or(0) } else { 0 };
                                                let c_pfc = if p_fc != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), p_fc, sel_cnt).unwrap_or(0) } else { 0 };
                                                let c_pu8 = if p_u8 != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), p_u8, sel_cnt).unwrap_or(0) } else { 0 };
                                                let p_tiny = session.alloc_guest_bytes(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>a</key><string>b</string></dict></plist>\0").unwrap_or(0);
                                                let ns_tiny = if p_tiny != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), ns_cls, s_utf8, p_tiny).unwrap_or(0) } else { 0 };
                                                let pl_tiny = if ns_tiny != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), ns_tiny, s_pl).unwrap_or(0) } else { 0 };
                                                let c_tiny = if pl_tiny != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), pl_tiny, sel_cnt).unwrap_or(0) } else { 0 };
                                                let s_by = objc_get_sel(session, sr, b"bytes\0").unwrap_or(0);
                                                let s_dwb = objc_get_sel(session, sr, b"dataWithBytes:length:\0").unwrap_or(0);
                                                let s_init_dm = objc_get_sel(session, sr, b"initWithData:mutability:\0").unwrap_or(0);
                                                let s_res = objc_get_sel(session, sr, b"result\0").unwrap_or(0);
                                                let s_pld = objc_get_sel(session, sr, b"propertyListWithData:options:format:error:\0").unwrap_or(0);
                                                let dt_bytes = if dt_ns != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), dt_ns, s_by).unwrap_or(0) } else { 0 };
                                                let (mut x_ok, mut x_ln, mut x_cl, mut x_desc) = (0u32, 0u32, 0u32, String::new());
                                                let (mut h0, mut cp0, mut ce0, mut cp1, mut ce1, mut ab1, mut hs1) = (0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32);
                                                if let Some(xp_cls) = objc_get_cls(session, lk, b"NSXMLParser\0") {
                                                    let xa = objc_send_msg0(session, GuestAddr(msg_lkp), xp_cls, s_alc).unwrap_or(0);
                                                    let xp = if dt_ns != 0 { objc_send_msg1(session, GuestAddr(msg_lkp), xa, s_init_da, dt_ns).unwrap_or(0) } else { 0 };
                                                    if xp != 0 {
                                                        h0 = session.engine.mem.read_u32(GuestAddr::new(xp + 4)).unwrap_or(0);
                                                        if h0 != 0 {
                                                            cp0 = session.engine.mem.read_u32(GuestAddr::new(h0 + 20)).unwrap_or(0);
                                                            ce0 = session.engine.mem.read_u32(GuestAddr::new(h0 + 24)).unwrap_or(0);
                                                        }
                                                        x_ok = objc_send_msg0(session, GuestAddr(msg_lkp), xp, s_parse).unwrap_or(0);
                                                        if h0 != 0 {
                                                            cp1 = session.engine.mem.read_u32(GuestAddr::new(h0 + 20)).unwrap_or(0);
                                                            ce1 = session.engine.mem.read_u32(GuestAddr::new(h0 + 24)).unwrap_or(0);
                                                            ab1 = session.engine.mem.read_u32(GuestAddr::new(h0 + 36)).unwrap_or(0);
                                                            hs1 = session.engine.mem.read_u32(GuestAddr::new(h0 + 60)).unwrap_or(0);
                                                        }
                                                        x_ln = objc_send_msg0(session, GuestAddr(msg_lkp), xp, s_line).unwrap_or(0);
                                                        x_cl = objc_send_msg0(session, GuestAddr(msg_lkp), xp, s_col).unwrap_or(0);
                                                        let xerr = objc_send_msg0(session, GuestAddr(msg_lkp), xp, s_perr).unwrap_or(0);
                                                        let xdesc = if xerr != 0 { objc_send_msg0(session, GuestAddr(msg_lkp), xerr, s_ldesc).unwrap_or(0) } else { 0 };
                                                        x_desc = read_gs(session, xdesc);
                                                    }
                                                }
                                                // Also probe NSData tiny -> NSPropertyListSerialization & GSXMLPListParser & NSXMLParser
                                                let tiny_data = if p_tiny != 0 { send2(session, da_cls, s_dwb, p_tiny, 109) } else { 0 };
                                                let send4 = |sess: &mut crate::session::Walzer32Session, recv: u32, sel: u32, a1: u32, a2: u32, a3: u32, a4: u32| -> u32 {
                                                    if recv == 0 || sel == 0 { return 0; }
                                                    sess.call_native(GuestAddr(msg_lkp), &[recv, sel]).ok()
                                                        .and_then(|imp| sess.call_native(GuestAddr(imp), &[recv, sel, a1, a2, a3, a4]).ok())
                                                        .unwrap_or(0)
                                                };
                                                let p_fmt_err = session.alloc_guest_bytes(&[0u8; 8]).unwrap_or(0);
                                                let ps_pl = if let (Some(ps_cls), true) = (objc_get_cls(session, lk, b"NSPropertyListSerialization\0"), tiny_data != 0 && p_fmt_err != 0) {
                                                    send4(session, ps_cls, s_pld, tiny_data, 0, p_fmt_err, p_fmt_err + 4)
                                                } else { 0 };
                                                let ps_fmt = if p_fmt_err != 0 { session.engine.mem.read_u32(GuestAddr::new(p_fmt_err)).unwrap_or(0) } else { 0 };
                                                let ps_err = if p_fmt_err != 0 { session.engine.mem.read_u32(GuestAddr::new(p_fmt_err + 4)).unwrap_or(0) } else { 0 };
                                                let ps_edesc = if ps_err != 0 {
                                                    let d = objc_send_msg0(session, GuestAddr(msg_lkp), ps_err, s_ldesc).unwrap_or(0);
                                                    read_gs(session, d)
                                                } else { String::new() };
                                                let (mut gs_ok, mut gs_res, mut tx_ok, mut tx_ln, mut tx_cl) = (0u32, 0u32, 0u32, 0u32, 0u32);
                                                if let (Some(gs_cls), true) = (objc_get_cls(session, lk, b"GSXMLPListParser\0"), tiny_data != 0) {
                                                    let ga = objc_send_msg0(session, GuestAddr(msg_lkp), gs_cls, s_alc).unwrap_or(0);
                                                    let gp = send2(session, ga, s_init_dm, tiny_data, 0);
                                                    if gp != 0 {
                                                        gs_ok = objc_send_msg0(session, GuestAddr(msg_lkp), gp, s_parse).unwrap_or(0);
                                                        gs_res = objc_send_msg0(session, GuestAddr(msg_lkp), gp, s_res).unwrap_or(0);
                                                    }
                                                }
                                                if let (Some(xp_cls), true) = (objc_get_cls(session, lk, b"NSXMLParser\0"), tiny_data != 0) {
                                                    let xa2 = objc_send_msg0(session, GuestAddr(msg_lkp), xp_cls, s_alc).unwrap_or(0);
                                                    let xp2 = objc_send_msg1(session, GuestAddr(msg_lkp), xa2, s_init_da, tiny_data).unwrap_or(0);
                                                    if xp2 != 0 {
                                                        tx_ok = objc_send_msg0(session, GuestAddr(msg_lkp), xp2, s_parse).unwrap_or(0);
                                                        tx_ln = objc_send_msg0(session, GuestAddr(msg_lkp), xp2, s_line).unwrap_or(0);
                                                        tx_cl = objc_send_msg0(session, GuestAddr(msg_lkp), xp2, s_col).unwrap_or(0);
                                                    }
                                                }
                                                log_i!(
                                                    "Walzer32: PlistProbe fp='{}' d_fu=0x{:08x}(cnt={}) d_nd=0x{:08x}(cnt={}) dt_ns=0x{:08x}(len={},by=0x{:08x}) dt_fu=0x{:08x}(len={}) sf=0x{:08x} s_fc=0x{:08x}(len={}) s_u8=0x{:08x}(len={}) p_fc=0x{:08x}(cnt={}) p_u8=0x{:08x}(cnt={}) tiny=0x{:08x}(cnt={}) xml=(ok={},line={},col={},err='{}',h=0x{:08x},cp0=0x{:08x},ce0=0x{:08x},cp1=0x{:08x},ce1=0x{:08x},ab=0x{:x},hs=0x{:x}) ps=(pl=0x{:08x},fmt={},err='{}') gs=(ok={},res=0x{:08x}) tx=(ok={},l={},c={})",
                                                    fp_s, d_fu, c_fu, d_nd, c_nd, dt_ns, l_ns, dt_bytes, dt_fu, l_fu, sf, s_fc, l_sfc, s_u8, l_su8, p_fc, c_pfc, p_u8, c_pu8, pl_tiny, c_tiny, x_ok, x_ln, x_cl, x_desc, h0, cp0, ce0, cp1, ce1, ab1, hs1, ps_pl, ps_fmt, ps_edesc, gs_ok, gs_res, tx_ok, tx_ln, tx_cl
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            fn dump_node_tree(
                                mem: &dyn walzer32_core::Memory,
                                node: u32,
                                depth: usize,
                                offs: (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32, u32, u32),
                            ) {
                                if node == 0 || depth > 5 { return; }
                                let (off_pos, off_sz, off_anc, off_ch, off_vis, off_rect, off_tex, off_ftr, off_pb_ps, off_pb_bg, off_pb_pr, off_ccarr) = offs;
                                let isa = mem.read_u32(GuestAddr::new(node)).unwrap_or(0);
                                let mut cname = String::new();
                                if isa != 0 {
                                    let np = mem.read_u32(GuestAddr::new(isa + 8)).unwrap_or(0);
                                    if np != 0 {
                                        for i in 0..32 {
                                            if let Ok(b) = mem.read_u8(GuestAddr::new(np + i)) {
                                                if b == 0 { break; }
                                                cname.push(b as char);
                                            }
                                        }
                                    }
                                }
                                let rf = |addr: u32| f32::from_bits(mem.read_u32(GuestAddr::new(addr)).unwrap_or(0));
                                let ru = |addr: u32| mem.read_u32(GuestAddr::new(addr)).unwrap_or(0);
                                let px = rf(node + off_pos);
                                let py = rf(node + off_pos + 4);
                                let sw = rf(node + off_sz);
                                let sh = rf(node + off_sz + 4);
                                let ax = rf(node + off_anc);
                                let ay = rf(node + off_anc + 4);
                                let vis = mem.read_u8(GuestAddr::new(node + off_vis)).unwrap_or(0);
                                let extra = if cname.contains("Sprite") {
                                    format!(
                                        " tex=0x{:x} rect=({:08x},{:08x},{:08x},{:08x}) ftr=({:08x},{:08x},{:08x},{:08x})",
                                        ru(node + off_tex),
                                        ru(node + off_rect), ru(node + off_rect + 4), ru(node + off_rect + 8), ru(node + off_rect + 12),
                                        ru(node + off_ftr), ru(node + off_ftr + 4), ru(node + off_ftr + 8), ru(node + off_ftr + 12)
                                    )
                                } else if cname.contains("ProgressBar") {
                                    format!(
                                        " ps=0x{:x} bg=0x{:x} psr=({:08x},{:08x},{:08x},{:08x})",
                                        ru(node + off_pb_ps), ru(node + off_pb_bg),
                                        ru(node + off_pb_pr), ru(node + off_pb_pr + 4), ru(node + off_pb_pr + 8), ru(node + off_pb_pr + 12)
                                    )
                                } else {
                                    String::new()
                                };
                                log_i!(
                                    "  {}Node[{}] 0x{:08x} pos=({:.1}/0x{:08x}, {:.1}/0x{:08x}) sz=({:.1}/0x{:08x}, {:.1}/0x{:08x}) anc=({:.2},{:.2}) vis={}{}",
                                    "  ".repeat(depth), cname, node,
                                    px, px.to_bits(), py, py.to_bits(),
                                    sw, sw.to_bits(), sh, sh.to_bits(),
                                    ax, ay, vis, extra
                                );
                                let ch_obj = ru(node + off_ch);
                                if ch_obj != 0 {
                                    let data_ptr = ru(ch_obj + off_ccarr);
                                    if data_ptr != 0 {
                                        let num = ru(data_ptr).min(32);
                                        let arr = ru(data_ptr + 8);
                                        if arr != 0 {
                                            for k in 0..num {
                                                let child = ru(arr + k * 4);
                                                dump_node_tree(mem, child, depth + 1, offs);
                                            }
                                        }
                                    }
                                }
                            }
                            dump_node_tree(
                                &session.engine.mem,
                                running_scene,
                                0,
                                (off_pos, off_sz, off_anc, off_ch, off_vis, off_rect, off_tex, off_ftr, off_pb_ps, off_pb_bg, off_pb_pr, off_ccarr),
                            );
                        }
                        let recent_calls = session.gles_recent_draw_calls();
                        let n = recent_calls.len();
                        let start = n.saturating_sub(jni_calls.min(10) as usize);
                        for (idx, dc) in recent_calls[start..].iter().enumerate() {
                            log_i!("  DrawCall[{}]: mode=0x{:04x}, first={}, count={}, tex={}", idx, dc.mode, dc.first, dc.count, dc.texture);
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "android")]
    frame_pacing::frame_end(frame_entry_us);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeSurfaceChanged(
    _env: JNIEnv,
    _clazz: JClass,
    width: JInt,
    height: JInt,
) {
    log_i!("Walzer32: Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeSurfaceChanged({}, {}) called", width, height);
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            session.on_surface_changed(width as u32, height as u32);
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeSurfaceChanged") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1, width as u32, height as u32]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesBegin(
    _env: JNIEnv,
    _clazz: JClass,
    id: JInt,
    x: JFloat,
    y: JFloat,
    timestamp: JLong,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            session.on_touch_event(0, x, y, id as u32);
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesBegin") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1, id as u32, x.to_bits(), y.to_bits(), timestamp as u32, (timestamp >> 32) as u32]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesEnd(
    _env: JNIEnv,
    _clazz: JClass,
    id: JInt,
    x: JFloat,
    y: JFloat,
    timestamp: JLong,
) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            session.on_touch_event(1, x, y, id as u32);
            let env_ptr = session.jni.env_ptr.as_u32();
            if let Some(info) = session.jni_registry.find_by_symbol("Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesEnd") {
                let fn_ptr = info.fn_ptr;
                let _ = session.call_native(fn_ptr, &[env_ptr, 1, id as u32, x.to_bits(), y.to_bits(), timestamp as u32, (timestamp >> 32) as u32]);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesMove(
    _env: JNIEnv,
    _clazz: JClass,
    _ids: JObject,
    _xs: JObject,
    _ys: JObject,
    _timestamp: JLong,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesCancel(
    _env: JNIEnv,
    _clazz: JClass,
    _ids: JObject,
    _xs: JObject,
    _ys: JObject,
    _timestamp: JLong,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_ads_InterstitialController_IncentivizedAdComplete(
    _env: JNIEnv,
    _clazz: JClass,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_noodlecake_ads_PlayHaven_nativeUnlockReward(
    _env: JNIEnv,
    _clazz: JClass,
    _reward: JString,
) {
}


#[repr(C)]
#[allow(dead_code)]
struct HostANativeActivityCallbacks {
    on_start: Option<unsafe extern "C" fn(*mut c_void)>,
    on_resume: Option<unsafe extern "C" fn(*mut c_void)>,
    on_save_instance_state: Option<unsafe extern "C" fn(*mut c_void, *mut usize) -> *mut c_void>,
    on_pause: Option<unsafe extern "C" fn(*mut c_void)>,
    on_stop: Option<unsafe extern "C" fn(*mut c_void)>,
    on_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    on_window_focus_changed: Option<unsafe extern "C" fn(*mut c_void, i32)>,
    on_native_window_created: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_native_window_resized: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_native_window_redraw_needed: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_native_window_destroyed: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_input_queue_created: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_input_queue_destroyed: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    on_content_rect_changed: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    on_configuration_changed: Option<unsafe extern "C" fn(*mut c_void)>,
    on_low_memory: Option<unsafe extern "C" fn(*mut c_void)>,
}

#[repr(C)]
#[allow(dead_code)]
struct HostANativeActivity {
    callbacks: *mut HostANativeActivityCallbacks,
    vm: *mut c_void,
    env: *mut c_void,
    clazz: *mut c_void,
    internal_data_path: *const std::ffi::c_char,
    external_data_path: *const std::ffi::c_char,
    sdk_version: i32,
    instance: *mut c_void,
    asset_manager: *mut c_void,
    obb_path: *const std::ffi::c_char,
}

fn dispatch_guest_activity_cb(slot_index: usize, extra_arg: Option<u32>) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let _ = session.invoke_native_activity_callback(slot_index, extra_arg);
        }
    }
}

unsafe extern "C" fn host_cb_on_start(_act: *mut c_void) {
    dispatch_guest_activity_cb(0, None);
}
unsafe extern "C" fn host_cb_on_resume(_act: *mut c_void) {
    dispatch_guest_activity_cb(1, None);
}
#[cfg(target_os = "android")]
unsafe extern "C" fn host_cb_on_save_instance_state(
    _act: *mut c_void,
    out_size: *mut usize,
) -> *mut c_void {
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
    }
    if !out_size.is_null() {
        unsafe { *out_size = 0 };
    }
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            if let Ok(Some(bytes)) = session.invoke_native_activity_save_state() {
                let ptr = unsafe { malloc(bytes.len()) };
                if !ptr.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
                    }
                    if !out_size.is_null() {
                        unsafe { *out_size = bytes.len() };
                    }
                    return ptr;
                }
            }
        }
    }
    std::ptr::null_mut()
}
#[cfg(not(target_os = "android"))]
unsafe extern "C" fn host_cb_on_save_instance_state(
    _act: *mut c_void,
    out_size: *mut usize,
) -> *mut c_void {
    if !out_size.is_null() {
        unsafe { *out_size = 0 };
    }
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let _ = session.invoke_native_activity_save_state();
        }
    }
    std::ptr::null_mut()
}
unsafe extern "C" fn host_cb_on_pause(_act: *mut c_void) {
    dispatch_guest_activity_cb(3, None);
}
unsafe extern "C" fn host_cb_on_stop(_act: *mut c_void) {
    dispatch_guest_activity_cb(4, None);
}
unsafe extern "C" fn host_cb_on_destroy(_act: *mut c_void) {
    dispatch_guest_activity_cb(5, None);
}
unsafe extern "C" fn host_cb_on_window_focus_changed(_act: *mut c_void, has_focus: i32) {
    dispatch_guest_activity_cb(6, Some(has_focus as u32));
}
unsafe extern "C" fn host_cb_on_native_window_created(_act: *mut c_void, window: *mut c_void) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let (w, h) = query_native_window_dimensions(&mut session.gles, window as usize);
            session.on_surface_created(window as usize, w, h);
            let _ = session.invoke_native_activity_callback(
                7,
                Some(walzer32_bridge::GUEST_SURFACE_HANDLE),
            );
        }
    }
}
unsafe extern "C" fn host_cb_on_native_window_resized(_act: *mut c_void, _window: *mut c_void) {
    dispatch_guest_activity_cb(8, Some(walzer32_bridge::GUEST_SURFACE_HANDLE));
}
unsafe extern "C" fn host_cb_on_native_window_redraw_needed(_act: *mut c_void, _window: *mut c_void) {
    dispatch_guest_activity_cb(9, Some(walzer32_bridge::GUEST_SURFACE_HANDLE));
}
unsafe extern "C" fn host_cb_on_native_window_destroyed(_act: *mut c_void, _window: *mut c_void) {
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let _ = session.invoke_native_activity_callback(
                10,
                Some(walzer32_bridge::GUEST_SURFACE_HANDLE),
            );
            session.on_surface_destroyed();
        }
    }
}
unsafe extern "C" fn host_cb_on_input_queue_created(_act: *mut c_void, _queue: *mut c_void) {
    dispatch_guest_activity_cb(11, Some(0x3200_0001));
}
unsafe extern "C" fn host_cb_on_input_queue_destroyed(_act: *mut c_void, _queue: *mut c_void) {
    dispatch_guest_activity_cb(12, Some(0x3200_0001));
}
unsafe extern "C" fn host_cb_on_content_rect_changed(_act: *mut c_void, rect: *const c_void) {
    if rect.is_null() {
        return;
    }
    let vals = unsafe { std::slice::from_raw_parts(rect as *const i32, 4) };
    if let Ok(mut guard) = get_or_init_session() {
        if let Some(session) = guard.as_mut() {
            let _ = session.invoke_native_activity_content_rect(vals[0], vals[1], vals[2], vals[3]);
        }
    }
}
unsafe extern "C" fn host_cb_on_configuration_changed(_act: *mut c_void) {
    dispatch_guest_activity_cb(14, None);
}
unsafe extern "C" fn host_cb_on_low_memory(_act: *mut c_void) {
    dispatch_guest_activity_cb(15, None);
}

unsafe fn read_host_cstr(ptr: *const std::ffi::c_char) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

/// Android NDK NativeActivity Entry Point:
/// Invoked by Android OS NativeActivity framework when creating a pure native C/C++ or Unity/Unreal activity.
/// Marshals a 32-bit ANativeActivity struct + callback table and executes guest ANativeActivity_onCreate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ANativeActivity_onCreate(
    activity: *mut c_void,
    saved_state: *mut c_void,
    saved_state_size: usize,
) {
    log_i!("Walzer32: ANativeActivity_onCreate invoked");
    let mut guard = match get_or_init_session() {
        Ok(g) => g,
        Err(e) => {
            log_e!("Walzer32: ANativeActivity_onCreate session init error: {:?}", e);
            return;
        }
    };
    let Some(session) = guard.as_mut() else {
        return;
    };
    let _ = session.ensure_bundled_apk_loaded();

    let (internal_path, external_path, obb_path, sdk_version, host_cb_ptr) = if !activity.is_null() {
        let host_act = unsafe { &*(activity as *const HostANativeActivity) };
        (
            unsafe { read_host_cstr(host_act.internal_data_path) },
            unsafe { read_host_cstr(host_act.external_data_path) },
            unsafe { read_host_cstr(host_act.obb_path) },
            host_act.sdk_version,
            host_act.callbacks,
        )
    } else {
        (
            "/data/data/com.walzer32.loader/files".to_string(),
            "/sdcard/Android/data/com.walzer32.loader/files".to_string(),
            "/sdcard/Android/obb/com.walzer32.loader".to_string(),
            29,
            std::ptr::null_mut(),
        )
    };

    let saved_slice = if !saved_state.is_null() && saved_state_size > 0 {
        unsafe { std::slice::from_raw_parts(saved_state as *const u8, saved_state_size) }
    } else {
        &[]
    };

    if !host_cb_ptr.is_null() {
        let host_cbs = unsafe { &mut *host_cb_ptr };
        host_cbs.on_start = Some(host_cb_on_start);
        host_cbs.on_resume = Some(host_cb_on_resume);
        host_cbs.on_save_instance_state = Some(host_cb_on_save_instance_state);
        host_cbs.on_pause = Some(host_cb_on_pause);
        host_cbs.on_stop = Some(host_cb_on_stop);
        host_cbs.on_destroy = Some(host_cb_on_destroy);
        host_cbs.on_window_focus_changed = Some(host_cb_on_window_focus_changed);
        host_cbs.on_native_window_created = Some(host_cb_on_native_window_created);
        host_cbs.on_native_window_resized = Some(host_cb_on_native_window_resized);
        host_cbs.on_native_window_redraw_needed = Some(host_cb_on_native_window_redraw_needed);
        host_cbs.on_native_window_destroyed = Some(host_cb_on_native_window_destroyed);
        host_cbs.on_input_queue_created = Some(host_cb_on_input_queue_created);
        host_cbs.on_input_queue_destroyed = Some(host_cb_on_input_queue_destroyed);
        host_cbs.on_content_rect_changed = Some(host_cb_on_content_rect_changed);
        host_cbs.on_configuration_changed = Some(host_cb_on_configuration_changed);
        host_cbs.on_low_memory = Some(host_cb_on_low_memory);
    }

    match session.setup_native_activity32(
        &internal_path,
        &external_path,
        &obb_path,
        sdk_version,
        saved_slice,
    ) {
        Ok(true) => log_i!("Walzer32: Guest ANativeActivity_onCreate completed"),
        Ok(false) => log_i!("Walzer32: No guest ANativeActivity_onCreate symbol found"),
        Err(e) => log_e!("Walzer32: Guest ANativeActivity_onCreate error: {:?}", e),
    }
}
