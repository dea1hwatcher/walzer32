//! Host window refresh rate and runtime frame pacing.
//!
//! The original game's `Cocos2dxRenderer.onDrawFrame` paces frames in Java:
//!
//! ```text
//! elapsed = System.nanoTime() - last;
//! nativeRender();
//! if (elapsed < animationInterval) {
//!     Thread.sleep((animationInterval - elapsed) * 2 / 1_000_000);
//! }
//! last = ...
//! ```
//!
//! The sleep duration is doubled, so whenever the render thread can produce
//! frames faster than `animationInterval` the sleep overshoots by a whole
//! vsync: frames alternate between one and three vsyncs (e.g. 8.3 ms and
//! 25 ms on a 120 Hz panel), which is visible judder even though the average
//! is 60 fps.
//!
//! Instead, the runtime:
//! 1. asks the host activity's window for a 60 Hz refresh rate through
//!    `WindowManager.LayoutParams.preferredRefreshRate`, and
//! 2. sets `Cocos2dxRenderer.animationInterval` to zero so the Java limiter
//!    never sleeps, then
//! 3. paces frames itself in [`frame_begin`]/[`frame_end`], sleeping until the
//!    guest's requested interval (captured from
//!    `Cocos2dxRenderer.setAnimationInterval`) has elapsed, compensating for
//!    the fixed overhead between `nativeRender` returning and the next
//!    `onDrawFrame` entry.

use std::ffi::{c_char, c_void, CString};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

type JNIEnv = *mut c_void;
type JObject = *mut c_void;
type JClass = *mut c_void;
type JMethodId = *mut c_void;
type JFieldId = *mut c_void;

const JNI_VERSION_1_6: i32 = 0x0001_0006;

// JNIEnv function table indices.
const FIND_CLASS: usize = 6;
const EXCEPTION_CLEAR: usize = 17;
const DELETE_LOCAL_REF: usize = 23;
const GET_OBJECT_CLASS: usize = 31;
const GET_METHOD_ID: usize = 33;
const CALL_OBJECT_METHOD_A: usize = 36;
const CALL_VOID_METHOD_A: usize = 63;
const GET_FIELD_ID: usize = 94;
const SET_FLOAT_FIELD: usize = 111;
const GET_STATIC_FIELD_ID: usize = 144;
const GET_STATIC_OBJECT_FIELD: usize = 145;
const GET_STATIC_LONG_FIELD: usize = 151;
const SET_STATIC_LONG_FIELD: usize = 160;
const EXCEPTION_CHECK: usize = 228;

// JavaVM function table indices.
const GET_ENV: usize = 6;

#[repr(C)]
union JValue {
    l: *mut c_void,
}

/// Asks the host activity's window for 60 Hz and disables the Java-side frame
/// limiter. Returns false while the activity is not ready yet; the caller may
/// retry on later frames.
pub(crate) fn configure_host_window(vm: usize) -> bool {
    if vm == 0 {
        return false;
    }
    let vm_ptr = vm as *mut c_void;
    let vm_table = unsafe { *(vm_ptr as *const *const usize) };
    if vm_table.is_null() {
        return false;
    }
    let get_env: unsafe extern "C" fn(*mut c_void, *mut JNIEnv, i32) -> i32 =
        unsafe { std::mem::transmute(*vm_table.add(GET_ENV)) };
    let mut env: JNIEnv = null_mut();
    if unsafe { get_env(vm_ptr, &mut env, JNI_VERSION_1_6) } != 0 || env.is_null() {
        return false;
    }
    unsafe { apply(env) }
}

unsafe fn apply(env: JNIEnv) -> bool {
    let table = unsafe { *(env as *const *const usize) };
    if table.is_null() {
        return false;
    }
    let check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*table.add(EXCEPTION_CHECK)) };
    let clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*table.add(EXCEPTION_CLEAR)) };
    let delete_local: unsafe extern "C" fn(JNIEnv, JObject) =
        unsafe { std::mem::transmute(*table.add(DELETE_LOCAL_REF)) };
    let find_class: unsafe extern "C" fn(JNIEnv, *const c_char) -> JClass =
        unsafe { std::mem::transmute(*table.add(FIND_CLASS)) };
    let get_class: unsafe extern "C" fn(JNIEnv, JObject) -> JClass =
        unsafe { std::mem::transmute(*table.add(GET_OBJECT_CLASS)) };
    let get_method: unsafe extern "C" fn(JNIEnv, JClass, *const c_char, *const c_char) -> JMethodId =
        unsafe { std::mem::transmute(*table.add(GET_METHOD_ID)) };
    let call_object: unsafe extern "C" fn(JNIEnv, JObject, JMethodId, *const JValue) -> JObject =
        unsafe { std::mem::transmute(*table.add(CALL_OBJECT_METHOD_A)) };
    let call_void: unsafe extern "C" fn(JNIEnv, JObject, JMethodId, *const JValue) =
        unsafe { std::mem::transmute(*table.add(CALL_VOID_METHOD_A)) };
    let get_field: unsafe extern "C" fn(JNIEnv, JClass, *const c_char, *const c_char) -> JFieldId =
        unsafe { std::mem::transmute(*table.add(GET_FIELD_ID)) };
    let set_float: unsafe extern "C" fn(JNIEnv, JObject, JFieldId, f32) =
        unsafe { std::mem::transmute(*table.add(SET_FLOAT_FIELD)) };
    let get_static_field: unsafe extern "C" fn(JNIEnv, JClass, *const c_char, *const c_char) -> JFieldId =
        unsafe { std::mem::transmute(*table.add(GET_STATIC_FIELD_ID)) };
    let get_static_object: unsafe extern "C" fn(JNIEnv, JClass, JFieldId) -> JObject =
        unsafe { std::mem::transmute(*table.add(GET_STATIC_OBJECT_FIELD)) };
    let get_static_long: unsafe extern "C" fn(JNIEnv, JClass, JFieldId) -> i64 =
        unsafe { std::mem::transmute(*table.add(GET_STATIC_LONG_FIELD)) };
    let set_static_long: unsafe extern "C" fn(JNIEnv, JClass, JFieldId, i64) =
        unsafe { std::mem::transmute(*table.add(SET_STATIC_LONG_FIELD)) };

    let cstr = |s: &str| CString::new(s).unwrap_or_default();
    let ok = |env: JNIEnv| unsafe { check(env) } == 0;

    unsafe { clear(env) };

    // 1. Disable the Java-side limiter: animationInterval = 0 makes its
    //    `elapsed < animationInterval` condition false on every frame.
    let renderer_cls = unsafe { find_class(env, cstr("org/cocos2dx/lib/Cocos2dxRenderer").as_ptr()) };
    let mut old_interval: Option<i64> = None;
    if !renderer_cls.is_null() && ok(env) {
        let fid = unsafe {
            get_static_field(env, renderer_cls, cstr("animationInterval").as_ptr(), cstr("J").as_ptr())
        };
        if !fid.is_null() && ok(env) {
            let old = unsafe { get_static_long(env, renderer_cls, fid) };
            unsafe { set_static_long(env, renderer_cls, fid, 0) };
            if ok(env) {
                old_interval = Some(old);
            } else {
                unsafe { clear(env) };
            }
        } else {
            unsafe { clear(env) };
        }
        unsafe { delete_local(env, renderer_cls) };
    } else {
        unsafe { clear(env) };
    }

    // 2. Request 60 Hz for the activity window.
    let activity_cls = unsafe { find_class(env, cstr("org/cocos2dx/lib/Cocos2dxActivity").as_ptr()) };
    if activity_cls.is_null() || !ok(env) {
        unsafe { clear(env) };
        return false;
    }
    let ctx_field = unsafe {
        get_static_field(
            env,
            activity_cls,
            cstr("myContext").as_ptr(),
            cstr("Landroid/content/Context;").as_ptr(),
        )
    };
    if ctx_field.is_null() || !ok(env) {
        unsafe {
            clear(env);
            delete_local(env, activity_cls);
        }
        return false;
    }
    let activity = unsafe { get_static_object(env, activity_cls, ctx_field) };
    if activity.is_null() || !ok(env) {
        unsafe {
            clear(env);
            delete_local(env, activity_cls);
        }
        return false;
    }

    let mut success = false;
    let get_window = unsafe {
        get_method(env, activity_cls, cstr("getWindow").as_ptr(), cstr("()Landroid/view/Window;").as_ptr())
    };
    let window = if get_window.is_null() || !ok(env) {
        null_mut()
    } else {
        unsafe { call_object(env, activity, get_window, null_mut()) }
    };
    if !window.is_null() && ok(env) {
        let window_cls = unsafe { get_class(env, window) };
        let get_attrs = unsafe {
            get_method(
                env,
                window_cls,
                cstr("getAttributes").as_ptr(),
                cstr("()Landroid/view/WindowManager$LayoutParams;").as_ptr(),
            )
        };
        let params = if get_attrs.is_null() || !ok(env) {
            null_mut()
        } else {
            unsafe { call_object(env, window, get_attrs, null_mut()) }
        };
        if !params.is_null() && ok(env) {
            let params_cls = unsafe { get_class(env, params) };
            let rate_field = unsafe {
                get_field(env, params_cls, cstr("preferredRefreshRate").as_ptr(), cstr("F").as_ptr())
            };
            let set_attrs = unsafe {
                get_method(
                    env,
                    window_cls,
                    cstr("setAttributes").as_ptr(),
                    cstr("(Landroid/view/WindowManager$LayoutParams;)V").as_ptr(),
                )
            };
            if !rate_field.is_null() && !set_attrs.is_null() && ok(env) {
                unsafe { set_float(env, params, rate_field, 60.0) };
                let args = [JValue { l: params }];
                unsafe { call_void(env, window, set_attrs, args.as_ptr()) };
                if ok(env) {
                    success = true;
                }
            }
            if !ok(env) {
                unsafe { clear(env) };
            }
            unsafe { delete_local(env, params_cls) };
            unsafe { delete_local(env, params) };
        } else {
            unsafe { clear(env) };
        }
        unsafe { delete_local(env, window_cls) };
        unsafe { delete_local(env, window) };
    } else {
        unsafe { clear(env) };
    }

    unsafe {
        delete_local(env, activity);
        delete_local(env, activity_cls);
    }

    if success {
        crate::log::android_log_info(&format!(
            "Walzer32: frame pacing: 60 Hz window refresh requested, Java limiter disabled (animationInterval {} -> 0)",
            old_interval.unwrap_or(-1)
        ));
    }
    success
}

// ── Runtime frame pacing ────────────────────────────────────────────────────

static EPOCH: OnceLock<Instant> = OnceLock::new();
static LAST_ENTRY_US: AtomicU64 = AtomicU64::new(0);
static PREV_DUR_US: AtomicU64 = AtomicU64::new(0);
/// Time spent outside `nativeRender` between frames (Java `onDrawFrame` tail
/// plus the GL thread's swap), in microseconds. Starts at a typical value and
/// tracks the measured overhead with an EWMA.
static OVERHEAD_US: AtomicU64 = AtomicU64::new(1400);

/// Records the start of a frame and returns its timestamp in microseconds.
pub(crate) fn frame_begin() -> u64 {
    let now = EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64;
    let prev = LAST_ENTRY_US.swap(now, Ordering::Relaxed);
    let prev_dur = PREV_DUR_US.load(Ordering::Relaxed);
    if prev != 0 && prev_dur > 0 && now > prev + prev_dur {
        let overhead = (now - prev - prev_dur).min(5000);
        let cur = OVERHEAD_US.load(Ordering::Relaxed);
        OVERHEAD_US.store((cur * 3 + overhead) / 4, Ordering::Relaxed);
    }
    now
}

/// Sleeps until the current frame's target period has elapsed. The target is
/// the interval the guest requested through `setAnimationInterval`, minus the
/// measured per-frame overhead and a small margin so that sleep overshoot and
/// scheduling jitter still deliver each frame before the next vsync.
pub(crate) fn frame_end(entry_us: u64) {
    let epoch = EPOCH.get_or_init(Instant::now);
    let now_us = epoch.elapsed().as_micros() as u64;
    let interval_us = (walzer32_bridge::frame_interval_ns() / 1000).max(1000);
    let overhead = OVERHEAD_US.load(Ordering::Relaxed).min(interval_us / 2);
    let target_dur = interval_us.saturating_sub(overhead).saturating_sub(250);
    let elapsed = now_us.saturating_sub(entry_us);
    if elapsed < target_dur {
        std::thread::sleep(Duration::from_micros(target_dur - elapsed));
    }
    let exit_us = epoch.elapsed().as_micros() as u64;
    PREV_DUR_US.store(exit_us.saturating_sub(entry_us), Ordering::Relaxed);
}
