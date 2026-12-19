//! Forwards the guest's background-music JNI calls to the real host Java
//! activity (`org.cocos2dx.lib.Cocos2dxActivity`), whose `backgroundMusicPlayer`
//! plays the bundled ogg tracks with `android.media.MediaPlayer`.
//!
//! The guest's CocosDenshion layer does not mix music through OpenAL: it calls
//! `preloadBackgroundMusic` / `playBackgroundMusic` / `setBackgroundMusicVolume`
//! and friends on the activity class. The runtime loads inside the same process
//! as that activity, so the cached `JavaVM` lets us invoke the real methods.

use crate::session::Walzer32Session;
use std::ffi::{c_char, c_void, CString};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use walzer32_bridge::jni::HostMusic;

type JNIEnv = *mut c_void;
type JClass = *mut c_void;
type JString = *mut c_void;
type JMethodId = *mut c_void;

const CLASS: &str = "org/cocos2dx/lib/Cocos2dxActivity";
const JNI_VERSION_1_6: i32 = 0x0001_0006;

// JNIEnv function table indices.
const FIND_CLASS: usize = 6;
const EXCEPTION_CLEAR: usize = 17;
const NEW_GLOBAL_REF: usize = 21;
const DELETE_LOCAL_REF: usize = 23;
const GET_STATIC_METHOD_ID: usize = 113;
const CALL_STATIC_BOOLEAN_METHOD_A: usize = 119;
const CALL_STATIC_FLOAT_METHOD_A: usize = 137;
const CALL_STATIC_VOID_METHOD_A: usize = 143;
const NEW_STRING_UTF: usize = 167;
const EXCEPTION_CHECK: usize = 228;

// JavaVM function table indices.
const ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;
const GET_ENV: usize = 6;

#[repr(C)]
union JValue {
    z: u8,
    i: i32,
    f: f32,
    l: *mut c_void,
}

struct AndroidHostMusic {
    vm: usize,
    /// Global reference to `Cocos2dxActivity`; 0 until resolved.
    class_ref: AtomicUsize,
    /// Last volume passed by the guest, returned when the Java query fails.
    volume_bits: AtomicU32,
}

pub(crate) fn install(session: &mut Walzer32Session) {
    let vm = session.host_java_vm;
    if vm == 0 {
        return;
    }
    let class_ref = if session.host_jni_env != 0 {
        unsafe { find_global_class(session.host_jni_env as JNIEnv) }
    } else {
        0
    };
    let backend = std::sync::Arc::new(AndroidHostMusic {
        vm,
        class_ref: AtomicUsize::new(class_ref),
        volume_bits: AtomicU32::new(1.0f32.to_bits()),
    });
    let binding: std::sync::Arc<dyn HostMusic> = backend;
    if let Some(rt) = &session.active_mt_runtime {
        rt.jni.lock().unwrap().host_music = Some(binding);
    } else {
        session.jni.host_music = Some(binding);
    }
}

unsafe fn find_global_class(env: JNIEnv) -> usize {
    if env.is_null() {
        return 0;
    }
    let table = unsafe { *(env as *const *const usize) };
    if table.is_null() {
        return 0;
    }
    let find_class: unsafe extern "C" fn(JNIEnv, *const c_char) -> JClass =
        unsafe { std::mem::transmute(*table.add(FIND_CLASS)) };
    let new_global: unsafe extern "C" fn(JNIEnv, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(*table.add(NEW_GLOBAL_REF)) };
    let delete_local: unsafe extern "C" fn(JNIEnv, *mut c_void) =
        unsafe { std::mem::transmute(*table.add(DELETE_LOCAL_REF)) };
    let exception_check: unsafe extern "C" fn(JNIEnv) -> u8 =
        unsafe { std::mem::transmute(*table.add(EXCEPTION_CHECK)) };
    let exception_clear: unsafe extern "C" fn(JNIEnv) =
        unsafe { std::mem::transmute(*table.add(EXCEPTION_CLEAR)) };

    let Ok(name) = CString::new(CLASS) else {
        return 0;
    };
    if unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
    }
    let local = unsafe { find_class(env, name.as_ptr()) };
    if local.is_null() || unsafe { exception_check(env) } != 0 {
        unsafe { exception_clear(env) };
        return 0;
    }
    let global = unsafe { new_global(env, local) };
    unsafe { delete_local(env, local) };
    global as usize
}

/// Returns the current thread's `JNIEnv`, attaching it to the VM as a daemon
/// if it is a guest worker thread that Java has never seen.
unsafe fn current_env(vm: *mut c_void) -> Option<JNIEnv> {
    let vm_table = unsafe { *(vm as *const *const usize) };
    if vm_table.is_null() {
        return None;
    }
    let get_env: unsafe extern "C" fn(*mut c_void, *mut JNIEnv, i32) -> i32 =
        unsafe { std::mem::transmute(*vm_table.add(GET_ENV)) };
    let attach: unsafe extern "C" fn(*mut c_void, *mut JNIEnv, *mut c_void) -> i32 =
        unsafe { std::mem::transmute(*vm_table.add(ATTACH_CURRENT_THREAD_AS_DAEMON)) };
    let mut env: JNIEnv = null_mut();
    if unsafe { get_env(vm, &mut env, JNI_VERSION_1_6) } != 0 || env.is_null() {
        if unsafe { attach(vm, &mut env, null_mut()) } != 0 || env.is_null() {
            return None;
        }
    }
    Some(env)
}

struct CallEnv {
    env: JNIEnv,
    class: JClass,
}

impl CallEnv {
    unsafe fn check_and_clear(&self) -> bool {
        let table = unsafe { *(self.env as *const *const usize) };
        let check: unsafe extern "C" fn(JNIEnv) -> u8 =
            unsafe { std::mem::transmute(*table.add(EXCEPTION_CHECK)) };
        let clear: unsafe extern "C" fn(JNIEnv) =
            unsafe { std::mem::transmute(*table.add(EXCEPTION_CLEAR)) };
        if unsafe { check(self.env) } != 0 {
            unsafe { clear(self.env) };
            true
        } else {
            false
        }
    }

    unsafe fn method(&self, name: &str, signature: &str) -> Option<JMethodId> {
        let table = unsafe { *(self.env as *const *const usize) };
        let get_static: unsafe extern "C" fn(JNIEnv, JClass, *const c_char, *const c_char) -> JMethodId =
            unsafe { std::mem::transmute(*table.add(GET_STATIC_METHOD_ID)) };
        let name = CString::new(name).ok()?;
        let signature = CString::new(signature).ok()?;
        unsafe { self.check_and_clear() };
        let mid = unsafe { get_static(self.env, self.class, name.as_ptr(), signature.as_ptr()) };
        if mid.is_null() || unsafe { self.check_and_clear() } {
            None
        } else {
            Some(mid)
        }
    }

    unsafe fn call_void(&self, name: &str, signature: &str, args: &mut [JValue]) {
        let Some(mid) = (unsafe { self.method(name, signature) }) else {
            return;
        };
        let table = unsafe { *(self.env as *const *const usize) };
        let call: unsafe extern "C" fn(JNIEnv, JClass, JMethodId, *const JValue) =
            unsafe { std::mem::transmute(*table.add(CALL_STATIC_VOID_METHOD_A)) };
        unsafe { call(self.env, self.class, mid, args.as_ptr()) };
        unsafe { self.check_and_clear() };
    }

    unsafe fn call_boolean(&self, name: &str, signature: &str) -> bool {
        let Some(mid) = (unsafe { self.method(name, signature) }) else {
            return false;
        };
        let table = unsafe { *(self.env as *const *const usize) };
        let call: unsafe extern "C" fn(JNIEnv, JClass, JMethodId, *const JValue) -> u8 =
            unsafe { std::mem::transmute(*table.add(CALL_STATIC_BOOLEAN_METHOD_A)) };
        let result = unsafe { call(self.env, self.class, mid, std::ptr::null()) };
        unsafe { self.check_and_clear() };
        result != 0
    }

    unsafe fn call_float(&self, name: &str, signature: &str) -> Option<f32> {
        let mid = unsafe { self.method(name, signature) }?;
        let table = unsafe { *(self.env as *const *const usize) };
        let call: unsafe extern "C" fn(JNIEnv, JClass, JMethodId, *const JValue) -> f32 =
            unsafe { std::mem::transmute(*table.add(CALL_STATIC_FLOAT_METHOD_A)) };
        let result = unsafe { call(self.env, self.class, mid, std::ptr::null()) };
        unsafe { self.check_and_clear() };
        Some(result)
    }

    unsafe fn new_string(&self, text: &str) -> JString {
        let table = unsafe { *(self.env as *const *const usize) };
        let new_string: unsafe extern "C" fn(JNIEnv, *const c_char) -> JString =
            unsafe { std::mem::transmute(*table.add(NEW_STRING_UTF)) };
        let Ok(cstr) = CString::new(text) else {
            return null_mut();
        };
        unsafe { self.check_and_clear() };
        let s = unsafe { new_string(self.env, cstr.as_ptr()) };
        if unsafe { self.check_and_clear() } {
            return null_mut();
        }
        s
    }

    unsafe fn delete_local(&self, obj: JString) {
        if obj.is_null() {
            return;
        }
        let table = unsafe { *(self.env as *const *const usize) };
        let delete: unsafe extern "C" fn(JNIEnv, *mut c_void) =
            unsafe { std::mem::transmute(*table.add(DELETE_LOCAL_REF)) };
        unsafe { delete(self.env, obj) };
    }
}

impl AndroidHostMusic {
    fn with_call_env<R>(&self, f: impl FnOnce(&CallEnv) -> R) -> Option<R> {
        if self.vm == 0 {
            return None;
        }
        unsafe {
            let env = current_env(self.vm as *mut c_void)?;
            let mut class = self.class_ref.load(Ordering::Acquire) as JClass;
            if class.is_null() {
                let resolved = find_global_class(env);
                if resolved == 0 {
                    return None;
                }
                self.class_ref.store(resolved, Ordering::Release);
                class = resolved as JClass;
            }
            let call_env = CallEnv { env, class };
            Some(f(&call_env))
        }
    }
}

impl HostMusic for AndroidHostMusic {
    fn preload(&self, path: &str) {
        let _ = self.with_call_env(|c| unsafe {
            let s = c.new_string(path);
            if s.is_null() {
                return;
            }
            let mut args = [JValue { l: s }];
            c.call_void("preloadBackgroundMusic", "(Ljava/lang/String;)V", &mut args);
            c.delete_local(s);
        });
    }

    fn play(&self, path: &str, looping: bool) {
        let _ = self.with_call_env(|c| unsafe {
            let s = c.new_string(path);
            if s.is_null() {
                return;
            }
            let mut args = [JValue { l: s }, JValue { z: if looping { 1 } else { 0 } }];
            c.call_void("playBackgroundMusic", "(Ljava/lang/String;Z)V", &mut args);
            c.delete_local(s);
        });
    }

    fn pause(&self) {
        let _ = self.with_call_env(|c| unsafe {
            c.call_void("pauseBackgroundMusic", "()V", &mut []);
        });
    }

    fn resume(&self) {
        let _ = self.with_call_env(|c| unsafe {
            c.call_void("resumeBackgroundMusic", "()V", &mut []);
        });
    }

    fn rewind(&self) {
        let _ = self.with_call_env(|c| unsafe {
            c.call_void("rewindBackgroundMusic", "()V", &mut []);
        });
    }

    fn stop(&self) {
        let _ = self.with_call_env(|c| unsafe {
            c.call_void("stopBackgroundMusic", "()V", &mut []);
        });
    }

    fn set_volume(&self, volume: f32) {
        self.volume_bits.store(volume.to_bits(), Ordering::Relaxed);
        let _ = self.with_call_env(|c| unsafe {
            let mut args = [JValue { f: volume }];
            c.call_void("setBackgroundMusicVolume", "(F)V", &mut args);
        });
    }

    fn volume(&self) -> f32 {
        self.with_call_env(|c| unsafe { c.call_float("getBackgroundMusicVolume", "()F") })
            .flatten()
            .unwrap_or_else(|| f32::from_bits(self.volume_bits.load(Ordering::Relaxed)))
    }

    fn is_playing(&self) -> bool {
        self.with_call_env(|c| unsafe { c.call_boolean("isBackgroundMusicPlaying", "()Z") })
            .unwrap_or(false)
    }
}
