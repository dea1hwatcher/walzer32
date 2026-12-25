//! Cocos2d passes a single pointer on down/up and three Java arrays on move/cancel.
use super::{JFloat, JInt, JLong, JNIEnv, JObject, get_or_init_session};
use crate::session::Walzer32Session;
use walzer32_bridge::{JniBridge, jni_idx};
use walzer32_core::{GuestAddr, Memory};

const SYMBOLS: [&str; 4] = [
    "Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesBegin",
    "Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesEnd",
    "Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesMove",
    "Java_org_cocos2dx_lib_Cocos2dxRenderer_nativeTouchesCancel",
];
const MAX_POINTERS: usize = 32;
const STRIDE: u32 = MAX_POINTERS as u32 * 4;

#[derive(Default)]
struct Batch {
    len: usize,
    ids: [JInt; MAX_POINTERS],
    xs: [JFloat; MAX_POINTERS],
    ys: [JFloat; MAX_POINTERS],
}

impl Batch {
    // Read through the JNIEnv of the calling Java thread. Do not retain local
    // references or reinterpret ART object pointers as guest handles.
    unsafe fn read(env: JNIEnv, ids: JObject, xs: JObject, ys: JObject) -> Option<Self> {
        if env.is_null() || ids.is_null() || xs.is_null() || ys.is_null() {
            return None;
        }
        let table = unsafe { *(env as *const *const usize) };
        if table.is_null() {
            return None;
        }
        let entry = |index: u32| unsafe { *table.add(index as usize) };
        let length: unsafe extern "C" fn(JNIEnv, JObject) -> JInt =
            unsafe { std::mem::transmute(entry(jni_idx::GET_ARRAY_LENGTH)) };
        let exception: unsafe extern "C" fn(JNIEnv) -> u8 =
            unsafe { std::mem::transmute(entry(jni_idx::EXCEPTION_CHECK)) };
        let ints: unsafe extern "C" fn(JNIEnv, JObject, JInt, JInt, *mut JInt) =
            unsafe { std::mem::transmute(entry(jni_idx::GET_INT_ARRAY_REGION)) };
        let floats: unsafe extern "C" fn(JNIEnv, JObject, JInt, JInt, *mut JFloat) =
            unsafe { std::mem::transmute(entry(jni_idx::GET_FLOAT_ARRAY_REGION)) };

        // Stop immediately on a Java exception and leave it pending for ART.
        let n = unsafe { length(env, ids) };
        if unsafe { exception(env) } != 0 || !(1..=MAX_POINTERS as JInt).contains(&n) {
            return None;
        }
        for array in [xs, ys] {
            let size = unsafe { length(env, array) };
            if unsafe { exception(env) } != 0 || size != n {
                return None;
            }
        }
        let mut batch = Self {
            len: n as usize,
            ..Self::default()
        };
        unsafe { ints(env, ids, 0, n, batch.ids.as_mut_ptr()) };
        if unsafe { exception(env) } != 0 {
            return None;
        }
        for (src, dst) in [(xs, &mut batch.xs), (ys, &mut batch.ys)] {
            unsafe { floats(env, src, 0, n, dst.as_mut_ptr()) };
            if unsafe { exception(env) } != 0 {
                return None;
            }
        }
        Some(batch)
    }
}

/// One reusable allocation per session. A drag can produce hundreds of callbacks.
#[derive(Clone, Copy)]
pub(crate) struct GuestArrays {
    base: GuestAddr,
    handles: [u32; 3],
}

impl GuestArrays {
    fn reserve(jni: &mut JniBridge) -> Option<Self> {
        let base = jni.string_heap_cur;
        let end = GuestAddr::new(base.as_u32().checked_add(3 * STRIDE)?);
        if end > jni.string_heap_limit {
            return None;
        }
        let first = jni.next_handle;
        jni.next_handle = first.checked_add(3)?;
        jni.string_heap_cur = end;
        Some(Self {
            base,
            handles: [first, first + 1, first + 2],
        })
    }
}

// Promotion moves the real bridge into SharedGuestRuntime. Release its mutex
// before guest code calls back into JNI, and look it up again after the call.
fn with_bridge<T>(session: &mut Walzer32Session, f: impl FnOnce(&mut JniBridge) -> T) -> T {
    if let Some(rt) = &session.active_mt_runtime {
        let mut jni = rt.jni.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut jni)
    } else {
        f(&mut session.jni)
    }
}

fn dispatch(session: &mut Walzer32Session, action: usize, args: [u32; 3], timestamp: JLong) {
    let Some(info) = session.jni_registry.find_by_symbol(SYMBOLS[action]) else {
        return;
    };
    let addr = info.fn_ptr;
    let env = with_bridge(session, |jni| jni.env_ptr.as_u32());
    // AAPCS32 puts the third payload word at [sp], followed by padding
    // so the jlong starts at [sp + 8] for both JNI signatures.
    let [a, b, c] = args;
    if let Err(err) = session.call_native(
        addr,
        &[
            env,
            1,
            a,
            b,
            c,
            0,
            timestamp as u32,
            (timestamp >> 32) as u32,
        ],
    ) {
        eprintln!("[Walzer32] touch callback {} failed: {:?}", SYMBOLS[action], err);
    }
}

pub(super) fn single(action: usize, id: JInt, x: JFloat, y: JFloat, timestamp: JLong) {
    let Ok(mut guard) = get_or_init_session() else {
        return;
    };
    let Some(session) = guard.as_mut() else {
        return;
    };
    session.on_touch_event(action as u32, x, y, id as u32);
    dispatch(
        session,
        action,
        [id as u32, x.to_bits(), y.to_bits()],
        timestamp,
    );
}

fn forward(session: &mut Walzer32Session, action: usize, batch: &Batch, timestamp: JLong) {
    for i in 0..batch.len {
        session.on_touch_event(action as u32, batch.xs[i], batch.ys[i], batch.ids[i] as u32);
    }
    if session.touch_arrays.is_none() {
        session.touch_arrays = with_bridge(session, GuestArrays::reserve);
    }
    let Some(arrays) = session.touch_arrays else {
        return;
    };
    for i in 0..batch.len {
        let dst = arrays.base.add(i as u32 * 4);
        let mem = &mut session.engine.mem;
        if mem.write_u32(dst, batch.ids[i] as u32).is_err()
            || mem
                .write_u32(dst.add(STRIDE), batch.xs[i].to_bits())
                .is_err()
            || mem
                .write_u32(dst.add(2 * STRIDE), batch.ys[i].to_bits())
                .is_err()
        {
            return;
        }
    }
    with_bridge(session, |jni| {
        for (i, handle) in arrays.handles.into_iter().enumerate() {
            jni.arrays
                .insert(handle, (arrays.base.add(i as u32 * STRIDE), batch.len, 4));
        }
    });
    dispatch(session, action, arrays.handles, timestamp);
    with_bridge(session, |jni| {
        for handle in arrays.handles {
            jni.arrays.remove(&handle);
        }
    });
}

pub(super) unsafe fn multi(
    env: JNIEnv,
    action: usize,
    ids: JObject,
    xs: JObject,
    ys: JObject,
    timestamp: JLong,
) {
    let Some(batch) = (unsafe { Batch::read(env, ids, xs, ys) }) else {
        return;
    };
    let Ok(mut guard) = get_or_init_session() else {
        return;
    };
    let Some(session) = guard.as_mut() else {
        return;
    };
    forward(session, action, &batch, timestamp);
}
