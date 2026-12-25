#![allow(dead_code, clippy::vec_box)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::Mutex;
use walzer32_android::{JByteArray, JInt, JObject, JShortArray, JString, JNIEnv};

enum MockObj {
    Str(CString),
    ByteArray(Vec<u8>),
    ShortArray(Vec<i16>),
    IntArray(Vec<i32>),
    FloatArray(Vec<f32>),
}

struct MockState {
    objects: Mutex<Vec<Box<MockObj>>>,
}

#[repr(C)]
struct RawJniEnv {
    functions: *const *const c_void,
    state: *const MockState,
}

unsafe fn state_from_env<'a>(env: JNIEnv) -> &'a MockState {
    let raw = unsafe { &*(env as *const RawJniEnv) };
    unsafe { &*raw.state }
}

unsafe extern "C" fn mock_exception_clear(_env: JNIEnv) {}
unsafe extern "C" fn mock_exception_check(_env: JNIEnv) -> u8 {
    0
}
unsafe extern "C" fn mock_delete_local_ref(_env: JNIEnv, _obj: JObject) {}

unsafe extern "C" fn mock_new_string_utf(env: JNIEnv, utf: *const c_char) -> JString {
    if env.is_null() || utf.is_null() {
        return std::ptr::null_mut();
    }
    let cstr = unsafe { CStr::from_ptr(utf) }.to_owned();
    let state = unsafe { state_from_env(env) };
    let mut obj = Box::new(MockObj::Str(cstr));
    let ptr: *mut MockObj = &mut *obj;
    state.objects.lock().unwrap().push(obj);
    ptr as JString
}

unsafe extern "C" fn mock_get_string_utf_chars(
    _env: JNIEnv,
    s: JString,
    is_copy: *mut u8,
) -> *const c_char {
    if !is_copy.is_null() {
        unsafe { *is_copy = 0 };
    }
    if s.is_null() {
        return std::ptr::null();
    }
    match unsafe { &*(s as *const MockObj) } {
        MockObj::Str(cstr) => cstr.as_ptr(),
        _ => std::ptr::null(),
    }
}

unsafe extern "C" fn mock_release_string_utf_chars(
    _env: JNIEnv,
    _s: JString,
    _chars: *const c_char,
) {
}

unsafe extern "C" fn mock_get_array_length(_env: JNIEnv, arr: JObject) -> JInt {
    if arr.is_null() {
        return 0;
    }
    match unsafe { &*(arr as *const MockObj) } {
        MockObj::ByteArray(v) => v.len() as JInt,
        MockObj::ShortArray(v) => v.len() as JInt,
        MockObj::IntArray(v) => v.len() as JInt,
        MockObj::FloatArray(v) => v.len() as JInt,
        MockObj::Str(_) => 0,
    }
}

unsafe extern "C" fn mock_get_int_array_region(
    _env: JNIEnv, arr: JObject, start: JInt, len: JInt, dst: *mut i32,
) {
    if let MockObj::IntArray(v) = unsafe { &*arr.cast::<MockObj>() } {
        let src = &v[start as usize..(start + len) as usize];
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }
}

unsafe extern "C" fn mock_get_float_array_region(
    _env: JNIEnv, arr: JObject, start: JInt, len: JInt, dst: *mut f32,
) {
    if let MockObj::FloatArray(v) = unsafe { &*arr.cast::<MockObj>() } {
        let src = &v[start as usize..(start + len) as usize];
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }
}

unsafe extern "C" fn mock_get_byte_array_region(
    _env: JNIEnv,
    arr: JByteArray,
    start: JInt,
    len: JInt,
    buf: *mut u8,
) {
    if arr.is_null() || buf.is_null() || start < 0 || len < 0 {
        return;
    }
    if let MockObj::ByteArray(v) = unsafe { &*(arr as *const MockObj) } {
        let s = start as usize;
        let l = len as usize;
        if s + l <= v.len() {
            unsafe { std::ptr::copy_nonoverlapping(v[s..s + l].as_ptr(), buf, l) };
        }
    }
}

unsafe extern "C" fn mock_set_short_array_region(
    _env: JNIEnv,
    arr: JShortArray,
    start: JInt,
    len: JInt,
    buf: *const i16,
) {
    if arr.is_null() || buf.is_null() || start < 0 || len < 0 {
        return;
    }
    if let MockObj::ShortArray(v) = unsafe { &mut *(arr as *mut MockObj) } {
        let s = start as usize;
        let l = len as usize;
        if s + l <= v.len() {
            unsafe { std::ptr::copy_nonoverlapping(buf, v[s..s + l].as_mut_ptr(), l) };
        }
    }
}

pub struct MockJniEnv {
    vtable: Box<[*const c_void; 232]>,
    state: Box<MockState>,
    raw: Box<RawJniEnv>,
}

unsafe impl Send for MockJniEnv {}
unsafe impl Sync for MockJniEnv {}

impl MockJniEnv {
    pub fn new() -> Self {
        let mut vtable = Box::new([std::ptr::null(); 232]);
        vtable[17] = mock_exception_clear as *const c_void;
        vtable[23] = mock_delete_local_ref as *const c_void;
        vtable[167] = mock_new_string_utf as *const c_void;
        vtable[169] = mock_get_string_utf_chars as *const c_void;
        vtable[170] = mock_release_string_utf_chars as *const c_void;
        vtable[171] = mock_get_array_length as *const c_void;
        vtable[200] = mock_get_byte_array_region as *const c_void;
        vtable[203] = mock_get_int_array_region as *const c_void;
        vtable[205] = mock_get_float_array_region as *const c_void;
        vtable[210] = mock_set_short_array_region as *const c_void;
        vtable[228] = mock_exception_check as *const c_void;

        let state = Box::new(MockState {
            objects: Mutex::new(Vec::new()),
        });
        let raw = Box::new(RawJniEnv {
            functions: vtable.as_ptr(),
            state: &*state as *const MockState,
        });
        Self { vtable, state, raw }
    }

    pub fn env_ptr(&self) -> JNIEnv {
        &*self.raw as *const RawJniEnv as JNIEnv
    }

    pub fn new_string(&self, text: &str) -> JString {
        let cstr = CString::new(text).unwrap();
        let mut obj = Box::new(MockObj::Str(cstr));
        let ptr: *mut MockObj = &mut *obj;
        self.state.objects.lock().unwrap().push(obj);
        ptr as JString
    }

    pub fn read_string(&self, s: JString) -> String {
        assert!(!s.is_null(), "expected non-null JString");
        match unsafe { &*(s as *const MockObj) } {
            MockObj::Str(cstr) => cstr.to_string_lossy().into_owned(),
            _ => panic!("JString handle does not refer to string"),
        }
    }

    pub fn new_byte_array(&self, data: &[u8]) -> JByteArray {
        let mut obj = Box::new(MockObj::ByteArray(data.to_vec()));
        let ptr: *mut MockObj = &mut *obj;
        self.state.objects.lock().unwrap().push(obj);
        ptr as JByteArray
    }

    pub fn new_int_array(&self, data: &[i32]) -> JObject {
        let mut obj = Box::new(MockObj::IntArray(data.to_vec()));
        let ptr: *mut MockObj = &mut *obj;
        self.state.objects.lock().unwrap().push(obj);
        ptr.cast()
    }

    pub fn new_float_array(&self, data: &[f32]) -> JObject {
        let mut obj = Box::new(MockObj::FloatArray(data.to_vec()));
        let ptr: *mut MockObj = &mut *obj;
        self.state.objects.lock().unwrap().push(obj);
        ptr.cast()
    }

    pub fn new_short_array(&self, len: usize) -> JShortArray {
        let mut obj = Box::new(MockObj::ShortArray(vec![0i16; len]));
        let ptr: *mut MockObj = &mut *obj;
        self.state.objects.lock().unwrap().push(obj);
        ptr as JShortArray
    }

    pub fn read_short_array(&self, arr: JShortArray) -> Vec<i16> {
        assert!(!arr.is_null(), "expected non-null JShortArray");
        match unsafe { &*(arr as *const MockObj) } {
            MockObj::ShortArray(v) => v.clone(),
            _ => panic!("JShortArray handle does not refer to short[]"),
        }
    }
}
