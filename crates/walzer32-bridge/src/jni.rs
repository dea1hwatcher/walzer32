use std::collections::HashMap;
use std::sync::Arc;
use walzer32_core::{GuestAddr, Memory, MemoryError, Reg};

pub const JNI_SVC_MAGIC: u32 = 0x4A0000; // 'J' << 16
// Private return stub after the 250 JNI entries, before the JavaVM table.
const RETURN_FROM_BITMAP: u32 = 250;

pub struct TextBitmap {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Optional binding for the Cocos-style createTextBitmap / nativeInitBitmapDC pair.
pub struct TextBitmapBinding {
    pub class: &'static str,
    pub callback: GuestAddr,
    pub render: Box<dyn Fn(&str, &str, [i32; 4]) -> Option<TextBitmap> + Send + Sync>,
}

/// Host-side background music backend. The guest's CocosDenshion layer does not
/// mix music itself: it calls static methods on `org.cocos2dx.lib.Cocos2dxActivity`
/// that drive a Java `MediaPlayer`. The bridge forwards those calls here so the
/// host can route them to a real player (or drop them, as the default mock did).
pub trait HostMusic: Send + Sync {
    fn preload(&self, path: &str);
    fn play(&self, path: &str, looping: bool);
    fn pause(&self);
    fn resume(&self);
    fn rewind(&self);
    fn stop(&self);
    fn set_volume(&self, volume: f32);
    fn volume(&self) -> f32;
    fn is_playing(&self) -> bool;
}

/// Frame interval requested by the guest through
/// `Cocos2dxRenderer.setAnimationInterval(double)`, in nanoseconds.
/// Defaults to 1/60 s until the guest changes it.
static FRAME_INTERVAL_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(16_666_667);

/// Frame interval requested by the guest in nanoseconds (default 1/60 s).
pub fn frame_interval_ns() -> u64 {
    FRAME_INTERVAL_NS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StaticArgLayout {
    Registers,
    VaList,
    Array,
}

#[allow(dead_code)]
enum StaticArg {
    Int(u32),
    Long(u64),
    Float(f32),
    Double(f64),
    Object(u32),
}

/// Picks the argument layout for a `CallStatic*Method{,V,A}` index.
fn static_arg_layout(func_idx: u32) -> StaticArgLayout {
    match func_idx {
        jni_idx::CALL_STATIC_BOOLEAN_METHOD_V
        | jni_idx::CALL_STATIC_INT_METHOD_V
        | jni_idx::CALL_STATIC_FLOAT_METHOD_V
        | jni_idx::CALL_STATIC_VOID_METHOD_V => StaticArgLayout::VaList,
        jni_idx::CALL_STATIC_BOOLEAN_METHOD_A
        | jni_idx::CALL_STATIC_INT_METHOD_A
        | jni_idx::CALL_STATIC_FLOAT_METHOD_A
        | jni_idx::CALL_STATIC_VOID_METHOD_A => StaticArgLayout::Array,
        _ => StaticArgLayout::Registers,
    }
}

pub const JNI_VERSION_1_1: u32 = 0x00010001;
pub const JNI_VERSION_1_2: u32 = 0x00010002;
pub const JNI_VERSION_1_4: u32 = 0x00010004;
pub const JNI_VERSION_1_6: u32 = 0x00010006;

pub const JNI_OK: u32 = 0;
pub const JNI_ERR: u32 = 0xFFFF_FFFF;
pub const JNI_TRUE: u8 = 1;
pub const JNI_FALSE: u8 = 0;

/// Standard JNI Function Table Indices (per Oracle JNI / Android AOSP spec)
pub mod jni_idx {
    pub const GET_VERSION: u32 = 4;
    pub const DEFINE_CLASS: u32 = 5;
    pub const FIND_CLASS: u32 = 6;
    pub const FROM_REFLECTED_METHOD: u32 = 7;
    pub const FROM_REFLECTED_FIELD: u32 = 8;
    pub const TO_REFLECTED_METHOD: u32 = 9;
    pub const GET_SUPERCLASS: u32 = 10;
    pub const IS_ASSIGNABLE_FROM: u32 = 11;
    pub const TO_REFLECTED_FIELD: u32 = 12;
    pub const THROW: u32 = 13;
    pub const THROW_NEW: u32 = 14;
    pub const EXCEPTION_OCCURRED: u32 = 15;
    pub const EXCEPTION_DESCRIBE: u32 = 16;
    pub const EXCEPTION_CLEAR: u32 = 17;
    pub const FATAL_ERROR: u32 = 18;
    pub const PUSH_LOCAL_FRAME: u32 = 19;
    pub const POP_LOCAL_FRAME: u32 = 20;
    pub const NEW_GLOBAL_REF: u32 = 21;
    pub const DELETE_GLOBAL_REF: u32 = 22;
    pub const DELETE_LOCAL_REF: u32 = 23;
    pub const IS_SAME_OBJECT: u32 = 24;
    pub const NEW_LOCAL_REF: u32 = 25;
    pub const ENSURE_LOCAL_CAPACITY: u32 = 26;
    pub const ALLOC_OBJECT: u32 = 27;
    pub const NEW_OBJECT: u32 = 28;
    pub const NEW_OBJECT_A: u32 = 30;
    pub const GET_OBJECT_CLASS: u32 = 31;
    pub const IS_INSTANCE_OF: u32 = 32;
    pub const GET_METHOD_ID: u32 = 33;
    pub const CALL_OBJECT_METHOD: u32 = 34;
    pub const CALL_BOOLEAN_METHOD: u32 = 37;
    pub const CALL_BYTE_METHOD: u32 = 40;
    pub const CALL_CHAR_METHOD: u32 = 43;
    pub const CALL_SHORT_METHOD: u32 = 46;
    pub const CALL_INT_METHOD: u32 = 49;
    pub const CALL_INT_METHOD_A: u32 = 51;
    pub const CALL_LONG_METHOD: u32 = 52;
    pub const CALL_LONG_METHOD_A: u32 = 54;
    pub const CALL_FLOAT_METHOD: u32 = 55;
    pub const CALL_DOUBLE_METHOD: u32 = 58;
    pub const CALL_VOID_METHOD: u32 = 61;
    pub const CALL_VOID_METHOD_A: u32 = 63;
    pub const CALL_NONVIRTUAL_OBJECT_METHOD: u32 = 64;
    pub const CALL_NONVIRTUAL_INT_METHOD: u32 = 79;
    pub const CALL_NONVIRTUAL_INT_METHOD_A: u32 = 81;
    pub const CALL_NONVIRTUAL_VOID_METHOD: u32 = 91;
    pub const CALL_NONVIRTUAL_VOID_METHOD_A: u32 = 93;
    pub const GET_FIELD_ID: u32 = 94;
    pub const GET_OBJECT_FIELD: u32 = 95;
    pub const GET_BOOLEAN_FIELD: u32 = 96;
    pub const GET_BYTE_FIELD: u32 = 97;
    pub const GET_CHAR_FIELD: u32 = 98;
    pub const GET_SHORT_FIELD: u32 = 99;
    pub const GET_INT_FIELD: u32 = 100;
    pub const GET_LONG_FIELD: u32 = 101;
    pub const GET_FLOAT_FIELD: u32 = 102;
    pub const GET_DOUBLE_FIELD: u32 = 103;
    pub const SET_OBJECT_FIELD: u32 = 104;
    pub const SET_BOOLEAN_FIELD: u32 = 105;
    pub const SET_BYTE_FIELD: u32 = 106;
    pub const SET_CHAR_FIELD: u32 = 107;
    pub const SET_SHORT_FIELD: u32 = 108;
    pub const SET_INT_FIELD: u32 = 109;
    pub const SET_LONG_FIELD: u32 = 110;
    pub const SET_FLOAT_FIELD: u32 = 111;
    pub const SET_DOUBLE_FIELD: u32 = 112;
    pub const GET_STATIC_METHOD_ID: u32 = 113;
    pub const CALL_STATIC_OBJECT_METHOD: u32 = 114;
    pub const CALL_STATIC_BOOLEAN_METHOD: u32 = 117;
    pub const CALL_STATIC_BOOLEAN_METHOD_V: u32 = 118;
    pub const CALL_STATIC_BOOLEAN_METHOD_A: u32 = 119;
    pub const CALL_STATIC_BYTE_METHOD: u32 = 120;
    pub const CALL_STATIC_CHAR_METHOD: u32 = 123;
    pub const CALL_STATIC_SHORT_METHOD: u32 = 126;
    pub const CALL_STATIC_INT_METHOD: u32 = 129;
    pub const CALL_STATIC_INT_METHOD_V: u32 = 130;
    pub const CALL_STATIC_INT_METHOD_A: u32 = 131;
    pub const CALL_STATIC_LONG_METHOD: u32 = 132;
    pub const CALL_STATIC_FLOAT_METHOD: u32 = 135;
    pub const CALL_STATIC_FLOAT_METHOD_V: u32 = 136;
    pub const CALL_STATIC_FLOAT_METHOD_A: u32 = 137;
    pub const CALL_STATIC_DOUBLE_METHOD: u32 = 138;
    pub const CALL_STATIC_VOID_METHOD: u32 = 141;
    pub const CALL_STATIC_VOID_METHOD_V: u32 = 142;
    pub const CALL_STATIC_VOID_METHOD_A: u32 = 143;
    pub const GET_STATIC_FIELD_ID: u32 = 144;
    pub const GET_STATIC_OBJECT_FIELD: u32 = 145;
    pub const GET_STATIC_BOOLEAN_FIELD: u32 = 146;
    pub const GET_STATIC_BYTE_FIELD: u32 = 147;
    pub const GET_STATIC_CHAR_FIELD: u32 = 148;
    pub const GET_STATIC_SHORT_FIELD: u32 = 149;
    pub const GET_STATIC_INT_FIELD: u32 = 150;
    pub const GET_STATIC_LONG_FIELD: u32 = 151;
    pub const GET_STATIC_FLOAT_FIELD: u32 = 152;
    pub const GET_STATIC_DOUBLE_FIELD: u32 = 153;
    pub const SET_STATIC_OBJECT_FIELD: u32 = 154;
    pub const SET_STATIC_BOOLEAN_FIELD: u32 = 155;
    pub const SET_STATIC_INT_FIELD: u32 = 159;
    pub const SET_STATIC_LONG_FIELD: u32 = 160;
    pub const NEW_STRING: u32 = 163;
    pub const GET_STRING_LENGTH: u32 = 164;
    pub const GET_STRING_CHARS: u32 = 165;
    pub const RELEASE_STRING_CHARS: u32 = 166;
    pub const NEW_STRING_UTF: u32 = 167;
    pub const GET_STRING_UTF_LENGTH: u32 = 168;
    pub const GET_STRING_UTF_CHARS: u32 = 169;
    pub const RELEASE_STRING_UTF_CHARS: u32 = 170;
    pub const GET_ARRAY_LENGTH: u32 = 171;
    pub const NEW_OBJECT_ARRAY: u32 = 172;
    pub const GET_OBJECT_ARRAY_ELEMENT: u32 = 173;
    pub const SET_OBJECT_ARRAY_ELEMENT: u32 = 174;
    pub const NEW_BOOLEAN_ARRAY: u32 = 175;
    pub const NEW_BYTE_ARRAY: u32 = 176;
    pub const NEW_CHAR_ARRAY: u32 = 177;
    pub const NEW_SHORT_ARRAY: u32 = 178;
    pub const NEW_INT_ARRAY: u32 = 179;
    pub const NEW_LONG_ARRAY: u32 = 180;
    pub const NEW_FLOAT_ARRAY: u32 = 181;
    pub const NEW_DOUBLE_ARRAY: u32 = 182;
    pub const GET_BOOLEAN_ARRAY_ELEMENTS: u32 = 183;
    pub const GET_BYTE_ARRAY_ELEMENTS: u32 = 184;
    pub const GET_CHAR_ARRAY_ELEMENTS: u32 = 185;
    pub const GET_SHORT_ARRAY_ELEMENTS: u32 = 186;
    pub const GET_INT_ARRAY_ELEMENTS: u32 = 187;
    pub const GET_LONG_ARRAY_ELEMENTS: u32 = 188;
    pub const GET_FLOAT_ARRAY_ELEMENTS: u32 = 189;
    pub const GET_DOUBLE_ARRAY_ELEMENTS: u32 = 190;
    pub const RELEASE_BOOLEAN_ARRAY_ELEMENTS: u32 = 191;
    pub const RELEASE_BYTE_ARRAY_ELEMENTS: u32 = 192;
    pub const RELEASE_CHAR_ARRAY_ELEMENTS: u32 = 193;
    pub const RELEASE_SHORT_ARRAY_ELEMENTS: u32 = 194;
    pub const RELEASE_INT_ARRAY_ELEMENTS: u32 = 195;
    pub const RELEASE_LONG_ARRAY_ELEMENTS: u32 = 196;
    pub const RELEASE_FLOAT_ARRAY_ELEMENTS: u32 = 197;
    pub const RELEASE_DOUBLE_ARRAY_ELEMENTS: u32 = 198;
    pub const GET_BOOLEAN_ARRAY_REGION: u32 = 199;
    pub const GET_BYTE_ARRAY_REGION: u32 = 200;
    pub const GET_INT_ARRAY_REGION: u32 = 203;
    pub const GET_FLOAT_ARRAY_REGION: u32 = 205;
    pub const SET_BOOLEAN_ARRAY_REGION: u32 = 207;
    pub const SET_BYTE_ARRAY_REGION: u32 = 208;
    pub const SET_INT_ARRAY_REGION: u32 = 211;
    pub const REGISTER_NATIVES: u32 = 215;
    pub const UNREGISTER_NATIVES: u32 = 216;
    pub const MONITOR_ENTER: u32 = 217;
    pub const MONITOR_EXIT: u32 = 218;
    pub const GET_JAVA_VM: u32 = 219;
    pub const GET_PRIMITIVE_ARRAY_CRITICAL: u32 = 222;
    pub const RELEASE_PRIMITIVE_ARRAY_CRITICAL: u32 = 223;
    pub const GET_STRING_CRITICAL: u32 = 224;
    pub const RELEASE_STRING_CRITICAL: u32 = 225;
    pub const NEW_WEAK_GLOBAL_REF: u32 = 226;
    pub const DELETE_WEAK_GLOBAL_REF: u32 = 227;
    pub const EXCEPTION_CHECK: u32 = 228;
    pub const NEW_DIRECT_BYTE_BUFFER: u32 = 229;
    pub const GET_DIRECT_BUFFER_ADDRESS: u32 = 230;
    pub const GET_DIRECT_BUFFER_CAPACITY: u32 = 231;
}

/// JavaVM Function Table Indices
pub mod vm_idx {
    pub const DESTROY_JAVA_VM: u32 = 3;
    pub const ATTACH_CURRENT_THREAD: u32 = 4;
    pub const DETACH_CURRENT_THREAD: u32 = 5;
    pub const GET_ENV: u32 = 6;
    pub const ATTACH_CURRENT_THREAD_AS_DAEMON: u32 = 7;
}

#[derive(Debug, Clone)]
pub struct RegisteredNativeMethod {
    pub name: String,
    pub signature: String,
    pub fn_ptr: GuestAddr,
}

#[derive(Debug, Clone, PartialEq)]
pub enum JniValue {
    Boolean(bool),
    Byte(i8),
    Char(u16),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Object(u32),
}

#[derive(Debug, Clone)]
pub struct MethodDescriptor {
    pub class_handle: u32,
    pub name: String,
    pub signature: String,
    pub is_static: bool,
}

#[derive(Debug, Clone)]
pub struct FieldDescriptor {
    pub class_handle: u32,
    pub name: String,
    pub signature: String,
    pub is_static: bool,
}

#[derive(Debug, Clone)]
pub struct PendingNativeRegistration {
    pub class_name: String,
    pub method: RegisteredNativeMethod,
}

#[derive(Debug, Clone)]
pub struct DirectBufferInfo {
    pub addr: GuestAddr,
    pub capacity: usize,
}

/// Configuration of a bridged `android.media.AudioTrack` object (used by the
/// OpenAL audiotrack backend to feed decoded PCM through JNI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioTrackConfig {
    pub sample_rate: u32,
    pub channels: u16,
    pub bytes_per_sample: u16,
    pub buffer_bytes: usize,
}

/// Side effects of `android.media.AudioTrack` JNI calls, applied by the guest
/// thread loop to the audio bridge after the JNI lock is released.
#[derive(Debug, Clone)]
pub enum AudioTrackEvent {
    Play,
    Pause,
    Stop,
    Write { config: AudioTrackConfig, data: Vec<u8> },
}

/// Manages JNI 32-bit environment, object handles, and JNI function trampolines
pub struct JniBridge {
    pub env_ptr: GuestAddr,
    pub interface_table_addr: GuestAddr,
    pub jni_stubs_addr: GuestAddr,

    pub vm_ptr: GuestAddr,
    pub vm_table_addr: GuestAddr,
    pub vm_stubs_addr: GuestAddr,

    /// Handle tables for objects, classes, strings, and methods
    pub next_handle: u32,
    pub strings: HashMap<u32, String>,
    pub string_addrs: HashMap<u32, GuestAddr>,
    pub utf16_string_addrs: HashMap<u32, GuestAddr>,
    pub classes: HashMap<String, u32>,
    pub methods: HashMap<u32, MethodDescriptor>,
    pub field_descriptors: HashMap<u32, FieldDescriptor>,
    pub field_id_cache: HashMap<(u32, String, String, bool), u32>,
    pub field_values: HashMap<(u32, u32), JniValue>,
    pub global_refs: HashMap<u32, u32>,
    pub local_refs: HashMap<u32, u32>,
    pub registered_natives: Vec<RegisteredNativeMethod>,
    pub pending_registrations: Vec<PendingNativeRegistration>,
    pub host_objects: HashMap<u32, usize>,
    pub host_object_to_guest: HashMap<usize, u32>,
    pub string_heap_cur: GuestAddr,
    pub string_heap_limit: GuestAddr,
    pub pending_exception: u32,
    /// Byte/Primitive arrays: handle -> (GuestAddr, element_count, element_size)
    pub arrays: HashMap<u32, (GuestAddr, usize, usize)>,
    pub text_bitmap: Option<TextBitmapBinding>,
    // The guest callback consumes these temporary byte[] via GetByteArrayRegion.
    bitmap_pixels: HashMap<u32, Vec<u8>>,
    pub direct_buffers: HashMap<u32, DirectBufferInfo>,
    pub audio_tracks: HashMap<u32, AudioTrackConfig>,
    pub audio_track_events: Vec<AudioTrackEvent>,
    /// Host backend for the Cocos2dx background-music static methods.
    pub host_music: Option<Arc<dyn HostMusic>>,
    pub local_frames: Vec<Vec<u32>>,
    pub weak_global_refs: HashMap<u32, u32>,
    pub package_name: String,
    pub app_label: String,
    pub version_name: String,
    pub app_data_dir: String,
    pub apk_path: String,
    pub documents_dir: String,
    pub tmp_dir: String,
}

impl JniBridge {
    pub fn new(base: GuestAddr) -> Self {
        let env_ptr = base;
        let interface_table_addr = base.add(4);
        let jni_stubs_addr = base.add(1024);

        let vm_ptr = base.add(3072);
        let vm_table_addr = base.add(3076);
        let vm_stubs_addr = base.add(3140);

        let string_heap_cur = base.add(4096);
        let string_heap_limit = base.add(0x10_0000);

        let mut bridge = Self {
            env_ptr,
            interface_table_addr,
            jni_stubs_addr,
            vm_ptr,
            vm_table_addr,
            vm_stubs_addr,
            next_handle: 100,
            strings: HashMap::new(),
            string_addrs: HashMap::new(),
            utf16_string_addrs: HashMap::new(),
            classes: HashMap::new(),
            methods: HashMap::new(),
            field_descriptors: HashMap::new(),
            field_id_cache: HashMap::new(),
            field_values: HashMap::new(),
            global_refs: HashMap::new(),
            local_refs: HashMap::new(),
            local_frames: vec![Vec::new()],
            weak_global_refs: HashMap::new(),
            registered_natives: Vec::new(),
            pending_registrations: Vec::new(),
            host_objects: HashMap::new(),
            host_object_to_guest: HashMap::new(),
            string_heap_cur,
            string_heap_limit,
            pending_exception: 0,
            arrays: HashMap::new(),
            text_bitmap: None,
            bitmap_pixels: HashMap::new(),
            direct_buffers: HashMap::new(),
            audio_tracks: HashMap::new(),
            audio_track_events: Vec::new(),
            host_music: None,
            package_name: "com.walzer32.app".to_string(),
            app_label: "Walzer32 App".to_string(),
            version_name: "1.0".to_string(),
            app_data_dir: "/data/data/com.walzer32.app/files".to_string(),
            apk_path: String::new(),
            documents_dir: "/data/data/com.walzer32.app/files".to_string(),
            tmp_dir: "/data/data/com.walzer32.app/cache".to_string(),
        };

        bridge.init_default_environment();
        bridge
    }

    fn init_default_environment(&mut self) {
        // Pre-intern standard Android/Java classes
        self.intern_class("java/lang/Class".to_string());
        self.intern_class("java/lang/String".to_string());
        self.intern_class("java/lang/Object".to_string());
        self.intern_class("android/app/Activity".to_string());
        self.intern_class("android/content/Context".to_string());
        self.intern_class("android/os/Build".to_string());
        self.intern_class("android/os/Build$VERSION".to_string());
    }

    /// Initializes JNIEnv and JavaVM tables in guest memory
    pub fn install(&self, mem: &mut impl Memory) -> Result<(), MemoryError> {
        // 1. Write env_ptr -> interface_table_addr
        mem.write_u32(self.env_ptr, self.interface_table_addr.as_u32())?;

        // 2. Populate 250 JNI function entries
        for idx in 0..250u32 {
            let stub_addr = self.jni_stubs_addr.add(idx * 8);
            let table_entry = self.interface_table_addr.add(idx * 4);

            mem.write_u32(table_entry, stub_addr.as_u32())?;

            // Stub: SVC #(JNI_SVC_MAGIC | idx); BX lr
            let svc_code = 0xEF00_0000 | (JNI_SVC_MAGIC | idx);
            let bx_lr = 0xE12F_FF1E;
            mem.write_u32(stub_addr, svc_code)?;
            mem.write_u32(stub_addr.add(4), bx_lr)?;
        }

        let resume = self.jni_stubs_addr.add(RETURN_FROM_BITMAP * 8);
        mem.write_u32(resume, 0xEF00_0000 | JNI_SVC_MAGIC | RETURN_FROM_BITMAP)?;
        mem.write_u32(resume.add(4), 0xE12F_FF1E)?; // BX lr

        // 3. Write vm_ptr -> vm_table_addr
        mem.write_u32(self.vm_ptr, self.vm_table_addr.as_u32())?;

        // 4. Populate JavaVM entries
        for idx in 0..16u32 {
            let stub_addr = self.vm_stubs_addr.add(idx * 8);
            let table_entry = self.vm_table_addr.add(idx * 4);

            mem.write_u32(table_entry, stub_addr.as_u32())?;

            // Stub: SVC #(JNI_SVC_MAGIC | 0x8000 | idx); BX lr
            let svc_code = 0xEF00_0000 | (JNI_SVC_MAGIC | 0x8000 | idx);
            let bx_lr = 0xE12F_FF1E;
            mem.write_u32(stub_addr, svc_code)?;
            mem.write_u32(stub_addr.add(4), bx_lr)?;
        }

        Ok(())
    }

    /// Registers a field value on an object or class
    pub fn set_field_value(&mut self, target: u32, field_id: u32, value: JniValue) {
        self.field_values.insert((target, field_id), value);
    }

    /// Retrieves a field value
    pub fn get_field_value(&self, target: u32, field_id: u32) -> Option<&JniValue> {
        self.field_values.get(&(target, field_id))
    }

    /// Handles a JNI or JavaVM SVC call
    pub fn handle_svc(
        &mut self,
        svc_imm: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        if (svc_imm & 0xFF0000) != JNI_SVC_MAGIC {
            return Ok(false);
        }

        let is_vm = (svc_imm & 0x8000) != 0;
        let func_idx = svc_imm & 0x7FFF;

        if is_vm {
            self.handle_vm_call(func_idx, cpu, mem)
        } else {
            self.handle_jni_call(func_idx, cpu, mem)
        }
    }

    fn handle_vm_call(
        &mut self,
        func_idx: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        match func_idx {
            vm_idx::GET_ENV => {
                let env_out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if env_out_ptr.as_u32() != 0 {
                    mem.write_u32(env_out_ptr, self.env_ptr.as_u32())?;
                }
                cpu.set_reg(Reg::R0, JNI_OK);
            }
            vm_idx::ATTACH_CURRENT_THREAD | vm_idx::ATTACH_CURRENT_THREAD_AS_DAEMON => {
                let env_out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if env_out_ptr.as_u32() != 0 {
                    mem.write_u32(env_out_ptr, self.env_ptr.as_u32())?;
                }
                cpu.set_reg(Reg::R0, JNI_OK);
            }
            vm_idx::DETACH_CURRENT_THREAD => {
                cpu.set_reg(Reg::R0, JNI_OK);
            }
            _ => {
                cpu.set_reg(Reg::R0, JNI_OK);
            }
        }
        Ok(true)
    }

    fn start_text_bitmap(
        &mut self,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        let Some(binding) = &self.text_bitmap else { return Ok(false) };
        let Some(method) = self.methods.get(&cpu.reg(Reg::R2)) else { return Ok(false) };
        if !method.is_static || method.name != "createTextBitmap"
            || method.signature != "(Ljava/lang/String;Ljava/lang/String;IIII)V"
            || self.classes.get(binding.class) != Some(&method.class_handle)
            || cpu.reg(Reg::R1) != method.class_handle
        {
            return Ok(false);
        }
        // AAPCS32 varargs: r3 holds the first String, the rest are stack words.
        let sp = GuestAddr::new(cpu.sp());
        let Some(text) = self.strings.get(&cpu.reg(Reg::R3)) else { return Ok(false) };
        let Some(font) = self.strings.get(&mem.read_u32(sp)?) else { return Ok(false) };
        let mut args = [0; 4];
        for (i, arg) in args.iter_mut().enumerate() {
            *arg = mem.read_u32(sp.add(4 + i as u32 * 4))? as i32;
        }
        let Some(frame) = cpu.sp().checked_sub(8) else { return Ok(false) };
        let Some(image) = (binding.render)(text, font, args) else { return Ok(false) };
        let len = image.width.checked_mul(image.height).and_then(|n| n.checked_mul(4));
        if image.pixels.is_empty() || len.map(|n| n as usize) != Some(image.pixels.len()) {
            return Ok(false);
        }
        // Continue on the current guest thread. Recursing into the host session
        // here would acquire its lock twice while the Java call is in progress.
        let handle = self.next_handle;
        mem.write_u32(GuestAddr::new(frame), handle)?;
        mem.write_u32(GuestAddr::new(frame + 4), cpu.lr())?;
        self.next_handle += 1;
        self.bitmap_pixels.insert(handle, image.pixels);
        cpu.set_sp(frame);
        cpu.set_reg(Reg::R0, self.env_ptr.as_u32());
        cpu.set_reg(Reg::R2, image.width);
        cpu.set_reg(Reg::R3, image.height);
        cpu.set_lr(self.jni_stubs_addr.add(RETURN_FROM_BITMAP * 8).as_u32());
        let target = binding.callback.as_u32();
        cpu.set_thumb(target & 1 != 0);
        cpu.set_pc(GuestAddr::new(target & !1));
        Ok(true)
    }

    /// How a static JNI method's arguments are laid out in guest memory.
    fn read_static_args(
        layout: StaticArgLayout,
        signature: &str,
        cpu: &walzer32_core::CpuState,
        mem: &impl Memory,
    ) -> Result<Vec<StaticArg>, MemoryError> {
        // Parse parameter type descriptors between '(' and ')'.
        let bytes = signature.as_bytes();
        let mut params = Vec::new();
        let mut i = 1;
        while i < bytes.len() && bytes[i] != b')' {
            match bytes[i] {
                b'[' => {
                    while i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'L' {
                        while i < bytes.len() && bytes[i] != b';' {
                            i += 1;
                        }
                    }
                    i += 1;
                    params.push(b'L');
                }
                b'L' => {
                    while i < bytes.len() && bytes[i] != b';' {
                        i += 1;
                    }
                    i += 1;
                    params.push(b'L');
                }
                c => {
                    params.push(c);
                    i += 1;
                }
            }
        }

        let sp = GuestAddr::new(cpu.sp());
        let ap = GuestAddr::new(cpu.reg(Reg::R3));
        let read_word = |index: usize| -> Result<u32, MemoryError> {
            match layout {
                // `CallStatic*Method`: r3 holds the first vararg, the rest live on the stack.
                StaticArgLayout::Registers => {
                    if index == 0 {
                        Ok(cpu.reg(Reg::R3))
                    } else {
                        mem.read_u32(sp.add((index as u32 - 1) * 4))
                    }
                }
                // `CallStatic*MethodV`: r3 is the va_list pointer; slot 0 holds the saved
                // r3 word, and the caller's stack arguments follow contiguously.
                StaticArgLayout::VaList => mem.read_u32(ap.add(index as u32 * 4)),
                // `CallStatic*MethodA`: r3 points to an array of 8-byte jvalues.
                StaticArgLayout::Array => mem.read_u32(ap.add(index as u32 * 8)),
            }
        };

        let mut args = Vec::with_capacity(params.len());
        let mut word = 0usize;
        for (param_index, &ty) in params.iter().enumerate() {
            if layout == StaticArgLayout::Array {
                let lo = read_word(param_index)?;
                let hi = mem.read_u32(ap.add(param_index as u32 * 8 + 4))?;
                args.push(match ty {
                    b'Z' | b'B' | b'C' | b'S' | b'I' => StaticArg::Int(lo),
                    b'J' => StaticArg::Long(((hi as u64) << 32) | lo as u64),
                    b'F' => StaticArg::Float(f32::from_bits(lo)),
                    b'D' => StaticArg::Double(f64::from_bits(((hi as u64) << 32) | lo as u64)),
                    _ => StaticArg::Object(lo),
                });
                continue;
            }
            match ty {
                b'Z' | b'B' | b'C' | b'S' | b'I' => {
                    args.push(StaticArg::Int(read_word(word)?));
                    word += 1;
                }
                // 64-bit values (and floats, which varargs promote to double) are 8-byte
                // aligned; slot 0 is the saved r3 word, so odd slots are 8-byte aligned.
                b'J' | b'D' | b'F' => {
                    if word % 2 == 0 {
                        word += 1;
                    }
                    let lo = read_word(word)? as u64;
                    let hi = read_word(word + 1)? as u64;
                    let bits = (hi << 32) | lo;
                    args.push(match ty {
                        b'J' => StaticArg::Long(bits),
                        b'D' => StaticArg::Double(f64::from_bits(bits)),
                        _ => StaticArg::Float(f64::from_bits(bits) as f32),
                    });
                    word += 2;
                }
                _ => {
                    args.push(StaticArg::Object(read_word(word)?));
                    word += 1;
                }
            }
        }
        Ok(args)
    }

    /// Forwards the CocosDenshion background-music static methods on
    /// `org.cocos2dx.lib.Cocos2dxActivity` to the host music backend.
    /// Returns false when the call is not one of those methods (or no backend
    /// is installed) so the regular mock handling applies.
    fn dispatch_host_music(
        &mut self,
        layout: StaticArgLayout,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        let method_id = cpu.reg(Reg::R2);
        let Some(desc) = self.methods.get(&method_id) else {
            return Ok(false);
        };
        if self.class_name_for_handle(desc.class_handle) != Some("org/cocos2dx/lib/Cocos2dxActivity") {
            return Ok(false);
        }
        let name = desc.name.clone();
        if !matches!(
            name.as_str(),
            "preloadBackgroundMusic"
                | "playBackgroundMusic"
                | "setBackgroundMusicVolume"
                | "getBackgroundMusicVolume"
                | "pauseBackgroundMusic"
                | "resumeBackgroundMusic"
                | "rewindBackgroundMusic"
                | "stopBackgroundMusic"
                | "isBackgroundMusicPlaying"
        ) {
            return Ok(false);
        }
        let Some(music) = self.host_music.clone() else {
            return Ok(false);
        };
        let signature = desc.signature.clone();
        let args = Self::read_static_args(layout, &signature, cpu, mem)?;
        match name.as_str() {
            "preloadBackgroundMusic" => {
                if let Some(StaticArg::Object(handle)) = args.first() {
                    if let Some(path) = self.strings.get(handle).cloned() {
                        music.preload(&path);
                    }
                }
            }
            "playBackgroundMusic" => {
                let path = match args.first() {
                    Some(StaticArg::Object(handle)) => self.strings.get(handle).cloned().unwrap_or_default(),
                    _ => String::new(),
                };
                let looping = matches!(args.get(1), Some(StaticArg::Int(v)) if *v != 0);
                music.play(&path, looping);
            }
            "setBackgroundMusicVolume" => {
                let volume = match args.first() {
                    Some(StaticArg::Float(v)) => *v,
                    Some(StaticArg::Double(v)) => *v as f32,
                    _ => 0.0,
                };
                music.set_volume(volume);
            }
            "getBackgroundMusicVolume" => {
                cpu.set_reg(Reg::R0, music.volume().to_bits());
            }
            "pauseBackgroundMusic" => music.pause(),
            "resumeBackgroundMusic" => music.resume(),
            "rewindBackgroundMusic" => music.rewind(),
            "stopBackgroundMusic" => music.stop(),
            "isBackgroundMusicPlaying" => {
                cpu.set_reg(Reg::R0, if music.is_playing() { JNI_TRUE as u32 } else { JNI_FALSE as u32 });
            }
            _ => {}
        }
        Ok(true)
    }

    /// Captures `org.cocos2dx.lib.Cocos2dxRenderer.setAnimationInterval(double)`
    /// so the runtime can pace frames at the interval the game asked for.
    fn dispatch_frame_interval(
        &mut self,
        layout: StaticArgLayout,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        let method_id = cpu.reg(Reg::R2);
        let Some(desc) = self.methods.get(&method_id) else {
            return Ok(false);
        };
        if desc.name != "setAnimationInterval"
            || self.class_name_for_handle(desc.class_handle) != Some("org/cocos2dx/lib/Cocos2dxRenderer")
        {
            return Ok(false);
        }
        let signature = desc.signature.clone();
        let args = Self::read_static_args(layout, &signature, cpu, mem)?;
        if let Some(StaticArg::Double(seconds)) = args.first() {
            let ns = (*seconds * 1e9).round();
            if ns.is_finite() && ns >= 1_000_000.0 && ns <= 1_000_000_000.0 {
                FRAME_INTERVAL_NS.store(ns as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(true)
    }

    fn handle_jni_call(
        &mut self,
        func_idx: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        match func_idx {
            // ── Version & JavaVM ───────────────────────────────────────────────
            jni_idx::GET_VERSION => {
                cpu.set_reg(Reg::R0, JNI_VERSION_1_6);
            }
            jni_idx::GET_JAVA_VM => {
                let vm_out_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if vm_out_ptr.as_u32() != 0 {
                    mem.write_u32(vm_out_ptr, self.vm_ptr.as_u32())?;
                }
                cpu.set_reg(Reg::R0, JNI_OK);
            }

            // ── Class lookup ───────────────────────────────────────────────────
            jni_idx::FIND_CLASS => {
                let name_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let name = Self::read_c_string(mem, name_addr)?;
                let handle = self.intern_class(name);
                cpu.set_reg(Reg::R0, handle);
            }
            jni_idx::GET_OBJECT_CLASS => {
                let handle = self.next_handle;
                self.next_handle += 1;
                cpu.set_reg(Reg::R0, handle);
            }
            jni_idx::IS_ASSIGNABLE_FROM | jni_idx::IS_INSTANCE_OF => {
                cpu.set_reg(Reg::R0, 1); // JNI_TRUE
            }

            // ── Method IDs ────────────────────────────────────────────────────
            jni_idx::GET_METHOD_ID | jni_idx::GET_STATIC_METHOD_ID => {
                let clazz = cpu.reg(Reg::R1);
                let name_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let sig_addr = GuestAddr::new(cpu.reg(Reg::R3));

                let name = Self::read_c_string(mem, name_addr)?;
                let signature = Self::read_c_string(mem, sig_addr)?;

                let method_id = self.next_handle;
                self.next_handle += 1;

                self.methods.insert(
                    method_id,
                    MethodDescriptor {
                        class_handle: clazz,
                        name,
                        signature,
                        is_static: func_idx == jni_idx::GET_STATIC_METHOD_ID,
                    },
                );

                cpu.set_reg(Reg::R0, method_id);
            }

            // ── Method Invocation Thunks ──────────────────────────────────────
            jni_idx::CALL_OBJECT_METHOD | jni_idx::CALL_STATIC_OBJECT_METHOD => {
                let method_id = cpu.reg(Reg::R2);
                let result = if let Some(desc) = self.methods.get(&method_id) {
                    if desc.name == "getPackageName" {
                        self.intern_string(self.package_name.clone())
                    } else if desc.name == "getPackageDir" {
                        self.intern_string(self.apk_path.clone())
                    } else if desc.name == "getDocumentsDir" || desc.name == "getFilesDir" {
                        self.intern_string(self.documents_dir.clone())
                    } else if desc.name == "getTmpDir" || desc.name == "getCacheDir" {
                        self.intern_string(self.tmp_dir.clone())
                    } else if desc.name == "getAppLabel" {
                        self.intern_string(self.app_label.clone())
                    } else if desc.name == "getVersionName" {
                        self.intern_string(self.version_name.clone())
                    } else if desc.name == "getAbsolutePath" || desc.name == "getPath" {
                        self.intern_string(self.app_data_dir.clone())
                    } else if desc.signature.ends_with("Ljava/lang/String;") {
                        self.intern_string(String::new())
                    } else {
                        // Return dummy valid object handle
                        let handle = self.next_handle;
                        self.next_handle += 1;
                        handle
                    }
                } else {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    handle
                };
                cpu.set_reg(Reg::R0, result);
            }
            jni_idx::CALL_BOOLEAN_METHOD => {
                cpu.set_reg(Reg::R0, 1); // JNI_TRUE
            }
            jni_idx::CALL_STATIC_BOOLEAN_METHOD
            | jni_idx::CALL_STATIC_BOOLEAN_METHOD_V
            | jni_idx::CALL_STATIC_BOOLEAN_METHOD_A => {
                let layout = static_arg_layout(func_idx);
                if !self.dispatch_host_music(layout, cpu, mem)? {
                    cpu.set_reg(Reg::R0, 1); // JNI_TRUE
                }
            }
            jni_idx::CALL_BYTE_METHOD | jni_idx::CALL_CHAR_METHOD | jni_idx::CALL_SHORT_METHOD => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_INT_METHOD | jni_idx::CALL_INT_METHOD_A => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_STATIC_INT_METHOD => {
                let method_id = cpu.reg(Reg::R2);
                let result = if self.methods.get(&method_id).is_some_and(|d| d.name == "getMinBufferSize") {
                    // getMinBufferSize(sampleRate, channelConfig, audioFormat) -> bytes
                    let sample_rate = cpu.reg(Reg::R3).clamp(8000, 192_000);
                    let sp = GuestAddr::new(cpu.sp());
                    let channel_cfg = mem.read_u32(sp)?;
                    let format = mem.read_u32(sp.add(4))?;
                    let channels: u32 = if channel_cfg == 2 || channel_cfg == 4 { 1 } else { 2 };
                    let bytes_per_sample: u32 = match format {
                        3 => 1, // ENCODING_PCM_8BIT
                        4 => 4, // ENCODING_PCM_FLOAT
                        _ => 2, // ENCODING_PCM_16BIT
                    };
                    let frame = channels * bytes_per_sample;
                    // 50 ms of audio, rounded up to whole frames.
                    let frames = (sample_rate * 50 / 1000).max(256);
                    frames * frame
                } else {
                    0
                };
                cpu.set_reg(Reg::R0, result);
            }
            jni_idx::CALL_STATIC_INT_METHOD_V | jni_idx::CALL_STATIC_INT_METHOD_A => {
                let layout = static_arg_layout(func_idx);
                if !self.dispatch_host_music(layout, cpu, mem)? {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::CALL_LONG_METHOD | jni_idx::CALL_LONG_METHOD_A | jni_idx::CALL_STATIC_LONG_METHOD => {
                cpu.set_reg(Reg::R0, 0);
                cpu.set_reg(Reg::R1, 0);
            }
            jni_idx::CALL_FLOAT_METHOD => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_STATIC_FLOAT_METHOD
            | jni_idx::CALL_STATIC_FLOAT_METHOD_V
            | jni_idx::CALL_STATIC_FLOAT_METHOD_A => {
                let layout = static_arg_layout(func_idx);
                if !self.dispatch_host_music(layout, cpu, mem)? {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::CALL_DOUBLE_METHOD | jni_idx::CALL_STATIC_DOUBLE_METHOD => {
                cpu.set_reg(Reg::R0, 0);
                cpu.set_reg(Reg::R1, 0);
            }
            jni_idx::CALL_STATIC_VOID_METHOD if self.start_text_bitmap(cpu, mem)? => {}
            RETURN_FROM_BITMAP => {
                let sp = GuestAddr::new(cpu.sp());
                let handle = mem.read_u32(sp)?;
                let lr = mem.read_u32(sp.add(4))?;
                if self.bitmap_pixels.remove(&handle).is_some() {
                    cpu.set_sp(sp.add(8).as_u32());
                    cpu.set_lr(lr);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_STATIC_VOID_METHOD
            | jni_idx::CALL_STATIC_VOID_METHOD_V
            | jni_idx::CALL_STATIC_VOID_METHOD_A => {
                let layout = static_arg_layout(func_idx);
                if !self.dispatch_host_music(layout, cpu, mem)?
                    && !self.dispatch_frame_interval(layout, cpu, mem)?
                {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::CALL_VOID_METHOD | jni_idx::CALL_VOID_METHOD_A => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_NONVIRTUAL_VOID_METHOD | jni_idx::CALL_NONVIRTUAL_VOID_METHOD_A => {
                let obj = cpu.reg(Reg::R1);
                let method_id = cpu.reg(Reg::R3);
                if self.audio_tracks.contains_key(&obj) {
                    if let Some(desc) = self.methods.get(&method_id) {
                        match desc.name.as_str() {
                            "play" => self.audio_track_events.push(AudioTrackEvent::Play),
                            "pause" => self.audio_track_events.push(AudioTrackEvent::Pause),
                            "stop" => self.audio_track_events.push(AudioTrackEvent::Stop),
                            "release" => {
                                self.audio_tracks.remove(&obj);
                                self.audio_track_events.push(AudioTrackEvent::Stop);
                            }
                            _ => {}
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::CALL_NONVIRTUAL_INT_METHOD => {
                let obj = cpu.reg(Reg::R1);
                let method_id = cpu.reg(Reg::R3);
                let mut result = 0u32;
                if let Some(desc) = self.methods.get(&method_id) {
                    if desc.name == "write" {
                        if let Some(&config) = self.audio_tracks.get(&obj) {
                            // write(byte[] audioData, int offsetInBytes, int sizeInBytes) -> bytes written
                            let sp = GuestAddr::new(cpu.sp());
                            let array = mem.read_u32(sp)?;
                            let offset = mem.read_u32(sp.add(4))? as usize;
                            let size = mem.read_u32(sp.add(8))? as usize;
                            if let Some(&(arr_addr, arr_len, _)) = self.arrays.get(&array) {
                                if offset <= arr_len && offset + size <= arr_len {
                                    let mut data = vec![0u8; size];
                                    mem.read_bytes(arr_addr.add(offset as u32), &mut data)?;
                                    if !data.is_empty() {
                                        self.audio_track_events.push(AudioTrackEvent::Write { config, data });
                                    }
                                    result = size as u32;
                                }
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, result);
            }

            // ── Object lifecycle & Local Frames ──────────────────────────────
            jni_idx::NEW_OBJECT | jni_idx::NEW_OBJECT_A | jni_idx::ALLOC_OBJECT => {
                let method_id = cpu.reg(Reg::R2);
                let is_audio_track = self.methods.get(&method_id).is_some_and(|desc| {
                    desc.name == "<init>"
                        && self.class_name_for_handle(desc.class_handle) == Some("android/media/AudioTrack")
                });
                let audio_track = if is_audio_track {
                    // AudioTrack(int streamType, int sampleRate, int channelConfig,
                    //            int audioFormat, int bufferSizeInBytes, int mode)
                    let sp = GuestAddr::new(cpu.sp());
                    let sample_rate = mem.read_u32(sp)?;
                    let channel_cfg = mem.read_u32(sp.add(4))?;
                    let format = mem.read_u32(sp.add(8))?;
                    let buffer_bytes = mem.read_u32(sp.add(12))? as usize;
                    Some(AudioTrackConfig {
                        sample_rate: sample_rate.clamp(8000, 192_000),
                        channels: if channel_cfg == 2 || channel_cfg == 4 { 1 } else { 2 },
                        bytes_per_sample: match format { 3 => 1, 4 => 4, _ => 2 },
                        buffer_bytes,
                    })
                } else {
                    None
                };
                let handle = self.next_handle;
                self.next_handle += 1;
                if let Some(frame) = self.local_frames.last_mut() {
                    frame.push(handle);
                }
                if let Some(cfg) = audio_track {
                    self.audio_tracks.insert(handle, cfg);
                }
                cpu.set_reg(Reg::R0, handle);
            }
            jni_idx::PUSH_LOCAL_FRAME => {
                let _capacity = cpu.reg(Reg::R1);
                self.local_frames.push(Vec::new());
                cpu.set_reg(Reg::R0, JNI_OK);
            }
            jni_idx::POP_LOCAL_FRAME => {
                let result = cpu.reg(Reg::R1);
                if self.local_frames.len() > 1 {
                    if let Some(popped) = self.local_frames.pop() {
                        for h in popped {
                            if h != result {
                                self.local_refs.remove(&h);
                            }
                        }
                    }
                    if result != 0 {
                        if let Some(frame) = self.local_frames.last_mut() {
                            frame.push(result);
                        }
                    }
                }
                cpu.set_reg(Reg::R0, result);
            }
            jni_idx::ENSURE_LOCAL_CAPACITY => {
                cpu.set_reg(Reg::R0, JNI_OK);
            }
            jni_idx::NEW_LOCAL_REF => {
                let obj = cpu.reg(Reg::R1);
                if obj == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    if let Some(frame) = self.local_frames.last_mut() {
                        frame.push(handle);
                    }
                    self.local_refs.insert(handle, obj);
                    cpu.set_reg(Reg::R0, handle);
                }
            }
            jni_idx::DELETE_LOCAL_REF => {
                let obj = cpu.reg(Reg::R1);
                self.local_refs.remove(&obj);
                if let Some(frame) = self.local_frames.last_mut() {
                    frame.retain(|&x| x != obj);
                }
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::NEW_GLOBAL_REF => {
                let obj = cpu.reg(Reg::R1);
                if obj == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    self.global_refs.insert(obj, obj);
                    cpu.set_reg(Reg::R0, obj);
                }
            }
            jni_idx::DELETE_GLOBAL_REF => {
                let obj = cpu.reg(Reg::R1);
                self.global_refs.remove(&obj);
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::NEW_WEAK_GLOBAL_REF => {
                let obj = cpu.reg(Reg::R1);
                let resolved_obj = self
                    .weak_global_refs
                    .get(&obj)
                    .copied()
                    .or_else(|| self.global_refs.get(&obj).copied())
                    .or_else(|| self.local_refs.get(&obj).copied())
                    .unwrap_or(obj);
                if resolved_obj == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let weak_handle = 0x4000_0000 | self.next_handle;
                    self.next_handle += 1;
                    self.weak_global_refs.insert(weak_handle, resolved_obj);
                    cpu.set_reg(Reg::R0, weak_handle);
                }
            }
            jni_idx::DELETE_WEAK_GLOBAL_REF => {
                let weak_handle = cpu.reg(Reg::R1);
                self.weak_global_refs.remove(&weak_handle);
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::IS_SAME_OBJECT => {
                let ref1 = cpu.reg(Reg::R1);
                let ref2 = cpu.reg(Reg::R2);

                let resolve_obj = |h: u32| -> u32 {
                    if h == 0 {
                        0
                    } else if (h & 0x4000_0000) != 0 {
                        self.weak_global_refs.get(&h).copied().unwrap_or(0)
                    } else {
                        self.global_refs
                            .get(&h)
                            .copied()
                            .or_else(|| self.local_refs.get(&h).copied())
                            .unwrap_or(h)
                    }
                };
                let obj1 = resolve_obj(ref1);
                let obj2 = resolve_obj(ref2);

                let same = (obj1 == obj2) || (ref1 == ref2);
                cpu.set_reg(Reg::R0, if same { 1 } else { 0 });
            }

            // ── String & Array Critical (Zero-Copy Pinning) ───────────────────
            jni_idx::GET_STRING_CRITICAL => {
                let string_handle = cpu.reg(Reg::R1);
                let is_copy_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if is_copy_ptr.as_u32() != 0 {
                    mem.write_u8(is_copy_ptr, JNI_FALSE)?;
                }
                if let Some(&addr) = self.string_addrs.get(&string_handle) {
                    cpu.set_reg(Reg::R0, addr.as_u32());
                } else if let Some(text) = self.strings.get(&string_handle).cloned() {
                    let utf16_len = text.encode_utf16().count();
                    let needed = (utf16_len as u32 * 2 + 7) & !3;
                    if self.string_heap_cur.add(needed) > self.string_heap_limit {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        let guest_str_addr = self.string_heap_cur;
                        for (i, c) in text.encode_utf16().enumerate() {
                            mem.write_u16(guest_str_addr.add((i * 2) as u32), c)?;
                        }
                        mem.write_u16(guest_str_addr.add((utf16_len * 2) as u32), 0)?;
                        self.string_heap_cur = guest_str_addr.add(needed);
                        self.string_addrs.insert(string_handle, guest_str_addr);
                        cpu.set_reg(Reg::R0, guest_str_addr.as_u32());
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::RELEASE_STRING_CRITICAL => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_PRIMITIVE_ARRAY_CRITICAL => {
                let arr_handle = cpu.reg(Reg::R1);
                let is_copy_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if is_copy_ptr.as_u32() != 0 {
                    mem.write_u8(is_copy_ptr, JNI_FALSE)?;
                }
                let addr = if let Some(&(ptr, _, _)) = self.arrays.get(&arr_handle) {
                    ptr.as_u32()
                } else {
                    0
                };
                cpu.set_reg(Reg::R0, addr);
            }
            jni_idx::RELEASE_PRIMITIVE_ARRAY_CRITICAL => {
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Field IDs ─────────────────────────────────────────────────────
            jni_idx::GET_FIELD_ID | jni_idx::GET_STATIC_FIELD_ID => {
                let clazz = cpu.reg(Reg::R1);
                let name_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let sig_addr = GuestAddr::new(cpu.reg(Reg::R3));

                let name = Self::read_c_string(mem, name_addr)?;
                let signature = Self::read_c_string(mem, sig_addr)?;
                let is_static = func_idx == jni_idx::GET_STATIC_FIELD_ID;
                let key = (clazz, name.clone(), signature.clone(), is_static);

                let field_id = if let Some(&existing) = self.field_id_cache.get(&key) {
                    existing
                } else {
                    let id = self.next_handle;
                    self.next_handle += 1;
                    self.field_descriptors.insert(
                        id,
                        FieldDescriptor {
                            class_handle: clazz,
                            name,
                            signature,
                            is_static,
                        },
                    );
                    self.field_id_cache.insert(key, id);
                    id
                };

                cpu.set_reg(Reg::R0, field_id);
            }

            // ── Field access (Instance & Static) ──────────────────────────────
            jni_idx::GET_OBJECT_FIELD | jni_idx::GET_STATIC_OBJECT_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = match self.field_values.get(&(target, field_id)) {
                    Some(JniValue::Object(v)) => *v,
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, val);
            }
            jni_idx::SET_OBJECT_FIELD | jni_idx::SET_STATIC_OBJECT_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = cpu.reg(Reg::R3);
                self.field_values.insert((target, field_id), JniValue::Object(val));
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_BOOLEAN_FIELD | jni_idx::GET_STATIC_BOOLEAN_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = match self.field_values.get(&(target, field_id)) {
                    Some(JniValue::Boolean(b)) => if *b { 1 } else { 0 },
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, val);
            }
            jni_idx::SET_BOOLEAN_FIELD | jni_idx::SET_STATIC_BOOLEAN_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = cpu.reg(Reg::R3);
                self.field_values.insert((target, field_id), JniValue::Boolean(val != 0));
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_INT_FIELD | jni_idx::GET_STATIC_INT_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = match self.field_values.get(&(target, field_id)) {
                    Some(JniValue::Int(v)) => *v as u32,
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, val);
            }
            jni_idx::SET_INT_FIELD | jni_idx::SET_STATIC_INT_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = cpu.reg(Reg::R3);
                self.field_values.insert((target, field_id), JniValue::Int(val as i32));
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_LONG_FIELD | jni_idx::GET_STATIC_LONG_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let val = match self.field_values.get(&(target, field_id)) {
                    Some(JniValue::Long(v)) => *v,
                    _ => 0,
                };
                cpu.set_reg(Reg::R0, (val & 0xFFFF_FFFF) as u32);
                cpu.set_reg(Reg::R1, (val >> 32) as u32);
            }
            jni_idx::SET_LONG_FIELD | jni_idx::SET_STATIC_LONG_FIELD => {
                let target = cpu.reg(Reg::R1);
                let field_id = cpu.reg(Reg::R2);
                let sp = GuestAddr::new(cpu.sp());
                let val_lo = cpu.reg(Reg::R3);
                let val_hi = mem.read_u32(sp)?;
                let val = ((val_hi as i64) << 32) | (val_lo as i64);
                self.field_values.insert((target, field_id), JniValue::Long(val));
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Strings ────────────────────────────────────────────────────────
            jni_idx::NEW_STRING_UTF => {
                let bytes_addr = GuestAddr::new(cpu.reg(Reg::R1));
                let text = Self::read_c_string(mem, bytes_addr)?;
                let handle = self.intern_string(text);
                cpu.set_reg(Reg::R0, handle);
            }
            jni_idx::GET_STRING_UTF_LENGTH => {
                let handle = cpu.reg(Reg::R1);
                let len = self.strings.get(&handle).map(|s| s.len() as u32).unwrap_or(0);
                cpu.set_reg(Reg::R0, len);
            }
            jni_idx::GET_STRING_LENGTH => {
                let handle = cpu.reg(Reg::R1);
                let len = self.strings.get(&handle).map(|s| s.chars().count() as u32).unwrap_or(0);
                cpu.set_reg(Reg::R0, len);
            }
            jni_idx::GET_STRING_UTF_CHARS => {
                let handle = cpu.reg(Reg::R1);
                let is_copy_ptr = GuestAddr::new(cpu.reg(Reg::R2));

                if let Some(&cached) = self.string_addrs.get(&handle) {
                    if is_copy_ptr.as_u32() != 0 {
                        mem.write_u8(is_copy_ptr, JNI_FALSE)?;
                    }
                    cpu.set_reg(Reg::R0, cached.as_u32());
                } else if let Some(text) = self.strings.get(&handle).cloned() {
                    let bytes = text.as_bytes();
                    let needed = (bytes.len() as u32 + 7) & !3;
                    if self.string_heap_cur.add(needed) > self.string_heap_limit {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        let guest_str_addr = self.string_heap_cur;
                        mem.write_bytes(guest_str_addr, bytes)?;
                        mem.write_u8(guest_str_addr.add(bytes.len() as u32), 0)?; // NUL

                        self.string_heap_cur = guest_str_addr.add(needed);
                        self.string_addrs.insert(handle, guest_str_addr);

                        if is_copy_ptr.as_u32() != 0 {
                            mem.write_u8(is_copy_ptr, JNI_TRUE)?;
                        }

                        cpu.set_reg(Reg::R0, guest_str_addr.as_u32());
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::RELEASE_STRING_UTF_CHARS => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_STRING_CHARS => {
                let handle = cpu.reg(Reg::R1);
                let is_copy_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if handle == 0 {
                    // Match ART: GetStringChars(null) returns NULL, never "".
                    cpu.set_reg(Reg::R0, 0);
                } else if let Some(&cached) = self.utf16_string_addrs.get(&handle) {
                    if is_copy_ptr.as_u32() != 0 {
                        mem.write_u8(is_copy_ptr, JNI_FALSE)?;
                    }
                    cpu.set_reg(Reg::R0, cached.as_u32());
                } else if let Some(text) = self.strings.get(&handle).cloned() {
                    let units: Vec<u16> = text.encode_utf16().collect();
                    let byte_len = (units.len() + 1) * 2;
                    let needed = ((byte_len as u32) + 3) & !3;
                    if self.string_heap_cur.add(needed) > self.string_heap_limit {
                        cpu.set_reg(Reg::R0, 0);
                    } else {
                        let addr = self.string_heap_cur;
                        for (i, u) in units.iter().enumerate() {
                            mem.write_u16(addr.add((i as u32) * 2), *u)?;
                        }
                        mem.write_u16(addr.add((units.len() as u32) * 2), 0)?;
                        self.string_heap_cur = addr.add(needed);
                        self.utf16_string_addrs.insert(handle, addr);
                        if is_copy_ptr.as_u32() != 0 {
                            mem.write_u8(is_copy_ptr, JNI_TRUE)?;
                        }
                        cpu.set_reg(Reg::R0, addr.as_u32());
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            jni_idx::RELEASE_STRING_CHARS => {
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Arrays ─────────────────────────────────────────────────────────
            jni_idx::GET_ARRAY_LENGTH => {
                let handle = cpu.reg(Reg::R1);
                let len = self.arrays.get(&handle).map(|&(_, l, _)| l as u32)
                    .or_else(|| self.bitmap_pixels.get(&handle).map(|v| v.len() as u32))
                    .unwrap_or(0);
                cpu.set_reg(Reg::R0, len);
            }
            jni_idx::NEW_BYTE_ARRAY => {
                let len = cpu.reg(Reg::R1) as usize;
                let needed = (len as u32 + 7) & !3;
                if self.string_heap_cur.add(needed) > self.string_heap_limit {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    let arr_addr = self.string_heap_cur;
                    let zeros = vec![0u8; len];
                    mem.write_bytes(arr_addr, &zeros)?;
                    self.string_heap_cur = arr_addr.add(needed);
                    self.arrays.insert(handle, (arr_addr, len, 1));
                    cpu.set_reg(Reg::R0, handle);
                }
            }
            jni_idx::GET_BYTE_ARRAY_ELEMENTS => {
                let handle = cpu.reg(Reg::R1);
                let addr = self.arrays.get(&handle).map(|&(a, _, _)| a.as_u32()).unwrap_or(0);
                cpu.set_reg(Reg::R0, addr);
            }
            jni_idx::RELEASE_BYTE_ARRAY_ELEMENTS => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::NEW_INT_ARRAY => {
                let len = cpu.reg(Reg::R1) as usize;
                let byte_len = len.saturating_mul(4);
                let needed = (byte_len as u32 + 7) & !3;
                if self.string_heap_cur.add(needed) > self.string_heap_limit {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    let arr_addr = self.string_heap_cur;
                    let zeros = vec![0u8; byte_len];
                    mem.write_bytes(arr_addr, &zeros)?;
                    self.string_heap_cur = arr_addr.add(needed);
                    self.arrays.insert(handle, (arr_addr, len, 4));
                    cpu.set_reg(Reg::R0, handle);
                }
            }
            jni_idx::GET_INT_ARRAY_ELEMENTS => {
                let handle = cpu.reg(Reg::R1);
                let addr = self.arrays.get(&handle).map(|&(a, _, _)| a.as_u32()).unwrap_or(0);
                cpu.set_reg(Reg::R0, addr);
            }
            jni_idx::RELEASE_INT_ARRAY_ELEMENTS => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::NEW_FLOAT_ARRAY => {
                let len = cpu.reg(Reg::R1) as usize;
                let byte_len = len.saturating_mul(4);
                let needed = (byte_len as u32 + 7) & !3;
                if self.string_heap_cur.add(needed) > self.string_heap_limit {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    let arr_addr = self.string_heap_cur;
                    let zeros = vec![0u8; byte_len];
                    mem.write_bytes(arr_addr, &zeros)?;
                    self.string_heap_cur = arr_addr.add(needed);
                    self.arrays.insert(handle, (arr_addr, len, 4));
                    cpu.set_reg(Reg::R0, handle);
                }
            }
            jni_idx::GET_FLOAT_ARRAY_ELEMENTS => {
                let handle = cpu.reg(Reg::R1);
                let addr = self.arrays.get(&handle).map(|&(a, _, _)| a.as_u32()).unwrap_or(0);
                cpu.set_reg(Reg::R0, addr);
            }
            jni_idx::RELEASE_FLOAT_ARRAY_ELEMENTS => {
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_INT_ARRAY_REGION | jni_idx::GET_FLOAT_ARRAY_REGION => {
                // Both int and float occupy one 32-bit word. Preserve the bits,
                // including fractional coordinates, when copying a subrange.
                let handle = cpu.reg(Reg::R1);
                let start = cpu.reg(Reg::R2) as usize;
                let len = cpu.reg(Reg::R3) as usize;
                if let Some(&(base, size, 4)) = self.arrays.get(&handle) {
                    if start <= size && len <= size - start && len > 0 {
                        let dest = GuestAddr::new(mem.read_u32(GuestAddr::new(cpu.sp()))?);
                        if dest.as_u32() != 0 {
                            let mut buf = [0u8; 128];
                            for offset in (0..len).step_by(buf.len() / 4) {
                                let bytes = (len - offset).min(buf.len() / 4) * 4;
                                mem.read_bytes(base.add(((start + offset) * 4) as u32), &mut buf[..bytes])?;
                                mem.write_bytes(dest.add((offset * 4) as u32), &buf[..bytes])?;
                            }
                        }
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::GET_BYTE_ARRAY_REGION => {
                let handle = cpu.reg(Reg::R1);
                let start = cpu.reg(Reg::R2) as usize;
                let len = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let buf_ptr = GuestAddr::new(mem.read_u32(sp)?);

                if let Some(bytes) = self.bitmap_pixels.get(&handle) {
                    if let Some(region) = bytes.get(start..start.saturating_add(len)) {
                        mem.write_bytes(buf_ptr, region)?;
                    }
                } else if let Some(&(arr_addr, arr_len, _)) = self.arrays.get(&handle) {
                    if start + len <= arr_len {
                        let mut temp = vec![0u8; len];
                        mem.read_bytes(arr_addr.add(start as u32), &mut temp)?;
                        mem.write_bytes(buf_ptr, &temp)?;
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::SET_BYTE_ARRAY_REGION => {
                let handle = cpu.reg(Reg::R1);
                let start = cpu.reg(Reg::R2) as usize;
                let len = cpu.reg(Reg::R3) as usize;
                let sp = GuestAddr::new(cpu.sp());
                let buf_ptr = GuestAddr::new(mem.read_u32(sp)?);

                if let Some(&(arr_addr, arr_len, _)) = self.arrays.get(&handle) {
                    if start + len <= arr_len {
                        let mut temp = vec![0u8; len];
                        mem.read_bytes(buf_ptr, &mut temp)?;
                        mem.write_bytes(arr_addr.add(start as u32), &temp)?;
                    }
                }
                cpu.set_reg(Reg::R0, 0);
            }

            // ── Direct Byte Buffers ────────────────────────────────────────────
            jni_idx::NEW_DIRECT_BYTE_BUFFER => {
                let addr = GuestAddr::new(cpu.reg(Reg::R1));
                let cap_lo = cpu.reg(Reg::R2);
                let handle = self.next_handle;
                self.next_handle += 1;

                self.direct_buffers.insert(
                    handle,
                    DirectBufferInfo {
                        addr,
                        capacity: cap_lo as usize,
                    },
                );

                cpu.set_reg(Reg::R0, handle);
            }
            jni_idx::GET_DIRECT_BUFFER_ADDRESS => {
                let handle = cpu.reg(Reg::R1);
                let addr = self.direct_buffers.get(&handle).map(|b| b.addr.as_u32()).unwrap_or(0);
                cpu.set_reg(Reg::R0, addr);
            }
            jni_idx::GET_DIRECT_BUFFER_CAPACITY => {
                let handle = cpu.reg(Reg::R1);
                let cap = self.direct_buffers.get(&handle).map(|b| b.capacity as u32).unwrap_or(0);
                cpu.set_reg(Reg::R0, cap);
                cpu.set_reg(Reg::R1, 0); // High 32 bits of jlong
            }

            // ── Exceptions ─────────────────────────────────────────────────────
            jni_idx::EXCEPTION_CHECK => {
                cpu.set_reg(Reg::R0, if self.pending_exception != 0 { 1 } else { 0 });
            }
            jni_idx::EXCEPTION_OCCURRED => {
                cpu.set_reg(Reg::R0, self.pending_exception);
            }
            jni_idx::EXCEPTION_CLEAR => {
                self.pending_exception = 0;
                cpu.set_reg(Reg::R0, 0);
            }
            jni_idx::THROW_NEW => {
                let exc_handle = self.next_handle;
                self.next_handle += 1;
                self.pending_exception = exc_handle;
                cpu.set_reg(Reg::R0, JNI_OK);
            }

            // ── Synchronization ────────────────────────────────────────────────
            jni_idx::MONITOR_ENTER | jni_idx::MONITOR_EXIT => {
                cpu.set_reg(Reg::R0, JNI_OK);
            }

            // ── RegisterNatives ────────────────────────────────────────────────
            jni_idx::REGISTER_NATIVES => {
                let class_handle = cpu.reg(Reg::R1);
                let methods_addr = GuestAddr::new(cpu.reg(Reg::R2));
                let n_methods = cpu.reg(Reg::R3);
                let class_name = self
                    .class_name_for_handle(class_handle)
                    .unwrap_or("com/walzer32/loader/Walzer32Engine")
                    .to_string();

                for i in 0..n_methods {
                    let entry_addr = methods_addr.add(i * 12);
                    let name_addr = GuestAddr::new(mem.read_u32(entry_addr)?);
                    let sig_addr = GuestAddr::new(mem.read_u32(entry_addr.add(4))?);
                    let fn_ptr = GuestAddr::new(mem.read_u32(entry_addr.add(8))?);

                    let name = Self::read_c_string(mem, name_addr)?;
                    let signature = Self::read_c_string(mem, sig_addr)?;

                    let method = RegisteredNativeMethod {
                        name,
                        signature,
                        fn_ptr,
                    };
                    self.registered_natives.push(method.clone());
                    self.pending_registrations.push(PendingNativeRegistration {
                        class_name: class_name.clone(),
                        method,
                    });
                }

                cpu.set_reg(Reg::R0, JNI_OK);
            }
            jni_idx::UNREGISTER_NATIVES => {
                cpu.set_reg(Reg::R0, JNI_OK);
            }

            _ => {
                cpu.set_reg(Reg::R0, 0);
            }
        }

        Ok(true)
    }

    /// Intern a class name and return its handle
    pub fn intern_class(&mut self, name: String) -> u32 {
        if let Some(&h) = self.classes.get(&name) {
            return h;
        }
        let h = self.next_handle;
        self.next_handle += 1;
        self.classes.insert(name, h);
        h
    }

    /// Maps a 64-bit host JNI reference (`jobject`/`jclass`/`jstring`/`jarray`) into a 32-bit guest handle.
    pub fn intern_host_object(&mut self, host_ptr: usize) -> u32 {
        if host_ptr == 0 {
            return 0;
        }
        if let Some(&h) = self.host_object_to_guest.get(&host_ptr) {
            return h;
        }
        let h = self.next_handle;
        self.next_handle += 1;
        self.host_objects.insert(h, host_ptr);
        self.host_object_to_guest.insert(host_ptr, h);
        h
    }

    /// Resolves a 32-bit guest handle back to the original 64-bit host JNI pointer, if mapped.
    pub fn resolve_host_object(&self, guest_handle: u32) -> Option<usize> {
        if guest_handle == 0 {
            return Some(0);
        }
        self.host_objects.get(&guest_handle).copied()
    }

    /// Returns the Java class path for a previously interned `jclass` handle.
    pub fn class_name_for_handle(&self, class_handle: u32) -> Option<&str> {
        self.classes
            .iter()
            .find_map(|(name, &h)| if h == class_handle { Some(name.as_str()) } else { None })
    }

    /// Drains pending `android.media.AudioTrack` side effects for the guest thread loop.
    pub fn take_audio_track_events(&mut self) -> Vec<AudioTrackEvent> {
        std::mem::take(&mut self.audio_track_events)
    }

    /// Drains newly registered native methods awaiting host ART `RegisterNatives` / FFI thunk creation.
    pub fn take_pending_registrations(&mut self) -> Vec<PendingNativeRegistration> {
        std::mem::take(&mut self.pending_registrations)
    }

    /// Intern a string and return its jstring handle
    pub fn intern_string(&mut self, text: String) -> u32 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.strings.insert(handle, text);
        handle
    }

    fn read_c_string(mem: &impl Memory, addr: GuestAddr) -> Result<String, MemoryError> {
        walzer32_core::read_guest_cstring(mem, addr, walzer32_core::DEFAULT_MAX_CSTRING_LEN)
    }
}
