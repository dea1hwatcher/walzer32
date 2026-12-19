//! Tests forwarding of the guest's CocosDenshion background-music JNI calls
//! (`org.cocos2dx.lib.Cocos2dxActivity.*BackgroundMusic`) to a host backend.

use std::sync::{Arc, Mutex};
use walzer32_bridge::{jni_idx, HostMusic, JniBridge, JNI_SVC_MAGIC};
use walzer32_core::{CpuState, FlatMemory, GuestAddr, Memory, Reg};

const BASE: u32 = 0x7000_0000;
const STACK: u32 = 0x7001_F000;

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Preload(String),
    Play(String, bool),
    Pause,
    Resume,
    Rewind,
    Stop,
    Volume(f32),
}

struct RecordingMusic {
    calls: Mutex<Vec<Call>>,
    playing: Mutex<bool>,
    volume: Mutex<f32>,
}

impl RecordingMusic {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            playing: Mutex::new(false),
            volume: Mutex::new(1.0),
        })
    }

    fn take(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl HostMusic for RecordingMusic {
    fn preload(&self, path: &str) {
        self.calls.lock().unwrap().push(Call::Preload(path.to_string()));
    }

    fn play(&self, path: &str, looping: bool) {
        *self.playing.lock().unwrap() = true;
        self.calls.lock().unwrap().push(Call::Play(path.to_string(), looping));
    }

    fn pause(&self) {
        self.calls.lock().unwrap().push(Call::Pause);
    }

    fn resume(&self) {
        self.calls.lock().unwrap().push(Call::Resume);
    }

    fn rewind(&self) {
        self.calls.lock().unwrap().push(Call::Rewind);
    }

    fn stop(&self) {
        *self.playing.lock().unwrap() = false;
        self.calls.lock().unwrap().push(Call::Stop);
    }

    fn set_volume(&self, volume: f32) {
        *self.volume.lock().unwrap() = volume;
        self.calls.lock().unwrap().push(Call::Volume(volume));
    }

    fn volume(&self) -> f32 {
        *self.volume.lock().unwrap()
    }

    fn is_playing(&self) -> bool {
        *self.playing.lock().unwrap()
    }
}

fn write_cstr(mem: &mut FlatMemory, addr: u32, text: &str) -> u32 {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    mem.write_bytes(GuestAddr::new(addr), &bytes).unwrap();
    addr
}

fn setup() -> (JniBridge, FlatMemory, CpuState, Arc<RecordingMusic>) {
    let mut mem = FlatMemory::new(GuestAddr::new(BASE), 0x20_000);
    let mut jni = JniBridge::new(GuestAddr::new(BASE));
    jni.install(&mut mem).unwrap();
    let music = RecordingMusic::new();
    jni.host_music = Some(music.clone());
    let mut cpu = CpuState::new();
    cpu.set_sp(STACK);
    (jni, mem, cpu, music)
}

fn class_and_method(
    jni: &mut JniBridge,
    cpu: &mut CpuState,
    mem: &mut FlatMemory,
    class_name: &str,
    method: &str,
    sig: &str,
) -> (u32, u32) {
    let name_addr = write_cstr(mem, BASE + 0x1_E000, class_name);
    cpu.set_reg(Reg::R1, name_addr);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::FIND_CLASS, cpu, mem).unwrap();
    let class = cpu.reg(Reg::R0);

    let method_addr = write_cstr(mem, BASE + 0x1_D000, method);
    let sig_addr = write_cstr(mem, BASE + 0x1_D800, sig);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, method_addr);
    cpu.set_reg(Reg::R3, sig_addr);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::GET_STATIC_METHOD_ID, cpu, mem).unwrap();
    let mid = cpu.reg(Reg::R0);
    (class, mid)
}

/// Lays out a `va_list` the way the guest's `CallStatic*MethodV` wrapper does:
/// r3 points to the saved r3 slot followed by the caller's stack words.
fn write_va_list(mem: &mut FlatMemory, ap: u32, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        mem.write_u32(GuestAddr::new(ap + i as u32 * 4), *word).unwrap();
    }
}

#[test]
fn preload_and_play_background_music_forward_string_and_loop_flag() {
    let (mut jni, mut mem, mut cpu, music) = setup();
    let (class, preload_mid) = class_and_method(
        &mut jni,
        &mut cpu,
        &mut mem,
        "org/cocos2dx/lib/Cocos2dxActivity",
        "preloadBackgroundMusic",
        "(Ljava/lang/String;)V",
    );
    let track = jni.intern_string("music_retro.ogg".to_string());
    let ap = STACK - 4; // 4-mod-8 like the wrapper's saved-r3 slot
    write_va_list(&mut mem, ap, &[track]);

    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, preload_mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();

    let (class, play_mid) = class_and_method(
        &mut jni,
        &mut cpu,
        &mut mem,
        "org/cocos2dx/lib/Cocos2dxActivity",
        "playBackgroundMusic",
        "(Ljava/lang/String;Z)V",
    );
    write_va_list(&mut mem, ap, &[track, 1]);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, play_mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();

    assert_eq!(
        music.take(),
        vec![
            Call::Preload("music_retro.ogg".to_string()),
            Call::Play("music_retro.ogg".to_string(), true),
        ]
    );
}

#[test]
fn volume_float_is_promoted_to_double_and_aligned_in_va_list() {
    let (mut jni, mut mem, mut cpu, music) = setup();
    let (class, mid) = class_and_method(
        &mut jni,
        &mut cpu,
        &mut mem,
        "org/cocos2dx/lib/Cocos2dxActivity",
        "setBackgroundMusicVolume",
        "(F)V",
    );
    let ap = STACK - 4;
    // r3 slot holds an unused word; the promoted double starts at the next
    // 8-byte aligned address (ap + 4) as 0.1f widened to f64.
    let widened = (0.1f32 as f64).to_bits();
    write_va_list(&mut mem, ap, &[0xDEAD_BEEF, widened as u32, (widened >> 32) as u32]);

    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();

    let calls = music.take();
    assert_eq!(calls.len(), 1);
    match &calls[0] {
        Call::Volume(v) => assert!((*v - 0.1).abs() < 1e-6, "volume {v}"),
        other => panic!("unexpected {other:?}"),
    }

    // getBackgroundMusicVolume returns the float bits in r0 (softfp).
    let (class, mid) = class_and_method(
        &mut jni,
        &mut cpu,
        &mut mem,
        "org/cocos2dx/lib/Cocos2dxActivity",
        "getBackgroundMusicVolume",
        "()F",
    );
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_FLOAT_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert!((f32::from_bits(cpu.reg(Reg::R0)) - 0.1).abs() < 1e-6);
}

#[test]
fn transport_methods_and_playing_state_roundtrip() {
    let (mut jni, mut mem, mut cpu, music) = setup();
    let class_name = "org/cocos2dx/lib/Cocos2dxActivity";
    let (class, play_mid) =
        class_and_method(&mut jni, &mut cpu, &mut mem, class_name, "playBackgroundMusic", "(Ljava/lang/String;Z)V");
    let track = jni.intern_string("music_dubstep.ogg".to_string());
    let ap = STACK - 4;
    write_va_list(&mut mem, ap, &[track, 0]);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, play_mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert_eq!(music.take(), vec![Call::Play("music_dubstep.ogg".to_string(), false)]);

    let (class, playing_mid) =
        class_and_method(&mut jni, &mut cpu, &mut mem, class_name, "isBackgroundMusicPlaying", "()Z");
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, playing_mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_BOOLEAN_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.reg(Reg::R0), 1);

    for (name, sig, expect) in [
        ("pauseBackgroundMusic", "()V", Call::Pause),
        ("resumeBackgroundMusic", "()V", Call::Resume),
        ("rewindBackgroundMusic", "()V", Call::Rewind),
        ("stopBackgroundMusic", "()V", Call::Stop),
    ] {
        let (class, mid) = class_and_method(&mut jni, &mut cpu, &mut mem, class_name, name, sig);
        cpu.set_reg(Reg::R1, class);
        cpu.set_reg(Reg::R2, mid);
        cpu.set_reg(Reg::R3, ap);
        jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();
        assert_eq!(music.take(), vec![expect]);
    }

    // After stop() the player reports not playing.
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, playing_mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_BOOLEAN_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);
}

#[test]
fn array_layout_and_non_music_calls_are_not_forwarded() {
    let (mut jni, mut mem, mut cpu, music) = setup();
    let class_name = "org/cocos2dx/lib/Cocos2dxActivity";
    let (class, mid) =
        class_and_method(&mut jni, &mut cpu, &mut mem, class_name, "setBackgroundMusicVolume", "(F)V");
    let args = STACK - 0x40;
    mem.write_u32(GuestAddr::new(args), 0.25f32.to_bits()).unwrap();
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid);
    cpu.set_reg(Reg::R3, args);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_A, &mut cpu, &mut mem).unwrap();
    assert_eq!(music.take(), vec![Call::Volume(0.25)]);

    // A different static void method on the same class falls through to the mock.
    let (class, mid) =
        class_and_method(&mut jni, &mut cpu, &mut mem, class_name, "setAnimationInterval", "(D)V");
    let ap = STACK - 4;
    write_va_list(&mut mem, ap, &[0, 0, 0]);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.reg(Reg::R0), 0);
    assert!(music.take().is_empty());
}

#[test]
fn set_animation_interval_updates_frame_interval() {
    let (mut jni, mut mem, mut cpu, _music) = setup();
    let (class, mid) = class_and_method(
        &mut jni,
        &mut cpu,
        &mut mem,
        "org/cocos2dx/lib/Cocos2dxRenderer",
        "setAnimationInterval",
        "(D)V",
    );
    let ap = STACK - 4;
    let seconds = 1.0f64 / 30.0;
    let ns = (seconds * 1e9).round() as u64;
    let bits = seconds.to_bits();
    write_va_list(&mut mem, ap, &[0, bits as u32, (bits >> 32) as u32]);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid);
    cpu.set_reg(Reg::R3, ap);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_VOID_METHOD_V, &mut cpu, &mut mem).unwrap();
    assert_eq!(walzer32_bridge::frame_interval_ns(), ns);
}
