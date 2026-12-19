//! Tests the mocked `android.media.AudioTrack` JNI surface used by OpenAL's
//! audiotrack backend: `getMinBufferSize`, `<init>`, `play`, `write`, `release`.

use walzer32_bridge::{
    jni_idx, AudioTrackEvent, JniBridge, JNI_SVC_MAGIC,
};
use walzer32_core::{CpuState, FlatMemory, GuestAddr, Memory, Reg};

const BASE: u32 = 0x7000_0000;
const STACK: u32 = 0x7001_F000;

fn write_cstr(mem: &mut FlatMemory, addr: u32, text: &str) -> u32 {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    mem.write_bytes(GuestAddr::new(addr), &bytes).unwrap();
    addr
}

fn find_class(jni: &mut JniBridge, cpu: &mut CpuState, mem: &mut FlatMemory, name: &str) -> u32 {
    let addr = write_cstr(mem, BASE + 0x1_E000, name);
    cpu.set_reg(Reg::R1, addr);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::FIND_CLASS, cpu, mem).unwrap();
    cpu.reg(Reg::R0)
}

fn get_method_id(
    jni: &mut JniBridge,
    cpu: &mut CpuState,
    mem: &mut FlatMemory,
    class: u32,
    name: &str,
    sig: &str,
) -> u32 {
    let name_addr = write_cstr(mem, BASE + 0x1_D000, name);
    let sig_addr = write_cstr(mem, BASE + 0x1_D800, sig);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, name_addr);
    cpu.set_reg(Reg::R3, sig_addr);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::GET_STATIC_METHOD_ID, cpu, mem).unwrap();
    cpu.reg(Reg::R0)
}

fn get_object_method_id(
    jni: &mut JniBridge,
    cpu: &mut CpuState,
    mem: &mut FlatMemory,
    class: u32,
    name: &str,
    sig: &str,
) -> u32 {
    let name_addr = write_cstr(mem, BASE + 0x1_C000, name);
    let sig_addr = write_cstr(mem, BASE + 0x1_C800, sig);
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, name_addr);
    cpu.set_reg(Reg::R3, sig_addr);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::GET_METHOD_ID, cpu, mem).unwrap();
    cpu.reg(Reg::R0)
}

#[test]
fn audiotrack_jni_roundtrip() {
    let mut mem = FlatMemory::new(GuestAddr::new(BASE), 0x20_000);
    let mut jni = JniBridge::new(GuestAddr::new(BASE));
    jni.install(&mut mem).unwrap();
    let mut cpu = CpuState::new();
    cpu.set_sp(STACK);

    let class = find_class(&mut jni, &mut cpu, &mut mem, "android/media/AudioTrack");
    assert_ne!(class, 0);

    // getMinBufferSize(44100, CHANNEL_CONFIGURATION_STEREO=3, ENCODING_PCM_16BIT=2)
    let mid_min = get_method_id(&mut jni, &mut cpu, &mut mem, class, "getMinBufferSize", "(III)I");
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid_min);
    cpu.set_reg(Reg::R3, 44100);
    mem.write_u32(GuestAddr::new(STACK), 3).unwrap();
    mem.write_u32(GuestAddr::new(STACK + 4), 2).unwrap();
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_INT_METHOD, &mut cpu, &mut mem).unwrap();
    let min_bytes = cpu.reg(Reg::R0);
    assert_eq!(min_bytes, 8820, "50 ms of 44.1 kHz 16-bit stereo");

    // Mono 48 kHz 16-bit: 2400 frames * 2 bytes.
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid_min);
    cpu.set_reg(Reg::R3, 48000);
    mem.write_u32(GuestAddr::new(STACK), 2).unwrap();
    mem.write_u32(GuestAddr::new(STACK + 4), 2).unwrap();
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_STATIC_INT_METHOD, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.reg(Reg::R0), 4800);

    // new AudioTrack(3, 44100, 3, 2, 8820, 1)
    let mid_init = get_object_method_id(&mut jni, &mut cpu, &mut mem, class, "<init>", "(IIIIII)V");
    cpu.set_reg(Reg::R1, class);
    cpu.set_reg(Reg::R2, mid_init);
    cpu.set_reg(Reg::R3, 3);
    for (i, v) in [44100u32, 3, 2, 8820, 1].iter().enumerate() {
        mem.write_u32(GuestAddr::new(STACK + 4 * i as u32), *v).unwrap();
    }
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::NEW_OBJECT, &mut cpu, &mut mem).unwrap();
    let track = cpu.reg(Reg::R0);
    assert_ne!(track, 0);
    let cfg = *jni.audio_tracks.get(&track).expect("track registered");
    assert_eq!((cfg.sample_rate, cfg.channels, cfg.bytes_per_sample, cfg.buffer_bytes), (44100, 2, 2, 8820));

    // play()
    let mid_play = get_object_method_id(&mut jni, &mut cpu, &mut mem, class, "play", "()V");
    cpu.set_reg(Reg::R1, track);
    cpu.set_reg(Reg::R2, class);
    cpu.set_reg(Reg::R3, mid_play);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_NONVIRTUAL_VOID_METHOD, &mut cpu, &mut mem).unwrap();
    assert!(matches!(jni.take_audio_track_events().as_slice(), [AudioTrackEvent::Play]));

    // write(byte[] data, 0, 16) with 8 stereo frames of PCM
    let pcm: Vec<u8> = (0..16u8).collect();
    cpu.set_reg(Reg::R1, 16);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::NEW_BYTE_ARRAY, &mut cpu, &mut mem).unwrap();
    let array = cpu.reg(Reg::R0);
    let arr_addr = jni.arrays[&array].0;
    mem.write_bytes(arr_addr, &pcm).unwrap();

    let mid_write = get_object_method_id(&mut jni, &mut cpu, &mut mem, class, "write", "([BII)I");
    cpu.set_reg(Reg::R1, track);
    cpu.set_reg(Reg::R2, class);
    cpu.set_reg(Reg::R3, mid_write);
    mem.write_u32(GuestAddr::new(STACK), array).unwrap();
    mem.write_u32(GuestAddr::new(STACK + 4), 0).unwrap();
    mem.write_u32(GuestAddr::new(STACK + 8), 16).unwrap();
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_NONVIRTUAL_INT_METHOD, &mut cpu, &mut mem).unwrap();
    assert_eq!(cpu.reg(Reg::R0), 16);
    let events = jni.take_audio_track_events();
    match events.as_slice() {
        [AudioTrackEvent::Write { config, data }] => {
            assert_eq!(*config, cfg);
            assert_eq!(data, &pcm);
        }
        other => panic!("unexpected events: {other:?}"),
    }

    // release() removes the track and stops playback
    let mid_release = get_object_method_id(&mut jni, &mut cpu, &mut mem, class, "release", "()V");
    cpu.set_reg(Reg::R1, track);
    cpu.set_reg(Reg::R2, class);
    cpu.set_reg(Reg::R3, mid_release);
    jni.handle_svc(JNI_SVC_MAGIC | jni_idx::CALL_NONVIRTUAL_VOID_METHOD, &mut cpu, &mut mem).unwrap();
    assert!(!jni.audio_tracks.contains_key(&track));
    assert!(matches!(jni.take_audio_track_events().as_slice(), [AudioTrackEvent::Stop]));
}
