#[path = "jni_mock/mod.rs"]
mod jni_mock;

use jni_mock::MockJniEnv;
use std::ptr;
use walzer32_android::{
    get_or_init_session, reset_session,
    Java_com_walzer32_loader_Walzer32Engine_nativeGenerateTombstone,
    Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryHud,
    Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryJson,
    TombstoneSignal,
};

#[test]
fn test_session_telemetry_and_tombstone() {
    reset_session();
    let mut guard = get_or_init_session().unwrap();
    let session = guard.as_mut().unwrap();

    // 1. Initial Telemetry
    let hud = session.get_telemetry_hud();
    assert!(hud.contains("WALZER32 DBT ENGINE TELEMETRY HUD"));

    let json = session.get_telemetry_json();
    assert!(json.contains("\"fps\":"));
    assert!(json.contains("\"total_instructions\":"));

    // 2. Draw Frame updates FPS and telemetry
    session.on_draw_frame().unwrap();
    session.on_draw_frame().unwrap();
    assert_eq!(session.engine.telemetry.total_frames_rendered, 2);

    // 3. Generate Tombstone Report
    let tombstone = session.generate_tombstone(
        TombstoneSignal::SigAbrt,
        Some("Assertion failed in native game engine"),
    );
    assert_eq!(tombstone.signal.name(), "SIGABRT");
    let text = tombstone.format_tombstone();
    assert!(text.contains("*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***"));
    assert!(text.contains("signal 6 (SIGABRT)"));
    assert!(text.contains("Abort message: 'Assertion failed in native game engine'"));
}

#[test]
fn test_jni_telemetry_and_tombstone_exports() {
    reset_session();
    drop(get_or_init_session().unwrap());

    let mock_jni = MockJniEnv::new();
    let env = mock_jni.env_ptr();

    unsafe {
        // 1. Query Telemetry HUD String
        let hud_jstr = Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryHud(
            env,
            ptr::null_mut(),
        );
        let hud_str = mock_jni.read_string(hud_jstr);
        assert!(hud_str.contains("WALZER32 DBT ENGINE TELEMETRY HUD"));

        // 2. Query JSON Telemetry metrics String
        let json_jstr = Java_com_walzer32_loader_Walzer32Engine_nativeGetTelemetryJson(
            env,
            ptr::null_mut(),
        );
        let json_str = mock_jni.read_string(json_jstr);
        assert!(json_str.contains("\"cache_hit_rate\":"));

        // 3. Query Tombstone crash report String
        let tomb_jstr = Java_com_walzer32_loader_Walzer32Engine_nativeGenerateTombstone(
            env,
            ptr::null_mut(),
        );
        let tomb_str = mock_jni.read_string(tomb_jstr);
        assert!(tomb_str.contains("*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***"));
        assert!(tomb_str.contains("signal 5 (SIGTRAP)"));
    }
}
