// Consolidated integration test runner (avoids per-file link overhead).
#[path = "test_audio_engine.rs"] mod test_audio_engine;
#[path = "test_audiotrack_jni.rs"] mod test_audiotrack_jni;
#[path = "test_bionic_media.rs"] mod test_bionic_media;
#[path = "test_egl_multicontext.rs"] mod test_egl_multicontext;
#[path = "test_gles1_fixed_function.rs"] mod test_gles1_fixed_function;
#[path = "test_gles_passthrough.rs"] mod test_gles_passthrough;
