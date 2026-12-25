// Consolidated integration test runner (avoids per-file link overhead).
#[path = "test_asset_manager.rs"] mod test_asset_manager;
#[path = "test_background_music_jni.rs"] mod test_background_music_jni;
#[path = "test_bridge_integration.rs"] mod test_bridge_integration;
#[path = "test_hardware_buffer.rs"] mod test_hardware_buffer;
#[path = "test_jni_references_and_critical.rs"] mod test_jni_references_and_critical;
#[path = "test_jni_reflection.rs"] mod test_jni_reflection;
#[path = "test_jni_text_bitmap.rs"] mod test_jni_text_bitmap;
#[path = "test_multithread_pthreads.rs"] mod test_multithread_pthreads;
#[path = "test_threading_and_atomics.rs"] mod test_threading_and_atomics;
