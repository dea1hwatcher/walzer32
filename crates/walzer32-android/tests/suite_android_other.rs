// Consolidated integration test runner (avoids per-file link overhead).
#[path = "test_aot_session.rs"] mod test_aot_session;
#[path = "test_async_jit_session.rs"] mod test_async_jit_session;
#[path = "test_inspect_gsarray.rs"] mod test_inspect_gsarray;
#[path = "test_module_dex.rs"] mod test_module_dex;
#[path = "test_objc_repro.rs"] mod test_objc_repro;
#[path = "test_plist_host.rs"] mod test_plist_host;
#[path = "test_surface_and_lifecycle.rs"] mod test_surface_and_lifecycle;
#[path = "test_universal_jni_and_dlopen.rs"] mod test_universal_jni_and_dlopen;
