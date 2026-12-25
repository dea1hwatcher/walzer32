use walzer32_android::{parse_jni_export, Walzer32Session};
use walzer32_apk::{generate_walzer32_bootstrap_dex, DexParser};
use walzer32_core::GuestAddr;

#[test]
fn binds_dex_exports_once_and_preserves_explicit_registrations() {
    let mut session = Walzer32Session::new(GuestAddr::new(0x7000_0000), 0x0200_0000).unwrap();
    let dex = DexParser::parse(&generate_walzer32_bootstrap_dex()).unwrap();
    let mut method = dex.native_methods[0].clone();
    let class = method.class_name.replace('.', "/");
    let explicit = GuestAddr::new(0x7100_0000);
    session
        .compile_jni_thunk(&class, &method.method_name, &method.signature, explicit)
        .unwrap();
    let mut overloaded = method.clone();
    overloaded.signature = "([I)I".to_string();
    let long = overloaded.long_jni_symbol();
    assert!(long.ends_with("___3I"));
    let short = method.jni_symbol.clone();
    let long_addr = GuestAddr::new(0x7100_1000);
    let short_addr = GuestAddr::new(0x7100_2000);
    session
        .jni_registry
        .methods_by_symbol
        .insert(long.clone(), parse_jni_export(&long, long_addr).unwrap());
    assert_eq!(session.bind_dex_exports(&[overloaded]), 1);
    session
        .jni_registry
        .methods_by_symbol
        .insert(short.clone(), parse_jni_export(&short, short_addr).unwrap());
    method.signature = "(II)I".to_owned();
    assert_eq!(session.bind_dex_exports(&[method.clone()]), 1);
    assert_eq!(session.bind_dex_exports(&[method]), 0);
    assert_eq!(session.bind_dex_exports(&dex.native_methods), 0);
    let methods = &session.compiled_jni_thunks;
    for (sig, addr) in [
        ("(Ljava/lang/String;)I", explicit),
        ("([I)I", long_addr),
        ("(II)I", short_addr),
    ] {
        let key = (class.clone(), "nativeInit".to_string(), sig.to_owned());
        assert_eq!(methods[&key].guest_fn_ptr, addr);
    }
    assert_eq!(session.pending_host_registrations[&class].len(), 2);
}
