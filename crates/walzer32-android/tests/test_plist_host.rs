use walzer32_android::Walzer32Session;
use walzer32_core::{GuestAddr, Memory, Reg};

fn find_workspace_path(rel: &str) -> Option<std::path::PathBuf> {
    let candidates = [
        std::path::PathBuf::from(rel),
        std::path::PathBuf::from(format!("../../{}", rel)),
        std::path::PathBuf::from(format!("d:/transd/{}", rel)),
    ];
    candidates.into_iter().find(|p| p.exists())
}

fn read_guest_cstr(session: &Walzer32Session, ptr: u32) -> String {
    if ptr < 0x1000 {
        return String::new();
    }
    let mut out = Vec::new();
    for i in 0..512u32 {
        match session.engine.mem.read_u8(GuestAddr::new(ptr + i)) {
            Ok(0) | Err(_) => break,
            Ok(b) => out.push(b),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn objc_cls(session: &mut Walzer32Session, lk: GuestAddr, name: &[u8]) -> u32 {
    let p = session.alloc_guest_bytes(name).unwrap();
    session.call_native(lk, &[p]).unwrap_or(0)
}

fn objc_sel(session: &mut Walzer32Session, sr: GuestAddr, name: &[u8]) -> u32 {
    let p = session.alloc_guest_bytes(name).unwrap();
    session.call_native(sr, &[p]).unwrap_or(0)
}

fn msg0(session: &mut Walzer32Session, lkp: GuestAddr, recv: u32, sel: u32) -> u32 {
    if recv == 0 || sel == 0 {
        return 0;
    }
    let Ok(imp) = session.call_native(lkp, &[recv, sel]) else {
        return 0;
    };
    session.call_native(GuestAddr::new(imp), &[recv, sel]).unwrap_or(0)
}

fn msg1(session: &mut Walzer32Session, lkp: GuestAddr, recv: u32, sel: u32, a1: u32) -> u32 {
    if recv == 0 || sel == 0 {
        return 0;
    }
    let Ok(imp) = session.call_native(lkp, &[recv, sel]) else {
        return 0;
    };
    session.call_native(GuestAddr::new(imp), &[recv, sel, a1]).unwrap_or(0)
}

fn msg2(session: &mut Walzer32Session, lkp: GuestAddr, recv: u32, sel: u32, a1: u32, a2: u32) -> u32 {
    if recv == 0 || sel == 0 {
        return 0;
    }
    let Ok(imp) = session.call_native(lkp, &[recv, sel]) else {
        return 0;
    };
    session.call_native(GuestAddr::new(imp), &[recv, sel, a1, a2]).unwrap_or(0)
}

fn msg4(
    session: &mut Walzer32Session,
    lkp: GuestAddr,
    recv: u32,
    sel: u32,
    a1: u32,
    a2: u32,
    a3: u32,
    a4: u32,
) -> u32 {
    if recv == 0 || sel == 0 {
        return 0;
    }
    let Ok(imp) = session.call_native(lkp, &[recv, sel]) else {
        return 0;
    };
    session.call_native(GuestAddr::new(imp), &[recv, sel, a1, a2, a3, a4]).unwrap_or(0)
}

#[test]
#[ignore = "uses external test_libs and scratch/zombieroadtrip.apk"]
fn test_repro_plist_parsing() {
    let Some(libs_dir) = find_workspace_path("test_libs") else {
        eprintln!("Skipping: test_libs missing");
        return;
    };
    let Some(apk_path) = find_workspace_path("scratch/zombieroadtrip.apk") else {
        eprintln!("Skipping: scratch/zombieroadtrip.apk missing");
        return;
    };

    let apk_bytes = std::fs::read(&apk_path).expect("read apk");
    let pkg = walzer32_apk::ApkPackage::open(&apk_bytes).expect("open apk");
    let plist_bytes = pkg.archive().read_file("assets/menu_01-hd.plist").expect("read plist from apk");
    println!("Extracted assets/menu_01-hd.plist: {} bytes", plist_bytes.len());

    let mut session = Walzer32Session::new(GuestAddr::new(0x7000_0000), 0x800_0000).expect("session");
    session.configure_package_identity("com.noodlecake.zombieroadtrip", None, Some("Zombie Road Trip"));
    session.jni.apk_path = "/data/app/base.apk".to_string();
    session.register_vfs_file("/data/app/base.apk", apk_bytes.clone());
    session.attach_apk(apk_bytes);

    for name in [
        "libgnustl_shared.so",
        "libdispatch.so",
        "libobjc.so",
        "libfoundation.so",
        "libcoregraphics.so",
        "libquartzcore.so",
        "libuikit.so",
        "libcocos2d.so",
    ] {
        let p = libs_dir.join(name);
        let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {}", p.display(), e));
        eprintln!("Loading {}...", name);
        session.load_library_bytes(name, &bytes).unwrap_or_else(|e| panic!("load {}: {:?}", name, e));
        eprintln!("Loaded {}", name);
    }
    eprintln!("Calling GSInitializeProcess...");

    // Initialize GNUstep Process: GSInitializeProcess(1, ["zombieroadtrip", NULL], [NULL])
    let gs_init = session.find_loaded_symbol("GSInitializeProcess").expect("GSInitializeProcess");
    let arg0 = session.alloc_guest_bytes(b"zombieroadtrip\0").unwrap();
    let argv = session.alloc_guest_bytes(&[
        arg0.to_le_bytes()[0], arg0.to_le_bytes()[1], arg0.to_le_bytes()[2], arg0.to_le_bytes()[3],
        0, 0, 0, 0,
    ]).unwrap();
    let envp = session.alloc_guest_bytes(&[0u8; 4]).unwrap();
    let gs_res = session.call_native(gs_init, &[1, argv, envp]);
    println!("GSInitializeProcess -> {:?}", gs_res);

    let lk = session.find_loaded_symbol("objc_lookup_class").expect("objc_lookup_class");
    let sr = session.find_loaded_symbol("sel_registerName").expect("sel_registerName");
    let lkp = session.find_loaded_symbol("objc_msg_lookup").expect("objc_msg_lookup");
    println!("ObjC syms: lk=0x{:x} sr=0x{:x} lkp=0x{:x}", lk.as_u32(), sr.as_u32(), lkp.as_u32());

    // Create NSAutoreleasePool
    let pool_cls = objc_cls(&mut session, lk, b"NSAutoreleasePool\0");
    let sel_alloc = objc_sel(&mut session, sr, b"alloc\0");
    let sel_init = objc_sel(&mut session, sr, b"init\0");
    let pool_raw = msg0(&mut session, lkp, pool_cls, sel_alloc);
    let pool = msg0(&mut session, lkp, pool_raw, sel_init);
    println!("pool = 0x{:08x}", pool);

    let ns_cls = objc_cls(&mut session, lk, b"NSString\0");
    let da_cls = objc_cls(&mut session, lk, b"NSData\0");
    let nd_cls = objc_cls(&mut session, lk, b"NSDictionary\0");
    let ps_cls = objc_cls(&mut session, lk, b"NSPropertyListSerialization\0");
    let xp_cls = objc_cls(&mut session, lk, b"NSXMLParser\0");
    let fu_cls = objc_cls(&mut session, lk, b"CCFileUtils\0");

    let sel_utf8 = objc_sel(&mut session, sr, b"stringWithUTF8String:\0");
    let sel_cstr = objc_sel(&mut session, sr, b"UTF8String\0");
    let sel_len = objc_sel(&mut session, sr, b"length\0");
    let sel_cnt = objc_sel(&mut session, sr, b"count\0");
    let sel_pl = objc_sel(&mut session, sr, b"propertyList\0");
    let sel_dwb = objc_sel(&mut session, sr, b"dataWithBytes:length:\0");
    let sel_swcf = objc_sel(&mut session, sr, b"stringWithContentsOfFile:\0");
    let sel_swcf_enc = objc_sel(&mut session, sr, b"stringWithContentsOfFile:encoding:error:\0");
    let sel_init_de = objc_sel(&mut session, sr, b"initWithData:encoding:\0");
    let sel_dcf = objc_sel(&mut session, sr, b"dictionaryWithContentsOfFile:\0");
    let sel_init_da = objc_sel(&mut session, sr, b"initWithData:\0");
    let sel_parse = objc_sel(&mut session, sr, b"parse\0");
    let sel_perr = objc_sel(&mut session, sr, b"parserError\0");
    let sel_ldesc = objc_sel(&mut session, sr, b"localizedDescription\0");
    let sel_line = objc_sel(&mut session, sr, b"lineNumber\0");
    let sel_col = objc_sel(&mut session, sr, b"columnNumber\0");
    let sel_pl_data = objc_sel(&mut session, sr, b"propertyListWithData:options:format:error:\0");
    let sel_fp = objc_sel(&mut session, sr, b"fullPathFromRelativePath:\0");
    let sel_desc = objc_sel(&mut session, sr, b"description\0");

    // 1. Test tiny inline XML plist string
    let p_tiny = session.alloc_guest_bytes(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>a</key><string>b</string></dict></plist>\0").unwrap();
    let s_tiny = msg1(&mut session, lkp, ns_cls, sel_utf8, p_tiny);
    let pl_tiny = msg0(&mut session, lkp, s_tiny, sel_pl);
    let cnt_tiny = msg0(&mut session, lkp, pl_tiny, sel_cnt);
    println!("1) tiny XML string: s=0x{:08x} pl=0x{:08x} cnt={}", s_tiny, pl_tiny, cnt_tiny);

    // 2. Test NSData from real plist bytes
    let plist_guest = session.alloc_guest_bytes(&plist_bytes).unwrap();
    let ns_data = msg2(&mut session, lkp, da_cls, sel_dwb, plist_guest, plist_bytes.len() as u32);
    let dlen = msg0(&mut session, lkp, ns_data, sel_len);
    println!("2) NSData: ptr=0x{:08x} len={}", ns_data, dlen);

    // 3. Test NSPropertyListSerialization on real NSData
    let err_out = session.alloc_guest_bytes(&[0u8; 8]).unwrap();
    let fmt_out = err_out + 4;
    let pl_ser = msg4(&mut session, lkp, ps_cls, sel_pl_data, ns_data, 0, fmt_out, err_out);
    let pl_ser_cnt = msg0(&mut session, lkp, pl_ser, sel_cnt);
    let err_obj = session.engine.mem.read_u32(GuestAddr::new(err_out)).unwrap_or(0);
    let err_desc = if err_obj != 0 {
        let d = msg0(&mut session, lkp, err_obj, sel_ldesc);
        let c = msg0(&mut session, lkp, d, sel_cstr);
        read_guest_cstr(&session, c)
    } else { String::new() };
    println!("3) propertyListWithData: pl=0x{:08x} cnt={} fmt={} err=0x{:08x} '{}'",
        pl_ser, pl_ser_cnt,
        session.engine.mem.read_u32(GuestAddr::new(fmt_out)).unwrap_or(0),
        err_obj, err_desc);

    // 4. Test NSXMLParser directly on real NSData
    let xp_raw = msg0(&mut session, lkp, xp_cls, sel_alloc);
    let xp = msg1(&mut session, lkp, xp_raw, sel_init_da, ns_data);
    let xp_ok = msg0(&mut session, lkp, xp, sel_parse);
    let xp_ln = msg0(&mut session, lkp, xp, sel_line);
    let xp_cl = msg0(&mut session, lkp, xp, sel_col);
    let xp_err = msg0(&mut session, lkp, xp, sel_perr);
    let xp_desc = if xp_err != 0 {
        let d = msg0(&mut session, lkp, xp_err, sel_ldesc);
        let c = msg0(&mut session, lkp, d, sel_cstr);
        read_guest_cstr(&session, c)
    } else { String::new() };
    println!("4) NSXMLParser: ok={} line={} col={} err=0x{:08x} '{}'", xp_ok, xp_ln, xp_cl, xp_err, xp_desc);

    // 5. Test NSString initWithData:encoding:4 -> propertyList
    let s_u8_raw = msg0(&mut session, lkp, ns_cls, sel_alloc);
    let s_u8 = msg2(&mut session, lkp, s_u8_raw, sel_init_de, ns_data, 4);
    let len_u8 = msg0(&mut session, lkp, s_u8, sel_len);
    let pl_u8 = msg0(&mut session, lkp, s_u8, sel_pl);
    let cnt_u8 = msg0(&mut session, lkp, pl_u8, sel_cnt);
    println!("5) NSString initWithData(UTF8): s=0x{:08x} len={} pl=0x{:08x} cnt={}", s_u8, len_u8, pl_u8, cnt_u8);

    // 6. Test NSDictionary dictionaryWithContentsOfFile & stringWithContentsOfFile on APK VFS path
    let p_apk_plist = session.alloc_guest_bytes(b"/data/app/base.apk/assets/menu_01-hd.plist\0").unwrap();
    let ns_apk_plist = msg1(&mut session, lkp, ns_cls, sel_utf8, p_apk_plist);
    let s_fc = msg1(&mut session, lkp, ns_cls, sel_swcf, ns_apk_plist);
    let len_fc = msg0(&mut session, lkp, s_fc, sel_len);
    let err2_out = session.alloc_guest_bytes(&[0u8; 4]).unwrap();
    let s_fc4 = msg4(&mut session, lkp, ns_cls, sel_swcf_enc, ns_apk_plist, 4, err2_out, 0);
    let d_nd = msg1(&mut session, lkp, nd_cls, sel_dcf, ns_apk_plist);
    let cnt_nd = msg0(&mut session, lkp, d_nd, sel_cnt);
    println!("6) File APIs: swcf=0x{:08x}(len={}) swcf4=0x{:08x} dict=0x{:08x}(cnt={})", s_fc, len_fc, s_fc4, d_nd, cnt_nd);

    // 7. Test CCFileUtils
    let p_rel = session.alloc_guest_bytes(b"menu_01.plist\0").unwrap();
    let ns_rel = msg1(&mut session, lkp, ns_cls, sel_utf8, p_rel);
    let fp_res = msg1(&mut session, lkp, fu_cls, sel_fp, ns_rel);
    let fp_cs = msg0(&mut session, lkp, fp_res, sel_cstr);
    let fp_str = read_guest_cstr(&session, fp_cs);
    let d_fu = msg1(&mut session, lkp, fu_cls, sel_dcf, ns_rel);
    let cnt_fu = msg0(&mut session, lkp, d_fu, sel_cnt);
    let _ = sel_desc;
    println!("7) CCFileUtils: fp='{}' dict=0x{:08x}(cnt={})", fp_str, d_fu, cnt_fu);

    let _ = Reg::R0;
}

#[test]
fn test_scan_nsxml_blocks_for_flag_splits() {
    let Some(libs_dir) = find_workspace_path("test_libs") else { return; };
    let bytes = std::fs::read(libs_dir.join("libfoundation.so")).unwrap();
    let base = GuestAddr::new(0x7100_0000);
    let mut mem = walzer32_core::FlatMemory::new(base, 0x80_0000);
    mem.write_bytes(base, &bytes).unwrap();
    // Trace all reachable Thumb blocks starting at NSXMLParser::parse (0x1f8240), GSXMLPListParser (0x1a1fdc..0x1a3520), GSPropertyListMake (0x1a69dc)
    for (label, start_off, end_off) in [
        ("NSXMLParser::parse", 0x1f8240u32, 0x1f972cu32),
        ("GSXMLPListParser::parse", 0x1a3428u32, 0x1a351eu32),
        ("GSPropertyListMake", 0x1a69dcu32, 0x1a6e18u32),
    ] {
        let mut q = std::collections::VecDeque::new();
        let mut seen = std::collections::BTreeSet::new();
        q.push_back(base.add(start_off));
        while let Some(pc) = q.pop_front() {
            let a = pc.as_u32() & !1;
            if a < base.as_u32() + start_off || a >= base.as_u32() + end_off || !seen.insert(a) {
                continue;
            }
            if let Ok(b) = walzer32_ir::Lifter::lift_block(&mem, GuestAddr::new(a), true) {
                let last_sets_flags = b.insts.last().map(|ins| matches!(ins.op, walzer32_decoder::Op::Alu { op, set_flags, .. } if set_flags || op.is_test())).unwrap_or(false);
                let any_test_before_non_cond = !matches!(b.exit, walzer32_ir::BlockExit::BranchCond { .. } | walzer32_ir::BlockExit::IndirectCond { .. })
                    && b.insts.iter().rev().take(4).any(|ins| matches!(ins.op, walzer32_decoder::Op::Alu { op, .. } if op.is_test()));
                if b.insts.len() >= 60 || any_test_before_non_cond || !b.insts.first().map(|i| i.cond.is_always()).unwrap_or(true) {
                    println!("[{}] block 0x{:06x} len={} exit={:?} first_cond={:?} last_flags={} test_near_exit={}",
                        label, a - base.as_u32(), b.insts.len(), b.exit, b.insts.first().map(|i| i.cond), last_sets_flags, any_test_before_non_cond);
                }
                let mut push_t = |t: GuestAddr| { q.push_back(t); };
                match b.exit {
                    walzer32_ir::BlockExit::Direct(t) => push_t(t),
                    walzer32_ir::BlockExit::BranchCond { target, fallthrough, .. }
                    | walzer32_ir::BlockExit::CompareBranch { target, fallthrough, .. } => { push_t(target); push_t(fallthrough); }
                    walzer32_ir::BlockExit::IndirectCond { fallthrough, .. }
                    | walzer32_ir::BlockExit::IndirectLink { fallthrough, .. } => push_t(fallthrough),
                    _ => {}
                }
                if b.is_call {
                    push_t(GuestAddr::new(a + b.byte_size as u32));
                }
            }
        }
    }
}

#[test]
fn test_check_libobjc_and_nsxml_blocks() {
    let Some(libs_dir) = find_workspace_path("test_libs") else { return; };
    for (name, off) in [("libobjc.so", 0x5282u32), ("libobjc.so", 0x528eu32), ("libfoundation.so", 0x1f8cc6u32)] {
        let bytes = std::fs::read(libs_dir.join(name)).unwrap();
        let base = GuestAddr::new(0x7100_0000);
        let mut mem = walzer32_core::FlatMemory::new(base, 0x80_0000);
        mem.write_bytes(base, &bytes).unwrap();
        let pc = base.add(off);
        let block = walzer32_ir::Lifter::lift_block(&mem, pc, true).unwrap();
        println!("=== {}+0x{:x} (exit={:?}) ===", name, off, block.exit);
        for (i, inst) in block.insts.iter().enumerate() {
            println!("  [{:02}] pc=0x{:08x} (r=0x{:08x}, m=0x{:08x}) cond={:?} => {:?}",
                i, block.inst_pc(i).as_u32(), block.pc_read_val(i), block.pc_mem_read_val(i), inst.cond, inst.op);
        }
    }
}
