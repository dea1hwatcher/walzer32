use crate::runtime::LoadedGuestRuntime;
use walzer32_bridge::{invoke_guest_full, invoke_jni_onload};

pub fn execute_so(
    path: &str,
    data: &[u8],
    target_func: Option<&str>,
    args: &[u32],
    show_hud: bool,
) -> Result<u32, Box<dyn std::error::Error>> {
    println!("=== Walzer32 Execution Runner: {} ===", path);

    let mut runtime = LoadedGuestRuntime::load(data, Some(path), true, true)?;

    println!("Loaded library: {:?}", runtime.lib.soname.as_deref().unwrap_or("unnamed"));
    println!("Load Base:      {}", runtime.lib.load_base);
    println!("Virtual Size:   {:.2} KB", runtime.lib.total_size as f64 / 1024.0);
    println!("Exported syms:  {} symbols", runtime.lib.symbols.len());

    runtime.run_constructors(true)?;

    let LoadedGuestRuntime {
        mut bionic,
        mut jni,
        mut gles,
        lib,
        mut engine,
    } = runtime;

    // 6. Resolve Target Function
    let func_name = match target_func {
        Some(name) => name,
        None => {
            // Default: check if JNI_OnLoad exists
            if lib.find_symbol("JNI_OnLoad").is_some() {
                "JNI_OnLoad"
            } else {
                println!("\nAvailable exported symbols:");
                let mut sym_names: Vec<_> = lib.symbols.keys().collect();
                sym_names.sort();
                for name in sym_names.iter().take(20) {
                    println!("  - {}", name);
                }
                if sym_names.len() > 20 {
                    println!("  ... and {} more", sym_names.len() - 20);
                }
                return Err("No function specified with --func <name>".into());
            }
        }
    };

    let func_addr = lib
        .find_symbol(func_name)
        .ok_or_else(|| format!("Function '{}' not found in exported symbols", func_name))?;

    println!("\n[Invoking Target Function]");
    println!("  Function:  {}", func_name);
    println!("  Address:   {}", func_addr);
    println!("  Arguments: {:?}", args);

    let start_time = std::time::Instant::now();

    let res = if func_name == "JNI_OnLoad" {
        invoke_jni_onload(&mut engine, &mut bionic, &mut jni, func_addr)
    } else {
        invoke_guest_full(&mut engine, &mut bionic, &mut jni, Some(&mut gles), func_addr, args)
    };

    let elapsed = start_time.elapsed();

    match res {
        Ok(result) => {
            println!("\n=== Execution Completed ===");
            println!("Return value: {} (0x{:08x})", result, result);
            println!("Execution time: {:.3} ms", elapsed.as_secs_f64() * 1000.0);
            println!("Insts executed: {}", engine.total_insts_executed);
            println!(
                "JIT Cache:    {} blocks cached (hits: {}, misses: {})",
                engine.cache.count(),
                engine.cache.hits,
                engine.cache.misses
            );

            if let Some(stats) = engine.async_jit_stats() {
                println!(
                    "Async JIT:    {} superblocks compiled ({} enqueued, {} deduped, {} workers)",
                    stats.jobs_completed,
                    stats.jobs_enqueued,
                    stats.dedup_filtered,
                    stats.worker_count
                );
            }

            if gles.total_draw_calls > 0 || !gles.draw_calls.is_empty() || gles.swap_count > 0 {
                println!("\n[Graphics (EGL/GLES) Passthrough Stats]");
                println!("  Total draw calls: {}", gles.total_draw_calls);
                println!("  Buffer swaps:     {}", gles.swap_count);
                println!("  Active program:   {}", gles.active_program);
                println!("  Viewport:         {:?}", gles.viewport);
                println!("  Clear color:      {:?}", gles.clear_color);
            }

            if !bionic.logs.is_empty() {
                println!("\n[Captured Android Logs (Logcat)]");
                for log in &bionic.logs {
                    let prio_char = match log.priority {
                        2 => 'V',
                        3 => 'D',
                        4 => 'I',
                        5 => 'W',
                        6 => 'E',
                        7 => 'F',
                        _ => '?',
                    };
                    println!("  [{}/{}] {}", prio_char, log.tag, log.text);
                }
            }

            if !jni.registered_natives.is_empty() {
                println!("\n[Dynamically Registered JNI Methods]");
                for m in &jni.registered_natives {
                    println!("  -> {} {} at {}", m.name, m.signature, m.fn_ptr);
                }
            }

            if show_hud {
                engine
                    .telemetry
                    .update_memory_usage(lib.total_size, engine.pool.allocated_bytes());
                engine
                    .telemetry
                    .update_mips(engine.total_insts_executed, elapsed.as_secs_f64());
                println!("\n{}", engine.render_telemetry_hud());
            }

            Ok(result)
        }
        Err(e) => {
            eprintln!("\nExecution Trapped with Error: {}", e);
            let lib_name = lib.soname.as_deref().unwrap_or(path);
            let mut info =
                walzer32_rt::tombstone::LibraryInfo::new(lib_name, lib.load_base, lib.total_size);
            for (sym, &addr) in &lib.symbols {
                info.add_symbol(sym, addr);
            }
            let tombstone = engine.capture_tombstone(
                walzer32_rt::tombstone::TombstoneSignal::Trap {
                    message: e.to_string(),
                },
                &[info],
                "main",
                std::process::id(),
                std::process::id(),
                Some(&e.to_string()),
            );
            println!("\n[Android Tombstone Crash Report]");
            println!("{}", tombstone.format_tombstone());
            Err(e.into())
        }
    }
}
