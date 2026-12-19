use std::error::Error;
use std::path::Path;
use walzer32_bridge::{invoke_guest_full, BionicBridge, GlesBridge, JniBridge};
use walzer32_core::{FlatMemory, GuestAddr};
use walzer32_elf::{CompositeResolver, ElfLoader, LoadedLibrary};
use walzer32_rt::{calculate_sha256, AsyncJitConfig, DbtEngine};

/// Shared 32-bit guest runtime bundle used by CLI runner, benchmark, and AOT tools.
pub struct LoadedGuestRuntime {
    pub bionic: BionicBridge,
    pub jni: JniBridge,
    pub gles: GlesBridge,
    pub lib: LoadedLibrary,
    pub engine: DbtEngine<FlatMemory>,
}

impl LoadedGuestRuntime {
    /// Allocates guest memory, installs Bionic/JNI/GLES bridges, loads the ELF,
    /// configures the DBT engine, and optionally preloads a sidecar AOT cache.
    pub fn load(
        data: &[u8],
        so_path: Option<&str>,
        enable_async_jit: bool,
        load_aot_cache: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let memory_base = GuestAddr::new(0x2000_0000);
        let memory_size = 128 * 1024 * 1024;
        let mut mem = FlatMemory::new(memory_base, memory_size);

        let bionic_base = GuestAddr::new(0x2700_0000);
        let heap_base = GuestAddr::new(0x2710_0000);
        let bionic = BionicBridge::new(bionic_base, heap_base, 8 * 1024 * 1024);
        bionic.install_stubs(&mut mem)?;

        let jni_base = GuestAddr::new(0x2705_0000);
        let jni = JniBridge::new(jni_base);
        jni.install(&mut mem)?;

        let gles_base = GuestAddr::new(0x2708_0000);
        let gles_heap = GuestAddr::new(0x2709_0000);
        let gles = GlesBridge::new(gles_base, gles_heap);
        gles.install_stubs(&mut mem)?;

        let resolver = CompositeResolver::new().with(&bionic).with(&gles);
        let load_base = GuestAddr::new(0x2000_0000);
        let lib = ElfLoader::load(data, load_base, &mut mem, &resolver)?;

        let mut engine = DbtEngine::new(mem);
        if enable_async_jit {
            engine.enable_async_jit(AsyncJitConfig::default());
        }
        engine.cpu.set_sp(0x27FF_F000);

        if let (true, Some(path)) = (load_aot_cache, so_path) {
            let default_cache_path = format!("{path}.walzer32_cache");
            if Path::new(&default_cache_path).exists() {
                let hash = calculate_sha256(data);
                match engine.load_aot_cache_file(&default_cache_path, Some(&hash)) {
                    Ok(count) => println!(
                        "Preloaded {} AOT blocks from disk cache ({})",
                        count, default_cache_path
                    ),
                    Err(e) => eprintln!("Warning: failed to load AOT cache: {}", e),
                }
            }
        }

        Ok(Self {
            bionic,
            jni,
            gles,
            lib,
            engine,
        })
    }

    /// Executes `DT_INIT` and `DT_INIT_ARRAY` constructors in guest execution mode.
    pub fn run_constructors(&mut self, verbose: bool) -> Result<(), Box<dyn Error>> {
        let mut constructors = Vec::new();
        if let Some(init) = self.lib.init_func {
            constructors.push(init);
        }
        constructors.extend_from_slice(&self.lib.init_array);

        if verbose && !constructors.is_empty() {
            println!("\n[Executing {} Constructors]", constructors.len());
        }
        for (idx, &ctor) in constructors.iter().enumerate() {
            if verbose {
                println!("  [{}] Invoking ctor at {}", idx, ctor);
            }
            invoke_guest_full(
                &mut self.engine,
                &mut self.bionic,
                &mut self.jni,
                Some(&mut self.gles),
                ctor,
                &[],
            )?;
        }
        Ok(())
    }
}
