use walzer32_core::{GuestAddr, Memory, Reg};
use walzer32_rt::{DbtEngine, EngineError, EngineStepResult};
#[cfg(unix)]
use libc;
use crate::asset::AssetBridge;
use crate::audio::AudioBridge;
use crate::bionic::BionicBridge;
use crate::gles::GlesBridge;
use crate::hardware_buffer::HardwareBufferBridge;
use crate::jni::JniBridge;
use crate::vulkan::VulkanBridge;

pub const SENTINEL_RETURN_ADDR: u32 = 0xDEAD_BEE0;

/// Invokes a 32-bit guest function conforming to ARM AAPCS calling convention
pub fn invoke_guest<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<u32, EngineError> {
    invoke_guest_extended(engine, bionic, jni, None, None, None, None, func_addr, args)
}

/// Invokes a 32-bit guest function with optional GLES passthrough support
pub fn invoke_guest_full<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    gles: Option<&mut GlesBridge>,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<u32, EngineError> {
    invoke_guest_extended(engine, bionic, jni, gles, None, None, None, func_addr, args)
}

pub fn dispatch_bridge_svc<M: Memory>(
    imm: u32,
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    gles: &mut Option<&mut GlesBridge>,
    audio: &mut Option<&mut AudioBridge>,
    asset: &mut Option<&mut AssetBridge>,
    hw_buffer: &mut Option<&mut HardwareBufferBridge>,
    vulkan: &mut Option<&mut VulkanBridge>,
) -> Result<(), EngineError> {
    // qsort/bsearch need to invoke the guest comparator callback synchronously.
    if (imm & 0xFF0000) == crate::bionic::BIONIC_SVC_MAGIC {
        let id = imm & 0xFFFF;
        if id == crate::bionic::BionicFuncId::Qsort as u32
            || id == crate::bionic::BionicFuncId::Bsearch as u32
        {
            if handle_guest_comparator_call(
                id, engine, bionic, jni, gles, audio, asset, hw_buffer, vulkan,
            )? {
                return Ok(());
            }
        }
    }
    if bionic.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
        engine.sync_signal_state(&bionic.signal_state);
        return Ok(());
    }
    if jni.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
        return Ok(());
    }
    if let Some(g) = gles.as_deref_mut() {
        if g.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
            return Ok(());
        }
    }
    if let Some(a) = audio.as_deref_mut() {
        if a.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
            return Ok(());
        }
    }
    if let Some(ast) = asset.as_deref_mut() {
        if ast.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
            return Ok(());
        }
    }
    if let Some(hb) = hw_buffer.as_deref_mut() {
        if hb.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
            return Ok(());
        }
    }
    if let Some(vk) = vulkan.as_deref_mut() {
        if vk.handle_svc(imm, &mut engine.cpu, &mut engine.mem)? {
            return Ok(());
        }
    }
    Ok(())
}

/// Runs a guest callback with the given args from `saved_cpu` and returns R0.
/// The engine CPU state is left at the callback's return state; callers are
/// expected to restore `saved_cpu` afterwards.
fn call_guest_callback<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    gles: &mut Option<&mut GlesBridge>,
    audio: &mut Option<&mut AudioBridge>,
    asset: &mut Option<&mut AssetBridge>,
    hw_buffer: &mut Option<&mut HardwareBufferBridge>,
    vulkan: &mut Option<&mut VulkanBridge>,
    saved_cpu: &walzer32_core::CpuState,
    func_addr: u32,
    args: &[u32],
) -> Result<u32, EngineError> {
    engine.cpu = saved_cpu.clone();
    if !args.is_empty() {
        engine.cpu.set_reg(Reg::R0, args[0]);
    }
    if args.len() > 1 {
        engine.cpu.set_reg(Reg::R1, args[1]);
    }
    if args.len() > 2 {
        engine.cpu.set_reg(Reg::R2, args[2]);
    }
    if args.len() > 3 {
        engine.cpu.set_reg(Reg::R3, args[3]);
    }
    engine.cpu.set_lr(SENTINEL_RETURN_ADDR);
    engine.cpu.set_thumb((func_addr & 1) != 0);
    engine.cpu.set_pc(GuestAddr::new(func_addr & !1));

    let mut steps: u64 = 0;
    while (engine.cpu.pc().as_u32() & !1) != (SENTINEL_RETURN_ADDR & !1) {
        steps += 1;
        if steps > 50_000_000 {
            return Err(EngineError::Trap(
                "guest callback exceeded execution limit".into(),
            ));
        }
        match engine.step()? {
            EngineStepResult::Syscall(_) => {
                if let Some(imm) = engine.last_svc_imm() {
                    dispatch_bridge_svc(
                        imm, engine, bionic, jni, gles, audio, asset, hw_buffer, vulkan,
                    )?;
                }
            }
            EngineStepResult::Halted { .. } => break,
            EngineStepResult::Continue | EngineStepResult::Breakpoint { .. } => {}
        }
    }
    Ok(engine.cpu.reg(Reg::R0))
}

/// Hook used by the shared qsort/bsearch implementation to allocate comparator
/// operand memory and run the guest comparator. Single-threaded and
/// multi-threaded SVC dispatchers provide their own implementations.
trait GuestCallbackRunner {
    fn alloc_scratch<M: Memory>(&mut self, engine: &mut DbtEngine<M>, size: u32) -> u32;
    fn free_scratch<M: Memory>(&mut self, engine: &mut DbtEngine<M>, ptr: u32);
    fn call_comparator<M: Memory>(
        &mut self,
        engine: &mut DbtEngine<M>,
        saved: &walzer32_core::CpuState,
        compar: u32,
        a: u32,
        b: u32,
    ) -> Result<i32, EngineError>;
}

struct SingleThreadedRunner<'a> {
    bionic: &'a mut BionicBridge,
    jni: &'a mut JniBridge,
    gles: Option<&'a mut GlesBridge>,
    audio: Option<&'a mut AudioBridge>,
    asset: Option<&'a mut AssetBridge>,
    hw_buffer: Option<&'a mut HardwareBufferBridge>,
    vulkan: Option<&'a mut VulkanBridge>,
}

impl GuestCallbackRunner for SingleThreadedRunner<'_> {
    fn alloc_scratch<M: Memory>(&mut self, engine: &mut DbtEngine<M>, size: u32) -> u32 {
        self.bionic
            .alloc_guest_memory(size, 8, &mut engine.mem)
            .as_u32()
    }

    fn free_scratch<M: Memory>(&mut self, _engine: &mut DbtEngine<M>, ptr: u32) {
        self.bionic.free_guest_memory(ptr);
    }

    fn call_comparator<M: Memory>(
        &mut self,
        engine: &mut DbtEngine<M>,
        saved: &walzer32_core::CpuState,
        compar: u32,
        a: u32,
        b: u32,
    ) -> Result<i32, EngineError> {
        let r = call_guest_callback(
            engine,
            self.bionic,
            self.jni,
            &mut self.gles,
            &mut self.audio,
            &mut self.asset,
            &mut self.hw_buffer,
            &mut self.vulkan,
            saved,
            compar,
            &[a, b],
        )?;
        Ok(r as i32)
    }
}

struct MtRunner<'a> {
    runtime: &'a SharedGuestRuntime,
    tid: u32,
}

impl GuestCallbackRunner for MtRunner<'_> {
    fn alloc_scratch<M: Memory>(&mut self, engine: &mut DbtEngine<M>, size: u32) -> u32 {
        let mut bionic = self.runtime.bionic.lock().unwrap();
        bionic
            .alloc_guest_memory(size, 8, &mut engine.mem)
            .as_u32()
    }

    fn free_scratch<M: Memory>(&mut self, _engine: &mut DbtEngine<M>, ptr: u32) {
        let mut bionic = self.runtime.bionic.lock().unwrap();
        bionic.free_guest_memory(ptr);
    }

    fn call_comparator<M: Memory>(
        &mut self,
        engine: &mut DbtEngine<M>,
        saved: &walzer32_core::CpuState,
        compar: u32,
        a: u32,
        b: u32,
    ) -> Result<i32, EngineError> {
        engine.cpu = saved.clone();
        engine.cpu.set_reg(Reg::R0, a);
        engine.cpu.set_reg(Reg::R1, b);
        engine.cpu.set_lr(SENTINEL_RETURN_ADDR);
        engine.cpu.set_thumb((compar & 1) != 0);
        engine.cpu.set_pc(GuestAddr::new(compar & !1));

        let mut steps: u64 = 0;
        while (engine.cpu.pc().as_u32() & !1) != (SENTINEL_RETURN_ADDR & !1) {
            steps += 1;
            if steps > 50_000_000 {
                return Err(EngineError::Trap(
                    "guest callback exceeded execution limit".into(),
                ));
            }
            match engine.step()? {
                EngineStepResult::Syscall(_) => {
                    if let Some(imm) = engine.last_svc_imm() {
                        // Comparators are pure leaf functions: any SVCs they make
                        // are handled here, and blocking ops/thread spawns do not
                        // occur.
                        let _ = dispatch_svc_mt(imm, self.tid, engine, self.runtime)?;
                    }
                }
                EngineStepResult::Halted { .. } => break,
                EngineStepResult::Continue | EngineStepResult::Breakpoint { .. } => {}
            }
        }
        Ok(engine.cpu.reg(Reg::R0) as i32)
    }
}

/// Handles qsort/bsearch with a real guest comparator. Returns Ok(false) when
/// there is no comparator (compar == 0) so the bridge's fallback can run.
fn handle_guest_comparator_call_with<M: Memory, R: GuestCallbackRunner>(
    id: u32,
    engine: &mut DbtEngine<M>,
    runner: &mut R,
) -> Result<bool, EngineError> {
    use crate::bionic::BionicFuncId;
    let saved = engine.cpu.clone();
    if id == BionicFuncId::Qsort as u32 {
        let base = saved.reg(Reg::R0);
        let nmemb = saved.reg(Reg::R1) as usize;
        let size = saved.reg(Reg::R2) as usize;
        let compar = saved.reg(Reg::R3);
        if compar == 0 {
            return Ok(false);
        }
        if base == 0 || nmemb > 1 && size == 0 {
            engine.cpu.set_reg(Reg::R0, 0);
            return Ok(true);
        }
        if nmemb > 1 {
            let mut elems: Vec<Vec<u8>> = Vec::with_capacity(nmemb);
            for i in 0..nmemb {
                let mut buf = vec![0u8; size];
                engine
                    .mem
                    .read_bytes(GuestAddr::new(base.wrapping_add((i * size) as u32)), &mut buf)?;
                elems.push(buf);
            }
            // Scratch area for comparator operands (2 elements).
            let scratch = runner.alloc_scratch(engine, (size * 2) as u32);
            if scratch == 0 {
                return Ok(false);
            }
            let scratch_a = scratch;
            let scratch_b = scratch_a.wrapping_add(size as u32);

            // Bottom-up merge sort to keep comparator call count at O(n log n).
            let mut src: Vec<Vec<u8>> = elems;
            let mut dst: Vec<Vec<u8>> = vec![Vec::new(); nmemb];
            let mut width = 1usize;
            while width < nmemb {
                let mut i = 0usize;
                while i < nmemb {
                    let mid = (i + width).min(nmemb);
                    let end = (i + 2 * width).min(nmemb);
                    let (mut l, mut r, mut k) = (i, mid, i);
                    while l < mid && r < end {
                        engine.mem.write_bytes(GuestAddr::new(scratch_a), &src[l])?;
                        engine.mem.write_bytes(GuestAddr::new(scratch_b), &src[r])?;
                        let c = runner.call_comparator(engine, &saved, compar, scratch_a, scratch_b)?;
                        if c <= 0 {
                            dst[k] = std::mem::take(&mut src[l]);
                            l += 1;
                        } else {
                            dst[k] = std::mem::take(&mut src[r]);
                            r += 1;
                        }
                        k += 1;
                    }
                    while l < mid {
                        dst[k] = std::mem::take(&mut src[l]);
                        l += 1;
                        k += 1;
                    }
                    while r < end {
                        dst[k] = std::mem::take(&mut src[r]);
                        r += 1;
                        k += 1;
                    }
                    i += 2 * width;
                }
                std::mem::swap(&mut src, &mut dst);
                width *= 2;
            }
            for (i, e) in src.iter().enumerate() {
                engine
                    .mem
                    .write_bytes(GuestAddr::new(base.wrapping_add((i * size) as u32)), e)?;
            }
            runner.free_scratch(engine, scratch);
        }
        engine.cpu = saved;
        engine.cpu.set_reg(Reg::R0, 0);
        return Ok(true);
    }

    // bsearch(key, base, nmemb, size, compar)
    let key_ptr = saved.reg(Reg::R0);
    let base = saved.reg(Reg::R1);
    let nmemb = saved.reg(Reg::R2) as usize;
    let size = saved.reg(Reg::R3) as usize;
    let compar = {
        let mut b = [0u8; 4];
        engine
            .mem
            .read_bytes(GuestAddr::new(saved.sp()), &mut b)
            .ok()
            .map(|_| u32::from_le_bytes(b))
            .unwrap_or(0)
    };
    if compar == 0 {
        return Ok(false);
    }
    let mut result = 0u32;
    if key_ptr != 0 && base != 0 && nmemb > 0 && size > 0 {
        let mut lo = 0usize;
        let mut hi = nmemb;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let elem = base.wrapping_add((mid * size) as u32);
            let r = runner.call_comparator(engine, &saved, compar, key_ptr, elem)?;
            if r == 0 {
                result = elem;
                break;
            } else if r < 0 {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
    }
    engine.cpu = saved;
    engine.cpu.set_reg(Reg::R0, result);
    Ok(true)
}

/// Handles qsort/bsearch with a guest comparator in the single-threaded
/// dispatcher (direct bridge references).
#[allow(clippy::too_many_arguments)]
fn handle_guest_comparator_call<M: Memory>(
    id: u32,
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    gles: &mut Option<&mut GlesBridge>,
    audio: &mut Option<&mut AudioBridge>,
    asset: &mut Option<&mut AssetBridge>,
    hw_buffer: &mut Option<&mut HardwareBufferBridge>,
    vulkan: &mut Option<&mut VulkanBridge>,
) -> Result<bool, EngineError> {
    let mut runner = SingleThreadedRunner {
        bionic,
        jni,
        gles: gles.as_deref_mut(),
        audio: audio.as_deref_mut(),
        asset: asset.as_deref_mut(),
        hw_buffer: hw_buffer.as_deref_mut(),
        vulkan: vulkan.as_deref_mut(),
    };
    handle_guest_comparator_call_with(id, engine, &mut runner)
}

/// Handles qsort/bsearch with a guest comparator in the multi-threaded
/// dispatcher used by the real app runtime.
fn handle_guest_comparator_call_mt<M: Memory>(
    id: u32,
    tid: u32,
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
) -> Result<bool, EngineError> {
    let mut runner = MtRunner { runtime, tid };
    handle_guest_comparator_call_with(id, engine, &mut runner)
}

/// Invokes a 32-bit guest function with optional GLES, Audio, Asset, and HardwareBuffer passthrough support
pub fn invoke_guest_extended<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    gles: Option<&mut GlesBridge>,
    audio: Option<&mut AudioBridge>,
    asset: Option<&mut AssetBridge>,
    hw_buffer: Option<&mut HardwareBufferBridge>,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<u32, EngineError> {
    invoke_guest_all(
        engine, bionic, jni, gles, audio, asset, hw_buffer, None, func_addr, args,
    )
}

/// Prepares ARM32 AAPCS registers, stack arguments, LR sentinel, Thumb bit, and PC
/// for invoking a guest function.
pub fn prepare_guest_call<M: Memory>(
    engine: &mut DbtEngine<M>,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<(), EngineError> {
    if !args.is_empty() {
        engine.cpu.set_reg(Reg::R0, args[0]);
    }
    if args.len() > 1 {
        engine.cpu.set_reg(Reg::R1, args[1]);
    }
    if args.len() > 2 {
        engine.cpu.set_reg(Reg::R2, args[2]);
    }
    if args.len() > 3 {
        engine.cpu.set_reg(Reg::R3, args[3]);
    }

    if args.len() > 4 {
        let mut sp = engine.cpu.sp();
        let stack_args = &args[4..];
        let stack_bytes = (stack_args.len() * 4) as u32;
        sp = (sp - stack_bytes) & !7; // 8-byte stack alignment
        engine.cpu.set_sp(sp);

        for (i, &val) in stack_args.iter().enumerate() {
            let addr = GuestAddr::new(sp + (i * 4) as u32);
            engine.mem.write_u32(addr, val)?;
        }
    }

    engine.cpu.set_lr(SENTINEL_RETURN_ADDR);
    let is_thumb = func_addr.is_thumb();
    engine.cpu.set_thumb(is_thumb);
    engine.cpu.set_pc(func_addr.instruction_addr());
    Ok(())
}

/// Checks and services any pending Fastmem / SMC hardware fault on Unix hosts.
/// Returns `Ok(true)` if a fault was handled and guest execution should retry the step.
pub fn check_fastmem_fault<M: Memory>(_engine: &mut DbtEngine<M>) -> Result<bool, EngineError> {
    #[cfg(unix)]
    if let Some((sig, fault_addr)) = walzer32_rt::take_fastmem_fault() {
        let sig_nr = match sig as libc::c_int {
            libc::SIGSEGV => walzer32_rt::signals::signal_nr::SIGSEGV,
            libc::SIGBUS => walzer32_rt::signals::signal_nr::SIGBUS,
            libc::SIGILL => walzer32_rt::signals::signal_nr::SIGILL,
            _ => walzer32_rt::signals::signal_nr::SIGSEGV,
        };
        if _engine.handle_write_fault(GuestAddr::new(fault_addr as u32)) {
            return Ok(true);
        }
        return match _engine.handle_guest_fault(sig_nr, Some(fault_addr as u32)) {
            Ok(true) => Ok(true),
            _ => Err(EngineError::Trap(format!(
                "Unhandled guest signal {} at 0x{:08x}",
                sig_nr, fault_addr
            ))),
        };
    }
    Ok(false)
}

/// Invokes a 32-bit guest function with all bridges including Vulkan passthrough support
pub fn invoke_guest_all<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    mut gles: Option<&mut GlesBridge>,
    mut audio: Option<&mut AudioBridge>,
    mut asset: Option<&mut AssetBridge>,
    mut hw_buffer: Option<&mut HardwareBufferBridge>,
    mut vulkan: Option<&mut VulkanBridge>,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<u32, EngineError> {
    prepare_guest_call(engine, func_addr, args)?;

    // 5. Execution loop: handle Bionic, JNI, GLES & Audio SVC calls until returning to SENTINEL_RETURN_ADDR
    engine.sync_signal_state(&bionic.signal_state);

    #[cfg(test)]
    let mut steps: u64 = 0;

    while (engine.cpu.pc().as_u32() & !1) != (SENTINEL_RETURN_ADDR & !1) {
        if check_fastmem_fault(engine)? {
            continue;
        }

        match engine.step()? {
            EngineStepResult::Syscall(_) => {
                if let Some(imm) = engine.last_svc_imm() {
                    dispatch_bridge_svc(
                        imm,
                        engine,
                        bionic,
                        jni,
                        &mut gles,
                        &mut audio,
                        &mut asset,
                        &mut hw_buffer,
                        &mut vulkan,
                    )?;
                    if let Some(crate::bionic::BlockingBionicOp::ExitThread { retval }) =
                        bionic.take_blocking_op()
                    {
                        engine.cpu.set_reg(Reg::R0, retval);
                        break;
                    }
                }
            }
            EngineStepResult::Halted { exit_code } => {
                engine.cpu.set_reg(Reg::R0, exit_code);
                break;
            }
            EngineStepResult::Continue | EngineStepResult::Breakpoint { .. } => {}
        }

        #[cfg(test)]
        {
            steps += 1;
            if steps > 10_000_000 {
                return Err(EngineError::Trap("Guest execution limit exceeded in test".into()));
            }
        }
    }

    if let Some(s) = engine.signal_state() {
        bionic.signal_state = s.clone();
    }

    Ok(engine.cpu.reg(Reg::R0))
}

/// Invokes standard JNI_OnLoad(JavaVM *vm, void *reserved)
pub fn invoke_jni_onload<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    onload_addr: GuestAddr,
) -> Result<u32, EngineError> {
    invoke_guest(
        engine,
        bionic,
        jni,
        onload_addr,
        &[jni.vm_ptr.as_u32(), 0],
    )
}

/// Invokes an exported JNI method: native_func(JNIEnv *env, jobject thiz, ...args)
pub fn invoke_jni_method<M: Memory>(
    engine: &mut DbtEngine<M>,
    bionic: &mut BionicBridge,
    jni: &mut JniBridge,
    method_addr: GuestAddr,
    thiz: u32,
    args: &[u32],
) -> Result<u32, EngineError> {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push(jni.env_ptr.as_u32());
    full_args.push(thiz);
    full_args.extend_from_slice(args);

    invoke_guest(engine, bionic, jni, method_addr, &full_args)
}

use std::sync::{Arc, Mutex};
use walzer32_rt::FutexManager;
use crate::{
    ASSET_SVC_MAGIC, AUDIO_SVC_MAGIC, BIONIC_SVC_MAGIC, GLES_SVC_MAGIC,
    HARDWARE_BUFFER_SVC_MAGIC, JNI_SVC_MAGIC, VULKAN_SVC_MAGIC,
};
use crate::bionic::{
    futex_mutex_lock, futex_mutex_unlock, BlockingBionicOp, ThreadExitCoordinator,
};

/// Thread-safe shared bridge container for true multi-threaded guest execution (`invoke_guest_mt`).
#[derive(Clone)]
pub struct SharedGuestRuntime {
    pub bionic: Arc<Mutex<BionicBridge>>,
    pub jni: Arc<Mutex<JniBridge>>,
    pub gles: Option<Arc<Mutex<GlesBridge>>>,
    pub audio: Option<Arc<Mutex<AudioBridge>>>,
    pub asset: Option<Arc<Mutex<AssetBridge>>>,
    pub hw_buffer: Option<Arc<Mutex<HardwareBufferBridge>>>,
    pub vulkan: Option<Arc<Mutex<VulkanBridge>>>,
    pub futex: FutexManager,
    pub thread_coordinator: ThreadExitCoordinator,
    pub is_terminating: Arc<std::sync::atomic::AtomicBool>,
    worker_handles: Arc<Mutex<Vec<(u32, std::thread::JoinHandle<()>)>>>,
}

impl SharedGuestRuntime {
    pub fn new(bionic: BionicBridge, jni: JniBridge, futex: FutexManager) -> Self {
        let mut bionic = bionic;
        bionic.enable_multithreading(futex.clone());
        let thread_coordinator = bionic.thread_coordinator.clone();
        Self {
            bionic: Arc::new(Mutex::new(bionic)),
            jni: Arc::new(Mutex::new(jni)),
            gles: None,
            audio: None,
            asset: None,
            hw_buffer: None,
            vulkan: None,
            futex,
            thread_coordinator,
            is_terminating: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn from_shared(
        bionic: Arc<Mutex<BionicBridge>>,
        jni: Arc<Mutex<JniBridge>>,
        futex: FutexManager,
    ) -> Self {
        let thread_coordinator = {
            let mut b = bionic.lock().unwrap();
            b.enable_multithreading(futex.clone());
            b.thread_coordinator.clone()
        };
        Self {
            bionic,
            jni,
            gles: None,
            audio: None,
            asset: None,
            hw_buffer: None,
            vulkan: None,
            futex,
            thread_coordinator,
            is_terminating: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            worker_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_gles(mut self, gles: Arc<Mutex<GlesBridge>>) -> Self {
        self.gles = Some(gles);
        self
    }

    pub fn with_audio(mut self, audio: Arc<Mutex<AudioBridge>>) -> Self {
        self.audio = Some(audio);
        self
    }

    pub fn with_asset(mut self, asset: Arc<Mutex<AssetBridge>>) -> Self {
        self.asset = Some(asset);
        self
    }

    pub fn with_hw_buffer(mut self, hw_buffer: Arc<Mutex<HardwareBufferBridge>>) -> Self {
        self.hw_buffer = Some(hw_buffer);
        self
    }

    pub fn with_vulkan(mut self, vulkan: Arc<Mutex<VulkanBridge>>) -> Self {
        self.vulkan = Some(vulkan);
        self
    }

    pub fn record_worker_handle(&self, tid: u32, handle: std::thread::JoinHandle<()>) {
        self.worker_handles.lock().unwrap().push((tid, handle));
    }

    pub fn join_worker(&self, tid: u32) {
        let mut handles = self.worker_handles.lock().unwrap();
        if let Some(pos) = handles.iter().position(|(t, _)| *t == tid) {
            let (_, handle) = handles.remove(pos);
            drop(handles);
            let _ = handle.join();
        }
    }

    pub fn active_worker_count(&self) -> usize {
        let mut handles = self.worker_handles.lock().unwrap();
        let mut i = 0;
        let mut finished = Vec::new();
        while i < handles.len() {
            if handles[i].1.is_finished() {
                finished.push(handles.remove(i).1);
            } else {
                i += 1;
            }
        }
        let remaining = handles.len();
        drop(handles);
        for h in finished {
            let _ = h.join();
        }
        remaining
    }

    pub fn join_all_workers(&self) {
        self.is_terminating.store(true, std::sync::atomic::Ordering::Release);
        self.futex.wake_all_queues();
        let handles = std::mem::take(&mut *self.worker_handles.lock().unwrap());
        for (_, handle) in handles {
            let _ = handle.join();
        }
    }
}

fn apply_mt_spawns_and_blocking<M: Memory + Clone + Send + Sync + 'static>(
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
    blocking: Option<BlockingBionicOp>,
    spawns: Vec<crate::bionic::PendingThreadSpawn>,
    tid: u32,
) -> Result<Option<u32>, EngineError> {
    for sp in spawns {
        let child = engine.fork_thread_at(
            sp.tid,
            sp.start_routine.as_u32(),
            sp.stack_top.as_u32(),
            sp.arg,
            SENTINEL_RETURN_ADDR,
            sp.tls_ptr.as_u32(),
        );
        spawn_worker_engine(child, runtime.clone(), sp.tid);
    }

    if let Some(op) = blocking {
        match op {
            BlockingBionicOp::MutexLock { mutex_ptr } => {
                futex_mutex_lock(&mut engine.mem, &runtime.futex, mutex_ptr, tid)?;
                engine.cpu.set_reg(Reg::R0, 0);
            }
            BlockingBionicOp::CondWait {
                cond_ptr,
                mutex_ptr,
                expected_seq,
                timeout,
                is_timedwait,
            } => {
                if mutex_ptr.as_u32() != 0 {
                    let _ = futex_mutex_unlock(&mut engine.mem, &runtime.futex, mutex_ptr, tid)?;
                }
                let timed_out = matches!(
                    runtime.futex.wait(&engine.mem, cond_ptr, expected_seq, timeout),
                    Err(walzer32_rt::FutexError::TimedOut)
                );
                if mutex_ptr.as_u32() != 0 {
                    futex_mutex_lock(&mut engine.mem, &runtime.futex, mutex_ptr, tid)?;
                }
                engine.cpu.set_reg(
                    Reg::R0,
                    if is_timedwait && timed_out { 110 } else { 0 },
                );
            }
            BlockingBionicOp::ThreadJoin { tid: target_tid, retval_ptr } => {
                let retval = runtime
                    .thread_coordinator
                    .wait_for(target_tid)
                    .unwrap_or(0);
                runtime.join_worker(target_tid);
                {
                    let mut b = runtime.bionic.lock().unwrap();
                    if let Some(desc) = b.threads.get_mut(&target_tid) {
                        desc.joined = true;
                        desc.retval = Some(retval);
                    }
                    b.pthread_specific.retain(|&(t, _), _| t != target_tid);
                }
                if retval_ptr.as_u32() != 0 {
                    engine.mem.write_u32(retval_ptr, retval)?;
                }
                engine.cpu.set_reg(Reg::R0, 0);
            }
            BlockingBionicOp::ExitThread { retval } => {
                engine.cpu.set_reg(Reg::R0, retval);
                return Ok(Some(retval));
            }
        }
    }
    Ok(None)
}

/// Flushes already-queued `PendingClone`, `PendingThreadSpawn`, and `BlockingBionicOp`
/// after promoting from single-threaded execution to `SharedGuestRuntime`.
pub fn flush_pending_mt_actions<M: Memory + Clone + Send + Sync + 'static>(
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
) -> Result<Option<u32>, EngineError> {
    if let Some(pending_clone) = engine.take_pending_clone() {
        let child_tid = pending_clone.child_tid;
        let child = engine.fork_for_thread(&pending_clone);
        spawn_worker_engine(child, runtime.clone(), child_tid);
    }
    let (blocking, spawns, tid) = {
        let mut bionic = runtime.bionic.lock().unwrap();
        (bionic.take_blocking_op(), bionic.drain_pending_spawns(), bionic.current_thread_id.max(1))
    };
    apply_mt_spawns_and_blocking(engine, runtime, blocking, spawns, tid)
}

/// Helper to invoke `dispatch_svc_mt`, spawn any newly created worker threads,
/// and run any blocking synchronization outside bridge mutexes.
pub fn handle_mt_syscall_and_spawns<M: Memory + Clone + Send + Sync + 'static>(
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
    tid: u32,
) -> Result<Option<u32>, EngineError> {
    if let Some(pending_clone) = engine.take_pending_clone() {
        let child_tid = pending_clone.child_tid;
        let child = engine.fork_for_thread(&pending_clone);
        spawn_worker_engine(child, runtime.clone(), child_tid);
    }

    if let Some(imm) = engine.last_svc_imm() {
        let (blocking, spawns) = dispatch_svc_mt(imm, tid, engine, runtime)?;
        return apply_mt_spawns_and_blocking(engine, runtime, blocking, spawns, tid);
    }
    Ok(None)
}

/// Applies `android.media.AudioTrack` side effects produced by the JNI bridge:
/// forwards PCM to the host output stream and emulates a blocking `write` by
/// keeping roughly one track buffer (~40 ms) queued, so the mixer thread runs
/// at real-time pace instead of spinning.
fn apply_audio_track_events(runtime: &SharedGuestRuntime, events: &[crate::jni::AudioTrackEvent]) {
    use crate::audio::{AudioFormat, SL_PLAYSTATE_PAUSED, SL_PLAYSTATE_PLAYING, SL_PLAYSTATE_STOPPED};
    use crate::jni::AudioTrackEvent;

    /// Queued audio (at 48 kHz stereo) kept in the ring buffer after a write.
    const TARGET_LATENCY_MS: f32 = 40.0;

    let Some(audio_arc) = &runtime.audio else { return };
    let mut sleep_ms: f32 = 0.0;
    {
        let mut audio = audio_arc.lock().unwrap();
        for event in events {
            match event {
                AudioTrackEvent::Play => {
                    audio.set_play_state(SL_PLAYSTATE_PLAYING);
                }
                AudioTrackEvent::Pause => {
                    audio.set_play_state(SL_PLAYSTATE_PAUSED);
                }
                AudioTrackEvent::Stop => {
                    audio.set_play_state(SL_PLAYSTATE_STOPPED);
                }
                AudioTrackEvent::Write { config, data } => {
                    let format = AudioFormat {
                        channels: config.channels,
                        sample_rate_hz: config.sample_rate,
                        bits_per_sample: config.bytes_per_sample * 8,
                    };
                    audio.feed_track_pcm(format, data);
                    let excess = audio.current_latency_ms() - TARGET_LATENCY_MS;
                    if excess > sleep_ms {
                        sleep_ms = excess;
                    }
                }
            }
        }
    }
    if sleep_ms > 0.0 {
        std::thread::sleep(std::time::Duration::from_secs_f32(sleep_ms / 1000.0));
    }
}

fn dispatch_svc_mt<M: Memory>(
    imm: u32,
    caller_tid: u32,
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
) -> Result<(Option<BlockingBionicOp>, Vec<crate::bionic::PendingThreadSpawn>), EngineError> {
    if (imm & 0xFFFF_0000) == BIONIC_SVC_MAGIC {
        let id = imm & 0xFFFF;
        if id == crate::bionic::BionicFuncId::Qsort as u32
            || id == crate::bionic::BionicFuncId::Bsearch as u32
        {
            if handle_guest_comparator_call_mt(id, caller_tid, engine, runtime)? {
                return Ok((None, Vec::new()));
            }
        }
        let mut bionic = runtime.bionic.lock().unwrap();
        bionic.current_thread_id = caller_tid;
        let _ = bionic.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
        engine.sync_signal_state(&bionic.signal_state);
        let spawns = bionic.drain_pending_spawns();
        let blocking = bionic.take_blocking_op();
        return Ok((blocking, spawns));
    }

    // Lock only the target bridge for this SVC magic prefix so threads on different
    // subsystems never contend with each other or with blocking waits.
    match imm & 0xFFFF_0000 {
        JNI_SVC_MAGIC => {
            let events = {
                let mut jni = runtime.jni.lock().unwrap();
                let _ = jni.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
                jni.take_audio_track_events()
            };
            if !events.is_empty() {
                apply_audio_track_events(runtime, &events);
            }
        }
        GLES_SVC_MAGIC => {
            if let Some(g) = &runtime.gles {
                let mut gles = g.lock().unwrap();
                let _ = gles.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
            }
        }
        AUDIO_SVC_MAGIC => {
            if let Some(a) = &runtime.audio {
                let mut audio = a.lock().unwrap();
                let _ = audio.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
            }
        }
        ASSET_SVC_MAGIC => {
            if let Some(a) = &runtime.asset {
                let mut asset = a.lock().unwrap();
                let _ = asset.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
            }
        }
        HARDWARE_BUFFER_SVC_MAGIC => {
            if let Some(h) = &runtime.hw_buffer {
                let mut hw = h.lock().unwrap();
                let _ = hw.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
            }
        }
        VULKAN_SVC_MAGIC => {
            if let Some(v) = &runtime.vulkan {
                let mut vk = v.lock().unwrap();
                let _ = vk.handle_svc(imm, &mut engine.cpu, &mut engine.mem)?;
            }
        }
        _ => {}
    }
    Ok((None, Vec::new()))
}

pub fn spawn_worker_engine<M: Memory + Clone + Send + Sync + 'static>(
    mut child_engine: DbtEngine<M>,
    runtime: SharedGuestRuntime,
    tid: u32,
) {
    let coordinator = runtime.thread_coordinator.clone();
    coordinator.register(tid);
    let rt_handle = runtime.clone();
    let handle = std::thread::spawn(move || {
        #[cfg(target_os = "android")]
        let host_tid = unsafe { libc::syscall(libc::SYS_gettid) as u64 };
        #[cfg(not(target_os = "android"))]
        let host_tid = 0u64;
        coordinator.begin_blocking(tid, host_tid);
        let retval = run_guest_mt_loop(&mut child_engine, &rt_handle, tid).unwrap_or(0);
        coordinator.mark_finished(tid, retval);
    });
    runtime.record_worker_handle(tid, handle);
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __android_log_print(
        prio: std::os::raw::c_int,
        tag: *const std::os::raw::c_char,
        fmt: *const std::os::raw::c_char,
        ...
    ) -> std::os::raw::c_int;
}

fn log_mt_heartbeat(tid: u32, iters: u64, pc: u32, lr: u32, sp: u32, r0: u32, r1: u32, last_svc: u32) {
    let msg = format!(
        "Walzer32MT tid={} iters={} pc=0x{:08x} lr=0x{:08x} sp=0x{:08x} r0=0x{:08x} r1=0x{:08x} last_svc=0x{:08x}",
        tid, iters, pc, lr, sp, r0, r1, last_svc
    );
    #[cfg(target_os = "android")]
    unsafe {
        if let Ok(c_msg) = std::ffi::CString::new(msg) {
            __android_log_print(
                4,
                b"Walzer32MT\0".as_ptr() as *const std::os::raw::c_char,
                b"%s\0".as_ptr() as *const std::os::raw::c_char,
                c_msg.as_ptr(),
            );
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = msg;
}

/// Core multi-threaded execution loop shared by main and spawned guest threads.
pub fn run_guest_mt_loop<M: Memory + Clone + Send + Sync + 'static>(
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
    tid: u32,
) -> Result<u32, EngineError> {
    #[cfg(test)]
    let mut steps: u64 = 0;
    let mut mt_iters: u64 = 0;
    let mut last_hb = std::time::Instant::now();
    let mut last_svc: u32 = 0;

    loop {
        if runtime.is_terminating.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }

        if (engine.cpu.pc().as_u32() & !1) == (SENTINEL_RETURN_ADDR & !1) {
            break;
        }

        match engine.step()? {
            EngineStepResult::Syscall(_) => {
                if let Some(imm) = engine.last_svc_imm() {
                    last_svc = imm;
                }
                if let Some(retval) = handle_mt_syscall_and_spawns(engine, runtime, tid)? {
                    return Ok(retval);
                }
            }
            EngineStepResult::Halted { exit_code } => {
                engine.cpu.set_reg(Reg::R0, exit_code);
                break;
            }
            EngineStepResult::Continue | EngineStepResult::Breakpoint { .. } => {}
        }

        mt_iters += 1;
        if mt_iters & 0xFFFF == 0 && last_hb.elapsed().as_secs() >= 2 {
            log_mt_heartbeat(
                tid,
                mt_iters,
                engine.cpu.pc().as_u32(),
                engine.cpu.lr(),
                engine.cpu.sp(),
                engine.cpu.reg(Reg::R0),
                engine.cpu.reg(Reg::R1),
                last_svc,
            );
            last_hb = std::time::Instant::now();
        }

        #[cfg(test)]
        {
            steps += 1;
            if steps > 10_000_000 {
                return Err(EngineError::Trap(
                    "Guest execution limit exceeded in test".into(),
                ));
            }
        }
    }

    Ok(engine.cpu.reg(Reg::R0))
}

/// Multi-threaded guest invocation supporting real `pthread_create` / `SYS_clone` OS worker threads,
/// futex-backed mutexes/condvars, `pthread_join`, and lock-free shared JIT translation.
pub fn invoke_guest_mt<M: Memory + Clone + Send + Sync + 'static>(
    engine: &mut DbtEngine<M>,
    runtime: &SharedGuestRuntime,
    func_addr: GuestAddr,
    args: &[u32],
) -> Result<u32, EngineError> {
    engine.enable_shared_jit();
    engine.set_futex_manager(runtime.futex.clone());

    {
        let mut bionic = runtime.bionic.lock().unwrap();
        bionic.enable_multithreading(runtime.futex.clone());
    }

    prepare_guest_call(engine, func_addr, args)?;

    let res = run_guest_mt_loop(engine, runtime, 1000);

    if let Some(s) = engine.signal_state() {
        let mut bionic = runtime.bionic.lock().unwrap();
        bionic.signal_state = s.clone();
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_core::{FlatMemory, Memory};
    use walzer32_rt::FutexManager;

    fn setup_mt() -> (DbtEngine<FlatMemory>, SharedGuestRuntime) {
        let mut mem = FlatMemory::new(GuestAddr::new(0x7000_0000), 0x200_000);
        let mut bionic = BionicBridge::new(
            GuestAddr::new(0x7000_0000),
            GuestAddr::new(0x7010_0000),
            0x100_000,
        );
        bionic.install_stubs(&mut mem).unwrap();
        let mut jni = JniBridge::new(GuestAddr::new(0x7005_0000));
        jni.install(&mut mem).unwrap();
        let runtime = SharedGuestRuntime::new(bionic, jni, FutexManager::new());
        (DbtEngine::new(mem), runtime)
    }

    fn write_thumb_comparator(engine: &mut DbtEngine<FlatMemory>, addr: u32) {
        // ldr r0, [r0]; ldr r1, [r1]; subs r0, r0, r1; bx lr
        let code: [u16; 4] = [0x6800, 0x6809, 0x1A40, 0x4770];
        for (i, hw) in code.iter().enumerate() {
            engine
                .mem
                .write_u16(GuestAddr::new(addr + (i * 2) as u32), *hw)
                .unwrap();
        }
    }

    #[test]
    fn test_mt_dispatch_qsort_invokes_guest_comparator() {
        let (mut engine, runtime) = setup_mt();
        let compar = 0x7002_0001u32;
        write_thumb_comparator(&mut engine, 0x7002_0000);

        let array = 0x7002_1000u32;
        for (i, &v) in [42u32, 10, 99, 3, 25].iter().enumerate() {
            engine
                .mem
                .write_u32(GuestAddr::new(array + (i * 4) as u32), v)
                .unwrap();
        }
        let sp = 0x701F_F000u32;
        engine.cpu.set_sp(sp);
        engine.cpu.set_lr(0x7003_0000);
        engine.cpu.set_pc(GuestAddr::new(0x7002_8000));
        engine.cpu.set_reg(Reg::R0, array);
        engine.cpu.set_reg(Reg::R1, 5);
        engine.cpu.set_reg(Reg::R2, 4);
        engine.cpu.set_reg(Reg::R3, compar);

        let imm = crate::bionic::BIONIC_SVC_MAGIC | (crate::bionic::BionicFuncId::Qsort as u32);
        let (blocking, spawns) = dispatch_svc_mt(imm, 1000, &mut engine, &runtime).unwrap();
        assert!(blocking.is_none() && spawns.is_empty());

        let mut sorted = [0u32; 5];
        for (i, slot) in sorted.iter_mut().enumerate() {
            *slot = engine
                .mem
                .read_u32(GuestAddr::new(array + (i * 4) as u32))
                .unwrap();
        }
        assert_eq!(sorted, [3, 10, 25, 42, 99]);
        assert_eq!(engine.cpu.reg(Reg::R0), 0);
        assert_eq!(engine.cpu.pc(), GuestAddr::new(0x7002_8000));
        assert_eq!(engine.cpu.sp(), sp);
        assert_eq!(engine.cpu.lr(), 0x7003_0000);
    }

    #[test]
    fn test_mt_dispatch_bsearch_invokes_guest_comparator() {
        let (mut engine, runtime) = setup_mt();
        let compar = 0x7002_0001u32;
        write_thumb_comparator(&mut engine, 0x7002_0000);

        let array = 0x7002_1000u32;
        for (i, &v) in [3u32, 10, 25, 42, 99].iter().enumerate() {
            engine
                .mem
                .write_u32(GuestAddr::new(array + (i * 4) as u32), v)
                .unwrap();
        }
        let key = 0x7002_2000u32;
        engine.mem.write_u32(GuestAddr::new(key), 25).unwrap();
        let sp = 0x701F_F000u32;
        engine.cpu.set_sp(sp);
        engine.cpu.set_pc(GuestAddr::new(0x7002_8000));
        engine.cpu.set_reg(Reg::R0, key);
        engine.cpu.set_reg(Reg::R1, array);
        engine.cpu.set_reg(Reg::R2, 5);
        engine.cpu.set_reg(Reg::R3, 4);
        engine.mem.write_u32(GuestAddr::new(sp), compar).unwrap();

        let imm = crate::bionic::BIONIC_SVC_MAGIC | (crate::bionic::BionicFuncId::Bsearch as u32);
        dispatch_svc_mt(imm, 1000, &mut engine, &runtime).unwrap();
        assert_eq!(engine.cpu.reg(Reg::R0), array + 8);
    }
}
