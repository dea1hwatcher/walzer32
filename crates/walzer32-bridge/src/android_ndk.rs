//! Runtime passthrough for Android NDK `ALooper` and `ASensorManager` (`libandroid.so`).
//!
//! On Android (`target_os = "android"`), `HostNdkBridge` resolves the real
//! platform symbols via `HostBridge` so each guest thread polls its own real
//! `ALooper*` and each guest sensor queue wraps its own real `ASensorEventQueue*`.
//! On dev hosts (Windows/Linux), `available()` is `false` and `BionicBridge` falls
//! back to its in-memory state so unit tests continue to run without Android.

use walzer32_core::{GuestAddr, Memory};

pub const LOOPER_HANDLE_BASE: u32 = 0x7100_0000;
pub const SENSOR_HANDLE_BASE: u32 = 0x7300_0000;
pub const SENSOR_MANAGER_HANDLE: u32 = 0x7300_FFFF;
pub const SENSOR_QUEUE_HANDLE_BASE: u32 = 0x7380_0000;

/// Size of Android NDK `struct ASensorEvent` on both ARM32 and ARM64 (`<android/sensor.h>`).
pub const ASENSOR_EVENT_SIZE: usize = 104;

/// `ALOOPER_POLL_*` sentinel values from `<android/looper.h>`.
pub const ALOOPER_POLL_WAKE: i32 = -1;
pub const ALOOPER_POLL_CALLBACK: i32 = -2;
pub const ALOOPER_POLL_TIMEOUT: i32 = -3;
pub const ALOOPER_POLL_ERROR: i32 = -4;

#[cfg(target_os = "android")]
mod imp {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::sync::{Mutex, OnceLock};
    use walzer32_core::MemoryError;

    use crate::host::HostBridge;

    #[derive(Clone, Copy)]
    struct HostLooperSource {
        looper_ptr: usize,
        fd: i32,
        guest_data: u32,
    }

    #[derive(Default)]
    struct SourceTable {
        next_key: usize,
        entries: HashMap<usize, HostLooperSource>,
    }

    fn source_table() -> &'static Mutex<SourceTable> {
        static TABLE: OnceLock<Mutex<SourceTable>> = OnceLock::new();
        TABLE.get_or_init(|| Mutex::new(SourceTable::default()))
    }

    thread_local! {
        static READY_CALLBACK_EVENTS: RefCell<VecDeque<(i32, i32, u32)>> = const { RefCell::new(VecDeque::new()) };
    }

    const MAX_READY_CALLBACK_EVENTS: usize = 256;

    unsafe extern "C" fn host_looper_cb(fd: c_int, events: c_int, data: *mut c_void) -> c_int {
        let key = data as usize;
        let guest_data = source_table()
            .lock()
            .ok()
            .and_then(|t| t.entries.get(&key).map(|s| s.guest_data))
            .unwrap_or(0);
        READY_CALLBACK_EVENTS.with(|q| {
            let mut q = q.borrow_mut();
            if q.len() >= MAX_READY_CALLBACK_EVENTS {
                q.pop_front();
            }
            q.push_back((fd, events, guest_data));
        });
        1 // Keep descriptor registered; guest consumes event on poll return.
    }

    pub struct HostNdkBridge {
        host: HostBridge,
        looper_by_handle: HashMap<u32, usize>,
        handle_by_looper: HashMap<usize, u32>,
        next_looper_id: u32,
        sensor_mgr_ptr: usize,
        host_sensors: Vec<usize>,
        handle_by_sensor: HashMap<usize, u32>,
        sensor_name_addrs: HashMap<u32, u32>,
        sensor_vendor_addrs: HashMap<u32, u32>,
        host_queues: HashMap<u32, usize>,
        next_queue_id: u32,
    }

    impl HostNdkBridge {
        pub fn new() -> Self {
            Self {
                host: HostBridge::new(),
                looper_by_handle: HashMap::new(),
                handle_by_looper: HashMap::new(),
                next_looper_id: 1,
                sensor_mgr_ptr: 0,
                host_sensors: Vec::new(),
                handle_by_sensor: HashMap::new(),
                sensor_name_addrs: HashMap::new(),
                sensor_vendor_addrs: HashMap::new(),
                host_queues: HashMap::new(),
                next_queue_id: 1,
            }
        }

        pub fn available(&self) -> bool {
            HostBridge::available()
        }

        pub fn is_host_looper(&self, handle: u32) -> bool {
            self.looper_by_handle.contains_key(&handle)
        }

        fn intern_looper(&mut self, ptr: *mut c_void) -> u32 {
            if ptr.is_null() {
                return 0;
            }
            let addr = ptr as usize;
            if let Some(&h) = self.handle_by_looper.get(&addr) {
                return h;
            }
            let handle = LOOPER_HANDLE_BASE | (self.next_looper_id & 0x00FF_FFFF);
            self.next_looper_id = self.next_looper_id.wrapping_add(1).max(1);
            self.handle_by_looper.insert(addr, handle);
            self.looper_by_handle.insert(handle, addr);
            handle
        }

        fn intern_sensor(&mut self, ptr: *mut c_void) -> u32 {
            if ptr.is_null() {
                return 0;
            }
            let addr = ptr as usize;
            if let Some(&h) = self.handle_by_sensor.get(&addr) {
                return h;
            }
            let idx = self.host_sensors.len();
            if idx >= 0xFFFE {
                return 0;
            }
            let handle = SENSOR_HANDLE_BASE | (idx as u32);
            self.host_sensors.push(addr);
            self.handle_by_sensor.insert(addr, handle);
            handle
        }

        pub fn looper_for_thread(&mut self) -> Option<u32> {
            let fp = self.host.resolve("ALooper_forThread")?;
            let f: unsafe extern "C" fn() -> *mut c_void = unsafe { std::mem::transmute(fp) };
            let ptr = unsafe { f() };
            Some(self.intern_looper(ptr))
        }

        pub fn looper_prepare(&mut self, opts: i32) -> Option<u32> {
            let fp = self.host.resolve("ALooper_prepare")?;
            let f: unsafe extern "C" fn(c_int) -> *mut c_void = unsafe { std::mem::transmute(fp) };
            let ptr = unsafe { f(opts) };
            Some(self.intern_looper(ptr))
        }

        pub fn looper_acquire(&mut self, handle: u32) -> Option<()> {
            let ptr = *self.looper_by_handle.get(&handle)?;
            let fp = self.host.resolve("ALooper_acquire")?;
            let f: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(fp) };
            unsafe { f(ptr as *mut c_void) };
            Some(())
        }

        pub fn looper_release(&mut self, handle: u32) -> Option<()> {
            let ptr = *self.looper_by_handle.get(&handle)?;
            let fp = self.host.resolve("ALooper_release")?;
            let f: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(fp) };
            unsafe { f(ptr as *mut c_void) };
            Some(())
        }

        pub fn looper_wake(&mut self, handle: u32) -> Option<()> {
            let ptr = *self.looper_by_handle.get(&handle)?;
            let fp = self.host.resolve("ALooper_wake")?;
            let f: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(fp) };
            unsafe { f(ptr as *mut c_void) };
            Some(())
        }

        pub fn looper_add_fd(
            &mut self,
            handle: u32,
            fd: i32,
            ident: i32,
            events: i32,
            guest_cb: u32,
            guest_data: u32,
        ) -> Option<i32> {
            let ptr = *self.looper_by_handle.get(&handle)?;
            let fp = self.host.resolve("ALooper_addFd")?;
            type AddFdFn = unsafe extern "C" fn(
                *mut c_void,
                c_int,
                c_int,
                c_int,
                Option<unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int>,
                *mut c_void,
            ) -> c_int;
            let f: AddFdFn = unsafe { std::mem::transmute(fp) };

            let key = {
                let mut table = source_table().lock().ok()?;
                table.entries.retain(|_, s| !(s.looper_ptr == ptr && s.fd == fd));
                table.next_key = table.next_key.wrapping_add(1).max(1);
                let k = table.next_key;
                table.entries.insert(
                    k,
                    HostLooperSource {
                        looper_ptr: ptr,
                        fd,
                        guest_data,
                    },
                );
                k
            };

            let cb = if guest_cb != 0 {
                Some(host_looper_cb as unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int)
            } else {
                None
            };
            let ret = unsafe { f(ptr as *mut c_void, fd, ident, events, cb, key as *mut c_void) };
            if ret != 1 {
                if let Ok(mut table) = source_table().lock() {
                    table.entries.remove(&key);
                }
            }
            Some(ret)
        }

        pub fn looper_remove_fd(&mut self, handle: u32, fd: i32) -> Option<i32> {
            let ptr = *self.looper_by_handle.get(&handle)?;
            let fp = self.host.resolve("ALooper_removeFd")?;
            let f: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                unsafe { std::mem::transmute(fp) };
            let ret = unsafe { f(ptr as *mut c_void, fd) };
            if let Ok(mut table) = source_table().lock() {
                table.entries.retain(|_, s| !(s.looper_ptr == ptr && s.fd == fd));
            }
            Some(ret)
        }

        pub fn looper_poll(
            &mut self,
            poll_all: bool,
            timeout_millis: i32,
            out_fd_ptr: GuestAddr,
            out_events_ptr: GuestAddr,
            out_data_ptr: GuestAddr,
            mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            if let Some((fd, ev, data)) = READY_CALLBACK_EVENTS.with(|q| q.borrow_mut().pop_front()) {
                let _ = Self::write_poll_outputs(mem, out_fd_ptr, out_events_ptr, out_data_ptr, fd, ev, data);
                return Some(ALOOPER_POLL_CALLBACK);
            }
            let sym = if poll_all { "ALooper_pollAll" } else { "ALooper_pollOnce" };
            let fp = self.host.resolve(sym)?;
            type PollFn =
                unsafe extern "C" fn(c_int, *mut c_int, *mut c_int, *mut *mut c_void) -> c_int;
            let f: PollFn = unsafe { std::mem::transmute(fp) };

            let mut out_fd: c_int = -1;
            let mut out_events: c_int = 0;
            let mut out_data: *mut c_void = std::ptr::null_mut();
            let ret = unsafe { f(timeout_millis, &mut out_fd, &mut out_events, &mut out_data) };

            if ret == ALOOPER_POLL_CALLBACK {
                if let Some((fd, ev, data)) = READY_CALLBACK_EVENTS.with(|q| q.borrow_mut().pop_front()) {
                    let _ = Self::write_poll_outputs(mem, out_fd_ptr, out_events_ptr, out_data_ptr, fd, ev, data);
                }
            } else if ret >= 0 {
                let key = out_data as usize;
                let guest_data = source_table()
                    .lock()
                    .ok()
                    .and_then(|t| t.entries.get(&key).map(|s| s.guest_data))
                    .unwrap_or(0);
                let _ = Self::write_poll_outputs(
                    mem,
                    out_fd_ptr,
                    out_events_ptr,
                    out_data_ptr,
                    out_fd,
                    out_events,
                    guest_data,
                );
            }
            Some(ret)
        }

        fn write_poll_outputs(
            mem: &mut (impl Memory + ?Sized),
            out_fd_ptr: GuestAddr,
            out_events_ptr: GuestAddr,
            out_data_ptr: GuestAddr,
            fd: i32,
            events: i32,
            data: u32,
        ) -> Result<(), MemoryError> {
            if out_fd_ptr.as_u32() != 0 {
                mem.write_u32(out_fd_ptr, fd as u32)?;
            }
            if out_events_ptr.as_u32() != 0 {
                mem.write_u32(out_events_ptr, events as u32)?;
            }
            if out_data_ptr.as_u32() != 0 {
                mem.write_u32(out_data_ptr, data)?;
            }
            Ok(())
        }

        fn ensure_sensor_manager(&mut self) -> Option<*mut c_void> {
            if self.sensor_mgr_ptr != 0 {
                return Some(self.sensor_mgr_ptr as *mut c_void);
            }
            let fp = self.host.resolve("ASensorManager_getInstance")?;
            let f: unsafe extern "C" fn() -> *mut c_void = unsafe { std::mem::transmute(fp) };
            let ptr = unsafe { f() };
            if ptr.is_null() {
                return None;
            }
            self.sensor_mgr_ptr = ptr as usize;
            Some(ptr)
        }

        pub fn sensor_manager_get_instance(&mut self) -> Option<u32> {
            self.ensure_sensor_manager().map(|_| SENSOR_MANAGER_HANDLE)
        }

        pub fn sensor_get_list(
            &mut self,
            list_out_ptr: GuestAddr,
            table_addr: GuestAddr,
            mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            let mgr = self.ensure_sensor_manager()?;
            let fp = self.host.resolve("ASensorManager_getSensorList")?;
            type GetListFn =
                unsafe extern "C" fn(*mut c_void, *mut *const *mut c_void) -> c_int;
            let f: GetListFn = unsafe { std::mem::transmute(fp) };
            let mut raw_list: *const *mut c_void = std::ptr::null();
            let count = unsafe { f(mgr, &mut raw_list) };
            if count < 0 {
                return Some(count);
            }
            let count_usize = (count as usize).min(64);
            let mut handles = Vec::with_capacity(count_usize);
            if !raw_list.is_null() {
                for i in 0..count_usize {
                    let sptr = unsafe { *raw_list.add(i) };
                    handles.push(self.intern_sensor(sptr));
                }
            }
            if list_out_ptr.as_u32() != 0 {
                for (i, &h) in handles.iter().enumerate() {
                    if mem.write_u32(table_addr.add((i * 4) as u32), h).is_err() {
                        return Some(-14); // -EFAULT
                    }
                }
                if mem.write_u32(list_out_ptr, table_addr.as_u32()).is_err() {
                    return Some(-14); // -EFAULT
                }
            }
            Some(handles.len() as i32)
        }

        pub fn sensor_get_default(&mut self, sensor_type: i32) -> Option<u32> {
            let mgr = self.ensure_sensor_manager()?;
            let fp = self.host.resolve("ASensorManager_getDefaultSensor")?;
            let f: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void =
                unsafe { std::mem::transmute(fp) };
            let ptr = unsafe { f(mgr, sensor_type) };
            Some(self.intern_sensor(ptr))
        }

        pub fn sensor_create_event_queue(
            &mut self,
            looper_handle: u32,
            ident: i32,
            _guest_cb: u32,
            _guest_data: u32,
        ) -> Option<u32> {
            let mgr = self.ensure_sensor_manager()?;
            let looper_ptr = self.looper_by_handle.get(&looper_handle).copied()? as *mut c_void;
            let fp = self.host.resolve("ASensorManager_createEventQueue")?;
            type CreateQueueFn = unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                c_int,
                Option<unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int>,
                *mut c_void,
            ) -> *mut c_void;
            let f: CreateQueueFn = unsafe { std::mem::transmute(fp) };
            // Each guest queue owns a dedicated host queue (no shared global multiplexer).
            let qptr = unsafe { f(mgr, looper_ptr, ident, None, std::ptr::null_mut()) };
            if qptr.is_null() {
                return Some(0);
            }
            let qid = SENSOR_QUEUE_HANDLE_BASE | (self.next_queue_id & 0x007F_FFFF);
            self.next_queue_id = self.next_queue_id.wrapping_add(1).max(1);
            self.host_queues.insert(qid, qptr as usize);
            Some(qid)
        }

        pub fn sensor_destroy_event_queue(&mut self, qid: u32) -> Option<i32> {
            let qptr = self.host_queues.remove(&qid)?;
            let mgr = self.ensure_sensor_manager()?;
            let fp = self.host.resolve("ASensorManager_destroyEventQueue")?;
            let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(mgr, qptr as *mut c_void) })
        }

        fn sensor_ptr(&self, handle: u32) -> Option<*mut c_void> {
            if (handle & 0xFFFF_0000) != SENSOR_HANDLE_BASE {
                return None;
            }
            let idx = (handle & 0xFFFF) as usize;
            self.host_sensors.get(idx).map(|&p| p as *mut c_void)
        }

        pub fn sensor_enable(&mut self, qid: u32, sensor_handle: u32) -> Option<i32> {
            let qptr = *self.host_queues.get(&qid)?;
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensorEventQueue_enableSensor")?;
            let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(qptr as *mut c_void, sptr) })
        }

        pub fn sensor_disable(&mut self, qid: u32, sensor_handle: u32) -> Option<i32> {
            let qptr = *self.host_queues.get(&qid)?;
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensorEventQueue_disableSensor")?;
            let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(qptr as *mut c_void, sptr) })
        }

        pub fn sensor_set_event_rate(&mut self, qid: u32, sensor_handle: u32, usec: i32) -> Option<i32> {
            let qptr = *self.host_queues.get(&qid)?;
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensorEventQueue_setEventRate")?;
            let f: unsafe extern "C" fn(*mut c_void, *mut c_void, i32) -> c_int =
                unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(qptr as *mut c_void, sptr, usec) })
        }

        pub fn sensor_has_events(&mut self, qid: u32) -> Option<i32> {
            let qptr = *self.host_queues.get(&qid)?;
            let fp = self.host.resolve("ASensorEventQueue_hasEvents")?;
            let f: unsafe extern "C" fn(*mut c_void) -> c_int = unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(qptr as *mut c_void) })
        }

        pub fn sensor_get_events(
            &mut self,
            qid: u32,
            events_ptr: GuestAddr,
            count: usize,
            mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            let qptr = *self.host_queues.get(&qid)?;
            let fp = self.host.resolve("ASensorEventQueue_getEvents")?;
            let f: unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> isize =
                unsafe { std::mem::transmute(fp) };
            let cap = count.min(64);
            let mut buf = vec![0u8; cap * ASENSOR_EVENT_SIZE];
            let n = unsafe { f(qptr as *mut c_void, buf.as_mut_ptr(), cap) };
            if n > 0 && events_ptr.as_u32() != 0 {
                let bytes = (n as usize).min(cap) * ASENSOR_EVENT_SIZE;
                if mem.write_bytes(events_ptr, &buf[..bytes]).is_err() {
                    return Some(-14); // -EFAULT
                }
            }
            Some(n as i32)
        }

        pub fn cached_sensor_string(&self, sensor_handle: u32, is_vendor: bool) -> Option<u32> {
            let map = if is_vendor { &self.sensor_vendor_addrs } else { &self.sensor_name_addrs };
            map.get(&sensor_handle).copied()
        }

        pub fn cache_sensor_string(&mut self, sensor_handle: u32, is_vendor: bool, addr: u32) {
            let map = if is_vendor { &mut self.sensor_vendor_addrs } else { &mut self.sensor_name_addrs };
            map.insert(sensor_handle, addr);
        }

        pub fn sensor_fetch_string_bytes(&mut self, sensor_handle: u32, is_vendor: bool) -> Option<Vec<u8>> {
            let sptr = self.sensor_ptr(sensor_handle)?;
            let sym = if is_vendor { "ASensor_getVendor" } else { "ASensor_getName" };
            let fp = self.host.resolve(sym)?;
            let f: unsafe extern "C" fn(*mut c_void) -> *const c_char =
                unsafe { std::mem::transmute(fp) };
            let cstr = unsafe { f(sptr) };
            if cstr.is_null() {
                return Some(Vec::new());
            }
            let bytes = unsafe { CStr::from_ptr(cstr).to_bytes_with_nul() };
            Some(bytes.to_vec())
        }

        pub fn sensor_get_type(&mut self, sensor_handle: u32) -> Option<i32> {
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensor_getType")?;
            let f: unsafe extern "C" fn(*mut c_void) -> c_int = unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(sptr) })
        }

        pub fn sensor_get_resolution(&mut self, sensor_handle: u32) -> Option<f32> {
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensor_getResolution")?;
            let f: unsafe extern "C" fn(*mut c_void) -> f32 = unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(sptr) })
        }

        pub fn sensor_get_min_delay(&mut self, sensor_handle: u32) -> Option<i32> {
            let sptr = self.sensor_ptr(sensor_handle)?;
            let fp = self.host.resolve("ASensor_getMinDelay")?;
            let f: unsafe extern "C" fn(*mut c_void) -> c_int = unsafe { std::mem::transmute(fp) };
            Some(unsafe { f(sptr) })
        }
    }

    impl Drop for HostNdkBridge {
        fn drop(&mut self) {
            if !self.host_queues.is_empty() && self.sensor_mgr_ptr != 0 {
                if let Some(fp) = self.host.resolve("ASensorManager_destroyEventQueue") {
                    let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                        unsafe { std::mem::transmute(fp) };
                    let mgr = self.sensor_mgr_ptr as *mut c_void;
                    for (_, qptr) in self.host_queues.drain() {
                        unsafe { f(mgr, qptr as *mut c_void) };
                    }
                } else {
                    self.host_queues.clear();
                }
            }
            if !self.looper_by_handle.is_empty() {
                if let Ok(mut table) = source_table().lock() {
                    table
                        .entries
                        .retain(|_, s| !self.handle_by_looper.contains_key(&s.looper_ptr));
                }
            }
        }
    }

    pub fn create_wake_fd() -> Option<i32> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd >= 0 { Some(fd) } else { None }
    }

    pub fn signal_wake_fd(fd: i32) -> bool {
        if fd < 0 {
            return false;
        }
        let val: u64 = 1;
        let written = unsafe {
            libc::write(fd, &val as *const u64 as *const c_void, std::mem::size_of::<u64>())
        };
        written == std::mem::size_of::<u64>() as isize
    }

    pub fn drain_wake_fd(fd: i32) {
        if fd < 0 {
            return;
        }
        let mut val: u64 = 0;
        let _ = unsafe {
            libc::read(fd, &mut val as *mut u64 as *mut c_void, std::mem::size_of::<u64>())
        };
    }

    pub fn close_wake_fd(fd: i32) {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
mod imp {
    use super::*;

    /// Non-Android stub: every call returns `None` so `BionicBridge` uses its
    /// deterministic in-memory state during host unit tests.
    pub struct HostNdkBridge;

    impl HostNdkBridge {
        pub fn new() -> Self {
            Self
        }

        pub fn available(&self) -> bool {
            false
        }

        pub fn is_host_looper(&self, _handle: u32) -> bool {
            false
        }

        pub fn looper_for_thread(&mut self) -> Option<u32> {
            None
        }
        pub fn looper_prepare(&mut self, _opts: i32) -> Option<u32> {
            None
        }
        pub fn looper_acquire(&mut self, _handle: u32) -> Option<()> {
            None
        }
        pub fn looper_release(&mut self, _handle: u32) -> Option<()> {
            None
        }
        pub fn looper_wake(&mut self, _handle: u32) -> Option<()> {
            None
        }
        pub fn looper_add_fd(
            &mut self,
            _handle: u32,
            _fd: i32,
            _ident: i32,
            _events: i32,
            _guest_cb: u32,
            _guest_data: u32,
        ) -> Option<i32> {
            None
        }
        pub fn looper_remove_fd(&mut self, _handle: u32, _fd: i32) -> Option<i32> {
            None
        }
        pub fn looper_poll(
            &mut self,
            _poll_all: bool,
            _timeout_millis: i32,
            _out_fd_ptr: GuestAddr,
            _out_events_ptr: GuestAddr,
            _out_data_ptr: GuestAddr,
            _mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            None
        }
        pub fn sensor_manager_get_instance(&mut self) -> Option<u32> {
            None
        }
        pub fn sensor_get_list(
            &mut self,
            _list_out_ptr: GuestAddr,
            _table_addr: GuestAddr,
            _mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            None
        }
        pub fn sensor_get_default(&mut self, _sensor_type: i32) -> Option<u32> {
            None
        }
        pub fn sensor_create_event_queue(
            &mut self,
            _looper_handle: u32,
            _ident: i32,
            _guest_cb: u32,
            _guest_data: u32,
        ) -> Option<u32> {
            None
        }
        pub fn sensor_destroy_event_queue(&mut self, _qid: u32) -> Option<i32> {
            None
        }
        pub fn sensor_enable(&mut self, _qid: u32, _sensor_handle: u32) -> Option<i32> {
            None
        }
        pub fn sensor_disable(&mut self, _qid: u32, _sensor_handle: u32) -> Option<i32> {
            None
        }
        pub fn sensor_set_event_rate(
            &mut self,
            _qid: u32,
            _sensor_handle: u32,
            _usec: i32,
        ) -> Option<i32> {
            None
        }
        pub fn sensor_has_events(&mut self, _qid: u32) -> Option<i32> {
            None
        }
        pub fn sensor_get_events(
            &mut self,
            _qid: u32,
            _events_ptr: GuestAddr,
            _count: usize,
            _mem: &mut (impl Memory + ?Sized),
        ) -> Option<i32> {
            None
        }
        pub fn cached_sensor_string(&self, _sensor_handle: u32, _is_vendor: bool) -> Option<u32> {
            None
        }
        pub fn cache_sensor_string(&mut self, _sensor_handle: u32, _is_vendor: bool, _addr: u32) {}
        pub fn sensor_fetch_string_bytes(&mut self, _sensor_handle: u32, _is_vendor: bool) -> Option<Vec<u8>> {
            None
        }
        pub fn sensor_get_type(&mut self, _sensor_handle: u32) -> Option<i32> {
            None
        }
        pub fn sensor_get_resolution(&mut self, _sensor_handle: u32) -> Option<f32> {
            None
        }
        pub fn sensor_get_min_delay(&mut self, _sensor_handle: u32) -> Option<i32> {
            None
        }
    }

    pub fn create_wake_fd() -> Option<i32> {
        None
    }

    pub fn signal_wake_fd(_fd: i32) -> bool {
        false
    }

    pub fn drain_wake_fd(_fd: i32) {}

    pub fn close_wake_fd(_fd: i32) {}
}

pub use imp::{HostNdkBridge, close_wake_fd, create_wake_fd, drain_wake_fd, signal_wake_fd};

impl Default for HostNdkBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_ndk_bridge_constants_and_host_fallback() {
        assert_eq!(ASENSOR_EVENT_SIZE, 104);
        assert_eq!(ALOOPER_POLL_WAKE, -1);
        assert_eq!(ALOOPER_POLL_CALLBACK, -2);
        assert_eq!(ALOOPER_POLL_TIMEOUT, -3);
        assert_eq!(ALOOPER_POLL_ERROR, -4);
        let mut bridge = HostNdkBridge::new();
        if cfg!(not(target_os = "android")) {
            assert!(!bridge.available());
            assert!(bridge.looper_for_thread().is_none());
            assert!(bridge.sensor_manager_get_instance().is_none());
        }
    }
}
