use byteorder::{ByteOrder, LittleEndian};
use std::collections::HashMap;
use walzer32_core::{GuestAddr, Memory, MemoryError};

pub const PROP_NAME_MAX: usize = 32;
pub const PROP_VALUE_MAX: usize = 92;
pub const PROP_INFO_SIZE: u32 = 128;

/// Manages Android System Properties (`__system_property_get`, `__system_property_find`, `__system_property_read`)
#[derive(Debug, Clone)]
pub struct PropertyStore {
    properties: HashMap<String, String>,
    prop_heap_cur: GuestAddr,
    prop_heap_limit: GuestAddr,
    prop_addrs: HashMap<String, GuestAddr>,
    silenced_libraries: Vec<String>,
    silenced_flags: HashMap<String, String>,
}

impl PropertyStore {
    pub fn new(heap_start: GuestAddr, heap_size: u32) -> Self {
        let mut store = Self {
            properties: HashMap::new(),
            prop_heap_cur: heap_start,
            prop_heap_limit: heap_start.add(heap_size),
            prop_addrs: HashMap::new(),
            silenced_libraries: Vec::new(),
            silenced_flags: HashMap::new(),
        };
        store.init_default_properties();
        store
    }

    pub fn init_default_properties(&mut self) {
        let defaults = [
            ("ro.build.version.sdk", "24"),
            ("ro.build.version.release", "7.0"),
            ("ro.build.version.preview_sdk", "0"),
            ("ro.build.version.codename", "REL"),
            ("ro.build.version.all_codenames", "REL"),
            ("ro.build.version.incremental", "J500FXXU1BQH1"),
            ("ro.build.version.security_patch", "2016-10-01"),
            ("ro.build.id", "NRD90M"),
            ("ro.build.display.id", "NRD90M.J500FXXU1BQH1"),
            ("ro.build.date", "Wed Sep 20 10:13:53 KST 2017"),
            ("ro.build.date.utc", "1505870033"),
            ("ro.build.type", "user"),
            ("ro.build.tags", "release-keys"),
            ("ro.build.user", "dpi"),
            ("ro.build.host", "SWDD6514"),
            ("ro.build.flavor", "j5ltexx-user"),
            ("ro.build.product", "j5lte"),
            ("ro.build.characteristics", "default"),
            ("ro.build.description", "j5ltexx-user 7.0 NRD90M J500FXXU1BQH1 release-keys"),
            (
                "ro.build.fingerprint",
                "samsung/j5ltexx/j5lte:7.0/NRD90M/J500FXXU1BQH1:user/release-keys",
            ),
            ("ro.debuggable", "0"),
            ("ro.secure", "1"),
            ("ro.adb.secure", "1"),
            ("ro.allow.mock.location", "0"),
            ("ro.kernel.qemu", "0"),
            ("ro.boot.qemu", "0"),
            ("ro.hardware", "qcom"),
            ("ro.board.platform", "msm8916"),
            ("ro.chipname", "msm8916"),
            ("ro.product.brand", "samsung"),
            ("ro.product.manufacturer", "samsung"),
            ("ro.product.model", "SM-J500F"),
            ("ro.product.device", "j5lte"),
            ("ro.product.name", "j5ltexx"),
            ("ro.product.board", "msm8916"),
            ("ro.product.locale", "en-GB"),
            ("ro.product.locale.language", "en"),
            ("ro.product.locale.region", "GB"),
            ("ro.product.cpu.abi", "armeabi-v7a"),
            ("ro.product.cpu.abi2", "armeabi"),
            ("ro.product.cpu.abilist", "armeabi-v7a,armeabi"),
            ("ro.product.cpu.abilist32", "armeabi-v7a,armeabi"),
            ("ro.product.cpu.abilist64", ""),
            ("ro.product.first_api_level", "22"),
            ("ro.sf.lcd_density", "320"),
            ("ro.opengles.version", "196609"),
            ("ro.zygote", "zygote32"),
            ("ro.dalvik.vm.native.bridge", "0"),
            ("ro.serialno", "R58M12345AB"),
            ("ro.boot.serialno", "R58M12345AB"),
            ("ro.boot.hardware", "qcom"),
            ("ro.boot.baseband", "msm"),
            ("ro.boot.bootloader", "J500FXXU1BQH1"),
            ("ro.boot.verifiedbootstate", "green"),
            ("persist.sys.dalvik.vm.lib.2", "libart.so"),
            ("persist.sys.timezone", "Europe/London"),
            ("net.hostname", "android-4a1c9f02b7e5"),
            ("sys.boot_completed", "1"),
            ("dev.bootcomplete", "1"),
            ("sys.usb.state", "mtp"),
            ("debug.walzer32.engine", "dbt-arm32"),
            ("debug.walzer32.version", "0.1.0"),
        ];

        for (k, v) in defaults {
            self.properties.insert(k.to_string(), v.to_string());
        }
    }

    /// Loads a Guard Silence configuration (e.g. from silence/<package>) to neutralize
    /// anticheat/protection SDKs (such as INCA GameGuard libstub.so) and override properties.
    pub fn load_silence_config(&mut self, config: &str) {
        for line in config.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(flag) = trimmed.strip_prefix("flag:") {
                let parts: Vec<&str> = flag.splitn(2, '=').collect();
                if parts.len() == 2 {
                    self.silenced_flags.insert(parts[0].trim().to_string(), parts[1].trim().to_string());
                }
            } else if trimmed.contains('=') {
                let parts: Vec<&str> = trimmed.splitn(2, '=').collect();
                if parts.len() == 2 {
                    self.set(parts[0].trim(), parts[1].trim());
                }
            } else {
                // Silenced library name (e.g. libstub, libprotection)
                self.silenced_libraries.push(trimmed.to_string());
            }
        }
    }

    /// Alias for load_silence_config
    pub fn load_silence_prop(&mut self, content: &str) {
        self.load_silence_config(content);
    }

    /// Checks if a dynamic library should be silenced (answered as no-op instead of loaded)
    pub fn is_library_silenced(&self, name: &str) -> bool {
        let clean_name = name.strip_prefix("lib").unwrap_or(name);
        let clean_name = clean_name.strip_suffix(".so").unwrap_or(clean_name);
        self.silenced_libraries.iter().any(|s| {
            let s_clean = s.strip_prefix("lib").unwrap_or(s);
            let s_clean = s_clean.strip_suffix(".so").unwrap_or(s_clean);
            name.contains(s.as_str()) || s_clean == clean_name
        })
    }

    pub fn silenced_libraries(&self) -> &[String] {
        &self.silenced_libraries
    }

    pub fn silenced_flags(&self) -> &HashMap<String, String> {
        &self.silenced_flags
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(|s| s.as_str())
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.properties.insert(name.to_string(), value.to_string());
    }

    pub fn all_properties(&self) -> &HashMap<String, String> {
        &self.properties
    }

    /// Serializes properties in build.prop format (sorted)
    pub fn to_build_prop(&self) -> String {
        let mut keys: Vec<&String> = self.properties.keys().collect();
        keys.sort();
        let mut out = String::new();
        for k in keys {
            out.push_str(k);
            out.push('=');
            out.push_str(&self.properties[k]);
            out.push('\n');
        }
        out
    }

    /// Implements `int __system_property_get(const char *name, char *value)`
    /// Returns length of value written (not including null terminator), or 0 if not found.
    pub fn system_property_get(
        &self,
        name: &str,
        value_out: GuestAddr,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<i32, MemoryError> {
        if let Some(val) = self.get(name) {
            let bytes = val.as_bytes();
            let copy_len = bytes.len().min(PROP_VALUE_MAX - 1);
            let mut buf = vec![0u8; copy_len + 1];
            buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
            buf[copy_len] = 0; // null terminator
            mem.write_bytes(value_out, &buf)?;
            Ok(copy_len as i32)
        } else {
            // Write empty null terminator
            mem.write_u8(value_out, 0)?;
            Ok(0)
        }
    }

    /// Implements `const prop_info *__system_property_find(const char *name)`
    /// Returns pointer to `prop_info` structure in guest memory, or NULL (0) if not found.
    pub fn system_property_find(
        &mut self,
        name: &str,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<GuestAddr, MemoryError> {
        let val_opt = self.properties.get(name).cloned();
        if let Some(val) = val_opt {
            if let Some(&cached_addr) = self.prop_addrs.get(name) {
                return Ok(cached_addr);
            }

            // Allocate 128 bytes in prop_heap
            let slot_addr = self.prop_heap_cur;
            let next_addr = slot_addr.add(PROP_INFO_SIZE);
            if next_addr > self.prop_heap_limit {
                return Ok(GuestAddr::new(0)); // OOM
            }
            self.prop_heap_cur = next_addr;

            // struct prop_info layout:
            // 0..32: name (32 bytes)
            // 32..36: serial (u32 = 1)
            // 36..128: value (92 bytes)
            let mut info_bytes = [0u8; 128];
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len().min(PROP_NAME_MAX - 1);
            info_bytes[..name_len].copy_from_slice(&name_bytes[..name_len]);

            // serial
            LittleEndian::write_u32(&mut info_bytes[32..36], 1);

            let val_bytes = val.as_bytes();
            let val_len = val_bytes.len().min(PROP_VALUE_MAX - 1);
            info_bytes[36..36 + val_len].copy_from_slice(&val_bytes[..val_len]);

            mem.write_bytes(slot_addr, &info_bytes)?;
            self.prop_addrs.insert(name.to_string(), slot_addr);

            Ok(slot_addr)
        } else {
            Ok(GuestAddr::new(0))
        }
    }

    /// Implements `int __system_property_read(const prop_info *pi, char *name, char *value)`
    /// Returns length of value written.
    pub fn system_property_read(
        &self,
        prop_info_addr: GuestAddr,
        name_out: GuestAddr,
        value_out: GuestAddr,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<i32, MemoryError> {
        if prop_info_addr.as_u32() == 0 {
            return Ok(-1);
        }

        let mut info_bytes = [0u8; 128];
        mem.read_bytes(prop_info_addr, &mut info_bytes)?;

        // If name_out != NULL, write name
        if name_out.as_u32() != 0 {
            let name_slice = &info_bytes[0..32];
            let name_len = name_slice.iter().position(|&b| b == 0).unwrap_or(31);
            let mut name_buf = vec![0u8; name_len + 1];
            name_buf[..name_len].copy_from_slice(&name_slice[..name_len]);
            name_buf[name_len] = 0;
            mem.write_bytes(name_out, &name_buf)?;
        }

        // Read value
        let val_slice = &info_bytes[36..128];
        let val_len = val_slice.iter().position(|&b| b == 0).unwrap_or(91);

        if value_out.as_u32() != 0 {
            let mut val_buf = vec![0u8; val_len + 1];
            val_buf[..val_len].copy_from_slice(&val_slice[..val_len]);
            val_buf[val_len] = 0;
            mem.write_bytes(value_out, &val_buf)?;
        }

        Ok(val_len as i32)
    }

    /// Implements `int __system_property_set(const char *key, const char *value)`
    pub fn system_property_set(
        &mut self,
        name: &str,
        value: &str,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<i32, MemoryError> {
        self.properties.insert(name.to_string(), value.to_string());
        if let Some(&slot_addr) = self.prop_addrs.get(name) {
            let old_serial = mem.read_u32(slot_addr.add(32)).unwrap_or(1);
            let new_serial = old_serial.wrapping_add(1);
            mem.write_u32(slot_addr.add(32), new_serial)?;

            let val_bytes = value.as_bytes();
            let val_len = val_bytes.len().min(PROP_VALUE_MAX - 1);
            let mut val_buf = [0u8; PROP_VALUE_MAX];
            val_buf[..val_len].copy_from_slice(&val_bytes[..val_len]);
            val_buf[val_len] = 0;
            mem.write_bytes(slot_addr.add(36), &val_buf)?;
        }
        Ok(0)
    }

    /// Implements `int __system_property_update(prop_info *pi, const char *value, unsigned int valuelen)`
    pub fn system_property_update(
        &mut self,
        prop_info_addr: GuestAddr,
        value: &str,
        mem: &mut (impl Memory + ?Sized),
    ) -> Result<i32, MemoryError> {
        if prop_info_addr.as_u32() == 0 {
            return Ok(-1);
        }

        let mut name_buf = [0u8; 32];
        mem.read_bytes(prop_info_addr, &mut name_buf)?;
        let name_len = name_buf.iter().position(|&b| b == 0).unwrap_or(31);
        let name = String::from_utf8_lossy(&name_buf[..name_len]).to_string();

        self.properties.insert(name, value.to_string());

        let old_serial = mem.read_u32(prop_info_addr.add(32)).unwrap_or(1);
        let new_serial = old_serial.wrapping_add(1);
        mem.write_u32(prop_info_addr.add(32), new_serial)?;

        let val_bytes = value.as_bytes();
        let val_len = val_bytes.len().min(PROP_VALUE_MAX - 1);
        let mut val_buf = [0u8; PROP_VALUE_MAX];
        val_buf[..val_len].copy_from_slice(&val_bytes[..val_len]);
        val_buf[val_len] = 0;
        mem.write_bytes(prop_info_addr.add(36), &val_buf)?;

        Ok(0)
    }

    /// Implements `uint32_t __system_property_serial(const prop_info *pi)`
    pub fn system_property_serial(
        &self,
        prop_info_addr: GuestAddr,
        mem: &(impl Memory + ?Sized),
    ) -> Result<u32, MemoryError> {
        if prop_info_addr.as_u32() == 0 {
            return Ok(0);
        }
        mem.read_u32(prop_info_addr.add(32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use walzer32_core::FlatMemory;

    #[test]
    fn test_property_store_defaults_and_get() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
        let store = PropertyStore::new(GuestAddr::new(0x1000), 0x1000);

        assert_eq!(store.get("ro.build.version.sdk"), Some("24"));
        assert_eq!(store.get("ro.product.model"), Some("SM-J500F"));
        assert_eq!(store.get("ro.product.brand"), Some("samsung"));
        assert_eq!(store.get("ro.product.cpu.abi"), Some("armeabi-v7a"));
        assert_eq!(store.get("ro.nonexistent"), None);

        let out_addr = GuestAddr::new(0x2000);
        let len = store
            .system_property_get("ro.build.version.sdk", out_addr, &mut mem)
            .unwrap();
        assert_eq!(len, 2);

        let mut buf = [0u8; 3];
        mem.read_bytes(out_addr, &mut buf).unwrap();
        assert_eq!(&buf, b"24\0");
    }

    #[test]
    fn test_property_store_silence_config() {
        let mut store = PropertyStore::new(GuestAddr::new(0x1000), 0x1000);

        let config = "\
# INCA GameGuard bypass
libstub
libanticheat.so
flag:android.support.v4.security.coM5#true=true
ro.debuggable=0
ro.secure=1
service.adb.tcp.port=-1
";
        store.load_silence_config(config);

        assert!(store.is_library_silenced("libstub.so"));
        assert!(store.is_library_silenced("libstub"));
        assert!(store.is_library_silenced("libanticheat.so"));
        assert!(!store.is_library_silenced("libunity.so"));

        assert_eq!(store.get("service.adb.tcp.port"), Some("-1"));
        assert_eq!(
            store.silenced_flags().get("android.support.v4.security.coM5#true"),
            Some(&"true".to_string())
        );
    }

    #[test]
    fn test_property_find_and_read() {
        let mut mem = FlatMemory::new(GuestAddr::new(0x1000), 0x4000);
        let mut store = PropertyStore::new(GuestAddr::new(0x1000), 0x1000);

        let pi_addr = store
            .system_property_find("ro.product.cpu.abi", &mut mem)
            .unwrap();
        assert_ne!(pi_addr.as_u32(), 0);

        let name_out = GuestAddr::new(0x3000);
        let val_out = GuestAddr::new(0x3040);
        let len = store
            .system_property_read(pi_addr, name_out, val_out, &mut mem)
            .unwrap();
        assert_eq!(len, 11);

        let mut name_buf = [0u8; 19];
        mem.read_bytes(name_out, &mut name_buf).unwrap();
        assert_eq!(&name_buf, b"ro.product.cpu.abi\0");

        let mut val_buf = [0u8; 12];
        mem.read_bytes(val_out, &mut val_buf).unwrap();
        assert_eq!(&val_buf, b"armeabi-v7a\0");
    }
}
