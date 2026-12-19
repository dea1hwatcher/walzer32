use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SIGN_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn find_keytool() -> Result<(PathBuf, Option<PathBuf>), String> {
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        let jh_path = PathBuf::from(&jh);
        let exe = if cfg!(windows) { "keytool.exe" } else { "keytool" };
        let kt = jh_path.join("bin").join(exe);
        if kt.exists() {
            return Ok((kt, Some(jh_path)));
        }
    }
    Ok((PathBuf::from("keytool"), None))
}

fn find_apksigner(android_home: Option<&Path>) -> Result<PathBuf, String> {
    let candidates = if cfg!(windows) {
        &["apksigner.bat", "apksigner.exe", "apksigner"][..]
    } else {
        &["apksigner"][..]
    };
    if let Some(sdk) = android_home {
        let build_tools = sdk.join("build-tools");
        if let Ok(entries) = std::fs::read_dir(&build_tools) {
            let mut versions: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
            versions.sort();
            for ver_dir in versions.into_iter().rev() {
                for bin in candidates {
                    let p = ver_dir.join(bin);
                    if p.exists() {
                        return Ok(p);
                    }
                }
            }
        }
    }
    Ok(PathBuf::from(candidates[0]))
}

fn find_android_home() -> Option<PathBuf> {
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(p) = std::env::var(var) {
            let path = PathBuf::from(p);
            if path.exists() {
                return Some(path);
            }
        }
    }
    #[cfg(windows)]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("Android").join("Sdk");
        if p.exists() {
            return Some(p);
        }
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        for sub in ["Android/Sdk", "Library/Android/sdk"] {
            let p = PathBuf::from(&home).join(sub);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Signs an APK using the platform's apksigner tool and a generated debug keystore.
///
/// Discovers `keytool` via `JAVA_HOME` / `PATH` and `apksigner` via
/// `ANDROID_HOME` / `ANDROID_SDK_ROOT` / standard SDK folders / `PATH`.
pub fn sign_apk(apk_bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let tmp = std::env::temp_dir();
    let seq = SIGN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let apk_in = tmp.join(format!("walzer32_unsigned_{pid}_{seq}.apk"));
    let apk_out = tmp.join(format!("walzer32_signed_{pid}_{seq}.apk"));
    let _in_guard = TempFileGuard(apk_in.clone());
    let _out_guard = TempFileGuard(apk_out.clone());
    let ks_path = tmp.join("walzer32_debug.jks");

    std::fs::write(&apk_in, &apk_bytes).map_err(|e| format!("write unsigned apk: {e}"))?;

    let (keytool, java_home) = find_keytool()?;
    let android_home = find_android_home();

    // Generate debug keystore if not present
    if !ks_path.exists() {
        let status = Command::new(&keytool)
            .args([
                "-genkeypair",
                "-v",
                "-keystore",
                ks_path.to_str().ok_or("bad ks path")?,
                "-storepass",
                "android",
                "-keypass",
                "android",
                "-alias",
                "walzer32debug",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-dname",
                "CN=Walzer32 Debug, O=Android, C=US",
            ])
            .status()
            .map_err(|e| format!("keytool exec ({}): {e}", keytool.display()))?;
        if !status.success() {
            return Err("keytool failed to generate debug keystore".into());
        }
    }

    // Sign with apksigner
    let apksigner = find_apksigner(android_home.as_deref())?;
    let mut cmd = Command::new(&apksigner);
    if let Some(jh) = java_home {
        cmd.env("JAVA_HOME", jh);
    }
    let status = cmd
        .args([
            "sign",
            "--ks",
            ks_path.to_str().ok_or("bad ks path")?,
            "--ks-pass",
            "pass:android",
            "--key-pass",
            "pass:android",
            "--ks-key-alias",
            "walzer32debug",
            "--out",
            apk_out.to_str().ok_or("bad apk_out path")?,
            apk_in.to_str().ok_or("bad apk_in path")?,
        ])
        .status()
        .map_err(|e| format!("apksigner exec ({}): {e}", apksigner.display()))?;

    if !status.success() {
        return Err("apksigner sign failed".into());
    }

    std::fs::read(&apk_out).map_err(|e| format!("read signed apk: {e}"))
}
