"""Build the Android ARM64 runtime and package a manager-installable ZIP."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux-android"
PROFILE = "module-android"
MODULE = ROOT / "module"


def _resolve_ndk_bin() -> Path | None:
    candidates: list[Path] = []
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        val = os.environ.get(var)
        if val:
            candidates.append(Path(val))
    sdk_roots: list[Path] = []
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(var)
        if val:
            sdk_roots.append(Path(val))
    if os.name == "nt":
        sdk_roots.append(Path("D:/Android/Sdk"))
        local = os.environ.get("LOCALAPPDATA")
        if local:
            sdk_roots.append(Path(local) / "Android" / "Sdk")
    else:
        sdk_roots.append(Path.home() / "Android" / "Sdk")
    for sdk in sdk_roots:
        ndk_dir = sdk / "ndk"
        if ndk_dir.is_dir():
            versions = sorted((p for p in ndk_dir.iterdir() if p.is_dir()), reverse=True)
            candidates.extend(versions)
    host_tag = "windows-x86_64" if os.name == "nt" else ("darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64")
    for ndk in candidates:
        bin_dir = ndk / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
        if bin_dir.is_dir():
            return bin_dir
    return None


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    if not env.get("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"):
        bin_dir = _resolve_ndk_bin()
        if bin_dir is not None:
            ext = ".cmd" if os.name == "nt" else ""
            exe = ".exe" if os.name == "nt" else ""
            clang = bin_dir / f"aarch64-linux-android29-clang{ext}"
            if not clang.is_file():
                matches = sorted(bin_dir.glob(f"aarch64-linux-android*-clang{ext}"), reverse=True)
                if matches:
                    clang = matches[0]
            if clang.is_file():
                env["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"] = str(clang)
            ar = bin_dir / f"llvm-ar{exe}"
            if ar.is_file() and not env.get("AR_aarch64_linux_android"):
                env["AR_aarch64_linux_android"] = str(ar)
        elif shutil.which("aarch64-linux-android29-clang"):
            env["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"] = "aarch64-linux-android29-clang"
    cargo_home = Path(env.get("CARGO_HOME") or (Path.home() / ".cargo"))
    flags = []
    if env.get("CARGO_ENCODED_RUSTFLAGS"):
        flags.extend(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"))
    elif env.get("RUSTFLAGS"):
        flags.extend(env["RUSTFLAGS"].split())
    flags.append(f"--remap-path-prefix={cargo_home}=/cargo")
    flags.append(f"--remap-path-prefix={ROOT}=/src")
    # Preserve target-cpu and 16 KB max-page-size when overriding CARGO_ENCODED_RUSTFLAGS.
    if "-C\x1ftarget-cpu=" not in env["CARGO_ENCODED_RUSTFLAGS"] if env.get("CARGO_ENCODED_RUSTFLAGS") else True:
        flags.extend(["-C", "target-cpu=cortex-a55", "-C", "link-arg=-Wl,-z,max-page-size=16384"])
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    return env


def main():
    skip_privacy = "--skip-privacy" in sys.argv[1:]
    subprocess.run([
        "cargo", "build", "--locked", "--target", TARGET, "--profile", PROFILE,
        "-p", "walzer32-android", "--features", "systemless",
    ], cwd=ROOT, env=_build_env(), check=True)
    lib = ROOT / "target" / TARGET / PROFILE / "libwalzer32_android.so"
    data = lib.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or data[16:20] != b"\x03\x00\xb7\x00":
        raise ValueError(f"{lib} must be a little-endian AArch64 shared library")
    files = ["module.prop", "customize.sh", "action.sh", "ctl.sh", "uninstall.sh",
             "post-fs-data.sh", "service.sh", "auto.sh"]
    files.extend(f"profiles/{p.name}" for p in sorted((MODULE / "profiles").glob("com.*")))
    out = ROOT / "target" / "walzer32-module.zip"
    with ZipFile(out, "w") as archive:
        for name in [*files, "libwalzer32.so"]:
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            content = data if name == "libwalzer32.so" else (
                (MODULE / name).read_text(encoding="utf-8").rstrip() + "\n"
            ).encode()
            archive.writestr(entry, content, compress_type=ZIP_DEFLATED)
    print(out)
    if not skip_privacy:
        subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_module_privacy.py")], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
