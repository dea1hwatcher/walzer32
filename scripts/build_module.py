"""Build the Android ARM64 runtime and package a manager-installable ZIP."""
from pathlib import Path
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux-android"
PROFILE = "module-android"
MODULE = ROOT / "module"


def main():
    subprocess.run([
        "cargo", "build", "--locked", "--target", TARGET, "--profile", PROFILE,
        "-p", "walzer32-android", "--features", "systemless",
    ], cwd=ROOT, check=True)
    lib = ROOT / "target" / TARGET / PROFILE / "libwalzer32_android.so"
    data = lib.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or data[16:20] != b"\x03\x00\xb7\x00":
        raise ValueError(f"{lib} must be a little-endian AArch64 shared library")
    files = ["module.prop", "customize.sh", "action.sh", "ctl.sh", "uninstall.sh"]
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


if __name__ == "__main__":
    main()
