"""Build a standalone ARMv7 APK using an installation-local test signing key."""
import argparse
import os
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED, ZIP_STORED

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "samples" / "abi-probe"
OUT = ROOT / "target" / "abi-probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uncompressed", action="store_true",
                        help="Build probe-direct.apk with extractNativeLibs=false")
    direct = parser.parse_args().uncompressed
    result = "probe-direct.apk" if direct else "probe.apk"
    sdk = Path(os.environ["ANDROID_HOME"])
    java = Path(os.environ["JAVA_HOME"]) / "bin"
    tools = sdk / "build-tools" / os.environ.get("BUILD_TOOLS", "36.0.0")
    platform = sdk / "platforms" / "android-35" / "android.jar"
    ndk = Path(os.environ.get("ANDROID_NDK_HOME", sdk / "ndk" / "21.4.7075529"))
    host = "windows-x86_64" if os.name == "nt" else "linux-x86_64"
    cc = ndk / "toolchains" / "llvm" / "prebuilt" / host / "bin" / "armv7a-linux-androideabi29-clang"
    OUT.mkdir(exist_ok=True, parents=True)

    def run(binary, *args):
        if os.name == "nt":
            ext = {cc.name: ".cmd", "apksigner": ".bat", "d8": ".bat"}.get(binary.name, ".exe")
            binary = Path(str(binary) + ext)
        subprocess.run([binary, *args], cwd=OUT, check=True)

    run(cc, "-O2", "-fPIC", "-shared", "-nostdlib", "-Wl,-soname,libabiprobe.so",
        SRC / "probe.c", "-o", "libabiprobe.so")
    run(java / "javac", "--release", "8", "-classpath", platform, "-d", ".", SRC / "MainActivity.java")
    run(tools / "d8", "--min-api", "29", "--lib", platform, "--output", ".",
        "dev/walzer32/probe/MainActivity.class")
    manifest = SRC / "AndroidManifest.xml"
    if direct:
        xml = manifest.read_text(encoding="utf-8")
        manifest = OUT / "AndroidManifest.xml"
        manifest.write_text(xml.replace('extractNativeLibs="true"', 'extractNativeLibs="false"'),
                            encoding="utf-8")
    run(tools / "aapt2", "link", "-I", platform, "--manifest", manifest,
        "-o", "unsigned.apk")
    with ZipFile(OUT / "unsigned.apk", "a", compression=ZIP_DEFLATED) as apk:
        apk.write(OUT / "classes.dex", "classes.dex")
        apk.write(OUT / "libabiprobe.so", "lib/armeabi-v7a/libabiprobe.so",
                  compress_type=ZIP_STORED if direct else ZIP_DEFLATED)
    run(tools / "zipalign", "-f", "-P", "4", "4", "unsigned.apk", "aligned.apk")
    if not (OUT / "probe.jks").exists():
        run(java / "keytool", "-genkeypair", "-keystore", "probe.jks", "-alias", "probe",
            "-storepass", "android", "-keypass", "android", "-keyalg", "RSA", "-validity",
            "3650", "-dname", "CN=Walzer32 probe")
    run(tools / "apksigner", "sign", "--ks", "probe.jks", "--ks-pass", "pass:android",
        "--out", result, "aligned.apk")
    run(tools / "apksigner", "verify", result)
    print(OUT / result)


if __name__ == "__main__":
    main()
