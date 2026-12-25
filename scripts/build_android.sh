#!/usr/bin/env bash
# Automated build & packaging script for Walzer32 Android Container APK.

set -euo pipefail

TARGET="${1:-aarch64-linux-android}"
PROFILE="${2:-release-android}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
JNI_LIBS_DIR="${ROOT_DIR}/android/app/src/main/jniLibs/arm64-v8a"

echo "=========================================================="
echo " Walzer32 Android Automated Build & Packaging Pipeline"
echo " Target:  ${TARGET}"
echo " Profile: ${PROFILE}"
echo "=========================================================="

# 1. Check Rust target
echo -e "\n[1/4] Checking Rust cross-compilation target..."
if ! rustup target list --installed | grep -q "${TARGET}"; then
    echo "Target '${TARGET}' not installed. Installing via rustup..."
    rustup target add "${TARGET}"
fi

# 2. Build libwalzer32.so cdylib
echo -e "\n[2/4] Compiling walzer32-android cdylib (${TARGET})..."
cd "${ROOT_DIR}"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
if [[ -z "${CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER:-}" ]]; then
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" $(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/"* 2>/dev/null | sort -r); do
        [[ -n "${ndk}" ]] || continue
        for host_tag in linux-x86_64 darwin-x86_64; do
            clang="${ndk}/toolchains/llvm/prebuilt/${host_tag}/bin/aarch64-linux-android29-clang"
            if [[ -x "${clang}" ]]; then
                export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${clang}"
                ar="${ndk}/toolchains/llvm/prebuilt/${host_tag}/bin/llvm-ar"
                [[ -x "${ar}" && -z "${AR_aarch64_linux_android:-}" ]] && export AR_aarch64_linux_android="${ar}"
                break 2
            fi
        done
    done
fi
export CARGO_ENCODED_RUSTFLAGS="$(printf '%s\x1f%s\x1f-C\x1ftarget-cpu=cortex-a55\x1f-C\x1flink-arg=-Wl,-z,max-page-size=16384' \
    "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo" \
    "--remap-path-prefix=${ROOT_DIR}=/src")"
cargo build --locked -p walzer32-android --profile "${PROFILE}" --target "${TARGET}"

# 3. Copy libwalzer32.so into jniLibs
echo -e "\n[3/4] Copying libwalzer32.so into Android container jniLibs..."
BUILT_SO=""
for cand in \
    "${ROOT_DIR}/target/${TARGET}/${PROFILE}/libwalzer32_android.so" \
    "${ROOT_DIR}/target/${TARGET}/${PROFILE}/libwalzer32.so" \
    "${ROOT_DIR}/target/${TARGET}/release/libwalzer32_android.so" \
    "${ROOT_DIR}/target/${TARGET}/release/libwalzer32.so"; do
    if [[ -f "${cand}" ]]; then
        BUILT_SO="${cand}"
        break
    fi
done
if [[ -z "${BUILT_SO}" ]]; then
    echo "Error: could not find compiled libwalzer32_android.so or libwalzer32.so" >&2
    exit 1
fi

mkdir -p "${JNI_LIBS_DIR}"
cp -f "${BUILT_SO}" "${JNI_LIBS_DIR}/libwalzer32.so"
echo "Successfully packaged: ${JNI_LIBS_DIR}/libwalzer32.so"

# 4. Build APK
echo -e "\n[4/4] Building Walzer32 Android APK via Gradle..."
cd "${ROOT_DIR}/android"
if [[ -f "./gradlew" ]]; then
    ./gradlew assembleDebug
    echo -e "\n[SUCCESS] Walzer32Loader APK successfully built!"
elif command -v gradle &> /dev/null; then
    gradle assembleDebug
    echo -e "\n[SUCCESS] Walzer32Loader APK successfully built!"
else
    echo "Gradle wrapper not initialized yet. Open project in Android Studio or run gradle wrapper."
fi

echo -e "\n=== Pipeline Complete ==="
