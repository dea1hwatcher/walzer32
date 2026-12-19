# Walzer32 module preview

The ZIP targets the app-based module installers of [KernelSU](https://kernelsu.org/guide/module.html),
[Magisk](https://topjohnwu.github.io/Magisk/guides.html) and
[APatch](https://apatch.dev/apm-guide.html). Tested on Xperia 5 V with KernelSU,
Android 16, ARM64-only userspace and 4096-byte host pages. Magisk and APatch
have not been tested on hardware. The runtime currently assumes 4 KiB pages
in its arena and memory protection code. A 16 KiB aligned ELF alone is insufficient.

## What runs

Android starts the already installed ARM64 host, including its DEX, activities,
permissions and application data. A temporary bind mount replaces only that
package's extracted `lib/arm64` directory. After checking the APK digest, the
module lists `lib/armeabi-v7a/lib*.so` in the guest ZIP and creates hard links
to one ARM64 runtime. This avoids depending on the host's proxy filenames.
ART calls JNI_OnLoad on the app's own threads.
The runtime reads guest ARM32 ELF files and assets from the supplied original
APK, or from the installed host APK when no original is supplied. Guest code
runs under the app UID. The root script only prepares the mount.
Files the guest creates inside the app's data directory are written to the
real app data directory of the app UID, so the game's saves and extracted
cache survive restarts. All other guest paths stay in the in-memory overlay.

The initial profile covers the local Zombie Road Trip 3.30 host
(`zombieroadtrip-arm64.apk`) and original (`scratch/zombieroadtrip.apk`).
The profile holds their SHA-256 digests in that order, followed by the expected
ARM32 library count (17). The ZIP excludes both APKs.
The host is still required for PackageManager, Java code and startup.
There is no general ARM32 installation support yet. The preview supports
a single base APK for Android user 0 and checks the exact build because the
existing Cocos2d integration uses game-specific JNI exports and offsets.

## Build and activate

From the repository root with Python 3, Rust and the Android NDK linker
configured in `.cargo/config.toml`, run

```sh
rustup target add aarch64-linux-android
python scripts/build_module.py
```

The module uses the speed-oriented Cargo profile `module-android`. The loader
APK keeps its size-oriented `release-android` build.

Install `target/walzer32-module.zip` in the root manager. Complete any reboot
requested by the manager. Close the game and use **Action** to attach the
runtime to the supported host. Open the game normally. Close the game before
using **Action** again to detach. Activation lasts until detach or reboot.
No boot script, Zygisk plugin, global ABI property or SELinux policy is needed.

## Run with the original guest APK

Use the SDK platform-tools. Select the intended device and ADB server
(e.g. `adb -P 5147 -d` for the Xperia development setup). Start detached.
On KernelSU, for testing before reboot, use the staged directory
`/data/adb/modules_update/walzer32` when it contains the new `ctl.sh`. During an
update the staged script shares the installed module's mount directory and
lock. The existing Action can detach it. Until reboot, reattaching via the
old Action reloads the previous version.

```sh
adb push scratch/zombieroadtrip.apk /data/local/tmp/walzer32-guest.apk
adb shell am force-stop com.noodlecake.zombieroadtrip
adb shell "su -c 'sh /data/adb/modules/walzer32/ctl.sh attach com.noodlecake.zombieroadtrip /data/local/tmp/walzer32-guest.apk'"
adb shell am start -W -n com.noodlecake.zombieroadtrip/.zombieroadtrip
adb logcat -s Walzer32Engine AndroidRuntime
```

Check the new process's `guest source` line for `lib/arm64/guest.apk`,
the library count, the JIT block count after nativeInit and the scene changes.
Android reporting `Status: ok` only confirms that the Activity started.
Timing starts at `guest source` for the menu and at the Ride tap for gameplay.

The guest's POSIX profile creation and atomic rename go to the real app data
directory: `open(O_CREAT)`, `write`, `rename`, `unlink`, `mkdir`, `rmdir`,
`stat` and `fopen` on `/data/user/0/<package>/...` operate on files owned by
the app UID. On the Xperia run this produced `files/playerPlist.plist`
(the bought cars, money, tickets and highscore), `files/.GNUstepDefaults` and
the extracted audio in `cache/*.ogg`. Restarting the game loads that profile:
after editing `money` to 4321 the menu showed 4321 again after a force-stop.
Delete the app's data to start from a clean profile.

```sh
adb shell am force-stop com.noodlecake.zombieroadtrip
adb shell "su -c 'sh /data/adb/modules/walzer32/ctl.sh detach com.noodlecake.zombieroadtrip'"
adb shell "su -c 'sh /data/adb/modules/walzer32/ctl.sh status com.noodlecake.zombieroadtrip'"
adb shell rm /data/local/tmp/walzer32-guest.apk
```

Detach before updating the host or module. A reboot clears the mount.
The manager does not automatically reattach the runtime.

## Regression checks

Run these from the repository root before testing the ZIP on a device.

```sh
cargo test --locked --release -p walzer32-decoder -p walzer32-interp -p walzer32-emitter-a64 --lib
cargo test --locked --release -p walzer32-core --lib
cargo test --locked --release -p walzer32-rt --lib --test test_vfs_and_environment --test test_smc_invalidation --test test_async_jit --test test_tier2_superblock --test test_multithreading_and_futex --test test_aot_disk_cache
cargo test --locked --release -p walzer32-bridge --lib --test test_bionic_ctype_locale --test test_jni_text_bitmap --test test_jni_references_and_critical --test test_gles1_fixed_function --test test_gles_passthrough --test test_bionic_vfs_posix
cargo test --locked --release -p walzer32-android --test test_android_session --test test_universal_jni_and_dlopen --test test_ndk_jni_e2e
python scripts/build_module.py
python -m zipfile -t target/walzer32-module.zip
```

For the Xperia test with the external guest, expect 17 loaded libraries,
25 JNI methods, a nonzero JIT block count and the transition from
`NoodleIntroScene` to `MenuScene`. Check that the starting Buggy is visible
and that red badges show their numbers.
They exercise the round trip through Java's `NoodleBitmap.createTextBitmap`,
the guest's `nativeInitBitmapDC` and GLES. A missing callback used to result
in zero-sized textures and white rectangles over the remaining buttons.
Open **Cars** and return with **Back** to check input and scene transitions.
Press **Ride** and wait for `GameScene`. Verify that distance increases and
the pause button works. Check that `files/playerPlist.plist` exists in the
app's data directory and that the money shown in the menu survives a restart.
Sound effects and engine loops come from the guest's OpenAL library, which
reaches the audio device through Java's `android.media.AudioTrack` JNI calls.
The runtime bridges `getMinBufferSize`, the `AudioTrack` constructor,
`play`/`pause`/`stop`/`release` and `write`, feeds the mixed PCM into the host
AAudio stream and paces `write` so the OpenAL mixer thread sleeps between
buffers instead of spinning. On the Xperia this keeps the process at roughly a
third of one core in the menu and in gameplay (previously the mixer thread
alone held a full core).

Background music does not go through OpenAL: CocosDenshion calls the static
`preloadBackgroundMusic` / `playBackgroundMusic` / `setBackgroundMusicVolume`
and transport methods on `org.cocos2dx.lib.Cocos2dxActivity`, which drive a
Java `MediaPlayer`. The runtime forwards those calls through the cached host
`JavaVM` to the real activity in the same process, so the bundled ogg tracks
play with the normal Android media pipeline.

OpenAL mixes at 44.1 kHz while the host stream runs at 48 kHz. The bridge
converts with a streaming 32-tap windowed-sinc resampler that keeps input
history across chunks and defers the last few output frames of each chunk
until the next one arrives, so the stream is continuous (linear interpolation
with per-chunk clamping produced clicks at every 12.5 ms write boundary).

Frame pacing is done by the runtime. The game's Java renderer caps frames with
`Thread.sleep((animationInterval - elapsed) * 2 / 1_000_000)`, whose doubled
sleep overshoots by a whole vsync: on a 120 Hz panel frames alternated
between 8.3 ms and 25 ms. The runtime requests a 60 Hz window refresh
(`preferredRefreshRate`), disables that Java limiter and sleeps in
`nativeRender` until the interval requested through `setAnimationInterval`
has elapsed, compensating for the fixed per-frame overhead.

With the original guest on the Xperia, `nativeInit` takes about 1.4 seconds
and `MenuScene` appears about 4.2 seconds after `nativeInit` starts (was 18
seconds before indirect branches were dispatched inside generated code). The
first ride loads in about 2-5 seconds after the tap (was about 40 seconds,
including 23 seconds to create the game layer), and gameplay runs at the
60 fps display rate. The pause was opened at 316 m. These are measurements
from single runs on the development device.
