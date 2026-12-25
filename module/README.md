# Walzer32 module preview

The ZIP targets the app-based module installers of [KernelSU](https://kernelsu.org/guide/module.html),
[Magisk](https://topjohnwu.github.io/Magisk/guides.html) and
[APatch](https://apatch.dev/apm-guide.html). Tested on Xperia 5 V with KernelSU,
Android 16, ARM64-only userspace and 4096-byte host pages. Magisk and APatch
have not been tested on hardware. The runtime currently assumes 4 KiB pages
in its arena and memory protection code. A 16 KiB aligned ELF alone is insufficient.

## Install an original ARM32 APK

1. Install `target/walzer32-module.zip` in the root manager and reboot.
2. After Android finishes booting, open a signed ARM32 APK in Files and choose
   the system package installer. Normal Android signing, target SDK, source
   permissions and Play Protect checks still apply.
3. Use **Open** or launch the app from the home screen. No host APK, signing
   key, computer, per-app command or manager Action is required. Android may
   display a compatibility warning on first launch.

Version 0.3.0 targets standalone APKs installed for Android user 0, with
`lib/armeabi-v7a/lib*.so` or `lib/armeabi/lib*.so` and a `lib/arm` directory.
The service skips split APKs, system packages and apps with ARM64 libraries.
It supports both values of `android:extractNativeLibs` on the tested phone.
Successful installation alone does not establish runtime compatibility.
Apps that require unsupported JNI calls, native dependencies, custom loading
or a 32-bit process may fail. Guest code runs with the app's own UID.

An existing package with a different signature cannot be updated in place.
Back up the old APK and verify the app data before switching builds. On Xperia
5 V the original ARM32 Zombie Road Trip 3.30 (version code 67) installed via
Files and the system package installer after removing the repackaged host.
The installed APK matched the original SHA-256. With the game stopped, we
restored `files/playerPlist.plist` and `files/.GNUstepDefaults` with the new
app's ownership and SELinux labels. The game launched from its own `base.apk`,
loaded all 17 libraries and reached the menu with the saved balance. The
player profile still matched its backup after launch.

A subsequent run on the original APK verified firing, both rotation controls,
pause and resume, and completion of a race. The game's frame counter averaged
59.9 frames/s over a 59-second sample. Background music was verified against
the APK audio, and the tester confirmed that engine and weapon sounds played
on the phone. The AAudio stream reported zero XRuns at both checks. After
the prize wheel, a force-stop and cold start preserved the updated high
score and balance. The entire `playerPlist.plist` matched the post-game copy.
The older performance measurements in the legacy profile section refer to
the ARM64 host.

## Boot and recovery

`post-fs-data.sh` runs before Zygote. On a stock `zygote64` configuration
with 4096-byte pages it uses `resetprop -n` to append `armeabi-v7a,armeabi`
to both `ro.product.cpu.abilist` and `ro.product.cpu.abilist64` and sets
`ro.dalvik.vm.isa.arm=arm64`. The process is still 64-bit. The script leaves
`abilist32`, the native bridge and SELinux alone. The ABI lists are global
and visible to other apps. No system partition files are edited.

The script writes `boot-pending` before changing properties. The late service
clears it after `sys.boot_completed=1`. If Android fails to finish booting,
restart the device once more. A surviving marker selects `manual-only` on
the following boot and skips the ABI changes. If needed, use the root
manager's recovery procedure to disable the module. To return to stock
properties during normal operation, disable the module and reboot.
Previously installed ARM32 packages will need the module to run again.

After boot, `service.sh` scans installed apps and watches package changes.
`auto.sh` verifies the installed path with PackageManager, lists library
names from the APK and bind-mounts a directory of aliases to the ARM64
runtime over that installation's `lib/arm`. The runtime loads guest code
from the original `base.apk` and resolves conventional JNI exports using DEX
signatures. The watcher also removes stale mounts after updates or uninstall.
Attachment is asynchronous. If an immediate launch reports a 32-bit library
in a 64-bit process, close the app and reopen it after the scan.
On the Xperia, Android sometimes left the original extracted libraries in
directories it had renamed with the `==deleted==` suffix during an update or
removal. These files can consume storage. The watcher unmounts only its own
directory and leaves deletion of Android-managed files to the OS.

For diagnostics, run these optional commands.

```sh
adb shell getprop ro.product.cpu.abilist
adb shell "su -c 'cd /data/adb/modules/walzer32 && cat boot.log service.log'"
adb shell "su -c 'sh /data/adb/modules/walzer32/auto.sh status'"
```

## Standalone verification

Set `ANDROID_HOME`, `ANDROID_NDK_HOME` and `JAVA_HOME` for the SDK, NDK
and JDK. The sample uses Android platform 35 and build-tools 36.0.0 by
default. Its local test key stays under `target/abi-probe`.

```sh
python scripts/build_abi_probe.py
python scripts/build_abi_probe.py --uncompressed
adb install --no-incremental target/abi-probe/probe.apk
adb shell am start -W -n dev.walzer32.probe/.MainActivity
adb install -r --no-incremental target/abi-probe/probe-direct.apk
adb shell am start -W -n dev.walzer32.probe/.MainActivity
adb logcat -d -s Walzer32Probe
```

Both variants must report `PASS result=42 host64=true`. The sole native
library is ARMv7. On Xperia the same signed APK failed before activation
with `INSTALL_FAILED_NO_MATCHING_ABIS` and subsequently passed via both ADB
and Files → Package installer → Open. The SHA-256 of installed `base.apk`
matched the input file. Neither probe nor its key ships in the module.

## Legacy Zombie Road Trip profile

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
This optional profile checks the exact build because the existing Cocos2d
integration uses game-specific JNI exports and offsets.

## Build and activate

From the repository root with Python 3, Rust and the Android NDK linker
configured in `.cargo/config.toml`, run

```sh
rustup target add aarch64-linux-android
python scripts/build_module.py
```

The module uses the speed-oriented Cargo profile `module-android`. The loader
APK keeps its size-oriented `release-android` build.

For the legacy ARM64 game host only, close the game and use **Action** to
attach the runtime. Close the game before using **Action** again to detach.
The legacy mount lasts until detach or reboot. Action also runs a scan of
standalone ARM32 packages.

## Run with the original guest APK

Use the SDK platform-tools. Select the intended device and ADB server.
Start with the legacy host detached.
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

Detach before updating the host or module. A reboot clears the legacy mount.
Only standalone ARM32 apps are automatically reattached.

## Regression checks

Run these from the repository root before testing the ZIP on a device.

```sh
cargo test --locked --release -p walzer32-decoder -p walzer32-interp -p walzer32-emitter-a64 --lib
cargo test --locked --release -p walzer32-core --lib
cargo test --locked --release -p walzer32-rt --lib --test test_vfs_and_environment --test test_smc_invalidation --test test_async_jit --test test_tier2_superblock --test test_multithreading_and_futex --test test_aot_disk_cache
cargo test --locked --release -p walzer32-bridge --lib --test test_bionic_ctype_locale --test test_jni_text_bitmap --test test_jni_references_and_critical --test test_gles1_fixed_function --test test_gles_passthrough --test test_bionic_vfs_posix
cargo test --locked --release -p walzer32-android --test test_android_session --test test_universal_jni_and_dlopen --test test_ndk_jni_e2e --test test_cocos_touches --test test_module_dex
cargo test --locked --release -p walzer32-apk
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
Press **Ride**. If the utilities picker opens, press **Ride** again without
selecting a power-up. Verify that distance increases in `GameScene` and that
the pause button works. After a run with a ticket, tap **Continue** to open
`MiniGameScene`. Swipe upwards along the left edge of the wheel. The label
should change from **Slide to spin** to **Spinning**, the sectors should rotate,
and the final prize should increase the balance. This consumes one earned
ticket. Check that `files/playerPlist.plist` exists in the app's data directory
and that the new balance survives a restart.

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
