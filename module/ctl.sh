#!/system/bin/sh
# Usage: sh /data/adb/modules/walzer32/ctl.sh attach|detach|status|toggle PACKAGE [original.apk]
set -eu
fail() { echo "Walzer32: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "Root required"
mod=$(cd "$(dirname "$0")" && pwd -P)
# A mount in a manager's private namespace would disappear with this script.
if [ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]; then
    [ "${WALZER_NS:-}" != 1 ] || fail "Cannot enter the main mount namespace"
    export WALZER_NS=1
    exec /system/bin/nsenter -t 1 -m /system/bin/sh "$mod/ctl.sh" "$@"
fi
op=${1:-status}
pkg=${2:-}
case "$pkg" in ''|.*|*[!a-zA-Z0-9._]*) fail "Invalid package name" ;; esac
profile="$mod/profiles/$pkg"
[ -f "$profile" ] || fail "No compatibility profile for $pkg"
read -r host_hash guest_hash expected_libs < "$profile"
case "$expected_libs" in ''|0|*[!0-9]*) fail "Invalid ARM32 library count" ;; esac
umask 077
run="$mod/run"
# A staged update can be tested before reboot. Share the active module's
# mount identity and lock so its Action and uninstall scripts can detach it.
if [ "$mod" = /data/adb/modules_update/walzer32 ] && [ -d /data/adb/modules/walzer32 ]; then
    run=/data/adb/modules/walzer32/run
fi
mkdir -p "$run"
lock="$run/$pkg.lock"
mkdir "$lock" 2>/dev/null || fail "Another action is running"
stage=
cleanup() {
    if [ -n "$stage" ] && [ -d "$stage" ]; then rm -rf "$stage"; fi
    rmdir "$lock"
}
trap cleanup EXIT
path=$(pm path --user 0 "$pkg" | sed -n 's/^package://p')
case "$path" in /data/app/*/"$pkg"-*/base.apk) ;; *) fail "Expected a single installed APK for $pkg" ;; esac
[ -f "$path" ] || fail "Unsupported installation"
dest="${path%/*}/lib/arm64"
[ -d "$dest" ] && [ ! -L "$dest" ] || fail "ARM64 library directory unavailable"
overlay="$run/$pkg"
mounted() { [ -d "$overlay" ] && [ "$overlay" -ef "$dest" ]; }
digest() { sha256sum "$1" | cut -d ' ' -f 1; }

case "$op" in
    status)
        if mounted; then echo "$pkg attached"; else echo "$pkg detached"; fi
        exit 0 ;;
    toggle)
        if mounted; then op=detach; else op=attach; fi ;;
    attach|detach) ;;
    *) fail "Use attach, detach, status or toggle" ;;
esac
if [ "$op" = detach ]; then
    if mounted; then
        /system/bin/umount "$dest"
        rm -rf "$overlay"
    fi
    echo "$pkg detached. Restart the app to use its original libraries."
    exit 0
fi
[ "$(getprop ro.product.cpu.abi)" = arm64-v8a ] || fail "ARM64 required"
[ "$(getconf PAGE_SIZE)" = 4096 ] || fail "Unsupported host page size"
[ ! -f "$mod/disable" ] && [ ! -f "$mod/remove" ] || fail "Module disabled"
if mounted; then fail "Already attached. Detach first."; fi
if awk -v target="$dest" '$5 == target {found=1} END {exit !found}' /proc/self/mountinfo; then
    fail "Another mount already covers this directory"
fi
[ "$(digest "$path")" = "$host_hash" ] || fail "Unsupported host APK build"
[ -s "$mod/libwalzer32.so" ] || fail "Missing runtime"
# Build a fresh tree. Never write into /data/app or overwrite a mapped .so.
stage=$(mktemp -d "$run/stage.XXXXXX")
cp "$mod/libwalzer32.so" "$stage/libwalzer32.so"
apk="$path"
if [ -n "${3:-}" ]; then
    [ -f "$3" ] && [ ! -L "$3" ] || fail "Expected a regular original APK"
    cp "$3" "$stage/guest.apk"
    [ "$(digest "$stage/guest.apk")" = "$guest_hash" ] || fail "Wrong guest APK"
    chmod 0444 "$stage/guest.apk"
    apk="$stage/guest.apk"
fi
# Use the guest library names even when the host has no matching proxies.
# Never extract archive paths as root. Accept only simple ARM32 filenames
# from a hash-verified APK and require the complete profile.
unzip -l "$apk" > "$stage/list" || fail "Cannot list guest APK"
awk '$NF ~ /^lib\/armeabi-v7a\/lib[A-Za-z0-9_.+-]+\.so$/ {
    sub(/^lib\/armeabi-v7a\//, "", $NF)
    print $NF
}' "$stage/list" > "$stage/names"
count=0
while IFS= read -r name; do
    ln "$stage/libwalzer32.so" "$stage/$name" || fail "Duplicate library $name"
    count=$((count + 1))
done < "$stage/names"
[ "$count" = "$expected_libs" ] || fail "Expected $expected_libs ARM32 libraries, found $count"
rm "$stage/list" "$stage/names"
chmod 0555 "$stage"
chmod 0555 "$stage/libwalzer32.so"
chcon -R u:object_r:apk_data_file:s0 "$stage"
if [ -d "$overlay" ]; then rm -rf "$overlay"; fi
mv "$stage" "$overlay"
/system/bin/mount -o bind "$overlay" "$dest"
mounted || fail "Bind mount not visible"
echo "$pkg attached. Restart the app to use Walzer32."
