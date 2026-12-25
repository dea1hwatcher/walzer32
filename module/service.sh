#!/system/bin/sh
# Observe published package trees, without changing APK files or their signatures.
mod=$(cd "$(dirname "$0")" && pwd -P) || exit 1
if [ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]; then
    [ "${WALZER_NS:-}" != 1 ] || exit 1
    export WALZER_NS=1
    exec /system/bin/nsenter -t 1 -m /system/bin/sh "$mod/service.sh"
fi
umask 077
enabled() {
    [ ! -e "$mod/disable" ] && [ ! -e "$mod/remove" ] && [ ! -e "$mod/manual-only" ]
}
compatible() {
    [ "$(getprop ro.zygote)" = zygote64 ] && [ "$(getconf PAGE_SIZE)" = 4096 ] &&
        [ -z "$(getprop ro.product.cpu.abilist32)" ] &&
        [ "$(getprop ro.product.cpu.abilist)" = arm64-v8a,armeabi-v7a,armeabi ] &&
        [ "$(getprop ro.product.cpu.abilist64)" = "$(getprop ro.product.cpu.abilist)" ] &&
        [ "$(getprop ro.dalvik.vm.isa.arm)" = arm64 ]
}
enabled && compatible || exit 0
while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 2; done
enabled && compatible || exit 0
rm -f "$mod/boot-pending"
exec > "$mod/service.log" 2>&1
echo "Walzer32 watcher started"
# Reuse the manager's standalone shell to avoid starting a process for each
# filesystem operation while PackageInstaller is publishing the new package.
shell=$(readlink /proc/$$/exe)
case "$shell" in
    */busybox) export ASH_STANDALONE=1 ;;
    *) shell=/system/bin/sh ;;
esac
export WALZER_SERVICE=1
scan() {
    case "$shell" in
        */busybox) "$shell" sh "$mod/auto.sh" scan </dev/null ;;
        *) "$shell" "$mod/auto.sh" scan </dev/null ;;
    esac || echo "Walzer32 scan failed"
}
scan
# PackageInstaller creates a random parent directory before publishing base.apk.
# The packages.xml rename also covers updates and removals under existing parents.
while enabled; do
    /system/bin/inotifyd - /data/app:nmdy /data/system:myw | while read -r event dir name; do
        case "$dir/$name" in /data/app/*|/data/system/packages.xml) ;; *) continue ;; esac
        enabled || exit 0
        scan
    done
    sleep 5
    enabled && scan
done
