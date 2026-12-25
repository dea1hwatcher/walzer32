#!/system/bin/sh
# Run in an isolated copy of the unpacked module as the unprivileged adb user.
set -eu
[ "$(id -u)" != 0 ] || exit 1
cd "${0%/*}"
for file in ./*.sh; do /system/bin/sh -n "$file"; done
getprop() {
    if [ -e "$1" ]; then cat "$1"; return; fi
    case "$1" in
        ro.zygote) echo zygote64 ;;
        ro.product.cpu.abilist|ro.product.cpu.abilist64) echo arm64-v8a ;;
        ro.dalvik.vm.native.bridge) echo 0 ;;
    esac
}
resetprop() {
    [ "$1" = -n ] || exit 2
    if [ "$2" = -d ]; then rm -f "$3"; return; fi
    if [ "$2" = ro.product.cpu.abilist ] && [ -f fail-write ] && [ "$3" != arm64-v8a ]; then return 1; fi
    echo "$3" > "$2"
}
getconf() { echo 4096; }
boot() {
    rm -f ro.product.cpu.abilist ro.product.cpu.abilist64 ro.dalvik.vm.isa.arm
    ( . ./post-fs-data.sh )
    cat boot.log
}
boot
[ -f boot-pending ] && [ "$(getprop ro.dalvik.vm.isa.arm)" = arm64 ] || exit 2
[ "$(getprop ro.product.cpu.abilist)" = arm64-v8a,armeabi-v7a,armeabi ]
[ "$(getprop ro.product.cpu.abilist64)" = "$(getprop ro.product.cpu.abilist)" ]
boot
[ -f manual-only ] && [ "$(getprop ro.product.cpu.abilist)" = arm64-v8a ] || exit 3
rm manual-only boot-pending
touch fail-write
boot
[ -f manual-only ] && [ -z "$(getprop ro.dalvik.vm.isa.arm)" ] || exit 4
[ "$(getprop ro.product.cpu.abilist64)" = arm64-v8a ]
echo "Boot checks passed"
