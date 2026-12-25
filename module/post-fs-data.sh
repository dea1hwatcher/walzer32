#!/system/bin/sh
# The single 64-bit Zygote and PackageManager must advertise identical lists.
# Do not start a second Zygote or claim there is a native 32-bit runtime.
MODDIR=${0%/*}
cd "$MODDIR" || exit 1
umask 077
exec > boot.log 2>&1
skip() { echo "Inactive: $*"; exit 0; }
[ ! -e disable ] && [ ! -e remove ] && [ ! -e manual-only ] || skip "manual mode"
[ "$(getprop sys.boot_completed)" != 1 ] || skip "boot already complete"
[ "$(getprop ro.zygote)" = zygote64 ] || skip "requires zygote64"
[ "$(getprop ro.product.cpu.abilist)" = arm64-v8a ] || skip "unexpected ABI list"
[ "$(getprop ro.product.cpu.abilist64)" = arm64-v8a ] || skip "unexpected zygote ABIs"
[ -z "$(getprop ro.product.cpu.abilist32)" ] || skip "native 32-bit support present"
[ -z "$(getprop ro.dalvik.vm.isa.arm)" ] || skip "another ISA mapping present"
case "$(getprop ro.dalvik.vm.native.bridge)" in ''|0) ;; *) skip "another bridge present" ;; esac
[ "$(getconf PAGE_SIZE)" = 4096 ] || skip "unsupported page size"
[ -s libwalzer32.so ] && [ -f service.sh ] || skip "incomplete installation"
command -v resetprop >/dev/null || skip "resetprop unavailable"

# A subsequent boot after an interrupted trial should start with stock ABIs.
# The late service clears this marker only after Android has completed boot.
if [ -e boot-pending ]; then
    touch manual-only
    skip "previous boot not confirmed, leaving stock ABIs"
fi
touch boot-pending || skip "cannot arm recovery"
rollback() {
    resetprop -n ro.product.cpu.abilist64 arm64-v8a
    resetprop -n ro.product.cpu.abilist arm64-v8a
    resetprop -n -d ro.dalvik.vm.isa.arm
    touch manual-only
    skip "property update failed, restored stock ABIs"
}
abis=arm64-v8a,armeabi-v7a,armeabi
resetprop -n ro.dalvik.vm.isa.arm arm64 || rollback
resetprop -n ro.product.cpu.abilist64 "$abis" || rollback
resetprop -n ro.product.cpu.abilist "$abis" || rollback
[ "$(getprop ro.product.cpu.abilist)" = "$abis" ] &&
    [ "$(getprop ro.product.cpu.abilist64)" = "$abis" ] &&
    [ "$(getprop ro.dalvik.vm.isa.arm)" = arm64 ] || rollback
echo "Enabled $abis on zygote64"
