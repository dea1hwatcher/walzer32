#!/system/bin/sh
[ "$ARCH" = arm64 ] || abort "Walzer32 requires arm64"
[ "$API" -ge 29 ] || abort "Walzer32 requires Android 10 or later"
[ "$(getconf PAGE_SIZE)" = 4096 ] || abort "This preview requires 4 KiB host pages"
[ -s "$MODPATH/libwalzer32.so" ] || abort "Missing ARM64 runtime"
touch "$MODPATH/skip_mount"
set_perm "$MODPATH/ctl.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/auto.sh" 0 0 0755
ui_print "Walzer32 installed. Reboot for ARM32 installation support."
ui_print "An incomplete boot selects manual mode on the following boot."
