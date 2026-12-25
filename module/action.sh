#!/system/bin/sh
mod=$(dirname "$0")
/system/bin/sh "$mod/auto.sh" scan
/system/bin/sh "$mod/auto.sh" status
if [ -d /data/app/*/com.noodlecake.zombieroadtrip-*/lib/arm64 ]; then
    exec /system/bin/sh "$mod/ctl.sh" toggle com.noodlecake.zombieroadtrip
fi
