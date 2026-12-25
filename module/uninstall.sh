#!/system/bin/sh
mod=$(dirname "$0")
/system/bin/sh "$mod/auto.sh" detach-all
/system/bin/sh "$mod/ctl.sh" detach com.noodlecake.zombieroadtrip 2>/dev/null || true
