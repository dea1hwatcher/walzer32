#!/system/bin/sh
set -eu
[ "$(id -u)" = 0 ] || exit 1
mod=$(cd "$(dirname "$0")" && pwd -P)
if [ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]; then
    [ "${WALZER_NS:-}" != 1 ] || exit 1
    export WALZER_NS=1
    exec /system/bin/nsenter -t 1 -m /system/bin/sh "$mod/auto.sh" "$@"
fi
umask 077
state="$mod/auto"
mkdir -p "$state"
# mksh marks higher-numbered descriptors close-on-exec. Keep the flock on
# stdin so a process killed during package installation cannot strand a lock.
touch "$state/.mountlock"
exec < "$state/.mountlock"
flock 0
stage=
cleanup() {
    if [ -n "$stage" ]; then rm -rf "$stage"; fi
}
trap cleanup EXIT

valid_pkg() {
    case "$1" in ''|.*|*[!a-zA-Z0-9._]*) return 1 ;; esac
}
active() { [ -d "$1" ] && [ -d "$2" ] && [ "$1" -ef "$2" ]; }
attach() {
    dest=$1
    dir=${dest%/lib/arm}
    leaf=${dir##*/}
    case "$leaf" in *==deleted==|*[!a-zA-Z0-9._=-]*) return 0 ;; esac
    pkg=${leaf%%-*}
    valid_pkg "$pkg" || return 0
    # During updates the old and new installation directories can coexist.
    overlay="$state/$leaf"
    active "$overlay" "$dest" && return 0
    [ ! -e "$mod/disable" ] && [ ! -e "$mod/remove" ] && [ ! -e "$mod/manual-only" ] || return 0
    [ -d "$dest" ] && [ "$(readlink -f "$dest")" = "$dest" ] || return 0
    [ ! -d "$dir/lib/arm64" ] && [ ! -L "$dir/base.apk" ] && [ -f "$dir/base.apk" ] || return 0
    # Only ordinary single-APK installations belonging to Android user 0.
    # Skip split packages, system apps, and mounts owned by anyone else.
    set -- "$dir"/*.apk
    [ "$#" = 1 ] && [ "$1" = "$dir/base.apk" ] || return 0
    # Binder cannot pass the module's private service.log to system_server.
    pm list packages -f -3 --user 0 "$pkg" </dev/null 2>/dev/null |
        grep -Fxq "package:$dir/base.apk=$pkg" || return 0
    if awk -v p="$dest" '$5 == p {found=1} END {exit !found}' /proc/self/mountinfo; then return 0; fi

    stage=$(mktemp -d "$state/.stage.XXXXXX")
    # Only list metadata, never unpack file paths or execute app code as root.
    # This also handles extractNativeLibs=false, where lib/arm may be empty.
    if ! /system/bin/unzip -l "$dir/base.apk" > "$stage/list"; then
        rm -rf "$stage"; stage=; return 0
    fi
    awk 'NF == 4 && $4 ~ /^lib\/arm64-v8a\/.*\.so$/ {has64=1}
         NF == 4 && $4 ~ /^lib\/armeabi(-v7a)?\/lib[A-Za-z0-9_.+-]+\.so$/ {
            split($4, a, "/")
            if (a[2] == "armeabi-v7a") v7=1
            names[a[3]]=1
            if (a[2] == "armeabi-v7a") preferred[a[3]]=1
         }
         END {if (!has64) for (n in names) if (!v7 || preferred[n]) print n}' "$stage/list" > "$stage/names"
    if [ ! -s "$stage/names" ]; then rm -rf "$stage"; stage=; return 0; fi
    cp "$mod/libwalzer32.so" "$stage/libwalzer32.so"
    while IFS= read -r name; do
        case "$name" in libwalzer32.so) continue ;; *[!a-zA-Z0-9._+-]*) return 1 ;; esac
        ln "$stage/libwalzer32.so" "$stage/$name"
    done < "$stage/names"
    rm "$stage/list" "$stage/names"
    chmod 0555 "$stage/libwalzer32.so" "$stage"
    /system/bin/chcon -R u:object_r:apk_data_file:s0 "$stage"
    [ ! -e "$overlay" ] || return 1
    echo "$dest" > "$overlay.path"
    mv "$stage" "$overlay"
    stage=
    if /system/bin/mount -o bind "$overlay" "$dest" && active "$overlay" "$dest"; then
        echo "$pkg attached"
    else
        rm -rf "$overlay" "$overlay.path"
        echo "$pkg attach failed" >&2
        return 1
    fi
}

op=${1:-status}
case "$op" in scan|status|detach-all) ;; *) exit 1 ;; esac
for record in "$state"/*.path; do
    [ -f "$record" ] || continue
    overlay=${record%.path}
    leaf=${overlay##*/}
    pkg=${leaf%%-*}
    valid_pkg "$pkg" || continue
    read -r dest < "$record" || continue
    case "$dest" in /data/app/*/"$pkg"-*/lib/arm|/data/app/"$pkg"-*/lib/arm) ;; *) continue ;; esac
    original=$dest
    # installd may rename an old code directory before removing its contents.
    # Locate our bind by inode, even if its old target no longer exists.
    if [ -d "$overlay" ] && ! active "$overlay" "$dest"; then
        for candidate in $(awk '$5 ~ /^\/data\/app\/.*\/lib\/arm$/ {print $5}' /proc/self/mountinfo); do
            if active "$overlay" "$candidate"; then dest=$candidate; break; fi
        done
    fi
    if active "$overlay" "$dest"; then
        if [ "$op" = status ]; then echo "$pkg attached"; continue; fi
        if [ "$op" = scan ] && [ -f "${dest%/lib/arm}/base.apk" ] && [ "$original" = "$dest" ]; then continue; fi
        /system/bin/umount "$dest" || continue
    fi
    if [ "$op" != status ]; then rm -rf "$overlay"; rm -f "$record"; fi
done
[ "$op" = scan ] || exit 0
if [ "${WALZER_SERVICE:-}" != 1 ]; then
    [ "$(getprop ro.zygote)" = zygote64 ] && [ "$(getconf PAGE_SIZE)" = 4096 ] || exit 0
    [ "$(getprop ro.dalvik.vm.isa.arm)" = arm64 ] && [ -z "$(getprop ro.product.cpu.abilist32)" ] || exit 0
fi
for path in /data/app/*/*/lib/arm /data/app/*/lib/arm; do
    [ -d "$path" ] || continue
    attach "$path"
done
