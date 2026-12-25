/* ARM32 / Thumb-2 Bionic LP32 ABI regression fixture (NDK 21.4.7075529+).
 * Compile checks:
 *   armv7a-linux-androideabi21-clang -c abi_layout_check.c -o /dev/null
 *   armv7a-linux-androideabi21-clang -mthumb -c abi_layout_check.c -o /dev/null
 */

#include <stddef.h>
#include <stdlib.h>
#include <pwd.h>
#include <sys/epoll.h>

#if defined(__arm__) && !defined(__LP64__)
_Static_assert(sizeof(div_t) == 8, "ARM32 div_t must be 8 bytes (AAPCS32 sret)");
_Static_assert(offsetof(div_t, quot) == 0, "div_t.quot offset");
_Static_assert(offsetof(div_t, rem) == 4, "div_t.rem offset");

_Static_assert(sizeof(struct epoll_event) == 16, "ARM32 Bionic epoll_event must be 16 bytes");
_Static_assert(offsetof(struct epoll_event, events) == 0, "epoll_event.events offset");
_Static_assert(offsetof(struct epoll_event, data) == 8, "epoll_event.data offset");

_Static_assert(sizeof(struct passwd) == 24, "ARM32 Bionic LP32 passwd must be 24 bytes");
_Static_assert(offsetof(struct passwd, pw_name) == 0, "passwd.pw_name offset");
_Static_assert(offsetof(struct passwd, pw_passwd) == 4, "passwd.pw_passwd offset");
_Static_assert(offsetof(struct passwd, pw_uid) == 8, "passwd.pw_uid offset");
_Static_assert(offsetof(struct passwd, pw_gid) == 12, "passwd.pw_gid offset");
_Static_assert(offsetof(struct passwd, pw_dir) == 16, "passwd.pw_dir offset");
_Static_assert(offsetof(struct passwd, pw_shell) == 20, "passwd.pw_shell offset");
#endif

div_t walzer32_test_div_sret(int numer, int denom) {
    return div(numer, denom);
}
