/* Advance just one clock in a private Linux host after its seat binds. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int clock_gettime(clockid_t clock, struct timespec *now) {
    int result = syscall(SYS_clock_gettime, clock, now);
    clockid_t selected = getenv("LEASE_CLOCK_TIMER") ? CLOCK_MONOTONIC : CLOCK_REALTIME;
    if (!result && clock == selected) {
        int saved = errno;
        const char *marker = getenv("LEASE_CLOCK_MARKER");
        if (marker && access(marker, F_OK) == 0)
            now->tv_sec += 9 * 60 * 60;
        errno = saved;
    }
    return result;
}
