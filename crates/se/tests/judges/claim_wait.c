/* Pause the bridge between its claim handshake and the Owner connection.
 * Both connections receive their actual OS result. Only the fixture opts in. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int connect(int fd, const struct sockaddr *address, socklen_t size) {
    static _Thread_local unsigned int attempts;
    int saved = errno;
    const char *pause = getenv("CLAIM_PAUSE");
    const char *waiting = getenv("CLAIM_WAITING");
    if (pause && waiting && address && address->sa_family == AF_UNIX &&
        access(pause, F_OK) == 0 && ++attempts == 2) {
        int marker = open(waiting, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (marker >= 0) {
            close(marker);
            for (int i = 0; i < 2000 && access(pause, F_OK) == 0; ++i)
                usleep(10000);
        }
    }
    errno = saved;
    return syscall(SYS_connect, fd, address, size);
}
