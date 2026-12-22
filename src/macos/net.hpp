#pragma once

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace ec::posix {
// Set up each newly created or accepted socket before the first operation.
// A closed peer must never turn a failed write into a process-wide SIGPIPE.
inline bool prepare(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return false;
#ifdef SO_NOSIGPIPE
    const int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))) return false;
#endif
    return true;
}
#ifdef MSG_NOSIGNAL
constexpr int sendFlags = MSG_NOSIGNAL;
#else
constexpr int sendFlags = 0;
#endif
inline bool blocked() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}
inline bool connecting() {
    return errno == EINPROGRESS || errno == EINTR;
}
// Check SO_ERROR only after poll reports completion. A socket still
// connecting can have a zero SO_ERROR.
inline bool connected(int fd) {
    int error = 0;
    socklen_t n = sizeof(error);
    return !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) && !error;
}
} // namespace ec::posix
