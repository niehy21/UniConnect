#pragma once
// POSIX primitives used by the shared C++ session, proxy and protocol code.
// A single poll() can wait for cancellation, a packet or a socket.
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <new>

using DWORD = uint32_t;
using LONG = int32_t;
using LONG64 = long long;
using ULONGLONG = unsigned long long;
using SOCKET = int;
using IN_ADDR = in_addr;
using SRWLOCK = pthread_rwlock_t;
#define SRWLOCK_INIT PTHREAD_RWLOCK_INITIALIZER
#define WINAPI
#ifndef ARRAYSIZE
#define ARRAYSIZE(a) (sizeof(a)/sizeof((a)[0]))
#endif
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
constexpr int INVALID_SOCKET = -1;
constexpr DWORD WAIT_OBJECT_0 = 0, WAIT_TIMEOUT = 258, WAIT_FAILED = UINT32_MAX, INFINITE = UINT32_MAX;
constexpr int ERROR_BUFFER_OVERFLOW = ENOBUFS;
inline void AcquireSRWLockShared(SRWLOCK* p) { pthread_rwlock_rdlock(p); }
inline void ReleaseSRWLockShared(SRWLOCK* p) { pthread_rwlock_unlock(p); }
inline void AcquireSRWLockExclusive(SRWLOCK* p) { pthread_rwlock_wrlock(p); }
inline void ReleaseSRWLockExclusive(SRWLOCK* p) { pthread_rwlock_unlock(p); }
inline LONG InterlockedExchange(volatile LONG* p,LONG v) { return __atomic_exchange_n(p,v,__ATOMIC_SEQ_CST); }
inline LONG InterlockedIncrement(volatile LONG* p) { return __atomic_add_fetch(p,1,__ATOMIC_SEQ_CST); }
inline LONG64 InterlockedIncrement64(volatile LONG64* p) { return __atomic_add_fetch(p,1,__ATOMIC_SEQ_CST); }
inline LONG InterlockedCompareExchange(volatile LONG* p,LONG v,LONG expected) {
    __atomic_compare_exchange_n(p,&expected,v,false,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);
    return expected;
}
inline LONG64 InterlockedCompareExchange64(volatile LONG64* p,LONG64 v,LONG64 expected) {
    __atomic_compare_exchange_n(p,&expected,v,false,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST);
    return expected;
}
inline void SecureZeroMemory(void* p,size_t n) {
    auto bytes = static_cast<volatile unsigned char*>(p);
    while (n--) *bytes++ = 0;
}
inline ULONGLONG GetTickCount64() {
    timespec t{};
    clock_gettime(CLOCK_MONOTONIC,&t);
    return ULONGLONG(t.tv_sec)*1000 + t.tv_nsec/1000000;
}
inline int closesocket(int fd) { return close(fd); }
inline auto InetNtopA(int f,const void* addr,char* text,size_t n) { return inet_ntop(f,addr,text,socklen_t(n)); }

struct Waitable {
    int fd[2]{-1,-1};
    short interest = POLLIN;
    bool manual = true, signaled = false, join = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_t thread{};
    DWORD (*run)(void*){};
    void* context{};
    ~Waitable() {
        if (join) pthread_join(thread,nullptr);
        // Socket handles are borrowed. Only the signal pipe is ours.
        if (fd[1] >= 0) { close(fd[1]); close(fd[0]); }
        pthread_mutex_destroy(&lock);
    }
};
using HANDLE = Waitable*;
inline int eventFd(HANDLE h) { return h ? h->fd[0] : -1; }
inline void CloseHandle(HANDLE h) { delete h; }
inline HANDLE socketEvent(int fd) {
    auto h = new(std::nothrow) Waitable;
    if (h) h->fd[0] = fd;
    return h;
}
inline void socketInterest(HANDLE h,bool read,bool write) {
    h->interest = (read ? POLLIN : 0) | (write ? POLLOUT : 0);
}
inline bool SetEvent(HANDLE h) {
    if (!h) return false;
    pthread_mutex_lock(&h->lock);
    if (!h->signaled) {
        ssize_t n;
        do { n = write(h->fd[1],"1",1); } while (n < 0 && errno == EINTR);
        h->signaled = n == 1;
    }
    bool ok = h->signaled;
    pthread_mutex_unlock(&h->lock);
    return ok;
}
inline bool takeSignal(HANDLE h,bool reset) {
    pthread_mutex_lock(&h->lock);
    bool ok = h->signaled;
    if (ok && (reset || !h->manual)) {
        char c;
        ssize_t n;
        do { n = read(h->fd[0],&c,1); } while (n < 0 && errno == EINTR);
        h->signaled = false;
    }
    pthread_mutex_unlock(&h->lock);
    return ok;
}
inline void ResetEvent(HANDLE h) { if (h) takeSignal(h,true); }
inline HANDLE CreateEventW(void*,bool manual,bool initial,const void*) {
    auto h = new(std::nothrow) Waitable;
    if (!h || pipe(h->fd)) { delete h; return nullptr; }
    for (int fd : h->fd) {
        if (fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK)) {
            delete h; return nullptr;
        }
    }
    h->manual = manual;
    if (initial && !SetEvent(h)) { delete h; return nullptr; }
    return h;
}
inline HANDLE CreateThread(void*,size_t,DWORD (*run)(void*),void* ctx,DWORD,void*) {
    HANDLE h = CreateEventW(nullptr,true,false,nullptr);
    if (!h) return nullptr;
    h->run = run;
    h->context = ctx;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    // Packet buffers and protocol readers can coexist on a worker's stack.
    pthread_attr_setstacksize(&attr,2*1024*1024);
    int rc = pthread_create(&h->thread,&attr,[](void* arg)->void* {
        auto self = static_cast<HANDLE>(arg);
        self->run(self->context);
        SetEvent(self);
        return nullptr;
    },h);
    pthread_attr_destroy(&attr);
    if (rc) { delete h; return nullptr; }
    h->join = true;
    return h;
}
// All production call sites wait for any one signal. A manual reset signal
// remains readable for all waiters until the owner explicitly clears it.
inline DWORD WaitForMultipleObjects(DWORD count,const HANDLE* handles,bool all,DWORD ms) {
    pollfd fds[16];
    if (!count || count > ARRAYSIZE(fds) || all) return WAIT_FAILED;
    auto end = GetTickCount64()+ms;
    for (DWORD i=0;i<count;++i) {
        if (!handles[i] || eventFd(handles[i]) < 0) return WAIT_FAILED;
        fds[i] = {eventFd(handles[i]),handles[i]->interest,0};
    }
    for (;;) {
        auto now = GetTickCount64();
        int timeout = ms==INFINITE ? -1 : now>=end ? 0 : end-now>INT_MAX ? INT_MAX : int(end-now);
        int n = poll(fds,count,timeout);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return WAIT_FAILED;
        if (!n) return WAIT_TIMEOUT;
        for (DWORD i=0;i<count;++i) {
            if (!fds[i].revents) continue;
            HANDLE h = handles[i];
            if (h->fd[1] < 0 || takeSignal(h,false)) return WAIT_OBJECT_0+i;
        }
        if (!ms) return WAIT_TIMEOUT;
    }
}
inline DWORD WaitForSingleObject(HANDLE h,DWORD ms) { return WaitForMultipleObjects(1,&h,false,ms); }
