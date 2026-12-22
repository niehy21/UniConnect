#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// This local socket is created for one authorization only. All requests are
// fixed-size values. There is no interface for commands, filenames or hosts.
namespace uc {
enum Request : uint32_t { Open = 1, Route, Mtu, Close };
struct Message { uint64_t id; Request op; uint32_t ip, value, reserved; };
struct Reply { uint64_t id; int32_t error; uint32_t reserved; };
constexpr unsigned capacity = 32;
inline bool configure(int fd) {
    int one=1;
    timeval timeout{10,0};
    return setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))==0 &&
           setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0;
}
inline bool address(sockaddr_un& addr,const char* path) {
    if (!path || std::strlen(path)>=sizeof(addr.sun_path)) return false;
    addr.sun_family=AF_UNIX;
    addr.sun_len=sizeof(addr);
    std::strcpy(addr.sun_path,path);
    return true;
}
inline bool sendReply(int sock,Reply& reply,int fd) {
    msghdr msg{};
    iovec data{&reply,sizeof(reply)};
    msg.msg_iov=&data;
    msg.msg_iovlen=1;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))]{};
    if (fd>=0) {
        msg.msg_control=control;
        msg.msg_controllen=sizeof(control);
        auto c=CMSG_FIRSTHDR(&msg);
        c->cmsg_level=SOL_SOCKET;
        c->cmsg_type=SCM_RIGHTS;
        c->cmsg_len=CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    }
    ssize_t n;
    do { n=sendmsg(sock,&msg,0); } while(n<0 && errno==EINTR);
    return n==ssize_t(sizeof(reply));
}
inline bool receiveReply(int sock,Reply& reply,int& fd) {
    msghdr msg{};
    iovec data{&reply,sizeof(reply)};
    msg.msg_iov=&data;
    msg.msg_iovlen=1;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))]{};
    msg.msg_control=control;
    msg.msg_controllen=sizeof(control);
    ssize_t n;
    do { n=recvmsg(sock,&msg,MSG_WAITALL); } while(n<0 && errno==EINTR);
    fd=-1;
    auto c=CMSG_FIRSTHDR(&msg);
    if (c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS && c->cmsg_len==CMSG_LEN(sizeof(int)))
        std::memcpy(&fd,CMSG_DATA(c),sizeof(fd));
    if (n==ssize_t(sizeof(reply)) && !(msg.msg_flags&(MSG_CTRUNC|MSG_TRUNC))) return true;
    if (fd>=0) close(fd);
    fd=-1;
    return false;
}
int request(Request op,uint64_t& id,uint32_t ip,uint32_t value,int& fd);
} // namespace uc
