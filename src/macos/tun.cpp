#include "service.hpp"
#include "platform.hpp"
#include "../tun.h"
#include <cstdio>

namespace {
struct Tunnel {
    uint64_t id{};
    HANDLE stop=CreateEventW(nullptr,true,false,nullptr);
    int fd=-1;
    ~Tunnel() {
        if (fd>=0) close(fd);
        fd=-1;
        if (id) request(uc::Close,0,0);
        CloseHandle(stop);
    }
    int request(uc::Request action,uint32_t ip,unsigned value) {
        int rc=uc::request(action,id,ip,value,fd);
        if (rc || action!=uc::Open) return rc;
        if (fd<0) return EIO;
        if (fcntl(fd,F_SETFD,FD_CLOEXEC)<0 || fcntl(fd,F_SETFL,O_NONBLOCK)<0) return errno;
        return 0;
    }
};
void error(char* text,int cap,const char* action,int rc) {
    if (text && cap>0) std::snprintf(text,size_t(cap),"%s失败（macOS %d，%s）",action,rc,std::strerror(rc));
}
}

extern "C" void* tun_open(unsigned ip,unsigned mtu,char* text,int cap) {
    auto t=new(std::nothrow) Tunnel;
    if (!t || !t->stop) { delete t; error(text,cap,"初始化虚拟网卡",ENOMEM); return nullptr; }
    int rc=t->request(uc::Open,ip,mtu);
    if (rc) { delete t; error(text,cap,"创建 utun 网卡",rc); return nullptr; }
    return t;
}
extern "C" unsigned tun_set_mtu(void* handle,unsigned mtu) {
    return static_cast<Tunnel*>(handle)->request(uc::Mtu,0,mtu);
}
extern "C" int tun_route(void* handle,unsigned ip,int bits,char* text,int cap) {
    int rc=static_cast<Tunnel*>(handle)->request(uc::Route,ip,unsigned(bits));
    if (rc) error(text,cap,"添加 VPN 路由",rc);
    return rc==0;
}
extern "C" int tun_read(void* handle,unsigned char* buffer,int cap) {
    auto& t=*static_cast<Tunnel*>(handle);
    pollfd fds[]={{eventFd(t.stop),POLLIN,0},{t.fd,POLLIN,0}};
    for (;;) {
        int r=poll(fds,2,-1);
        if (r<0 && errno==EINTR) continue;
        if (r<0) return -errno;
        if (fds[0].revents) return 0;
        if (!(fds[1].revents&POLLIN)) return -EIO;
        uint32_t family=0;
        iovec parts[]={{&family,sizeof(family)},{buffer,size_t(cap)}};
        msghdr msg{};
        msg.msg_iov=parts;
        msg.msg_iovlen=2;
        ssize_t n=recvmsg(t.fd,&msg,0);
        if (n<0 && (errno==EINTR || errno==EAGAIN)) continue;
        if (n<=0) return n<0?-errno:-EIO;
        if (ntohl(family)!=AF_INET || n<=4 || (msg.msg_flags&MSG_TRUNC)) continue;
        return int(n)-4;
    }
}
extern "C" int tun_write(void* handle,const unsigned char* packet,int n) {
    uint32_t family=htonl(AF_INET);
    iovec parts[]={{&family,sizeof(family)},{const_cast<unsigned char*>(packet),size_t(n)}};
    msghdr msg{};
    msg.msg_iov=parts;
    msg.msg_iovlen=2;
    ssize_t sent;
    do { sent=sendmsg(static_cast<Tunnel*>(handle)->fd,&msg,0); } while (sent<0 && errno==EINTR);
    if (sent<0) return errno==EAGAIN?-ENOBUFS:-errno;
    return sent==n+4?n:-EIO;
}
extern "C" void tun_cancel(void* handle) { if (handle) SetEvent(static_cast<Tunnel*>(handle)->stop); }
extern "C" void tun_close(void* handle) { delete static_cast<Tunnel*>(handle); }
