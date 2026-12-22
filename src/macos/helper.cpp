// One temporary, authorized worker for the lifetime of the active TUN sessions.
// This service never reads a password, parses server data or runs a command.
#include "service.hpp"
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sockio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <new>

namespace {
struct Fd {
    int value = -1;
    ~Fd() { reset(); }
    void reset() { if (value>=0) close(value); value=-1; }
};
sockaddr_in address(uint32_t ip) {
    sockaddr_in out{};
    out.sin_len=sizeof(out);
    out.sin_family=AF_INET;
    out.sin_addr.s_addr=htonl(ip);
    return out;
}
bool unicast(uint32_t ip) {
    return (ip>>24)>0 && (ip>>24)!=127 && (ip>>24)<224 && (ip>>16)!=0xa9fe;
}
struct Adapter {
    uint64_t id{};
    Fd tunnel, config;
    char name[IFNAMSIZ]{};
    unsigned index{}, routes{};
    uint64_t addresses{};
    int setMtu(unsigned mtu) {
        if (mtu<576 || mtu>1380 || !index) return EINVAL;
        ifreq req{};
        std::memcpy(req.ifr_name,name,sizeof(name));
        req.ifr_mtu=int(mtu);
        return ioctl(config.value,SIOCSIFMTU,&req)<0 ? errno : 0;
    }
    int openTun(uint32_t ip,unsigned mtu) {
        if (!unicast(ip) || tunnel.value>=0) return EINVAL;
        // Darwin's SYSPROTO_CONTROL, AF_SYS_CONTROL and UTUN_OPT_IFNAME
        // are not present in all public SDK header sets.
        constexpr int controlProtocol=2, systemControl=2, getName=2;
        tunnel.value=socket(PF_SYSTEM,SOCK_DGRAM,controlProtocol);
        if (tunnel.value<0) return errno;
        ctl_info info{};
        std::strcpy(info.ctl_name,"com.apple.net.utun_control");
        if (ioctl(tunnel.value,CTLIOCGINFO,&info)<0) return errno;
        sockaddr_ctl ctl{};
        ctl.sc_len=sizeof(ctl);
        ctl.sc_family=AF_SYSTEM;
        ctl.ss_sysaddr=systemControl;
        ctl.sc_id=info.ctl_id;
        if (connect(tunnel.value,reinterpret_cast<sockaddr*>(&ctl),sizeof(ctl))<0) return errno;
        socklen_t n=sizeof(name);
        if (getsockopt(tunnel.value,controlProtocol,getName,name,&n)<0) return errno;
        if (n>sizeof(name) || !std::memchr(name,0,sizeof(name)) || std::strncmp(name,"utun",4))
            return ENODEV;
        index=if_nametoindex(name);
        if (!index || index>UINT16_MAX) return ENODEV;
        config.value=socket(AF_INET,SOCK_DGRAM,0);
        if (config.value<0) return errno;
        if (int rc=setMtu(mtu)) return rc;
        ifaliasreq req{};
        std::memcpy(req.ifra_name,name,sizeof(name));
        sockaddr_in local=address(ip), mask=address(UINT32_MAX);
        std::memcpy(&req.ifra_addr,&local,sizeof(local));
        std::memcpy(&req.ifra_broadaddr,&local,sizeof(local));
        std::memcpy(&req.ifra_mask,&mask,sizeof(mask));
        if (ioctl(config.value,SIOCAIFADDR,&req)<0) return errno;
        ifreq flags{};
        std::memcpy(flags.ifr_name,name,sizeof(name));
        if (ioctl(config.value,SIOCGIFFLAGS,&flags)<0) return errno;
        flags.ifr_flags |= IFF_UP;
        return ioctl(config.value,SIOCSIFFLAGS,&flags)<0 ? errno : 0;
    }

    int route(uint32_t ip,unsigned bits) {
        if (!index || !unicast(ip) || bits<6 || bits>32 || routes>=4096) return EINVAL;
        uint32_t mask=UINT32_MAX<<(32-bits);
        uint64_t size=1ull<<(32-bits);
        if ((ip&~mask) || addresses+size>(1ull<<26) || !unicast(ip|~mask)) return EINVAL;
        // An interface route disappears in the kernel with this utun. Never
        // replace or delete an existing route owned by another interface.
        struct Message {
            rt_msghdr hdr;
            sockaddr_in dst;
            sockaddr_dl link;
            sockaddr_in mask;
        } msg{};
        msg.hdr.rtm_msglen=sizeof(msg);
        msg.hdr.rtm_version=RTM_VERSION;
        msg.hdr.rtm_type=RTM_ADD;
        msg.hdr.rtm_index=static_cast<unsigned short>(index);
        msg.hdr.rtm_flags=RTF_UP|RTF_STATIC;
        msg.hdr.rtm_addrs=RTA_DST|RTA_GATEWAY|RTA_NETMASK;
        if (bits==32) msg.hdr.rtm_flags|=RTF_HOST;
        msg.hdr.rtm_seq=int(routes)+1;
        msg.dst=address(ip);
        msg.link.sdl_len=sizeof(msg.link);
        msg.link.sdl_family=AF_LINK;
        msg.link.sdl_index=static_cast<unsigned short>(index);
        msg.mask=address(mask);
        Fd fd;
        fd.value=socket(PF_ROUTE,SOCK_RAW,0);
        if (fd.value<0) return errno;
        ssize_t bytes=write(fd.value,&msg,sizeof(msg));
        if (bytes!=ssize_t(sizeof(msg))) return bytes<0 ? errno : EIO;
        ++routes;
        addresses+=size;
        return 0;
    }

};
static int serve(int sock) {
    Adapter* adapters[uc::capacity]{};
    for (;;) {
        uc::Message m{};
        ssize_t n;
        do { n=recv(sock,&m,sizeof(m),MSG_WAITALL); } while(n<0 && errno==EINTR);
        if (n!=ssize_t(sizeof(m)) || m.reserved) break;
        int pass=-1;
        uc::Reply reply{m.id,EINVAL,0};
        if (m.op==uc::Open && !m.id) {
            reply.error=EMFILE;
            for (auto& a:adapters) if (!a) {
                a=new(std::nothrow) Adapter;
                if (!a) { reply.error=ENOMEM; break; }
                reply.error=a->openTun(m.ip,m.value);
                if (reply.error) { delete a; a=nullptr; break; }
                do { arc4random_buf(&a->id,sizeof(a->id)); } while (!a->id);
                reply.id=a->id;
                pass=a->tunnel.value;
                break;
            }
        } else if (m.id) {
            for (auto& a:adapters) if (a && a->id==m.id) {
                switch (m.op) {
                case uc::Mtu: reply.error=a->setMtu(m.value); break;
                case uc::Route: reply.error=a->route(m.ip,m.value); break;
                case uc::Close: delete a; a=nullptr; reply.error=0; break;
                default: break;
                }
                break;
            }
        }
        if (!uc::sendReply(sock,reply,pass)) break;
    }
    for (auto* a:adapters) delete a;
    return 0;
}
} // namespace

int main(int argc,char** argv) {
    if (geteuid()!=0 || argc!=4) return 1;
    sockaddr_un addr{};
    if (!uc::address(addr,argv[1]) || std::strncmp(argv[1],"/private/tmp/UniConnect.",24)!=0) return 1;
    Fd pipe;
    pipe.value=socket(AF_UNIX,SOCK_STREAM,0);
    if (pipe.value<0 || !uc::configure(pipe.value) ||
        connect(pipe.value,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))) return 1;
    // Reject a replaced listener, including one running under the same login.
    uid_t uid=0;
    gid_t group=0;
    pid_t pid=0;
    socklen_t size=sizeof(pid);
    if (getpeereid(pipe.value,&uid,&group) || uid!=std::strtoul(argv[2],nullptr,10) ||
        getsockopt(pipe.value,SOL_LOCAL,LOCAL_PEERPID,&pid,&size) || pid<=1 ||
        pid!=std::strtol(argv[3],nullptr,10)) return 1;
    uc::Reply ready{};
    if (!uc::sendReply(pipe.value,ready,-1)) return 1;
    return serve(pipe.value);
}
