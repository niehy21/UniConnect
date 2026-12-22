// Legacy HTTPS authentication and single-channel TLS transport.
// Interoperability reference: NixaVulpi/UniSpoke, docs/protocol.md (MIT).
#include "univpn.hpp"
#include <algorithm>
#include <cstring>
#include <string_view>

namespace ec {
namespace cswm {
constexpr unsigned char magic[] = {0xfe,0xfc,0xef,0xbe,0xc1,0x92,0xa4,0xd6};
constexpr unsigned ipData=2, reqVip=3, acl=6, ping=7, kicked=8;
constexpr size_t headerSize=16;

static unsigned word(const unsigned char* p) { return p[0]*256u+p[1]; }
static void header(unsigned char* p,uint32_t id,unsigned command,size_t length) {
    std::memcpy(p,magic,sizeof(magic));
    auto net=htonl(id);
    std::memcpy(p+8,&net,4);
    p[12]=static_cast<unsigned char>(command>>8);
    p[13]=static_cast<unsigned char>(command);
    p[14]=static_cast<unsigned char>(length>>8);
    p[15]=static_cast<unsigned char>(length);
}

// The URL lives only in the wipe-on-destruction frame, never a browser,
// system HTTP cache, or log. Bound the inputs before percent encoding.
bool buildLogin(nem::Frame& request,const std::string& authority,
                const std::string& account,const std::string& password) {
    request.reset();
    if (authority.empty() || authority.size()>1024 || account.empty() || password.empty() ||
        account.size()>1024 || password.size()>4096) return false;
    for (unsigned char c : authority)
        if (c<=32 || c==127 || c=='/' || c=='\\' || c=='?' || c=='#' || c=='@') return false;
    unsigned char device[14];
    if (!nem::clientID(account,authority,device)) return false;
    auto out=request.bytes.data();
    auto append=[&](std::string_view s) {
        std::memcpy(out,s.data(),s.size());
        out+=s.size();
    };
    auto encode=[&](const std::string& value) {
        constexpr char hex[]="0123456789ABCDEF";
        for (unsigned char c : value) {
            if (!c) return false;
            if ((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') ||
                c=='-' || c=='.' || c=='_' || c=='~') *out++=c;
            else {
                *out++='%'; *out++=hex[c>>4]; *out++=hex[c&15];
            }
        }
        return true;
    };
    append("GET /netextension/netextensionlogin.html?SelectLanguage=0&UserName=");
    if (!encode(account)) return false;
    append("&Password=");
    if (!encode(password)) return false;
    append("&MacAddress=");
    for (auto c : device) if (c!='-') *out++=c;
    append("&SVN_Seco_AaA=1 HTTP/1.1\r\n"
           "Accept: image/gif, */*\r\nAccept-Language: zh-cn\r\n"
           "Accept-Encoding: gzip, deflate\r\n"
           "User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)\r\n"
           "OS=Windows64\r\nHost: ");
    append(authority);
    append("\r\n\r\n");
    request.expected=request.used=size_t(out-request.bytes.data());
    return true;
}

// REQVIP carries the route table. Do not treat unknown modes (e.g. a
// potential exclusion list) as positive routes. Publish atomically.
bool readConfig(const unsigned char* p,size_t n,uint32_t& local,
                std::vector<Prefix>& routes,std::string& error) {
    auto fail=[&](const char* msg) { error=msg; return false; };
    if (n<188) return fail("旧版 UniVPN 网络配置过短");
    const auto vip=ipNumber(p), type=ipNumber(p+20), count=ipNumber(p+184);
    if (!p[0] || p[0]==127 || p[0]>=224 || vip>>16==0xa9fe)
        return fail("旧版 UniVPN 未分配可用的虚拟 IPv4 地址");
    if (count>1024 || count>(n-188)/12)
        return fail("旧版 UniVPN 网关返回的路由表不完整或超出限制");
    if (count && type!=1) return fail("旧版 UniVPN 网关的路由类型暂不支持");
    std::vector<Prefix> parsed;
    parsed.reserve(count);
    for (uint32_t i=0;i<count;++i) {
        auto entry=p+188+12*i;
        uint32_t ip=ipNumber(entry), mask=ipNumber(entry+4);
        if (!mask || (~mask & (~mask+1)) || (ip & ~mask) || ip>>24>=224 || !ip)
            return fail("旧版 UniVPN 网关返回了无效的 IPv4 网段或默认路由");
        if (ipNumber(entry+8)!=0)
            return fail("旧版 UniVPN 网关下发了无法按网段应用的端口策略");
        int bits=0;
        while (mask) { ++bits; mask<<=1; }
        parsed.push_back({ip,bits});
    }
    local=vip;
    routes.swap(parsed);
    return true;
}

struct Frame {
    std::vector<unsigned char> bytes=std::vector<unsigned char>(headerSize+65535);
    size_t used{}, expected=headerSize;
    ~Frame() { SecureZeroMemory(bytes.data(),bytes.size()); }
    unsigned command() const { return word(bytes.data()+12); }
    size_t size() const { return expected-headerSize; }
    const unsigned char* payload() const { return bytes.data()+headerSize; }
    void reset() { used=0; expected=headerSize; }
    bool complete() const { return used==expected; }
    bool advance(size_t n,uint32_t session) {
        if (n>expected-used) return false;
        used+=n;
        if (used!=headerSize) return true;
        const auto p=bytes.data();
        if (std::memcmp(p,magic,sizeof(magic))) return false;
        uint32_t id=ipNumber(p+8);
        if (id!=session && id!=0 && id!=0x00ffffffu) return false;
        size_t len=word(p+14);
        // Legacy ACL replies encode the length low byte first. A short
        // 12-byte reply (0c 00) must not make us wait for 3072 bytes.
        if (command()==acl) {
            size_t le=p[15]*256u+p[14];
            if (le<=4096) len=le;
            else if (len>4096) return false;
        }
        expected=headerSize+len;
        return true;
    }
};

// Some legacy gateways require inner packets longer than 40 bytes. A
// header-only TCP ACK can carry four standard NOP options without changing
// the stream, ports, addresses or sequence numbers. Do this after policy
// validation, only in the outbound copy on the legacy data channel.
void prepareAck(PacketQueue::Packet& packet) {
    auto p=packet.data;
    if (packet.size!=40 || p[0]!=0x45 || p[9]!=IPPROTO_TCP || word(p+2)!=40 ||
        (word(p+6)&0xbfff) || p[32]!=0x50 || p[33]!=0x10) return;
    auto update=[](unsigned char* field,unsigned delta) {
        unsigned sum=(0xffffu-word(field))+delta;
        while (sum>>16) sum=(sum&65535)+(sum>>16);
        field[0]=static_cast<unsigned char>((~sum)>>8);
        field[1]=static_cast<unsigned char>(~sum);
    };
    packet.size=p[3]=44;
    p[32]=0x60;
    std::memset(p+40,1,4);
    update(p+10,4); // IPv4 total length
    update(p+36,4+0x1000+0x0101+0x0101); // TCP length, data offset and options
}
} // namespace cswm

bool UniVPN::connectLegacy(Gateway& gateway,const std::string& account,const std::string& password,
                           uint32_t& local,std::string& error) {
    auto fail=[&](const std::string& why) { error=why; return false; };
    // Use the pinned peer and leaf from site selection on both new TLS
    // connections. Never follow redirects or retry a rejected password.
    {
        Stream login;
        if (!login.open(gateway,Profile::Web,error)) return false;
        const auto& peer=gateway.peer;
        const auto& host=gateway.host;
        unsigned port=ntohs(peer.ss_family==AF_INET ? reinterpret_cast<const sockaddr_in&>(peer).sin_port :
                             reinterpret_cast<const sockaddr_in6&>(peer).sin6_port);
        const auto authority=(host.find(':')==host.npos ? host : "["+host+"]")+":"+std::to_string(port);
        nem::Frame buffer;
        if (!port || !cswm::buildLogin(buffer,authority,account,password))
            return fail("无法构造旧版 UniVPN 认证请求，请核对网关和登录信息");
        auto p=buffer.bytes.data();
        auto end=GetTickCount64()+15000;
        if (!login.write(p,int(buffer.used),end)) return fail("旧版 UniVPN 登录请求发送失败");
        SecureZeroMemory(p,buffer.used);
        if (!login.readAll(p,8,end))
            return fail("旧版 UniVPN 登录时连接中断或超时");
        if (ipNumber(p)!=0xf0f0f0f0u)
            return fail("网关未返回旧版 UniVPN 认证结果");
        int32_t result=int32_t(ipNumber(p+4));
        if (result<0)
            return fail("旧版 UniVPN 认证被拒绝（"+std::to_string(result)+"），请检查认证方式及登录信息");
        if (!login.readAll(p+8,40,end)) return fail("旧版 UniVPN 登录响应不完整");
        userID=ipNumber(p+44);
        if (!userID || userID==0xffffffffu) return fail("旧版 UniVPN 未返回有效的会话标识");
    }
    if (!control.open(gateway,Profile::Web,error)) return false;
    cswm::Frame reply;
    auto request=[&](unsigned command) {
        auto end=GetTickCount64()+15000;
        auto p=reply.bytes.data();
        unsigned size=command==cswm::acl ? 4 : 0;
        cswm::header(p,userID,command,size);
        std::memset(p+16,0,size);
        if (!control.write(p,16+size,end)) return fail("旧版 UniVPN 网络配置请求发送失败");
        for (int i=0;i<8;++i) {
            reply.reset();
            while (!reply.complete()) {
                int got=control.read(p+reply.used,int(reply.expected-reply.used),end);
                if (got<=0)
                    return fail("读取旧版 UniVPN 网络配置时连接中断或超时");
                if (!reply.advance(size_t(got),userID))
                    return fail("旧版 UniVPN 网关返回了无效的响应头或会话标识");
            }
            if (reply.command()==command) return true;
            if (reply.command()!=cswm::ping) break;
        }
        return fail("旧版 UniVPN 网关未返回预期的配置响应");
    };
    if (!request(cswm::acl)) return false;
    if (!request(cswm::reqVip)) return false;
    if (!cswm::readConfig(reply.payload(),reply.size(),local,networks,error)) return false;
    started=GetTickCount64();
    return true;
}

bool UniVPN::runLegacy(PacketQueue& queue,void* user,
                       bool (*deliver)(void*,const unsigned char*,size_t),std::string& error) {
#ifdef EC_TEST
    constexpr unsigned period=1000;
#else
    constexpr unsigned period=10000;
#endif
    error.clear();
    transient=false;
    auto lost=[&]() {
        error="旧版 UniVPN 隧道已断开或超时";
        transient=true;
        return false;
    };
    cswm::Frame input;
    struct Output {
        unsigned char bytes[cswm::headerSize+maxPacketSize]{};
        ~Output() { SecureZeroMemory(bytes,sizeof(bytes)); }
    } out;
    HANDLE events[]={stop,control.ioEvent(),queue.available};
    ULONGLONG due=started+period,readBy=0,writeBy=0;
    size_t pos=0,total=0;
    while (WaitForSingleObject(stop,0)==WAIT_TIMEOUT) {
        auto now=GetTickCount64();
        bool progress=false;
        if (pos==total) {
            PacketQueue::Packet packet;
            if (now>=due) {
                if (updateMtu) updateMtu(user,control);
                cswm::header(out.bytes,userID,cswm::ping,0);
                total=cswm::headerSize;
                pos=0;
                due=now+period;
            } else if (queue.pop(packet)) {
                cswm::prepareAck(packet);
                cswm::header(out.bytes,userID,cswm::ipData,packet.size);
                std::memcpy(out.bytes+cswm::headerSize,packet.data,packet.size);
                total=cswm::headerSize+packet.size;
                pos=0;
            }
            writeBy=now+15000;
        }
        // Respect mbedTLS's requirement to reuse the identical write
        // buffer after WANT_WRITE, even when a heartbeat becomes due.
        if (pos<total) {
            if (now>=writeBy) return lost();
            int n=control.tryWrite(out.bytes+pos,int(total-pos));
            if (n<0) return lost();
            pos+=n;
            progress=n!=0;
        }
        if (input.used && now>=readBy) return lost();
        int n=control.tryRead(input.bytes.data()+input.used,int(input.expected-input.used));
        if (n<0) return lost();
        if (n) {
            if (!input.used) readBy=now+30000;
            if (!input.advance(n,userID)) {
                error="旧版 UniVPN 隧道收到了无效的数据帧";
                return false;
            }
            if (!input.complete()) continue;
            switch (input.command()) {
            case cswm::ipData: {
                auto p=input.payload();
                auto len=input.size();
                if (len>=22 && p[0]>>4!=4 && p[2]>>4==4) { p+=2; len-=2; }
                if (len>=20 && p[0]>>4==4 && (p[0]&15)>=5 && size_t(p[0]&15)*4<=len &&
                    cswm::word(p+2)==len && !deliver(user,p,len)) {
                    error="无法转发旧版 UniVPN IPv4 数据包";
                    return false;
                }
                break;
            }
            case cswm::kicked:
                error="旧版 UniVPN 会话已被网关终止";
                return false;
            case cswm::acl:
            case cswm::reqVip:
                // Never keep forwarding on a stale policy after a change.
                error="网关网络配置已变化，请重新连接";
                return false;
            }
            input.reset();
            continue;
        }
        if (progress) continue;
        auto next=pos<total ? writeBy : due;
        if (input.used) next=std::min(next,readBy);
        now=GetTickCount64();
        if (now>=next) continue;
        DWORD wait=WaitForMultipleObjects(pos<total?2:3,events,FALSE,DWORD(next-now));
        if (wait==WAIT_OBJECT_0) break;
        if (wait==WAIT_FAILED || (wait==WAIT_OBJECT_0+1 && !control.consumeEvent())) return lost();
    }
    return true;
}
} // namespace ec
