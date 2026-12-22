#include "univpn.hpp"
#include <algorithm>
#ifdef _WIN32
#include <bcrypt.h>
#else
#include <mbedtls/sha256.h>
#endif
#include <cstring>

namespace ec {
namespace nem {
constexpr unsigned char prefix[] = {0xc1,0x92,0xa4,0xd6,1};
constexpr unsigned char firstPreamble[] = {0xfe,0xfc,0xef,0xbe};
constexpr int firstConnect = 0, authenticate = 1, requestVIP = 3, controlPing = 6;
constexpr int dataConnect = 0x64, dataPing = 0x65, ipPacket = 0x66;

static unsigned word(const unsigned char* p) { return p[0]*256u+p[1]; }
static void put(unsigned char* p, unsigned n) {
    p[0] = static_cast<unsigned char>(n>>8);
    p[1] = static_cast<unsigned char>(n);
}
static void header(unsigned char* p, unsigned char command, size_t size) {
    std::memcpy(p,prefix,sizeof(prefix));
    p[5] = command;
    put(p+6,unsigned(size));
}

bool Frame::advance(size_t count,bool firstReply) {
    if (count > expected-used) return false;
    used += count;
    if (used == 8) {
        // An initial control reply may carry one four-byte preamble.
        // Preserve the NEM magic already in hand and read only the four
        // missing header bytes. The normal version/command/length checks
        // then apply to the inner frame without changing its payload size.
        if (firstReply && !prefixed &&
            !std::memcmp(bytes.data(),firstPreamble,sizeof(firstPreamble)) &&
            !std::memcmp(bytes.data()+4,prefix,4)) {
            std::memcpy(bytes.data(),bytes.data()+4,4);
            used = 4;
            prefixed = true;
            return true;
        }
        if (std::memcmp(bytes.data(),prefix,sizeof(prefix))) return false;
        expected = 8+word(bytes.data()+6);
    }
    return true;
}

// Only the initial exchange can carry the 16-byte envelope also used
// by the request. The bytes after the magic are not a NEM v1 header.
bool Frame::extendedFirst() const {
    constexpr unsigned char marker[] = {0,0xff,0xff,0xff};
    return prefixed && used==8 && !std::memcmp(bytes.data()+4,marker,sizeof(marker));
}

const unsigned char* Frame::field(size_t offset, unsigned type, size_t& length) const {
    const unsigned char* found = nullptr;
    if (!complete() || offset > size()) return nullptr;
    while (offset < size()) {
        if (size()-offset < 4) return nullptr;
        auto p = payload()+offset;
        unsigned n = word(p+2);
        offset += 4;
        if (n > size()-offset) return nullptr;
        if (word(p) == type) {
            if (found) return nullptr;
            found = p+4;
            length = n;
        }
        offset += n;
    }
    return found;
}

bool Frame::readConfig(uint32_t& local,std::vector<Prefix>& routes,std::string& error) const {
    error.clear();
    auto fail = [&](const char* msg) { error = msg; return false; };
    if (!complete() || command()!=requestVIP || size()<4 || payload()[0])
        return fail("UniVPN 网关未返回有效的 REQVIP 响应");

    // field() validates the entire TLV stream and requires a unique VIP.
    // The fifth byte of the VIP field does not authorize a subnet.
    size_t length{};
    auto vip = field(4,1,length);
    if (!vip || length!=5) return fail("UniVPN 网关未分配虚拟 IPv4 地址或配置不完整");
    const uint32_t address = ipNumber(vip);
    if (!vip[0] || vip[0]==127 || vip[0]>=224 || address>>16==0xa9fe)
        return fail("UniVPN 网关分配的虚拟 IPv4 地址无效");

    // UniSpoke 8386e2f, docs/protocol.md and parseV1Config: types 5 and 6
    // hold lists of IPv4 network + prefix length. Both fields may repeat.
    std::vector<Prefix> parsed;
    for (size_t offset=4; offset<size();) {
        auto fieldHeader = payload()+offset;
        unsigned type = word(fieldHeader), n = word(fieldHeader+2);
        offset += 4+n;
        if (type!=5 && type!=6) continue;
        if (n%5 || parsed.size()+n/5>4096)
            return fail("UniVPN 网关下发的 IPv4 路由表不完整或条目过多");
        for (unsigned i=0; i<n; i+=5) {
            auto p = fieldHeader+4+i;
            uint32_t ip = ipNumber(p);
            int bits = p[4];
            if (bits<1 || bits>32 || !p[0] || p[0]>=224 || (ip & ((1u<<(32-bits))-1)))
                return fail("UniVPN 网关下发了无效的 IPv4 网段或默认路由");
            parsed.push_back({ip,bits});
        }
    }
    local = address;
    routes.swap(parsed);
    return true;
}

bool Frame::ipv4() const {
    if (!complete() || command() != ipPacket || size() < 8+20) return false;
    auto p = payload()+8;
    size_t n = size()-8, ihl = (p[0]&15)*4;
    return p[0]>>4 == 4 && ihl >= 20 && ihl <= n && word(p+2) == n;
}

// The v1 gateway uses a synthetic, locally administered identifier. Match
// the reference client's username/host mapping without reading device IDs.
bool clientID(const std::string& account, const std::string& host, unsigned char* out) {
    auto seed = account + "|" + host;
    unsigned char digest[32];
#ifdef _WIN32
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,reinterpret_cast<PUCHAR>(seed.data()),
                   ULONG(seed.size()),digest,sizeof(digest)) < 0) return false;
#else
    if (mbedtls_sha256_ret(reinterpret_cast<const unsigned char*>(seed.data()), seed.size(),
                           digest, 0) != 0) return false;
#endif
    digest[0] = (digest[0]|2)&0xfe;
    constexpr char hex[] = "0123456789ABCDEF";
    for (int i=0; i<6; ++i) {
        if (i && !(i%2)) *out++ = '-';
        *out++ = hex[digest[i]>>4];
        *out++ = hex[digest[i]&15];
    }
    return true;
}

// Write the escaped credentials directly into the wipe-on-destruction
// frame. Reserve the trailing NUL, which counts towards each TLV's length.
static bool credential(Frame& frame, unsigned type, const std::string& text) {
    if (text.empty() || frame.bytes.size()-frame.used < 5) return false;
    auto tlv = frame.bytes.data()+frame.used;
    put(tlv,type);
    frame.used += 4;
    for (unsigned char c : text) {
        if (!c) return false;
        const char* code = c=='%' ? "%25" : c=='&' ? "%26" : c=='+' ? "%2B" : nullptr;
        size_t n = code ? 3 : 1;
        if (frame.bytes.size()-frame.used <= n) return false;
        if (code) std::memcpy(frame.bytes.data()+frame.used,code,3);
        else frame.bytes[frame.used] = c;
        frame.used += n;
    }
    frame.bytes[frame.used++] = 0;
    put(tlv+2,unsigned(frame.bytes.data()+frame.used-(tlv+4)));
    return true;
}

bool auth(Frame& request, const std::string& host,
          const std::string& account, const std::string& password) {
    if (host.empty() || host.size()>256 || host.find('\0')!=std::string::npos)
        return false;
    auto p = request.bytes.data();
    std::memset(p+8,0,260);
    std::memcpy(p+8,host.data(),host.size());
    request.used = 8+260;
    if (!credential(request,1,account) || !credential(request,2,password) ||
        request.bytes.size()-request.used < 18) return false;
    auto mac = p+request.used;
    put(mac,3);
    put(mac+2,14);
    if (!clientID(account,host,mac+4)) return false;
    request.used += 18;
    request.expected = request.used;
    header(p,authenticate,request.size());
    return true;
}
} // namespace nem

bool UniVPN::connect(Gateway& gateway, const std::string& account,
                     const std::string& password, uint32_t& local, std::string& error) {
    stop = gateway.stop;
    transient = false;
    error.clear();
    const auto& host = gateway.host;
    auto fail = [&](const char* msg) { error = msg; return false; };
    nem::Frame reply;
    if (host.empty() || host.size()>256 || host.find('\0')!=host.npos ||
        account.empty() || password.empty())
        return fail("请检查 UniVPN 服务器地址、账号和密码");

    auto open = [&](Stream& stream) {
        if (stream.open(gateway,Profile::Web,error)) return true;
        transient = stream.connectFailed();
        return false;
    };
    auto exchange = [&](Stream& stream, const unsigned char* bytes, size_t n, int command) {
        auto end = GetTickCount64()+15000;
        auto lost = [&] {
            transient = true;
            return fail("UniVPN 登录时连接中断或超时");
        };
        if (!stream.write(bytes,int(n),end)) return lost();
        reply.reset();
        while (!reply.complete()) {
            auto need = reply.expected-reply.used;
            int got = stream.read(reply.bytes.data()+reply.used,int(need),end);
            if (got<=0) return lost();
            bool valid = reply.advance(size_t(got),command==nem::firstConnect && &stream==&control);
            if (valid && reply.used<8) continue;
            if (!valid && command==nem::firstConnect && reply.extendedFirst()) {
                // This is a site-selection result, not a NEM login channel.
                // The legacy client closes it and authenticates separately.
                // Only switch generations after the entire known reply.
                auto reject = [&] {
                    return fail("UniVPN 扩展握手响应不完整或内容不受支持");
                };
                unsigned char tail[4];
                if (!stream.readAll(tail,4,end)) return reject();
                constexpr int length=776;
                if (nem::word(tail)!=0x1d || nem::word(tail+2)!=length)
                    return reject();
                auto body=reply.bytes.data()+8;
                if (!stream.readAll(body,length,end)) return reject();
                if (std::any_of(body,body+length,[](unsigned char b){return b!=0;}))
                    return reject();
                legacy=true;
                return true;
            }
            if (!valid || reply.command() != command)
                return fail("UniVPN 网关返回了无效的登录响应");
            if (command==nem::firstConnect && reply.size()!=4)
                return fail("UniVPN 首次握手响应的状态字段长度异常");
        }
        return true;
    };

    if (!open(control)) return false;
    unsigned char first[340] = {
        0xfe,0xfc,0xef,0xbe,0xc1,0x92,0xa4,0xd6,0,0,0,0,0,0x1d,1,0x44
    };
    std::memcpy(first+80,host.data(),host.size());
    first[337] = 1;
    if (!exchange(control,first,sizeof(first),nem::firstConnect)) return false;
    if (legacy) {
        control.close();
        return connectLegacy(gateway,account,password,local,error);
    }
    if (reply.size() != 4 || ipNumber(reply.payload()) != 0)
        return fail("UniVPN 网关拒绝连接，请检查服务器地址");

    nem::Frame request;
    if (!nem::auth(request,host,account,password))
        return fail("无法生成 UniVPN 登录请求，请检查服务器地址、账号和密码");
    if (!exchange(control,request.bytes.data(),request.used,nem::authenticate)) return false;
    SecureZeroMemory(request.bytes.data(),request.used);
    if (reply.size() < 8) return fail("UniVPN 认证响应不完整");
    uint32_t status = ipNumber(reply.payload());
    if (status) {
        error = "UniVPN 认证失败（" + std::to_string(status) + "），请检查服务器地址、账号和密码";
        return false;
    }
    size_t length = 0;
    auto value = reply.field(8,3,length);
    if (!value || length < sizeof(token)) return fail("UniVPN 网关未返回有效的会话令牌");
    std::memcpy(token,value,sizeof(token));

    auto message = request.bytes.data();
    nem::header(message,nem::requestVIP,sizeof(token));
    std::memcpy(message+8,token,sizeof(token));
    if (!exchange(control,message,8+sizeof(token),nem::requestVIP)) return false;
    uint32_t address{};
    std::vector<Prefix> assigned;
    if (!reply.readConfig(address,assigned,error)) return false;

    if (!open(data)) return false;
    nem::header(message,nem::dataConnect,sizeof(token));
    if (!exchange(data,message,8+sizeof(token),nem::dataConnect)) return false;
    if (reply.size()!=1 || reply.payload()[0])
        return fail("UniVPN 网关拒绝建立数据通道");
    started = GetTickCount64();
    local = address;
    networks.swap(assigned);
    return true;
}

namespace {
#ifdef EC_TEST
constexpr unsigned controlPeriod = 1000, dataPeriod = 1500;
#else
constexpr unsigned controlPeriod = 10000, dataPeriod = 15000;
#endif

// A write which would block must keep its frame stable until TLS accepts
// it. Never block one channel waiting for a complete frame on the other.
struct Channel {
    Stream& stream;
    ULONGLONG pingDue;
    nem::Frame input;
    unsigned char output[maxPacketSize+16]{};
    size_t pos{}, end{};
    ULONGLONG writeBy{}, readBy{};

    Channel(Stream& s, ULONGLONG due) : stream(s), pingDue(due) {}
    ~Channel() { SecureZeroMemory(output,sizeof(output)); }
    bool idle() const { return pos == end; }
    void send(int command, size_t n, ULONGLONG now) {
        nem::header(output,command,n);
        pos = 0;
        end = 8+n;
        writeBy = now+15000;
    }
    ULONGLONG deadline() const {
        auto due = idle() ? pingDue : writeBy;
        return input.used ? std::min(due,readBy) : due;
    }
};
} // namespace

bool UniVPN::run(PacketQueue& queue, void* user,
                 bool (*deliver)(void*,const unsigned char*,size_t), std::string& error) {
    if (legacy) return runLegacy(queue,user,deliver,error);
    Channel ctl(control,started+controlPeriod), vpn(data,started+dataPeriod);
    HANDLE events[]{stop,control.ioEvent(),data.ioEvent(),queue.available};
    transient = false;
    error.clear();
    auto lost = [&](Channel& ch) {
        transient = true;
        error = &ch==&ctl ? "UniVPN 控制通道已断开或超时" : "UniVPN 数据通道已断开或超时";
        return false;
    };
    while (WaitForSingleObject(stop,0)==WAIT_TIMEOUT) {
        auto now = GetTickCount64();
        if (ctl.idle() && now >= ctl.pingDue) {
            std::memcpy(ctl.output+8,token,sizeof(token));
            uint32_t elapsed = htonl(uint32_t(now-started));
            std::memcpy(ctl.output+40,&elapsed,sizeof(elapsed));
            ctl.send(nem::controlPing,36,now);
            ctl.pingDue = now+controlPeriod;
        }
        if (vpn.idle()) {
            PacketQueue::Packet packet;
            if (now >= vpn.pingDue) {
                if (updateMtu) updateMtu(user,data);
                vpn.send(nem::dataPing,0,now);
                vpn.pingDue = now+dataPeriod;
            } else if (queue.pop(packet)) {
                std::memset(vpn.output+8,0,8);
                std::memcpy(vpn.output+16,packet.data,packet.size);
                vpn.send(nem::ipPacket,8+packet.size,now);
            }
        }

        // A single step per direction and channel keeps the timers and
        // cancellation responsive even with a continuously busy queue.
        bool progress = false;
        for (Channel* c : {&ctl,&vpn}) {
            if (!c->idle()) {
                if (now >= c->writeBy) return lost(*c);
                int n = c->stream.tryWrite(c->output+c->pos,int(c->end-c->pos));
                if (n < 0) return lost(*c);
                c->pos += n;
                if (n) progress = true;
            }
            auto& frame = c->input;
            if (frame.used && now >= c->readBy) return lost(*c);
            int n = c->stream.tryRead(frame.bytes.data()+frame.used,int(frame.expected-frame.used));
            if (n < 0) return lost(*c);
            if (!n) continue;
            progress = true;
            if (!frame.used) c->readBy = now+30000;
            if (!frame.advance(n)) {
                error = "UniVPN 网关返回了无效的帧头";
                return false;
            }
            if (!frame.complete()) continue;
            if (c==&vpn && frame.ipv4() && !deliver(user,frame.payload()+8,frame.size()-8)) {
                error = "无法转发 UniVPN 数据包";
                return false;
            }
            frame.reset();
        }
        if (progress) continue; // drain any buffered TLS records before waiting
        now = GetTickCount64();
        auto next = std::min(ctl.deadline(),vpn.deadline());
        if (next <= now) continue;
        DWORD result = WaitForMultipleObjects(vpn.idle()?4:3,events,FALSE,DWORD(next-now));
        if (result == WAIT_OBJECT_0) break;
        if (result == WAIT_OBJECT_0+1 && !control.consumeEvent()) return lost(ctl);
        if (result == WAIT_OBJECT_0+2 && !data.consumeEvent()) return lost(vpn);
        if (result == WAIT_FAILED) {
            error = "等待 UniVPN 网络事件失败";
            return false;
        }
    }
    return true;
}
} // namespace ec
