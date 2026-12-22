#include "session.hpp"
#include "transport.hpp"
#include "login.hpp"
#include "univpn.hpp"
#include "proxy.hpp"
#include "../tun.h"
#include "../ui.h"
#ifdef _WIN32
#include <wincrypt.h>
#include "driver.hpp"
#include "local_files.hpp"
#else
#include "../macos/session_support.hpp"
#endif
#include <new>
#include <cstdarg>
#include <cstdio>
#include <utility>

namespace ec {
struct Session;
namespace {
struct Exclusive {
    SRWLOCK& lock;
    explicit Exclusive(SRWLOCK& l) : lock(l) { AcquireSRWLockExclusive(&lock); }
    ~Exclusive() { ReleaseSRWLockExclusive(&lock); }
    Exclusive(const Exclusive&) = delete;
    Exclusive& operator=(const Exclusive&) = delete;
};

// The UI starts and joins workers. A callback on a worker may submit a
// response or cancel while the UI is releasing the corresponding slot.
SRWLOCK sessionLock = SRWLOCK_INIT, routeLock = SRWLOCK_INIT, logLock = SRWLOCK_INIT;
Session* sessions[VPN_MAX_SESSIONS]{};
Session* reservations[VPN_MAX_SESSIONS]{};
thread_local Session* loginSession{};

struct LogFile {
#ifdef _WIN32
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    FILE* handle{};
#endif
    unsigned users{};
};
LogFile debugLog;
} // namespace

#ifdef EC_TEST
#ifdef _WIN32
HANDLE testLogSink();
#else
FILE* testLogSink();
#endif
#endif

static const char* address(const sockaddr_storage& peer, char (&buf)[INET6_ADDRSTRLEN]) {
    if (peer.ss_family == AF_INET)
        return InetNtopA(AF_INET,&reinterpret_cast<const sockaddr_in&>(peer).sin_addr,buf,sizeof(buf));
    if (peer.ss_family == AF_INET6)
        return InetNtopA(AF_INET6,&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr,buf,sizeof(buf));
    return "unknown";
}
static const char* address(uint32_t host, char (&buf)[INET6_ADDRSTRLEN]) {
    IN_ADDR ip{};
    ip.s_addr = htonl(host);
    return InetNtopA(AF_INET,&ip,buf,sizeof(buf));
}

struct Session {
    explicit Session(int id) : slot(id) {}
    const int slot;
    HANDLE worker{}, stop = CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE input = CreateEventW(nullptr,FALSE,FALSE,nullptr);
    HANDLE changed = CreateEventW(nullptr,FALSE,FALSE,nullptr);
    HANDLE ready = CreateEventW(nullptr,TRUE,FALSE,nullptr);
    bool logging{};
    SRWLOCK channelLock = SRWLOCK_INIT;
    SRWLOCK inputLock = SRWLOCK_INIT;
    const Stream* sending{};
    bool receiving = false, awaitingInput = false;
    Gateway gateway;
    std::string account, password, response, authority, authenticatedID;
    unsigned char token[48]{};
    bool tun = false, debug = false, uni = false, routesReserved = false;
    PathMtu path;
    volatile LONG retiring{};
    int port{}, proxyPort{};
    uint32_t local{};
    Resources resources;
    PacketQueue queue;
    Proxy proxy;
    void* device{};
    HANDLE reader{};
    volatile LONG ioFailure{}, cancelled{};
    volatile LONG64 sent{}, received{}, dropped{};

    ~Session() {
        closeLog();
        for (HANDLE h : {worker, stop, input, changed, ready})
            if (h) CloseHandle(h);
        wipe();
    }
    void wipe() {
        SecureZeroMemory(password.data(),password.size());
        password.clear();
        SecureZeroMemory(token,sizeof(token));
        SecureZeroMemory(authenticatedID.data(),authenticatedID.size());
        authenticatedID.clear();
        Exclusive guard(inputLock);
        SecureZeroMemory(response.data(),response.size());
        response.clear();
    }
    bool stopped() { return WaitForSingleObject(stop,0)!=WAIT_TIMEOUT; }
    void cancel() {
        InterlockedExchange(&cancelled,1);
        SetEvent(stop);
    }

    bool openLog() {
        Exclusive guard(logLock);
        if (debugLog.users) {
            ++debugLog.users;
            logging = true;
            return true;
        }
#ifdef EC_TEST
        auto logfile = testLogSink();
#elif !defined(_WIN32)
        FILE* logfile = openDebugLog();
#else
        const auto path = appFile(L"debug.log");
        if (path.empty()) return false;
        WIN32_FILE_ATTRIBUTE_DATA info{};
        if (GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&info)) {
            if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) return false;
            if ((info.nFileSizeHigh || info.nFileSizeLow>1024*1024) &&
                !MoveFileExW(path.c_str(),(path+L".old").c_str(),MOVEFILE_REPLACE_EXISTING) &&
                GetLastError()!=ERROR_SHARING_VIOLATION) return false;
        }
        HANDLE logfile = CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if (logfile != INVALID_HANDLE_VALUE && !regularFile(logfile)) {
            CloseHandle(logfile);
            logfile = INVALID_HANDLE_VALUE;
        }
#endif
#ifdef _WIN32
        if (logfile==INVALID_HANDLE_VALUE) return false;
#endif
        if (!logfile) return false;
        debugLog.handle = logfile;
        ++debugLog.users;
        logging = true;
        return true;
    }
    void closeLog() {
        if (!logging) return;
        Exclusive guard(logLock);
        if (!--debugLog.users) {
#ifdef _WIN32
            CloseHandle(debugLog.handle);
            debugLog.handle = INVALID_HANDLE_VALUE;
#else
            std::fclose(debugLog.handle);
            debugLog.handle = nullptr;
#endif
        }
        logging = false;
    }
    // Record actual network metadata. Never pass authentication material,
    // HTTP bodies or packet bytes to this logger, even on errors.
    void log(const char* message, ...) {
        if (!logging) return;
        char line[2304];
#ifdef _WIN32
        SYSTEMTIME now{};
        GetLocalTime(&now);
        int off = std::snprintf(line,sizeof(line),"%04d-%02d-%02d %02d:%02d:%02d [slot=%d] ",
            now.wYear,now.wMonth,now.wDay,now.wHour,now.wMinute,now.wSecond,slot);
#else
        time_t now = time(nullptr);
        tm localTime{};
        localtime_r(&now,&localTime);
        int off = std::snprintf(line,sizeof(line),"%04d-%02d-%02d %02d:%02d:%02d [slot=%d] ",
            localTime.tm_year+1900,localTime.tm_mon+1,localTime.tm_mday,
            localTime.tm_hour,localTime.tm_min,localTime.tm_sec,slot);
#endif
        if (off<0 || off>=int(sizeof(line))-2) return;
        va_list args;
        va_start(args,message);
        int len = std::vsnprintf(line+off,sizeof(line)-off,message,args);
        va_end(args);
        if (len<0 || len>int(sizeof(line))-off-2) return;
        // A host or account containing a newline cannot forge another entry.
        for (int i=off; i<off+len; ++i)
            if (static_cast<unsigned char>(line[i])<32 || line[i]==127) line[i]=' ';
        Exclusive guard(logLock);
#ifdef _WIN32
        std::memcpy(line+off+len,"\r\n",2);
        DWORD written;
        WriteFile(debugLog.handle,line,off+len+2,&written,nullptr);
#else
        line[off+len]='\n';
        std::fwrite(line,1,off+len+1,debugLog.handle);
        std::fflush(debugLog.handle);
#endif
    }
    static void logDecision(void* context,const char* host,unsigned port,uint32_t vpn,
                            const sockaddr_storage* direct,unsigned result) {
        char ip[INET6_ADDRSTRLEN];
        static_cast<Session*>(context)->log("SOCKS5 host=%s port=%u route=%s ip=%s reply=%u",host,port,
            vpn?"VPN":direct?"direct":"unresolved",
            vpn?address(vpn,ip):direct?address(*direct,ip):"-",result);
    }
    void counters() {
        log("Packets sent=%lld received=%lld dropped=%lld",
            InterlockedCompareExchange64(&sent,0,0),InterlockedCompareExchange64(&received,0,0),
            InterlockedCompareExchange64(&dropped,0,0));
    }
    bool answer(int kind,const VpnCertificate* certificate,std::string& out) {
        {
            Exclusive guard(inputLock);
            if (awaitingInput || stopped()) return false;
            awaitingInput = true;
        }
        if (certificate) ui_confirm(slot,certificate);
        else ui_prompt(slot,kind);
        HANDLE events[]{stop,input};
        auto result = WaitForMultipleObjects(2,events,FALSE,INFINITE);
        Exclusive guard(inputLock);
        awaitingInput = false;
        if (result!=WAIT_OBJECT_0+1) return false;
        out = response;
        SecureZeroMemory(response.data(),response.size());
        response.clear();
        return !out.empty();
    }
    static bool prompt(int kind,std::string& code) {
        if (!loginSession) return false;
        loginSession->log("Waiting for %s verification",kind==1?"SMS":"TOTP");
        return loginSession->answer(kind,nullptr,code);
    }
    static bool confirm(Profile profile,const Gateway::Digest& digest,bool verified) {
        if (!loginSession) return false;
        auto& s = *loginSession;
        VpnCertificate cert{};
        if (s.gateway.host.size()>=sizeof(cert.host)) return false;
        std::memcpy(cert.host,s.gateway.host.c_str(),s.gateway.host.size()+1);
        cert.port = s.port;
        cert.uni = s.uni;
        cert.channel = profile==Profile::Tunnel ? VPN_CERT_TUNNEL :
                       profile==Profile::Agent ? VPN_CERT_AGENT : VPN_CERT_WEB;
        cert.verified = verified;
        std::memcpy(cert.sha256,digest.data(),digest.size());
        std::string reply;
        return s.answer(0,&cert,reply) && reply=="yes";
    }

    // plan() emits sorted, disjoint CIDRs. Walk both lists once so a
    // more-specific route is detected even when neither prefix is equal.
    static uint32_t overlap(const Resources& a,const Resources& b) {
        auto i = a.prefixes.begin(), j = b.prefixes.begin();
        while (i!=a.prefixes.end() && j!=b.prefixes.end()) {
            if (uint64_t(i->ip)+(1ull<<(32-i->bits)) <= j->ip) ++i;
            else if (uint64_t(j->ip)+(1ull<<(32-j->bits)) <= i->ip) ++j;
            else return i->ip > j->ip ? i->ip : j->ip;
        }
        return 0;
    }
    uint32_t coversGateway(const Session& other) const {
        for (const auto& item : other.gateway.addresses) {
            if (item.ss_family!=AF_INET) continue;
            uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in&>(item).sin_addr.s_addr);
            if (local==ip || resources.contains(ip)) return ip;
        }
        return 0;
    }
    // Protect the TLS endpoints from DNS resolution through logout. The
    // TUN address and routes are published together before opening Wintun
    // and stay immutable until the adapter and its routes are gone.
    bool reserve(bool adapter,std::string& error) {
        Exclusive guard(routeLock);
        for (auto other : reservations) {
            if (!other || other==this) continue;
            uint32_t conflict{};
            if (adapter) conflict = coversGateway(*other);
            else if (other->routesReserved) conflict = other->coversGateway(*this);
            if (!conflict && adapter && other->routesReserved) {
                if (local==other->local || other->resources.contains(local)) conflict = local;
                else if (resources.contains(other->local)) conflict = other->local;
                else conflict = overlap(resources,other->resources);
            }
            if (conflict) {
                char ip[INET6_ADDRSTRLEN];
                error = std::string("VPN 路由冲突，地址 ") + address(conflict,ip) +
                        " 与连接 " + other->authority + " 的网关、虚拟地址或资源范围重叠";
                return false;
            }
        }
        reservations[slot] = this;
        routesReserved = adapter;
        return true;
    }

    bool resolveGateway(std::string& error) {
        std::string& host = gateway.host;
        if (host.size()>2 && host.front()=='[' && host.back()==']') host=host.substr(1,host.size()-2);
        gateway.stop = stop;
        gateway.confirm = confirm;
        if (host.empty() || host.find_first_of(" \r\n\t/\\?#@[]")!=std::string::npos) {
            error = "VPN 服务器地址无效";
            return false;
        }
        authority = (host.find(':')==std::string::npos ? host : "["+host+"]")+":"+std::to_string(port);
        log("Login server=%s account=%s",authority.c_str(),account.c_str());
        if (!resolveHost(host,uint16_t(port),stop,GetTickCount64()+15000,gateway.addresses)) {
            error = "无法解析 VPN 服务器，请检查服务器地址";
            return false;
        }
        return reserve(false,error);
    }

    bool authenticate(std::string& error) {
        if (!resolveGateway(error)) return false;
        std::string xml;
        loginGateway = &gateway;
        bool ok = login(authority,account,password,prompt,authenticatedID,token,xml,error);
        loginGateway = nullptr;
        if (debug && gateway.peer.ss_family!=AF_UNSPEC) {
            char ip[INET6_ADDRSTRLEN];
            log("Gateway peer=%s port=%d",address(gateway.peer,ip),port);
        }
        if (!ok || stopped() || !resources.parse(xml,error)) return false;
        log("Loaded %zu resource rules",resources.size());
        return true;
    }

    bool queryIP(Stream& query,std::string& error) {
        if (!query.open(gateway,Profile::Tunnel,error)) return false;
        unsigned char request[64], reply[8];
        encodeRequest(request,0,token);
        auto deadline = GetTickCount64()+15000;
        bool ok = query.write(request,sizeof(request),deadline);
        SecureZeroMemory(request,sizeof(request));
        if (!ok || !query.readAll(reply,sizeof(reply),deadline) || reply[0] ||
            !reply[4] || reply[4]==127 || reply[4]>=224 || (reply[4]==169 && reply[5]==254)) {
            error = "VPN 网关未分配有效的虚拟 IPv4 地址";
            return false;
        }
        local = ipNumber(reply+4);
        if (debug) {
            char ip[INET6_ADDRSTRLEN];
            log("Virtual IP=%s",address(local,ip));
        }
        return true;
    }

    void channel(unsigned op,const Stream* stream) {
        AcquireSRWLockExclusive(&channelLock);
        if (op==rx) receiving = stream!=nullptr;
        else sending = stream;
        if (!stream) {
            ResetEvent(ready);
            queue.enable(false);
        }
        SetEvent(changed);
        ReleaseSRWLockExclusive(&channelLock);
    }

    void failDevice(int rc) {
        InterlockedCompareExchange(&ioFailure,LONG(rc?rc:-1),0);
        SetEvent(stop);
    }

    bool deliver(const unsigned char* packet,int n) {
        if ((tun || uni) && (n<20 || ipNumber(packet+16)!=local || !resources.contains(ipNumber(packet+12)))) {
            InterlockedIncrement64(&dropped);
            return true;
        }
        if (!tun) proxy.receive(packet,n);
        else {
            int rc = tun_write(device,packet,n);
            if (rc == -ERROR_BUFFER_OVERFLOW) { InterlockedIncrement64(&dropped); return true; }
            if (rc != n) { if (!stopped()) failDevice(rc); return false; }
        }
        InterlockedIncrement64(&received);
        return true;
    }
    void receive(Stream& stream) {
        unsigned char packet[65535];
        while (!stopped()) {
            int n = readPacket(stream,packet);
            if (!n || !deliver(packet,n)) break;
        }
    }
    void send(Stream& stream) {
        PacketQueue::Packet packet;
        while (stream.awaitOutput(queue.available)) {
            if (!queue.pop(packet)) continue;
            if (!stream.write(packet.data,packet.size,GetTickCount64()+15000)) break;
            InterlockedIncrement64(&sent);
        }
    }
    ULONGLONG runChannel(unsigned op,std::string& error) {
        Stream stream;
        if (!stream.open(gateway,Profile::Tunnel,error)) return 0;
        unsigned char request[64], reply[1500];
        encodeRequest(request,op,token,local);
        auto deadline = GetTickCount64()+15000;
        bool ok = stream.write(request,sizeof(request),deadline);
        SecureZeroMemory(request,sizeof(request));
        if (!ok || stream.read(reply,sizeof(reply),deadline)<=0 || reply[0]!=(op==rx?1:2)) {
            error = !ok ? "handshake write failed" : "missing or invalid handshake reply";
            return 0;
        }
        auto start = GetTickCount64();
        log("%s stream connected",op==rx?"RX":"TX");
        channel(op,&stream);
        if (op==rx) receive(stream); else send(stream);
        channel(op,nullptr);
        return GetTickCount64()-start;
    }
    template<unsigned op> static DWORD WINAPI channelMain(void* arg) {
        auto& self = *static_cast<Session*>(arg);
        loginSession = &self;
        unsigned delay = 0;
        while (!self.stopped()) {
            std::string error;
            auto uptime = self.runChannel(op,error);
            if (self.stopped()) break;
            delay = backoff(delay,uptime);
            self.log("%s stopped after %llu ms (%s), retry in %u s",op==rx?"RX":"TX",uptime,
                     error.empty()?"stream closed":error.c_str(),delay);
            if (WaitForSingleObject(self.stop,delay*1000)!=WAIT_TIMEOUT) break;
        }
        loginSession = nullptr;
        return 0;
    }
    static DWORD WINAPI pump(void* arg) {
        auto& self = *static_cast<Session*>(arg);
        unsigned char packet[65535];
        while (!self.stopped()) {
            int n = tun_read(self.device,packet,sizeof(packet));
            if (n<=0) {
                if (!self.stopped() && !self.retiring) self.failDevice(n);
                break;
            }
            if (!self.resources.allows(packet,n) || !self.queue.add(packet,n))
                InterlockedIncrement64(&self.dropped);
        }
        return 0;
    }

    bool installRoutes(std::string& error) {
        if (!tun) return true;
        for (const auto& p : resources.prefixes) {
            if (stopped()) return false;
            char description[512]{};
            if (!tun_route(device,p.ip,p.bits,description,sizeof(description))) {
                char ip[INET6_ADDRSTRLEN];
                log("Route failed %s/%d",address(p.ip,ip),p.bits);
                error = description;
                return false;
            }
            if (debug) {
                char ip[INET6_ADDRSTRLEN];
                log("Route %s/%d",address(p.ip,ip),p.bits);
            }
        }
        log("Installed %zu resource routes",resources.prefixes.size());
        return true;
    }

    void reportRoutes(const std::vector<Prefix>& prefixes) {
        std::string list;
        for (const auto& p : prefixes) {
            char ip[INET6_ADDRSTRLEN];
            if (!list.empty()) list += ", ";
            list += address(p.ip,ip);
            list += "/" + std::to_string(p.bits);
        }
        ui_routes(slot,int(prefixes.size()),list.c_str());
    }

    // Only the session worker configures or closes the local interfaces.
    void refreshMtu(unsigned estimate, bool opening = false) {
        const unsigned target = path.sample(estimate,gateway.peer.ss_family==AF_INET6);
        if (!opening && target==path.current) return;
        if (device) {
            if (auto rc = tun_set_mtu(device,target)) {
                log("MTU update failed code=%u keeping=%u",rc,path.current);
                return;
            }
        }
        proxy.setMtu(target);
        path.current = target;
        log("MTU gateway=%u tunnel=%u IPv4 TCP MSS=%u",estimate,target,target-40);
    }

    bool monitor(std::string& error) {
        bool installed = false, online = false;
        HANDLE events[]{stop,changed};
        for (;;) {
            auto rc = WaitForMultipleObjects(2,events,FALSE,15000);
            if (rc!=WAIT_TIMEOUT && rc!=WAIT_OBJECT_0+1) break;
            // Read only the live TX socket's path estimate. The channel
            // lock keeps it alive across a reconnect, not during MTU setup.
            AcquireSRWLockShared(&channelLock);
            bool both = sending && receiving;
            unsigned estimate = both ? sending->pathMtu() : 0;
            ReleaseSRWLockShared(&channelLock);
            if (both) refreshMtu(estimate);
            if (rc==WAIT_TIMEOUT) {
                if (debug) counters();
                continue;
            }
            if (both && !installed) {
                if (!installRoutes(error)) return false;
                installed = true;
            }
            AcquireSRWLockExclusive(&channelLock);
            bool up = sending && receiving && installed;
            if (up) { queue.enable(true); SetEvent(ready); }
            ReleaseSRWLockExclusive(&channelLock);
            if (up!=online) {
                online = up;
                log(up?"Tunnel connected":"Reconnecting");
                if (up) reportRoutes(resources.prefixes);
                char ip[INET6_ADDRSTRLEN];
                ui_status(slot,up?2:3,up?address(local,ip):"正在重连");
            }
        }
        if (ioFailure) error = "虚拟网卡读写失败（"+std::to_string(ioFailure)+"）";
        return !ioFailure;
    }

    bool planLocal(Resources& next,uint32_t vip,uint32_t source,std::string& error) {
        std::vector<uint32_t> exclude{source};
        for (const auto& item : gateway.addresses)
            if (item.ss_family==AF_INET)
                exclude.push_back(ntohl(reinterpret_cast<const sockaddr_in*>(&item)->sin_addr.s_addr));
        if (tun) for (auto ip : exclude) {
            if (ip==vip) {
                error = "VPN 路由冲突，虚拟地址与本机或网关地址重复";
                return false;
            }
        }
        // Standalone EasyConnect SOCKS resolves names on demand. Display
        // concrete grants without additional DNS lookups or requiring IPv4.
        const bool displayOnly = !tun && !uni;
        if (!next.plan(vip,exclude,stop,error,!displayOnly)) {
            if (!displayOnly) return false;
            error.clear();
        }
        return !stopped();
    }

    bool openLocal(std::string& error) {
        if (tun && !reserve(true,error)) return false;
        ui_status(slot,1,tun ? "正在配置虚拟网卡" : "正在连接代理");
        if (!proxy.start(proxyPort,tun,local,resources,stop,ready,this,
                [](void* context,const unsigned char* p,size_t n) {
                    return static_cast<Session*>(context)->queue.add(p,n);
                },error,
                debug?logDecision:nullptr,path.current))
            return false;
        if (proxyPort) log("SOCKS5 listening on 127.0.0.1:%d",proxyPort);
        if (tun) {
            char description[512]{};
#ifdef _WIN32
            // Keep the shared library alive across disconnects and retries.
            // The adapter, session, routes and MTU still belong to this tab.
            static Driver driver;
            HMODULE module = driver.load(error);
            if (!module || stopped()) return false;
            device = tun_open(module,local,path.current,description,sizeof(description));
#else
            if (stopped()) return false;
            device = tun_open(local,path.current,description,sizeof(description));
#endif
            if (!device) { error=description; return false; }
        }
        return true;
    }

    void closeLocal() {
        if (reader) {
            InterlockedExchange(&retiring,1);
            tun_cancel(device);
            WaitForSingleObject(reader,INFINITE);
            CloseHandle(reader);
            reader = nullptr;
            InterlockedExchange(&retiring,0);
        }
        proxy.close();
        if (device) tun_close(device);
        device = nullptr;
        Exclusive guard(routeLock);
        routesReserved = false;
    }

    bool connectUni(std::string& error) {
        ui_status(slot,1,"正在登录 UniVPN");
        if (!resolveGateway(error)) return false;
        uint32_t source{};
        unsigned failures = 0;
        bool installed = false;
        const size_t bytes = password.size();
#ifndef _WIN32
        RetrySecret retrySecret;
#endif
        bool canRetry = true;
        while (!stopped()) {
            if (failures && WaitForSingleObject(stop,1000u << (failures-1))!=WAIT_TIMEOUT) break;
            UniVPN tunnel;
            uint32_t vip{};
            if (failures) {
#ifdef _WIN32
                bool restored = CryptUnprotectMemory(password.data(),DWORD(password.size()),CRYPTPROTECTMEMORY_SAME_PROCESS);
#else
                bool restored = retrySecret.transform(password,false);
#endif
                if (!restored) {
                    error = "无法恢复登录信息，请手动连接";
                    break;
                }
                password.resize(bytes);
            }
            bool connected = tunnel.connect(gateway,account,password,vip,error);
            // Re-authentication needs the original password even if saving to
            // disk was disabled. Keep it sealed during use and backoff.
#ifdef _WIN32
            password.resize((bytes/CRYPTPROTECTMEMORY_BLOCK_SIZE+1)*CRYPTPROTECTMEMORY_BLOCK_SIZE,0);
            canRetry = CryptProtectMemory(password.data(),DWORD(password.size()),CRYPTPROTECTMEMORY_SAME_PROCESS);
#else
            password.resize((bytes/16+1)*16,0);
            canRetry = retrySecret.transform(password,true);
#endif
            if (!canRetry) SecureZeroMemory(password.data(),password.size());
            if (stopped()) break;
            if (connected) {
                const auto& networks = tunnel.routes();
                // Plan each new grant in isolation. The prior filter is
                // still visible to the proxy, TUN reader and other sessions.
                Resources next;
                const uint32_t nextSource = tunnel.link().sourceIP();
                if (!next.fromGateway(networks,error) ||
                    !planLocal(next,vip,nextSource,error)) break;
                if (installed && (vip!=local || source!=nextSource || resources.prefixes!=next.prefixes)) {
                    closeLocal();
                    installed = false;
                }
                refreshMtu(tunnel.link().pathMtu(),!installed);
                if (!installed) {
                    if (stopped()) break;
                    local = vip;
                    source = nextSource;
                    resources = std::move(next);
                    if (!openLocal(error)) break;
                    if (!installRoutes(error) || stopped()) break;
                    if (tun && !(reader=CreateThread(nullptr,0,pump,this,0,nullptr))) {
                        error = "无法创建虚拟网卡读取线程";
                        break;
                    }
                    installed = true;
                }
                tunnel.updateMtu = [](void* ctx,const Stream& link) {
                    static_cast<Session*>(ctx)->refreshMtu(link.pathMtu());
                };
                reportRoutes(resources.prefixes);
                queue.enable(true);
                SetEvent(ready);
                char ip[INET6_ADDRSTRLEN];
                log("UniVPN connected ip=%s mode=%s advertised=%zu routes=%zu",address(local,ip),
                    tunnel.legacyMode()?"legacy":"NEM",networks.size(),resources.prefixes.size());
                ui_status(slot,2,ip);
                auto start = GetTickCount64();
                tunnel.run(queue,this,[](void* ctx,const unsigned char* data,size_t n) {
                    return static_cast<Session*>(ctx)->deliver(data,int(n));
                },error);
                ResetEvent(ready);
                queue.enable(false);
                if (GetTickCount64()-start>=30000) failures = 0;
            }
            // Do not repeat the initial login or retry an explicit denial.
            if (stopped() || !installed || !canRetry || !tunnel.retryable() || failures>=3) break;
            unsigned delay = 1u << failures++;
            log("UniVPN disconnected (%s), retry in %u s",error.c_str(),delay);
            ui_status(slot,3,"正在重连");
        }
        if (ioFailure) error = "虚拟网卡读写失败（"+std::to_string(ioFailure)+"）";
        return stopped() && !ioFailure;
    }

    bool connect(std::string& error) {
        if (debug && !openLog()) { error="无法打开调试日志"; return false; }
        log("Session TUN=%d SOCKS5=%d",tun,proxyPort!=0);
        if (uni) return connectUni(error);
        Stream query; // remains open until both stream workers have exited
        ui_status(slot,1,"正在登录");
        if (!authenticate(error) || !queryIP(query,error) || stopped()) return false;
        if (!planLocal(resources,local,query.sourceIP(),error)) return false;
        refreshMtu(query.pathMtu(),true);
        if (!openLocal(error)) return false;
        HANDLE threads[]{
            CreateThread(nullptr,0,channelMain<rx>,this,0,nullptr),
            CreateThread(nullptr,0,channelMain<tx>,this,0,nullptr),
            device ? CreateThread(nullptr,0,pump,this,0,nullptr) : nullptr
        };
        bool ok = threads[0] && threads[1] && (!device || threads[2]);
        if (!ok) error="无法创建 VPN 工作线程";
        else ok=monitor(error);
        SetEvent(stop);
        if (device) tun_cancel(device);
        for (auto h : threads) if (h) {
            WaitForSingleObject(h,INFINITE);
            CloseHandle(h);
        }
        counters();
        return ok;
    }
    static DWORD WINAPI run(void* context) {
        auto& self = *static_cast<Session*>(context);
        loginSession = &self;
        std::string error;
        bool ok = self.connect(error);
        SetEvent(self.stop);
        self.closeLocal();
        // One cleanup path for disconnect, application exit and setup errors.
        // A transient channel reconnect never reaches this point.
        if (!self.authenticatedID.empty()) {
            bool confirmed = logout(self.gateway,self.authority,self.authenticatedID);
            self.log(confirmed ? "Logout confirmed" : "Logout unconfirmed");
        }
        {
            Exclusive guard(routeLock);
            reservations[self.slot] = nullptr;
        }
        loginSession = nullptr;
        self.wipe();
        if (!ok && !self.cancelled && !error.empty()) self.log("Session failed: %s",error.c_str());
        else self.log(self.cancelled?"Session cancelled":"Session ended");
        self.closeLog();
        if (!ok && !self.cancelled && !error.empty()) ui_error(self.slot,error.c_str());
        ui_status(self.slot,0,"");
        return 0;
    }
};
} // namespace ec

static bool validSlot(int slot) { return slot>=0 && slot<VPN_MAX_SESSIONS; }

extern "C" void vpn_shutdown(int slot) {
    if (!validSlot(slot)) return;
    ec::Session* s;
    {
        ec::Exclusive guard(ec::sessionLock);
        s = ec::sessions[slot];
        if (!s) return;
        ec::sessions[slot] = nullptr;
        s->cancel();
    }
    WaitForSingleObject(s->worker,INFINITE);
    delete s;
}
extern "C" void vpn_disconnect(int slot) {
    if (!validSlot(slot)) return;
    ec::Exclusive guard(ec::sessionLock);
    if (auto s = ec::sessions[slot]) s->cancel();
}
extern "C" void vpn_code(int slot,char* code) {
    if (!validSlot(slot)) return;
    if (!code || !*code) { vpn_disconnect(slot); return; }
    ec::Exclusive guard(ec::sessionLock);
    auto s = ec::sessions[slot];
    if (!s || s->stopped()) return;
    ec::Exclusive input(s->inputLock);
    if (!s->awaitingInput || !s->response.empty()) return;
    s->response = code;
    SetEvent(s->input);
}
static void startSession(int slot,char* host,int port,char* username,char* password,int tun,int proxyPort,int debug,
                         bool uni) {
    if (!validSlot(slot)) return;
    vpn_shutdown(slot);
    auto s = new(std::nothrow) ec::Session(slot);
    if (s && s->stop && s->input && s->changed && s->ready && s->queue.available) {
        s->uni = uni;
        s->gateway.host = host;
        s->port = port;
        s->account = username;
#ifdef _WIN32
        if (s->uni) s->password.reserve(std::strlen(password)+CRYPTPROTECTMEMORY_BLOCK_SIZE);
#else
        if (s->uni) s->password.reserve(std::strlen(password)+16);
#endif
        s->password = password;
        s->tun = tun;
        s->proxyPort = proxyPort;
        s->debug = debug;
        ec::Exclusive guard(ec::sessionLock);
        ec::sessions[slot] = s;
        s->worker = CreateThread(nullptr,0,ec::Session::run,s,0,nullptr);
        if (s->worker) return;
        ec::sessions[slot] = nullptr;
    }
    delete s;
    ui_error(slot,"无法创建 VPN 会话");
    ui_status(slot,0,"");
}

extern "C" void vpn_connect(int slot,char* host,int port,char* username,char* password,int tun,int proxyPort,int debug) {
    startSession(slot,host,port,username,password,tun,proxyPort,debug,false);
}
extern "C" void vpn_connect_uni(int slot,char* host,int port,char* username,char* password,int tun,int proxyPort,int debug) {
    startSession(slot,host,port,username,password,tun,proxyPort,debug,true);
}

#if !defined(EC_TEST) && defined(_WIN32)
#include "instance.hpp"

int WINAPI WinMain(HINSTANCE,HINSTANCE,LPSTR,int) {
    ec::AppInstance instance;
    if (!instance.start()) return 0;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2,2),&data)) return 1;
    ui_run();
    // Begin all logouts together, then join before tearing down Winsock.
    for (int slot=0; slot<VPN_MAX_SESSIONS; ++slot) vpn_disconnect(slot);
    for (int slot=0; slot<VPN_MAX_SESSIONS; ++slot) vpn_shutdown(slot);
    WSACleanup();
    return 0;
}
#endif
