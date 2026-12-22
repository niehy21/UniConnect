#include "session.hpp"
#include "transport.hpp"
#include "../../ui.h"
#include "../../tun.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#ifndef _WIN32
#include <sys/time.h>
#endif

void test_login();
void test_resources();
#ifdef _WIN32
void test_driver();
#endif
void test_proxy();
void test_univpn();

namespace {
#ifdef _WIN32
HANDLE logReader;
#else
FILE* logReader;
#endif

struct Client {
    int slot;
    HANDLE ready=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE finished=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE sendPacket=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    HANDLE packetReceived=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    HANDLE cancelled=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    volatile LONG failed{}, trusted{}, connected{}, reconnecting{};
    bool adapterOpen{}, routed{}, removed{}, allowed{}, autoPing{};
    bool legacy{};
    unsigned installed{}, reported{};
    std::string error;

    Client(int index): slot(index) {
        assert(ready && finished && sendPacket && packetReceived && cancelled);
    }
    ~Client() {
        for (auto event : {ready,finished,sendPacket,packetReceived,cancelled}) CloseHandle(event);
    }
    DWORD waitForLogin() {
        HANDLE events[]{ready,finished};
        return WaitForMultipleObjects(2,events,FALSE,10000);
    }
    void beginUni(int port,bool tun,int proxyPort) {
        char host[]="127.0.0.1", account[]="test%+&中文", password[]="fixture&+%";
        vpn_connect_uni(slot,host,port,account,password,tun,proxyPort,0);
    }
    void assertOnline() const {
        assert(trusted==1 && connected==1 && !reconnecting && !failed);
        assert(adapterOpen && routed && !removed && WaitForSingleObject(finished,0)==WAIT_TIMEOUT);
    }
    void roundTrip() const {
        assertOnline();
        SetEvent(sendPacket);
        assert(WaitForSingleObject(packetReceived,8000)==WAIT_OBJECT_0);
        assertOnline();
    }
    void stop() {
        vpn_disconnect(slot);
        assert(WaitForSingleObject(finished,3000)==WAIT_OBJECT_0 && !failed);
        vpn_shutdown(slot);
        assert(removed && !adapterOpen);
    }
};

Client clients[]{0,1};
Client& client(int slot) {
    assert(slot==0 || slot==1);
    return clients[slot];
}

void hello(ec::Profile profile) {
    // Collect only the initial public TLS record. This needs no network.
    mbedtls_ssl_context ctx;
    mbedtls_ssl_config cfg;
    assert(ec::Stream::configure(ctx,cfg,profile,"test.invalid")==0);
    std::vector<unsigned char> data;
    mbedtls_ssl_set_bio(&ctx,&data,
        [](void* p,const unsigned char* b,size_t n) {
            auto& out=*static_cast<std::vector<unsigned char>*>(p);
            out.insert(out.end(),b,b+n);
            return int(n);
        },
        [](void*,unsigned char*,size_t) { return MBEDTLS_ERR_SSL_WANT_READ; },nullptr);
    assert(mbedtls_ssl_handshake(&ctx)==MBEDTLS_ERR_SSL_WANT_READ);
    assert(data.size()>48 && data[0]==22 && data[5]==1 && data[9]==3);
    if (profile == ec::Profile::Tunnel) {
        unsigned char marker[32]={'L','3','I','P'};
        assert(data.size()>=84 && data[10]==2 && data[43]==32 && !memcmp(&data[44],marker,32));
        unsigned char suites[]={0,4,0,5,0,255,1,0};
        assert(!memcmp(&data[76],suites,sizeof(suites)));
    } else {
        assert(data[10]==3 && data[43]==0);
        int len=data[44]*256+data[45];
        assert(len>0 && data.size()>size_t(46+len));
        for(int i=0;i<len;i+=2) assert(data[46+i]!=0 || data[47+i]!=5);
    }
    mbedtls_ssl_free(&ctx);
    mbedtls_ssl_config_free(&cfg);
}

void protocol() {
    static_assert(ec::tunnelMtu(1500,false)==1380 && ec::safeMtu<=1444);
    static_assert(ec::tunnelMtu(1500,true)==1360);
    static_assert(ec::tunnelMtu(1444,false)==1324);
    static_assert(ec::tunnelMtu(0,false)==1380 && ec::tunnelMtu(9000,false)==1380);
    static_assert(ec::tunnelMtu(576,true)==576);
    ec::PathMtu first,second;
    auto sample = [&](unsigned estimate) { return first.current=first.sample(estimate,false); };
    assert(sample(1280)==1160 && second.current==1380);
    assert(sample(0)==1160 && sample(1500)==1160 && sample(1450)==1160);
    assert(sample(1450)==1330 && sample(1500)==1330 && sample(1500)==1380);
    hello(ec::Profile::Web);
    hello(ec::Profile::Agent);
    hello(ec::Profile::Tunnel);
    unsigned char token[48], req[64]{};
    memset(token,123,sizeof(token));
    ec::encodeRequest(req,0,token);
    assert(req[0]==0 && !memcmp(req+4,token,48) && ec::ipNumber(req+60)==0xffffffff);
    ec::encodeRequest(req,ec::rx,token,0x0a020304);
    assert(req[0]==6 && ec::ipNumber(req+60)==0x0403020a && !req[55]);
    unsigned delay = 0;
    for(unsigned n : {1,2,4,8,16,30,30}) assert((delay=ec::backoff(delay,0))==n);
    assert(ec::backoff(delay,30000)==1);
    struct Source {
        unsigned char bytes[44]{}; unsigned pos=0;
        bool readAll(unsigned char* data,int len) {
            while (pos<sizeof(bytes) && len>0) { *data++=bytes[pos++]; --len; }
            return !len;
        }
    } source;
    source.bytes[0]=source.bytes[20]=0x45;
    source.bytes[3]=20;
    source.bytes[23]=24;
    unsigned char packet[65535];
    assert(ec::readPacket(source,packet)==20);
    assert(ec::readPacket(source,packet)==24);
    source.pos=0;
    source.bytes[3]=19;
    assert(!ec::readPacket(source,packet));

    ec::PacketQueue q;
    assert(!q.add(req,64));
    q.enable(true);
    for(int i=0;i<256;++i) assert(q.add(req,64));
    assert(!q.add(req,64));
    q.enable(false);
    q.enable(true);
    ec::PacketQueue::Packet p;
    assert(!q.pop(p) && WaitForSingleObject(q.available,0)==WAIT_TIMEOUT);
    assert(q.add(req,64) && q.pop(p) && p.size==64 && !memcmp(p.data,req,64));
}

int bindLocal(SOCKET s,int port) {
    sockaddr_in a{};
    a.sin_family=AF_INET;
    a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    a.sin_port=htons(static_cast<u_short>(port));
#ifdef _WIN32
    BOOL exclusive=TRUE;
    assert(!setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<const char*>(&exclusive),sizeof(exclusive)));
#elif defined(__APPLE__)
    a.sin_len=sizeof(a);
#endif
    socklen_t n=sizeof(a);
    assert(!bind(s,reinterpret_cast<sockaddr*>(&a),n));
    assert(!getsockname(s,reinterpret_cast<sockaddr*>(&a),&n));
    return ntohs(a.sin_port);
}

int unusedPort() {
    SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    int port=bindLocal(s,0);
    closesocket(s);
    return port;
}

void checkSocks(int port) {
    SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    assert(s!=INVALID_SOCKET);
#ifdef _WIN32
    DWORD timeout=3000;
#else
    timeval timeout{3,0};
#endif
    assert(!setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout)));
    sockaddr_in addr{};
#ifdef __APPLE__
    addr.sin_len=sizeof(addr);
#endif
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=htons(static_cast<u_short>(port));
    assert(!connect(s,reinterpret_cast<sockaddr*>(&addr),sizeof(addr)));
    // Only negotiate the local SOCKS5 method. Never dial an external endpoint.
    char answer[2]{};
    assert(send(s,"\5\1\0",3,0)==3);
    assert(recv(s,answer,2,MSG_WAITALL)==2 && answer[0]==5 && answer[1]==0);
    closesocket(s);
}

void uniSession(int port,const char* mode) {
    const bool retry=!strcmp(mode,"uni-retry"), reject=!strcmp(mode,"uni-reject");
    const bool tun=retry || !strcmp(mode,"uni-tun");
    assert(tun || reject || !strcmp(mode,"uni-socks"));
    auto& s=client(0);
    s.autoPing=tun;
    const int proxyPort=tun ? 0 : unusedPort();
    s.beginUni(port,tun,proxyPort);
    DWORD first=s.waitForLogin();
    assert(s.trusted);
    if (reject) {
        assert(first==WAIT_OBJECT_0+1 && s.failed);
        assert(WaitForSingleObject(s.ready,0)==WAIT_TIMEOUT);
    } else {
        assert(first==WAIT_OBJECT_0 && !s.failed && s.adapterOpen==tun && s.routed==tun);
        if (tun) {
            assert(WaitForSingleObject(s.packetReceived,12000)==WAIT_OBJECT_0);
            vpn_disconnect(0);
        } else {
            checkSocks(proxyPort);
            vpn_shutdown(0); // exit while the UniVPN channels are still connected
        }
        assert(WaitForSingleObject(s.finished,3000)==WAIT_OBJECT_0 && !s.failed);
    }
    vpn_shutdown(0);
    assert(s.trusted==1 && s.connected==(reject ? 0 : retry ? 2 : 1) && s.reconnecting==retry);
    assert(!s.adapterOpen && s.removed==tun && !logReader);
}

void legacySession(int port,const char* mode) {
    auto& s=client(0);
    s.legacy=true;
    const bool reject=!strcmp(mode,"uni-legacy-reject") || !strcmp(mode,"uni-auto-empty");
    s.beginUni(port,true,0);
    if (reject) {
        assert(s.waitForLogin()==WAIT_OBJECT_0+1 && s.failed && !s.connected);
        vpn_shutdown(0);
        assert(!s.adapterOpen && !s.installed && !s.removed);
    } else {
        assert(s.waitForLogin()==WAIT_OBJECT_0);
        assert(s.installed==3);
        s.roundTrip();
        s.stop();
    }
    assert(s.trusted==1 && !s.reconnecting && !logReader);
}

void concurrent(int officePort,int labPort,bool overlap) {
    auto& office=client(0);
    auto& lab=client(1);
    office.beginUni(officePort,true,0);
    assert(office.waitForLogin()==WAIT_OBJECT_0);
    office.assertOnline();
    lab.beginUni(labPort,true,0);
    if (overlap) {
        assert(lab.waitForLogin()==WAIT_OBJECT_0+1 && lab.failed && lab.trusted==1);
        vpn_shutdown(1);
        assert(!lab.connected && !lab.adapterOpen && !lab.removed);
        assert(lab.error.find("路由")!=lab.error.npos && lab.error.find("冲突")!=lab.error.npos);
    } else {
        assert(lab.waitForLogin()==WAIT_OBJECT_0);
        lab.assertOnline();
        office.assertOnline();
        SetEvent(office.sendPacket);
        SetEvent(lab.sendPacket);
        const auto deadline=GetTickCount64()+8000;
        for (HANDLE reply : {office.packetReceived,lab.packetReceived}) {
            const auto now=GetTickCount64();
            assert(WaitForSingleObject(reply,now>=deadline?0:DWORD(deadline-now))==WAIT_OBJECT_0);
        }
        lab.stop();
    }
    // A fresh datagram must make the round trip on the original adapter.
    office.roundTrip();
    office.stop();
}

void mixed(int officePort,int labPort) {
    auto& office=client(0);
    auto& lab=client(1);
    int proxyPort=unusedPort();
    char host[]="127.0.0.1", account[]="test", password[]="fixture";
    vpn_connect(office.slot,host,officePort,account,password,1,proxyPort,0);
    assert(office.waitForLogin()==WAIT_OBJECT_0);
    office.assertOnline();
    lab.beginUni(labPort,true,0);
    assert(lab.waitForLogin()==WAIT_OBJECT_0);
    checkSocks(proxyPort);
    lab.roundTrip();
    office.assertOnline();
    office.stop(); // the gateway checks the authenticated EasyConnect logout
    lab.roundTrip();
    lab.stop();
}

std::string takeLog() {
    std::string log;
    char buf[1024];
#ifdef _WIN32
    DWORD n{};
    while (ReadFile(logReader,buf,sizeof(buf),&n,nullptr) && n) log.append(buf,n);
    CloseHandle(logReader);
#else
    // The writer is closed by vpn_shutdown. Its duplicate still shares
    // the file offset, so restart at the beginning before reading.
    std::rewind(logReader);
    while (size_t n=std::fread(buf,1,sizeof(buf),logReader)) log.append(buf,n);
    assert(!std::ferror(logReader));
    std::fclose(logReader);
#endif
    logReader=nullptr;
    return log;
}

void session(int port,const char* mode="socks") {
    bool tun=!strcmp(mode,"tun");
    bool partial=!strcmp(mode,"partial");
    bool timeout=!strcmp(mode,"timeout");
    auto& s=client(0);
    char host[]="127.0.0.1", password[]="fixture";
    std::string account="test\r\nuser%中文";
    if (partial || timeout) account += std::string("-")+mode;
    vpn_connect(0,host,port?port:unusedPort(),account.data(),password,tun,unusedPort(),port!=0);
    if (partial) {
        assert(WaitForSingleObject(s.finished,10000)==WAIT_OBJECT_0 && s.trusted && s.failed);
        assert(WaitForSingleObject(s.ready,0)==WAIT_TIMEOUT);
    } else if (port) {
        HANDLE events[]{s.ready,s.finished};
        assert(WaitForMultipleObjects(2,events,FALSE,20000)==WAIT_OBJECT_0);
        assert(s.trusted && !s.failed);
        assert(s.adapterOpen==tun && s.routed==tun);
    }
    auto before = GetTickCount64();
    if (tun) vpn_shutdown(0); // exit while still connected
    else if (!partial) vpn_disconnect(0);
    assert(WaitForSingleObject(s.finished,3000)==WAIT_OBJECT_0);
    vpn_shutdown(0);
    if (timeout) assert(GetTickCount64()-before>=1800 && GetTickCount64()-before<3000);
    assert(!s.adapterOpen && s.removed==tun);
    assert(bool(logReader)==bool(port));
    if (logReader) {
        const auto log=takeLog();
        assert(log.find("server=127.0.0.1:"+std::to_string(port))!=log.npos);
        assert(log.find("account=test  user%中文")!=log.npos);
        assert(log.find("Gateway peer=127.0.0.1")!=log.npos);
        assert((log.find("Virtual IP=10.222.0.2")!=log.npos)==!partial);
        assert((log.find("tunnel=1380 IPv4 TCP MSS=1340")!=log.npos)==!partial);
        assert((log.find("Route 192.0.2.42/32")!=log.npos)==tun);
        for (auto text : {"RX stream connected","TX stream connected","Tunnel connected","SOCKS5 listening"})
            assert((log.find(text)!=log.npos)==!partial);
        assert(log.find(timeout ? "Logout unconfirmed" : "Logout confirmed")!=log.npos);
        assert(log.find("Logout ")==log.rfind("Logout "));
        for (auto secret : {"fixture","svpn_password","TWFID","twfid=","0123456789abcdef","abcdef9876543210"})
            assert(log.find(secret)==log.npos);
    }
}
} // namespace

// The fixture owns a private log, independent of any user configuration.
namespace ec {
#ifdef _WIN32
HANDLE testLogSink() {
    HANDLE writer{};
    assert(!logReader && CreatePipe(&logReader,&writer,nullptr,65536));
    return writer;
}
#else
FILE* testLogSink() {
    assert(!logReader);
    FILE* writer=std::tmpfile();
    assert(writer);
    int fd=dup(fileno(writer));
    assert(fd>=0);
    logReader=fdopen(fd,"rb");
    assert(logReader);
    return writer;
}
#endif
}

// The two synthetic adapters use 10.222.0.2 and 10.222.0.3, respectively.
// Never install a test adapter or modify routes on the build host.
#ifdef _WIN32
extern "C" void* tun_open(HMODULE module,unsigned ip,unsigned mtu,char*,int) {
    // All real sessions in the multi-VPN tests must use one DLL mapping.
    static PVOID volatile first{};
    auto previous=InterlockedCompareExchangePointer(&first,module,nullptr);
    assert(module && (!previous || previous==module));
#else
extern "C" void* tun_open(unsigned ip,unsigned mtu,char*,int) {
#endif
    assert((ip==0x0ade0002 || ip==0x0ade0003) && mtu==1380);
    auto& s=client(int(ip-0x0ade0002));
    assert(!s.adapterOpen && !s.removed);
    s.adapterOpen=true;
    return &s;
}
extern "C" unsigned tun_set_mtu(void* t,unsigned mtu) {
    assert(static_cast<Client*>(t)->adapterOpen && mtu>=576 && mtu<=ec::safeMtu);
    return 0;
}
extern "C" int tun_route(void* t,unsigned ip,int bits,char*,int) {
    auto& s=*static_cast<Client*>(t);
    assert(s.adapterOpen && !s.routed);
    if (s.legacy) {
        constexpr ec::Prefix expected[]={{0xc000022a,32},{0xc6336400,24},{0xcb007112,32}};
        assert(s.installed<ARRAYSIZE(expected));
        assert(ip==expected[s.installed].ip && bits==expected[s.installed].bits);
    } else {
        assert(ip==0xc000022au+s.slot && bits==32);
    }
    ++s.installed;
    s.routed=s.installed==(s.legacy ? 3u : 1u);
    return 1;
}

// Keep legacy datagrams over 40 bytes, without requiring padding options.
static int packetLength(unsigned char (&packet)[44],bool legacy) {
    if (!legacy) return 32;
    packet[3]=44;
    packet[11]-=12;
    packet[25]=24;
    memcpy(packet+32,"-via-fixture",12);
    return 44;
}

extern "C" int tun_read(void* t,unsigned char* packet,int capacity) {
    auto& s=*static_cast<Client*>(t);
    if (!s.allowed) {
        HANDLE events[]{s.cancelled,s.sendPacket};
        DWORD event=WaitForMultipleObjects(2,events,FALSE,20000);
        if (event==WAIT_OBJECT_0) return 0;
        assert(event==WAIT_OBJECT_0+1);
    }
    // Each adapter first gets an unlisted destination, then its own /32.
    // Both datagrams use valid IPv4 checksums and never leave this fixture.
    unsigned char query[44]={
        0x45,0,0,32,0,0,0x40,0,64,17,0x6d,0xc3,10,222,0,2,192,0,2,42,
        0xc3,0x50,0,7,0,12,0,0,'p','i','n','g'
    };
    int target=s.allowed ? s.slot : 1-s.slot;
    query[15]+=s.slot;
    query[19]+=target;
    query[11]-=s.slot+target;
    const int length=packetLength(query,s.legacy);
    assert(capacity>=length);
    memcpy(packet,query,length);
    s.allowed=!s.allowed;
    return length;
}
extern "C" int tun_write(void* t,const unsigned char* packet,int n) {
    auto& s=*static_cast<Client*>(t);
    unsigned char reply[44]={
        0x45,0,0,32,0,0,0x40,0,64,17,0x6d,0xc3,192,0,2,42,10,222,0,2,
        0,7,0xc3,0x50,0,12,0,0,'p','o','n','g'
    };
    reply[15]+=s.slot;
    reply[19]+=s.slot;
    reply[11]-=2*s.slot;
    assert(n==packetLength(reply,s.legacy) && !memcmp(packet,reply,n));
    SetEvent(s.packetReceived);
    return n;
}
extern "C" void tun_cancel(void* t) { SetEvent(static_cast<Client*>(t)->cancelled); }
extern "C" void tun_close(void* t) {
    auto& s=*static_cast<Client*>(t);
    assert(s.adapterOpen && s.routed && WaitForSingleObject(s.cancelled,0)==WAIT_OBJECT_0);
    s.removed=true;
    s.adapterOpen=false;
}

extern "C" void ui_routes(int slot,int count,const char* text) {
    auto& s=client(slot);
    if (s.legacy) {
        assert(count==3 && !strcmp(text,"192.0.2.42/32, 198.51.100.0/24, 203.0.113.18/32"));
    } else {
        assert(count==1 && !strcmp(text,slot ? "192.0.2.43/32" : "192.0.2.42/32"));
    }
    ++s.reported;
}
extern "C" void ui_status(int slot,int n,const char* text) {
    auto& s=client(slot);
    if (n==2) {
        assert(s.reported==unsigned(s.connected+1));
        assert(!strcmp(text,slot ? "10.222.0.3" : "10.222.0.2"));
        InterlockedIncrement(&s.connected);
        if (s.autoPing) SetEvent(s.sendPacket);
        SetEvent(s.ready);
    }
    if (n==3) {
        assert(!s.autoPing || s.connected==1);
        InterlockedIncrement(&s.reconnecting);
    }
    if (n==0) SetEvent(s.finished);
}
extern "C" void ui_error(int slot,const char* msg) {
    std::fprintf(stderr,"Session %d error: %s\n",slot,msg);
    auto& s=client(slot);
    s.error=msg;
    InterlockedExchange(&s.failed,1);
}
extern "C" void ui_prompt(int,int) { assert(false); }
extern "C" void ui_confirm(int slot,const VpnCertificate* cert) {
    // Trust only the bundled upstream fixture certificate on loopback.
    assert(!strcmp(cert->host,"127.0.0.1") && cert->port>0);
    constexpr unsigned char expected[]={
        0x80,0xcb,0xc3,0x16,0xaa,0x58,0xf8,0xbe,0x72,0x2f,0xd2,0x6b,0x30,0x26,0xf0,0x77,
        0xe6,0x1c,0x82,0x39,0x85,0x99,0xf9,0xf7,0x19,0xea,0xde,0x4b,0xcd,0x98,0x17,0x3e};
    assert(!memcmp(cert->sha256,expected,sizeof(expected)));
    if (!cert->verified) InterlockedIncrement(&client(slot).trusted);
    char yes[]="yes";
    vpn_code(slot,yes);
}

int main(int argc,char** argv) {
#ifdef _WIN32
    WSADATA data{};
    assert(!WSAStartup(MAKEWORD(2,2),&data));
#endif
    if (argc>=2) {
        int port=atoi(argv[1]);
        assert(port>0 && port<=65535);
        const char* mode=argc==3 ? argv[2] : "socks";
        if (!strcmp(mode,"uni-multi") || !strcmp(mode,"uni-overlap") || !strcmp(mode,"uni-mixed")) {
            auto comma=strchr(argv[1],',');
            assert(comma);
            int second=atoi(comma+1);
            assert(second>0 && second<=65535 && second!=port);
            if (!strcmp(mode,"uni-mixed")) mixed(port,second);
            else concurrent(port,second,!strcmp(mode,"uni-overlap"));
        }
        else if (!strncmp(mode,"uni-legacy",10) || !strncmp(mode,"uni-auto",8))
            legacySession(port,mode);
        else if (!strncmp(mode,"uni-",4)) uniSession(port,mode);
        else session(port,mode);
        puts("Loopback gateway session passed");
    } else {
        protocol(); puts("TLS profiles, framing, retries and queues passed");
        test_univpn(); puts("UniVPN protocol passed");
        test_login(); puts("Login and agent HTTP passed");
        test_resources(); puts("Resources, route planning and packet policy passed");
        test_proxy(); puts("SOCKS5 and TCP stack passed");
#ifdef _WIN32
        test_driver(); puts("Embedded Wintun passed");
#endif
        session(0); puts("Session cancellation passed");
    }
#ifdef _WIN32
    WSACleanup();
#endif
}
