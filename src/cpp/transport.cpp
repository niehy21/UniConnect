#include "transport.hpp"
#include "login.hpp"
#ifdef _WIN32
#include <bcrypt.h>
#include <wincrypt.h>
#include <netioapi.h>
#else
#include "../macos/net.hpp"
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <mbedtls/sha256.h>
#ifdef __APPLE__
#include <Security/Security.h>
#include <sys/sockio.h>
#else
#include <sys/random.h>
#endif
#endif
#include <cstring>

namespace ec {
thread_local Gateway* loginGateway = nullptr;

static int randomBytes(void*, unsigned char* target, size_t count) {
#ifdef _WIN32
    return BCryptGenRandom(nullptr, target, ULONG(count), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#elif defined(__APPLE__)
    return SecRandomCopyBytes(kSecRandomDefault, count, target) == errSecSuccess ? 0 : -1;
#else
    while (count) {
        ssize_t n = getrandom(target, count, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        target += n;
        count -= size_t(n);
    }
    return 0;
#endif
}

static bool trusted(const std::string& host, const mbedtls_x509_crt* crt) {
#ifdef _WIN32
    WCHAR name[256];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host.c_str(), -1, name, 256)) return false;
    HCERTSTORE extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    if (!extra) return false;
    auto leaf = CertCreateCertificateContext(X509_ASN_ENCODING, crt->raw.p, crt->raw.len);
    for (auto ca = crt->next; ca; ca = ca->next)
        CertAddEncodedCertificateToStore(extra, X509_ASN_ENCODING, ca->raw.p, ca->raw.len,
                                         CERT_STORE_ADD_ALWAYS, nullptr);
    char server[] = szOID_PKIX_KP_SERVER_AUTH;
    char* usage = server;
    CERT_CHAIN_PARA params{};
    params.cbSize = sizeof(params);
    params.RequestedUsage.Usage = {1,&usage};
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    bool ok = false;
    if (leaf && CertGetCertificateChain(nullptr, leaf, nullptr, extra, &params,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, nullptr, &chain)) {
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
        ssl.cbSize = sizeof(ssl);
        ssl.dwAuthType = AUTHTYPE_SERVER;
        ssl.pwszServerName = name;
        CERT_CHAIN_POLICY_PARA policy{};
        policy.cbSize = sizeof(policy);
        policy.pvExtraPolicyPara = &ssl;
        CERT_CHAIN_POLICY_STATUS status{};
        status.cbSize = sizeof(status);
        ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status)
             && !status.dwError;
        CertFreeCertificateChain(chain);
    }
    if (leaf) CertFreeCertificateContext(leaf);
    CertCloseStore(extra, 0);
    return ok;
#elif defined(__APPLE__)
    if (host.empty()) return false;
    auto name = CFStringCreateWithCString(nullptr, host.c_str(), kCFStringEncodingUTF8);
    if (!name) return false;
    auto policy = SecPolicyCreateSSL(true, name);
    CFRelease(name);
    if (!policy) return false;
    auto chain = CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks);
    bool ok = chain != nullptr;
    for (auto item = crt; ok && item; item = item->next) {
        auto data = CFDataCreate(nullptr, item->raw.p, CFIndex(item->raw.len));
        auto cert = data ? SecCertificateCreateWithData(nullptr, data) : nullptr;
        if (data) CFRelease(data);
        if (!cert) { ok = false; break; }
        CFArrayAppendValue(chain, cert);
        CFRelease(cert);
    }
    SecTrustRef trust = nullptr;
    ok = ok && SecTrustCreateWithCertificates(chain, policy, &trust) == errSecSuccess &&
         SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess &&
         SecTrustEvaluateWithError(trust, nullptr);
    if (trust) CFRelease(trust);
    if (chain) CFRelease(chain);
    CFRelease(policy);
    return ok;
#else
    // No system trust backend on the portable test host.
    (void)host;
    (void)crt;
    return false;
#endif
}

bool Gateway::check(Profile profile, const mbedtls_x509_crt* crt) {
    if (!crt || !crt->raw.p) return false;
    std::array<unsigned char,32> digest{};
#ifdef _WIN32
    DWORD length = DWORD(digest.size());
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, crt->raw.p,
                               DWORD(crt->raw.len), digest.data(), &length)) return false;
#else
    if (mbedtls_sha256_ret(crt->raw.p, crt->raw.len, digest.data(), 0)) return false;
#endif
    auto& pin = profile == Profile::Tunnel ? dataPin : profile == Profile::Agent ? agentPin : webPin;
    if (pin != decltype(digest){}) return pin == digest;
    // On the first handshake of each channel consult any saved exception,
    // even when a replacement now chains to a system root. Later handshakes
    // and logout must match the live session pin without another prompt.
    const bool verified = webPin==digest || agentPin==digest || trusted(host,crt);
    if (confirm ? !confirm(profile,digest,verified) : !verified) return false;
    pin = digest;
    return true;
}

Stream::~Stream() { close(); }
void Stream::close() {
    if (fd != INVALID_SOCKET) closesocket(fd);
#ifdef _WIN32
    if (event) WSACloseEvent(event);
#else
    if (event) CloseHandle(event);
    blockedWrite = false;
#endif
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&cfg);
    fd = INVALID_SOCKET;
    event = nullptr;
    peerClosed = dialFailed = false;
    httpDeadline = 0;
}

static DWORD remaining(ULONGLONG deadline) {
    if (!deadline) return INFINITE;
    const auto now = GetTickCount64();
    return now >= deadline ? 0 : DWORD(deadline - now);
}

// Retain a single gateway address for the control, resource and data sockets.
// A new DNS answer must not move a reconnect onto a resource route.
bool Stream::dial(Gateway& g, ULONGLONG deadline) {
#ifdef _WIN32
    event = WSACreateEvent();
    if (!event) return false;
#endif
    const bool pinned = g.peer.ss_family != AF_UNSPEC;
    const auto count = pinned ? 1 : g.addresses.size();
    for (size_t i=0; i<count && WaitForSingleObject(stop,0)==WAIT_TIMEOUT; ++i) {
        const auto& target = pinned ? g.peer : g.addresses[i];
        fd = socket(target.ss_family, SOCK_STREAM, IPPROTO_TCP);
        if (fd == INVALID_SOCKET) continue;
#ifdef _WIN32
        WSAResetEvent(event);
        if (WSAEventSelect(fd, event, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE)) return false;
#else
        if (!posix::prepare(fd) || !(event = socketEvent(fd))) return false;
        socketInterest(event, false, true);
#endif
        int len = target.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        int status = connect(fd, reinterpret_cast<const sockaddr*>(&target), len);
        bool connected = !status;
#ifdef _WIN32
        if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
            HANDLE events[]{stop,event};
            WSANETWORKEVENTS net{};
            connected = WaitForMultipleObjects(2, events, FALSE, remaining(deadline)/(count-i)) == WAIT_OBJECT_0+1
                && WSAEnumNetworkEvents(fd, event, &net) == 0
                && (net.lNetworkEvents & FD_CONNECT) && !net.iErrorCode[FD_CONNECT_BIT];
        }
#else
        if (!connected && posix::connecting()) {
            HANDLE events[]{stop,event};
            connected = WaitForMultipleObjects(2, events, FALSE, remaining(deadline)/(count-i)) == WAIT_OBJECT_0+1
                && posix::connected(fd);
        }
        if (connected) socketInterest(event, true, false);
        else { CloseHandle(event); event = nullptr; }
#endif
        if (connected) {
            if (!pinned) g.peer = target;
            int on = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&on), sizeof(on));
            return true;
        }
        closesocket(fd);
        fd = INVALID_SOCKET;
    }
    return false;
}

int Stream::sendRaw(void* v,const unsigned char* data,size_t n) {
#ifdef _WIN32
    int rc = send(static_cast<Stream*>(v)->fd, reinterpret_cast<const char*>(data), int(n), 0);
    return rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_WRITE : rc;
#else
    int rc = int(send(static_cast<Stream*>(v)->fd, data, n, posix::sendFlags));
    return rc < 0 && posix::blocked() ? MBEDTLS_ERR_SSL_WANT_WRITE : rc;
#endif
}
int Stream::recvRaw(void* v,unsigned char* data,size_t n) {
    int rc = recv(static_cast<Stream*>(v)->fd, reinterpret_cast<char*>(data), int(n), 0);
#ifdef _WIN32
    return rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_READ : rc;
#else
    return rc < 0 && posix::blocked() ? MBEDTLS_ERR_SSL_WANT_READ : rc;
#endif
}

bool Stream::wait(ULONGLONG deadline, int pendingStatus) {
#ifdef _WIN32
    (void)pendingStatus;
#else
    socketInterest(event, pendingStatus == MBEDTLS_ERR_SSL_WANT_READ,
                    pendingStatus == MBEDTLS_ERR_SSL_WANT_WRITE);
#endif
    HANDLE handles[]{stop,event};
    return !peerClosed && WaitForMultipleObjects(2,handles,FALSE,remaining(deadline)) == WAIT_OBJECT_0+1
           && consumeEvent();
}

bool Stream::consumeEvent() {
#ifdef _WIN32
    WSANETWORKEVENTS net{};
    if (WSAEnumNetworkEvents(fd,event,&net)) return false;
    // A final record and FIN can arrive together. Allow buffered bytes to
    // drain, but never enter an idle wait after consuming the close event.
    if (net.lNetworkEvents & FD_CLOSE) peerClosed = true;
#endif
    return true;
}

int Stream::configure(mbedtls_ssl_context& ctx,mbedtls_ssl_config& conf,Profile profile,
                      const std::string& host) {
    const bool tunnel = profile == Profile::Tunnel;
    static const int api[] = {
        MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        MBEDTLS_TLS_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_RSA_WITH_AES_256_GCM_SHA384,
        MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        MBEDTLS_TLS_RSA_WITH_AES_128_CBC_SHA, MBEDTLS_TLS_RSA_WITH_AES_256_CBC_SHA, 0
    };
    static const int l3ip[] = { MBEDTLS_TLS_RSA_WITH_RC4_128_SHA, 0 };
    mbedtls_ssl_init(&ctx);
    mbedtls_ssl_config_init(&conf);
    int rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) return rc;
    mbedtls_ssl_conf_rng(&conf,randomBytes,nullptr);
    // Trust is checked against the system chain and the per-session pin
    // immediately after the handshake, before writing any application bytes.
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    int minor = tunnel ? MBEDTLS_SSL_MINOR_VERSION_2 : MBEDTLS_SSL_MINOR_VERSION_3;
    mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, minor);
    mbedtls_ssl_conf_max_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, minor);
    mbedtls_ssl_conf_ciphersuites(&conf, tunnel ? l3ip : api);
    if (tunnel) {
        mbedtls_ssl_conf_arc4_support(&conf, MBEDTLS_SSL_ARC4_ENABLED);
        mbedtls_ssl_conf_extended_master_secret(&conf, MBEDTLS_SSL_EXTENDED_MS_DISABLED);
    }
    if ((rc = mbedtls_ssl_setup(&ctx,&conf))) return rc;
    if (tunnel) {
        // Match the original client's 32-byte L3IP selector. The placeholder
        // has no negotiated suite, so this always requires a full handshake.
        mbedtls_ssl_session marker;
        mbedtls_ssl_session_init(&marker);
        marker.id_len = sizeof(marker.id);
        memcpy(marker.id, "L3IP", 4);
        rc = mbedtls_ssl_set_session(&ctx, &marker);
        mbedtls_ssl_session_free(&marker);
    } else if (profile == Profile::Web) {
        in_addr v4{}; in6_addr v6{};
        if (inet_pton(AF_INET,host.c_str(),&v4) != 1 && inet_pton(AF_INET6,host.c_str(),&v6) != 1)
            rc = mbedtls_ssl_set_hostname(&ctx,host.c_str());
    }
    return rc;
}

static bool pending(int rc) {
    return rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE;
}

int Stream::tryRead(unsigned char* data,int size) {
    int n = mbedtls_ssl_read(&ssl,data,size);
#ifndef _WIN32
    socketInterest(event, true, blockedWrite || n == MBEDTLS_ERR_SSL_WANT_WRITE);
#endif
    if (pending(n) && !peerClosed) return 0;
    return n > 0 ? n : -1;
}

int Stream::tryWrite(const unsigned char* data,int size) {
    int n = mbedtls_ssl_write(&ssl,data,size);
#ifndef _WIN32
    // A read follows every multiplexed write. Keep polling for a blocked
    // write even after that read also reports WANT_READ.
    blockedWrite = n == MBEDTLS_ERR_SSL_WANT_WRITE;
    socketInterest(event, true, blockedWrite);
#endif
    if (pending(n) && !peerClosed) return 0;
    return n > 0 ? n : -1;
}

bool Stream::open(Gateway& g, Profile profile, std::string& error, ULONGLONG deadline) {
    stop = g.stop;
    auto end = deadline ? deadline : GetTickCount64()+15000;
    if (!dial(g,end)) {
        dialFailed = true;
        error = "无法连接 VPN 网关，请检查地址和端口";
        return false;
    }
    int rc = configure(ssl,cfg,profile,g.host);
    if (!rc) {
        mbedtls_ssl_set_bio(&ssl,this,sendRaw,recvRaw,nullptr);
        do rc = mbedtls_ssl_handshake(&ssl); while (pending(rc) && remaining(end) && wait(end,rc));
    }
    if (rc) {
        dialFailed = pending(rc) || rc == -1 || rc == MBEDTLS_ERR_SSL_CONN_EOF;
        error = "VPN 网关 TLS 握手失败（" + std::to_string(rc) + "）";
        return false;
    }
    if (!g.check(profile,mbedtls_ssl_get_peer_cert(&ssl))) {
        error = "网关证书未获信任或已变更，请核实后重新连接";
        return false;
    }
    return true;
}
bool Stream::sessionID(unsigned char out[16]) const {
    auto session = mbedtls_ssl_get_session_pointer(&ssl);
    if (!session || session->id_len < 16) return false;
    memcpy(out, session->id, 16);
    return true;
}

uint32_t Stream::sourceIP() const {
    sockaddr_storage addr{};
    socklen_t size = sizeof(addr);
    if (!getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&size) && addr.ss_family == AF_INET)
        return ntohl(reinterpret_cast<const sockaddr_in*>(&addr)->sin_addr.s_addr);
    return 0;
}

unsigned Stream::pathMtu() const {
#ifdef _WIN32
    SOCKADDR_INET peer{}, source{};
    int len = sizeof(peer);
    if (getpeername(fd,reinterpret_cast<sockaddr*>(&peer),&len)) return 0;
    bool v6 = peer.si_family == AF_INET6;
    DWORD mtu = 0;
    len = sizeof(mtu);
    if (!getsockopt(fd,v6 ? IPPROTO_IPV6 : IPPROTO_IP,v6 ? IPV6_MTU : IP_MTU,
                    reinterpret_cast<char*>(&mtu),&len) && mtu) return mtu;

    // Providers without a socket MTU estimate can still report the actual
    // egress interface. Never use the default interface of a different VPN.
    MIB_IPFORWARD_ROW2 route{};
    if (GetBestRoute2(nullptr,0,nullptr,&peer,0,&route,&source)) return 0;
    MIB_IPINTERFACE_ROW row{};
    row.Family = peer.si_family;
    row.InterfaceLuid = route.InterfaceLuid;
    return GetIpInterfaceEntry(&row) ? 0 : row.NlMtu;
#else
    // Use the gateway socket's source to select its egress interface, not
    // the default route (which might belong to another active tunnel).
    sockaddr_storage source{};
    socklen_t size = sizeof(source);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&source), &size)) return 0;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list)) return 0;
    unsigned mtu = 0;
    for (auto p = list; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != source.ss_family) continue;
        if (source.ss_family == AF_INET) {
            const auto& a = *reinterpret_cast<const sockaddr_in*>(&source);
            const auto& b = *reinterpret_cast<const sockaddr_in*>(p->ifa_addr);
            if (a.sin_addr.s_addr != b.sin_addr.s_addr) continue;
        } else if (source.ss_family == AF_INET6) {
            const auto& a = *reinterpret_cast<const sockaddr_in6*>(&source);
            const auto& b = *reinterpret_cast<const sockaddr_in6*>(p->ifa_addr);
            if (!IN6_ARE_ADDR_EQUAL(&a.sin6_addr, &b.sin6_addr) ||
                (a.sin6_scope_id && a.sin6_scope_id != b.sin6_scope_id)) continue;
        } else continue;
        ifreq info{};
        if (!p->ifa_name || std::strlen(p->ifa_name) >= sizeof(info.ifr_name)) continue;
        std::strcpy(info.ifr_name, p->ifa_name);
        if (!ioctl(fd, SIOCGIFMTU, &info) && info.ifr_mtu > 0) mtu = unsigned(info.ifr_mtu);
        break;
    }
    freeifaddrs(list);
    return mtu;
#endif
}

int Stream::read(unsigned char* buf,int size,ULONGLONG deadline) {
    while (WaitForSingleObject(stop,0) == WAIT_TIMEOUT && remaining(deadline)) {
        int rc = mbedtls_ssl_read(&ssl,buf,size);
        if (!pending(rc)) return rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ? 0 : rc;
        if (!wait(deadline,rc)) break;
    }
    return -1;
}

bool Stream::readAll(unsigned char* buf,int size,ULONGLONG deadline) {
    while (size > 0) {
        int n = read(buf,size,deadline);
        if (n <= 0) return false;
        buf += n;
        size -= n;
    }
    return true;
}

bool Stream::write(const unsigned char* buf,int size,ULONGLONG deadline) {
    while (size > 0) {
        if (WaitForSingleObject(stop,0) != WAIT_TIMEOUT || !remaining(deadline)) return false;
        int n = mbedtls_ssl_write(&ssl,buf,size);
        if (pending(n)) {
            if (!wait(deadline,n)) return false;
            continue;
        }
        if (n <= 0) return false;
        buf += n;
        size -= n;
    }
    return true;
}

bool Stream::awaitOutput(HANDLE packets) {
    if (peerClosed) return false;
#ifndef _WIN32
    socketInterest(event, true, false);
#endif
    HANDLE events[]{stop,event,packets};
    for (;;) {
        DWORD rc = WaitForMultipleObjects(3,events,FALSE,INFINITE);
        if (rc == WAIT_OBJECT_0+2) return true;
        if (rc != WAIT_OBJECT_0+1) return false;
#ifdef _WIN32
        WSANETWORKEVENTS net{};
        if (WSAEnumNetworkEvents(fd,event,&net) || (net.lNetworkEvents & FD_CLOSE)) return false;
        if (net.lNetworkEvents & FD_READ)
#endif
        {
            unsigned char discard[1024];
            int n;
            do n = mbedtls_ssl_read(&ssl,discard,sizeof(discard)); while (n>0 && WaitForSingleObject(stop,0)==WAIT_TIMEOUT);
            if (!pending(n)) return false;
#ifndef _WIN32
            socketInterest(event, n == MBEDTLS_ERR_SSL_WANT_READ, n == MBEDTLS_ERR_SSL_WANT_WRITE);
#endif
        }
    }
}

int read_stream(void* stream, unsigned char* buf,int size) {
    auto& s = *static_cast<Stream*>(stream);
    int n = s.read(buf,size,s.httpDeadline);
    return n < 0 ? -1 : n;
}

bool request(bool agent,const std::string& raw,ConsumeHTTP consume,std::string& body,
             unsigned char sessionID[16],std::string& error) {
    Stream s;
    if (!loginGateway || !s.open(*loginGateway,agent?Profile::Agent:Profile::Web,error)) return false;
    s.httpDeadline = GetTickCount64()+30000;
    if (agent && (!sessionID || !s.sessionID(sessionID))) {
        error = "VPN 网关未提供资源会话标识";
        return false;
    }
    if (!s.write(reinterpret_cast<const unsigned char*>(raw.data()),int(raw.size()),s.httpDeadline)) {
        error = "向 VPN 网关发送请求失败";
        return false;
    }
    return consume(&s,body,error);
}
} // namespace ec
