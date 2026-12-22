// One-shot loopback fixture. This executable alone links the Mbed TLS public
// test certificate and test key. Never add it to a release or use real logins.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#else
#include "../../macos/platform.hpp"
#include "../../macos/net.hpp"
#include <sys/time.h>
#ifndef __APPLE__
#include <sys/random.h>
#endif
#endif
#include <mbedtls/certs.h>
#include <mbedtls/ssl.h>
#include <mbedtls/rsa.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

namespace {
using std::string;
constexpr char cookie[] = "0123456789abcdef";
constexpr char finalID[] = "abcdef9876543210";
constexpr char hex[] = "0123456789abcdef";

void check(bool ok, const char* phase, int rc = 0) {
    if (ok) return;
    std::fprintf(stderr, "Loopback fixture failed at %s (%d)\n", phase, rc);
    std::exit(1);
}
void tls(int rc, const char* where) { check(!rc, where, rc); }

int randomBytes(void*, unsigned char* out, size_t count) {
#ifdef _WIN32
    return BCryptGenRandom(nullptr, out, ULONG(count), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#elif defined(__APPLE__)
    arc4random_buf(out, count);
    return 0;
#else
    while (count) {
        ssize_t n = getrandom(out, count, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        out += n;
        count -= size_t(n);
    }
    return 0;
#endif
}

struct TestKey {
    mbedtls_x509_crt crt{};
    mbedtls_pk_context key{};
    string modulus;
    TestKey() {
        mbedtls_x509_crt_init(&crt);
        mbedtls_pk_init(&key);
        tls(mbedtls_x509_crt_parse_der(&crt, mbedtls_test_srv_crt_rsa_sha256_der,
                                      mbedtls_test_srv_crt_rsa_sha256_der_len), "test cert");
        tls(mbedtls_pk_parse_key(&key, mbedtls_test_srv_key_rsa_der, mbedtls_test_srv_key_rsa_der_len,
                                 nullptr, 0), "test key");
        unsigned char n[256];
        tls(mbedtls_rsa_export_raw(mbedtls_pk_rsa(crt.pk), n, sizeof(n), nullptr, 0, nullptr, 0,
                                   nullptr, 0, nullptr, 0), "login modulus");
        for (auto b : n) {
            modulus += hex[b >> 4];
            modulus += hex[b & 15];
        }
    }
    ~TestKey() {
        mbedtls_pk_free(&key);
        mbedtls_x509_crt_free(&crt);
    }
};

struct Listener {
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    unsigned port;
    explicit Listener(bool publish=true) {
        check(fd != INVALID_SOCKET, "socket");
#ifdef _WIN32
        BOOL exclusive = TRUE;
        check(!setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                          reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)), "exclusive");
#endif
        sockaddr_in addr{};
#ifdef __APPLE__
        addr.sin_len = sizeof(addr);
#endif
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* sa = reinterpret_cast<sockaddr*>(&addr);
        socklen_t size = sizeof(addr);
        check(!bind(fd, sa, size) && !getsockname(fd, sa, &size) && !listen(fd, 3), "bind");
        port = ntohs(addr.sin_port);
        if (publish) {
            std::printf("%u\n", port);
            std::fflush(stdout);
        }
    }
    ~Listener() { closesocket(fd); }
    SOCKET next() {
#ifdef _WIN32
        fd_set fds{};
        FD_SET(fd, &fds);
        timeval timeout{20, 0};
        check(select(0, &fds, nullptr, nullptr, &timeout) == 1, "accept timeout");
#else
        pollfd incoming{fd, POLLIN, 0};
        check(poll(&incoming, 1, 20000) == 1 && (incoming.revents & POLLIN), "accept timeout");
#endif
        sockaddr_in addr{};
        socklen_t size = sizeof(addr);
        SOCKET conn = accept(fd, reinterpret_cast<sockaddr*>(&addr), &size);
        check(conn != INVALID_SOCKET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "accept");
#ifdef _WIN32
        DWORD ioTimeout = 10000;
#else
        timeval ioTimeout{10, 0};
#endif
        for (int opt : {SO_RCVTIMEO, SO_SNDTIMEO})
            check(!setsockopt(conn, SOL_SOCKET, opt, reinterpret_cast<const char*>(&ioTimeout), sizeof(ioTimeout)),
                  "socket timeout");
        return conn;
    }
};

struct GatewayPair {
    Listener office{false}, lab{false};
    GatewayPair() {
        std::printf("%u,%u\n", office.port, lab.port);
        std::fflush(stdout);
    }
};

struct Connection {
    SOCKET fd;
    mbedtls_ssl_context ssl{};
    mbedtls_ssl_config conf{};
    bool tagged = false;
    static int sendBytes(void* p, const unsigned char* buf, size_t len) {
#ifdef _WIN32
        return send(static_cast<Connection*>(p)->fd, reinterpret_cast<const char*>(buf), int(len), 0);
#else
        return int(send(static_cast<Connection*>(p)->fd, buf, len, ec::posix::sendFlags));
#endif
    }
    static int readBytes(void* p, unsigned char* buf, size_t len) {
        return recv(static_cast<Connection*>(p)->fd, reinterpret_cast<char*>(buf), int(len), 0);
    }
    static int sessionLookup(void* p, mbedtls_ssl_session* s) {
        // Check the client's protocol selector without implementing a TLS parser.
        constexpr unsigned char marker[32] = {'L','3','I','P'};
        static_cast<Connection*>(p)->tagged =
            s->id_len == sizeof(marker) && !std::memcmp(s->id, marker, sizeof(marker));
        return 1; // No cached sessions on this test server.
    }
    Connection(Listener& listener, TestKey& key, bool tunnel) : fd(listener.next()) {
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        tls(mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT), "server defaults");
        mbedtls_ssl_conf_rng(&conf, randomBytes, nullptr);
        tls(mbedtls_ssl_conf_own_cert(&conf, &key.crt, &key.key), "server certificate");
        // Match only the client's existing wire profiles on the loopback socket.
        const int minor = tunnel ? MBEDTLS_SSL_MINOR_VERSION_2 : MBEDTLS_SSL_MINOR_VERSION_3;
        mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, minor);
        mbedtls_ssl_conf_max_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, minor);
        if (tunnel) {
            static const int profile[] = {MBEDTLS_TLS_RSA_WITH_RC4_128_SHA, 0};
            mbedtls_ssl_conf_ciphersuites(&conf, profile);
            mbedtls_ssl_conf_arc4_support(&conf, MBEDTLS_SSL_ARC4_ENABLED);
            mbedtls_ssl_conf_session_cache(&conf, this, sessionLookup, nullptr);
        }
        tls(mbedtls_ssl_setup(&ssl, &conf), "server setup");
        mbedtls_ssl_set_bio(&ssl, this, sendBytes, readBytes, nullptr);
        tls(mbedtls_ssl_handshake(&ssl), "handshake");
        check(tagged == tunnel, "L3IP marker");
    }
    ~Connection() {
        closesocket(fd);
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
    }
    void write(const void* src, size_t n) {
        auto* buf = static_cast<const unsigned char*>(src);
        while (n) {
            int count = mbedtls_ssl_write(&ssl, buf, n);
            check(count > 0, "TLS write", count);
            n -= count;
            buf += count;
        }
    }
    void http(const string& body) {
        // Split even a single HTTP header across records.
        write(body.data(), 7);
        write(body.data() + 7, body.size() - 7);
    }
    string headers(unsigned count) {
        string request;
        for (;;) {
            unsigned char buf[2048];
            int n = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
            check(n > 0 && request.size() + size_t(n) <= 16384, "HTTP read", n);
            request.append(reinterpret_cast<const char*>(buf), n);
            auto end = request.find("\r\n\r\n");
            if (end == string::npos) continue;
            if (count == 2 && request.find("\r\n\r\n", end + 4) == string::npos) continue;
            auto length = request.find("Content-Length: ");
            if (length != string::npos && length < end) {
                auto bytes = std::strtoul(request.c_str() + length + 16, nullptr, 10);
                check(bytes <= 8192, "HTTP size");
                if (request.size() < end + 4 + bytes) continue;
            }
            return request;
        }
    }
    int frame(const string& token, bool query) {
        unsigned char buf[64]{};
        size_t received = 0;
        while (received < sizeof(buf)) {
            int n = mbedtls_ssl_read(&ssl, buf + received, sizeof(buf) - received);
            check(n > 0, "tunnel request", n);
            received += n;
        }
        constexpr unsigned char ip[4] = {2,0,222,10};
        constexpr unsigned char wildcard[4] = {255,255,255,255};
        check(!std::memcmp(buf + 4, token.data(), 48) &&
              !std::memcmp(buf + 60, query ? wildcard : ip, 4), "token and IP ordering");
        if (query) {
            check(!buf[0], "query opcode");
            const unsigned char reply[] = {0,0,0,0,10,222,0,2};
            write(reply, 3);
            write(reply + 3, sizeof(reply) - 3);
        } else {
            check(buf[0] == 5 || buf[0] == 6, "stream opcode");
            unsigned char ack = buf[0] == 6 ? 1 : 2;
            write(&ack, 1);
        }
        return buf[0];
    }
    void expectDisconnect() {
        unsigned char b;
        int rc = mbedtls_ssl_read(&ssl, &b, 1);
        check(rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY, "disconnect", rc);
    }
};

string httpOK(const string& body) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

// Independent UniVPN peers. The fixture uses only the public test key above.
namespace uni {
using namespace std::string_literals;
const string marker = "\xc1\x92\xa4\xd6\x01"s;

string read(Connection& link, size_t len, bool allowClose = false) {
    string bytes(len, '\0');
    for (size_t pos = 0; pos < len;) {
        int n = mbedtls_ssl_read(&link.ssl, reinterpret_cast<unsigned char*>(bytes.data()+pos), len-pos);
        if (allowClose && !pos && (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)) return {};
        check(n > 0, "UniVPN TLS read", n);
        pos += size_t(n);
    }
    return bytes;
}

// A second simulated gateway can keep this peer idle across timer ticks.
// While awaiting application data or EOF, ignore only valid keepalives.
string receive(Connection& link, int cmd, int heartbeat = -1) {
    for (;;) {
        string header = read(link, 8, cmd < 0);
        if (header.empty()) return {};
        check(header.compare(0, 5, marker) == 0, "NEM marker");
        auto len = 256u * static_cast<unsigned char>(header[6]) + static_cast<unsigned char>(header[7]);
        auto body = read(link, len);
        int actual = static_cast<unsigned char>(header[5]);
        if (actual == cmd) return body;
        check(actual == heartbeat && len == (actual == 6 ? 36u : 0u), "NEM command", actual);
    }
}

string sized(const string& bytes) {
    return string{char(bytes.size() >> 8), char(bytes.size())} + bytes;
}

string frame(unsigned char cmd, const string& bytes) {
    return marker + char(cmd) + sized(bytes);
}

void split(Connection& link, const string& bytes) {
    // Break up the magic, the 16-bit length and the payload across TLS records.
    check(bytes.size() >= 9, "fixture reply size");
    link.write(bytes.data(), 3);
    link.write(bytes.data()+3, 4);
    link.write(bytes.data()+7, 2);
    if (bytes.size() > 9) link.write(bytes.data()+9, bytes.size()-9);
}

bool legacyMode(const string& mode) {
    return mode == "uni-legacy" || mode == "uni-legacy-reject" ||
           mode == "uni-auto" || mode == "uni-auto-empty";
}

void legacySiteReply(Connection& link) {
    unsigned char reply[16+776] = {
        0xfe,0xfc,0xef,0xbe,0xc1,0x92,0xa4,0xd6,
        0x00,0xff,0xff,0xff,0x00,0x1d,0x03,0x08
    };
    // Fragment the magic, length and body across TLS records.
    link.write(reply, 3);
    link.write(reply+3, 12);
    link.write(reply+15, 257);
    link.write(reply+272, sizeof(reply)-272);
}

// The legacy protocol uses three TLS connections in sequence: site selection,
// a binary reply to an HTTP request, then one multiplexed control/data link.
const string uid = "\x12\x34\x56\x78"s;
const string legacyPrefix = "\xfe\xfc\xef\xbe\xc1\x92\xa4\xd6"s + uid;

void legacyLogin(Listener& listener, TestKey& key, bool reject) {
    Connection web(listener, key, false);
    const string request = web.headers(1);
    const string path = "GET /netextension/netextensionlogin.html?SelectLanguage=0"
                        "&UserName=test%25%2B%26%E4%B8%AD%E6%96%87&Password=fixture%26%2B%25&MacAddress=";
    const auto mac = path.size();
    check(request.find(path) == 0 &&
          request.find_first_not_of("0123456789ABCDEF", mac) == mac+12 &&
          request.find("&SVN_Seco_AaA=1 HTTP/1.", mac+12) == mac+12 &&
          request.find("\r\nHost: 127.0.0.1:" + std::to_string(listener.port) + "\r\n") != string::npos,
          "CSWM GET, URL escaping, device ID and Host");
    string reply(48, '\0');
    std::memset(reply.data(), 0xf0, 4);
    if (reject) std::memset(reply.data()+4, 0xff, 4);
    reply.replace(44, 4, uid);
    web.write(reply.data(), 3);
    web.write(reply.data()+3, 4);
    web.write(reply.data()+7, reply.size()-7);
    web.expectDisconnect();
}

string legacyReceive(Connection& link, unsigned cmd) {
    string head = read(link, 16);
    check(head.compare(0, 12, legacyPrefix) == 0 && head[12] == 0 && head[13] == char(cmd),
          "legacy session ID and command", cmd);
    return read(link, 256u * static_cast<unsigned char>(head[14]) + static_cast<unsigned char>(head[15]));
}

string legacyFrame(unsigned cmd, const string& body) {
    string bytes = legacyPrefix + '\0' + char(cmd) + sized(body);
    if (cmd == 6) std::swap(bytes[14], bytes[15]); // ACL reply alone uses little-endian length
    return bytes;
}

void legacyWrite(Connection& link, const string& bytes) {
    // Fragment the header including the length, but allow several complete
    // frames in the last record to exercise the buffered TLS read path.
    link.write(bytes.data(), 5);
    link.write(bytes.data()+5, 10);
    link.write(bytes.data()+15, bytes.size()-15);
}

void legacySession(Listener& listener, TestKey& key, const string& mode) {
    const bool reject = mode == "uni-legacy-reject", empty = mode == "uni-auto-empty";
    legacyLogin(listener, key, reject);
    if (reject) return;
    Connection link(listener, key, false);
    check(legacyReceive(link, 6) == string(4, '\0'), "legacy ACL request");
    auto ack=legacyFrame(6, string(mode=="uni-legacy" ? 12 : 20, '\0'));
    if (mode=="uni-auto") std::swap(ack[14],ack[15]); // big-endian variant
    legacyWrite(link, ack);
    check(legacyReceive(link, 3).empty(), "legacy REQVIP request");
    string vip(188, '\0');
    vip.replace(0, 8, "\x0a\xde\0\2\xff\xff\xff\xff"s);
    vip[23] = 1; // big-endian route type at offset 20
    if (!empty) {
        vip[187] = 3;
        vip += "\xc0\0\2\x2a\xff\xff\xff\xff\0\0\0\0"s;
        vip += "\xc6\x33\x64\0\xff\xff\xff\0\0\0\0\0"s;
        vip += "\xcb\0\x71\x12\xff\xff\xff\xff\0\0\0\0"s;
    }
    legacyWrite(link, legacyFrame(3, vip));
    if (empty) return link.expectDisconnect();

    string frames = legacyFrame(7, {});
    string packet = legacyReceive(link, 2);
    check(packet.size() == 44 && packet.substr(12, 8) == "\x0a\xde\0\2\xc0\0\2\x2a"s &&
          packet.substr(28) == "ping-via-fixture", "legacy outbound IPv4");
    for (int i = 0; i < 4; ++i) std::swap(packet[12+i], packet[16+i]);
    for (int i = 0; i < 2; ++i) std::swap(packet[20+i], packet[22+i]);
    packet.replace(28, 4, "pong");
    string unlisted = packet;
    unlisted[15] = 43;
    unlisted[11] = char(0xb6); // update the IPv4 header checksum
    frames += legacyFrame(2, unlisted) + legacyFrame(2, packet);
    check(legacyReceive(link, 7).empty(), "legacy keepalive");
    legacyWrite(link, frames);
    link.expectDisconnect();
}

struct Peer {
    Connection control;
    std::unique_ptr<Connection> data;
    bool secondary;
    string token = "0123456789abcdef\0bcdef9876543210"s;

    Peer(Listener& listener, TestKey& key, const string& mode, bool second=false, bool drop=false)
        : control(listener, key, false), secondary(second) {
        string domain = "127.0.0.1";
        domain.resize(256, '\0');
        const string first = "\xfe\xfc\xef\xbe\xc1\x92\xa4\xd6\0\0\0\0\0\x1d\x01\x44"s
                           + string(64, '\0') + domain + "\0\x01\0\0"s;
        check(read(control, 340) == first, "FirstConnect domain and padding");
        if (legacyMode(mode)) {
            legacySiteReply(control);
            return; // never send credentials on the site-selection channel
        }
        split(control, frame(0, string(4, '\0')));
        const string auth = domain + string(4, '\0')
                          + "\0\1"s + sized("test%25%2B%26中文\0"s)
                          + "\0\2"s + sized("fixture%26%2B%25\0"s)
                          + "\0\3"s + sized("8EC5-A8FD-9FF8");
        check(receive(control, 1) == auth, "UniVPN auth domain, escaping and device ID");
        if (mode == "uni-reject") {
            split(control, frame(1, "\0\0\0\x05\0\0\0\0"s));
            return;
        }
        // Sessions must not reuse another gateway's token.
        if (drop) token[0] = 'X';
        if (secondary) token[0] = 'B';
        split(control, frame(1, string(8, '\0') + "\0\7\0\1x\0\3"s + sized(token)));
        check(receive(control, 3) == token, "REQVIP token");
        auto vip = string(4, '\0') + "\0\1\0\5\x0a\xde\0"s + char(secondary ? 3 : 2) + '\0';
        vip += secondary && mode != "uni-overlap" ? "\0\6\0\5\xc0\0\2\x2b\x20"s
                                                 : "\0\5\0\5\xc0\0\2\x2a\x20"s;
        split(control, frame(3, vip));
        data = std::make_unique<Connection>(listener, key, false);
        check(receive(*data, 0x64) == token, "DATA_CONNECT token");
        split(*data, frame(0x64, "\0"s));
    }

    string ping() {
        string packet = receive(*data, 0x66, 0x65);
        const auto ips = secondary ? "\x0a\xde\0\3\xc0\0\2\x2b"s : "\x0a\xde\0\2\xc0\0\2\x2a"s;
        check(packet.size() == 40 && packet.substr(0, 8) == string(8, '\0') &&
              packet.substr(20, 8) == ips && packet.substr(36) == "ping", "outbound IPv4");
        return packet;
    }

    void heartbeats() {
        string tick = receive(control, 6);
        check(tick.size() == 36 && tick.compare(0, 32, token) == 0, "control heartbeat token");
        unsigned elapsed = 0;
        for (unsigned char c : tick.substr(32)) elapsed = elapsed * 256 + c;
        check(elapsed > 0 && elapsed < 10000, "control elapsed milliseconds");
        split(control, frame(6, string(4, '\0')));
        check(receive(*data, 0x65).empty(), "data heartbeat");
    }

    void echo(bool checkTimers=false) {
        auto packet = ping();
        if (checkTimers) heartbeats();

        // Reverse addresses and ports. The UDP checksum is zero, and the
        // IPv4 header checksum stays valid when the addresses are swapped.
        for (int i = 0; i < 4; ++i) std::swap(packet[20+i], packet[24+i]);
        for (int i = 0; i < 2; ++i) std::swap(packet[28+i], packet[30+i]);
        packet.replace(36, 4, "pong");
        // Coalesce a keepalive ACK, a packet from the other gateway's /32
        // (which must never reach this adapter), and the expected reply.
        string unlisted = packet;
        unlisted[8+15] = secondary ? 42 : 43;
        unlisted[8+11] = char(0xc2);
        split(*data, frame(0x65, {}) + frame(0x66, unlisted) + frame(0x66, packet));
    }

    void expectDisconnect() {
        // A rejected FirstConnect must be followed immediately by EOF,
        // with no AUTH bytes or other application traffic.
        if (!data) return control.expectDisconnect();
        receive(*data, -1, 0x65);
        receive(control, -1, 6);
    }
};

void exercise(const string& mode) {
    TestKey key;
    if (mode == "uni-multi" || mode == "uni-overlap") {
        GatewayPair pair;
        Peer office(pair.office, key, mode);
        Peer lab(pair.lab, key, mode, true);
        if (mode == "uni-multi") {
            office.echo();
            lab.echo();
        }
        lab.expectDisconnect();
        office.echo(); // must still work after the other tab closes or fails
        office.expectDisconnect();
    } else {
        Listener listener;
        if (mode == "uni-retry") {
            Peer transient(listener, key, mode, false, true);
            transient.ping(); // lose both TLS channels before the reply
        }
        {
            Peer client(listener, key, mode);
            if (mode == "uni-tun" || mode == "uni-retry") client.echo(true);
            client.expectDisconnect();
        }
        if (legacyMode(mode)) legacySession(listener, key, mode);
    }
    std::fprintf(stderr, "UniVPN %s and disconnect passed\n", mode.c_str());
}
} // namespace uni

void exercise(Listener& listener, Listener* companion = nullptr) {
    TestKey key;
    std::unique_ptr<uni::Peer> lab;
    bool partial = false, stall = false;
    {
        Connection web(listener, key, false);
        check(web.headers(1).find("GET /por/login_auth.csp?apiversion=1 ") == 0, "login GET");
        web.http(httpOK(string("<TwfID>") + cookie + "</TwfID><RSA_ENCRYPT_KEY>" +
                        key.modulus + "</RSA_ENCRYPT_KEY><CSRF_RAND_CODE>fixture</CSRF_RAND_CODE>"));
    }
    {
        Connection auth(listener, key, false);
        string req = auth.headers(1);
        partial = req.find("-partial&") != string::npos;
        stall = req.find("-timeout&") != string::npos;
        check(req.find("POST /por/login_psw.csp?") == 0 &&
              req.find(string("Cookie: TWFID=") + cookie + "\r\n") != string::npos &&
              req.find("svpn_name=") != string::npos && req.find("svpn_password=") != string::npos &&
              req.find("svpn_req_randcode=fixture") != string::npos, "login POST");
        auth.http(httpOK(string("<Result>1</Result><TwfID>") + finalID + "</TwfID>"));
    }
    string token;
    {
        Connection agent(listener, key, false);
        auto* session = mbedtls_ssl_get_session_pointer(&agent.ssl);
        check(session && session->id_len >= 16, "server session");
        for (int i = 0; i < 16; ++i) {
            token += hex[session->id[i] >> 4];
            token += hex[session->id[i] & 15];
        }
        token[31] = 0;
        token += finalID;
        string req = agent.headers(2);
        auto split = req.find("\r\n\r\nGET /por/rclist.csp ");
        string cookieLine = string("Cookie: TWFID=") + finalID + "\r\n";
        check(req.find("GET /por/conf.csp ") == 0 && split != string::npos &&
              req.find(cookieLine) < split && req.find(cookieLine, split) != string::npos, "resource GETs");
        if (partial) agent.http("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        else agent.http(httpOK("<Config/>") + httpOK(
                R"(<Resource><Rcs><Rc type="2" proto="0" host="192.0.2.42" port="22"/></Rcs></Resource>)"));
    }
    if (!partial) {
        std::fprintf(stderr, "Loopback login and agent session passed\n");
        Connection query(listener, key, true);
        query.frame(token, true);
        Connection first(listener, key, true);
        int op = first.frame(token, false);
        Connection second(listener, key, true);
        check(second.frame(token, false) != op, "independent RX/TX");
        std::fprintf(stderr, "Loopback query and RX/TX handshakes passed\n");
        if (companion) {
            lab = std::make_unique<uni::Peer>(*companion, key, "uni-mixed", true);
            lab->echo();
        }
        first.expectDisconnect();
        second.expectDisconnect();
        query.expectDisconnect();
    }
    Connection logout(listener, key, false);
    string request = logout.headers(1);
    check(request.find("GET /por/logout.csp HTTP/1.1\r\n") == 0 &&
          request.find(string("Cookie: TWFID=") + finalID + "\r\n") != string::npos &&
          request.find(finalID) == request.rfind(finalID) &&
          request.find(cookie) == string::npos, "authenticated logout");
    if (!stall) logout.http(httpOK("<Auth><ErrorCode>1</ErrorCode></Auth>"));
    logout.expectDisconnect();
    std::fprintf(stderr, "Loopback logout %s passed\n", partial ? "after setup error" :
                 stall ? "deadline" : "after tunnel disconnect");
    if (lab) {
        lab->echo();
        lab->expectDisconnect();
        std::fprintf(stderr, "UniVPN remained online across EasyConnect logout\n");
    }
}
} // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA ws{};
    check(!WSAStartup(MAKEWORD(2,2), &ws), "WSAStartup");
#endif
    if (argc == 2 && !std::strcmp(argv[1], "uni-mixed")) {
        GatewayPair pair;
        exercise(pair.office, &pair.lab);
    } else if (argc == 2 && !std::strncmp(argv[1], "uni-", 4)) uni::exercise(argv[1]);
    else {
        Listener listener;
        exercise(listener);
    }
#ifdef _WIN32
    WSACleanup();
#endif
}
