#include "proxy.hpp"
#include <cassert>
#include <cstring>

namespace {
using Byte = unsigned char;
constexpr uint32_t localIP = 0x0a000001;
struct Echo {
    ec::Proxy proxy;
    volatile LONG sent = 0, decisions = 0;
    uint32_t next = 0;
    unsigned mtu = ec::safeMtu;
};

void set16(Byte* b, unsigned x) {
    b[0] = static_cast<Byte>(x >> 8);
    b[1] = static_cast<Byte>(x);
}

void set32(Byte* b, uint32_t x) {
    set16(b, x >> 16);
    set16(b + 2, x);
}

unsigned sum(const Byte* b, int n, unsigned total = 0) {
    for (int i = 0; i < n; i += 2) total += (b[i] << 8) | (i + 1 < n ? b[i + 1] : 0);
    while (total > 65535) total = (total & 65535) + (total >> 16);
    return total ^ 65535;
}

// A minimal in-memory peer. No VPN login, Wintun or external connection.
bool echoPacket(void* context, const Byte* p, size_t n) {
    auto& echo = *static_cast<Echo*>(context);
    assert(n >= 40 && n <= echo.mtu && p[0] == 0x45 && p[9] == IPPROTO_TCP);
    assert(std::memcmp(p + 12, "\12\0\0\1\12\0\0\2", 8) == 0);
    assert(p[22] == 0 && p[23] == 22);
    InterlockedIncrement(&echo.sent);
    const int offset = 20 + ((p[32] >> 4) * 4);
    assert(offset <= static_cast<int>(n));
    const int data = static_cast<int>(n) - offset;
    const bool syn = !!(p[33] & 2), fin = !!(p[33] & 1);
    if ((!syn && !fin && !data) || (p[33] & 4)) return true;
    if (syn) {
        assert(offset>=44 && p[40]==2 && p[41]==4);
        assert(p[42]*256u+p[43]==echo.mtu-40);
    }
    Byte out[ec::maxPacketSize]{};
    out[0] = 0x45;
    set16(out + 2, 40 + data);
    out[8] = 64;
    out[9] = IPPROTO_TCP;
    std::memcpy(out + 12, p + 16, 4);
    std::memcpy(out + 16, p + 12, 4);
    set16(out + 10, sum(out, 20));
    std::memcpy(out + 20, p + 22, 2);
    std::memcpy(out + 22, p + 20, 2);
    uint32_t seq;
    std::memcpy(&seq, p + 24, 4);
    if (syn) echo.next = 12345;
    set32(out + 24, echo.next);
    echo.next += data + syn + fin;
    set32(out + 28, ntohl(seq) + data + syn + fin);
    out[32] = 0x50;
    out[33] = 0x10 | (syn ? 2 : 0) | (fin ? 1 : 0);
    set16(out + 34, 65535);
    std::memcpy(out + 40, p + offset, data);
    set16(out + 36, sum(out + 12, 28 + data, IPPROTO_TCP + 20 + data));
    echo.proxy.receive(out, 40 + data);
    return true;
}

void logDecision(void* context, const char*, unsigned, uint32_t vpn, const sockaddr_storage* direct, unsigned result) {
    assert(!result && (vpn ? vpn == localIP + 1 && !direct : direct != nullptr));
    InterlockedIncrement(&static_cast<Echo*>(context)->decisions);
}

SOCKET localListener(sockaddr_in& addr) {
    addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    socklen_t len = sizeof(addr);
    assert(s != INVALID_SOCKET);
    assert(bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    assert(listen(s, 4) == 0);
    return s;
}

void expect(SOCKET s, const char* text, int n) {
    char buf[1024];
    assert(n <= static_cast<int>(sizeof(buf)));
    assert(recv(s, buf, n, MSG_WAITALL) == n && std::memcmp(buf, text, n) == 0);
}

SOCKET client(sockaddr_in addr) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(s != INVALID_SOCKET);
#ifdef _WIN32
    DWORD timeout = 8000;
#else
    timeval timeout{8,0};
#endif
    assert(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout)) == 0);
    assert(connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(send(s, "\5\1\0", 3, 0) == 3);
    expect(s, "\5\0", 2);
    return s;
}

void direct(sockaddr_in addr, sockaddr_in dest, SOCKET service) {
    SOCKET s = client(addr);
    char req[] = "\5\1\0\1\177\0\0\1\0\0ok";
    std::memcpy(req + 8, &dest.sin_port, 2);
    assert(send(s, req, 12, 0) == 12);
    expect(s, "\5\0\0\1\0\0\0\0\0\0", 10);
    SOCKET peer = accept(service, nullptr, nullptr);
    assert(peer != INVALID_SOCKET);
    expect(peer, "ok", 2);
    assert(send(peer, "hello", 5, 0) == 5);
    expect(s, "hello", 5);
    closesocket(peer);
    closesocket(s);
}

void simultaneous(const ec::Resources& rules, sockaddr_in dest, SOCKET service) {
    // Two independent TCP interfaces can see the same virtual IP and server.
    // The TUN proxies perform only direct loopback dials in this test.
    Echo sessions[4];
    HANDLE stop[4]{}, ready[4]{};
    sockaddr_in addr[4]{};
    std::string error;
    for (int i = 0; i < 4; ++i) {
        stop[i] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ready[i] = CreateEventW(nullptr, TRUE, TRUE, nullptr);
        closesocket(localListener(addr[i]));
        auto& s = sessions[i];
        if (i==1) s.mtu = ec::tunnelMtu(1280,false);
        if (i == 1) {
            assert(!s.proxy.start(ntohs(addr[0].sin_port), false, localIP, rules, stop[i], ready[i],
                                  &s, echoPacket, error, logDecision));
            assert(error.find(std::to_string(ntohs(addr[0].sin_port))) != error.npos);
        }
        assert(s.proxy.start(ntohs(addr[i].sin_port), i >= 2, localIP, rules, stop[i], ready[i],
                             &s, echoPacket, error, logDecision, s.mtu));
        assert(error.empty());
    }
    SOCKET vpn[2]{};
    const char req[] = "\5\1\0\1\12\0\0\2\0\26";
    for (int i = 0; i < 2; ++i) {
        vpn[i] = client(addr[i]);
        assert(send(vpn[i], req, 10, 0) == 10);
        expect(vpn[i], "\5\0\0\1\0\0\0\0\0\0", 10);
        assert(sessions[i].decisions == 1 && sessions[i].sent > 0);
        assert(send(vpn[i], i ? "BB" : "AA", 2, 0) == 2);
    }
    expect(vpn[1], "BB", 2);
    expect(vpn[0], "AA", 2);
    direct(addr[2], dest, service);
    direct(addr[3], dest, service);
    for (auto& s : sessions) assert(s.decisions == 1);
    for (int i : {0, 2}) {
        SetEvent(stop[i]);
        sessions[i].proxy.close();
    }
    closesocket(vpn[0]);
    // Closing either type of proxy must not tear down the other connections.
    assert(send(vpn[1], "still here", 10, 0) == 10);
    expect(vpn[1], "still here", 10);
    direct(addr[3], dest, service);
    assert(sessions[3].decisions == 2 && !sessions[2].sent && !sessions[3].sent);
    closesocket(vpn[1]);
    for (int i = 0; i < 4; ++i) {
        sessions[i].proxy.close();
        CloseHandle(ready[i]);
        CloseHandle(stop[i]);
    }
}

} // namespace

void test_proxy() {
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    assert(stop && ready);
    std::string error;
    ec::Resources r;
    assert(r.parse(R"(<Resource><Rcs><Rc type="1" host="10.0.0.2" port="22" proto="0"/></Rcs><Dns data="1:server.test:10.0.0.2"/></Resource>)", error));

    Echo echo;
    auto& proxy = echo.proxy;
    auto& sent = echo.sent;
    sockaddr_in addr{}, dest{};
    SOCKET service = localListener(dest);
    assert(proxy.start(0, true, localIP, r, stop, ready, nullptr, nullptr, error));
    assert(!proxy.start(ntohs(dest.sin_port), false, localIP, r, stop, ready, &echo, echoPacket, error));

    // Reuse the same port after closing a user-mode session with live clients.
    closesocket(localListener(addr));
    for (unsigned mtu : {ec::safeMtu, ec::tunnelMtu(1444,false), 0u}) {
        const bool tun = !mtu;
        ResetEvent(stop);
        ResetEvent(ready);
        assert(proxy.start(ntohs(addr.sin_port), tun, localIP, r, stop, ready, &echo, echoPacket, error));
        if (!tun) {
            echo.mtu = mtu;
            proxy.setMtu(mtu);
        }

        SOCKET unsupported = client(addr);
        assert(send(unsupported, "\5\3\0\1", 4, 0) == 4);
        expect(unsupported, "\5\7\0\1\0\0\0\0\0\0", 10);
        closesocket(unsupported);
        SOCKET vpn = client(addr);
        const char req[] = "\5\1\0\3\13server.test\0\26";
        assert(send(vpn, req, sizeof(req) - 1, 0) == sizeof(req) - 1);
        InterlockedExchange(&sent, 0);
        direct(addr, dest, service);
        assert(!sent);
        SetEvent(ready);
        if (tun) {
            // Missing route must prevent a TUN client from dialing directly.
            expect(vpn, "\5\2\0\1\0\0\0\0\0\0", 10);
            assert(!sent);
        } else {
            expect(vpn, "\5\0\0\1\0\0\0\0\0\0", 10);
            assert(sent > 0);
            std::string message(70001, 'A');
            message[33000] = 'b';
            message[65534] = 'x';
            assert(send(vpn, message.data(), static_cast<int>(message.size()), 0) == static_cast<int>(message.size()));
            std::string answer(message.size(), ' ');
            assert(recv(vpn, answer.data(), static_cast<int>(answer.size()), MSG_WAITALL) == static_cast<int>(answer.size()));
            assert(answer == message);
#ifdef _WIN32
            assert(shutdown(vpn, SD_SEND) == 0);
#else
            assert(shutdown(vpn, SHUT_WR) == 0);
#endif
            char c;
            assert(recv(vpn, &c, 1, 0) == 0);
        }
        closesocket(vpn);
        SOCKET idle = client(addr);
        SetEvent(stop);
        proxy.close();
        char c;
        assert(recv(idle, &c, 1, 0) == 0);
        closesocket(idle);
    }
    simultaneous(r, dest, service);
    closesocket(service);
    CloseHandle(ready);
    CloseHandle(stop);
}
