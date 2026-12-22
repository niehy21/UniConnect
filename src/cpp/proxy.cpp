#include "proxy.hpp"
#ifdef _WIN32
#include <bcrypt.h>
#else
#include "../macos/net.hpp"
#include <poll.h>
#ifndef __APPLE__
#include <sys/random.h>
#endif
#endif
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <new>

#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/priv/tcp_priv.h"

extern "C" uint32_t ec_tcp_random() {
#ifdef __APPLE__
    return arc4random();
#else
    uint32_t n = 0;
#ifdef _WIN32
    BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&n), sizeof(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
    while (getrandom(&n, sizeof(n), 0) != sizeof(n)) {
        if (errno != EINTR) std::abort();
    }
#endif
    return n;
#endif
}

namespace ec {
namespace {

constexpr int maxClients = 128;
#ifdef _WIN32
constexpr long readEvents = FD_READ | FD_WRITE | FD_CLOSE;
constexpr int sendFlags = 0;
constexpr int shutdownWrite = SD_SEND;
bool blocked() { return WSAGetLastError() == WSAEWOULDBLOCK; }
#else
using posix::sendFlags;
using posix::blocked;
constexpr int shutdownWrite = SHUT_WR;
#endif

// NO_SYS lwIP shares PCB lists and timers across its network interfaces.
// TUN proxies use only system sockets, so they never take this lock.
SRWLOCK stackLock = SRWLOCK_INIT;
ULONGLONG stackTick = 0;
struct StackGuard {
    bool enabled;
    explicit StackGuard(bool active) : enabled(active) {
        if (enabled) AcquireSRWLockExclusive(&stackLock);
    }
    ~StackGuard() { if (enabled) ReleaseSRWLockExclusive(&stackLock); }
};

void release(SOCKET& socket) {
    if (socket != INVALID_SOCKET) closesocket(socket);
    socket = INVALID_SOCKET;
}

sockaddr_in ipv4(uint32_t addr, uint16_t port) {
    sockaddr_in s{};
    s.sin_family = AF_INET;
#ifdef __APPLE__
    s.sin_len = sizeof(s);
#endif
    s.sin_addr.s_addr = htonl(addr);
    s.sin_port = htons(port);
    return s;
}

// One bounded buffer per direction. A full buffer applies backpressure
// to the socket or lwIP until the recipient accepts more data.
struct Pipe {
    char bytes[TCP_WND];
    int first = 0, last = 0;
    bool eof = false, done = false;

    int count() const { return last - first; }
    void consume(int n) {
        first += n;
        if (first == last) first = last = 0;
    }
    bool read(SOCKET from) {
        if (eof || count()) return true;
        int n = recv(from, bytes, sizeof(bytes), 0);
        if (n < 0) return blocked();
        last = n;
        eof = !n;
        return true;
    }
    bool write(SOCKET to, tcp_pcb* credit = nullptr) {
        if (count()) {
            int n = send(to, bytes + first, count(), sendFlags);
            if (n <= 0) return n < 0 && blocked();
            consume(n);
            if (credit) tcp_recved(credit, static_cast<u16_t>(n));
        }
        if (eof && !count() && !done) {
            shutdown(to, shutdownWrite);
            done = true;
        }
        return true;
    }
};

struct Packet {
    Packet* next;
    uint16_t length;
    unsigned char* data() { return reinterpret_cast<unsigned char*>(this + 1); }
};

} // namespace

// RX threads only enqueue IP frames. Resolver workers publish finished
// targets. Each loop owns its sockets and a separate lwIP interface.
struct Proxy::Loop {
    const Resources& rules;
    HANDLE stop, ready;
    void* context;
    Output output;
    uint32_t local;
    bool tun;
    Decision decision;
    SOCKET listener = INVALID_SOCKET;
    HANDLE cancel = nullptr, wake = nullptr, thread = nullptr;
    bool attached = false;
    netif nic{};
    SRWLOCK queueLock = SRWLOCK_INIT;
    Packet* head = nullptr;
    Packet* tail = nullptr;
    unsigned queued = 0;

    struct Peer {
        Loop& loop;
        SOCKET client, remote = INVALID_SOCKET;
        tcp_pcb* pcb = nullptr;
        HANDLE resolver = nullptr;
        volatile LONG resolved = 0;
        std::string name;
        uint16_t port = 0;
        RouteTarget target;
        size_t next = 0;
        ULONGLONG deadline = GetTickCount64() + 15000, attemptEnd = 0;
        enum Phase { Greeting, Request, Resolving, Dial, Stream } phase = Greeting;
        int need = 2;
        bool connected = false;
        Pipe up, down;

        Peer(Loop& owner, SOCKET s) : loop(owner), client(s) {}

        void detach() {
            tcp_arg(pcb, nullptr);
            tcp_recv(pcb, nullptr);
            tcp_err(pcb, nullptr);
            pcb = nullptr;
        }

        void joinResolver() {
            if (resolver) {
                WaitForSingleObject(resolver, INFINITE);
                CloseHandle(resolver);
                resolver = nullptr;
            }
        }

        ~Peer() {
            joinResolver();
            if (pcb) {
                auto* closing = pcb;
                detach();
                if (!up.done || !down.done || tcp_close(closing) != ERR_OK) tcp_abort(closing);
            }
            release(client);
            release(remote);
        }

        bool reply(unsigned char result) {
            if (loop.decision && !name.empty()) {
                const auto* direct = !target.vpn && next ? &target.direct[next-1] : nullptr;
                loop.decision(loop.context, name.c_str(), port, target.vpn, direct, result);
            }
            const unsigned char msg[10] = {5, result, 0, 1};
            return send(client, reinterpret_cast<const char*>(msg), sizeof(msg), sendFlags) == sizeof(msg) && result == 0;
        }

        // Exact reads leave any pipelined application data in the socket.
        bool negotiate() {
            auto* b = reinterpret_cast<unsigned char*>(up.bytes);
            while (true) {
                int n = recv(client, up.bytes + up.last, need - up.last, 0);
                if (n <= 0) return n < 0 && blocked();
                up.last += n;
                if (up.last < need) continue;
                if (b[0] != 5) return false;
                if (phase == Greeting) {
                    if (need == 2 && b[1]) {
                        need += b[1];
                        continue;
                    }
                    bool ok = std::memchr(b + 2, 0, b[1]) != nullptr;
                    if (send(client, ok ? "\5\0" : "\5\xff", 2, sendFlags) != 2 || !ok) return false;
                    phase = Request;
                    up.last = 0;
                    need = 4;
                    continue;
                }
                if (b[1] != 1 || b[2]) return reply(7);
                if (need == 4) {
                    switch (b[3]) {
                    case 1: need = 10; break;
                    case 4: need = 22; break;
                    case 3: need = 5; break;
                    default: return reply(8);
                    }
                    continue;
                }
                if (need == 5) {
                    if (!b[4]) return reply(8);
                    need = b[4] + 7;
                    continue;
                }
                port = static_cast<uint16_t>((b[need - 2] << 8) | b[need - 1]);
                if (!port) return reply(1);
                if (b[3] == 3) {
                    if (std::memchr(b + 5, 0, b[4])) return reply(8);
                    name.assign(up.bytes + 5, b[4]);
                } else {
                    char text[INET6_ADDRSTRLEN];
                    if (!inet_ntop(b[3] == 1 ? AF_INET : AF_INET6, b + 4, text, sizeof(text))) return reply(8);
                    name = text;
                }
                up.last = 0;
                deadline = GetTickCount64() + 5000;
                if (b[3] != 3) {
                    // Numeric hosts never require a DNS worker.
                    if (!loop.rules.target(name, port, loop.cancel, deadline, target)) return reply(4);
                    phase = Dial;
                    SetEvent(loop.wake);
                    return true;
                }
                phase = Resolving;
                resolver = CreateThread(nullptr, 0, resolve, this, 0, nullptr);
                return resolver != nullptr || reply(1);
            }
        }

        static DWORD WINAPI resolve(void* ctx) {
            auto& self = *static_cast<Peer*>(ctx);
            bool ok = self.loop.rules.target(self.name, self.port, self.loop.cancel, self.deadline, self.target);
            InterlockedExchange(&self.resolved, ok ? 1 : -1);
            SetEvent(self.loop.wake);
            return 0;
        }

        static err_t received(void* arg, tcp_pcb*, pbuf* p, err_t) {
            auto& peer = *static_cast<Peer*>(arg);
            auto& sink = peer.down;
            if (!p) {
                sink.eof = true;
                // After our half-close, lwIP owns the closing/TIME_WAIT PCB.
                if (peer.up.done) peer.detach();
                return ERR_OK;
            }
            if (sink.count() + p->tot_len > TCP_WND) return ERR_MEM;
            if (sink.last + p->tot_len > TCP_WND) {
                std::memmove(sink.bytes, sink.bytes + sink.first, sink.count());
                sink.last = sink.count();
                sink.first = 0;
            }
            sink.last += pbuf_copy_partial(p, sink.bytes + sink.last, p->tot_len, 0);
            pbuf_free(p);
            return ERR_OK;
        }

        bool openTcp() {
            pcb = tcp_new();
            if (!pcb) return false;
            tcp_bind_netif(pcb, &loop.nic);
            tcp_arg(pcb, this);
            tcp_recv(pcb, received);
            tcp_err(pcb, [](void* arg, err_t) { static_cast<Peer*>(arg)->pcb = nullptr; });
            ip_addr_t dest;
            ip4_addr_set_u32(&dest, htonl(target.vpn));
            return tcp_connect(pcb, &dest, port, [](void* arg, tcp_pcb*, err_t result) -> err_t {
                static_cast<Peer*>(arg)->connected = result == ERR_OK;
                return ERR_OK;
            }) == ERR_OK;
        }

        bool sendTcp() {
            if (up.done) return true;
            if (up.count()) {
                u16_t n = static_cast<u16_t>(std::min<int>(up.count(), tcp_sndbuf(pcb)));
                if (!n) return true;
                err_t e = tcp_write(pcb, up.bytes + up.first, n, TCP_WRITE_FLAG_COPY);
                if (e == ERR_MEM) return true;
                if (e != ERR_OK) return false;
                up.consume(n);
                tcp_output(pcb);
            } else if (up.eof) {
                if (tcp_shutdown(pcb, 0, 1) != ERR_OK) return false;
                up.done = true;
            }
            return true;
        }

        bool openSocket(const sockaddr_storage& address) {
            remote = socket(address.ss_family, SOCK_STREAM, IPPROTO_TCP);
            if (remote == INVALID_SOCKET) return false;
#ifdef _WIN32
            if (WSAEventSelect(remote, loop.wake, readEvents | FD_CONNECT)) return false;
#else
            if (!posix::prepare(remote)) return false;
#endif
            if (target.vpn) {
                auto ip = ipv4(loop.local, 0);
                if (bind(remote, reinterpret_cast<sockaddr*>(&ip), sizeof(ip))) return false;
            }
            int len = address.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
            int rc = connect(remote, reinterpret_cast<const sockaddr*>(&address), len);
            if (rc == 0) connected = true;
#ifdef _WIN32
            return connected || blocked();
#else
            return connected || posix::connecting();
#endif
        }

        bool dial(ULONGLONG now) {
            if (now >= deadline) return reply(4);
            if (remote != INVALID_SOCKET) {
#ifdef _WIN32
                WSANETWORKEVENTS events{};
                if (!WSAEnumNetworkEvents(remote, nullptr, &events)) {
                    if (events.lNetworkEvents & FD_CONNECT) connected = events.iErrorCode[FD_CONNECT_BIT] == 0;
                    else if (!(events.lNetworkEvents & FD_CLOSE) && now < attemptEnd) return true;
                }
#else
                pollfd attempt{remote, POLLOUT, 0};
                int rc = poll(&attempt, 1, 0);
                if (rc > 0) connected = posix::connected(remote);
                else if ((!rc || errno == EINTR) && now < attemptEnd) return true;
#endif
                if (connected) return true;
                release(remote);
                if (target.vpn) return reply(5);
            }
            if (target.vpn) {
                if (next) return pcb != nullptr || reply(5);
                if (WaitForSingleObject(loop.ready, 0) != WAIT_OBJECT_0) return true;
                ++next;
                if (!loop.tun) return openTcp() || reply(5);
                if (!loop.rules.contains(target.vpn)) return reply(2);
                auto vpn = ipv4(target.vpn, port);
                sockaddr_storage addr{};
                std::memcpy(&addr, &vpn, sizeof(vpn));
                attemptEnd = deadline;
                return openSocket(addr) || reply(5);
            }
            // Never fall back to a direct socket from the VPN branch.
            while (next < target.direct.size()) {
                attemptEnd = now + (deadline - now) / (target.direct.size() - next);
                if (openSocket(target.direct[next++])) return true;
                release(remote);
            }
            return reply(5);
        }

        bool step() {
            if (phase == Resolving) {
                LONG result = InterlockedCompareExchange(&resolved, 0, 0);
                if (!result) return true;
                joinResolver();
                if (result < 0) return reply(4);
                phase = Dial;
            }
            if (phase == Greeting || phase == Request) return GetTickCount64() < deadline && negotiate();
            if (phase == Dial) {
                if (!connected && !dial(GetTickCount64())) return false;
                if (!connected) return true;
                if (!reply(0)) return false;
                phase = Stream;
            }
            if (remote == INVALID_SOCKET && !pcb && !(up.done && down.eof)) return false;
            if (!up.read(client)) return false;
            int pending = up.count();
            if (remote != INVALID_SOCKET) {
                if (!up.write(remote) || !down.read(remote)) return false;
            } else if (!sendTcp()) return false;
            int incoming = down.count();
            if (!down.write(client, pcb)) return false;
            // Resume reads as soon as a previously full buffer drains, even
            // when FD_READ has already fired while the sink was blocked.
            if (up.count() < pending || down.count() < incoming) SetEvent(loop.wake);
            return !(up.done && down.done);
        }
    };

    Peer* clients[maxClients]{};

    static err_t transmit(netif* nic, pbuf* data, const ip4_addr_t*) {
        auto& loop = *static_cast<Loop*>(nic->state);
        if (WaitForSingleObject(loop.stop, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(loop.cancel, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(loop.ready, 0) != WAIT_OBJECT_0) return ERR_IF;
        unsigned char packet[maxPacketSize];
        if (data->tot_len > sizeof(packet)) return ERR_BUF;
        pbuf_copy_partial(data, packet, data->tot_len, 0);
        return loop.output(loop.context, packet, data->tot_len) ? ERR_OK : ERR_MEM;
    }

    bool startStack(unsigned mtu) {
        StackGuard guard(true);
        static bool initialized = false;
        if (!initialized) {
            lwip_init();
            initialized = true;
        }
        // lwIP's nonzero interface index is one byte. Do not let netif_add
        // search forever for a free index if all values are already in use.
        unsigned interfaces = 0;
        for (auto* n = netif_list; n; n = n->next) if (++interfaces == 255) return false;
        if (!interfaces) stackTick = GetTickCount64();
        ip4_addr_t ip, mask;
        ip4_addr_set_u32(&ip, htonl(local));
        ip4_addr_set_u32(&mask, 0xffffffffu);
        if (!netif_add(&nic, &ip, &mask, nullptr, this, [](netif* n) -> err_t {
                n->name[0] = 'v';
                n->name[1] = 'p';
                n->output = transmit;
                return ERR_OK;
            }, ip4_input)) return false;
        nic.mtu = static_cast<u16_t>(mtu);
        attached = true;
        netif_set_link_up(&nic);
        netif_set_up(&nic);
        return true;
    }

    void stopStack() {
        // Half-closed sockets can still have protocol-owned PCBs. Keep
        // other sessions alive even when the VPNs assigned identical IPs.
        auto abortMine = [&](tcp_pcb* p) {
            while (p) {
                auto* next = p->next;
                if (p->netif_idx == netif_get_index(&nic)) tcp_abort(p);
                p = next;
            }
        };
        abortMine(tcp_active_pcbs);
        abortMine(tcp_tw_pcbs);
        // netif_remove normally aborts every PCB sharing its IP, regardless
        // of interface. The per-interface cleanup above replaces that step.
        ip_addr_set_zero(&nic.ip_addr);
        netif_remove(&nic);
    }

    void packets(bool deliver) {
        AcquireSRWLockExclusive(&queueLock);
        auto* p = head;
        head = tail = nullptr;
        queued = 0;
        ReleaseSRWLockExclusive(&queueLock);
        while (p) {
            auto* next = p->next;
            if (deliver) {
                auto* buf = pbuf_alloc(PBUF_RAW, p->length, PBUF_RAM);
                if (buf) {
                    std::memcpy(buf->payload, p->data(), p->length);
                    if (ip4_input(buf, &nic) != ERR_OK) pbuf_free(buf);
                }
            }
            std::free(p);
            p = next;
        }
    }

    void acceptClients() {
        for (int i = 0; i < 16; ++i) {
            SOCKET client = accept(listener, nullptr, nullptr);
            if (client == INVALID_SOCKET) break;
#ifdef _WIN32
            if (WSAEventSelect(client, wake, readEvents) == 0) {
#else
            if (posix::prepare(client)) {
#endif
                for (auto& p : clients) {
                    if (!p) {
                        p = new(std::nothrow) Peer(*this, client);
                        if (p) client = INVALID_SOCKET;
                        break;
                    }
                }
            }
            release(client);
        }
    }

    bool waitForWork() {
#ifdef _WIN32
        HANDLE wait[] = {stop, cancel, wake};
        DWORD rc = WaitForMultipleObjects(3, wait, FALSE, 100);
        return rc == WAIT_OBJECT_0 + 2 || rc == WAIT_TIMEOUT;
#else
        // Level-triggered readiness must respect each pipe's backpressure.
        // Watching POLLOUT on idle TCP sockets would spin continuously.
        pollfd sockets[4 + 2*maxClients]{
            {eventFd(stop), POLLIN, 0}, {eventFd(cancel), POLLIN, 0},
            {eventFd(wake), POLLIN, 0}, {listener, POLLIN, 0}
        };
        nfds_t count = 4;
        auto watch = [&](int fd, bool read, bool write) {
            if (fd == INVALID_SOCKET || (!read && !write)) return;
            short events = short((read ? POLLIN : 0) | (write ? POLLOUT : 0));
            sockets[count++] = {fd, events, 0};
        };
        for (auto* c : clients) {
            if (!c) continue;
            switch (c->phase) {
            case Peer::Greeting:
            case Peer::Request: watch(c->client, true, false); break;
            case Peer::Resolving: break; // resolver signals wake
            case Peer::Dial: watch(c->remote, false, true); break;
            case Peer::Stream:
                watch(c->client, !c->up.eof && !c->up.count(), c->down.count() != 0);
                watch(c->remote, !c->down.eof && !c->down.count(), c->up.count() != 0);
                break;
            }
        }
        int rc;
        do rc = poll(sockets, count, 100); while (rc < 0 && errno == EINTR);
        return rc >= 0 && !sockets[0].revents && !sockets[1].revents;
#endif
    }

    static DWORD WINAPI run(void* arg) {
        auto& loop = *static_cast<Loop*>(arg);
        // Reset the shared readiness event *before* testing all sockets.
        // Notifications arriving during a pass request another pass.
        while (loop.waitForWork()) {
            ResetEvent(loop.wake);
            StackGuard guard(!loop.tun);
            if (!loop.tun) {
                loop.packets(true);
                ULONGLONG now = GetTickCount64();
                if (now - stackTick >= TCP_TMR_INTERVAL) {
                    tcp_tmr();
                    stackTick = (now - stackTick > 2 * TCP_TMR_INTERVAL) ? now : stackTick + TCP_TMR_INTERVAL;
                }
            }
            loop.acceptClients();
            for (auto& c : loop.clients) {
                if (c && !c->step()) {
                    delete c;
                    c = nullptr;
                }
            }
        }
        SetEvent(loop.cancel);
        return 0;
    }

    ~Loop() {
        if (cancel) SetEvent(cancel);
        if (thread) {
            WaitForSingleObject(thread, INFINITE);
            CloseHandle(thread);
        }
        release(listener);
        // DNS cancellation may block. Keep other sessions' TCP loops running.
        for (auto* c : clients) if (c) c->joinResolver();
        {
            StackGuard guard(attached);
            for (auto* c : clients) delete c;
            if (attached) stopStack();
        }
        packets(false);
        if (wake) CloseHandle(wake);
        if (cancel) CloseHandle(cancel);
    }
};

bool Proxy::start(int port, bool tun, uint32_t local, const Resources& resources,
                  HANDLE stop, HANDLE ready, void* context, Output output, std::string& error,
                  Decision decision, unsigned mtu) {
    error.clear();
    if (!port && !loop) return true;
    if (loop || port < 0 || port > 65535 || !stop || !ready || (!tun && !output)) {
        error = "无效的 SOCKS5 参数";
        return false;
    }
    loop = new(std::nothrow) Loop{resources, stop, ready, context, output, local, tun, decision};
    if (loop) {
        loop->cancel = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        loop->wake = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        loop->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        auto addr = ipv4(INADDR_LOOPBACK, static_cast<uint16_t>(port));
        int on = 1;
        if (loop->cancel && loop->wake && loop->listener != INVALID_SOCKET &&
#ifdef _WIN32
            !setsockopt(loop->listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                        reinterpret_cast<const char*>(&on), sizeof(on)) &&
#else
            // Allow reconnect after TIME_WAIT but never share a live listener.
            posix::prepare(loop->listener) &&
            !setsockopt(loop->listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) &&
#endif
            !bind(loop->listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) &&
            !listen(loop->listener, SOMAXCONN)
#ifdef _WIN32
            && !WSAEventSelect(loop->listener, loop->wake, FD_ACCEPT)
#endif
            ) {
            if (!tun && !loop->startStack(mtu)) {
                error = "无法为 SOCKS5 创建独立的网络接口";
            } else {
                loop->thread = CreateThread(nullptr, 0, Loop::run, loop, 0, nullptr);
                if (loop->thread) return true;
            }
        } else {
            error = "无法监听 127.0.0.1:" + std::to_string(port) + "，请为每个 VPN 选择不同的空闲 SOCKS5 端口";
        }
    }
    close();
    if (error.empty()) error = "无法启动本地 SOCKS5 代理";
    return false;
}

void Proxy::setMtu(unsigned mtu) {
    if (!loop || loop->tun) return;
    StackGuard guard(true);
    loop->nic.mtu = static_cast<u16_t>(mtu);
}

void Proxy::receive(const unsigned char* packet, size_t length) {
    if (!loop || loop->tun || !packet || length < 40 || length > 65535 ||
        (packet[0] >> 4) != 4 || packet[9] != IPPROTO_TCP) return;
    uint32_t dst;
    std::memcpy(&dst, packet + 16, sizeof(dst));
    if (ntohl(dst) != loop->local) return;
    auto* raw = std::malloc(sizeof(Packet) + length);
    if (!raw) return;
    auto* p = new(raw) Packet{nullptr, static_cast<uint16_t>(length)};
    std::memcpy(p->data(), packet, length);
    AcquireSRWLockExclusive(&loop->queueLock);
    if (loop->queued >= 256) {
        ReleaseSRWLockExclusive(&loop->queueLock);
        std::free(raw);
        return;
    }
    if (loop->tail) loop->tail->next = p;
    else loop->head = p;
    loop->tail = p;
    ++loop->queued;
    ReleaseSRWLockExclusive(&loop->queueLock);
    SetEvent(loop->wake);
}

void Proxy::close() {
    delete loop;
    loop = nullptr;
}

} // namespace ec
