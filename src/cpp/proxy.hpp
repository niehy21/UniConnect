#pragma once

#include "resources.hpp"
#include "path_mtu.hpp"

namespace ec {

class Proxy {
public:
    // The shared lwIP timer may transmit on another proxy's thread. The
    // context and both callbacks must remain valid until close() returns.
    using Output = bool (*)(void* context, const unsigned char*, size_t);
    // Called on the proxy loop thread. The address is valid only for this callback.
    using Decision = void (*)(void* context, const char* host, unsigned port, uint32_t vpn,
                              const sockaddr_storage* direct, unsigned result);
    Proxy() = default;
    Proxy(const Proxy&) = delete;
    Proxy& operator=(const Proxy&) = delete;
    ~Proxy() { close(); }
    bool start(int port, bool tun, uint32_t local, const Resources& resources,
               HANDLE stop, HANDLE ready, void* context, Output output, std::string& error,
               Decision decision = nullptr, unsigned mtu = safeMtu);
    void setMtu(unsigned mtu);
    // Call only in standalone mode. Stop packet delivery before close().
    void receive(const unsigned char* packet, size_t length);
    void close();

private:
    struct Loop;
    Loop* loop = nullptr;
};

} // namespace ec
