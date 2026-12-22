#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include "../macos/platform.hpp"
#endif
#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace ec {

// deadline is an absolute tick count in ms, e.g. GetTickCount64() + 5000.
bool resolveHost(const std::string& host, uint16_t port, HANDLE stop, ULONGLONG deadline,
                 std::vector<sockaddr_storage>& out);

// IPv4 integers and ports are in host order. Socket addresses already
// include the port and are ready to pass directly to connect().
struct Prefix {
    uint32_t ip;
    int bits;
    bool operator==(const Prefix& other) const { return ip == other.ip && bits == other.bits; }
};
struct RouteTarget {
    uint32_t vpn = 0;
    std::vector<sockaddr_storage> direct;
};

struct Resources {
    bool parse(const std::string& xml, std::string& error);
    // UniVPN requires an explicit gateway grant and a successful plan().
    bool fromGateway(const std::vector<Prefix>& networks, std::string& error);
    // For EasyConnect SOCKS display, use only gateway DNS and literal IPs.
    // This does not change how target() resolves and matches client requests.
    bool plan(uint32_t local, const std::vector<uint32_t>& exclude, HANDLE stop, std::string& error,
              bool resolveNames = true);
    std::vector<Prefix> prefixes;
    bool contains(uint32_t ip) const;
    bool allows(const unsigned char* packet, size_t len) const;
    // Resolve once and prefer a VPN match over every direct candidate.
    bool target(const std::string& host, uint16_t port, HANDLE stop,
                ULONGLONG deadline, RouteTarget& out) const;
    size_t size() const { return rules.size(); }

private:
    friend bool resolveHost(const std::string&, uint16_t, HANDLE, ULONGLONG,
                            std::vector<sockaddr_storage>&);
    struct IP {
        std::array<uint8_t, 16> bytes{};
        int family = AF_UNSPEC;
        bool parse(const std::string& text);
        uint32_t v4() const;
        bool usable() const;
        sockaddr_storage socketAddress(uint16_t port) const;
    };
    struct Rule {
        IP first, last;
        std::string domain;
        uint16_t low, high;
        int proto;
        bool parse(std::string host, const std::string& ports);
        bool matches(const std::string& name, const IP& ip, uint16_t port) const;
    };
    struct PacketRule {
        uint64_t start, end, maxEnd;
        uint16_t low, high;
        int proto;
    };
    using Addresses = std::vector<IP>;
    using Records = std::map<std::string, Addresses>;

    std::vector<Rule> rules;
    bool plannedRoutes = false;
    Records dns;
    uint32_t local = 0;
    std::vector<PacketRule> filter;

    bool read(const std::string& xml);
    bool build(const std::vector<uint32_t>& exclude, HANDLE stop, std::string& error, bool resolveNames);
    bool select(const std::string& name, const Addresses& candidates, uint16_t port, RouteTarget& out) const;
    static void resolve(Records& queries, int family, HANDLE stop, ULONGLONG deadline);
};

} // namespace ec
