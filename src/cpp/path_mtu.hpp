#pragma once
#include <algorithm>
#include <cstddef>

namespace ec {
// Queue capacity is independent of the current MTU. Packets already in flight
// can be slightly larger than the new target following a path change.
constexpr size_t maxPacketSize = 1400;
constexpr unsigned safeMtu = 1380;

// The outer TCP estimate does not include the path behind the VPN gateway.
// Reserve space for IP, TCP options, TLS and VPN framing, and cap even a
// jumbo/optimistic estimate to handle silent drops on that second leg.
constexpr unsigned tunnelMtu(unsigned path, bool ipv6) {
    if (!path) return safeMtu;
    const unsigned reserve = ipv6 ? 140 : 120;
    return std::clamp(path, 576u + reserve, safeMtu + reserve) - reserve;
}

struct PathMtu {
    unsigned current = safeMtu;
    unsigned pending = 0;

    // Lower immediately, but require two consistent estimates to raise a
    // live connection. A failed query must never undo a previous reduction.
    unsigned sample(unsigned path, bool ipv6) {
        if (!path) {
            pending = 0;
            return current;
        }
        unsigned target = tunnelMtu(path, ipv6);
        if (target > current && target != pending) {
            pending = target;
            return current;
        }
        pending = 0;
        return target;
    }
};
} // namespace ec
