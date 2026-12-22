#pragma once
#include "resources.hpp"
#include "path_mtu.hpp"
#include <cstring>

namespace ec {
constexpr unsigned rx = 6, tx = 5;

inline void encodeRequest(unsigned char (&data)[64], unsigned op, const unsigned char* token,
                          uint32_t local = 0xffffffffu) {
    std::memset(data,0,sizeof(data));
    data[0] = static_cast<unsigned char>(op);
    std::memcpy(data+4,token,48);
    // The gateway's request format uses little-endian virtual addresses.
    for (int i=0; i<4; ++i) data[60+i] = static_cast<unsigned char>(local >> (8*i));
}
inline unsigned backoff(unsigned previous, ULONGLONG uptime) {
    return !previous || uptime >= 30000 ? 1 : previous >= 15 ? 30 : previous * 2;
}
inline uint32_t ipNumber(const unsigned char* address) {
    return uint32_t(address[0])<<24 | uint32_t(address[1])<<16 |
           uint32_t(address[2])<<8 | address[3];
}
template<class Source>
int readPacket(Source& source,unsigned char* data) {
    if (!source.readAll(data,4)) return 0;
    int n = data[2]*256 + data[3], header = (data[0]&15)*4;
    if (data[0]>>4 != 4 || header < 20 || n < header || !source.readAll(data+4,n-4))
        return 0;
    return n;
}

// A bounded queue decouples both local packet sources from slow TLS sends.
// Reset under the same lock as the ready flag, so packets cannot cross retries.
struct PacketQueue {
    struct Packet { unsigned char data[maxPacketSize]; int size; };
    Packet slots[256];
    SRWLOCK lock = SRWLOCK_INIT;
    HANDLE available = CreateEventW(nullptr,TRUE,FALSE,nullptr);
    unsigned head = 0, count = 0;
    bool enabled = false;
    ~PacketQueue() { if (available) CloseHandle(available); }
    void enable(bool on) {
        AcquireSRWLockExclusive(&lock);
        enabled = on;
        if (!on) { count = 0; ResetEvent(available); }
        ReleaseSRWLockExclusive(&lock);
    }
    bool add(const unsigned char* data, size_t size) {
        if (!size || size > maxPacketSize) return false;
        AcquireSRWLockExclusive(&lock);
        bool ok = enabled && count < 256;
        if (ok) {
            auto& next = slots[(head+count++)%256];
            std::memcpy(next.data,data,size);
            next.size = int(size);
            SetEvent(available);
        }
        ReleaseSRWLockExclusive(&lock);
        return ok;
    }
    bool pop(Packet& packet) {
        AcquireSRWLockExclusive(&lock);
        bool any = count != 0;
        if (any) {
            auto& next = slots[head++ % 256];
            packet.size = next.size;
            std::memcpy(packet.data,next.data,next.size);
            if (!--count) ResetEvent(available);
        }
        ReleaseSRWLockExclusive(&lock);
        return any;
    }
};
} // namespace ec
