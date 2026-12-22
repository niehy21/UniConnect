#pragma once
#include "transport.hpp"
#include "session.hpp"

namespace ec {

// Each instance owns one login and the TLS channel(s) for that generation. Destroy it
// before retrying, retaining the Gateway (including its certificate pin).
struct UniVPN {
    bool connect(Gateway&, const std::string& account,
                 const std::string& password, uint32_t& local, std::string& error);
    bool run(PacketQueue& queue, void* user, bool (*deliver)(void*,const unsigned char*,size_t),
             std::string& error);
    const Stream& link() const { return legacy ? control : data; }
    void (*updateMtu)(void*,const Stream&){};
    bool legacyMode() const { return legacy; }
    const std::vector<Prefix>& routes() const { return networks; }
    bool retryable() const { return transient; }
    ~UniVPN() { SecureZeroMemory(token,sizeof(token)); SecureZeroMemory(&userID,sizeof(userID)); }

private:
    Stream control, data;
    HANDLE stop{};
    unsigned char token[32]{};
    ULONGLONG started{};
    bool transient{};
    bool legacy{};
    uint32_t userID{};
    std::vector<Prefix> networks;
    bool connectLegacy(Gateway&,const std::string& account,const std::string& password,
                       uint32_t& local,std::string& error);
    bool runLegacy(PacketQueue&,void*,bool (*)(void*,const unsigned char*,size_t),std::string&);
};

namespace nem {
// Fixed upper bound comes from the 16-bit payload length. Read exactly to
// the current field boundary so a second frame in the TLS record is intact.
struct Frame {
    std::vector<unsigned char> bytes = std::vector<unsigned char>(8+65535);
    size_t used = 0, expected = 8;
    bool prefixed = false;

    ~Frame() { SecureZeroMemory(bytes.data(),bytes.size()); }
    bool advance(size_t count,bool firstReply=false);
    bool extendedFirst() const;
    void reset() { used = 0; expected = 8; prefixed = false; }
    bool complete() const { return used == expected; }
    unsigned char command() const { return bytes[5]; }
    size_t size() const { return expected-8; }
    const unsigned char* payload() const { return bytes.data()+8; }
    const unsigned char* field(size_t offset, unsigned type, size_t& length) const;
    bool readConfig(uint32_t& local,std::vector<Prefix>& routes,std::string& error) const;
    bool ipv4() const;
};
bool auth(Frame& request, const std::string& host,
          const std::string& account, const std::string& password);
bool clientID(const std::string& account,const std::string& host,unsigned char* out);
} // namespace nem

namespace cswm {
void prepareAck(PacketQueue::Packet& packet);
bool readConfig(const unsigned char* payload,size_t length,uint32_t& local,
                std::vector<Prefix>& routes,std::string& error);
bool buildLogin(nem::Frame& request,const std::string& authority,
                const std::string& account,const std::string& password);
} // namespace cswm
} // namespace ec
