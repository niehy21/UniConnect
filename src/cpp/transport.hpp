#pragma once
#include "resources.hpp"
#include "tls_config.h"
#include <mbedtls/ssl.h>

namespace ec {
enum class Profile { Web, Agent, Tunnel };

struct Gateway {
    HANDLE stop{};
    std::string host;
    std::vector<sockaddr_storage> addresses;
    sockaddr_storage peer{};
    // After initial verification, the login and L3IP certificates are
    // pinned separately for this connection including all stream retries.
    using Digest = std::array<unsigned char,32>;
    Digest webPin{}, agentPin{}, dataPin{};
    bool (*confirm)(Profile,const Digest&,bool verified){};
    bool check(Profile profile, const mbedtls_x509_crt* crt);
};

class Stream {
    SOCKET fd = INVALID_SOCKET;
    HANDLE event{};
#ifndef _WIN32
    bool blockedWrite{};
#endif
    HANDLE stop{};
    bool peerClosed{};
    bool dialFailed{};
    mbedtls_ssl_context ssl{};
    mbedtls_ssl_config cfg{};
    bool dial(Gateway& gateway, ULONGLONG deadline);
    bool wait(ULONGLONG deadline, int pendingStatus);
    static int sendRaw(void*,const unsigned char*,size_t);
    static int recvRaw(void*,unsigned char*,size_t);
public:
    Stream() = default;
    ~Stream();
    Stream(const Stream&) = delete;
    Stream& operator=(const Stream&) = delete;

    void close();
    bool open(Gateway& gateway, Profile profile, std::string& error, ULONGLONG deadline = 0);
    int read(unsigned char* buffer, int size, ULONGLONG deadline = 0);
    bool readAll(unsigned char* buffer, int size, ULONGLONG deadline = 0);
    bool write(const unsigned char* data, int size, ULONGLONG deadline);
    bool connectFailed() const { return dialFailed; }
    // Single-threaded, multiplexed I/O. Zero means try again after an
    // event. A pending write must be retried with the same buffer and size.
    HANDLE ioEvent() const { return event; }
    bool consumeEvent();
    int tryRead(unsigned char* data, int size);
    int tryWrite(const unsigned char* data, int size);
    uint32_t sourceIP() const;
    unsigned pathMtu() const;
    bool sessionID(unsigned char out[16]) const;
    bool awaitOutput(HANDLE packets);
    ULONGLONG httpDeadline{};
    static int configure(mbedtls_ssl_context&,mbedtls_ssl_config&,Profile,const std::string&);
};

extern thread_local Gateway* loginGateway;
} // namespace ec
