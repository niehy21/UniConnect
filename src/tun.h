#pragma once
#ifdef _WIN32
#include <windows.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// IPv4 addresses are host-order integers (10.0.0.1 = 0x0a000001).
// Configure routes serially. On any configuration error, close the handle.
#ifdef _WIN32
// module is borrowed from the process-wide verified Wintun loader.
void *tun_open(HMODULE module, unsigned int ip, unsigned int mtu, char *err, int cap);
#else
void *tun_open(unsigned int ip, unsigned int mtu, char *err, int cap);
#endif
unsigned tun_set_mtu(void *t, unsigned mtu);
int tun_route(void *t, unsigned int ip, int bits, char *err, int cap);

// Returns a byte count, zero on cancellation, or a negated system error code.
int tun_read(void *t, unsigned char *packet, int cap);
int tun_write(void *t, const unsigned char *packet, int len);

// Cancel wakes blocked readers. Join all users of the handle before closing.
void tun_cancel(void *t);
void tun_close(void *t);

#ifdef __cplusplus
}
#endif
