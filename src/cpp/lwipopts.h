#pragma once

// Only the standalone SOCKS listener needs a user-mode IPv4 TCP stack.
// Each standalone session binds TCP to its own interface. The proxy loops
// serialize lwIP access and advance one shared timer (tcp_tmr).
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_TIMERS 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_STATS 0
#define LWIP_NOASSERT 1
#define LWIP_SINGLE_NETIF 0
#define LWIP_ARP 0
#define LWIP_ICMP 0
#define LWIP_UDP 0
#define IP_FRAG 0
#define IP_REASSEMBLY 0
#define MEM_ALIGNMENT 8
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define LWIP_HOOK_TCP_ISN(local, lp, remote, rp) ec_tcp_random()
#define LWIP_TCP_SACK_OUT 1
#define TCP_MSS 1360
#define TCP_WND 65535
#define TCP_SND_BUF 65535
#define TCP_OOSEQ_MAX_PBUFS 64
