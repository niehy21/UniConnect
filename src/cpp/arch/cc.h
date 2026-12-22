#pragma once

#include <stdint.h>
#include <sys/types.h>
#ifndef SSIZE_MAX
#define SSIZE_MAX INTPTR_MAX
#endif
#define LWIP_NO_UNISTD_H 1
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS

#ifdef __cplusplus
extern "C"
#endif
uint32_t ec_tcp_random(void);

#define LWIP_RAND() ec_tcp_random()
#define LWIP_PLATFORM_DIAG(x) ((void)0)
