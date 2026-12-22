#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include "tun.h"
#include <climits>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <new>

namespace {

// Wintun 0.14.1 API. Keep handles and exports local to the loaded module.
using Adapter = struct _WINTUN_ADAPTER *;
using Session = struct _TUN_SESSION *;
struct Wintun {
    Adapter (WINAPI *CreateAdapter)(LPCWSTR, LPCWSTR, const GUID *);
    void (WINAPI *CloseAdapter)(Adapter);
    void (WINAPI *GetAdapterLUID)(Adapter, NET_LUID *);
    Session (WINAPI *StartSession)(Adapter, DWORD);
    void (WINAPI *EndSession)(Session);
    HANDLE (WINAPI *GetReadWaitEvent)(Session);
    BYTE *(WINAPI *ReceivePacket)(Session, DWORD *);
    void (WINAPI *ReleaseReceivePacket)(Session, const BYTE *);
    BYTE *(WINAPI *AllocateSendPacket)(Session, DWORD);
    void (WINAPI *SendPacket)(Session, const BYTE *);

    bool resolve(HMODULE module) {
#define LOAD(name) do { \
        FARPROC fn = GetProcAddress(module, "Wintun" #name); \
        if (!fn) return false; \
        static_assert(sizeof(fn) == sizeof(name)); \
        std::memcpy(&name, &fn, sizeof(fn)); \
    } while (false)
        LOAD(CreateAdapter);
        LOAD(CloseAdapter);
        LOAD(GetAdapterLUID);
        LOAD(StartSession);
        LOAD(EndSession);
        LOAD(GetReadWaitEvent);
        LOAD(ReceivePacket);
        LOAD(ReleaseReceivePacket);
        LOAD(AllocateSendPacket);
        LOAD(SendPacket);
#undef LOAD
        return true;
    }
};

// Record only successfully created prefixes, in blocks to avoid reallocating
// and copying a growing table for large resource lists.
struct Prefix {
    unsigned ip;
    BYTE bits;
};
struct RouteBlock {
    RouteBlock *previous;
    unsigned count;
    Prefix entries[256];
};

struct Tunnel {
    Wintun api;
    Adapter adapter;
    Session session;
    HANDLE stop;
    HANDLE readable; // borrowed from the session
    volatile LONG cancelled;
    NET_LUID luid;
    MIB_UNICASTIPADDRESS_ROW address;
    bool assigned;
    RouteBlock *routes;
};

template <typename T> T *allocate() {
    void *p = HeapAlloc(GetProcessHeap(), 0, sizeof(T));
    return p ? new (p) T{} : nullptr;
}

int fail(char *err, int cap, const char *what, DWORD code) {
    if (err && cap > 0) {
        const char *hint = code == ERROR_ACCESS_DENIED ? "，请以管理员身份运行" : "";
        int n = std::snprintf(err, cap, "%s失败（Windows %lu）%s", what, code, hint);
        if (n < 0 || n >= cap) std::snprintf(err, cap, "Error %lu", code);
    }
    return 0;
}

int ioError(DWORD code) {
    return code && code <= INT_MAX ? -static_cast<int>(code) : -ERROR_GEN_FAILURE;
}

MIB_IPFORWARD_ROW2 makeRoute(NET_LUID luid, Prefix prefix) {
    MIB_IPFORWARD_ROW2 route{};
    InitializeIpForwardEntry(&route);
    route.InterfaceLuid = luid;
    route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(prefix.ip);
    route.DestinationPrefix.PrefixLength = prefix.bits;
    route.SitePrefixLength = 0;
    route.NextHop.Ipv4.sin_family = AF_INET; // on-link, no router
    route.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
    route.Metric = 0;
    return route;
}

bool stopped(Tunnel *t) {
    return InterlockedCompareExchange(&t->cancelled, 0, 0) != 0;
}

} // namespace

extern "C" unsigned tun_set_mtu(void *handle, unsigned mtu) {
    auto t = static_cast<Tunnel *>(handle);
    if (!t || !t->luid.Value || mtu < 576 || mtu > 65535) return ERROR_INVALID_PARAMETER;
    MIB_IPINTERFACE_ROW iface{};
    iface.Family = AF_INET;
    iface.InterfaceLuid = t->luid;
    DWORD status = GetIpInterfaceEntry(&iface);
    if (status) return status;
    iface.SitePrefixLength = 0; // required for IPv4 by SetIpInterfaceEntry
    iface.NlMtu = mtu;
    iface.UseAutomaticMetric = FALSE;
    iface.Metric = 1;
    return SetIpInterfaceEntry(&iface);
}

extern "C" void *tun_open(HMODULE module, unsigned ip, unsigned mtu, char *err, int cap) {
    if (err && cap > 0) err[0] = 0;
    auto t = allocate<Tunnel>();
    auto abortOpen = [&](const char *step, DWORD code) -> void * {
        fail(err, cap, step, code);
        tun_close(t);
        return nullptr;
    };
    if (!t) return abortOpen("分配内存", ERROR_NOT_ENOUGH_MEMORY);
    if (!(ip >> 24) || (ip >> 24) == 127 || (ip >> 24) >= 224 || mtu < 576 || mtu > 65535)
        return abortOpen("校验虚拟网卡参数", ERROR_INVALID_PARAMETER);
    if (!module || !t->api.resolve(module))
        return abortOpen("解析 Wintun 接口", ERROR_PROC_NOT_FOUND);
    t->stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!t->stop) return abortOpen("创建停止事件", GetLastError());

    // Always create our own adapter, never open or reconfigure an existing one.
    wchar_t name[64];
    static volatile LONG serial = 0;
    std::swprintf(name, 64, L"UniConnect %lu-%ld", GetCurrentProcessId(), InterlockedIncrement(&serial));
    t->adapter = t->api.CreateAdapter(name, L"UniConnect", nullptr);
    if (!t->adapter) return abortOpen("创建 Wintun 网卡", GetLastError());
    t->api.GetAdapterLUID(t->adapter, &t->luid);
    if (!t->luid.Value) return abortOpen("获取网卡标识", ERROR_INVALID_DATA);
    t->session = t->api.StartSession(t->adapter, 4 * 1024 * 1024);
    if (!t->session) return abortOpen("启动 Wintun", GetLastError());
    t->readable = t->api.GetReadWaitEvent(t->session);
    if (!t->readable) return abortOpen("获取收包事件", ERROR_INVALID_HANDLE);

    DWORD status = tun_set_mtu(t, mtu);
    if (status) return abortOpen("设置网卡 MTU", status);

    InitializeUnicastIpAddressEntry(&t->address);
    t->address.InterfaceLuid = t->luid;
    t->address.Address.Ipv4.sin_family = AF_INET;
    t->address.Address.Ipv4.sin_addr.s_addr = htonl(ip);
    t->address.OnLinkPrefixLength = 32;
    t->address.DadState = IpDadStatePreferred;
    status = CreateUnicastIpAddressEntry(&t->address);
    if (status) return abortOpen("设置虚拟 IPv4 地址", status);
    t->assigned = true;
    return t;
}

extern "C" int tun_route(void *handle, unsigned ip, int bits, char *err, int cap) {
    auto t = static_cast<Tunnel *>(handle);
    if (err && cap > 0) err[0] = 0;
    if (!t || bits < 1 || bits > 32 || (ip & ~(UINT_MAX << (32 - bits))))
        return fail(err, cap, "校验分流前缀", ERROR_INVALID_PARAMETER);
    if (stopped(t)) return fail(err, cap, "添加分流路由", ERROR_CANCELLED);
    if (!t->routes || t->routes->count == ARRAYSIZE(t->routes->entries)) {
        auto block = allocate<RouteBlock>();
        if (!block) return fail(err, cap, "记录分流路由", ERROR_NOT_ENOUGH_MEMORY);
        block->previous = t->routes;
        t->routes = block;
    }
    Prefix prefix{ip, static_cast<BYTE>(bits)};
    auto route = makeRoute(t->luid, prefix);
    DWORD status = CreateIpForwardEntry2(&route);
    if (status) return fail(err, cap, "添加分流路由", status);
    t->routes->entries[t->routes->count++] = prefix;
    return 1;
}

extern "C" int tun_read(void *handle, unsigned char *packet, int cap) {
    auto t = static_cast<Tunnel *>(handle);
    if (!t || !packet || cap <= 0) return -ERROR_INVALID_PARAMETER;
    HANDLE events[] = {t->stop, t->readable};
    while (!stopped(t)) {
        DWORD n = 0;
        BYTE *data = t->api.ReceivePacket(t->session, &n);
        if (data) {
            int result;
            if (!n || n > 65535) result = -ERROR_INVALID_DATA;
            else if (n > static_cast<DWORD>(cap)) result = -ERROR_INSUFFICIENT_BUFFER;
            else {
                std::memcpy(packet, data, n);
                result = static_cast<int>(n);
            }
            t->api.ReleaseReceivePacket(t->session, data);
            return result;
        }
        DWORD code = GetLastError();
        if (code != ERROR_NO_MORE_ITEMS) return ioError(code);
        DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
        if (wait == WAIT_OBJECT_0) return 0;
        if (wait != WAIT_OBJECT_0 + 1) return ioError(GetLastError());
    }
    return 0;
}

extern "C" int tun_write(void *handle, const unsigned char *packet, int len) {
    auto t = static_cast<Tunnel *>(handle);
    if (!t || !packet || len <= 0 || len > 65535) return -ERROR_INVALID_PARAMETER;
    if (stopped(t)) return 0;
    BYTE *data = t->api.AllocateSendPacket(t->session, static_cast<DWORD>(len));
    if (!data) return ioError(GetLastError());
    std::memcpy(data, packet, len);
    t->api.SendPacket(t->session, data);
    return len;
}

extern "C" void tun_cancel(void *handle) {
    auto t = static_cast<Tunnel *>(handle);
    if (t && t->stop) {
        InterlockedExchange(&t->cancelled, 1);
        SetEvent(t->stop);
    }
}

extern "C" void tun_close(void *handle) {
    auto t = static_cast<Tunnel *>(handle);
    if (!t) return;
    tun_cancel(t);
    while (auto block = t->routes) {
        while (block->count) {
            auto route = makeRoute(t->luid, block->entries[--block->count]);
            DeleteIpForwardEntry2(&route);
        }
        t->routes = block->previous;
        HeapFree(GetProcessHeap(), 0, block);
    }
    if (t->assigned) DeleteUnicastIpAddressEntry(&t->address);
    if (t->session) t->api.EndSession(t->session);
    if (t->adapter) t->api.CloseAdapter(t->adapter);
    if (t->stop) CloseHandle(t->stop);
    HeapFree(GetProcessHeap(), 0, t);
}
