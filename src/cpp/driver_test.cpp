#include "driver.hpp"
#include <cassert>
#include <cwchar>

namespace {
struct LoadRequest {
    ec::Driver* driver;
    HANDLE start;
    HMODULE result{};
};
DWORD WINAPI loadTogether(void* raw) {
    auto& r=*static_cast<LoadRequest*>(raw);
    assert(WaitForSingleObject(r.start,10000)==WAIT_OBJECT_0);
    std::string error;
    r.result=r.driver->load(error);
    assert(r.result && error.empty());
    return 0;
}
} // namespace

// Loading the signed DLL and resolving exports does not install a driver,
// create an adapter, require elevation or mutate system routes.
void test_driver() {
    wchar_t path[MAX_PATH + 80];
    std::string error;
    {
        ec::Driver driver;
        HANDLE start=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        assert(start);
        LoadRequest callers[8]{};
        HANDLE workers[ARRAYSIZE(callers)]{};
        for (size_t i=0;i<ARRAYSIZE(callers);++i) {
            callers[i]={&driver,start};
            workers[i]=CreateThread(nullptr,0,loadTogether,&callers[i],0,nullptr);
            assert(workers[i]);
        }
        SetEvent(start);
        assert(WaitForMultipleObjects(ARRAYSIZE(workers),workers,TRUE,15000)==WAIT_OBJECT_0);
        for (auto h : workers) CloseHandle(h);
        CloseHandle(start);
        HMODULE module=driver.load(error);
        assert(module && error.empty());
        for (const auto& r : callers) assert(r.result==module);
        assert(GetModuleFileNameW(module,path,ARRAYSIZE(path)));
        const wchar_t* slash = std::wcsrchr(path, L'\\');
        assert(slash && !std::wcscmp(slash + 1, L"wintun.dll"));
        HANDLE writer = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        assert(writer == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
        assert(!DeleteFileW(path));
        for (const char* entry : {
                "WintunCreateAdapter", "WintunCloseAdapter", "WintunGetAdapterLUID",
                "WintunStartSession", "WintunEndSession", "WintunGetReadWaitEvent",
                "WintunReceivePacket", "WintunReleaseReceivePacket",
                "WintunAllocateSendPacket", "WintunSendPacket"})
            assert(GetProcAddress(module, entry));
        assert(driver.load(error)==module);
        assert(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    }
    assert(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    *std::wcsrchr(path, L'\\') = 0;
    assert(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
}
