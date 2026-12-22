#pragma once
#include <windows.h>

namespace ec {
inline constexpr wchar_t mainWindowClass[] = L"UniConnect.Native";

// Keep one handle until the last VPN worker has logged out. Existence of the
// named object is the guard; no thread waits on or owns the mutex.
class AppInstance {
    HANDLE handle;
    DWORD status;

public:
    explicit AppInstance(const wchar_t* name = L"Global\\UniConnect.3F9E0CA6-12F1-4F44-BFA1-E237F2E744BE")
        : handle(CreateMutexExW(nullptr,name,0,SYNCHRONIZE)), status(GetLastError()) {
        if (handle && status==ERROR_ALREADY_EXISTS) {
            CloseHandle(handle);
            handle=nullptr;
        }
    }
    ~AppInstance() { if (handle) CloseHandle(handle); }
    AppInstance(const AppInstance&) = delete;
    AppInstance& operator=(const AppInstance&) = delete;

    bool primary() const { return handle!=nullptr; }

    bool start(const wchar_t* windowClass=mainWindowClass) const {
        // A previous build can have a window but no mutex. During simultaneous
        // launches the reverse is possible. Never start a second client if the
        // first is still starting, logging out or on another Windows desktop.
        for (int attempt=0;;++attempt) {
            HWND existing=FindWindowW(windowClass,nullptr);
            if (existing) {
                DWORD pid{};
                if (GetWindowThreadProcessId(existing,&pid)) AllowSetForegroundWindow(pid);
                PostMessageW(existing,WM_SYSCOMMAND,SC_RESTORE,0);
                return false;
            }
            if (primary()) return true;
            if (status!=ERROR_ALREADY_EXISTS && status!=ERROR_ACCESS_DENIED) {
                MessageBoxW(nullptr,L"无法确认 UniConnect 的运行状态，已取消启动。",L"UniConnect",MB_ICONERROR);
                return false;
            }
            if (attempt==20) return false;
            Sleep(25);
        }
    }
};
} // namespace ec
