#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <string>

namespace ec {

// One instance per process. All tunnels borrow the module until shutdown.
struct Driver {
    Driver() = default;
    Driver(const Driver&) = delete;
    Driver& operator=(const Driver&) = delete;
    ~Driver();
    HMODULE load(std::string& error);

private:
    SRWLOCK lock = SRWLOCK_INIT;
    HMODULE module{};
    void loadVerified(std::string& error);
    HANDLE directory = INVALID_HANDLE_VALUE, locked = INVALID_HANDLE_VALUE;
    wchar_t filename[MAX_PATH + 80]{};
    DWORD directoryLength = 0;
    bool created = false;
    void reset();
};
} // namespace ec
