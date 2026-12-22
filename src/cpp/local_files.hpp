#pragma once
#include <windows.h>
#include <string>

namespace ec {
// Portable and installed builds share the same layout. Never resolve data
// files relative to the process working directory (e.g. a shortcut's folder).
inline std::wstring appFile(const wchar_t* name) {
    std::wstring exe(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, exe.data(), DWORD(exe.size()));
    if (!n || n >= exe.size()) return {};
    auto pos = exe.rfind(L'\\', n - 1);
    if (pos == std::wstring::npos) return {};
    exe.resize(pos + 1);
    exe.append(name);
    return exe;
}

// Avoid writing privileged log output through a link in a portable folder.
inline bool regularFile(HANDLE handle) {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info)
        && !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        && info.nNumberOfLinks == 1;
}
} // namespace ec
