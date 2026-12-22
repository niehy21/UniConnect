#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msi.h>
#include <cwchar>

// MSI assigns a different ProductCode to every build, including same-version
// upgrades. Resolve it from the stable component that owns this executable.
static constexpr wchar_t component[] = L"{CA191295-3A08-4CC7-AA87-1F93929C0C31}";

static int report(const wchar_t* message, DWORD code) {
    wchar_t detail[256];
    std::swprintf(detail, ARRAYSIZE(detail), L"%ls（Windows %lu）", message, code);
    MessageBoxW(nullptr, detail, L"卸载 UniConnect", MB_OK | MB_ICONERROR);
    return 1;
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    wchar_t product[39]{};
    UINT status = MsiGetProductCodeW(component, product);
    if (status != ERROR_SUCCESS)
        return report(L"无法找到 UniConnect 的安装记录，请在 Windows 设置中检查已安装的应用。", status);

    wchar_t system[MAX_PATH];
    UINT n = GetSystemDirectoryW(system, ARRAYSIZE(system));
    if (!n || n >= ARRAYSIZE(system))
        return report(L"无法定位 Windows Installer。", n ? ERROR_INSUFFICIENT_BUFFER : GetLastError());

    wchar_t exe[MAX_PATH + 16], command[64];
    std::swprintf(exe, ARRAYSIZE(exe), L"%ls\\msiexec.exe", system);
    std::swprintf(command, ARRAYSIZE(command), L"msiexec.exe /x %ls", product);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    // The MSI displays its normal confirmation dialog and handles elevation.
    // Launch from System32 and exit immediately so MSI can remove our directory.
    if (!CreateProcessW(exe, command, nullptr, nullptr, FALSE, 0, nullptr, system, &startup, &process))
        return report(L"无法启动 Windows Installer。", GetLastError());
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
