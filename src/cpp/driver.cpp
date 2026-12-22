#include "driver.hpp"
#include <bcrypt.h>
#include <zlib.h>
#include <cstring>
#include <cwchar>
#include <vector>

namespace ec {
namespace {
// Pin the original signed AMD64 DLL from Wintun 0.14.1. The compressed
// resource may vary between builds, but the extracted bytes must not.
constexpr DWORD dllSize = 427552;
constexpr BYTE digest[] = {
    0xe5,0xda,0x84,0x47,0xdc,0x2c,0x32,0x0e,0xdc,0x0f,0xc5,0x2f,0xa0,0x18,0x85,0xc1,
    0x03,0xde,0x8c,0x11,0x84,0x81,0xf6,0x83,0x64,0x3c,0xac,0xc3,0x22,0x0d,0xaf,0xce
};

bool verified(BYTE* data) {
    BYTE hash[sizeof(digest)];
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, data, dllSize, hash, sizeof(hash)) >= 0 &&
           std::memcmp(hash, digest, sizeof(hash)) == 0;
}

bool unpack(BYTE* data) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(102), RT_RCDATA);
    if (!resource) return false;
    HGLOBAL handle = LoadResource(nullptr, resource);
    if (!handle) return false;
    z_stream zs{};
    zs.next_in = static_cast<Bytef*>(LockResource(handle));
    zs.avail_in = SizeofResource(nullptr, resource);
    zs.next_out = data;
    zs.avail_out = dllSize + 1;
    if (!zs.next_in || !zs.avail_in || inflateInit2(&zs, MAX_WBITS + 16) != Z_OK) return false;
    bool ok = inflate(&zs, Z_FINISH) == Z_STREAM_END && !zs.avail_in && zs.total_out == dllSize;
    inflateEnd(&zs);
    return ok && verified(data);
}

bool regular(HANDLE handle, bool isDirectory) {
    BY_HANDLE_FILE_INFORMATION info{};
    return handle != INVALID_HANDLE_VALUE && GetFileInformationByHandle(handle, &info) &&
           !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == isDirectory;
}
} // namespace

void Driver::reset() {
    if (module) FreeLibrary(module);
    module = nullptr;
    if (locked != INVALID_HANDLE_VALUE) CloseHandle(locked);
    if (created) DeleteFileW(filename);
    if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
    if (directoryLength) {
        filename[directoryLength] = 0;
        RemoveDirectoryW(filename);
    }
    locked = directory = INVALID_HANDLE_VALUE;
    created = false;
    directoryLength = 0;
}

Driver::~Driver() { reset(); }

HMODULE Driver::load(std::string& error) {
    // Each separately loaded copy tries to open the same private namespace,
    // which can fail with ERROR_DUP_NAME even for distinct adapter names.
    AcquireSRWLockExclusive(&lock);
    if (!module) loadVerified(error);
    HMODULE result = module;
    ReleaseSRWLockExclusive(&lock);
    return result;
}

void Driver::loadVerified(std::string& error) {
    auto fail = [&](const char* msg) {
        reset();
        error = msg;
    };
    std::vector<BYTE> data(dllSize + 1);
    if (!unpack(data.data())) return fail("内置 Wintun 组件缺失或完整性校验失败");

    DWORD n = GetTempPathW(MAX_PATH + 1, filename);
    if (!n || n > MAX_PATH || filename[1] != ':' || filename[2] != L'\\')
        return fail("请使用本机临时目录解压 Wintun 组件");
    wchar_t root[] = {filename[0], L':', L'\\', 0};
    if (GetDriveTypeW(root) == DRIVE_REMOTE) return fail("Wintun 临时目录不能位于网络驱动器");
    BYTE nonce[16];
    if (BCryptGenRandom(nullptr, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return fail("无法生成 Wintun 临时目录名");
    constexpr wchar_t hex[] = L"0123456789abcdef";
    constexpr wchar_t prefix[] = L"UniConnect-";
    std::wcscpy(filename + n, prefix);
    n += ARRAYSIZE(prefix) - 1;
    for (BYTE b : nonce) {
        filename[n++] = hex[b >> 4];
        filename[n++] = hex[b & 15];
    }
    filename[n] = 0;
    if (!CreateDirectoryW(filename, nullptr)) return fail("无法创建 Wintun 临时目录");
    directoryLength = n;
    // Lock the directory against replacement, reject links, and use its
    // canonical local path for every operation, including LoadLibraryExW.
    directory = CreateFileW(filename, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (!regular(directory, true)) return fail("无法锁定 Wintun 临时目录");
    wchar_t resolved[ARRAYSIZE(filename)];
    constexpr wchar_t suffix[] = L"\\wintun.dll";
    n = GetFinalPathNameByHandleW(directory, resolved, ARRAYSIZE(resolved), FILE_NAME_NORMALIZED);
    if (n < 7 || n > ARRAYSIZE(filename) - ARRAYSIZE(suffix) ||
        resolved[5] != L':' || resolved[6] != L'\\')
        return fail("无法确定 Wintun 组件的本机路径");
    std::wcscpy(filename, resolved);
    directoryLength = n;
    std::wcscpy(filename + n, suffix);

    HANDLE writer = CreateFileW(filename, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (writer == INVALID_HANDLE_VALUE) return fail("无法创建 Wintun 组件文件");
    created = true;
    DWORD count;
    bool ok = WriteFile(writer, data.data(), dllSize, &count, nullptr) && count == dllSize;
    if (!CloseHandle(writer) || !ok) return fail("写入 Wintun 组件失败");

    // Re-open without write or delete sharing. Verify the bytes again under
    // this lock so a replacement between the two opens cannot be loaded.
    locked = CreateFileW(filename, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (!regular(locked, false)) return fail("无法锁定 Wintun 组件");
    if (!ReadFile(locked, data.data(), dllSize + 1, &count, nullptr) ||
        count != dllSize || !verified(data.data())) return fail("Wintun 文件完整性校验失败");

    // Load only the verified canonical file and system dependencies.
    module = LoadLibraryExW(filename,nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) {
        DWORD code = GetLastError();
        reset();
        error = "加载 wintun.dll 失败（Windows " + std::to_string(code) + "）";
    }
}
} // namespace ec
