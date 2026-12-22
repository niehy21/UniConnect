#pragma once
#include "platform.hpp"
#include "../cpp/tls_config.h"
#include <mbedtls/aes.h>
#include <sys/stat.h>
#include <cstdio>
#include <string>

namespace ec {
inline FILE* openDebugLog() {
    const char* home = std::getenv("HOME");
    if (!home || home[0] != '/') return nullptr;
    std::string dir = std::string(home)+"/Library/Application Support/UniConnect";
    if (mkdir(dir.c_str(),0700) && errno!=EEXIST) return nullptr;
    const std::string path = dir + "/debug.log";
    struct stat st{};
    if (!lstat(path.c_str(),&st)) {
        if (!S_ISREG(st.st_mode) || st.st_uid!=getuid() || st.st_nlink!=1) return nullptr;
        if (st.st_size>1024*1024 && rename(path.c_str(),(path+".old").c_str())) return nullptr;
    }
    int fd = open(path.c_str(),O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return nullptr;
    FILE* log = nullptr;
    if (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==getuid() && st.st_nlink==1 &&
        !fchmod(fd,0600)) log=fdopen(fd,"a");
    if (!log) close(fd);
    return log;
}

// One ephemeral key per retry. Nothing from this buffer goes to config.ini.
// Persistent credentials are handled separately by the macOS Keychain.
struct RetrySecret {
    unsigned char key[32]{}, iv[16]{};
    ~RetrySecret() { clear(); }
    void clear() {
        SecureZeroMemory(key,sizeof(key));
        SecureZeroMemory(iv,sizeof(iv));
    }
    bool transform(std::string& password,bool encrypt) {
        if (encrypt) {
            arc4random_buf(key,sizeof(key));
            arc4random_buf(iv,sizeof(iv));
        }
        unsigned char copy[16];
        std::memcpy(copy,iv,sizeof(iv));
        mbedtls_aes_context ctx;
        mbedtls_aes_init(&ctx);
        auto* data = reinterpret_cast<unsigned char*>(password.data());
        int rc = encrypt ? mbedtls_aes_setkey_enc(&ctx,key,256) : mbedtls_aes_setkey_dec(&ctx,key,256);
        if (!rc) rc = mbedtls_aes_crypt_cbc(&ctx,encrypt?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,
                                           password.size(),copy,data,data);
        mbedtls_aes_free(&ctx);
        SecureZeroMemory(copy,sizeof(copy));
        if (!encrypt || rc) clear();
        return rc==0;
    }
};
} // namespace ec
