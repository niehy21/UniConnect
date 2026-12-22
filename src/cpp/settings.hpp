#pragma once
#include "local_files.hpp"
#include <wincrypt.h>
#include <map>
#include <string_view>
#include <vector>

namespace ec {
struct ConnectionProfile {
    std::wstring name;
    bool uni = false;
    int serverPort = 0; // Zero means the field has not been filled in.
    bool tun = true, compatible = false;
    int port = 0;
    int slot = 0; // runtime ID is stable even when an earlier tab is removed
    std::wstring server, account;
    std::string protectedPassword;
    ConnectionProfile(std::wstring title=L"",bool isUni=false,int id=0)
        : name(title),uni(isUni),slot(id) {}
};

struct SettingsData {
    bool autoConnect = false;
    bool tray = false, closeToTray = true;
    bool remember = true, rememberPassword = true, debug = false;
    static constexpr size_t maxProfiles = 32, maxFile = 1024*1024;
    std::vector<ConnectionProfile> profiles{{L"EasyConnect"},{L"UniVPN",true,1}};
    // SHA-256(endpoint, protocol, channel) -> SHA-256(leaf DER).
    // Records are independent of accounts and profile names.
    std::map<std::string,std::string> trustedGateways;
    static constexpr size_t maxPins = 512;
    size_t selected = 0;
    ConnectionProfile& active() { return profiles[selected]; }
    const ConnectionProfile& active() const { return profiles[selected]; }

    void forgetDisabled() {
        if (!remember) rememberPassword=false;
        for (auto& p : profiles) {
            if (!rememberPassword) p.protectedPassword.clear();
            if (!remember) {
                p.server.clear();
                p.account.clear();
                p.serverPort = 0;
            }
        }
    }

    // Only encrypted bytes have a serialization path. The plaintext password
    // lives in the masked edit control and short-lived, cleared login buffers.
    bool setProtected(ConnectionProfile& profile,const DATA_BLOB& blob) {
        constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
        DWORD size{};
        if (!blob.cbData || !CryptBinaryToStringA(blob.pbData,blob.cbData,flags,nullptr,&size)) return false;
        std::string encoded(size,0);
        if (!CryptBinaryToStringA(blob.pbData,blob.cbData,flags,encoded.data(),&size)) return false;
        encoded.resize(size);
        profile.protectedPassword.swap(encoded);
        return true;
    }

    bool load(const std::wstring& path,bool create=true) {
        if (path.empty()) return false;
        HANDLE f = CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,
                               OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if (f == INVALID_HANDLE_VALUE) {
            if (GetLastError()!=ERROR_FILE_NOT_FOUND) return false;
            // A first launch creates a visible, editable set of defaults.
            // Do not overwrite another process's newly saved settings.
            if (!create) { *this=SettingsData{}; return true; }
            return publish(path, false);
        }
        LARGE_INTEGER size{};
        bool ok = regularFile(f) && GetFileSizeEx(f,&size) && size.QuadPart<=LONGLONG(maxFile);
        std::string bytes;
        if (ok && size.QuadPart) {
            bytes.resize(size.LowPart);
            DWORD n{};
            ok = ReadFile(f,bytes.data(),size.LowPart,&n,nullptr) && n==size.LowPart;
        }
        CloseHandle(f);
        if (!ok || bytes.find('\0')!=bytes.npos) return false;
        std::string_view in(bytes);
        if (in.substr(0,3)=="\xef\xbb\xbf") in.remove_prefix(3);
        *this = SettingsData{};
        std::string_view section;
        std::vector<ConnectionProfile> loaded;
        bool legacyDomain[maxProfiles]{};
        int selectedIndex = 1;
        ConnectionProfile* entry = nullptr;
        while (!in.empty()) {
            auto end = in.find('\n');
            auto line = in.substr(0,end);
            in.remove_prefix(end==in.npos ? in.size() : end+1);
            if (!line.empty() && line.back()=='\r') line.remove_suffix(1);
            if (line.empty() || line.front()==';' || line.front()=='#') continue;
            if (line.front()=='[' && line.back()==']') {
                section = line.substr(1,line.size()-2);
                entry = nullptr;
                if (section.substr(0,4)=="VPN.") {
                    int slot = 0;
                    readPort(section.substr(4),slot);
                    if (!slot || size_t(slot)>maxProfiles) return false;
                    if (loaded.size()<size_t(slot)) loaded.resize(slot);
                    entry = &loaded[slot-1];
                } else if (section=="Login") {
                    // A pre-tab config.ini stores the EasyConnect login here.
                    entry = &profiles.front();
                }
                continue;
            }
            auto equal = line.find('=');
            if (equal==line.npos) continue;
            auto name = trim(line.substr(0,equal)), value = line.substr(equal+1);
            auto flag = [&](bool& field) {
                if (trim(value)=="1") field=true;
                if (trim(value)=="0") field=false;
            };
            if (section=="TrustedGateways") {
                std::string key=hashText(name), pin=hashText(trim(value));
                if (key.empty() || pin.empty() || trustedGateways.size()>=maxPins ||
                    !trustedGateways.emplace(key,pin).second) return false;
            } else if (section=="Connection" || (entry && section!="Login" &&
                    (name=="Mode" || name=="EnableSOCKS5" || name=="SOCKS5Port"))) {
                auto& p = entry ? *entry : profiles.front();
                if (name=="Selected") readPort(trim(value),selectedIndex);
                else if (name=="Mode") {
                    if (trim(value)=="TUN") p.tun=true;
                    if (trim(value)=="SOCKS5") p.tun=false;
                } else if (name=="EnableSOCKS5") flag(p.compatible);
                else if (name=="SOCKS5Port") readPort(trim(value),p.port);
            } else if (section=="Settings") {
                if (name=="AutoConnect") flag(autoConnect);
            } else if (section=="Window") {
                if (name=="MinimizeToTray") flag(tray);
                else if (name=="CloseToTray") flag(closeToTray);
            } else if (entry) {
                auto& p = *entry;
                if (section=="Login" && name=="RememberAccount") flag(remember);
                else if (section=="Login" && name=="RememberPassword") flag(rememberPassword);
                else if (section!="Login" && name=="Name") p.name = decode(value,32);
                else if (section!="Login" && name=="Type") {
                    if (trim(value)!="EasyConnect" && trim(value)!="UniVPN") return false;
                    p.uni = trim(value)=="UniVPN";
                }
                else if (name=="Server") p.server = decode(value);
                else if (name=="Port") readPort(trim(value),p.serverPort);
                else if (name=="Username") p.account = decode(value);
                else if (section!="Login" && name=="Domain" && !value.empty())
                    legacyDomain[entry-loaded.data()]=true;
                else if (name=="PasswordDPAPI" && value.size()<=11000 &&
                         value.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")==value.npos)
                    p.protectedPassword.assign(value);
            } else if (section=="Diagnostics" && name=="Debug") flag(debug);
        }
        if (!loaded.empty()) {
            for (const auto& p : loaded) if (p.name.empty()) return false;
            for (size_t i=0; i<loaded.size(); ++i) loaded[i].slot=int(i);
            profiles = std::move(loaded);
            if (size_t(selectedIndex)<=profiles.size()) selected = selectedIndex-1;
        }
        for (auto& p : profiles) {
            // An old UniVPN password may have been issued to another realm.
            if (p.uni && legacyDomain[p.slot]) p.protectedPassword.clear();
            // Earlier versions filled even untouched tabs with generated ports.
            if (p.server.find_first_not_of(L" \t")==p.server.npos) {
                if (p.serverPort==443) p.serverPort=0;
                if (p.tun && !p.compatible && p.port==1080+p.slot) p.port=0;
            }
        }
        forgetDisabled();
        return true;
    }

    std::string pinFor(const std::string& key) const {
        auto it=trustedGateways.find(key);
        return it==trustedGateways.end() ? std::string{} : it->second;
    }

    bool refreshPins(const std::wstring& path) {
        SettingsData disk;
        if (!disk.load(path,false)) return false;
        trustedGateways.swap(disk.trustedGateways);
        return true;
    }

    // All instances publish atomically. Serialize read/merge/rename as
    // well, so a stale window cannot undo a certificate change on exit.
    bool save(const std::wstring& path,const std::string& key={},const std::string& pin={},
              const std::string& previous={}) {
        struct Writer {
            HANDLE mutex=CreateMutexW(nullptr,FALSE,L"Local\\UniConnect.ConfigWriter");
            DWORD state=mutex ? WaitForSingleObject(mutex,3000) : WAIT_FAILED;
            bool locked() const { return state==WAIT_OBJECT_0 || state==WAIT_ABANDONED; }
            ~Writer() {
                if (locked()) ReleaseMutex(mutex);
                if (mutex) CloseHandle(mutex);
            }
        } writer;
        if (!writer.locked()) return false;
        if (key.empty()) return refreshPins(path) && publish(path,true);

        // A certificate decision changes only that pin, not the other
        // window's profiles. Check again after the modal confirmation.
        SettingsData disk;
        if (!disk.load(path,false)) return false;
        const auto latest=disk.pinFor(key);
        if (latest!=previous && latest!=pin) return false;
        disk.trustedGateways[key]=pin;
        if (!disk.publish(path,true)) return false;
        trustedGateways.swap(disk.trustedGateways);
        return true;
    }

private:
    bool publish(const std::wstring& path, bool replace) const {
        if (path.empty()) return false;
        std::string data="[Connection]";
        auto flag = [&](const char* name, bool value) {
            data += "\r\n";
            data += name;
            data += value ? "=1" : "=0";
        };
        data += "\r\nSelected="+std::to_string(selected+1);
        data += "\r\n\r\n[Settings]";
        flag("AutoConnect",autoConnect);
        data += "\r\n\r\n[Window]";
        flag("MinimizeToTray",tray);
        flag("CloseToTray",closeToTray);
        data += "\r\n\r\n[Login]";
        flag("RememberAccount",remember);
        flag("RememberPassword",remember && rememberPassword);
        if (profiles.size()>maxProfiles || selected>=profiles.size()) return false;
        for (size_t i=0; i<profiles.size(); ++i) {
            const auto& p = profiles[i];
            if (p.name.empty() || p.name.size()>32) return false;
            for (const auto* field : {&p.name,&p.server,&p.account})
                if (field->find_first_of(L"\r\n")!=field->npos || field->find(L'\0')!=field->npos) return false;
            data += "\r\n\r\n[VPN."+std::to_string(i+1)+"]\r\nName="+encode(p.name);
            data += p.uni ? "\r\nType=UniVPN" : "\r\nType=EasyConnect";
            data += p.tun ? "\r\nMode=TUN" : "\r\nMode=SOCKS5";
            flag("EnableSOCKS5",p.compatible);
            data += "\r\nSOCKS5Port=";
            if (p.port) data += std::to_string(p.port);
            if (!remember) continue;
            data += "\r\nServer="+encode(p.server)+"\r\nPort=";
            if (p.serverPort) data += std::to_string(p.serverPort);
            data += "\r\nUsername="+encode(p.account);
            if (rememberPassword && !p.protectedPassword.empty()) data += "\r\nPasswordDPAPI="+p.protectedPassword;
        }
        if (!trustedGateways.empty()) {
            if (trustedGateways.size()>maxPins) return false;
            data += "\r\n\r\n[TrustedGateways]";
            for (const auto& item : trustedGateways) {
                if (hashText(item.first).empty() || hashText(item.second).empty()) return false;
                data += "\r\n"+item.first+"="+item.second;
            }
        }
        data += "\r\n\r\n[Diagnostics]";
        flag("Debug",debug);
        data += "\r\n";

        if (data.size()>maxFile) return false;
        // Publish a complete UTF-8 INI in one rename. A failed write leaves
        // the previous settings intact and never falls back to another folder.
        auto temp = path+L"."+std::to_wstring(GetCurrentProcessId())+L"."+std::to_wstring(GetTickCount64())+L".tmp";
        HANDLE f = CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if (f==INVALID_HANDLE_VALUE) return false;
        DWORD n{};
        bool ok = WriteFile(f,data.data(),DWORD(data.size()),&n,nullptr) && n==data.size() && FlushFileBuffers(f);
        const DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
        if (CloseHandle(f) && ok && MoveFileExW(temp.c_str(),path.c_str(),flags)) return true;
        DeleteFileW(temp.c_str());
        return false;
    }

    static std::string hashText(std::string_view text) {
        if (text.size()!=64) return {};
        std::string hex(text);
        for (auto& c : hex) {
            if (c>='a' && c<='f') c-=32;
            if ((c<'A' || c>'F') && (c<'0' || c>'9')) return {};
        }
        return hex;
    }
    static std::string_view trim(std::string_view s) {
        auto i=s.find_first_not_of(" \t");
        return i==s.npos ? std::string_view{} : s.substr(i,s.find_last_not_of(" \t")-i+1);
    }
    static void readPort(std::string_view s,int& value) {
        int n=0;
        for (char c : s) {
            if (c<'0' || c>'9' || (n=n*10+c-'0')>65535) return;
        }
        if (n) value=n;
    }
    static std::wstring decode(std::string_view s,int limit=255) {
        std::wstring text(limit,0);
        if (s.empty() || s.find_first_of("\r\n")!=s.npos) return {};
        int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),text.data(),limit);
        text.resize(n);
        return text;
    }
    static std::string encode(const std::wstring& value) {
        std::string bytes(value.size()*3,0);
        if (value.empty()) return {};
        int n=WideCharToMultiByte(CP_UTF8,0,value.data(),int(value.size()),bytes.data(),int(bytes.size()),nullptr,nullptr);
        bytes.resize(n);
        return bytes;
    }
};
} // namespace ec
