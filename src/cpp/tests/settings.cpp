// Independent test executable with stubbed VPN functions. Never open the
// real config.ini or modify a user's login settings.
#include "../../ui_windows.cpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cwchar>

// The UI test executable never links the real Windows startup implementation.
namespace {
bool startupState, denyStartup, checkingAutoLogin;
int startupWrites;
}
namespace ec {
bool startupEnabled() {
    return startupState;
}
bool setStartup(bool enabled,std::wstring& error) {
    ++startupWrites;
    if (denyStartup) {
        error=L"测试拒绝修改启动项";
        return false;
    }
    startupState=enabled;
    return true;
}
}

namespace {
std::string readConfig() {
    HANDLE file=CreateFileW(configPath.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                            OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    assert(file!=INVALID_HANDLE_VALUE);
    std::string data(16384,0);
    DWORD n=0;
    assert(ReadFile(file,data.data(),DWORD(data.size()),&n,nullptr));
    CloseHandle(file);
    assert(n && n<data.size());
    data.resize(n);
    return data;
}
void replaceConfig(const std::string& data) {
    HANDLE file=CreateFileW(configPath.c_str(),GENERIC_WRITE,0,nullptr,TRUNCATE_EXISTING,0,nullptr);
    DWORD n{};
    assert(file!=INVALID_HANDLE_VALUE && WriteFile(file,data.data(),DWORD(data.size()),&n,nullptr));
    assert(n==data.size() && CloseHandle(file));
}
constexpr wchar_t secret[]=L"test-密碼-1234";
int connectCount, disconnectCount, shutdownCount;
void verifyText(int id, const wchar_t* expected) {
    wchar_t text[1025];
    textOf(id,text,ARRAYSIZE(text));
    assert(!std::wcscmp(text,expected));
    SecureZeroMemory(text,sizeof(text));
}
void defaults() {
    verifyText(ServerPort,L"");
    showPage(Options);
    assert(checked(Tun) && !checked(Compatible) && !IsWindowEnabled(controls[ProxyPort]));
    verifyText(ProxyPort,L"");
    assert(!checked(StartWithWindows) && !checked(AutoConnect) && !settings.autoConnect);
    assert(!checked(HideToTray) && checked(CloseToTray));
    assert(checked(Remember) && checked(RememberPassword) && !checked(DebugLog));
    command(Back);
}

void startupTests() {
    auto initial=readConfig();
    assert(initial.find("[Settings]\r\nAutoConnect=0")!=initial.npos && !startupWrites);
    command(Settings);
    RECT previous{};
    for (int id : {ProxyPort,StartWithWindows,AutoConnect,HideToTray,CloseToTray,Remember,RememberPassword,DebugLog,Save}) {
        RECT bounds{};
        assert(GetWindowRect(controls[id],&bounds));
        assert(id==ProxyPort || previous.bottom<=bounds.top);
        previous=bounds;
    }
    assert(IsWindowEnabled(controls[StartWithWindows]) && IsWindowEnabled(controls[AutoConnect]));
    check(StartWithWindows,true);
    check(AutoConnect,true);
    command(Back);
    command(Save); // A hidden Save button cannot apply discarded changes.
    assert(!startupWrites && !settings.autoConnect && readConfig()==initial);
    command(Settings);
    assert(!checked(StartWithWindows) && !checked(AutoConnect));
    check(StartWithWindows,true);
    check(AutoConnect,true);
    check(RememberPassword,false);
    denyStartup=true;
    std::wstring error;
    assert(!saveSettings(error) && error==L"测试拒绝修改启动项");
    assert(!startupState && !checked(StartWithWindows) && startupWrites==1);
    assert(!settings.autoConnect && settings.rememberPassword && readConfig()==initial);
    denyStartup=false;
    check(RememberPassword,true);
    check(StartWithWindows,true);
    // Deny replacement of the temporary INI after the simulated startup write.
    HANDLE lock=CreateFileW(configPath.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                            OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    assert(lock!=INVALID_HANDLE_VALUE && !saveSettings(error) && error.find(L"config.ini")!=error.npos);
    CloseHandle(lock);
    assert(!startupState && !checked(StartWithWindows) && startupWrites==3);
    assert(!settings.autoConnect && readConfig()==initial);
    check(StartWithWindows,true);
    command(Save);
    assert(startupState && startupWrites==4 && settings.autoConnect);
    auto saved=readConfig();
    assert(saved.find("[Settings]\r\nAutoConnect=1")!=saved.npos && saved.find("Startup")==saved.npos);
    loadSettings();
    command(TabB);
    command(Settings);
    assert(checked(StartWithWindows) && checked(AutoConnect));
    startupState=false; // A change made outside this window must survive unrelated saves.
    command(Save);
    assert(startupWrites==4 && !startupState);
    command(Settings);
    assert(!checked(StartWithWindows) && checked(AutoConnect));
    check(AutoConnect,false);
    command(Save);
    assert(!settings.autoConnect && !startupState && startupWrites==4);
    startupState=true;
    command(Settings);
    assert(checked(StartWithWindows) && !checked(AutoConnect));
    check(StartWithWindows,false);
    command(Save);
    assert(!startupState && startupWrites==5);
    command(TabA);
    assert(readConfig()==initial);
}

void checkRoutes(const wchar_t* expected) {
    auto routes=controls[Routes];
    auto style=GetWindowLongPtrW(routes,GWL_STYLE);
    assert((style&WS_VISIBLE) && (style&ES_READONLY) && IsWindowEnabled(routes));
    verifyText(Routes,expected);
    // The entire value can be selected for copying without touching the clipboard.
    SendMessageW(routes,EM_SETSEL,0,-1);
    DWORD first=1,last=0;
    SendMessageW(routes,EM_GETSEL,(WPARAM)&first,(LPARAM)&last);
    assert(!first && last==std::wcslen(expected));
    SendMessageW(routes,WM_CHAR,L'x',0);
    verifyText(Routes,expected);
}

void checkLayout() {
    command(TabA);
    verifyText(ServerPort,L"");
    checkRoutes(L"");
    RECT easy[LastControl]{};
    for (int id : {Host,ServerPort,Username,Password,Reveal,Routes,Action})
        assert(GetWindowRect(controls[id],&easy[id]));
    assert(easy[Username].left==easy[Host].left && easy[Username].right==easy[ServerPort].right);
    assert(easy[Username].left==easy[Routes].left && easy[Username].right==easy[Routes].right);
    assert(easy[Username].bottom<easy[Password].top && easy[Password].bottom<easy[Routes].top);
    command(TabB);
    verifyText(ServerPort,L"");
    checkRoutes(L"");
    for (int id : {Host,ServerPort,Username,Password,Reveal,Routes,Action}) {
        RECT uni{};
        assert(GetWindowRect(controls[id],&uni) && EqualRect(&uni,&easy[id]));
    }
    command(Settings);
    assert(IsWindowEnabled(controls[DebugLog]) && !checked(DebugLog));
    assert(IsWindowEnabled(controls[Tun]) && IsWindowEnabled(controls[Socks]));
    verifyText(ProxyPort,L"");
    command(Back);
}

void migrationTests() {
    // Recreate the historical entropy independently of the current LoginIdentity.
    struct LegacyIdentity {
        WCHAR host[256]=L"legacy.invalid", user[256]=L"old-user";
        DWORD port=443, protocol=1;
        WCHAR domain[256]{};
    } legacy;
    auto encodePassword=[&]() {
        DATA_BLOB entropy{sizeof(legacy),reinterpret_cast<BYTE*>(&legacy)}, encrypted{};
        DATA_BLOB plain{sizeof(secret),reinterpret_cast<BYTE*>(const_cast<WCHAR*>(secret))};
        assert(CryptProtectData(&plain,L"UniConnect",&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&encrypted));
        ec::ConnectionProfile record;
        assert(settings.setProtected(record,encrypted));
        freeBlob(encrypted);
        return record.protectedPassword;
    };
    const auto emptyRealm=encodePassword();
    StringCchCopyW(legacy.domain,ARRAYSIZE(legacy.domain),L"office.test");
    const auto namedRealm=encodePassword();
    const std::string old="[Connection]\r\nSelected=2\r\n"
        "[VPN.1]\r\nName=EasyConnect\r\nServer=\r\nPort=443\r\nSOCKS5Port=1080\r\n"
        "[VPN.2]\r\nName=UniVPN\r\nType=UniVPN\r\nServer=legacy.invalid\r\nPort=443\r\n"
        "Username=old-user\r\nSOCKS5Port=5555\r\nRoutes=192.0.2.0/24\r\nPasswordDPAPI=";
    replaceConfig(old+emptyRealm+"\r\nDomain=\r\n");
    loadSettings();
    assert(!settings.profiles[0].serverPort && !settings.profiles[0].port);
    assert(profile().uni && profile().serverPort==443 && profile().port==5555);
    verifyText(ServerPort,L"443");
    verifyText(Password,secret);
    checkRoutes(L"");
    replaceConfig(old+namedRealm+"\r\nDomain=office.test\r\n");
    loadSettings();
    assert(profile().protectedPassword.empty());
    verifyText(Password,L"");
    checkRoutes(L"");
    command(Settings);
    command(Save);
    auto migrated=readConfig();
    assert(migrated.find("Domain=")==migrated.npos && migrated.find("Routes=")==migrated.npos);
    assert(migrated.find("PasswordDPAPI=")==migrated.npos && migrated.find("office.test")==migrated.npos);
    assert(migrated.find("192.0.2.0/24")==migrated.npos && migrated.find("SOCKS5Port=5555")!=migrated.npos);
    assert(DeleteFileW(configPath.c_str()));
    loadSettings();
    command(TabA);
}

int prompts{};
bool accept,abortLogin;
bool askTest(const std::wstring& title,const std::wstring& message) {
    ++prompts;
    assert(title.find(L"确认网关证书")!=title.npos && message.find(L"SHA-256")!=message.npos);
    if (abortLogin) sessions[0].stopping=true;
    return accept;
}

void certificateTests() {
    VpnCertificate cert{"VPN.Example.COM",443,0,VPN_CERT_WEB,1,{42}};
    sessions[0].state=sessions[1].state=1;
    settings.remember=false;
    assert(settings.save(configPath));
    assert(reviewCertificate(0,cert,askTest) && !prompts && settings.trustedGateways.empty());
    cert.verified=0;
    assert(!reviewCertificate(0,cert,askTest) && prompts==1 && settings.trustedGateways.empty());
    accept=true;
    assert(reviewCertificate(0,cert,askTest) && prompts==2);
    auto original=readConfig();
    ec::SettingsData older;
    assert(older.load(configPath));
    assert(original.find("[TrustedGateways]")!=original.npos && original.find("Example")==original.npos);
    settings={};
    assert(settings.load(configPath) && settings.trustedGateways.size()==1);
    settings.profiles[1].uni=false;
    settings.selected=1;
    cert.host[0]='v';
    accept=false;
    assert(reviewCertificate(1,cert,askTest) && prompts==2); // same gateway, different tab
    auto other=cert;
    other.port=444;
    assert(!reviewCertificate(0,other,askTest) && prompts==3);
    other=cert; other.uni=1;
    assert(!reviewCertificate(0,other,askTest) && prompts==4);
    other=cert; other.channel=VPN_CERT_TUNNEL;
    assert(!reviewCertificate(0,other,askTest) && prompts==5);
    other=cert; other.host[1]='X';
    assert(!reviewCertificate(0,other,askTest) && prompts==6);
    other=cert; other.sha256[31]=1; other.verified=1;
    assert(!reviewCertificate(0,other,askTest) && prompts==7); // changed but Windows-trusted
    assert(reviewCertificate(0,cert,askTest) && prompts==7 && readConfig()==original);
    accept=abortLogin=true;
    assert(!reviewCertificate(0,other,askTest) && prompts==8 && readConfig()==original);
    abortLogin=sessions[0].stopping=false;
    assert(reviewCertificate(0,other,askTest) && prompts==9);
    const auto key=certificateKey(other);
    assert(!older.save(configPath,key,std::string(64,'C'),older.pinFor(key)));
    assert(older.save(configPath) && older.pinFor(key)==hexDigest(other.sha256));
    assert(settings.load(configPath) && settings.trustedGateways.size()==1);
    other.verified=0;
    assert(reviewCertificate(0,other,askTest) && prompts==9);
    assert(reviewCertificate(0,other,nullptr) && !reviewCertificate(0,cert,nullptr));
    accept=false;
    assert(!reviewCertificate(0,cert,askTest) && prompts==10);
    cert.uni=1;
    accept=true;
    configWritable=false;
    assert(reviewCertificate(1,cert,askTest) && prompts==11 && settings.trustedGateways.size()==1);
    configWritable=true;
    assert(reviewCertificate(1,cert,askTest) && prompts==12 && settings.trustedGateways.size()==2);
    assert(settings.load(configPath) && reviewCertificate(1,cert,askTest) && prompts==12);
    assert(DeleteFileW(configPath.c_str()));
    settings={};
    sessions[0].state=sessions[1].state=0;
    puts("Gateway certificate persistence, channel isolation, cancellation and certificate rotation passed");
}
}

extern "C" void vpn_connect(int slot,char* host,int port,char* user,char* password,int tun,int proxy,int debug) {
    assert(slot==0 && port==443 && tun && !proxy && !debug);
    if (checkingAutoLogin) {
        assert(!strcmp(host,"test.invalid") && !strcmp(user,"测试用户 = a+b"));
        assert(!strcmp(password,"test-密碼-1234"));
    }
    ++connectCount;
}
extern "C" void vpn_connect_uni(int slot,char* host,int port,char* user,char* password,int tun,int proxy,int debug) {
    assert(slot==1 && port==443 && tun && !proxy && !debug);
    if (checkingAutoLogin) {
        assert(!strcmp(host,"test.invalid") && !strcmp(user,"测试用户 = a+b"));
        assert(!strcmp(password,"test-Uni-密码"));
    }
    ++connectCount;
}
extern "C" void vpn_code(int,char*) { assert(false); }
extern "C" void vpn_disconnect(int) { ++disconnectCount; }
extern "C" void vpn_shutdown(int) { ++shutdownCount; }

// Use unique names so the test can run alongside real VPNs and other test jobs.
struct TestInstance {
    std::wstring suffix;
    std::wstring name=L"Global\\UniConnect.Test."+suffix;
    std::wstring windowClass=L"UniConnect.Test.Main."+suffix;

    void launchDuplicate() const {
        WCHAR exe[32768]{};
        assert(GetModuleFileNameW(nullptr,exe,ARRAYSIZE(exe)));
        auto command=std::wstring(L"\"")+exe+L"\" --duplicate "+suffix;
        STARTUPINFOW si{};
        si.cb=sizeof(si);
        PROCESS_INFORMATION pi{};
        assert(CreateProcessW(exe,command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,
                              nullptr,nullptr,&si,&pi));
        CloseHandle(pi.hThread);
        DWORD code{};
        assert(WaitForSingleObject(pi.hProcess,10000)==WAIT_OBJECT_0);
        assert(GetExitCodeProcess(pi.hProcess,&code) && !code);
        CloseHandle(pi.hProcess);
    }
};

int main(int argc,char** argv) {
    if (argc==3 && !strcmp(argv[1],"--duplicate")) {
        TestInstance ids{std::to_wstring(std::strtoul(argv[2],nullptr,10))};
        ec::AppInstance duplicate(ids.name.c_str());
        return duplicate.primary() || duplicate.start(ids.windowClass.c_str());
    }
    TestInstance ids{std::to_wstring(GetCurrentProcessId())};
    {
        ec::AppInstance opening(ids.name.c_str());
        assert(opening.primary() && opening.start(ids.windowClass.c_str()));
        ids.launchDuplicate(); // No window yet. A second login must still be blocked.
    }
    configPath = ec::appFile(L"test-settings-") + std::to_wstring(GetCurrentProcessId()) +
                 L"-"+std::to_wstring(GetTickCount64())+L".ini";
    assert(GetFileAttributesW(configPath.c_str())==INVALID_FILE_ATTRIBUTES);
    certificateTests();
    WNDCLASSW wc{};
    wc.lpfnWndProc=windowProc;
    wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=ids.windowClass.c_str();
    assert(RegisterClassW(&wc));
    window=CreateWindowExW(0,wc.lpszClassName,L"Test",WS_OVERLAPPEDWINDOW,
                           0,0,width,height,nullptr,nullptr,wc.hInstance,nullptr);
    assert(window);
    {
        ec::AppInstance reopened(ids.name.c_str());
        assert(reopened.primary()); // Old process released the mutex.
        assert(!reopened.start(ids.windowClass.c_str())); // legacy window
        ids.launchDuplicate();
        MSG request{};
        for (int i=0;i<2;++i) {
            assert(PeekMessageW(&request,window,WM_SYSCOMMAND,WM_SYSCOMMAND,PM_REMOVE));
            assert(request.wParam==SC_RESTORE);
        }
        assert(!connectCount && !IsWindowVisible(window));
        puts("Cross-process exclusion, startup race, window restore request and restart passed");
    }
    makeControls();
    showPage(Login);
    checkLayout();
    SetWindowTextW(controls[Host],L"gateway.invalid");
    setPort(ServerPort,443);
    SetWindowTextW(controls[Username],L"test-auto");
    SetWindowTextW(controls[Password],secret);
    connectVPN();
    assert(connectCount==1);
    const auto grants=L"192.0.2.0/24, 198.51.100.0/24";
    applyRoutes(1,2,grants);
    applyStatus(1,2,L"192.0.2.5");
    checkRoutes(grants);
    command(TabA);
    checkRoutes(L"");
    command(TabB);
    assert(profile().uni && activeRun().state==2);
    checkRoutes(grants);
    assert(readConfig().find("192.0.2.0/24")==std::string::npos);
    applyStatus(1,3,L"");
    checkRoutes(L"");
    applyRoutes(1,1,L"198.51.100.0/24");
    applyStatus(1,2,L"192.0.2.6");
    checkRoutes(L"198.51.100.0/24");
    applyStatus(1,0,L"");
    applyRoutes(1,2,grants);
    checkRoutes(L"");
    connectCount=0;
    migrationTests();
    defaults();
    startupTests();
    auto initial=readConfig();
    assert(initial.find("Mode=TUN")!=initial.npos);
    assert(initial.find("PasswordDPAPI=")==initial.npos);
    assert(initial.find("Username=\r\n")!=initial.npos);
    assert(initial.find("\r\nPort=\r\n")!=initial.npos && initial.find("SOCKS5Port=\r\n")!=initial.npos);
    assert(initial.find("Domain=")==initial.npos && initial.find("Routes=")==initial.npos);
    SetWindowTextW(controls[Host],L"test.invalid");
    setPort(ServerPort,443);
    SetWindowTextW(controls[Username],L"测试用户 = a+b");
    SetWindowTextW(controls[Password],secret);
    connectVPN();
    assert(connectCount==1 && activeRun().pendingPassword.pbData);
    auto before=readConfig();
    assert(before.find("PasswordDPAPI=")==before.npos && before.find("Server=test.invalid")!=before.npos);
    assert(before.find("Username=测试用户 = a+b")!=before.npos);
    applyStatus(0,2,L"192.0.2.5");
    assert(!activeRun().pendingPassword.pbData);
    auto saved=readConfig();
    assert(saved.find("PasswordDPAPI=")!=saved.npos && saved.find("test-密碼-1234")==saved.npos);
    assert(saved.find("RememberPassword=1")!=saved.npos && saved.find("CloseToTray=1")!=saved.npos);
    assert(saved.find("EnableSOCKS5=0")!=saved.npos && saved.find("MinimizeToTray=0")!=saved.npos);
    assert(saved.find("Debug=0")!=saved.npos && saved.find("Mode=TUN")!=saved.npos);

    // A simulated click on X must not stop or tear down the running session.
    int old=shutdownCount;
    trayPresent=true;
    SendMessageW(window,WM_CLOSE,0,0);
    assert(IsWindow(window) && activeRun().state==2 && !disconnectCount && shutdownCount==old);
    trayPresent=false;
    applyStatus(0,0,L"");
    verifyText(Password,secret);
    assert(autofilled && SendMessageW(controls[Password],EM_GETPASSWORDCHAR,0,0));

    SetWindowTextW(controls[Password],L"bad-test-secret");
    connectVPN();
    applyStatus(0,0,L"");  // failed login
    verifyText(Password,secret);
    assert(readConfig()==saved);
    for (int field : {Host,ServerPort,Username}) {
        SetWindowTextW(controls[field],field==ServerPort?L"8443":L"changed");
        verifyText(Password,L"");
        restorePassword();
        verifyText(Password,L"");
        loadSettings();
        verifyText(Username,L"测试用户 = a+b");
        verifyText(Password,secret);
    }

    // Both handshakes can complete in the background. A password must only
    // be committed to the corresponding profile, even with the same login.
    connectVPN();
    command(TabB);
    assert(profile().uni && profile().slot==1 && activeRun().state==0);
    verifyText(Password,L"");
    SetWindowTextW(controls[Host],L"test.invalid");
    setPort(ServerPort,443);
    SetWindowTextW(controls[Username],L"测试用户 = a+b");
    profile().protectedPassword=settings.profiles[0].protectedPassword;
    restorePassword();
    verifyText(Password,L"");
    SetWindowTextW(controls[Password],L"test-Uni-密码");
    connectVPN();
    assert(activeRun().pendingPassword.pbData && sessions[0].pendingPassword.pbData);
    applyRoutes(0,1,L"203.0.113.0/24");
    applyStatus(0,2,L"192.0.2.5");
    checkRoutes(L"");
    assert(!sessions[0].pendingPassword.pbData && activeRun().pendingPassword.pbData);
    command(TabA);
    applyRoutes(1,2,grants);
    applyStatus(1,2,L"192.0.2.6");
    assert(activeRun().state==2 && sessions[1].state==2);
    assert(!IsWindowEnabled(controls[Host]));
    checkRoutes(L"203.0.113.0/24");
    command(TabB);
    checkRoutes(grants);
    command(TabA);
    checkRoutes(L"203.0.113.0/24");
    applyStatus(0,3,L"");
    checkRoutes(L"");
    applyRoutes(0,1,L"203.0.113.42/32");
    applyStatus(0,2,L"192.0.2.5");
    checkRoutes(L"203.0.113.42/32");
    command(1001);
    assert(disconnectCount==1 && sessions[1].stopping && !sessions[0].stopping);
    applyRoutes(1,2,grants);
    assert(sessions[1].automaticRoutes.empty() && !sessions[1].automaticCount);
    applyStatus(1,0,L"");
    assert(activeRun().state==2);
    checkRoutes(L"203.0.113.42/32");
    applyStatus(0,0,L"");
    checkRoutes(L"");
    verifyText(Password,secret);
    command(TabB);
    verifyText(Password,L"test-Uni-密码");
    setPort(ServerPort,8443);
    restorePassword();
    verifyText(Password,L"");
    loadSettings();
    checkRoutes(L"");
    verifyText(Password,L"test-Uni-密码");
    assert(readConfig().find("test-Uni-密码")==std::string::npos);
    assert(readConfig().find("203.0.113.")==std::string::npos);
    command(AddTab);
    SetWindowTextW(controls[ProfileName],L"实验室");
    check(TypeEasy,false);
    check(TypeUni,true);
    command(ApplyEdit);
    assert(settings.profiles.size()==3 && profile().uni && profile().slot==2);
    verifyText(Password,L"");
    verifyText(ServerPort,L"");
    checkRoutes(L"");
    editProfile(false);
    SetWindowTextW(controls[ProfileName],L"实验室 2");
    command(ApplyEdit);
    loadSettings();
    assert(profile().name==L"实验室 2" && profile().uni && !profile().port && !profile().serverPort);
    // Launch from an incomplete third tab. Both complete saved connections
    // must start exactly once, using the correct protocol-bound credentials.
    checkingAutoLogin=true;
    int prior=connectCount;
    const auto stored=readConfig();
    settings.autoConnect=false;
    SendMessageW(window,autoConnectMsg,0,0);
    assert(prior==connectCount);
    settings.autoConnect=true;
    profile().server=L"unfinished.invalid";
    SendMessageW(window,autoConnectMsg,0,0);
    SendMessageW(window,autoConnectMsg,0,0);
    assert(connectCount==prior+2 && profile().slot==2 && !activeRun().state && *activeRun().detail);
    assert(sessions[0].state==1 && sessions[1].state==1 && !sessions[0].pendingPassword.pbData);
    verifyText(Password,L"");
    assert(readConfig()==stored);
    applyStatus(0,0,L"");
    applyStatus(1,0,L"");
    settings.profiles[0].serverPort=8443; // invalidates the saved credential
    settings.profiles[1].compatible=true; // no SOCKS5 port
    SendMessageW(window,autoConnectMsg,0,0);
    assert(connectCount==prior+2 && *sessions[0].detail && *sessions[1].detail);
    checkingAutoLogin=false;
    loadSettings();
    puts("Startup auto-connect, missing data, credentials and duplicate prevention passed");
    selectTab(0);
    verifyText(Password,secret);
    command(Settings);
    check(RememberPassword,false);
    check(CloseToTray,false);
    check(HideToTray,true);
    check(Compatible,true);
    command(Compatible);
    assert(IsWindowEnabled(controls[ProxyPort]) && !portOf(ProxyPort));
    setPort(ProxyPort,65536);
    assert(!portOf(ProxyPort));
    setPort(ProxyPort,5555);
    command(Save);
    verifyText(Password,L"");
    assert(readConfig().find("PasswordDPAPI=")==std::string::npos);
    settings={};
    loadSettings();
    assert(!settings.rememberPassword && settings.remember);
    assert(!settings.closeToTray && settings.tray && profile().compatible && profile().port==5555);
    command(Settings);
    check(Remember,false);
    command(Remember);
    assert(!IsWindowEnabled(controls[RememberPassword]) && !checked(RememberPassword));
    command(Save);
    assert(readConfig().find("Server=")==std::string::npos);
    assert(readConfig().find("Username=")==std::string::npos);
    SendMessageW(window,WM_CLOSE,0,0);
    assert(!IsWindow(window));
    const char legacy[]="[Connection]\r\nMode=SOCKS5\r\nSOCKS5Port=5555\r\n[Login]\r\nServer=legacy.invalid\r\nUsername=alice\r\nPort=8443\r\n";
    replaceConfig(legacy);
    ec::SettingsData migrated;
    assert(migrated.load(configPath));
    const auto& p = migrated.active();
    assert(!p.uni && !p.tun && p.port==5555 && p.serverPort==8443);
    assert(p.server==L"legacy.invalid" && p.account==L"alice");
    assert(migrated.profiles.size()==2 && migrated.profiles[1].uni);
    assert(!migrated.autoConnect);
    assert(DeleteFileW(configPath.c_str()));
    puts("Parallel tabs, legacy migration, defaults, portable INI, tray isolation, encrypted password, identity binding and removal passed");
}
