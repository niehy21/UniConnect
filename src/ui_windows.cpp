#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <shellapi.h>
#include "cpp/settings.hpp"
#include "cpp/instance.hpp"
#include "cpp/startup.hpp"
#include <strsafe.h>
#include <initializer_list>
#include "ui.h"

namespace {
constexpr WCHAR appName[] = L"UniConnect";
std::wstring configPath = ec::appFile(L"config.ini");
constexpr UINT statusMsg = WM_APP + 1, promptMsg = WM_APP + 2, errorMsg = WM_APP + 3,
               routesMsg = WM_APP + 4, trayMsg = WM_APP + 5;
constexpr UINT autoConnectMsg = WM_APP + 6;
bool startupOnOpen;
constexpr int width = 458, height = 562;
constexpr COLORREF ink = RGB(23, 39, 59), secondary = RGB(86, 104, 126), blue = RGB(23, 88, 198);
constexpr COLORREF line = RGB(211, 220, 232), white = RGB(255, 255, 255), muted = RGB(247, 249, 252);

enum Page { Login, Options, Verify, Editor };
enum Control {
    Host = 100, ServerPort, Username, Password, Reveal, Action, Settings,
    Tun, Socks, Compatible, ProxyPort, StartWithWindows, AutoConnect,
    HideToTray, CloseToTray, Remember, RememberPassword,
    DebugLog, OpenLog, Back, Save, Code, SubmitCode, CancelCode,
    TabA, TabB, TabC, AddTab, Manage, Routes,
    ProfileName, TypeEasy, TypeUni, ApplyEdit, AbortEdit, DeleteTab, LastControl,
    Restore, Quit
};

HWND window, controls[LastControl];
PVOID volatile target; // Only the UI thread accesses the window and control state below.
Page page = Login;
ec::SettingsData settings;
int dpi = 96;
bool exiting, trayPresent, autofilled, adding, configWritable = true;
struct Runtime {
    int state{}, challenge{};
    int automaticCount{};
    std::wstring automaticRoutes;
    bool stopping{};
    DATA_BLOB pendingPassword{};
    WCHAR detail[256]{};
};
static_assert(ec::SettingsData::maxProfiles == VPN_MAX_SESSIONS);
Runtime sessions[VPN_MAX_SESSIONS];
auto& profile() { return settings.active(); }
Runtime& activeRun() { return sessions[profile().slot]; }
size_t firstTab() {
    static size_t first{};
    if (first+3>settings.profiles.size()) first=settings.profiles.size()>3 ? settings.profiles.size()-3 : 0;
    if (settings.selected<first) first=settings.selected;
    if (settings.selected>=first+3) first=settings.selected-2;
    return first;
}
const WCHAR* protocol(bool uni) { return uni ? L"UniVPN" : L"EasyConnect"; }
std::wstring editText(int id) {
    std::wstring value(GetWindowTextLengthW(controls[id])+1,0);
    value.resize(GetWindowTextW(controls[id],value.data(),int(value.size())));
    return value;
}
HFONT normal, medium, bold, heading;
HICON icon;
NOTIFYICONDATAW tray{};
UINT taskbarCreated;

int px(int n) { return MulDiv(n, dpi, 96); }
RECT rect(int x, int y, int w, int h) { return {px(x), px(y), px(x + w), px(y + h)}; }

void alert(const WCHAR *text) {
    MessageBoxW(window, text, appName, MB_OK | MB_ICONWARNING);
}

void textOf(int id, WCHAR *out, int size) {
    GetWindowTextW(controls[id], out, size);
}

int portOf(int id) {
    WCHAR buf[16];
    textOf(id, buf, ARRAYSIZE(buf));
    int result = 0;
    for (auto p = buf; *p; ++p) {
        if (*p < L'0' || *p > L'9') return 0;
        result = result * 10 + *p - L'0';
        if (result > 65535) return 0;
    }
    return result;
}

void setPort(int id, int port) {
    WCHAR buf[16];
    StringCchPrintfW(buf, ARRAYSIZE(buf), L"%d", port);
    SetWindowTextW(controls[id], port ? buf : L"");
}

bool checked(int id) { return SendMessageW(controls[id], BM_GETCHECK, 0, 0) == BST_CHECKED; }
void check(int id, bool value) { SendMessageW(controls[id], BM_SETCHECK, value ? BST_CHECKED : BST_UNCHECKED, 0); }

void maskPassword(bool mask);
void clearSecret(int id);

// Combine the exact endpoint and account as DPAPI optional entropy. A stale
// entry cannot be filled for a different server, port or user.
struct LoginIdentity {
    WCHAR host[256]{}, username[256]{};
    DWORD port{};
    DWORD protocolID{};
    // Preserve the exact DPAPI binding of UniVPN logins with an empty realm.
    WCHAR reserved[256]{};
    LoginIdentity() {
        textOf(Host, host, ARRAYSIZE(host));
        textOf(Username, username, ARRAYSIZE(username));
        port = portOf(ServerPort);
        if (profile().uni) protocolID = 1;
    }
    explicit LoginIdentity(const ec::ConnectionProfile& p) : port(p.serverPort),protocolID(p.uni) {
        StringCchCopyW(host,ARRAYSIZE(host),p.server.c_str());
        StringCchCopyW(username,ARRAYSIZE(username),p.account.c_str());
    }
    DATA_BLOB entropy() {
        // EasyConnect has always used just the host, username and port.
        return {DWORD(protocolID ? sizeof(*this) : offsetof(LoginIdentity,protocolID)),
                reinterpret_cast<BYTE*>(this)};
    }
};

void freeBlob(DATA_BLOB& blob) {
    if (blob.pbData) {
        SecureZeroMemory(blob.pbData, blob.cbData);
        LocalFree(blob.pbData);
        blob = {};
    }
}

void preparePassword(WCHAR *secret) {
    freeBlob(activeRun().pendingPassword);
    if (!settings.remember || !settings.rememberPassword || !*secret) return;
    LoginIdentity identity;
    DATA_BLOB entropy = identity.entropy();
    DATA_BLOB plain{DWORD((lstrlenW(secret)+1)*sizeof(WCHAR)), reinterpret_cast<BYTE*>(secret)};
    if (!CryptProtectData(&plain, appName, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &activeRun().pendingPassword))
        alert(L"Windows 无法加密密码，本次连接不会保存密码。");
}

// Commit only after a successful connection. A mistyped password or a
// cancelled second factor must not replace the previous working credential.
void commitPassword(ec::ConnectionProfile& p) {
    auto& pending = sessions[p.slot].pendingPassword;
    if (!pending.pbData) return;
    if (settings.remember && settings.rememberPassword &&
        (!configWritable || !settings.setProtected(p,pending) || !settings.save(configPath)))
        alert(L"无法将加密密码写入程序目录的 config.ini。");
    freeBlob(pending);
}

template<class Use>
bool withSavedPassword(const ec::ConnectionProfile& p, LoginIdentity identity, Use use) {
    if (!settings.remember || !settings.rememberPassword || p.protectedPassword.empty() ||
        !identity.host[0] || !identity.username[0] || !identity.port ||
        p.server!=identity.host || p.account!=identity.username || p.serverPort!=int(identity.port)) return false;
    BYTE encrypted[8192];
    DWORD bytes = sizeof(encrypted);
    if (!CryptStringToBinaryA(p.protectedPassword.c_str(),0,CRYPT_STRING_BASE64,
                              encrypted,&bytes,nullptr,nullptr) || !bytes) return false;
    DATA_BLOB blob{bytes,encrypted}, entropy = identity.entropy(), plain{};
    if (!CryptUnprotectData(&blob,nullptr,&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plain)) return false;
    const WCHAR *text = reinterpret_cast<const WCHAR*>(plain.pbData);
    const bool valid = plain.cbData>=2*sizeof(WCHAR) && plain.cbData<=1025*sizeof(WCHAR) &&
        plain.cbData%sizeof(WCHAR)==0 && !text[plain.cbData/sizeof(WCHAR)-1] &&
        (lstrlenW(text)+1)*sizeof(WCHAR)==plain.cbData;
    if (valid) use(text);
    freeBlob(plain);
    return valid;
}

void restorePassword() {
    if (GetWindowTextLengthW(controls[Password])) return;
    withSavedPassword(profile(),LoginIdentity{},[](const WCHAR* text) {
        maskPassword(true);
        autofilled = SetWindowTextW(controls[Password],text) != FALSE;
        SendMessageW(controls[Password], EM_EMPTYUNDOBUFFER, 0, 0);
    });
}

void forgetAutofill() {
    if (autofilled) {
        autofilled = false;
        clearSecret(Password);
        maskPassword(true);
    }
}

// Routes belong to the live session only, never to its saved profile.
void displayRoutes() {
    SetWindowTextW(controls[Routes],activeRun().automaticRoutes.c_str());
    SendMessageW(controls[Routes],EM_EMPTYUNDOBUFFER,0,0);
}

void clearRoutes(int slot) {
    sessions[slot].automaticCount=0;
    sessions[slot].automaticRoutes.clear();
    if (slot==profile().slot) displayRoutes();
}

void loadProfile() {
    const auto& p = profile();
    clearSecret(Password);
    clearSecret(Code);
    maskPassword(true);
    SetWindowTextW(controls[Host],p.server.c_str());
    setPort(ServerPort,p.serverPort);
    SetWindowTextW(controls[Username],p.account.c_str());
    displayRoutes();
    if (!activeRun().state) restorePassword();
}

void loadSettings() {
    settings = {};
    configWritable = settings.load(configPath);
    if (!configWritable) {
        alert(L"无法读取或创建 config.ini，本次使用默认设置，原文件会保留。");
        settings = {};
    }
    loadProfile();
}

void readProfile(ec::SettingsData& destination = settings) {
    if (activeRun().state) return;
    auto& p = destination.active();
    LoginIdentity identity;
    if (p.account != identity.username || p.server != identity.host || p.serverPort != int(identity.port))
        p.protectedPassword.clear();
    p.server = identity.host;
    p.account = identity.username;
    p.serverPort = int(identity.port);
}

void writeSettings() {
    if (configWritable && !settings.save(configPath)) alert(L"无法写入程序目录的 config.ini，请检查文件权限。");
}

bool saveSettings(std::wstring& error) {
    if (!configWritable) {
        error = L"无法保存设置，请检查程序目录中的 config.ini。";
        return false;
    }
    // Keep credentials and live preferences untouched until both writes succeed.
    auto next = settings;
    readProfile(next);
    next.active().tun = checked(Tun);
    next.active().compatible = checked(Compatible);
    next.active().port = portOf(ProxyPort);
    next.tray = checked(HideToTray);
    next.closeToTray = checked(CloseToTray);
    next.remember = checked(Remember);
    next.rememberPassword = next.remember && checked(RememberPassword);
    next.debug = checked(DebugLog);
    next.forgetDisabled();
    next.autoConnect = checked(AutoConnect);
    const bool startup = checked(StartWithWindows);
    // A separate window may have changed the startup task since this page opened.
    const bool changeStartup = startup != startupOnOpen && startup != ec::startupEnabled();
    if (changeStartup && !ec::setStartup(startup,error)) {
        if (error.empty()) error = L"无法更改开机自动启动设置。";
        check(StartWithWindows,startupOnOpen);
        return false;
    }
    if (!next.save(configPath)) {
        error = L"无法写入程序目录的 config.ini，请检查文件权限。";
        std::wstring rollback;
        if (changeStartup && !ec::setStartup(startupOnOpen,rollback))
            error += L"\n无法恢复原有开机自动启动设置。" + rollback;
        startupOnOpen = ec::startupEnabled();
        check(StartWithWindows,startupOnOpen);
        return false;
    }
    settings = std::move(next);
    if (!settings.rememberPassword) {
        forgetAutofill();
        for (auto& run : sessions) freeBlob(run.pendingPassword);
    }
    return true;
}

void openLog() {
    const auto path = ec::appFile(L"debug.log");
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))) {
        MessageBoxW(window, L"尚无调试日志。", appName, MB_ICONINFORMATION);
        return;
    }
    WCHAR editor[MAX_PATH];
    UINT n = GetSystemDirectoryW(editor, ARRAYSIZE(editor));
    std::wstring arg = L"\"" + path + L"\"";
    if (!n || n >= ARRAYSIZE(editor) || FAILED(StringCchCatW(editor, ARRAYSIZE(editor), L"\\notepad.exe")) ||
        (INT_PTR)ShellExecuteW(window, L"open", editor, arg.c_str(), nullptr, SW_SHOWNORMAL) <= 32)
        MessageBoxW(window, path.c_str(), L"无法打开日志", MB_ICONINFORMATION);
}

void trayIcon() {
    tray.cbSize = sizeof(tray);
    tray.hWnd = window;
    tray.uID = 1;
    tray.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    tray.uCallbackMessage = trayMsg;
    tray.hIcon = icon;
    StringCchCopyW(tray.szTip, ARRAYSIZE(tray.szTip), appName);
    trayPresent = Shell_NotifyIconW(NIM_ADD, &tray);
}

void restore() {
    if (exiting) return;
    ShowWindow(window, SW_RESTORE);
    HWND popup = GetLastActivePopup(window);
    SetForegroundWindow(popup && IsWindowVisible(popup) ? popup : window);
}

void trayMenu() {
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, Restore, L"打开 UniConnect");
    for (const auto& p : settings.profiles) {
        auto& run = sessions[p.slot];
        if (run.state && !run.stopping) {
            auto title = (run.state==2 ? L"断开 " : L"取消连接 ")+p.name;
            AppendMenuW(menu, MF_STRING, 1000+p.slot, title.c_str());
        }
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, Quit, L"退出");
    POINT p;
    GetCursorPos(&p);
    SetForegroundWindow(window);
    int id = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_BOTTOMALIGN,
                            p.x, p.y, 0, window, nullptr);
    DestroyMenu(menu);
    if (id) PostMessageW(window, WM_COMMAND, id, 0);
    PostMessageW(window, WM_NULL, 0, 0);
}

void releaseFonts() {
    if (normal) DeleteObject(normal);
    if (medium) DeleteObject(medium);
    if (bold) DeleteObject(bold);
    if (heading) DeleteObject(heading);
}

void layout() {
    releaseFonts();
    auto font = [](int size, int weight) {
        return CreateFontW(-px(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    };
    normal = font(14, FW_NORMAL);
    medium = font(15, FW_NORMAL);
    bold = font(16, FW_SEMIBOLD);
    heading = font(22, FW_BOLD);
    auto move = [](int id, int x, int y, int w, int h, bool edit = false) {
        SendMessageW(controls[id], WM_SETFONT, (WPARAM)(edit ? medium : normal), FALSE);
        MoveWindow(controls[id], px(x), px(y), px(w), px(h), FALSE);
    };
    bool compact = settings.profiles.size()>2;
    int tabWidth = compact ? 97 : 121;
    for (int i=0; i<3; ++i) move(TabA+i, 28+i*(tabWidth+3), 73, tabWidth, 40);
    move(AddTab, compact?331:286, 77, compact?36:76, 32);
    SetWindowTextW(controls[AddTab],compact ? L"＋" : L"＋ 添加");
    move(Manage, compact?374:370, 77, compact?56:60, 32);
    move(Host, 40, 229, 280, 23, true);
    move(ServerPort, 356, 229, 62, 23, true);
    move(Username, 40, 301, 378, 23, true);
    move(Password, 40, 373, 310, 23, true);
    move(Reveal, 364, 368, 61, 32);
    move(Routes, 40, 445, 378, 23, true);
    move(Action, 28, 494, 402, 44);
    move(ProfileName, 40, 144, 378, 23, true);
    move(TypeEasy, 28, 236, 194, 30);
    move(TypeUni, 235, 236, 195, 30);
    move(ApplyEdit, 28, 306, 402, 44);
    move(AbortEdit, 342, 18, 88, 36);
    move(DeleteTab, 28, 370, 402, 40);
    move(Settings, 342, 18, 88, 36);
    move(Tun, 28, 118, 202, 26);
    move(Socks, 242, 118, 187, 26);
    move(Compatible, 28, 147, 402, 26);
    move(ProxyPort, 317, 191, 101, 23, true);
    int optionY = 279;
    for (int id : {StartWithWindows,AutoConnect,HideToTray,CloseToTray,Remember,RememberPassword}) {
        move(id, 28, optionY, 402, 26);
        optionY += 29;
    }
    move(DebugLog, 28, optionY, 295, 26);
    move(OpenLog, 331, optionY-3, 99, 32);
    move(Back, 342, 18, 88, 36);
    move(Save, 28, 494, 402, 42);
    move(Code, 40, 214, 378, 25, true);
    move(SubmitCode, 28, 277, 402, 46);
    move(CancelCode, 28, 337, 402, 42);
    RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void makeControls() {
    auto add = [](int id, const WCHAR *caption, DWORD style = BS_OWNERDRAW, int limit = 0) {
        HWND hwnd = CreateWindowExW(0, limit ? L"EDIT" : L"BUTTON", limit ? L"" : caption,
            WS_CHILD | WS_TABSTOP | style, 0, 0, 1, 1, window, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
        controls[id] = hwnd;
        if (limit) {
            SendMessageW(hwnd, EM_SETLIMITTEXT, limit, 0);
            SendMessageW(hwnd, EM_SETCUEBANNER, FALSE, (LPARAM)caption);
        }
    };
    add(Host, L"vpn.example.com", ES_AUTOHSCROLL, 255);
    add(ServerPort, L"", ES_NUMBER, 5);
    add(Username, L"输入账号", ES_AUTOHSCROLL, 255);
    add(Password, L"输入密码", ES_PASSWORD | ES_AUTOHSCROLL, 1024);
    add(Reveal, L"显示");
    add(Action, L"连接");
    add(Settings, L"设置");
    add(Tun, L"TUN 虚拟网卡", BS_AUTORADIOBUTTON | WS_GROUP);
    add(Socks, L"SOCKS5 本地代理", BS_AUTORADIOBUTTON);
    add(Compatible, L"同时启用 SOCKS5", BS_AUTOCHECKBOX | WS_GROUP);
    add(ProxyPort, L"", ES_NUMBER, 5);
    add(StartWithWindows, L"开机自动启动", BS_AUTOCHECKBOX);
    add(AutoConnect, L"打开软件时自动连接所有已保存的连接", BS_AUTOCHECKBOX);
    add(HideToTray, L"最小化时隐藏到系统托盘", BS_AUTOCHECKBOX);
    add(CloseToTray, L"关闭窗口时隐藏到系统托盘，保留连接", BS_AUTOCHECKBOX);
    add(Remember, L"记住服务器地址和账号", BS_AUTOCHECKBOX);
    add(RememberPassword, L"记住密码", BS_AUTOCHECKBOX);
    add(DebugLog, L"调试日志", BS_AUTOCHECKBOX);
    add(OpenLog, L"打开日志");
    add(Back, L"返回");
    add(Save, L"保存设置");
    add(Code, L"输入验证码", ES_AUTOHSCROLL, 32);
    add(SubmitCode, L"验证并继续");
    add(CancelCode, L"取消登录");
    add(TabA, L"");
    add(TabB, L"");
    add(TabC, L"");
    add(AddTab, L"＋ 添加");
    add(Manage, L"管理");
    add(Routes, L"", ES_AUTOHSCROLL | ES_READONLY, 65535);
    add(ProfileName, L"校园网", ES_AUTOHSCROLL, 32);
    add(TypeEasy, L"EasyConnect", BS_AUTORADIOBUTTON | WS_GROUP);
    add(TypeUni, L"UniVPN", BS_AUTORADIOBUTTON);
    add(ApplyEdit, L"保存连接", BS_OWNERDRAW | WS_GROUP);
    add(AbortEdit, L"返回");
    add(DeleteTab, L"删除连接");
    // Keep keyboard navigation in visual field order.
    UINT flags=SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
    SetWindowPos(controls[Routes],controls[Reveal],0,0,0,0,flags);
    loadSettings();
    layout();
}

void updateOptions() {
    const bool editable = !activeRun().state;
    for (int id : {Tun, Socks, DebugLog}) EnableWindow(controls[id], editable);
    EnableWindow(controls[Compatible], editable && checked(Tun));
    EnableWindow(controls[ProxyPort], editable && (checked(Socks) || checked(Compatible)));
    EnableWindow(controls[RememberPassword], checked(Remember));
    if (!checked(Remember)) check(RememberPassword, false);
    InvalidateRect(window, nullptr, FALSE);
}

void updateLogin() {
    for (int id : {Host,ServerPort,Username,Password,Reveal})
        EnableWindow(controls[id], !activeRun().state);
    for (int id : {TabA,TabB,TabC}) {
        size_t i = firstTab() + id-TabA;
        if (i < settings.profiles.size()) SetWindowTextW(controls[id],settings.profiles[i].name.c_str());
        InvalidateRect(controls[id],nullptr,TRUE);
    }
    EnableWindow(controls[AddTab], settings.profiles.size()<ec::SettingsData::maxProfiles);
    EnableWindow(controls[Action], !activeRun().stopping);
    EnableWindow(controls[Settings], !activeRun().stopping && activeRun().state != 1);
    SetWindowTextW(controls[Action], activeRun().stopping ? L"正在断开..." :
                   !activeRun().state ? L"连接" :
                   activeRun().state == 2 ? L"断开连接" : L"取消连接");
    InvalidateRect(controls[Action], nullptr, TRUE);
    InvalidateRect(window, nullptr, FALSE);
}

void showPage(Page next) {
    page = next;
    if (page == Options) {
        check(Tun, profile().tun);
        check(Socks, !profile().tun);
        check(Compatible, profile().compatible);
        setPort(ProxyPort, profile().port);
        startupOnOpen = ec::startupEnabled();
        check(StartWithWindows,startupOnOpen);
        check(AutoConnect,settings.autoConnect);
        check(HideToTray, settings.tray);
        check(CloseToTray, settings.closeToTray);
        check(Remember, settings.remember);
        check(RememberPassword, settings.rememberPassword);
        check(DebugLog, settings.debug);
        updateOptions();
    }
    if (page == Login) updateLogin();
    for (int id = Host; id < LastControl; ++id) {
        Page owner = id <= Settings ? Login : id <= Save ? Options : id <= CancelCode ? Verify :
                     id <= Routes ? Login : Editor;
        bool visible = owner==page;
        if (id==TabB || id==TabC) visible &= settings.profiles.size()>size_t(id-TabA);
        if (id==DeleteTab) visible &= !adding && settings.profiles.size()>1;
        ShowWindow(controls[id], visible ? SW_SHOW : SW_HIDE);
    }
    int focus = page == Editor ? ProfileName : page == Options ?
                (!IsWindowEnabled(controls[Tun]) ? HideToTray : profile().tun ? Tun : Socks) :
                page == Verify ? Code : activeRun().state ? Action :
                !GetWindowTextLengthW(controls[Host]) ? Host :
                !GetWindowTextLengthW(controls[ServerPort]) ? ServerPort :
                !GetWindowTextLengthW(controls[Username]) ? Username : Password;
    SetFocus(controls[focus]);
    RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void box(HDC dc, RECT area, COLORREF fill, COLORREF border, int radius = 8) {
    HBRUSH brush = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, px(1), border);
    auto oldBrush = SelectObject(dc, brush);
    auto oldPen = SelectObject(dc, pen);
    RoundRect(dc, area.left, area.top, area.right, area.bottom, px(radius * 2), px(radius * 2));
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldPen);
    DeleteObject(brush);
    DeleteObject(pen);
}

void label(HDC dc, const WCHAR *str, RECT area, HFONT font, COLORREF color, UINT align = DT_LEFT) {
    auto old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextW(dc, str, -1, &area, align | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, old);
}

void paint(HDC dc) {
    RECT client;
    GetClientRect(window, &client);
    FillRect(dc, &client, (HBRUSH)GetStockObject(WHITE_BRUSH));
    DrawIconEx(dc, px(28), px(20), icon, px(32), px(32), 0, nullptr, DI_NORMAL);
    label(dc, page == Options ? L"设置" : page==Editor ? (adding?L"添加 VPN":L"编辑连接") : page==Verify ? profile().name.c_str() : appName, rect(71, 14, 258, 43), heading, ink);
    box(dc, rect(0, 72, width, 1), line, line, 0);
    auto field = [&](int id, int x, int y, int w) {
        box(dc, rect(x, y, w, 40), id==Routes || !IsWindowEnabled(controls[id]) ? muted : white,
            GetFocus() == controls[id] ? blue : line);
    };

    if (page == Login) {
        const WCHAR *title = activeRun().stopping ? L"正在断开" : activeRun().state == 2 ? L"已连接" :
            activeRun().state == 3 ? L"正在重连" : activeRun().state == 1 ? L"正在连接" : L"未连接";
        COLORREF accent = activeRun().stopping ? secondary : activeRun().state == 2 ? RGB(0, 124, 88) :
            activeRun().state == 3 ? RGB(168, 93, 0) : activeRun().state ? blue : secondary;
        COLORREF bg = activeRun().state == 2 ? RGB(233, 248, 242) : activeRun().state == 3 ? RGB(255, 247, 227) : RGB(240, 245, 252);
        WCHAR hint[128]{};
        if (activeRun().state == 2) {
            if (!profile().tun || profile().compatible)
                StringCchPrintfW(hint, ARRAYSIZE(hint), L"IP  %s    ·    SOCKS5  127.0.0.1:%d", activeRun().detail, profile().port);
            else
                StringCchPrintfW(hint, ARRAYSIZE(hint), L"VPN 地址  %s", activeRun().detail);
        } else if (activeRun().state <= 1 && !activeRun().stopping && activeRun().detail[0]) {
            StringCchCopyW(hint, ARRAYSIZE(hint), activeRun().detail);
        } else if (!activeRun().state && profile().port && (!profile().tun || profile().compatible)) {
            StringCchPrintfW(hint, ARRAYSIZE(hint), L"SOCKS5  127.0.0.1:%d", profile().port);
        }
        const int center = hint[0] ? 143 : 155;
        box(dc, rect(28, 112, 402, 1), line, line, 0);
        box(dc, rect(28, 124, 402, 62), bg, bg, 10);
        box(dc, rect(45, center-5, 10, 10), accent, accent, 5);
        label(dc, title, rect(64, center-14, 120, 27), bold, accent);
        std::wstring mode = protocol(profile().uni);
        mode += profile().tun ? L"  ·  TUN" : L"  ·  SOCKS5";
        label(dc, mode.c_str(), rect(184, center-14, 228, 27), normal, secondary, DT_RIGHT);
        if (hint[0]) label(dc, hint, rect(45, 154, 370, 27), normal, secondary);
        constexpr int serverY = 220, userY = 292, passwordY = 364;
        label(dc, L"服务器地址", rect(28, serverY-29, 304, 25), normal, ink);
        label(dc, L"端口", rect(344, serverY-29, 86, 25), normal, ink);
        label(dc, L"账号", rect(28, userY-29, 402, 25), normal, ink);
        label(dc, L"密码", rect(28, passwordY-29, 402, 25), normal, ink);
        field(Host, 28, serverY, 304);
        field(ServerPort, 344, serverY, 86);
        field(Username, 28, userY, 402);
        field(Password, 28, passwordY, 402);
        std::wstring caption=L"内网 IP 或网段";
        if (activeRun().automaticCount)
            caption+=L"（"+std::to_wstring(activeRun().automaticCount)+L" 条）";
        else caption+=L"（自动获取）";
        label(dc, caption.c_str(), rect(28, 407, 402, 25), normal, ink);
        field(Routes, 28, 436, 402);
    } else if (page == Editor) {
        label(dc, L"连接名称", rect(28, 99, 402, 27), bold, ink);
        field(ProfileName,28,135,402);
        label(dc, L"VPN 类型", rect(28, 198, 402, 27), bold, ink);
    } else if (page == Options) {
        label(dc, L"连接方式", rect(28, 87, 150, 27), bold, ink);
        label(dc, profile().name.c_str(), rect(168, 87, 262, 27), normal, secondary, DT_RIGHT);
        label(dc, L"本地 SOCKS5 端口", rect(28, 182, 262, 40), normal, ink);
        field(ProxyPort, 305, 182, 125);
        box(dc, rect(28, 239, 402, 1), line, line, 0);
        label(dc, L"通用设置", rect(28, 250, 402, 25), bold, ink);
    } else {
        label(dc, activeRun().challenge == 1 ? L"短信验证" : L"动态口令验证", rect(28, 112, 402, 36), heading, ink);
        label(dc, activeRun().challenge == 1 ? L"请输入手机短信中的验证码。" : L"请输入身份验证器当前显示的一次性口令。",
              rect(28, 156, 402, 28), normal, secondary);
        field(Code, 28, 205, 402);
    }
}

void drawButton(const DRAWITEMSTRUCT &item) {
    int id = item.CtlID;
    bool primary = id == Action || id == Save || id == SubmitCode || id == ApplyEdit;
    bool disabled = item.itemState & ODS_DISABLED;
    bool pressed = item.itemState & ODS_SELECTED;
    COLORREF bg = white, fg = blue;
    if (primary) {
        bg = disabled ? RGB(127, 150, 177) : pressed ? RGB(15, 67, 153) : blue;
        fg = white;
    } else if (disabled) {
        if (id==Reveal) bg=muted;
        fg = RGB(147, 159, 175);
    } else if (pressed) {
        bg = RGB(232, 240, 253);
    }
    RECT area = item.rcItem;
    SetDCBrushColor(item.hDC,id==Reveal && disabled ? muted : white);
    FillRect(item.hDC, &area, (HBRUSH)GetStockObject(DC_BRUSH));
    if (id>=TabA && id<=TabC) {
        size_t index = firstTab()+id-TabA;
        if (index>=settings.profiles.size()) return;
        bool selected = index==settings.selected;
        auto& p = settings.profiles[index];
        auto& run = sessions[p.slot];
        bool compact = settings.profiles.size()>2;
        if (selected) box(item.hDC,rect(0,37,compact?97:121,3),blue,blue,0);
        else box(item.hDC,rect(0,39,compact?97:121,1),line,line,0);
        if (run.state) {
            COLORREF dot = run.state==2 ? RGB(0,148,101) : RGB(210,130,16);
            box(item.hDC,rect(5,16,8,8),dot,dot,4);
            area.left += px(15);
        }
        label(item.hDC,p.name.c_str(),area,selected&&!compact?bold:normal,selected?blue:secondary,DT_CENTER);
        if (item.itemState & ODS_FOCUS) {
            InflateRect(&area,-px(2),-px(4));
            DrawFocusRect(item.hDC,&area);
        }
        return;
    }
    if (id==DeleteTab) fg=RGB(183,47,47);
    box(item.hDC, area, bg, primary || id == Reveal ? bg : line);
    WCHAR caption[64];
    textOf(id, caption, ARRAYSIZE(caption));
    label(item.hDC, caption, area, primary ? bold : normal, fg, DT_CENTER);
    if ((item.itemState & (ODS_FOCUS | ODS_NOFOCUSRECT)) == ODS_FOCUS) {
        InflateRect(&area, -px(4), -px(4));
        DrawFocusRect(item.hDC, &area);
    }
}

void maskPassword(bool mask) {
    SendMessageW(controls[Password], EM_SETPASSWORDCHAR, mask ? L'●' : 0, 0);
    SetWindowTextW(controls[Reveal], mask ? L"显示" : L"隐藏");
    InvalidateRect(controls[Password], nullptr, TRUE);
    InvalidateRect(controls[Reveal], nullptr, TRUE);
}

void clearSecret(int id) {
    SetWindowTextW(controls[id], L"");
    SendMessageW(controls[id], EM_EMPTYUNDOBUFFER, 0, 0);
}

void requireProxyPort() {
    if (page!=Options) showPage(Options);
    alert(L"启用 SOCKS5 时，请填写有效的本地监听端口（1–65535）。");
    SetFocus(controls[ProxyPort]);
}

void beginLogin(const ec::ConnectionProfile& p, const WCHAR* secret, int proxy) {
    char server[1024]{}, account[1024]{}, password[4100]{};
    WideCharToMultiByte(CP_UTF8,0,p.server.c_str(),-1,server,sizeof(server),nullptr,nullptr);
    WideCharToMultiByte(CP_UTF8,0,p.account.c_str(),-1,account,sizeof(account),nullptr,nullptr);
    WideCharToMultiByte(CP_UTF8,0,secret,-1,password,sizeof(password),nullptr,nullptr);
    auto& run = sessions[p.slot];
    clearRoutes(p.slot);
    run.state = 1;
    StringCchCopyW(run.detail,ARRAYSIZE(run.detail),L"正在登录 VPN...");
    if (p.slot==profile().slot) {
        clearSecret(Password);
        maskPassword(true);
    }
    auto connect = p.uni ? vpn_connect_uni : vpn_connect;
    connect(p.slot,server,p.serverPort,account,password,p.tun,proxy,settings.debug);
    SecureZeroMemory(password,sizeof(password));
}

void connectVPN() {
    WCHAR host[256], username[256];
    textOf(Host, host, ARRAYSIZE(host));
    textOf(Username, username, ARRAYSIZE(username));
    int port = portOf(ServerPort);
    if (!host[0] || !port || !username[0] || !GetWindowTextLengthW(controls[Password])) {
        alert(L"请填写服务器地址、端口（1–65535）、账号和密码。");
        SetFocus(controls[!host[0] ? Host : !port ? ServerPort : !username[0] ? Username : Password]);
        return;
    }
    const auto& p = profile();
    const bool useProxy = !p.tun || p.compatible;
    if (useProxy && !p.port) {
        requireProxyPort();
        return;
    }
    readProfile();
    writeSettings();
    WCHAR secret[1025];
    textOf(Password, secret, ARRAYSIZE(secret));
    preparePassword(secret);
    beginLogin(p,secret,useProxy ? p.port : 0);
    SecureZeroMemory(secret, sizeof(secret));
    updateLogin();
    SetFocus(controls[Action]);
}

void selectTab(size_t index) {
    if (index>=settings.profiles.size() || page==Verify) return;
    if (index!=settings.selected) {
        readProfile();
        settings.selected=index;
        loadProfile();
        layout();
        writeSettings();
    }
    showPage(activeRun().challenge ? Verify : Login);
}

void editProfile(bool create) {
    if (page!=Login || (!create && activeRun().state)) return;
    if (create && settings.profiles.size()>=settings.maxProfiles) return;
    adding = create;
    maskPassword(true);
    SetWindowTextW(controls[ProfileName],create ? L"" : profile().name.c_str());
    check(TypeEasy,create || !profile().uni);
    check(TypeUni,!create && profile().uni);
    SetWindowTextW(controls[ApplyEdit],create ? L"添加连接" : L"保存连接");
    showPage(Editor);
}

void finishEdit() {
    if (page!=Editor || (!adding && activeRun().state)) return;
    auto name = editText(ProfileName);
    if (name.find_first_not_of(L" \t")==name.npos) {
        alert(L"请为这个 VPN 连接取一个名字。");
        SetFocus(controls[ProfileName]);
        return;
    }
    name.erase(name.find_last_not_of(L" \t")+1);
    name.erase(0,name.find_first_not_of(L" \t"));
    for (const auto& p : settings.profiles) {
        if ((adding || p.slot!=profile().slot) && !_wcsicmp(p.name.c_str(),name.c_str())) {
            alert(L"该连接名称已存在。");
            return;
        }
    }
    readProfile();
    bool uni = checked(TypeUni);
    if (adding) {
        bool used[VPN_MAX_SESSIONS]{};
        for (const auto& p : settings.profiles) used[p.slot] = true;
        int slot=0;
        while (slot<VPN_MAX_SESSIONS && used[slot]) ++slot;
        if (slot==VPN_MAX_SESSIONS) return;
        settings.profiles.emplace_back(name,uni,slot);
        settings.selected=settings.profiles.size()-1;
    } else {
        auto& p=profile();
        if (p.uni!=uni) p.protectedPassword.clear();
        p.uni=uni;
        p.name=name;
    }
    loadProfile();
    layout();
    writeSettings();
    showPage(Login);
}

void removeProfile() {
    if (page!=Editor || adding || activeRun().state || settings.profiles.size()<=1) return;
    std::wstring question = L"确定删除“"+profile().name+L"”及其保存的密码吗？";
    if (MessageBoxW(window,question.c_str(),appName,MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES) return;
    sessions[profile().slot]={};
    settings.profiles.erase(settings.profiles.begin()+settings.selected);
    if (settings.selected==settings.profiles.size()) --settings.selected;
    writeSettings();
    loadProfile();
    layout();
    showPage(activeRun().challenge ? Verify : Login);
}

void manageMenu() {
    HMENU menu = CreatePopupMenu();
    for (size_t i=0; i<settings.profiles.size(); ++i) {
        const auto& p = settings.profiles[i];
        const auto& run = sessions[p.slot];
        auto label = p.name+L"    ·    "+protocol(p.uni);
        if (run.challenge) label += L"  (待验证)";
        else if (run.state) label += run.state==2 ? L"  (已连接)" : L"  (连接中)";
        AppendMenuW(menu,MF_STRING | (i==settings.selected ? MF_CHECKED : 0),UINT_PTR(i+1),label.c_str());
    }
    AppendMenuW(menu,MF_SEPARATOR,0,nullptr);
    AppendMenuW(menu,MF_STRING | (activeRun().state?MF_GRAYED:0),200,L"编辑当前连接…");
    RECT r{};
    GetWindowRect(controls[Manage],&r);
    int id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTALIGN,r.right,r.bottom,0,window,nullptr);
    DestroyMenu(menu);
    if (id==200) editProfile(false);
    else if (id>0) selectTab(size_t(id-1));
}

void stopSession(int slot) {
    auto& run = sessions[slot];
    if (run.stopping || !run.state) return;
    run.stopping = true;
    run.challenge = 0;
    run.detail[0] = 0;
    clearRoutes(slot);
    if (slot==profile().slot) {
        clearSecret(Code);
        showPage(Login);
    }
    vpn_disconnect(slot);
}

void command(int id) {
    if (id>=1000 && id<1000+VPN_MAX_SESSIONS) {
        stopSession(id-1000);
        return;
    }
    if (id == IDOK) {
        int focus = GetDlgCtrlID(GetFocus());
        if (focus == Back || focus == Settings || focus == OpenLog || focus == Reveal || focus == CancelCode ||
            (focus>=TabA && focus<=Manage) || focus==AbortEdit || focus==DeleteTab)
            id = focus;
        else
            id = page == Editor ? ApplyEdit : page == Options ? Save : page == Verify ? SubmitCode : Action;
    }
    if (id == IDCANCEL) {
        if (page == Login) return;
        id = page == Verify ? CancelCode : Back;
    }
    switch (id) {
    case TabA: case TabB: case TabC: if (page==Login) selectTab(firstTab()+id-TabA); break;
    case Manage: if (page==Login) manageMenu(); break;
    case AddTab: editProfile(true); break;
    case ApplyEdit: finishEdit(); break;
    case DeleteTab: removeProfile(); break;
    case AbortEdit: showPage(Login); break;
    case Restore: restore(); break;
    case Quit: DestroyWindow(window); break;
    case Settings:
        if (activeRun().state == 1 || activeRun().stopping) break;
        maskPassword(true);
        showPage(Options);
        break;
    case Back: showPage(Login); break;
    case Tun: case Socks: case Compatible: case Remember: updateOptions(); break;
    case OpenLog: openLog(); break;
    case Save: {
        if (page!=Options) break;
        if (IsWindowEnabled(controls[ProxyPort]) && !portOf(ProxyPort)) {
            requireProxyPort();
            break;
        }
        std::wstring error;
        if (saveSettings(error)) showPage(Login);
        else alert(error.c_str());
        break;
    }
    case Reveal: maskPassword(!SendMessageW(controls[Password], EM_GETPASSWORDCHAR, 0, 0)); break;
    case Action: case CancelCode:
        if (activeRun().stopping) break;
        if (activeRun().state) {
            stopSession(profile().slot);
        } else if (id == Action && page == Login) {
            connectVPN();
        }
        break;
    case SubmitCode: {
        if (page != Verify || !activeRun().state || activeRun().stopping) break;
        WCHAR code[33];
        char value[132];
        textOf(Code, code, ARRAYSIZE(code));
        if (!code[0]) {
            SetFocus(controls[Code]);
            break;
        }
        WideCharToMultiByte(CP_UTF8, 0, code, -1, value, sizeof(value), nullptr, nullptr);
        SecureZeroMemory(code, sizeof(code));
        clearSecret(Code);
        showPage(Login);
        activeRun().challenge = 0;
        vpn_code(profile().slot,value);
        SecureZeroMemory(value, sizeof(value));
        break;
    }
    }
}

ec::ConnectionProfile* bySlot(int slot) {
    for (auto& p : settings.profiles) if (p.slot==slot) return &p;
    return nullptr;
}

std::string hexDigest(const unsigned char (&digest)[32]) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string text;
    text.reserve(64);
    for (unsigned b : digest) {
        text += digits[b>>4];
        text += digits[b&15];
    }
    return text;
}

std::string certificateKey(const VpnCertificate& cert) {
    // The worker has removed IPv6 brackets. Use the configured host, never
    // the resolved address, the selected tab or a possibly edited account.
    std::string host=cert.host;
    for (char& c : host) if (c>='A' && c<='Z') c+='a'-'A';
    auto identity=std::to_string(cert.uni)+"/"+std::to_string(cert.channel)+"/"+
                  std::to_string(cert.port)+"/"+host;
    unsigned char digest[32];
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,reinterpret_cast<PUCHAR>(identity.data()),
                   ULONG(identity.size()),digest,sizeof(digest))<0) return {};
    return hexDigest(digest);
}

std::wstring displayDigest(const std::string& hex) {
    std::wstring result;
    for (size_t i=0;i<hex.size();++i) {
        if (i && i%2==0) result += i%32==0 ? L'\n' : L' ';
        result += wchar_t(hex[i]);
    }
    return result;
}

bool askCertificate(const std::wstring& title,const std::wstring& message) {
    restore();
    return MessageBoxW(window,message.c_str(),title.c_str(),
                       MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES;
}

bool reviewCertificate(int slot,const VpnCertificate& cert,decltype(&askCertificate) ask=askCertificate) {
    auto* p=bySlot(slot);
    auto active=[&] { return !exiting && sessions[slot].state && !sessions[slot].stopping; };
    if (!p || !active()) return false;
    auto key=certificateKey(cert);
    if (key.empty()) return false;
    const auto current=hexDigest(cert.sha256);
    if (configWritable && !settings.refreshPins(configPath)) return false;
    const auto old=settings.pinFor(key);
    if (current==old || (old.empty() && cert.verified)) return true;
    if (!ask) return false;

    WCHAR host[1024];
    if (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,cert.host,-1,host,ARRAYSIZE(host))) return false;
    const auto title=std::wstring(appName)+L" · "+p->name+L" · 确认网关证书";
    std::wstring message=protocol(cert.uni);
    message+=L"  ";
    if (wcschr(host,L':')) message+=std::wstring(L"[")+host+L"]";
    else message+=host;
    message+=L":"+std::to_wstring(cert.port);
    message+=cert.channel==VPN_CERT_TUNNEL ? L"（隧道）" :
             cert.channel==VPN_CERT_AGENT ? L"（代理认证）" : L"（登录）";
    if (old.empty()) message+=L"\n\nWindows 无法验证这张证书。";
    else message+=L"\n\n网关证书已变更。原 SHA-256 指纹\n"+displayDigest(old);
    message+=L"\n\n当前 SHA-256 指纹\n"+displayDigest(current);
    message+=L"\n\n请先向管理员核对指纹。无法确认时请选择“否”。\n";
    bool persist=configWritable && (!old.empty() || settings.trustedGateways.size()<ec::SettingsData::maxPins);
    message+=persist ? L"信任这张证书并将指纹保存到 config.ini？" :
                       L"无法保存指纹。仅在此次连接期间信任这张证书？";
    if (!ask(title,message) || !active()) return false;
    if (persist && !settings.save(configPath,key,current,old)) {
        if (settings.refreshPins(configPath) && settings.pinFor(key)!=old && settings.pinFor(key)!=current) {
            alert(L"其他窗口已更改该网关的证书记录。请重新连接并核对指纹。");
            return false;
        }
        alert(L"无法将指纹写入 config.ini，仅在此次连接期间信任这张证书。");
    }
    return active();
}

void handleCertificate(int slot,const VpnCertificate& cert) {
    // MessageBox pumps window messages. Queue concurrent requests and
    // recheck the saved pin before opening a second dialog.
    struct Pending { int slot; VpnCertificate cert; };
    static std::vector<Pending> pending;
    // A different gateway with an already trusted certificate need not
    // wait for another tab's confirmation dialog.
    if (!pending.empty() && certificateKey(pending.front().cert)!=certificateKey(cert) &&
        reviewCertificate(slot,cert,nullptr)) {
        char yes[]="yes";
        vpn_code(slot,yes);
        return;
    }
    pending.push_back({slot,cert});
    if (pending.size()>1) return;
    while (!pending.empty()) {
        const auto next=pending.front();
        bool approved=reviewCertificate(next.slot,next.cert);
        if (!exiting && sessions[next.slot].state && !sessions[next.slot].stopping) {
            char yes[]="yes";
            vpn_code(next.slot,approved ? yes : nullptr);
        }
        pending.erase(pending.begin());
    }
}

void applyRoutes(int slot,int count,const WCHAR* text) {
    auto& run=sessions[slot];
    if (!run.state || run.stopping) return;
    if (!text || !*text || count<=0) {
        clearRoutes(slot);
        return;
    }
    run.automaticCount=count;
    run.automaticRoutes=text;
    if (slot==profile().slot) {
        displayRoutes();
        if (page==Login) updateLogin();
    }
}

void applyStatus(int slot,int next,const WCHAR *text) {
    auto* p = bySlot(slot);
    if (!p) return;
    auto& run = sessions[slot];
    run.state = next;
    StringCchCopyW(run.detail, ARRAYSIZE(run.detail), text ? text : L"");
    if (!next || next==3) clearRoutes(slot);
    if (next==2 && !run.stopping) commitPassword(*p);
    if (!next) {
        vpn_shutdown(slot);
        run.stopping = false;
        run.challenge = 0;
        freeBlob(run.pendingPassword);
        if (slot==profile().slot) {
            clearSecret(Code);
            restorePassword();
            if (page==Verify) showPage(Login);
        }
    }
    if (page==Options) updateOptions();
    else if (page==Login) updateLogin();
    int online = 0;
    for (const auto& other : sessions) if (other.state==2) ++online;
    StringCchPrintfW(tray.szTip, ARRAYSIZE(tray.szTip), L"%s · %d 个连接在线", appName, online);
    if (trayPresent) Shell_NotifyIconW(NIM_MODIFY, &tray);
}

// Limit content scaling on small screens so the action button stays visible.
void fitWindow(HWND hwnd, int monitorDpi, RECT *suggested) {
    auto screen = suggested ? MonitorFromRect(suggested, MONITOR_DEFAULTTONEAREST) :
                              MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    GetMonitorInfoW(screen, &monitor);
    RECT work = monitor.rcWork, frame{};
    DWORD style = (DWORD)GetWindowLongPtrW(hwnd, GWL_STYLE);
    auto adjust = (BOOL(WINAPI *)(LPRECT, DWORD, BOOL, DWORD, UINT))(void *)
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "AdjustWindowRectExForDpi");
    if (adjust) adjust(&frame, style, FALSE, 0, monitorDpi);
    else AdjustWindowRectEx(&frame, style, FALSE, 0);
    int dw = frame.right - frame.left, dh = frame.bottom - frame.top;
    int maxDpi = (work.bottom - work.top - dh - 4) * 96 / height;
    dpi = (maxDpi > 0 && monitorDpi > maxDpi) ? maxDpi : monitorDpi;
    int w = px(width) + dw, h = px(height) + dh;
    int x = suggested ? suggested->left : (work.left + work.right - w) / 2;
    int y = suggested ? suggested->top : (work.top + work.bottom - h) / 2;
    if (y + h > work.bottom) y = work.bottom - h;
    SetWindowPos(hwnd, nullptr, x, y < work.top ? work.top : y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
}

void autoConnectSaved() {
    // Each call starts a separate session worker. Keep the selected tab and
    // other tabs' plaintext credentials out of the edit controls.
    for (const auto& p : settings.profiles) {
        auto& run = sessions[p.slot];
        if (run.state || run.stopping || (p.server.empty() && p.account.empty())) continue;
        const bool proxy = !p.tun || p.compatible;
        const WCHAR* hint = nullptr;
        if (p.server.empty() || !p.serverPort || p.account.empty())
            hint = L"自动连接需要服务器地址、端口和账号";
        else if (proxy && !p.port)
            hint = L"请在设置中填写 SOCKS5 端口";
        else if (!withSavedPassword(p,LoginIdentity(p),[&](const WCHAR* secret) {
            beginLogin(p,secret,proxy ? p.port : 0);
        })) hint = L"请记住密码并手动连接一次";
        if (hint) StringCchCopyW(run.detail,ARRAYSIZE(run.detail),hint);
    }
    updateLogin();
}

LRESULT CALLBACK windowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == taskbarCreated && taskbarCreated) {
        trayIcon();
        if (!trayPresent && !IsWindowVisible(hwnd)) restore();
        return 0;
    }
    switch (msg) {
    case autoConnectMsg:
        if (settings.autoConnect && !exiting) autoConnectSaved();
        return 0;
    case WM_COMMAND:
        if (HIWORD(wp) == EN_SETFOCUS || HIWORD(wp) == EN_KILLFOCUS) InvalidateRect(hwnd, nullptr, FALSE);
        else if (HIWORD(wp) == EN_CHANGE) {
            const int id = LOWORD(wp);
            if (id == Host || id == ServerPort || id == Username) forgetAutofill();
            if (id == Password) autofilled = false;
            if (id == Routes) InvalidateRect(hwnd,nullptr,FALSE);
        }
        else if (HIWORD(wp) == BN_CLICKED) command(LOWORD(wp));
        return 0;
    case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: {
        const int id=GetDlgCtrlID((HWND)lp);
        const bool enabled=IsWindowEnabled((HWND)lp);
        const bool input=(id>=Host && id<=Password) || id==ProxyPort;
        const auto background=id==Routes || (input && !enabled) ? muted : white;
        SetTextColor((HDC)wp, enabled ? ink : secondary);
        SetBkColor((HDC)wp, background);
        SetDCBrushColor((HDC)wp, background);
        return (LRESULT)GetStockObject(DC_BRUSH);
    }
    case WM_ERASEBKGND: return 1;
    case WM_DRAWITEM: drawButton(*(DRAWITEMSTRUCT *)lp); return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        paint(dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DPICHANGED: {
        auto r = (RECT *)lp;
        fitWindow(hwnd, HIWORD(wp), r);
        if (controls[Host]) layout();
        return 0;
    }
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED && controls[Password]) {
            maskPassword(true);
            if (settings.tray && trayPresent) ShowWindow(hwnd, SW_HIDE);
        }
        return 0;
    case WM_SYSCOMMAND:
        if ((wp & 0xfff0)==SC_RESTORE) {
            restore();
            return 0;
        }
        return DefWindowProcW(hwnd,msg,wp,lp);
    case WM_CLOSE:
        if (settings.closeToTray) {
            maskPassword(true);
            ShowWindow(hwnd, trayPresent ? SW_HIDE : SW_MINIMIZE);
        } else DestroyWindow(hwnd);
        return 0;
    case WM_ENDSESSION:
        if (wp) DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY: {
        exiting = true;
        if (configWritable && controls[Host] && settings.remember && !activeRun().state) {
            readProfile();
            settings.save(configPath);
        }
        InterlockedExchangePointer(&target, nullptr);
        for (const auto& p : settings.profiles) if (sessions[p.slot].state) vpn_disconnect(p.slot);
        for (const auto& p : settings.profiles) {
            freeBlob(sessions[p.slot].pendingPassword);
            if (sessions[p.slot].state) vpn_shutdown(p.slot);
        }
        if (trayPresent) Shell_NotifyIconW(NIM_DELETE, &tray);
        MSG pending;
        while (PeekMessageW(&pending, hwnd, statusMsg, routesMsg, PM_REMOVE))
            if (pending.lParam) HeapFree(GetProcessHeap(), 0, (void *)pending.lParam);
        releaseFonts();
        PostQuitMessage(0);
        return 0;
    }
    case trayMsg:
        if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK || lp == NIN_SELECT || lp == NIN_KEYSELECT) restore();
        if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) trayMenu();
        return 0;
    case promptMsg: case statusMsg: case errorMsg: case routesMsg: {
        const int slot = HIWORD(wp), value = LOWORD(wp);
        auto* p = bySlot(slot);
        if (!exiting && p) {
            auto& run = sessions[slot];
            if (msg==statusMsg) applyStatus(slot,value,(const WCHAR*)lp);
            else if (msg==routesMsg) applyRoutes(slot,value,(const WCHAR*)lp);
            else if (msg==promptMsg && value==3 && lp) {
                handleCertificate(slot,*reinterpret_cast<const VpnCertificate*>(lp));
            } else if (!run.stopping && run.state) {
                auto title = std::wstring(appName)+L" · "+p->name;
                restore();
                if (msg==errorMsg) {
                    MessageBoxW(hwnd,lp ? (const WCHAR*)lp : L"连接失败。",title.c_str(),MB_OK|MB_ICONWARNING);
                } else {
                    run.challenge = value;
                    if (page==Login) {
                        clearSecret(Code);
                        selectTab(size_t(p-settings.profiles.data()));
                    } else {
                        MessageBoxW(hwnd,L"此连接需要验证码，请在对应标签页中完成验证。",title.c_str(),MB_OK);
                    }
                }
            }
        }
        if (lp) HeapFree(GetProcessHeap(), 0, (void*)lp);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// Copy worker messages before handing them to the window thread.
void post(UINT msg, int slot, int value, const char *text) {
    auto hwnd = (HWND)InterlockedCompareExchangePointer(&target, nullptr, nullptr);
    if (!hwnd) return;
    WCHAR *copy = nullptr;
    if (text && *text) {
        int length = MultiByteToWideChar(CP_UTF8, 0, text, -1, nullptr, 0);
        if (length > 0) {
            copy = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, length * sizeof(WCHAR));
            if (copy) MultiByteToWideChar(CP_UTF8, 0, text, -1, copy, length);
        }
    }
    if (!PostMessageW(hwnd, msg, MAKEWPARAM(value,slot), (LPARAM)copy) && copy)
        HeapFree(GetProcessHeap(), 0, copy);
}
} // namespace

extern "C" void ui_status(int slot,int state,const char *text) { post(statusMsg, slot, state, text); }
extern "C" void ui_routes(int slot,int count,const char *text) { post(routesMsg, slot, count, text); }
extern "C" void ui_prompt(int slot,int kind) { post(promptMsg, slot, kind, nullptr); }
extern "C" void ui_confirm(int slot,const VpnCertificate *cert) {
    auto hwnd = (HWND)InterlockedCompareExchangePointer(&target,nullptr,nullptr);
    auto* copy=static_cast<VpnCertificate*>(HeapAlloc(GetProcessHeap(),0,sizeof(*cert)));
    if (copy) {
        *copy=*cert;
        if (hwnd && PostMessageW(hwnd,promptMsg,MAKEWPARAM(3,slot),reinterpret_cast<LPARAM>(copy))) return;
        HeapFree(GetProcessHeap(),0,copy);
    }
    vpn_disconnect(slot);
}
extern "C" void ui_error(int slot,const char *text) { post(errorMsg, slot, 0, text); }

extern "C" void ui_run(void) {
    INITCOMMONCONTROLSEX common{sizeof(common), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&common);
    HINSTANCE instance = GetModuleHandleW(nullptr);
    icon = LoadIconW(instance, MAKEINTRESOURCEW(101));
    if (!icon) icon = LoadIconW(nullptr, IDI_APPLICATION);
    WNDCLASSW wc{};
    wc.lpfnWndProc = windowProc;
    wc.hInstance = instance;
    wc.hIcon = icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = ec::mainWindowClass;
    if (!RegisterClassW(&wc)) return;
    constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    window = CreateWindowExW(0, wc.lpszClassName, appName, style, CW_USEDEFAULT, CW_USEDEFAULT,
                             width, height, nullptr, nullptr, instance, nullptr);
    if (!window) {
        alert(L"无法创建主窗口。");
        return;
    }
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    auto getDpi = (UINT(WINAPI *)(HWND))(void *)GetProcAddress(user32, "GetDpiForWindow");
    if (getDpi) dpi = getDpi(window);
    else {
        HDC dc = GetDC(window);
        dpi = GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(window, dc);
    }
    fitWindow(window, dpi, nullptr);
    makeControls();
    InterlockedExchangePointer(&target, window);
    taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    trayIcon();
    ShowWindow(window, SW_SHOWNORMAL);
    showPage(Login);
    if (settings.autoConnect) ::PostMessageW(window,autoConnectMsg,0,0);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (page==Login && msg.message==WM_KEYDOWN && msg.wParam==VK_TAB && GetKeyState(VK_CONTROL)<0) {
            size_t count=settings.profiles.size();
            selectTab((settings.selected+(GetKeyState(VK_SHIFT)<0 ? count-1 : 1))%count);
        } else if (msg.message == WM_KEYDOWN && (msg.wParam == VK_RETURN || msg.wParam == VK_ESCAPE)) {
            if (!(msg.lParam & (1L << 30))) command(msg.wParam == VK_RETURN ? IDOK : IDCANCEL);
        } else if (!IsDialogMessageW(window, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
