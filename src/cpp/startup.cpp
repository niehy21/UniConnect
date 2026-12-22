#include "startup.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <taskschd.h>
#include <wrl/client.h>
#include <cwchar>

namespace ec {
namespace {
using Microsoft::WRL::ComPtr;
constexpr wchar_t installedName[] = L"UniConnect Login (3F9E0CA6-12F1-4F44-BFA1-E237F2E744BE)";
constexpr wchar_t portableName[] = L"UniConnect Portable Login (3F9E0CA6-12F1-4F44-BFA1-E237F2E744BE)";

struct Apartment {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ~Apartment() { if (SUCCEEDED(hr)) CoUninitialize(); }
};

struct Text {
    BSTR value;
    explicit Text(const wchar_t* s = nullptr) : value(s ? SysAllocString(s) : nullptr) {}
    ~Text() { SysFreeString(value); }
    Text(const Text&) = delete;
    Text& operator=(const Text&) = delete;
};

bool same(const wchar_t* a, const wchar_t* b) {
    return a && b && CompareStringOrdinal(a,-1,b,-1,TRUE)==CSTR_EQUAL;
}

bool installed(const std::wstring& exe) {
    std::wstring dir(32768,0);
    DWORD size = DWORD(dir.size()*sizeof(wchar_t));
    if (RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\UniConnect",L"InstallDir",
                     RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,dir.data(),&size)!=ERROR_SUCCESS)
        return false;
    dir.resize(std::wcslen(dir.c_str()));
    if (dir.empty()) return false;
    if (dir.back()!=L'\\') dir+=L'\\';
    return same((dir+L"UniConnect.exe").c_str(),exe.c_str());
}

struct Identity {
    alignas(TOKEN_USER) BYTE bytes[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE]{};
    PSID sid() { return reinterpret_cast<TOKEN_USER*>(bytes)->User.Sid; }
    bool read(HANDLE process) {
        HANDLE token{};
        if (!OpenProcessToken(process,TOKEN_QUERY,&token)) return false;
        DWORD size{};
        bool ok = GetTokenInformation(token,TokenUser,bytes,sizeof(bytes),&size);
        CloseHandle(token);
        return ok;
    }
    bool interactive() {
        // Over-the-shoulder elevation can run this GUI under a different
        // account from the one actually logging in.
        DWORD pid{};
        GetWindowThreadProcessId(GetShellWindow(),&pid);
        HANDLE shell = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
        if (!shell) return false;
        Identity desktop;
        bool ok = desktop.read(shell) && read(GetCurrentProcess()) && EqualSid(desktop.sid(),sid());
        CloseHandle(shell);
        return ok;
    }
    bool matches(BSTR name) {
        if (!name || !*name) return false;
        PSID parsed{};
        if (ConvertStringSidToSidW(name,&parsed)) {
            bool ok = EqualSid(parsed,sid());
            LocalFree(parsed);
            return ok;
        }
        // Task Scheduler can return DOMAIN\user instead of a SID.
        BYTE id[SECURITY_MAX_SID_SIZE];
        wchar_t domain[256];
        DWORD n=sizeof(id), m=ARRAYSIZE(domain);
        SID_NAME_USE type;
        return LookupAccountNameW(nullptr,name,id,&n,domain,&m,&type) &&
               type==SidTypeUser && EqualSid(id,sid());
    }
};

// Only allow elevation when unprivileged accounts cannot replace the
// executable or a directory on the way to it. Reject unknown ACL forms.
bool protectedObject(HANDLE h, PSID installer, bool parentOrFile) {
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                        &owner,nullptr,&acl,nullptr,&descriptor)!=ERROR_SUCCESS) return false;
    auto trusted = [&](PSID sid) {
        return sid && (IsWellKnownSid(sid,WinLocalSystemSid) ||
                       IsWellKnownSid(sid,WinBuiltinAdministratorsSid) ||
                       (installer && EqualSid(sid,installer)));
    };
    // At the volume root, ordinary users may be allowed to create a
    // sibling directory. That does not grant replacement of our subtree.
    DWORD mask = DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_ALL|GENERIC_WRITE|FILE_WRITE_DATA|
                 FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES|FILE_WRITE_EA;
    if (parentOrFile) mask |= FILE_APPEND_DATA;
    bool ok = trusted(owner) && acl && IsValidAcl(acl);
    for (DWORD i=0; ok && i<acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl,i,&raw)) { ok=false; break; }
        auto ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) || ace->Header.AceType==ACCESS_DENIED_ACE_TYPE)
            continue;
        ok = ace->Header.AceType==ACCESS_ALLOWED_ACE_TYPE &&
             (!(ace->Mask & mask) || trusted(&ace->SidStart));
    }
    LocalFree(descriptor);
    return ok;
}

bool protectedPath(const std::wstring& exe) {
    if (exe.size()<4 || exe[1]!=L':' || exe[2]!=L'\\' ||
        exe.find_first_of(L":%",2)!=exe.npos || exe.find(L"$(")!=exe.npos ||
        GetDriveTypeW(exe.substr(0,3).c_str())!=DRIVE_FIXED) return false;
    BYTE id[SECURITY_MAX_SID_SIZE];
    wchar_t domain[256];
    DWORD n=sizeof(id), m=ARRAYSIZE(domain);
    SID_NAME_USE type;
    PSID installer = LookupAccountNameW(nullptr,L"NT SERVICE\\TrustedInstaller",id,&n,domain,&m,&type)
                   ? id : nullptr;
    const size_t parent = exe.rfind(L'\\');
    for (size_t end=2;; end=exe.find(L'\\',end+1)) {
        bool file = end==exe.npos;
        auto path = exe.substr(0,end==2?3:end);
        HANDLE h=CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                             nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if (h==INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION info{};
        bool ok = GetFileInformationByHandle(h,&info) &&
                  !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                  bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)!=file &&
                  (!file || info.nNumberOfLinks==1) && protectedObject(h,installer,file || end==parent);
        if (ok && file) {
            std::wstring resolved(32768,0);
            DWORD len=GetFinalPathNameByHandleW(h,resolved.data(),DWORD(resolved.size()),FILE_NAME_NORMALIZED);
            ok = len && len<resolved.size() && same(resolved.c_str(),(L"\\\\?\\"+exe).c_str());
        }
        CloseHandle(h);
        if (!ok || file) return ok;
    }
}

bool matchesTask(IRegisteredTask* task, Identity& user, const wchar_t* exe) {
    ComPtr<ITaskDefinition> def;
    ComPtr<IPrincipal> principal;
    ComPtr<ITriggerCollection> triggers;
    ComPtr<ITrigger> trigger;
    ComPtr<ILogonTrigger> logon;
    ComPtr<IActionCollection> actions;
    ComPtr<IAction> action;
    ComPtr<IExecAction> exec;
    Text owner,login,path,args,work;
    LONG count{};
    TASK_LOGON_TYPE mode;
    TASK_RUNLEVEL_TYPE level;
    return SUCCEEDED(task->get_Definition(&def)) &&
           SUCCEEDED(def->get_Principal(&principal)) &&
           SUCCEEDED(principal->get_UserId(&owner.value)) && user.matches(owner.value) &&
           SUCCEEDED(principal->get_LogonType(&mode)) && mode==TASK_LOGON_INTERACTIVE_TOKEN &&
           SUCCEEDED(principal->get_RunLevel(&level)) && level==TASK_RUNLEVEL_HIGHEST &&
           SUCCEEDED(def->get_Triggers(&triggers)) &&
           SUCCEEDED(triggers->get_Count(&count)) && count==1 &&
           SUCCEEDED(triggers->get_Item(1,&trigger)) && SUCCEEDED(trigger.As(&logon)) &&
           SUCCEEDED(logon->get_UserId(&login.value)) && user.matches(login.value) &&
           SUCCEEDED(def->get_Actions(&actions)) &&
           SUCCEEDED(actions->get_Count(&count)) && count==1 &&
           SUCCEEDED(actions->get_Item(1,&action)) && SUCCEEDED(action.As(&exec)) &&
           SUCCEEDED(exec->get_Path(&path.value)) && same(path.value,exe) &&
           SUCCEEDED(exec->get_Arguments(&args.value)) && !SysStringLen(args.value) &&
           SUCCEEDED(exec->get_WorkingDirectory(&work.value)) && !SysStringLen(work.value);
}

HRESULT createTask(ITaskService* service, ITaskFolder* root, BSTR name, Identity& user,
                   const wchar_t* exe) {
    LPWSTR raw{};
    if (!ConvertSidToStringSidW(user.sid(),&raw)) return HRESULT_FROM_WIN32(GetLastError());
    Text sid(raw), path(exe), unlimited(L"PT0S");
    LocalFree(raw);
    if (!sid.value || !path.value || !unlimited.value) return E_OUTOFMEMORY;
    ComPtr<ITaskDefinition> def;
    ComPtr<IPrincipal> principal;
    ComPtr<ITaskSettings> settings;
    ComPtr<ITriggerCollection> triggers;
    ComPtr<ITrigger> trigger;
    ComPtr<ILogonTrigger> logon;
    ComPtr<IActionCollection> actions;
    ComPtr<IAction> action;
    ComPtr<IExecAction> exec;
    HRESULT hr;
    if (FAILED(hr=service->NewTask(0,&def)) ||
        FAILED(hr=def->get_Principal(&principal)) ||
        FAILED(hr=principal->put_UserId(sid.value)) ||
        FAILED(hr=principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN)) ||
        FAILED(hr=principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST)) ||
        FAILED(hr=def->get_Settings(&settings)) ||
        FAILED(hr=settings->put_Hidden(VARIANT_FALSE)) ||
        FAILED(hr=settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE)) ||
        FAILED(hr=settings->put_StopIfGoingOnBatteries(VARIANT_FALSE)) ||
        FAILED(hr=settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW)) ||
        FAILED(hr=settings->put_ExecutionTimeLimit(unlimited.value)) ||
        FAILED(hr=def->get_Triggers(&triggers)) ||
        FAILED(hr=triggers->Create(TASK_TRIGGER_LOGON,&trigger)) ||
        FAILED(hr=trigger.As(&logon)) || FAILED(hr=logon->put_UserId(sid.value)) ||
        FAILED(hr=def->get_Actions(&actions)) ||
        FAILED(hr=actions->Create(TASK_ACTION_EXEC,&action)) ||
        FAILED(hr=action.As(&exec)) || FAILED(hr=exec->put_Path(path.value))) return hr;
    VARIANT account{},empty{};
    account.vt=VT_BSTR;
    account.bstrVal=sid.value;
    ComPtr<IRegisteredTask> task;
    // CREATE only: never replace a task added between the query and registration.
    return root->RegisterTaskDefinition(name,def.Get(),TASK_CREATE,account,empty,
                                        TASK_LOGON_INTERACTIVE_TOKEN,empty,&task);
}

enum class Operation { Query, Enable, Disable };
bool startup(Operation op, std::wstring& error) {
    error.clear();
    auto fail = [&](const wchar_t* message) { error=message; return false; };
    Identity user;
    if (!user.interactive()) return fail(L"请使用当前登录的管理员账号设置开机启动。");
    std::wstring exe(32768,0);
    DWORD n=GetModuleFileNameW(nullptr,exe.data(),DWORD(exe.size()));
    if (!n || n>=exe.size()) return fail(L"无法确定 UniConnect 的程序路径。");
    exe.resize(n);
    Apartment com;
    Text folder(L"\\"), name(installed(exe)?installedName:portableName);
    VARIANT empty{};
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    if ((FAILED(com.hr) && com.hr!=RPC_E_CHANGED_MODE) || !folder.value || !name.value ||
        FAILED(CoCreateInstance(__uuidof(TaskScheduler),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&service))) ||
        FAILED(service->Connect(empty,empty,empty,empty)) ||
        FAILED(service->GetFolder(folder.value,&root)))
        return fail(L"无法连接 Windows 任务计划程序。");

    ComPtr<IRegisteredTask> task;
    VARIANT_BOOL enabled{};
    HRESULT hr=root->GetTask(name.value,&task);
    if (SUCCEEDED(hr)) {
        if (!task || !matchesTask(task.Get(),user,exe.c_str()))
            return fail(L"同名任务的用户、程序路径或启动方式不匹配，已保留原任务。");
        if (FAILED(task->get_Enabled(&enabled))) return fail(L"无法读取开机启动状态。");
        if (op==Operation::Query) return enabled!=VARIANT_FALSE;
        if (op==Operation::Disable)
            return SUCCEEDED(root->DeleteTask(name.value,0)) || fail(L"无法删除开机启动任务。");
    } else if (hr==HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) {
        if (op!=Operation::Enable) return op==Operation::Disable;
    } else return fail(L"无法查询开机启动任务。");

    if (!protectedPath(exe))
        return fail(L"程序路径缺少管理员写入保护。请安装到 Program Files，或将便携版移至受保护的本地目录。");
    if (enabled) return true;
    hr = task ? task->put_Enabled(VARIANT_TRUE) : createTask(service.Get(),root.Get(),name.value,user,exe.c_str());
    if (SUCCEEDED(hr)) return true;
    wchar_t msg[100];
    std::swprintf(msg,ARRAYSIZE(msg),L"无法启用开机启动（Windows 0x%08lX）。",static_cast<unsigned long>(hr));
    return fail(msg);
}
} // namespace

bool startupEnabled() {
    std::wstring ignored;
    return startup(Operation::Query,ignored);
}

bool setStartup(bool enabled, std::wstring& error) {
    return startup(enabled?Operation::Enable:Operation::Disable,error);
}
} // namespace ec
