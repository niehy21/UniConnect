#import <AppKit/AppKit.h>
#import <CommonCrypto/CommonDigest.h>
#include "service.hpp"
#include <cstdlib>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/stat.h>
#include <sys/time.h>

namespace {
std::mutex state;
int channel=-1;
void finish() {
    if (channel>=0) close(channel);
    channel=-1;
}
struct Listener {
    int fd=-1;
    char dir[64]="/private/tmp/UniConnect.XXXXXXXX";
    sockaddr_un addr{};
    bool made=false, bound=false;
    ~Listener() {
        if (fd>=0) close(fd);
        if (bound) unlink(addr.sun_path);
        if (made) rmdir(dir);
    }
    bool create() {
        if (!mkdtemp(dir)) return false;
        made=true;
        char path[96];
        snprintf(path,sizeof(path),"%s/control",dir);
        if (!uc::address(addr,path)) return false;
        fd=socket(AF_UNIX,SOCK_STREAM,0);
        if (fd<0 || fcntl(fd,F_SETFD,FD_CLOEXEC)<0 ||
            bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0) return false;
        bound=true;
        return listen(fd,1)==0;
    }
    bool handshake() {
        pollfd p{fd,POLLIN,0};
        int n;
        do { n=poll(&p,1,10000); } while (n<0 && errno==EINTR);
        if (n<=0 || !(p.revents&POLLIN)) return false;
        int peer=accept(fd,nullptr,nullptr);
        if (peer<0) return false;
        uid_t uid=1;
        gid_t gid=0;
        timeval limit{10,0};
        uc::Reply hello{};
        if (getpeereid(peer,&uid,&gid) || uid!=0 || fcntl(peer,F_SETFD,FD_CLOEXEC)<0 ||
            !uc::configure(peer) || setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof(limit)) ||
            recv(peer,&hello,sizeof(hello),MSG_WAITALL)!=ssize_t(sizeof(hello)) ||
            hello.id || hello.error || hello.reserved) {
            close(peer);
            return false;
        }
        channel=peer;
        return true;
    }
};
void message(NSString *title, NSString *body) {
    NSAlert *alert=[NSAlert new];
    alert.messageText=title;
    alert.informativeText=body;
    [alert addButtonWithTitle:@"好"];
    [alert runModal];
}

// Only the bundled executable path ever enters the script. Quote it once for
// /bin/sh, then quote the whole command as one AppleScript string literal.
NSString *literal(NSString *s) {
    return [[s stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"]
               stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];
}
NSString *launchScript(NSString *path,const char* endpoint) {
    if (![path isAbsolutePath] ||
        [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound) return nil;
    NSData *file=[NSData dataWithContentsOfFile:path];
    if (!file.length || file.length>16*1024*1024) return nil;
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(file.bytes,CC_LONG(file.length),hash);
    NSMutableString *hex=[NSMutableString string];
    for (unsigned char c:hash) [hex appendFormat:@"%02x",unsigned(c)];
    NSString *source=[path stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
    // Only execute the exact bytes inspected before the system password prompt.
    // The private, root-owned copy closes the replacement race in a writable
    // app directory. It and its directory are removed when the worker exits.
    NSString *command=[NSString stringWithFormat:
        @"set -eu; umask 077; cd /; "
        @"d=$(/usr/bin/mktemp -d /private/var/tmp/UniConnect.XXXXXXXX); "
        @"cleanup() { /bin/rm -f \"$d/UniConnectTunnel\"; /bin/rmdir \"$d\"; }; "
        @"trap cleanup EXIT; "
        @"/bin/cp '%@' \"$d/UniConnectTunnel\"; "
        @"/bin/chmod 700 \"$d/UniConnectTunnel\"; "
        @"sum=$(/usr/bin/shasum -a 256 \"$d/UniConnectTunnel\"); "
        @"[ \"${sum%%%% *}\" = '%@' ]; "
        @"(trap cleanup EXIT; \"$d/UniConnectTunnel\" '%s' %u %d) </dev/null >/dev/null 2>&1 & "
        @"trap - EXIT; exit 0",source,hex,endpoint,unsigned(getuid()),getpid()];
    return [NSString stringWithFormat:@"do shell script \"%@\" with administrator privileges",literal(command)];
}
} // namespace

// Called by AppKit before starting a TUN worker. Password entry belongs to
// macOS. No AuthorizationRef, sudo password or permanent root task is stored.
bool uc_prepare_tunnel() {
    {
        std::lock_guard<std::mutex> guard(state);
        if (channel>=0) {
            pollfd p{channel,POLLIN,0};
            if (poll(&p,1,0)==0) return true;
            finish();
        }
    }
    Listener listener;
    if (!listener.create()) {
        message(@"无法创建网络服务通道",@"请检查本机临时目录的权限。");
        return false;
    }
    NSString *exe=[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"Contents/MacOS/UniConnectTunnel"];
    NSString *source=launchScript(exe,listener.addr.sun_path);
    if (!source) {
        message(@"找不到网络组件",@"请将完整的 UniConnect.app 拖到“应用程序”后重试。");
        return false;
    }
    NSDictionary *error=nil;
    NSAppleScript *script=[[NSAppleScript alloc] initWithSource:source];
    if (![script executeAndReturnError:&error]) {
        if ([error[NSAppleScriptErrorNumber] integerValue]!=-128)
            message(@"无法启动网络组件",error[NSAppleScriptErrorMessage] ?: @"请检查应用完整性和管理员授权。");
        return false;
    }
    {
        std::lock_guard<std::mutex> guard(state);
        if (listener.handshake()) return true;
    }
    message(@"无法连接网络组件",@"请确认 UniConnect 已完整安装，并允许系统管理员授权。");
    return false;
}

void uc_remove_tunnel() {
    std::lock_guard<std::mutex> guard(state);
    finish();
}

int uc::request(Request op,uint64_t& id,uint32_t ip,uint32_t value,int& fd) {
    std::lock_guard<std::mutex> guard(state);
    if (channel<0) return ENOTCONN;
    Message req{id,op,ip,value,0};
    Reply reply{};
    int received=-1;
    ssize_t n;
    do { n=send(channel,&req,sizeof(req),0); } while(n<0 && errno==EINTR);
    if (n!=ssize_t(sizeof(req)) || !receiveReply(channel,reply,received) ||
        reply.reserved || (op!=Open && reply.id!=id) ||
        ((received>=0)!=(op==Open && !reply.error))) {
        if (received>=0) close(received);
        finish();
        return EIO;
    }
    if (reply.error) return reply.error;
    if (op==Open) {
        id=reply.id;
        fd=received;
    }
    return 0;
}
