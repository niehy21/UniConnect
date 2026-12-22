#import <AppKit/AppKit.h>
#import <ServiceManagement/ServiceManagement.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <dispatch/dispatch.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include "ui_profiles.hpp"

extern bool uc_prepare_tunnel();
extern void uc_remove_tunnel();

static NSString *const UCReopen=@"org.uniconnect.client.show";
static NSString *supportPath;

@interface UCContentView : NSView
@end
@implementation UCContentView
- (BOOL)isFlipped { return YES; }
@end

static NSString *text(const char *value) {
    return value ? ([NSString stringWithUTF8String:value] ?: @"") : @"";
}

static NSAlert *alert(NSString *title, NSString *info) {
    NSAlert *a=[[NSAlert alloc] init];
    a.messageText=title;
    a.informativeText=info;
    return a;
}

static void notify(NSString *title,NSString *body) {
    NSAlert *a=alert(title,body);
    [a addButtonWithTitle:@"好"];
    [a runModal];
}

static BOOL confirm(NSString *title,NSString *body,NSString *action) {
    NSAlert *a=alert(title,body);
    a.alertStyle=NSAlertStyleWarning;
    [a addButtonWithTitle:@"取消"];
    [a addButtonWithTitle:action];
    return [a runModal]==NSAlertSecondButtonReturn;
}

static NSTextField *label(NSView *view,NSString *value,CGFloat x,CGFloat y,CGFloat width) {
    NSTextField *field=[NSTextField labelWithString:value];
    field.frame=NSMakeRect(x,y,width,19);
    field.textColor=NSColor.secondaryLabelColor;
    field.lineBreakMode=NSLineBreakByTruncatingTail;
    [view addSubview:field];
    return field;
}

static NSTextField *input(NSView *view,NSString *placeholder,CGFloat x,CGFloat y,CGFloat width,BOOL secure=NO) {
    NSTextField *f=secure ? [[NSSecureTextField alloc] init] : [[NSTextField alloc] init];
    f.frame=NSMakeRect(x,y,width,26);
    f.placeholderString=placeholder;
    f.usesSingleLineMode=YES;
    f.bezelStyle=NSTextFieldRoundedBezel;
    f.font=[NSFont systemFontOfSize:14];
    [view addSubview:f];
    return f;
}

static NSButton *button(NSView *view,NSString *title,CGFloat x,CGFloat y,CGFloat width,id target,SEL action) {
    NSButton *b=[NSButton buttonWithTitle:title target:target action:action];
    b.frame=NSMakeRect(x,y,width,32);
    b.bezelStyle=NSBezelStyleRounded;
    [view addSubview:b];
    return b;
}

static NSButton *option(NSView *view,NSString *title,CGFloat y,BOOL chosen) {
    NSButton *b=[NSButton checkboxWithTitle:title target:nil action:NULL];
    b.frame=NSMakeRect(2,y,348,21);
    b.state=chosen ? NSControlStateValueOn : NSControlStateValueOff;
    [view addSubview:b];
    return b;
}

static NSMenuItem *addItem(NSMenu *menu,NSString *title,id target,SEL action,NSString *key=@"") {
    NSMenuItem *item=[menu addItemWithTitle:title action:action keyEquivalent:key];
    item.target=target;
    return item;
}

static void separator(NSView *view,CGFloat y,CGFloat x,CGFloat width) {
    NSBox *line=[[NSBox alloc] initWithFrame:NSMakeRect(x,y,width,1)];
    line.boxType=NSBoxSeparator;
    [view addSubview:line];
}

static NSString *summary(UCProfile *p) {
    return [NSString stringWithFormat:@"%@%@",p.state==2 ? @"🟢 " : p.state ? @"🟠 " : @"",p.name];
}

static NSString *trim(NSString *s) {
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static BOOL proxyOn(UCProfile *p) { return !p.tun || p.compatible; }

@interface UCApp : NSObject <NSApplicationDelegate,NSWindowDelegate,NSTextFieldDelegate> {
    UCConfig *cfg;
    NSWindow *window;
    NSStatusItem *tray;
    NSSegmentedControl *tabs;
    NSUInteger offset;
    NSPopUpButton *manage;
    NSButton *add, *action, *reveal;
    NSTextField *host, *port, *account, *password, *visible, *protocol, *mode, *routeCount, *status;
    NSTextView *routes;
    BOOL autoFilled, closing, loading, modal, writeFailed;
    NSMutableArray *questions;
    NSPopUpButton *modeOption;
    NSButton *compatOption, *rememberOption, *passwordOption;
    NSTextField *proxyOption;
}
- (void)didChange:(int)slot state:(int)state text:(NSString *)detail;
- (void)didReceive:(int)slot routes:(NSString *)list count:(int)count;
- (void)didFail:(int)slot text:(NSString *)info;
- (void)challenge:(int)slot kind:(int)kind certificate:(NSData *)data;
@end

static UCApp *app;

@implementation UCApp
- (UCProfile *)profile { return cfg.profiles[cfg.selected]; }
- (UCProfile *)bySlot:(int)slot {
    for (UCProfile *p in cfg.profiles) if (p.slot==slot) return p;
    return nil;
}

- (void)save {
    if (cfg.path && ![cfg save] && !writeFailed) {
        writeFailed=YES;
        notify(@"无法保存配置",@"请检查 UniConnect 应用支持目录的可用空间与访问权限。");
    }
}

- (void)buildMenus {
    NSMenu *bar=[[NSMenu alloc] init];
    NSMenu *general=[[NSMenu alloc] initWithTitle:@"UniConnect"];
    [bar addItemWithTitle:@"" action:NULL keyEquivalent:@""].submenu=general;
    addItem(general,@"关于 UniConnect",NSApp,@selector(orderFrontStandardAboutPanel:));
    addItem(general,@"设置…",self,@selector(settings:),@",");
    addItem(general,@"打开调试日志",self,@selector(openLog:));
    addItem(general,@"清理数据与后台服务…",self,@selector(cleanup:));
    [general addItem:NSMenuItem.separatorItem];
    addItem(general,@"隐藏 UniConnect",NSApp,@selector(hide:),@"h");
    addItem(general,@"退出 UniConnect",NSApp,@selector(terminate:),@"q");
    NSMenu *edit=[[NSMenu alloc] initWithTitle:@"编辑"];
    [bar addItemWithTitle:@"编辑" action:NULL keyEquivalent:@""].submenu=edit;
    addItem(edit,@"撤销",nil,NSSelectorFromString(@"undo:"),@"z");
    addItem(edit,@"剪切",nil,@selector(cut:),@"x");
    addItem(edit,@"复制",nil,@selector(copy:),@"c");
    addItem(edit,@"粘贴",nil,@selector(paste:),@"v");
    addItem(edit,@"全选",nil,@selector(selectAll:),@"a");
    NSMenu *connections=[[NSMenu alloc] initWithTitle:@"连接"];
    [bar addItemWithTitle:@"连接" action:NULL keyEquivalent:@""].submenu=connections;
    addItem(connections,@"添加连接…",self,@selector(addProfile:),@"n");
    addItem(connections,@"下一个连接",self,@selector(next:),@"\t").keyEquivalentModifierMask=NSEventModifierFlagControl;
    addItem(connections,@"上一个连接",self,@selector(previous:),@"\t").keyEquivalentModifierMask=NSEventModifierFlagControl|NSEventModifierFlagShift;
    [connections addItem:NSMenuItem.separatorItem];
    addItem(connections,@"显示主窗口",self,@selector(show:),@"1");
    addItem(connections,@"最小化",window,@selector(performMiniaturize:),@"m");
    addItem(connections,@"关闭窗口",window,@selector(performClose:),@"w");
    NSApp.mainMenu=bar;

    tray=[NSStatusBar.systemStatusBar statusItemWithLength:NSSquareStatusItemLength];
    tray.button.image=[NSImage imageWithSystemSymbolName:@"globe" accessibilityDescription:@"UniConnect"];
}

- (void)buildWindow {
    window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,540,465)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskClosable
        backing:NSBackingStoreBuffered defer:NO];
    window.delegate=self;
    window.releasedWhenClosed=NO;
    window.title=@"UniConnect";
    [window center];
    NSView *v=[[UCContentView alloc] initWithFrame:NSMakeRect(0,0,540,465)];
    window.contentView=v;
    tabs=[[NSSegmentedControl alloc] initWithFrame:NSMakeRect(20,18,304,30)];
    tabs.segmentStyle=NSSegmentStyleRounded;
    tabs.target=self;
    tabs.action=@selector(chooseTab:);
    [v addSubview:tabs];
    add=button(v,@"＋",326,16,48,self,@selector(addProfile:));
    add.toolTip=@"添加连接";
    manage=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(375,17,81,28) pullsDown:YES];
    [v addSubview:manage];
    button(v,@"设置",454,16,70,self,@selector(settings:));
    separator(v,60,22,496);
    protocol=label(v,@"",24,76,230);
    protocol.font=[NSFont boldSystemFontOfSize:15];
    protocol.textColor=NSColor.labelColor;
    mode=label(v,@"",200,77,314);
    mode.alignment=NSTextAlignmentRight;

    label(v,@"服务器地址",24,117,102);
    host=input(v,@"网关域名或 IP",130,112,233);
    label(v,@"端口",378,117,42);
    port=input(v,@"",421,112,93);
    label(v,@"账号",24,157,102);
    account=input(v,@"",130,152,384);
    label(v,@"密码",24,197,102);
    password=input(v,@"",130,192,318,YES);
    visible=input(v,@"",130,192,318);
    visible.hidden=YES;
    reveal=button(v,@"显示",450,189,70,self,@selector(togglePassword:));
    for (NSTextField *f in @[host,port,account,password,visible]) f.delegate=self;

    label(v,@"内网 IP 或网段",24,237,104);
    routeCount=label(v,@"",24,259,104);
    routeCount.font=[NSFont systemFontOfSize:11];
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(130,232,384,106)];
    scroll.hasVerticalScroller=YES;
    scroll.borderType=NSBezelBorder;
    scroll.autohidesScrollers=YES;
    routes=[[NSTextView alloc] initWithFrame:NSMakeRect(0,0,scroll.contentSize.width,scroll.contentSize.height)];
    routes.verticallyResizable=YES;
    routes.autoresizingMask=NSViewWidthSizable;
    routes.textContainer.widthTracksTextView=YES;
    routes.textContainerInset=NSMakeSize(4,6);
    routes.editable=NO;
    routes.selectable=YES;
    routes.richText=NO;
    routes.font=[NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    scroll.documentView=routes;
    [v addSubview:scroll];

    status=[NSTextField wrappingLabelWithString:@""];
    status.frame=NSMakeRect(24,352,490,41);
    status.maximumNumberOfLines=2;
    status.selectable=YES;
    [v addSubview:status];
    action=button(v,@"连接",17,399,506,self,@selector(toggle:));
    action.controlSize=NSControlSizeLarge;
    action.frame=NSMakeRect(17,398,506,45);
    action.keyEquivalent=@"\r";
}

- (void)updateMenus {
    NSUInteger n=cfg.profiles.count;
    if (cfg.selected<offset) offset=cfg.selected;
    if (cfg.selected>=offset+3) offset=cfg.selected-2;
    if (offset+3>n) offset=n>3 ? n-3 : 0;
    NSInteger segments=(NSInteger)MIN(n,3UL);
    tabs.segmentCount=segments;
    for (NSInteger i=0;i<segments;++i) {
        UCProfile *p=cfg.profiles[offset+(NSUInteger)i];
        [tabs setLabel:summary(p) forSegment:i];
        [tabs setWidth:294/segments forSegment:i];
        [tabs setToolTip:p.name forSegment:i];
    }
    tabs.selectedSegment=(NSInteger)(cfg.selected-offset);
    add.enabled=n<VPN_MAX_SESSIONS;
    NSMenu *menu=[[NSMenu alloc] init];
    menu.autoenablesItems=NO;
    addItem(menu,@"管理",nil,NULL);
    NSMenu *quick=[[NSMenu alloc] init];
    addItem(quick,@"显示 UniConnect",self,@selector(show:));
    [quick addItem:NSMenuItem.separatorItem];
    unsigned online=0;
    for (UCProfile *p in cfg.profiles) {
        NSMenuItem *item=addItem(menu,summary(p),self,@selector(selectItem:));
        item.tag=p.slot;
        if (p==[self profile]) item.state=NSControlStateValueOn;
        if (p.state==2 && !p.stopping) ++online;
        if (p.state && !p.stopping) {
            NSString *title=[@"断开 " stringByAppendingString:p.name];
            addItem(quick,title,self,@selector(stopItem:)).tag=p.slot;
        }
    }
    [menu addItem:NSMenuItem.separatorItem];
    addItem(menu,@"编辑当前连接…",self,@selector(editProfile:)).enabled=![self profile].state;
    addItem(menu,@"删除当前连接…",self,@selector(deleteProfile:)).enabled=n>1 && ![self profile].state;
    manage.menu=menu;
    tray.button.toolTip=[NSString stringWithFormat:@"UniConnect · %u 个连接在线",online];
    addItem(quick,@"设置…",self,@selector(settings:));
    [quick addItem:NSMenuItem.separatorItem];
    addItem(quick,@"退出 UniConnect",NSApp,@selector(terminate:));
    tray.menu=quick;
}

- (void)refresh {
    UCProfile *p=[self profile];
    [self updateMenus];
    protocol.stringValue=ucProtocol(p.uni);
    NSString *proxy=[NSString stringWithFormat:@"SOCKS5 · 127.0.0.1:%d",p.proxy];
    mode.stringValue=!p.tun ? proxy : p.compatible ? [@"TUN + " stringByAppendingString:proxy] : @"TUN 虚拟网卡";
    for (NSControl *c in @[host,port,account,password,visible,reveal]) c.enabled=!p.state;
    action.title=p.stopping ? @"正在断开…" : p.state ? @"断开连接" : @"连接";
    action.enabled=!p.stopping;
    NSString *detail=p.problem.length ? p.problem : p.status;
    status.stringValue=p.stopping ? @"正在断开…" : detail.length ? detail : @"未连接";
    status.toolTip=status.stringValue;
    status.textColor=p.problem.length ? NSColor.systemRedColor :
                     p.state==2 ? NSColor.systemGreenColor : NSColor.secondaryLabelColor;
    if (![routes.string isEqual:p.routes]) {
        routes.string=p.routes;
        [routes scrollToBeginningOfDocument:nil];
    }
    routeCount.stringValue=p.routeCount ? [NSString stringWithFormat:@"%d 条",p.routeCount] : @"";
}


- (void)mask:(BOOL)secure value:(NSString *)value {
    visible.hidden=secure;
    password.hidden=!secure;
    visible.stringValue=secure ? @"" : value;
    password.stringValue=secure ? value : @"";
    reveal.title=secure ? @"显示" : @"隐藏";
}

- (void)togglePassword:(id)sender {
    if ([self profile].state) return;
    [window makeFirstResponder:nil];
    [self mask:password.hidden value:(password.hidden ? visible : password).stringValue];
    [window makeFirstResponder:password.hidden ? visible : password];
}

- (void)controlTextDidChange:(NSNotification *)note {
    if (loading) return;
    if (autoFilled && note.object!=visible && note.object!=password)
        [self mask:YES value:@""];
    autoFilled=NO;
}

- (void)loadFields {
    UCProfile *p=[self profile];
    loading=YES;
    host.stringValue=p.host;
    port.stringValue=ucPortText(p.port);
    account.stringValue=p.account;
    NSString *saved=cfg.passwords && !p.state ? [p readPassword] : @"";
    [self mask:YES value:saved];
    autoFilled=saved.length>0;
    loading=NO;
    [self refresh];
}

- (BOOL)capture {
    UCProfile *p=[self profile];
    if (p.state) return YES;
    [window makeFirstResponder:nil];
    NSString *h=trim(host.stringValue), *user=trim(account.stringValue);
    int n=ucPort(port.stringValue);
    if (!ucValidLine(h,255) || !ucValidLine(user,255) || (port.stringValue.length && !n)) {
        notify(@"请检查连接信息",@"服务器和账号各限 255 个字符，端口范围为 1–65535。");
        return NO;
    }
    if (![h isEqual:p.host] || ![user isEqual:p.account] || n!=p.port) {
        if (p.host.length && p.port && p.account.length && ![p forgetPassword]) {
            notify(@"无法移除旧密码",@"请解锁钥匙串后重试。");
            return NO;
        }
        if (autoFilled) [self mask:YES value:@""];
        autoFilled=NO;
        p.host=h;
        p.account=user;
        p.port=n;
    }
    return YES;
}

- (void)select:(NSUInteger)index {
    if (index>=cfg.profiles.count || index==cfg.selected || closing) return;
    if (![self capture]) { [self updateMenus]; return; }
    cfg.selected=index;
    [self loadFields];
    [self save];
}
- (void)chooseTab:(id)sender { [self select:offset+(NSUInteger)tabs.selectedSegment]; }
- (void)selectItem:(NSMenuItem *)item { [self select:[cfg.profiles indexOfObject:[self bySlot:(int)item.tag]]]; }
- (void)next:(id)sender { [self select:(cfg.selected+1)%cfg.profiles.count]; }
- (void)previous:(id)sender { [self select:(cfg.selected+cfg.profiles.count-1)%cfg.profiles.count]; }

- (void)changeProfile:(BOOL)creating {
    if (closing || NSApp.modalWindow || ![self capture]) return;
    UCProfile *p=[self profile];
    if (creating && cfg.profiles.count>=VPN_MAX_SESSIONS) {
        notify(@"连接数量已达上限",@"最多可保存 32 个连接。");
        return;
    }
    if (!creating && p.state) return;
    NSAlert *a=alert(creating ? @"添加连接" : @"编辑连接",@"");
    [a addButtonWithTitle:creating ? @"添加" : @"保存"];
    [a addButtonWithTitle:@"取消"];
    NSView *v=[[UCContentView alloc] initWithFrame:NSMakeRect(0,0,314,76)];
    label(v,@"连接名称",0,9,84);
    NSTextField *name=input(v,@"",86,4,225);
    label(v,@"VPN 类型",0,48,84);
    NSPopUpButton *type=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(83,42,231,28) pullsDown:NO];
    [type addItemsWithTitles:@[@"EasyConnect",@"UniVPN"]];
    [v addSubview:type];
    a.accessoryView=v;
    a.window.initialFirstResponder=name;
    if (!creating) {
        name.stringValue=p.name;
        [type selectItemAtIndex:p.uni ? 1 : 0];
    }
    for (;;) {
        if ([a runModal]!=NSAlertFirstButtonReturn) return;
        NSString *title=trim(name.stringValue);
        BOOL ok=title.length && ucValidLine(title,32);
        for (UCProfile *other in cfg.profiles)
            if ((creating || other!=p) && [other.name isEqual:title]) ok=NO;
        if (!ok) {
            a.informativeText=@"请输入不重复的连接名称，最多 32 个字符。";
            continue;
        }
        BOOL uni=type.indexOfSelectedItem==1;
        if (creating) {
            int slot=0;
            while ([self bySlot:slot]) ++slot;
            [cfg.profiles addObject:[[UCProfile alloc] initWithSlot:slot name:title uni:uni]];
            cfg.selected=cfg.profiles.count-1;
        } else {
            if (p.uni!=uni && ![p forgetPassword]) {
                notify(@"无法移除旧密码",@"请解锁钥匙串后重试。");
                return;
            }
            p.uni=uni;
            p.name=title;
            p.problem=@"";
        }
        [self save];
        [self loadFields];
        return;
    }
}
- (void)addProfile:(id)sender { [self changeProfile:YES]; }
- (void)editProfile:(id)sender { [self changeProfile:NO]; }
- (void)deleteProfile:(id)sender {
    UCProfile *p=[self profile];
    if (p.state || cfg.profiles.count<=1) return;
    if (!confirm([NSString stringWithFormat:@"删除“%@”？",p.name],@"同时删除此连接在钥匙串中保存的密码。",@"删除")) return;
    if (![p forgetPassword]) { notify(@"无法删除密码",@"请解锁钥匙串后重试。"); return; }
    [cfg.profiles removeObjectAtIndex:cfg.selected];
    if (cfg.selected>=cfg.profiles.count) cfg.selected=cfg.profiles.count-1;
    [self save];
    [self loadFields];
}

- (void)stop:(UCProfile *)p {
    if (!p.state || p.stopping) return;
    p.stopping=YES;
    p.routes=@"";
    p.routeCount=0;
    vpn_disconnect(p.slot);
    [self refresh];
}
- (void)stopItem:(NSMenuItem *)item { [self stop:[self bySlot:(int)item.tag]]; }

- (void)begin:(UCProfile *)p secret:(NSString *)secret authorizationFailed:(BOOL *)denied {
    if (p.state || closing) return;
    if (!p.host.length || !p.port || !p.account.length || !secret.length) {
        p.problem=@"请填写服务器地址、端口、账号和密码。";
    } else if (proxyOn(p) && !p.proxy) {
        p.problem=@"请在设置中填写 SOCKS5 监听端口。";
    } else if (![secret canBeConvertedToEncoding:NSUTF8StringEncoding] ||
               [secret lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>4096 || [secret containsString:@"\0"]) {
        p.problem=@"密码格式无效或长度超过上限。";
    } else if (p.tun && !uc_prepare_tunnel()) {
        if (denied) *denied=YES;
        p.problem=@"未能启动系统隧道。请检查管理员授权后重试。";
    } else {
        p.state=1;
        p.status=@"正在连接…";
        p.problem=@"";
        p.routes=@"";
        p.routeCount=0;
        if (cfg.passwords && cfg.path)
            p.pending=[[secret dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
        if (p==[self profile]) {
            [self mask:YES value:@""];
            autoFilled=NO;
        }
        auto connect=p.uni ? vpn_connect_uni : vpn_connect;
        // The shared C entry points copy all strings before they return.
        connect(p.slot,const_cast<char *>(p.host.UTF8String),p.port,
                const_cast<char *>(p.account.UTF8String),const_cast<char *>(secret.UTF8String),
                p.tun,proxyOn(p) ? p.proxy : 0,cfg.debug);
    }
    [self refresh];
}

- (void)toggle:(id)sender {
    UCProfile *p=[self profile];
    if (p.state) { [self stop:p]; return; }
    if (![self capture]) return;
    [self save];
    [self begin:p secret:(password.hidden ? visible : password).stringValue authorizationFailed:nullptr];
}

- (void)autoConnect {
    if (!cfg.autoConnect) return;
    BOOL denied=NO;
    for (UCProfile *p in cfg.profiles) {
        @autoreleasepool {
            NSString *secret=cfg.passwords ? [p readPassword] : @"";
            if (!secret.length || !p.host.length || !p.port || !p.account.length || (proxyOn(p) && !p.proxy))
                p.problem=@"已跳过自动连接。请补全资料并成功连接一次。";
            else if (p.tun && denied) p.problem=@"已跳过自动连接。请完成管理员授权后手动连接。";
            else [self begin:p secret:secret authorizationFailed:&denied];
        }
    }
    [self refresh];
}

- (void)didChange:(int)slot state:(int)state text:(NSString *)detail {
    UCProfile *p=[self bySlot:slot];
    if (closing || !p) return;
    p.state=state;
    p.status=state==2 ? [@"已连接 · " stringByAppendingString:detail] : detail;
    if (!state || state==3) {
        p.routes=@"";
        p.routeCount=0;
    }
    if (state==2 && !p.stopping && p.pending) {
        if (cfg.passwords && ![p commitPassword])
            p.problem=@"已连接，但无法将密码保存到钥匙串。";
        [p discardPending];
    }
    if (!state) {
        vpn_shutdown(slot);
        BOOL anotherTunnel=NO;
        for (UCProfile *other in cfg.profiles) if (other.tun && other.state) anotherTunnel=YES;
        if (p.tun && !anotherTunnel) uc_remove_tunnel();
        p.stopping=NO;
        [p discardPending];
        if (p==[self profile]) { [self loadFields]; return; }
    }
    [self refresh];
}

- (void)didReceive:(int)slot routes:(NSString *)list count:(int)count {
    UCProfile *p=[self bySlot:slot];
    if (!p.state || p.stopping || closing) return;
    p.routeCount=count;
    p.routes=list;
    if (p==[self profile]) [self refresh];
}

- (void)didFail:(int)slot text:(NSString *)info {
    UCProfile *p=[self bySlot:slot];
    if (!p || p.stopping || closing) return;
    p.problem=info;
    [self refresh];
}

- (BOOL)approve:(UCProfile *)p certificate:(NSData *)data {
    const VpnCertificate *c=static_cast<const VpnCertificate *>(data.bytes);
    if (c->uni!=p.uni || c->port!=p.port || !c->host[0]) return NO;
    NSString *gateway=text(c->host);
    NSString *key=ucDigest([NSString stringWithFormat:@"%d/%d/%d/%@",
                            c->uni,c->channel,c->port,gateway.lowercaseString]);
    NSString *old=cfg.pins[key], *pin=ucHex(c->sha256);
    if ([pin isEqual:old] || (!old && c->verified)) return YES;
    NSString *purpose=c->channel==VPN_CERT_TUNNEL ? @"隧道" : c->channel==VPN_CERT_AGENT ? @"代理认证" : @"登录";
    NSString *title=[NSString stringWithFormat:@"%@ · %@",p.name,old ? @"网关证书已变更" : @"无法验证网关证书"];
    NSMutableString *message=[NSMutableString stringWithFormat:@"%@ · %@\n%@  端口 %d\n",
                               ucProtocol(p.uni),purpose,gateway,c->port];
    if (old) [message appendFormat:@"\n原 SHA-256 指纹\n%@\n%@",[old substringToIndex:32],[old substringFromIndex:32]];
    [message appendFormat:@"\n\n当前 SHA-256 指纹\n%@\n%@\n\n请先向管理员核对指纹。",
        [pin substringToIndex:32],[pin substringFromIndex:32]];
    [self show:nil];
    BOOL persist=cfg.path && (old || cfg.pins.count<512);
    if (!confirm(title,message,persist ? @"信任并记住" : @"仅本次信任")) return NO;
    if (closing || !p.state || p.stopping) return NO;
    if (persist) {
        cfg.pins[key]=pin;
        if (![cfg save]) {
            if (old) cfg.pins[key]=old;
            else [cfg.pins removeObjectForKey:key];
            notify(@"未能保存指纹",@"仅在本次连接中信任这张证书。");
        }
    }
    return YES;
}

- (void)challenge:(int)slot kind:(int)kind certificate:(NSData *)data {
    UCProfile *p=[self bySlot:slot];
    if (!p.state || closing || p.stopping) return;
    // Serialize prompts for concurrent logins. Check pins again after an earlier
    // sheet closes so two profiles sharing a gateway need only one decision.
    __weak UCApp *weakApp=self;
    [questions addObject:[^{
        UCApp *owner=weakApp;
        if (!owner || owner->closing || !p.state || p.stopping) return;
        NSString *answer=nil;
        if (data) {
            if ([owner approve:p certificate:data]) answer=@"yes";
        } else {
            [owner show:nil];
            NSString *type=kind==1 ? @"短信验证码" : @"动态口令";
            NSAlert *a=alert([NSString stringWithFormat:@"%@ · %@",p.name,type],p.host);
            [a addButtonWithTitle:@"验证"];
            [a addButtonWithTitle:@"取消"];
            NSSecureTextField *code=[[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,260,26)];
            code.placeholderString=type;
            a.accessoryView=code;
            a.window.initialFirstResponder=code;
            if ([a runModal]==NSAlertFirstButtonReturn) answer=trim(code.stringValue);
            code.stringValue=@"";
        }
        if (!owner->closing && p.state && !p.stopping)
            vpn_code(p.slot,answer.length ? const_cast<char *>(answer.UTF8String) : nullptr);
    } copy]];
    if (modal) return;
    modal=YES;
    while (questions.count) {
        void (^block)(void)=questions.firstObject;
        [questions removeObjectAtIndex:0];
        block();
    }
    modal=NO;
}


- (void)adjustOptions:(id)sender {
    BOOL editable=![self profile].state;
    compatOption.enabled=editable && !modeOption.indexOfSelectedItem;
    proxyOption.enabled=editable && (modeOption.indexOfSelectedItem || compatOption.state);
    passwordOption.enabled=rememberOption.state;
    if (!passwordOption.enabled) passwordOption.state=NSControlStateValueOff;
}

- (void)openLog:(id)sender {
    NSString *path=[supportPath stringByAppendingPathComponent:@"debug.log"];
    if (![NSFileManager.defaultManager fileExistsAtPath:path]) {
        notify(@"还没有调试日志",@"请在设置中启用调试日志，保存后重新连接。");
        return;
    }
    [NSWorkspace.sharedWorkspace openURL:[NSURL fileURLWithPath:path]];
}

- (BOOL)loginItem:(BOOL)enable {
    SMAppService *service=SMAppService.mainAppService;
    BOOL registered=service.status==SMAppServiceStatusEnabled || service.status==SMAppServiceStatusRequiresApproval;
    NSError *error=nil;
    if (enable!=registered) {
        BOOL ok=enable ? [service registerAndReturnError:&error] : [service unregisterAndReturnError:&error];
        if (!ok) {
            notify(@"无法修改开机启动设置",error.localizedDescription ?: @"请将应用移至“应用程序”并检查系统设置。");
            return NO;
        }
    }
    if (enable && service.status==SMAppServiceStatusRequiresApproval) {
        notify(@"请允许登录时启动",@"请在系统设置的“登录项”中允许 UniConnect 运行。");
        [SMAppService openSystemSettingsLoginItems];
    }
    return YES;
}

- (void)settings:(id)sender {
    if (closing || NSApp.modalWindow) return;
    [self show:nil];
    if (![self capture]) return;
    UCProfile *p=[self profile];
    NSAlert *a=alert(@"设置",p.state ? @"当前连接已启动。断开后可修改连接方式。" : p.name);
    [a addButtonWithTitle:@"保存"];
    [a addButtonWithTitle:@"取消"];
    [a addButtonWithTitle:@"打开日志"];
    NSView *v=[[UCContentView alloc] initWithFrame:NSMakeRect(0,0,354,354)];
    label(v,@"连接方式",2,10,108);
    modeOption=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(125,4,228,28) pullsDown:NO];
    [modeOption addItemsWithTitles:@[@"TUN 虚拟网卡（需管理员授权）",@"SOCKS5 本地代理"]];
    [modeOption selectItemAtIndex:p.tun ? 0 : 1];
    modeOption.enabled=!p.state;
    modeOption.target=self;
    modeOption.action=@selector(adjustOptions:);
    [v addSubview:modeOption];
    compatOption=option(v,@"同时启用 SOCKS5",40,p.compatible);
    compatOption.target=self;
    compatOption.action=@selector(adjustOptions:);
    label(v,@"SOCKS5 端口",2,79,124);
    proxyOption=input(v,@"",128,73,222);
    proxyOption.stringValue=ucPortText(p.proxy);
    separator(v,115,2,348);
    SMAppServiceStatus startup=SMAppService.mainAppService.status;
    NSButton *login=option(v,@"开机自动启动（登录时）",128,
                             startup==SMAppServiceStatusEnabled || startup==SMAppServiceStatusRequiresApproval);
    NSButton *automatic=option(v,@"打开软件时自动连接所有已保存的连接",158,cfg.autoConnect);
    NSButton *minimize=option(v,@"最小化时隐藏到菜单栏",188,cfg.minimize);
    NSButton *hide=option(v,@"关闭窗口时隐藏到菜单栏，保留连接",218,cfg.closeToTray);
    rememberOption=option(v,@"记住服务器地址和账号",248,cfg.remember);
    rememberOption.target=self;
    rememberOption.action=@selector(adjustOptions:);
    passwordOption=option(v,@"记住密码（钥匙串）",278,cfg.passwords);
    NSButton *debug=option(v,@"调试日志（下次连接生效）",308,cfg.debug);
    [self adjustOptions:nil];
    a.accessoryView=v;
    for (;;) {
        NSModalResponse response=[a runModal];
        if (response==NSAlertThirdButtonReturn) { [self openLog:nil]; continue; }
        if (response!=NSAlertFirstButtonReturn) break;
        int n=ucPort(proxyOption.stringValue);
        if (!n && (proxyOption.enabled || proxyOption.stringValue.length)) {
            a.informativeText=@"请填写有效的 SOCKS5 端口（1–65535）。";
            continue;
        }
        if (!p.state && modeOption.enabled) {
            p.tun=!modeOption.indexOfSelectedItem;
            p.compatible=compatOption.state;
            p.proxy=n;
        }
        cfg.remember=rememberOption.state;
        cfg.passwords=cfg.remember && passwordOption.state;
        cfg.debug=debug.state;
        cfg.autoConnect=automatic.state;
        cfg.closeToTray=hide.state;
        cfg.minimize=minimize.state;
        if (!cfg.passwords) {
            BOOL failed=NO;
            for (UCProfile *other in cfg.profiles)
                if (![other forgetPassword]) failed=YES;
            if (failed) notify(@"部分已存密码未能删除",@"请在钥匙串访问中检查 UniConnect 的密码项。");
            if (autoFilled) [self mask:YES value:@""];
            autoFilled=NO;
        }
        [self save];
        [self loginItem:login.state!=0];
        [self refresh];
        break;
    }
    modeOption=nil;
    compatOption=nil;
    rememberOption=nil;
    passwordOption=nil;
    proxyOption=nil;
}

- (void)cleanup:(id)sender {
    if (closing || NSApp.modalWindow) return;
    for (UCProfile *p in cfg.profiles)
        if (p.state) { notify(@"仍有活动连接",@"请先断开所有 VPN 连接。"); return; }
    if (!confirm(@"清理 UniConnect 数据与后台服务？",
        @"将移除所有连接资料、钥匙串密码、证书记录、日志、登录项和隧道服务。清理完成后应用将退出。",@"清理并退出")) return;
    if (![self loginItem:NO]) return;
    uc_remove_tunnel();
    NSDictionary *query=@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrService:UCService};
    OSStatus result=SecItemDelete((__bridge CFDictionaryRef)query);
    if (result!=errSecSuccess && result!=errSecItemNotFound) {
        notify(@"无法删除钥匙串密码",@"请解锁钥匙串后重试。");
        return;
    }
    cfg.path=nil;
    BOOL failed=NO;
    for (NSString *name in @[@"config.ini",@"debug.log",@"debug.log.old"]) {
        NSString *path=[supportPath stringByAppendingPathComponent:name];
        if (unlink(path.fileSystemRepresentation) && errno!=ENOENT) failed=YES;
    }
    if (failed) notify(@"部分文件未能删除",supportPath);
    else notify(@"清理已完成",@"如需卸载，请在退出后将 UniConnect 从“应用程序”移至废纸篓。");
    [NSApp terminate:nil];
}

- (void)show:(id)sender {
    if (closing) return;
    if (window.miniaturized) [window deminiaturize:nil];
    [NSApp activateIgnoringOtherApps:YES];
    [window makeKeyAndOrderFront:nil];
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)visibleWindows {
    [self show:nil];
    return YES;
}

- (void)windowDidMiniaturize:(NSNotification *)notification {
    if (cfg.minimize) {
        [window deminiaturize:nil];
        [window orderOut:nil];
    }
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    if (cfg.closeToTray) [window orderOut:nil];
    else [NSApp terminate:nil];
    return NO;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    questions=[NSMutableArray array];
    cfg=[[UCConfig alloc] init];
    cfg.path=[supportPath stringByAppendingPathComponent:@"config.ini"];
    BOOL readable=[cfg load];
    if (!readable) cfg=[[UCConfig alloc] init];
    [self buildWindow];
    [self buildMenus];
    [NSDistributedNotificationCenter.defaultCenter addObserver:self selector:@selector(show:) name:UCReopen object:nil];
    [self loadFields];
    [self show:nil];
    if (!readable) notify(@"无法读取配置",@"原 config.ini 保持不变。本次使用默认设置，修改不会写入磁盘。");
    [self autoConnect];
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    if (closing) return NSTerminateLater;
    closing=YES;
    [questions removeAllObjects];
    [window orderOut:nil];
    [NSStatusBar.systemStatusBar removeStatusItem:tray];
    // Cancel all workers before joining any one of them. Logout and route
    // cleanup may need network I/O, so don't block AppKit's main run loop.
    for (int i=0;i<VPN_MAX_SESSIONS;++i) vpn_disconnect(i);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        for (int i=0;i<VPN_MAX_SESSIONS;++i) vpn_shutdown(i);
        uc_remove_tunnel();
        dispatch_async(dispatch_get_main_queue(),^{ [NSApp replyToApplicationShouldTerminate:YES]; });
    });
    return NSTerminateLater;
}
@end

// The C++ workers own all callback buffers. Copy before returning and never
// synchronously dispatch to the UI while a worker may be joined by AppKit.
extern "C" void ui_status(int slot,int state,const char *value) {
    @autoreleasepool {
        NSString *copy=text(value);
        dispatch_async(dispatch_get_main_queue(),^{ [app didChange:slot state:state text:copy]; });
    }
}
extern "C" void ui_routes(int slot,int count,const char *value) {
    @autoreleasepool {
        NSString *copy=text(value);
        dispatch_async(dispatch_get_main_queue(),^{ [app didReceive:slot routes:copy count:count]; });
    }
}
extern "C" void ui_error(int slot,const char *value) {
    @autoreleasepool {
        NSString *copy=text(value);
        dispatch_async(dispatch_get_main_queue(),^{ [app didFail:slot text:copy]; });
    }
}
extern "C" void ui_prompt(int slot,int kind) {
    dispatch_async(dispatch_get_main_queue(),^{ [app challenge:slot kind:kind certificate:nil]; });
}
extern "C" void ui_confirm(int slot,const VpnCertificate *certificate) {
    @autoreleasepool {
        NSData *copy=[NSData dataWithBytes:certificate length:sizeof(*certificate)];
        dispatch_async(dispatch_get_main_queue(),^{ [app challenge:slot kind:0 certificate:copy]; });
    }
}

extern "C" void ui_run(void) {
    app=[[UCApp alloc] init];
    NSApp.delegate=app;
    [NSApp run];
}

int main() {
    @autoreleasepool {
        umask(0077);
        // kqueue notifications, pipe events and the SOCKS sockets are shared
        // by up to 32 sessions. Raise only this process's soft descriptor limit.
        struct rlimit limit{};
        if (getrlimit(RLIMIT_NOFILE,&limit)==0) {
            rlim_t target=limit.rlim_max<4096 ? limit.rlim_max : 4096;
            if (limit.rlim_cur<target) {
                limit.rlim_cur=target;
                (void)setrlimit(RLIMIT_NOFILE,&limit);
            }
        }
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        NSString *base=NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory,NSUserDomainMask,YES).firstObject;
        supportPath=[base stringByAppendingPathComponent:@"UniConnect"];
        struct stat st{};
        if (!base || ![NSFileManager.defaultManager createDirectoryAtPath:supportPath withIntermediateDirectories:YES
                          attributes:@{NSFilePosixPermissions:@0700} error:nullptr] ||
            lstat(supportPath.fileSystemRepresentation,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=getuid() ||
            chmod(supportPath.fileSystemRepresentation,0700)) {
            notify(@"无法创建本地配置目录",@"请检查应用支持目录的访问权限。");
            return 1;
        }
        // A directory lock is inherited by neither the login item nor the
        // privileged helper. It also works for launches outside LaunchServices.
        int fd=open(supportPath.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0 || flock(fd,LOCK_EX|LOCK_NB)) {
            if (fd>=0 && errno==EWOULDBLOCK) {
                [NSDistributedNotificationCenter.defaultCenter postNotificationName:UCReopen
                    object:nil userInfo:nil deliverImmediately:YES];
                close(fd);
                return 0;
            }
            if (fd>=0) close(fd);
            notify(@"无法锁定配置目录",supportPath);
            return 1;
        }
        ui_run();
        close(fd);
        rmdir(supportPath.fileSystemRepresentation); // only succeeds after explicit cleanup of an empty directory
    }
    return 0;
}
