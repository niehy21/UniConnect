#pragma once
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#include "../ui.h"

// Each profile owns a stable runtime slot. Its name and its position in the
// settings file can change while other connections are active.
static NSString *const UCService = @"org.uniconnect.client";

static NSString *ucHex(const unsigned char *bytes) {
    char buf[65]{};
    const char *hex = "0123456789ABCDEF";
    for (int i=0; i<32; ++i) {
        buf[2*i]=hex[bytes[i] >> 4];
        buf[2*i+1]=hex[bytes[i] & 15];
    }
    return [NSString stringWithUTF8String:buf];
}

static NSString *ucDigest(NSString *value) {
    NSData *bytes=[value dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char result[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes.bytes,(CC_LONG)bytes.length,result);
    return ucHex(result);
}

static BOOL ucValidLine(NSString *value, NSUInteger limit) {
    return value.length<=limit && [value rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}

static int ucPort(NSString *s) {
    if (!s.length || s.length>5) return 0;
    int n=0;
    for (NSUInteger i=0; i<s.length; ++i) {
        int ch=[s characterAtIndex:i];
        if (ch<'0' || ch>'9') return 0;
        n=n*10+ch-'0';
    }
    return n<=65535 ? n : 0;
}

static NSString *ucPortText(int n) {
    return n ? [NSString stringWithFormat:@"%d",n] : @"";
}

static NSString *ucProtocol(BOOL uni) { return uni ? @"UniVPN" : @"EasyConnect"; }

@interface UCProfile : NSObject
@property(copy) NSString *name, *host, *account, *keyID;
@property int slot, port, proxy;
@property BOOL uni, tun, compatible;
@property int state, routeCount;
@property BOOL stopping;
@property(copy) NSString *status, *routes, *problem;
@property(strong) NSMutableData *pending;
- (instancetype)initWithSlot:(int)slot name:(NSString *)name uni:(BOOL)uni;
- (void)discardPending;
- (NSString *)readPassword;
- (BOOL)forgetPassword;
- (BOOL)commitPassword;
@end

@implementation UCProfile
- (instancetype)initWithSlot:(int)slot name:(NSString *)name uni:(BOOL)uni {
    if ((self=[super init])) {
        _name=[name copy];
        _slot=slot;
        _uni=uni;
        _tun=YES;
        _host=_account=_status=_routes=_problem=@"";
        _keyID=NSUUID.UUID.UUIDString;
    }
    return self;
}

- (void)discardPending {
    if (_pending) [_pending resetBytesInRange:NSMakeRange(0,_pending.length)];
    _pending=nil;
}

- (void)dealloc { [self discardPending]; }

// An account, port, VPN type or host change must never autofill the previous
// password. The random per-profile ID also isolates identical login identities.
- (NSMutableDictionary *)keyQuery {
    NSString *identity=[NSString stringWithFormat:@"%@\n%@\n%@\n%d\n%@",
                        _keyID,ucProtocol(_uni),_host.lowercaseString,_port,_account];
    return [@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
              (__bridge id)kSecAttrService:UCService,
              (__bridge id)kSecAttrAccount:ucDigest(identity)} mutableCopy];
}

- (NSString *)readPassword {
    if (!_host.length || !_account.length || !_port) return @"";
    NSMutableDictionary *q=[self keyQuery];
    q[(__bridge id)kSecReturnData]=@YES;
    CFTypeRef item=nullptr;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q,&item)!=errSecSuccess) return @"";
    NSData *data=CFBridgingRelease(item);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
}

- (BOOL)forgetPassword {
    [self discardPending];
    OSStatus rc=SecItemDelete((__bridge CFDictionaryRef)[self keyQuery]);
    return rc==errSecSuccess || rc==errSecItemNotFound;
}

- (BOOL)commitPassword {
    if (!_pending.length) return YES;
    NSMutableDictionary *q=[self keyQuery];
    NSDictionary *values=@{(__bridge id)kSecValueData:_pending};
    OSStatus rc=SecItemUpdate((__bridge CFDictionaryRef)q,(__bridge CFDictionaryRef)values);
    if (rc==errSecItemNotFound) {
        [q addEntriesFromDictionary:values];
        q[(__bridge id)kSecAttrLabel]=@"UniConnect";
        rc=SecItemAdd((__bridge CFDictionaryRef)q,nullptr);
    }
    [self discardPending];
    return rc==errSecSuccess;
}
@end

@interface UCConfig : NSObject
@property(strong) NSMutableArray<UCProfile *> *profiles;
@property(strong) NSMutableDictionary<NSString *,NSString *> *pins;
@property BOOL remember, passwords, autoConnect, minimize, closeToTray, debug;
@property NSUInteger selected;
@property(copy) NSString *path;
- (BOOL)load;
- (BOOL)save;
@end

@implementation UCConfig
- (instancetype)init {
    if ((self=[super init])) {
        _profiles=[NSMutableArray array];
        _pins=[NSMutableDictionary dictionary];
        _remember=_passwords=_closeToTray=YES;
        [_profiles addObject:[[UCProfile alloc] initWithSlot:0 name:@"EasyConnect" uni:NO]];
        [_profiles addObject:[[UCProfile alloc] initWithSlot:1 name:@"UniVPN" uni:YES]];
    }
    return self;
}

// Match the Windows INI field names. PasswordDPAPI is deliberately ignored.
// A failed parse leaves the original file intact; the caller uses a read-only
// default configuration instead of silently replacing a damaged file.
- (BOOL)load {
    if (![NSFileManager.defaultManager fileExistsAtPath:_path]) return [self save];
    NSDictionary *attrs=[NSFileManager.defaultManager attributesOfItemAtPath:_path error:nullptr];
    if (![attrs[NSFileType] isEqual:NSFileTypeRegular] || [attrs fileSize]>1024*1024) return NO;
    NSString *raw=[NSString stringWithContentsOfFile:_path encoding:NSUTF8StringEncoding error:nullptr];
    if (!raw.length || [raw containsString:@"\0"]) return NO;
    NSMutableDictionary<NSString *,NSMutableDictionary *> *sections=[NSMutableDictionary dictionary];
    NSMutableDictionary *section=nil;
    NSUInteger count=0;
    for (NSString *line in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        if (!line.length || [line hasPrefix:@";"] || [line hasPrefix:@"#"]) continue;
        if ([line hasPrefix:@"["] && [line hasSuffix:@"]"]) {
            NSString *key=[line substringWithRange:NSMakeRange(1,line.length-2)];
            if (sections[key]) return NO;
            sections[key]=section=[NSMutableDictionary dictionary];
            if ([key hasPrefix:@"VPN."]) ++count;
        } else {
            NSRange equal=[line rangeOfString:@"="];
            if (!section || equal.location==NSNotFound) return NO;
            NSString *key=[line substringToIndex:equal.location];
            if (section[key]) return NO;
            section[key]=[line substringFromIndex:equal.location+1];
        }
    }
    if (!count || count>VPN_MAX_SESSIONS) return NO;
    _remember=![sections[@"Login"][@"RememberAccount"] isEqual:@"0"];
    _passwords=_remember && ![sections[@"Login"][@"RememberPassword"] isEqual:@"0"];
    _closeToTray=![sections[@"Window"][@"CloseToTray"] isEqual:@"0"];
    _minimize=[sections[@"Window"][@"MinimizeToTray"] isEqual:@"1"];
    _debug=[sections[@"Diagnostics"][@"Debug"] isEqual:@"1"];
    _autoConnect=[sections[@"Settings"][@"AutoConnect"] isEqual:@"1"];
    int selected=ucPort(sections[@"Connection"][@"Selected"]);
    _selected=selected>0 && (NSUInteger)selected<=count ? selected-1 : 0;
    [_profiles removeAllObjects];
    NSMutableSet *used=[NSMutableSet set];
    for (NSUInteger i=0; i<count; ++i) {
        NSDictionary *d=sections[[NSString stringWithFormat:@"VPN.%lu",(unsigned long)i+1]];
        NSString *name=d[@"Name"], *type=d[@"Type"], *mode=d[@"Mode"];
        if (!name.length || !ucValidLine(name,32) ||
            !([type isEqual:@"EasyConnect"] || [type isEqual:@"UniVPN"]) ||
            !([mode isEqual:@"TUN"] || [mode isEqual:@"SOCKS5"])) return NO;
        UCProfile *p=[[UCProfile alloc] initWithSlot:(int)i name:name uni:[type isEqual:@"UniVPN"]];
        if (d[@"KeychainID"]) {
            NSUUID *uuid=[[NSUUID alloc] initWithUUIDString:d[@"KeychainID"]];
            if (!uuid || [used containsObject:uuid]) return NO;
            [used addObject:uuid];
            p.keyID=uuid.UUIDString;
        }
        p.tun=[mode isEqual:@"TUN"];
        p.compatible=[d[@"EnableSOCKS5"] isEqual:@"1"];
        p.proxy=ucPort(d[@"SOCKS5Port"]);
        if (_remember) {
            p.host=d[@"Server"] ?: @"";
            p.port=ucPort(d[@"Port"]);
            p.account=d[@"Username"] ?: @"";
            if (!ucValidLine(p.host,255) || !ucValidLine(p.account,255)) return NO;
        }
        [_profiles addObject:p];
    }
    NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789ABCDEF"] invertedSet];
    NSDictionary *saved=sections[@"TrustedGateways"];
    if (saved.count>512) return NO;
    for (NSString *key in saved) {
        NSString *k=key.uppercaseString, *v=[saved[key] uppercaseString];
        if (k.length!=64 || v.length!=64 || _pins[k] ||
            [k rangeOfCharacterFromSet:bad].location!=NSNotFound ||
            [v rangeOfCharacterFromSet:bad].location!=NSNotFound) return NO;
        _pins[k]=v;
    }
    return YES;
}

- (BOOL)save {
    if (!_path || !_profiles.count || _selected>=_profiles.count) return NO;
    NSMutableString *s=[NSMutableString stringWithFormat:
        @"[Connection]\nSelected=%lu\n\n[Settings]\nAutoConnect=%d\n\n"
         "[Window]\nMinimizeToTray=%d\nCloseToTray=%d\n\n"
         "[Login]\nRememberAccount=%d\nRememberPassword=%d\n",
        (unsigned long)_selected+1,_autoConnect,_minimize,_closeToTray,_remember,_remember && _passwords];
    int index=0;
    for (UCProfile *p in _profiles) {
        if (!p.name.length || !ucValidLine(p.name,32) || !ucValidLine(p.host,255) ||
            !ucValidLine(p.account,255)) return NO;
        [s appendFormat:@"\n[VPN.%d]\nName=%@\nType=%@\nMode=%@\nEnableSOCKS5=%d\nSOCKS5Port=%@\nKeychainID=%@\n",
            ++index,p.name,ucProtocol(p.uni),p.tun ? @"TUN" : @"SOCKS5",p.compatible,ucPortText(p.proxy),p.keyID];
        if (_remember) [s appendFormat:@"Server=%@\nPort=%@\nUsername=%@\n",
                          p.host,ucPortText(p.port),p.account];
    }
    if (_pins.count) {
        [s appendString:@"\n[TrustedGateways]\n"];
        for (NSString *k in [_pins.allKeys sortedArrayUsingSelector:@selector(compare:)])
            [s appendFormat:@"%@=%@\n",k,_pins[k]];
    }
    [s appendFormat:@"\n[Diagnostics]\nDebug=%d\n",_debug];
    return [s writeToFile:_path atomically:YES encoding:NSUTF8StringEncoding error:nullptr];
}
@end
