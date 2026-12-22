// Standalone Foundation test. No login item, network, Keychain calls or GUI.
#include "ui_profiles.hpp"
#include <cassert>
#include <cstdio>

static UCConfig *model(NSString *path) {
    UCConfig *c=[[UCConfig alloc] init];
    c.path=path;
    return c;
}

static NSString *contents(NSString *path) {
    NSString *s=[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nullptr];
    assert(s);
    return s;
}

static void reject(NSString *path,NSString *s) {
    assert([s writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nullptr]);
    assert(![model(path) load]);
    assert([contents(path) isEqual:s]);
}

int main() {
    @autoreleasepool {
        NSString *dir=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        assert([NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:NO
            attributes:@{NSFilePosixPermissions:@0700} error:nullptr]);
        NSString *path=[dir stringByAppendingPathComponent:@"config.ini"];
        UCConfig *settings=model(path);
        assert([settings load] && settings.profiles.count==2);
        assert(!settings.profiles[0].uni && settings.profiles[1].uni);
        assert(!settings.profiles[0].port && !settings.profiles[1].port);
        assert(!settings.autoConnect && !settings.debug && settings.remember && settings.passwords);
        assert(settings.closeToTray && !settings.minimize);
        settings.autoConnect=YES;
        settings.selected=1;
        UCProfile *p=settings.profiles[1];
        p.name=@"公司与测试";
        p.host=@"example.invalid";
        p.account=@"甲=乙";
        p.port=10444;
        p.tun=NO;
        p.proxy=2099;
        p.pending=[[@"fixture-secret" dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
        p.routes=@"10.2.3.4/32";
        NSString *key=ucDigest(@"1/0/10444/example.invalid");
        settings.pins[key]=ucDigest(@"fixture");
        assert([settings save]);
        [p discardPending];
        NSString *saved=contents(path);
        assert(![saved containsString:@"fixture-secret"] && ![saved containsString:@"10.2.3.4/32"]);
        UCConfig *read=model(path);
        assert([read load] && read.selected==1 && read.autoConnect);
        UCProfile *q=read.profiles[1];
        assert([q.keyID isEqual:p.keyID] && [q.account isEqual:p.account] && [q.name isEqual:p.name]);
        assert(q.port==10444 && q.proxy==2099 && !q.tun && q.uni && !q.state);
        assert([read.pins[key] isEqual:settings.pins[key]]);
        read.remember=NO;
        assert([read save]);
        assert(![contents(path) containsString:p.host] && ![contents(path) containsString:p.account]);
        assert([model(path) load]);
        reject(path,[saved stringByReplacingOccurrencesOfString:key withString:@"BAD"]);
        reject(path,[saved stringByReplacingOccurrencesOfString:p.keyID withString:settings.profiles[0].keyID]);
        reject(path,[saved stringByAppendingString:@"\n[VPN.2]\n"]);
        NSMutableString *many=[NSMutableString string];
        for (int i=1; i<=VPN_MAX_SESSIONS+1; ++i)
            [many appendFormat:@"[VPN.%d]\nName=Test%d\nType=UniVPN\nMode=TUN\n",i,i];
        reject(path,many);
        assert(!ucPort(@"-2") && !ucPort(@"65536") && !ucPort(@"15a") && ucPort(@"65535")==65535);
        assert([NSFileManager.defaultManager removeItemAtPath:path error:nullptr]);
        assert([NSFileManager.defaultManager removeItemAtPath:dir error:nullptr]);
        puts("macOS INI, profile identity, privacy, pins and validation passed");
    }
    return 0;
}
