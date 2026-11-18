#include <sys/stat.h>

#import <AppKit/AppKit.h>
#import <ServiceManagement/ServiceManagement.h>
#import <UserNotifications/UserNotifications.h>

static NSString * const helperName = @"app.vpngateconnect.helper.v1";
static NSString * const loginName = @"app.vpngateconnect.login";
static const NSUInteger maxMessage = 256 * 1024;
typedef char *(*RequestHandler)(const char *);
typedef void (*FreeResponse)(char *);

static NSString *signingRequirement(const char *team, NSString *identifier) {
    return [NSString stringWithFormat:
        @"anchor apple generic and identifier \"%@\" and certificate leaf[subject.OU] = \"%s\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
        identifier, team];
}

@protocol VPNGateHelperProtocol
- (void)request:(NSString *)request reply:(void (^)(NSString *))reply;
@end

@interface VPNGateHelper : NSObject <NSXPCListenerDelegate, VPNGateHelperProtocol>
@property(nonatomic, copy) NSString *requirement;
@property RequestHandler handler;
@property FreeResponse freeResponse;
@end

@implementation VPNGateHelper
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    (void)listener;
    [connection setCodeSigningRequirement:self.requirement];
    connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(VPNGateHelperProtocol)];
    connection.exportedObject = self;
    [connection activate];
    return YES;
}

- (void)request:(NSString *)request reply:(void (^)(NSString *))reply {
    struct stat console;
    NSXPCConnection *peer = [NSXPCConnection currentConnection];
    if (stat("/dev/console", &console) != 0 || console.st_uid == 0 ||
        peer.effectiveUserIdentifier != console.st_uid ||
        [request lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= maxMessage) {
        reply(@"");
        return;
    }
    char *raw = self.handler(request.UTF8String);
    if (!raw) {
        reply(@"");
        return;
    }
    NSString *response = [NSString stringWithUTF8String:raw];
    self.freeResponse(raw);
    reply(response ?: @"");
}
@end

int vg_xpc_serve(const char *team, RequestHandler handler, FreeResponse freeResponse) {
    @autoreleasepool {
        __attribute__((objc_precise_lifetime)) VPNGateHelper *service = [VPNGateHelper new];
        service.requirement = signingRequirement(team, @"app.vpngateconnect");
        service.handler = handler;
        service.freeResponse = freeResponse;
        __attribute__((objc_precise_lifetime)) NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:helperName];
        listener.delegate = service;
        [listener activate];
        dispatch_main();
    }
}

char *vg_xpc_request(const char *team, const char *request) {
    @autoreleasepool {
        NSXPCConnection *connection = [[NSXPCConnection alloc]
            initWithMachServiceName:helperName options:NSXPCConnectionPrivileged];
        [connection setCodeSigningRequirement:signingRequirement(team, helperName)];
        connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(VPNGateHelperProtocol)];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block NSString *response = nil;
        [connection activate];
        id<VPNGateHelperProtocol> service = [connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
            (void)error;
            dispatch_semaphore_signal(done);
        }];
        [service request:[NSString stringWithUTF8String:request] reply:^(NSString *value) {
            response = value;
            dispatch_semaphore_signal(done);
        }];
        long timedOut = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC));
        [connection invalidate];
        if (timedOut != 0) return NULL;
        return response.length ? strdup(response.UTF8String) : NULL;
    }
}

int vg_helper_status(void) {
    @autoreleasepool {
        return (int)[SMAppService daemonServiceWithPlistName:@"app.vpngateconnect.helper.v1.plist"].status;
    }
}

int vg_register_helper(void) {
    @autoreleasepool {
        SMAppService *service = [SMAppService daemonServiceWithPlistName:@"app.vpngateconnect.helper.v1.plist"];
        if (service.status == SMAppServiceStatusEnabled) return 0;
        if (service.status == SMAppServiceStatusNotRegistered) {
            NSError *error = nil;
            [service registerAndReturnError:&error];
        }
        if (service.status == SMAppServiceStatusRequiresApproval) {
            [SMAppService openSystemSettingsLoginItems];
            return 1;
        }
        return service.status == SMAppServiceStatusEnabled ? 0 : -1;
    }
}

int vg_login_enabled(void) {
    @autoreleasepool {
        return [SMAppService loginItemServiceWithIdentifier:loginName].status == SMAppServiceStatusEnabled;
    }
}

int vg_set_login(int enabled) {
    @autoreleasepool {
        SMAppService *service = [SMAppService loginItemServiceWithIdentifier:loginName];
        NSError *error = nil;
        if (enabled && service.status == SMAppServiceStatusRequiresApproval) {
            [SMAppService openSystemSettingsLoginItems];
            return 1;
        }
        if (enabled && service.status == SMAppServiceStatusEnabled) return 0;
        if (!enabled && service.status == SMAppServiceStatusNotRegistered) return 0;
        BOOL success = enabled ? [service registerAndReturnError:&error] : [service unregisterAndReturnError:&error];
        if (enabled && service.status == SMAppServiceStatusRequiresApproval) {
            [SMAppService openSystemSettingsLoginItems];
            return 1;
        }
        return success ? 0 : -1;
    }
}

int vg_confirm(const char *title, const char *message, const char *primary) {
    @autoreleasepool {
        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert = [NSAlert new];
        alert.messageText = [NSString stringWithUTF8String:title];
        alert.informativeText = [NSString stringWithUTF8String:message];
        alert.alertStyle = NSAlertStyleInformational;
        [alert addButtonWithTitle:[NSString stringWithUTF8String:primary]];
        NSButton *cancel = [alert addButtonWithTitle:@"Cancel"];
        cancel.keyEquivalent = @"\033";
        return [alert runModal] == NSAlertFirstButtonReturn;
    }
}

@interface VPNGateNotificationDelegate : NSObject <UNUserNotificationCenterDelegate>
@end
@implementation VPNGateNotificationDelegate
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
    willPresentNotification:(UNNotification *)notification
       withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    (void)center;
    (void)notification;
    completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList);
}
@end

static UNUserNotificationCenter *notificationCenter(void) {
    if (![NSBundle mainBundle].bundleIdentifier) return nil;
    static VPNGateNotificationDelegate *delegate;
    static dispatch_once_t once;
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    dispatch_once(&once, ^{
        delegate = [VPNGateNotificationDelegate new];
        center.delegate = delegate;
    });
    return center;
}

void vg_request_notifications(void) {
    @autoreleasepool {
        [notificationCenter() requestAuthorizationWithOptions:UNAuthorizationOptionAlert
            completionHandler:^(BOOL granted, NSError *error) { (void)granted; (void)error; }];
    }
}

void vg_notify(const char *identifier, const char *title, const char *message) {
    @autoreleasepool {
        UNUserNotificationCenter *center = notificationCenter();
        NSString *key = [NSString stringWithUTF8String:identifier];
        UNMutableNotificationContent *content = [UNMutableNotificationContent new];
        content.title = [NSString stringWithUTF8String:title];
        content.body = [NSString stringWithUTF8String:message];
        [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
            if (settings.authorizationStatus != UNAuthorizationStatusAuthorized) return;
            UNNotificationRequest *notification = [UNNotificationRequest requestWithIdentifier:key content:content trigger:nil];
            [center addNotificationRequest:notification withCompletionHandler:nil];
        }];
    }
}

#import <SystemConfiguration/SystemConfiguration.h>

static SCDynamicStoreRef dnsStore;
static CFStringRef const dnsKey = CFSTR("State:/Network/Service/app.vpngateconnect/DNS");

int vg_set_dns(int enabled) {
    @autoreleasepool {
        if (!enabled) {
            if (dnsStore) {
                SCDynamicStoreRemoveValue(dnsStore, dnsKey);
                CFRelease(dnsStore);
                dnsStore = NULL;
            }
            return 1;
        }
        if (dnsStore) return 1;
        dnsStore = SCDynamicStoreCreate(NULL, CFSTR("VPN Gate Connect"), NULL, NULL);
        if (!dnsStore) return 0;
        NSDictionary *settings = @{@"ServerAddresses": @[@"9.9.9.9"],
            @"SupplementalMatchDomains": @[@""], @"SupplementalMatchDomainsNoSearch": @1,
            // A DNS-only service loses SearchOrder in configd. Set the order on the match itself.
            @"SupplementalMatchOrders": @[@1]};
        if (SCDynamicStoreAddTemporaryValue(dnsStore, dnsKey, (__bridge CFDictionaryRef)settings)) {
            return 1;
        }
        CFRelease(dnsStore);
        dnsStore = NULL;
        return 0;
    }
}

#import <Security/Security.h>

int vg_validate_engine(const char *team, const char *path) {
    @autoreleasepool {
        NSString *location = [NSString stringWithUTF8String:path];
        if (!location) return 0;
        NSURL *url = [NSURL fileURLWithPath:location];
        SecStaticCodeRef code = NULL;
        SecRequirementRef requirement = NULL;
        if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &code) != errSecSuccess) return 0;
        NSString *rule = signingRequirement(team, @"app.vpngateconnect.openvpn");
        OSStatus result = SecRequirementCreateWithString((__bridge CFStringRef)rule, kSecCSDefaultFlags, &requirement);
        if (result == errSecSuccess) {
            result = SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures, requirement);
            CFRelease(requirement);
        }
        CFRelease(code);
        return result == errSecSuccess;
    }
}
