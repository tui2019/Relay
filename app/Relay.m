#import <AVFoundation/AVFoundation.h>
#import <Cocoa/Cocoa.h>
#import <CoreMedia/CoreMedia.h>
#import <FileProvider/FileProvider.h>
#import <QuartzCore/QuartzCore.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <UserNotifications/UserNotifications.h>
#import <WebKit/WebKit.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static NSString *const kFileProviderDomainId = @"relay-android";
static NSString *const kNotifCategoryDefault = @"RELAY_NOTIF";
static NSString *const kNotifCategoryReply   = @"RELAY_NOTIF_REPLY";
static NSString *const kActionDismiss        = @"ACTION_DISMISS";
static NSString *const kActionReply          = @"ACTION_REPLY";

static NSString *fallbackMountPointPath(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Android Phone"];
}

// ---------------------------------------------------------------------------
// Hardware-Accelerated App Mirroring View (AVSampleBufferDisplayLayer + Input)
// ---------------------------------------------------------------------------

typedef void (^RelayCommandSink)(NSDictionary *cmd);

static int32_t macKeyToAndroidKeycode(NSEvent *ev) {
    switch (ev.keyCode) {
        case 36: case 76: return 66;  // Return / Enter -> KEYCODE_ENTER
        case 51: return 67;           // Backspace -> KEYCODE_DEL
        case 117: return 112;         // Forward delete -> KEYCODE_FORWARD_DEL
        case 48: return 61;           // Tab -> KEYCODE_TAB
        case 49: return 62;           // Space -> KEYCODE_SPACE
        case 53: return 4;            // Escape -> KEYCODE_BACK
        case 126: return 19;          // Up -> KEYCODE_DPAD_UP
        case 125: return 20;          // Down -> KEYCODE_DPAD_DOWN
        case 123: return 21;          // Left -> KEYCODE_DPAD_LEFT
        case 124: return 22;          // Right -> KEYCODE_DPAD_RIGHT
        default: break;
    }
    NSString *chars = ev.charactersIgnoringModifiers.lowercaseString;
    if (chars.length == 1) {
        unichar c = [chars characterAtIndex:0];
        if (c >= 'a' && c <= 'z') return 29 + (int32_t)(c - 'a'); // KEYCODE_A..Z
        if (c >= '0' && c <= '9') return 7 + (int32_t)(c - '0');  // KEYCODE_0..9
        switch (c) {
            case ',': return 55;
            case '.': return 56;
            case '-': return 69;
            case '=': return 70;
            case '[': return 71;
            case ']': return 72;
            case '\\': return 73;
            case ';': return 74;
            case '\'': return 75;
            case '/': return 76;
            case '@': return 77;
            default: break;
        }
    }
    return 0;
}

@interface RelayAppCastView : NSView
@property (nonatomic, strong) AVSampleBufferDisplayLayer *displayLayer;
@property (nonatomic, copy) RelayCommandSink commandSink;
@property (nonatomic, assign) NSInteger requestedWidth;
@property (nonatomic, assign) NSInteger requestedHeight;
@property (nonatomic, assign) NSInteger streamWidth;
@property (nonatomic, assign) NSInteger streamHeight;
@property (nonatomic, assign) BOOL pointerDown;
@end

@implementation RelayAppCastView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor blackColor].CGColor;
        _displayLayer = [AVSampleBufferDisplayLayer layer];
        _displayLayer.videoGravity = AVLayerVideoGravityResizeAspect;
        _displayLayer.backgroundColor = [NSColor blackColor].CGColor;
        _displayLayer.frame = self.bounds;
        _displayLayer.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
        [self.layer addSublayer:_displayLayer];
        _requestedWidth = 864;
        _requestedHeight = 1920;
        _streamWidth = 864;
        _streamHeight = 1920;
    }
    return self;
}

- (void)layout {
    [super layout];
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.displayLayer.frame = self.bounds;
    CGFloat scale = self.window.backingScaleFactor > 0 ? self.window.backingScaleFactor : 2.0;
    self.displayLayer.contentsScale = scale;
    [CATransaction commit];
}

- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    if (self.window) {
        self.displayLayer.contentsScale = self.window.backingScaleFactor > 0 ? self.window.backingScaleFactor : 2.0;
    }
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (NSPoint)streamPointForEvent:(NSEvent *)event viewSize:(NSSize *)outViewSize {
    NSPoint loc = [self convertPoint:event.locationInWindow fromView:nil];
    NSSize bounds = self.bounds.size;
    CGFloat sw = (CGFloat)(self.streamWidth > 0 ? self.streamWidth : 864);
    CGFloat sh = (CGFloat)(self.streamHeight > 0 ? self.streamHeight : 1920);
    CGFloat rw = (CGFloat)(self.requestedWidth > 0 ? self.requestedWidth : sw);
    CGFloat rh = (CGFloat)(self.requestedHeight > 0 ? self.requestedHeight : sh);
    if (outViewSize) {
        *outViewSize = NSMakeSize(rw, rh);
    }
    if (bounds.width <= 0 || bounds.height <= 0) {
        return NSZeroPoint;
    }
    CGFloat scale = MIN(bounds.width / sw, bounds.height / sh);
    CGFloat drawW = sw * scale;
    CGFloat drawH = sh * scale;
    CGFloat offX = (bounds.width - drawW) * 0.5;
    CGFloat offY = (bounds.height - drawH) * 0.5;

    CGFloat nx = (loc.x - offX) / MAX(drawW, 1.0);
    CGFloat ny = 1.0 - ((loc.y - offY) / MAX(drawH, 1.0)); // macOS bottom-left -> Android top-left
    nx = MAX(0.0, MIN(1.0, nx));
    ny = MAX(0.0, MIN(1.0, ny));
    return NSMakePoint(nx * rw, ny * rh);
}

- (void)sendTouchAction:(NSString *)action event:(NSEvent *)event {
    if (!self.commandSink) return;
    NSSize vsz = NSZeroSize;
    NSPoint pt = [self streamPointForEvent:event viewSize:&vsz];
    self.commandSink(@{
        @"cmd": @"appcast_touch",
        @"action": action,
        @"x": @(pt.x),
        @"y": @(pt.y),
        @"view_width": @(vsz.width),
        @"view_height": @(vsz.height)
    });
}

- (void)mouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    self.pointerDown = YES;
    [self sendTouchAction:@"down" event:event];
}

- (void)mouseDragged:(NSEvent *)event {
    if (!self.pointerDown) return;
    [self sendTouchAction:@"move" event:event];
}

- (void)mouseUp:(NSEvent *)event {
    if (!self.pointerDown) return;
    self.pointerDown = NO;
    [self sendTouchAction:@"up" event:event];
}

- (void)scrollWheel:(NSEvent *)event {
    if (!self.commandSink) return;
    CGFloat dx = event.hasPreciseScrollingDeltas ? (event.scrollingDeltaX / 36.0) : event.scrollingDeltaX;
    CGFloat dy = event.hasPreciseScrollingDeltas ? (event.scrollingDeltaY / 36.0) : event.scrollingDeltaY;
    if (fabs(dx) < 0.01 && fabs(dy) < 0.01) return;
    NSPoint pt = [self streamPointForEvent:event viewSize:NULL];
    self.commandSink(@{
        @"cmd": @"appcast_scroll",
        @"delta_x": @(dx),
        @"delta_y": @(dy),
        @"x": @(pt.x),
        @"y": @(pt.y)
    });
}

- (void)keyDown:(NSEvent *)event {
    if (!self.commandSink) return;
    if ((event.modifierFlags & NSEventModifierFlagCommand) &&
        [event.charactersIgnoringModifiers.lowercaseString isEqualToString:@"v"]) {
        NSString *clip = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
        if (clip.length > 0) {
            self.commandSink(@{@"cmd": @"appcast_clipboard", @"text": clip});
        }
        return;
    }
    if (event.keyCode == 53) { // Escape -> Android Back
        self.commandSink(@{@"cmd": @"appcast_back"});
        return;
    }
    int32_t kc = macKeyToAndroidKeycode(event);
    if (kc > 0) {
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc), @"action": @(0)});
    }
}

- (void)keyUp:(NSEvent *)event {
    if (!self.commandSink || event.keyCode == 53) return;
    int32_t kc = macKeyToAndroidKeycode(event);
    if (kc > 0) {
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc), @"action": @(1)});
    }
}

@end

// Extract Annex-B NAL units (strip 00 00 01 / 00 00 00 01 start codes)
static NSArray<NSData *> *splitAnnexBNalus(const uint8_t *bytes, size_t len) {
    NSMutableArray<NSData *> *nalus = [NSMutableArray array];
    size_t i = 0;
    size_t naluStart = SIZE_MAX;
    while (i + 2 < len) {
        size_t scLen = 0;
        if (bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 1) {
            scLen = 3;
        } else if (i + 3 < len && bytes[i] == 0 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 1) {
            scLen = 4;
        }
        if (scLen > 0) {
            if (naluStart != SIZE_MAX && i > naluStart) {
                [nalus addObject:[NSData dataWithBytes:(bytes + naluStart) length:(i - naluStart)]];
            }
            naluStart = i + scLen;
            i = naluStart;
            continue;
        }
        i++;
    }
    if (naluStart != SIZE_MAX && len > naluStart) {
        [nalus addObject:[NSData dataWithBytes:(bytes + naluStart) length:(len - naluStart)]];
    } else if (naluStart == SIZE_MAX && len > 0) {
        [nalus addObject:[NSData dataWithBytes:bytes length:len]];
    }
    return nalus;
}

static BOOL readExactFd(int fd, uint8_t *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, dst + got, len - got, 0);
        if (n <= 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

@interface RelayApp : NSObject <NSApplicationDelegate, UNUserNotificationCenterDelegate, WKNavigationDelegate, NSWindowDelegate>
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenu *menu;
@property (nonatomic, strong) NSTask *daemonTask;
@property (nonatomic, strong) NSFileHandle *daemonStdin;
@property (nonatomic, strong) NSMutableData *stdoutBuffer;

// Native Google Sign-In WKWebView window (non-persistent store, native macOS Safari UA)
@property (nonatomic, strong) NSWindow *loginWindow;
@property (nonatomic, strong) WKWebView *loginWebView;
@property (nonatomic, strong) NSTimer *loginCookieTimer;
@property (nonatomic, assign) BOOL loginFinished;

// Native App Mirroring Window (VideoToolbox / AVSampleBufferDisplayLayer)
@property (nonatomic, strong) NSWindow *appcastWindow;
@property (nonatomic, strong) RelayAppCastView *appcastView;
@property (nonatomic, assign) int appcastSockFd;
@property (nonatomic, assign) BOOL appcastReaderActive;
@property (nonatomic, copy) NSString *appcastPackage;
@property (nonatomic, strong) NSArray<NSDictionary *> *phoneApps;

// FileProvider & fallback mount state (NEVER queried synchronously on main thread!)
@property (nonatomic, strong) NSFileProviderDomain *fpDomain;
@property (nonatomic, assign) BOOL fileProviderActive;
@property (nonatomic, assign) BOOL fallbackMounted;
@property (nonatomic, assign) BOOL fallbackMountInProgress;

// Live status state
@property (nonatomic, copy) NSString *deviceName;
@property (nonatomic, assign) BOOL bleNearby;
@property (nonatomic, assign) BOOL deviceLinkConnected;
@property (nonatomic, strong) NSNumber *rssi;
@property (nonatomic, strong) NSNumber *batteryPercent;
@property (nonatomic, copy) NSString *cellProvider;
@property (nonatomic, assign) BOOL hotspotAvailable;
@property (nonatomic, assign) BOOL hotspotActive;
@property (nonatomic, copy) NSString *hotspotSsid;
@property (nonatomic, assign) BOOL wifiShareAvailable;
@property (nonatomic, copy) NSString *wifiShareSsid;
@property (nonatomic, copy) NSString *webdavUrl;
@property (nonatomic, copy) NSString *busyAction;
@property (nonatomic, assign) BOOL signedIn;
@property (nonatomic, copy) NSString *accountEmail;
@property (nonatomic, assign) NSInteger credentialCount;
@property (nonatomic, strong) NSNumber *lastSyncUnix;
@property (nonatomic, assign) BOOL keyboxLoaded;
@property (nonatomic, copy) NSString *keyboxSummary;
@property (nonatomic, assign) BOOL attestationSent;
@property (nonatomic, assign) BOOL appcastAvailable;
@property (nonatomic, assign) BOOL appcastActive;
@property (nonatomic, strong) NSMutableSet<NSString *> *seenNotificationKeys;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *notifIdToKey;
@end

@implementation RelayApp

- (instancetype)init {
    self = [super init];
    if (self) {
        _deviceName = @"Android Phone";
        _webdavUrl = @"http://127.0.0.1:48921/";
        _stdoutBuffer = [NSMutableData data];
        _seenNotificationKeys = [NSMutableSet set];
        _notifIdToKey = [NSMutableDictionary dictionary];
        _appcastSockFd = -1;
        _phoneApps = @[];
        _fpDomain = [[NSFileProviderDomain alloc] initWithIdentifier:kFileProviderDomainId
                                                         displayName:_deviceName];
        if (@available(macOS 13.0, *)) {
            _fpDomain.supportsSyncingTrash = NO;
        }
    }
    return self;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    [self setupNotificationCenter];
    [self setupStatusItem];
    [self registerFileProviderDomain];
    [self startDaemon];
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    if (self.fallbackMounted) {
        [self unmountFallbackVolumeSync];
    }
    if (self.daemonTask && self.daemonTask.isRunning) {
        [self.daemonTask terminate];
    }
}

#pragma mark - Native macOS FileProvider (Finder Locations Sidebar, same as Google Drive)

- (void)registerFileProviderDomain {
    __weak typeof(self) weakSelf = self;
    BOOL resetDomain = [[[NSProcessInfo processInfo] arguments] containsObject:@"--reset-domain"];
    void (^doAdd)(void) = ^{
        [NSFileProviderManager addDomain:self.fpDomain
                       completionHandler:^(NSError * _Nullable error) {
                           dispatch_async(dispatch_get_main_queue(), ^{
                               __strong typeof(weakSelf) strongSelf = weakSelf;
                               if (!strongSelf) return;
                               if (error == nil) {
                                   strongSelf.fileProviderActive = YES;
                                   NSLog(@"Relay FileProvider domain registered successfully!");
                               } else {
                                   strongSelf.fileProviderActive = NO;
                                   NSLog(@"Relay FileProvider addDomain error (falling back to WebDAV): %@", error);
                                   if (strongSelf.deviceLinkConnected) {
                                       [strongSelf autoMountFallbackIfNeeded];
                                   }
                               }
                               [strongSelf rebuildMenu];
                           });
                       }];
    };
    if (resetDomain) {
        [NSFileProviderManager removeDomain:self.fpDomain
                          completionHandler:^(NSError * _Nullable err) {
                              (void)err;
                              dispatch_async(dispatch_get_main_queue(), doAdd);
                          }];
    } else {
        doAdd();
    }
}

- (void)signalFileProviderRoot {
    if (!self.fileProviderActive) return;
    NSFileProviderManager *mgr = [NSFileProviderManager managerForDomain:self.fpDomain];
    [mgr signalEnumeratorForContainerItemIdentifier:NSFileProviderRootContainerItemIdentifier
                                  completionHandler:^(NSError * _Nullable error) {
                                      if (error) {
                                          NSLog(@"Relay FileProvider signalEnumerator error: %@", error);
                                      }
                                  }];
}

- (void)autoMountFallbackIfNeeded {
    if (self.fileProviderActive || self.fallbackMounted || self.fallbackMountInProgress || !self.deviceLinkConnected) {
        return;
    }
    self.fallbackMountInProgress = YES;
    NSString *mp = fallbackMountPointPath();
    NSString *urlStr = self.webdavUrl ?: @"http://127.0.0.1:48921/";
    NSString *volName = self.deviceName.length > 0 ? self.deviceName : @"Android Phone";
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        [fm createDirectoryAtPath:mp withIntermediateDirectories:YES attributes:nil error:nil];

        NSTask *mountTask = [[NSTask alloc] init];
        mountTask.executableURL = [NSURL fileURLWithPath:@"/sbin/mount_webdav"];
        mountTask.arguments = @[@"-S", @"-v", volName, urlStr, mp];
        [mountTask launchAndReturnError:nil];
        [mountTask waitUntilExit];
        BOOL ok = (mountTask.terminationStatus == 0);
        if (!ok) {
            [fm removeItemAtPath:mp error:nil];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.fallbackMountInProgress = NO;
            strongSelf.fallbackMounted = ok;
            [strongSelf rebuildMenu];
        });
    });
}

- (void)unmountFallbackVolumeSync {
    NSString *mp = fallbackMountPointPath();
    NSTask *umount = [[NSTask alloc] init];
    umount.executableURL = [NSURL fileURLWithPath:@"/sbin/umount"];
    umount.arguments = @[@"-f", mp];
    [umount launchAndReturnError:nil];
    [umount waitUntilExit];
    [[NSFileManager defaultManager] removeItemAtPath:mp error:nil];
    self.fallbackMounted = NO;
}

#pragma mark - Native macOS Notification Center (always on, delivered straight to system panel)

- (void)setupNotificationCenter {
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    center.delegate = self;

    UNNotificationAction *dismissAction =
        [UNNotificationAction actionWithIdentifier:kActionDismiss
                                             title:@"Dismiss on Phone"
                                           options:UNNotificationActionOptionNone];

    UNTextInputNotificationAction *replyAction =
        [UNTextInputNotificationAction actionWithIdentifier:kActionReply
                                                      title:@"Reply"
                                                    options:UNNotificationActionOptionNone
                                       textInputButtonTitle:@"Send"
                                       textInputPlaceholder:@"Reply..."];

    UNNotificationCategory *defaultCat =
        [UNNotificationCategory categoryWithIdentifier:kNotifCategoryDefault
                                               actions:@[dismissAction]
                                     intentIdentifiers:@[]
                                               options:UNNotificationCategoryOptionCustomDismissAction];

    UNNotificationCategory *replyCat =
        [UNNotificationCategory categoryWithIdentifier:kNotifCategoryReply
                                               actions:@[replyAction, dismissAction]
                                     intentIdentifiers:@[]
                                               options:UNNotificationCategoryOptionCustomDismissAction];

    [center setNotificationCategories:[NSSet setWithObjects:defaultCat, replyCat, nil]];
    [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge)
                          completionHandler:^(BOOL granted, NSError * _Nullable error) {
                              (void)granted;
                              if (error) {
                                  NSLog(@"Relay UNUserNotificationCenter auth error: %@", error);
                              }
                          }];
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    (void)center;
    BOOL isInitial = [notification.request.content.userInfo[@"is_initial"] boolValue];
    if (isInitial) {
        // Place existing unread phone notifications quietly in macOS Notification Center panel
        completionHandler(UNNotificationPresentationOptionList);
    } else {
        completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionSound | UNNotificationPresentationOptionList);
    }
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completionHandler {
    (void)center;
    NSDictionary *userInfo = response.notification.request.content.userInfo;
    NSString *key = userInfo[@"android_key"];
    NSNumber *replyIdx = userInfo[@"reply_action_index"] ?: @(0);
    if (key.length > 0) {
        if ([response.actionIdentifier isEqualToString:kActionReply] &&
            [response isKindOfClass:[UNTextInputNotificationResponse class]]) {
            NSString *replyText = ((UNTextInputNotificationResponse *)response).userText;
            if (replyText.length > 0) {
                [self sendDaemonCommand:@{
                    @"cmd": @"reply_notification",
                    @"key": key,
                    @"action_index": replyIdx,
                    @"text": replyText
                }];
            }
        } else if ([response.actionIdentifier isEqualToString:kActionDismiss] ||
                   [response.actionIdentifier isEqualToString:UNNotificationDismissActionIdentifier]) {
            [self sendDaemonCommand:@{
                @"cmd": @"dismiss_notification",
                @"key": key
            }];
        }
    }
    completionHandler();
}

- (void)postNativeNotification:(NSDictionary *)ev {
    NSString *key = ev[@"key"] ?: @"";
    NSString *appName = ev[@"app_name"] ?: self.deviceName;
    NSString *title = ev[@"title"] ?: @"";
    NSString *text = ev[@"text"] ?: @"";
    BOOL canReply = [ev[@"can_reply"] boolValue];
    NSNumber *replyIdx = ev[@"reply_action_index"] ?: @(0);
    BOOL isInitial = [ev[@"is_initial"] boolValue];

    // Deduplicate initial unread notifications across reconnects
    if (isInitial && key.length > 0 && [self.seenNotificationKeys containsObject:key]) {
        return;
    }
    if (key.length > 0) {
        [self.seenNotificationKeys addObject:key];
    }

    UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
    content.title = title.length > 0 ? title : appName;
    if (appName.length > 0 && title.length > 0 && ![appName isEqualToString:title]) {
        content.subtitle = appName;
    }
    content.body = text;
    if (!isInitial) {
        content.sound = [UNNotificationSound defaultSound];
    }
    content.categoryIdentifier = canReply ? kNotifCategoryReply : kNotifCategoryDefault;
    content.userInfo = @{
        @"android_key": key,
        @"reply_action_index": replyIdx,
        @"is_initial": @(isInitial)
    };

    NSString *reqId = key.length > 0 ? [NSString stringWithFormat:@"relay-%lu", (unsigned long)key.hash] : [[NSUUID UUID] UUIDString];
    if (key.length > 0) {
        self.notifIdToKey[key] = reqId;
    }
    UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:reqId content:content trigger:nil];
    [[UNUserNotificationCenter currentNotificationCenter] addNotificationRequest:req withCompletionHandler:nil];
}

- (void)postLocalBanner:(NSString *)title body:(NSString *)body {
    UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
    content.title = title;
    content.body = body;
    content.sound = [UNNotificationSound defaultSound];
    UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:[[NSUUID UUID] UUIDString]
                                                                      content:content
                                                                      trigger:nil];
    [[UNUserNotificationCenter currentNotificationCenter] addNotificationRequest:req withCompletionHandler:nil];
}

#pragma mark - Status Bar Item & Dynamic Menu

- (void)setupStatusItem {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.menu = [[NSMenu alloc] initWithTitle:@"Relay"];
    self.statusItem.menu = self.menu;
    [self updateStatusIcon];
    [self rebuildMenu];
}

- (void)updateStatusIcon {
    NSStatusBarButton *btn = self.statusItem.button;
    if (!btn) return;

    NSString *symName = (self.deviceLinkConnected || self.hotspotActive || self.bleNearby) ? @"iphone" : @"iphone.slash";
    NSImage *img = [NSImage imageWithSystemSymbolName:symName accessibilityDescription:self.deviceName];
    [img setTemplate:YES];
    btn.image = img;
    btn.imagePosition = NSImageLeft;

    if (self.batteryPercent != nil) {
        btn.title = [NSString stringWithFormat:@" %d%%", self.batteryPercent.intValue];
    } else {
        btn.title = @"";
    }
}

- (void)rebuildMenu {
    [self.menu removeAllItems];

    // Header (no battery % inside menu — shown only in the status bar directly)
    NSString *headerTitle = nil;
    if (!self.signedIn && self.credentialCount == 0) {
        NSString *sub = self.busyAction.length > 0 ? self.busyAction : @"Sign in with Google to connect";
        headerTitle = [NSString stringWithFormat:@"Relay — %@", sub];
    } else {
        NSString *connText = @"Searching for phone...";
        if (self.busyAction.length > 0) {
            connText = self.busyAction;
        } else if (self.hotspotActive) {
            connText = @"Connected (Instant Hotspot)";
        } else if (self.deviceLinkConnected) {
            connText = @"Connected (Wi-Fi LAN)";
        } else if (self.bleNearby) {
            connText = @"Nearby (Bluetooth LE)";
        }
        headerTitle = [NSString stringWithFormat:@"%@ — %@", self.deviceName, connText];
    }
    NSMenuItem *titleItem = [[NSMenuItem alloc] initWithTitle:headerTitle
                                                       action:nil
                                                keyEquivalent:@""];
    titleItem.enabled = NO;
    [self.menu addItem:titleItem];

    [self.menu addItem:[NSMenuItem separatorItem]];

    if (!self.signedIn && self.credentialCount == 0) {
        NSMenuItem *signInItem = [[NSMenuItem alloc] initWithTitle:@"Sign in with Google..."
                                                            action:@selector(onGoogleSignIn:)
                                                     keyEquivalent:@""];
        signInItem.target = self;
        signInItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:signInItem];

        [self.menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit"
                                                          action:@selector(onQuit:)
                                                   keyEquivalent:@"q"];
        quitItem.target = self;
        [self.menu addItem:quitItem];
        return;
    }

    // Dynamic Hotspot & Phone Wi-Fi Buttons
    BOOL addedNetworkBtn = NO;
    if (self.hotspotActive) {
        NSMenuItem *hsItem = [[NSMenuItem alloc] initWithTitle:@"Stop Instant Hotspot"
                                                        action:@selector(onStopHotspot:)
                                                 keyEquivalent:@""];
        hsItem.target = self;
        hsItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:hsItem];
        addedNetworkBtn = YES;
    } else if (self.hotspotAvailable) {
        NSMenuItem *hsItem = [[NSMenuItem alloc] initWithTitle:@"Start Instant Hotspot"
                                                        action:@selector(onStartHotspot:)
                                                 keyEquivalent:@""];
        hsItem.target = self;
        hsItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:hsItem];
        addedNetworkBtn = YES;
    }
    if (self.wifiShareAvailable && self.wifiShareSsid.length > 0) {
        NSString *label = [NSString stringWithFormat:@"Connect to Phone's Wi-Fi (%@)", self.wifiShareSsid];
        NSMenuItem *wfItem = [[NSMenuItem alloc] initWithTitle:label
                                                        action:@selector(onConnectPhoneWifi:)
                                                 keyEquivalent:@""];
        wfItem.target = self;
        wfItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:wfItem];
        addedNetworkBtn = YES;
    }
    if (addedNetworkBtn) {
        [self.menu addItem:[NSMenuItem separatorItem]];
    }

    // Finder Files Section
    NSString *finderTitle = [NSString stringWithFormat:@"Open %@ in Finder", self.deviceName];
    NSMenuItem *filesItem = [[NSMenuItem alloc] initWithTitle:finderTitle
                                                       action:@selector(onOpenFinderFiles:)
                                                keyEquivalent:@"f"];
    filesItem.target = self;
    filesItem.enabled = self.fileProviderActive || self.fallbackMounted || self.deviceLinkConnected;
    [self.menu addItem:filesItem];

    // App Mirroring & Attestation Keybox Section
    if (self.appcastAvailable) {
        NSMenuItem *mirrorRoot = [[NSMenuItem alloc] initWithTitle:@"Mirror App"
                                                            action:nil
                                                     keyEquivalent:@""];
        NSMenu *appsMenu = [[NSMenu alloc] initWithTitle:@"Mirror App"];
        if (self.appcastActive) {
            NSMenuItem *stopItem = [[NSMenuItem alloc] initWithTitle:@"Stop App Mirroring"
                                                              action:@selector(onStopAppcast:)
                                                       keyEquivalent:@""];
            stopItem.target = self;
            [appsMenu addItem:stopItem];
            [appsMenu addItem:[NSMenuItem separatorItem]];
        }
        if (self.phoneApps.count > 0) {
            for (NSDictionary *app in self.phoneApps) {
                NSString *pkg = app[@"package_name"] ?: @"";
                NSString *label = app[@"label"] ?: pkg;
                if (pkg.length == 0) continue;
                NSMenuItem *ai = [[NSMenuItem alloc] initWithTitle:label
                                                            action:@selector(onLaunchMirrorApp:)
                                                     keyEquivalent:@""];
                ai.target = self;
                ai.representedObject = pkg;
                [appsMenu addItem:ai];
            }
            [appsMenu addItem:[NSMenuItem separatorItem]];
        } else {
            NSMenuItem *emptyItem = [[NSMenuItem alloc] initWithTitle:@"Loading apps..."
                                                               action:nil
                                                        keyEquivalent:@""];
            emptyItem.enabled = NO;
            [appsMenu addItem:emptyItem];
        }
        NSMenuItem *refreshApps = [[NSMenuItem alloc] initWithTitle:@"Refresh App List"
                                                             action:@selector(onRefreshAppList:)
                                                      keyEquivalent:@""];
        refreshApps.target = self;
        [appsMenu addItem:refreshApps];

        NSMenuItem *setupItem = [[NSMenuItem alloc] initWithTitle:@"Enable App Mirroring on Phone..."
                                                           action:@selector(onTriggerAppcastSetup:)
                                                    keyEquivalent:@""];
        setupItem.target = self;
        [appsMenu addItem:setupItem];

        mirrorRoot.submenu = appsMenu;
        [self.menu addItem:mirrorRoot];
    } else if (self.keyboxLoaded && self.deviceLinkConnected) {
        NSMenuItem *setupItem = [[NSMenuItem alloc] initWithTitle:@"Enable App Mirroring on Phone..."
                                                           action:@selector(onTriggerAppcastSetup:)
                                                    keyEquivalent:@""];
        setupItem.target = self;
        [self.menu addItem:setupItem];
    }

    if (self.keyboxLoaded) {
        NSMenuItem *kbRoot = [[NSMenuItem alloc] initWithTitle:@"Attestation Keybox"
                                                        action:nil
                                                 keyEquivalent:@""];
        NSMenu *kbMenu = [[NSMenu alloc] initWithTitle:@"Attestation Keybox"];
        NSString *kbInfo = self.keyboxSummary.length > 0 ? self.keyboxSummary : @"Loaded";
        NSString *attState = self.attestationSent ? @" (Handshake sent)" : @"";
        NSMenuItem *kbStatus = [[NSMenuItem alloc] initWithTitle:[NSString stringWithFormat:@"%@%@", kbInfo, attState]
                                                          action:nil
                                                   keyEquivalent:@""];
        kbStatus.enabled = NO;
        [kbMenu addItem:kbStatus];
        [kbMenu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *replaceKb = [[NSMenuItem alloc] initWithTitle:@"Replace keybox.xml..."
                                                           action:@selector(onImportKeybox:)
                                                    keyEquivalent:@""];
        replaceKb.target = self;
        [kbMenu addItem:replaceKb];

        NSMenuItem *clearKb = [[NSMenuItem alloc] initWithTitle:@"Remove Keybox"
                                                         action:@selector(onClearKeybox:)
                                                  keyEquivalent:@""];
        clearKb.target = self;
        [kbMenu addItem:clearKb];

        kbRoot.submenu = kbMenu;
        [self.menu addItem:kbRoot];
    } else {
        NSMenuItem *importKb = [[NSMenuItem alloc] initWithTitle:@"Import Attestation Keybox (keybox.xml)..."
                                                          action:@selector(onImportKeybox:)
                                                   keyEquivalent:@""];
        importKb.target = self;
        [self.menu addItem:importKb];
    }

    [self.menu addItem:[NSMenuItem separatorItem]];

    // Google Account Section
    if (self.signedIn) {
        NSString *acctTitle = self.accountEmail.length > 0
            ? [NSString stringWithFormat:@"Google Account: %@", self.accountEmail]
            : @"Google Account: Signed in";
        NSMenuItem *acctItem = [[NSMenuItem alloc] initWithTitle:acctTitle
                                                          action:nil
                                                   keyEquivalent:@""];
        acctItem.enabled = NO;
        [self.menu addItem:acctItem];

        NSMenuItem *syncItem = [[NSMenuItem alloc] initWithTitle:@"Sync Credentials Now"
                                                          action:@selector(onSyncCredentials:)
                                                   keyEquivalent:@""];
        syncItem.target = self;
        syncItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:syncItem];

        NSMenuItem *signOutItem = [[NSMenuItem alloc] initWithTitle:@"Sign Out"
                                                             action:@selector(onGoogleSignOut:)
                                                      keyEquivalent:@""];
        signOutItem.target = self;
        signOutItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:signOutItem];
    } else {
        NSMenuItem *signInItem = [[NSMenuItem alloc] initWithTitle:@"Sign in with Google..."
                                                            action:@selector(onGoogleSignIn:)
                                                     keyEquivalent:@""];
        signInItem.target = self;
        signInItem.enabled = (self.busyAction.length == 0);
        [self.menu addItem:signInItem];
    }

    [self.menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *refreshItem = [[NSMenuItem alloc] initWithTitle:@"Refresh Status"
                                                         action:@selector(onRefreshStatus:)
                                                  keyEquivalent:@"r"];
    refreshItem.target = self;
    refreshItem.enabled = (self.busyAction.length == 0);
    [self.menu addItem:refreshItem];

    NSMenuItem *reconnectItem = [[NSMenuItem alloc] initWithTitle:@"Reconnect"
                                                           action:@selector(onReconnect:)
                                                    keyEquivalent:@""];
    reconnectItem.target = self;
    [self.menu addItem:reconnectItem];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit"
                                                      action:@selector(onQuit:)
                                               keyEquivalent:@"q"];
    quitItem.target = self;
    [self.menu addItem:quitItem];
}

#pragma mark - Native Google Sign-In Window (WKWebView)

- (void)showGoogleSignInWindow {
    if (self.loginWindow) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        [self.loginWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        return;
    }

    self.loginFinished = NO;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    NSRect frame = NSMakeRect(0, 0, 480, 680);
    NSWindow *win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    win.title = @"Sign in with Google — Relay";
    win.delegate = self;
    win.releasedWhenClosed = NO;
    [win center];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    cfg.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];

    WKWebView *wv = [[WKWebView alloc] initWithFrame:frame configuration:cfg];
    wv.navigationDelegate = self;
    wv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    // Match native macOS WebKit/Safari UA so Google's JS integrity check passes cleanly
    // and registers this login session as a Mac instead of spoofing an Android phone.
    wv.customUserAgent =
        @"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15";

    win.contentView = wv;
    self.loginWindow = win;
    self.loginWebView = wv;

    [win makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

    NSURL *url = [NSURL URLWithString:@"https://accounts.google.com/EmbeddedSetup"];
    [wv loadRequest:[NSURLRequest requestWithURL:url]];

    self.loginCookieTimer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                             target:self
                                                           selector:@selector(checkLoginCookies)
                                                           userInfo:nil
                                                            repeats:YES];
}

- (void)closeGoogleSignInWindow {
    [self.loginCookieTimer invalidate];
    self.loginCookieTimer = nil;
    self.loginWebView.navigationDelegate = nil;
    self.loginWebView = nil;
    if (self.loginWindow) {
        self.loginWindow.delegate = nil;
        [self.loginWindow orderOut:nil];
        self.loginWindow = nil;
    }
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)webView;
    (void)navigation;
    [self checkLoginCookies];
}

- (void)checkLoginCookies {
    if (self.loginFinished || !self.loginWebView) return;
    WKHTTPCookieStore *store = self.loginWebView.configuration.websiteDataStore.httpCookieStore;
    __weak typeof(self) weakSelf = self;
    [store getAllCookies:^(NSArray<NSHTTPCookie *> *cookies) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf || strongSelf.loginFinished) return;
            for (NSHTTPCookie *c in cookies) {
                if ([c.name isEqualToString:@"oauth_token"] && c.value.length > 10) {
                    strongSelf.loginFinished = YES;
                    NSString *token = [c.value copy];
                    [strongSelf closeGoogleSignInWindow];
                    [strongSelf sendDaemonCommand:@{
                        @"cmd": @"google_login",
                        @"oauth_token": token
                    }];
                    return;
                }
            }
        });
    }];
}

- (void)windowWillClose:(NSNotification *)notification {
    if (notification.object == self.loginWindow) {
        [self closeGoogleSignInWindow];
    } else if (notification.object == self.appcastWindow) {
        [self closeAppCastWindowAndStopDaemon:YES];
    }
}

- (void)windowDidEndLiveResize:(NSNotification *)notification {
    if (notification.object == self.appcastWindow && self.appcastView) {
        NSSize sz = self.appcastView.bounds.size;
        CGFloat scale = self.appcastWindow.backingScaleFactor > 0 ? self.appcastWindow.backingScaleFactor : 2.0;
        double rawW = MAX(320.0, sz.width * scale);
        double rawH = MAX(480.0, sz.height * scale);
        double maxW = rawH > rawW ? 1080.0 : 1920.0;
        double maxH = rawH > rawW ? 1920.0 : 1080.0;
        double clamp = MIN(1.0, MIN(maxW / rawW, maxH / rawH));
        int w = ((int)round(rawW * clamp) + 15) & ~15;
        int h = ((int)round(rawH * clamp) + 15) & ~15;
        int dpi = (int)MAX(200, MIN(420, round(180.0 * scale * clamp)));
        self.appcastView.requestedWidth = w;
        self.appcastView.requestedHeight = h;
        [self sendDaemonCommand:@{
            @"cmd": @"appcast_resize",
            @"width": @(w),
            @"height": @(h),
            @"dpi": @(dpi)
        }];
    }
}

#pragma mark - Native App Mirroring Window (VideoToolbox / AVSampleBufferDisplayLayer)

- (void)openAppCastWindowForPackage:(NSString *)pkg videoPort:(uint16_t)port width:(NSInteger)w height:(NSInteger)h {
    [self closeAppCastWindowAndStopDaemon:NO];

    self.appcastPackage = pkg;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    NSInteger reqW = w > 0 ? w : 864;
    NSInteger reqH = h > 0 ? h : 1920;
    NSRect vis = [NSScreen mainScreen].visibleFrame;
    CGFloat maxVideoH = MAX(520.0, MIN(780.0, vis.size.height - 110.0));
    CGFloat aspect = (CGFloat)reqW / (CGFloat)reqH;
    CGFloat videoH = maxVideoH;
    CGFloat videoW = round(videoH * aspect);
    CGFloat winW = MAX(320.0, videoW);
    CGFloat winH = videoH + 36.0;
    NSRect frame = NSMakeRect(0, 0, winW, winH);
    NSWindow *win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    win.title = [NSString stringWithFormat:@"%@ — %@", self.deviceName, pkg];
    win.delegate = self;
    win.releasedWhenClosed = NO;
    [win center];

    NSView *root = [[NSView alloc] initWithFrame:frame];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;

    NSRect barFrame = NSMakeRect(0, frame.size.height - 36.0, frame.size.width, 36.0);
    NSView *bar = [[NSView alloc] initWithFrame:barFrame];
    bar.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;

    NSButton *backBtn = [NSButton buttonWithTitle:@"← Back" target:self action:@selector(onAppcastBack:)];
    backBtn.frame = NSMakeRect(8, 4, 80, 28);
    [bar addSubview:backBtn];

    NSButton *clipBtn = [NSButton buttonWithTitle:@"Send Clipboard" target:self action:@selector(onAppcastSendClipboard:)];
    clipBtn.frame = NSMakeRect(96, 4, 130, 28);
    [bar addSubview:clipBtn];

    NSRect videoFrame = NSMakeRect(0, 0, frame.size.width, frame.size.height - 36.0);
    RelayAppCastView *videoView = [[RelayAppCastView alloc] initWithFrame:videoFrame];
    videoView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    videoView.requestedWidth = reqW;
    videoView.requestedHeight = reqH;
    videoView.streamWidth = reqW;
    videoView.streamHeight = reqH;
    __weak typeof(self) weakSelf = self;
    videoView.commandSink = ^(NSDictionary *cmd) {
        [weakSelf sendDaemonCommand:cmd];
    };

    [root addSubview:videoView];
    [root addSubview:bar];
    win.contentView = root;

    self.appcastWindow = win;
    self.appcastView = videoView;

    [win makeKeyAndOrderFront:nil];
    [win makeFirstResponder:videoView];
    [NSApp activateIgnoringOtherApps:YES];

    [self startAppCastVideoReaderOnPort:port];
}

- (void)closeAppCastWindowAndStopDaemon:(BOOL)notifyDaemon {
    self.appcastReaderActive = NO;
    if (self.appcastSockFd >= 0) {
        shutdown(self.appcastSockFd, SHUT_RDWR);
        close(self.appcastSockFd);
        self.appcastSockFd = -1;
    }
    if (self.appcastWindow) {
        self.appcastWindow.delegate = nil;
        [self.appcastWindow orderOut:nil];
        self.appcastWindow = nil;
    }
    self.appcastView = nil;
    self.appcastPackage = nil;
    if (!self.loginWindow) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    }
    if (notifyDaemon) {
        [self sendDaemonCommand:@{@"cmd": @"stop_appcast"}];
    }
}

- (void)startAppCastVideoReaderOnPort:(uint16_t)port {
    self.appcastReaderActive = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), ^{
        int fd = -1;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        for (int attempt = 0; attempt < 20; attempt++) {
            __strong typeof(weakSelf) s = weakSelf;
            if (!s || !s.appcastReaderActive) return;
            fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) return;
            if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                break;
            }
            close(fd);
            fd = -1;
            usleep(100000);
        }
        if (fd < 0) return;

        __strong typeof(weakSelf) s0 = weakSelf;
        if (!s0 || !s0.appcastReaderActive) {
            close(fd);
            return;
        }
        s0.appcastSockFd = fd;

        CMVideoFormatDescriptionRef fmtDesc = NULL;
        NSData *cachedSps = nil;
        NSData *cachedPps = nil;
        NSData *cachedVps = nil;

        uint8_t hdr[13];
        while (YES) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf || !strongSelf.appcastReaderActive) break;
            if (!readExactFd(fd, hdr, sizeof(hdr))) break;

            uint8_t flags = hdr[0];
            BOOL isHevc = (flags & 2) != 0;
            uint16_t fw = (uint16_t)((hdr[1] << 8) | hdr[2]);
            uint16_t fh = (uint16_t)((hdr[3] << 8) | hdr[4]);
            uint32_t csdLen = ((uint32_t)hdr[5] << 24) | ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 8) | (uint32_t)hdr[8];
            uint32_t payLen = ((uint32_t)hdr[9] << 24) | ((uint32_t)hdr[10] << 16) | ((uint32_t)hdr[11] << 8) | (uint32_t)hdr[12];
            if (csdLen > 2 * 1024 * 1024 || payLen > 16 * 1024 * 1024) break;

            NSMutableData *csdData = csdLen > 0 ? [NSMutableData dataWithLength:csdLen] : nil;
            if (csdLen > 0 && !readExactFd(fd, csdData.mutableBytes, csdLen)) break;

            NSMutableData *payData = payLen > 0 ? [NSMutableData dataWithLength:payLen] : nil;
            if (payLen > 0 && !readExactFd(fd, payData.mutableBytes, payLen)) break;

            if (fw > 0 && fh > 0) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    strongSelf.appcastView.streamWidth = fw;
                    strongSelf.appcastView.streamHeight = fh;
                });
            }

            NSMutableArray<NSData *> *allNalus = [NSMutableArray array];
            if (csdData.length > 0) {
                [allNalus addObjectsFromArray:splitAnnexBNalus(csdData.bytes, csdData.length)];
            }
            if (payData.length > 0) {
                [allNalus addObjectsFromArray:splitAnnexBNalus(payData.bytes, payData.length)];
            }

            NSMutableData *avccPayload = [NSMutableData data];
            BOOL paramsChanged = NO;
            for (NSData *nalu in allNalus) {
                if (nalu.length == 0) continue;
                const uint8_t *b = nalu.bytes;
                if (!isHevc) {
                    uint8_t ntype = b[0] & 0x1F;
                    if (ntype == 7) {
                        if (![cachedSps isEqualToData:nalu]) {
                            cachedSps = nalu;
                            paramsChanged = YES;
                        }
                        continue;
                    } else if (ntype == 8) {
                        if (![cachedPps isEqualToData:nalu]) {
                            cachedPps = nalu;
                            paramsChanged = YES;
                        }
                        continue;
                    }
                } else {
                    uint8_t ntype = (b[0] >> 1) & 0x3F;
                    if (ntype == 32) {
                        if (![cachedVps isEqualToData:nalu]) {
                            cachedVps = nalu;
                            paramsChanged = YES;
                        }
                        continue;
                    } else if (ntype == 33) {
                        if (![cachedSps isEqualToData:nalu]) {
                            cachedSps = nalu;
                            paramsChanged = YES;
                        }
                        continue;
                    } else if (ntype == 34) {
                        if (![cachedPps isEqualToData:nalu]) {
                            cachedPps = nalu;
                            paramsChanged = YES;
                        }
                        continue;
                    }
                }
                uint32_t nlenBE = CFSwapInt32HostToBig((uint32_t)nalu.length);
                [avccPayload appendBytes:&nlenBE length:4];
                [avccPayload appendData:nalu];
            }

            if (paramsChanged || fmtDesc == NULL) {
                if (!isHevc && cachedSps && cachedPps) {
                    const uint8_t *const psets[2] = { cachedSps.bytes, cachedPps.bytes };
                    const size_t psizes[2] = { cachedSps.length, cachedPps.length };
                    CMVideoFormatDescriptionRef newDesc = NULL;
                    if (CMVideoFormatDescriptionCreateFromH264ParameterSets(
                            kCFAllocatorDefault, 2, psets, psizes, 4, &newDesc) == noErr) {
                        if (fmtDesc) CFRelease(fmtDesc);
                        fmtDesc = newDesc;
                    }
                } else if (isHevc && cachedVps && cachedSps && cachedPps) {
                    const uint8_t *const psets[3] = { cachedVps.bytes, cachedSps.bytes, cachedPps.bytes };
                    const size_t psizes[3] = { cachedVps.length, cachedSps.length, cachedPps.length };
                    CMVideoFormatDescriptionRef newDesc = NULL;
                    if (CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                            kCFAllocatorDefault, 3, psets, psizes, 4, NULL, &newDesc) == noErr) {
                        if (fmtDesc) CFRelease(fmtDesc);
                        fmtDesc = newDesc;
                    }
                }
            }

            if (fmtDesc == NULL || avccPayload.length == 0) continue;

            CMBlockBufferRef blockBuf = NULL;
            OSStatus st = CMBlockBufferCreateWithMemoryBlock(
                kCFAllocatorDefault, NULL, avccPayload.length, kCFAllocatorDefault,
                NULL, 0, avccPayload.length, 0, &blockBuf);
            if (st != kCMBlockBufferNoErr || blockBuf == NULL) continue;
            st = CMBlockBufferReplaceDataBytes(avccPayload.bytes, blockBuf, 0, avccPayload.length);
            if (st != kCMBlockBufferNoErr) {
                CFRelease(blockBuf);
                continue;
            }

            CMSampleBufferRef sampleBuf = NULL;
            const size_t sampleSize = avccPayload.length;
            st = CMSampleBufferCreateReady(
                kCFAllocatorDefault, blockBuf, fmtDesc, 1, 0, NULL, 1, &sampleSize, &sampleBuf);
            CFRelease(blockBuf);
            if (st != noErr || sampleBuf == NULL) continue;

            CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuf, true);
            if (attachments && CFArrayGetCount(attachments) > 0) {
                CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
                CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
            }

            dispatch_async(dispatch_get_main_queue(), ^{
                AVSampleBufferDisplayLayer *layer = strongSelf.appcastView.displayLayer;
                if (layer) {
                    if (layer.status == AVQueuedSampleBufferRenderingStatusFailed) {
                        [layer flush];
                    }
                    [layer enqueueSampleBuffer:sampleBuf];
                }
                CFRelease(sampleBuf);
            });
        }

        if (fmtDesc) CFRelease(fmtDesc);
        close(fd);
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (s && s.appcastSockFd == fd) {
                s.appcastSockFd = -1;
            }
        });
    });
}

#pragma mark - Menu Actions

- (void)onGoogleSignIn:(id)sender {
    (void)sender;
    [self showGoogleSignInWindow];
}

- (void)onSyncCredentials:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"sync_credentials"}];
}

- (void)onGoogleSignOut:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"google_sign_out"}];
}

- (void)onStartHotspot:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"start_hotspot"}];
}

- (void)onStopHotspot:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"stop_hotspot"}];
}

- (void)onConnectPhoneWifi:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"connect_phone_wifi"}];
}

- (void)onRefreshStatus:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"probe_tether"}];
}

- (void)onReconnect:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"reconnect"}];
}

- (void)onOpenFinderFiles:(id)sender {
    (void)sender;
    if (self.fileProviderActive) {
        NSFileProviderManager *mgr = [NSFileProviderManager managerForDomain:self.fpDomain];
        [mgr getUserVisibleURLForItemIdentifier:NSFileProviderRootContainerItemIdentifier
                              completionHandler:^(NSURL * _Nullable userVisibleFile, NSError * _Nullable error) {
                                  dispatch_async(dispatch_get_main_queue(), ^{
                                      if (userVisibleFile && !error) {
                                          [[NSWorkspace sharedWorkspace] openURL:userVisibleFile];
                                      } else {
                                          NSLog(@"Relay getUserVisibleURL error: %@", error);
                                      }
                                  });
                              }];
        return;
    }
    if (self.fallbackMounted) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:fallbackMountPointPath()]];
    } else if (self.deviceLinkConnected) {
        [self autoMountFallbackIfNeeded];
    }
}

- (void)onImportKeybox:(id)sender {
    (void)sender;
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    [NSApp activateIgnoringOtherApps:YES];
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.title = @"Select Android Attestation Keybox (keybox.xml)";
    panel.message = @"Select your Android hardware attestation keybox XML file to enable App Mirroring.";
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = NO;
    panel.allowedContentTypes = @[UTTypeXML];
    [panel beginWithCompletionHandler:^(NSModalResponse result) {
        if (!self.loginWindow && !self.appcastWindow) {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        }
        if (result == NSModalResponseOK && panel.URL.path.length > 0) {
            [self sendDaemonCommand:@{
                @"cmd": @"import_keybox",
                @"path": panel.URL.path
            }];
        }
    }];
}

- (void)onClearKeybox:(id)sender {
    (void)sender;
    [self closeAppCastWindowAndStopDaemon:NO];
    [self sendDaemonCommand:@{@"cmd": @"clear_keybox"}];
}

- (void)onTriggerAppcastSetup:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"trigger_appcast_setup"}];
}

- (void)onRefreshAppList:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"list_apps"}];
}

- (void)onLaunchMirrorApp:(NSMenuItem *)sender {
    NSString *pkg = sender.representedObject;
    if (![pkg isKindOfClass:[NSString class]] || pkg.length == 0) return;
    [self sendDaemonCommand:@{
        @"cmd": @"start_appcast",
        @"package_name": pkg,
        @"width": @(864),
        @"height": @(1920),
        @"dpi": @(360)
    }];
}

- (void)onStopAppcast:(id)sender {
    (void)sender;
    [self closeAppCastWindowAndStopDaemon:YES];
}

- (void)onAppcastBack:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"appcast_back"}];
}

- (void)onAppcastSendClipboard:(id)sender {
    (void)sender;
    NSString *clip = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
    if (clip.length > 0) {
        [self sendDaemonCommand:@{@"cmd": @"appcast_clipboard", @"text": clip}];
    }
}

- (void)onQuit:(id)sender {
    (void)sender;
    [NSApp terminate:nil];
}

#pragma mark - Rust Daemon Bridge

- (void)startDaemon {
    NSString *resDir = [[NSBundle mainBundle] resourcePath];
    NSString *daemonPath = [resDir stringByAppendingPathComponent:@"relay-daemon"];
    NSString *macBridgePath = [resDir stringByAppendingPathComponent:@"RelayBridge"];

    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm isExecutableFileAtPath:daemonPath]) {
        daemonPath = @"./core/target/release/relay-daemon";
    }
    if (![fm isExecutableFileAtPath:macBridgePath]) {
        macBridgePath = @"./bridge/RelayBridge";
    }

    NSString *appSupport = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
    NSString *dataDir = [appSupport stringByAppendingPathComponent:@"Relay"];

    NSArray<NSString *> *daemonArgs = @[
        @"--data-dir", dataDir,
        @"--mac-bridge", macBridgePath,
        @"--webdav-port", @"48921"
    ];

    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:daemonPath];
    task.arguments = daemonArgs;
    NSPipe *inPipe = [NSPipe pipe];
    NSPipe *outPipe = [NSPipe pipe];
    task.standardInput = inPipe;
    task.standardOutput = outPipe;
    task.standardError = [NSFileHandle fileHandleWithStandardError];

    self.daemonTask = task;
    self.daemonStdin = inPipe.fileHandleForWriting;

    __weak typeof(self) weakSelf = self;
    outPipe.fileHandleForReading.readabilityHandler = ^(NSFileHandle *handle) {
        NSData *chunk = [handle availableData];
        if (chunk.length == 0) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf handleDaemonStdoutData:chunk];
        });
    };

    NSError *err = nil;
    if (![task launchAndReturnError:&err]) {
        NSLog(@"Relay failed to launch daemon %@: %@", daemonPath, err);
    }
}

- (void)sendDaemonCommand:(NSDictionary *)cmd {
    if (!self.daemonStdin) return;
    NSData *json = [NSJSONSerialization dataWithJSONObject:cmd options:0 error:nil];
    if (!json) return;
    NSMutableData *line = [json mutableCopy];
    [line appendBytes:"\n" length:1];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @try {
            [self.daemonStdin writeData:line];
        } @catch (NSException *ex) {
            NSLog(@"Relay writeData error: %@", ex);
        }
    });
}

- (void)handleDaemonStdoutData:(NSData *)chunk {
    [self.stdoutBuffer appendData:chunk];
    while (YES) {
        NSRange nl = [self.stdoutBuffer rangeOfData:[NSData dataWithBytes:"\n" length:1]
                                            options:0
                                              range:NSMakeRange(0, self.stdoutBuffer.length)];
        if (nl.location == NSNotFound) break;
        NSData *lineData = [self.stdoutBuffer subdataWithRange:NSMakeRange(0, nl.location)];
        [self.stdoutBuffer replaceBytesInRange:NSMakeRange(0, nl.location + 1) withBytes:NULL length:0];
        if (lineData.length == 0) continue;

        NSDictionary *ev = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:nil];
        if (![ev isKindOfClass:[NSDictionary class]]) continue;
        NSString *etype = ev[@"event"];
        if ([etype isEqualToString:@"status"]) {
            BOOL wasConnected = self.deviceLinkConnected;
            if ([ev[@"device_name"] isKindOfClass:[NSString class]]) {
                self.deviceName = ev[@"device_name"];
            }
            self.bleNearby = [ev[@"ble_nearby"] boolValue];
            self.deviceLinkConnected = [ev[@"devicelink_connected"] boolValue];
            self.rssi = [ev[@"rssi"] isKindOfClass:[NSNumber class]] ? ev[@"rssi"] : nil;
            self.batteryPercent = [ev[@"battery_percent"] isKindOfClass:[NSNumber class]] ? ev[@"battery_percent"] : nil;
            self.cellProvider = [ev[@"cell_provider"] isKindOfClass:[NSString class]] ? ev[@"cell_provider"] : nil;
            self.hotspotAvailable = [ev[@"hotspot_available"] boolValue];
            self.hotspotActive = [ev[@"hotspot_active"] boolValue];
            self.hotspotSsid = [ev[@"hotspot_ssid"] isKindOfClass:[NSString class]] ? ev[@"hotspot_ssid"] : nil;
            self.wifiShareAvailable = [ev[@"wifi_share_available"] boolValue];
            self.wifiShareSsid = [ev[@"wifi_share_ssid"] isKindOfClass:[NSString class]] ? ev[@"wifi_share_ssid"] : nil;
            if ([ev[@"webdav_url"] isKindOfClass:[NSString class]]) {
                self.webdavUrl = ev[@"webdav_url"];
            }
            self.busyAction = [ev[@"busy_action"] isKindOfClass:[NSString class]] ? ev[@"busy_action"] : nil;
            self.signedIn = [ev[@"signed_in"] boolValue];
            self.accountEmail = [ev[@"account_email"] isKindOfClass:[NSString class]] ? ev[@"account_email"] : nil;
            self.credentialCount = [ev[@"credential_count"] isKindOfClass:[NSNumber class]] ? [ev[@"credential_count"] integerValue] : 0;
            self.lastSyncUnix = [ev[@"last_sync_unix"] isKindOfClass:[NSNumber class]] ? ev[@"last_sync_unix"] : nil;
            self.keyboxLoaded = [ev[@"keybox_loaded"] boolValue];
            self.keyboxSummary = [ev[@"keybox_summary"] isKindOfClass:[NSString class]] ? ev[@"keybox_summary"] : nil;
            self.attestationSent = [ev[@"attestation_sent"] boolValue];
            self.appcastAvailable = [ev[@"appcast_available"] boolValue];
            self.appcastActive = [ev[@"appcast_active"] boolValue];
            [self updateStatusIcon];
            [self rebuildMenu];

            // Auto-refresh FileProvider or auto-mount WebDAV fallback when DeviceLink connects!
            if (self.deviceLinkConnected && !wasConnected) {
                if (self.fileProviderActive) {
                    [self signalFileProviderRoot];
                } else {
                    [self autoMountFallbackIfNeeded];
                }
            }
        } else if ([etype isEqualToString:@"notification_posted"]) {
            [self postNativeNotification:ev];
        } else if ([etype isEqualToString:@"notification_removed"]) {
            NSArray<NSString *> *keys = ev[@"keys"];
            if ([keys isKindOfClass:[NSArray class]]) {
                NSMutableArray<NSString *> *idsToRemove = [NSMutableArray array];
                for (NSString *k in keys) {
                    [self.seenNotificationKeys removeObject:k];
                    NSString *reqId = self.notifIdToKey[k];
                    if (reqId) {
                        [idsToRemove addObject:reqId];
                        [self.notifIdToKey removeObjectForKey:k];
                    }
                }
                if (idsToRemove.count > 0) {
                    [[UNUserNotificationCenter currentNotificationCenter] removeDeliveredNotificationsWithIdentifiers:idsToRemove];
                }
            }
        } else if ([etype isEqualToString:@"app_list"]) {
            NSArray *apps = ev[@"apps"];
            if ([apps isKindOfClass:[NSArray class]]) {
                self.phoneApps = apps;
                [self rebuildMenu];
            }
        } else if ([etype isEqualToString:@"appcast_started"]) {
            NSString *pkg = [ev[@"package_name"] isKindOfClass:[NSString class]] ? ev[@"package_name"] : @"App";
            uint16_t vport = (uint16_t)[ev[@"video_port"] unsignedIntValue];
            NSInteger vw = [ev[@"width"] integerValue];
            NSInteger vh = [ev[@"height"] integerValue];
            if (vport > 0) {
                [self openAppCastWindowForPackage:pkg videoPort:vport width:vw height:vh];
            }
        } else if ([etype isEqualToString:@"appcast_stopped"]) {
            [self closeAppCastWindowAndStopDaemon:NO];
        } else if ([etype isEqualToString:@"appcast_activity"]) {
            NSString *pkg = [ev[@"package_name"] isKindOfClass:[NSString class]] ? ev[@"package_name"] : @"";
            if (self.appcastWindow && pkg.length > 0) {
                self.appcastWindow.title = [NSString stringWithFormat:@"%@ — %@", self.deviceName, pkg];
            }
        } else if ([etype isEqualToString:@"appcast_clipboard"]) {
            NSString *txt = [ev[@"text"] isKindOfClass:[NSString class]] ? ev[@"text"] : nil;
            if (txt.length > 0) {
                NSPasteboard *pb = [NSPasteboard generalPasteboard];
                [pb clearContents];
                [pb setString:txt forType:NSPasteboardTypeString];
            }
        } else if ([etype isEqualToString:@"action_result"]) {
            BOOL ok = [ev[@"ok"] boolValue];
            NSString *msg = ev[@"message"] ?: @"";
            [self postLocalBanner:(ok ? self.deviceName : @"Relay Error") body:msg];
        } else if ([etype isEqualToString:@"log"]) {
            NSLog(@"[relay-daemon] %@", ev[@"message"]);
        }
    }
}

@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        RelayApp *delegate = [[RelayApp alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
