#import "RelayInternal.h"

@implementation RelayApp

- (instancetype)init {
    self = [super init];
    if (self) {
        _deviceName = @"Android Phone";
        _daemonWriteQueue = dispatch_queue_create("com.relay.daemon-write", DISPATCH_QUEUE_SERIAL);
        _stdoutBuffer = [NSMutableData data];
        _seenNotificationKeys = [NSMutableSet set];
        _notifIdToKey = [NSMutableDictionary dictionary];
        _appcastSockFd = -1;
        _phoneApps = @[];
        _appIconCache = [NSMutableDictionary dictionary];

        NSArray *savedRecents = [[NSUserDefaults standardUserDefaults] stringArrayForKey:kRecentAppsDefaultsKey];
        _recentPackages = savedRecents ? [savedRecents mutableCopy] : [NSMutableArray array];
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        _showMirrorControls = ([ud objectForKey:kShowControlsDefaultsKey] != nil) ? [ud boolForKey:kShowControlsDefaultsKey] : YES;

        _floatingPill = [[RelayFloatingPillController alloc] init];
        __weak typeof(self) weakSelf = self;
        _floatingPill.onBack = ^{
            [weakSelf onAppcastBack:nil];
        };
        _floatingPill.onClipboard = ^{
            [weakSelf onAppcastSendClipboard:nil];
        };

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
    NSArray<NSString *> *args = [[NSProcessInfo processInfo] arguments];
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL forceSetup = [args containsObject:@"--setup"];
    NSNumber *resumePage = [defaults objectForKey:kSetupResumePageDefaultsKey];
    NSString *acctPath = [relayDataDirPath() stringByAppendingPathComponent:@"account.json"];
    BOOL hasAccount = [[NSFileManager defaultManager] fileExistsAtPath:acctPath];
    BOOL completed = [defaults boolForKey:kSetupCompletedDefaultsKey];
    BOOL launchSetup = forceSetup || (resumePage != nil) || (!completed && !hasAccount);
    if (!completed && hasAccount && !forceSetup && resumePage == nil) {
        [defaults setBool:YES forKey:kSetupCompletedDefaultsKey];
    }

    // Never fire unsolicited system permission dialogs (Notifications / Bluetooth) before the
    // Setup Assistant appears; in Setup Mode, each permission is requested only when the user clicks Allow.
    [self setupNotificationCenterRequestAuth:!launchSetup];
    [self setupStatusItem];
    [self registerFileProviderDomain];
    [self startUniversalClipboardSync];
    [self startFocusDndSync];
    [self setupPowerAndNetworkObservers];

    BOOL bleAuthorized = ([CBManager authorization] == CBManagerAuthorizationAllowedAlways);
    BOOL deferBle = launchSetup && !bleAuthorized;
    [self startDaemonDeferBle:deferBle];

    self.setupAutoCheckedOnLaunch = YES;
    if (launchSetup) {
        NSInteger startPage = 0;
        if (!forceSetup && resumePage != nil) {
            startPage = [resumePage integerValue];
            if (startPage < 0 || startPage > 2) startPage = 0;
        }
        [self showSetupWizardStartingAtPage:startPage];
    }
}

/// Read ~/Library/DoNotDisturb/DB/Assertions.json directly in-process (requires Full Disk Access;
/// 0 timers, 0 subprocess spawns). Returns YES and sets *outFocused on success.
static BOOL readMacFocusDirectlyFromAssertionsJson(BOOL *outFocused) {
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/DoNotDisturb/DB/Assertions.json"];
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data || data.length == 0) return NO;
    NSError *err = nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
    if (err || ![obj isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *entries = obj[@"data"];
    if (![entries isKindOfClass:[NSArray class]]) return NO;
    BOOL active = NO;
    for (id item in entries) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSArray *records = item[@"storeAssertionRecords"];
        if ([records isKindOfClass:[NSArray class]] && records.count > 0) {
            active = YES;
            break;
        }
    }
    if (outFocused) *outFocused = active;
    return YES;
}

static void relayFocusFSEventsCallback(ConstFSEventStreamRef streamRef,
                                       void *clientCallBackInfo,
                                       size_t numEvents,
                                       void *eventPaths,
                                       const FSEventStreamEventFlags eventFlags[],
                                       const FSEventStreamEventId eventIds[]) {
    (void)streamRef;
    (void)eventFlags;
    (void)eventIds;
    RelayApp *app = (__bridge RelayApp *)clientCallBackInfo;
    if (!app || app.isTerminating) return;
    NSArray *paths = (__bridge NSArray *)eventPaths;
    BOOL assertionsChanged = NO;
    for (size_t i = 0; i < numEvents; i++) {
        NSString *p = [paths[i] isKindOfClass:[NSString class]] ? paths[i] : @"";
        if ([p hasSuffix:@"Assertions.json"] || [p hasSuffix:@"/DoNotDisturb/DB"]) {
            assertionsChanged = YES;
            break;
        }
    }
    if (assertionsChanged) {
        [app pollMacFocusStatusFromEvent:YES];
    }
}

- (void)startFocusDndSync {
    // Pure kernel event-driven Focus/DND sync using FSEventStream on ~/Library/DoNotDisturb/DB.
    // 0 timers, 0 wakeups/sec, 0.0% idle CPU & battery impact; reads Assertions.json directly
    // in-process when Full Disk Access is granted.
    self.dndShortcutQueue = dispatch_queue_create("com.relay.mac.dndShortcut", DISPATCH_QUEUE_SERIAL);
    NSString *dndDir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/DoNotDisturb/DB"];
    FSEventStreamContext ctx = {0, (__bridge void *)self, NULL, NULL, NULL};
    FSEventStreamRef stream = FSEventStreamCreate(
        kCFAllocatorDefault,
        relayFocusFSEventsCallback,
        &ctx,
        (__bridge CFArrayRef)@[dndDir],
        kFSEventStreamEventIdSinceNow,
        0.25,
        kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagFileEvents);
    if (stream) {
        FSEventStreamSetDispatchQueue(stream, dispatch_get_main_queue());
        FSEventStreamStart(stream);
        self.focusFSEventStream = stream;
    }
    [self refreshDndShortcutsAvailabilityWithCompletion:nil];
}

- (void)refreshDndShortcutsAvailabilityWithCompletion:(void (^)(void))completion {
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.executableURL = [NSURL fileURLWithPath:@"/usr/bin/shortcuts"];
        t.arguments = @[@"list"];
        NSPipe *out = [NSPipe pipe];
        t.standardOutput = out;
        t.standardError = [NSPipe pipe];
        BOOL ok = [t launchAndReturnError:nil];
        NSData *d = ok ? [out.fileHandleForReading readDataToEndOfFile] : nil;
        if (ok) [t waitUntilExit];
        NSString *txt = d ? ([[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"") : @"";
        BOOL hasOn = NO, hasOff = NO;
        for (NSString *line in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([trimmed isEqualToString:@"Relay DND On"]) hasOn = YES;
            if ([trimmed isEqualToString:@"Relay DND Off"]) hasOff = YES;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s) return;
            s.dndShortcutsChecked = YES;
            s.hasRelayDndOnShortcut = hasOn;
            s.hasRelayDndOffShortcut = hasOff;
            if (completion) completion();
        });
    });
}

- (void)handleObservedMacFocus:(BOOL)isFocused fromFSEvent:(BOOL)fromFSEvent {
    // Never let a read overwrite lastKnownMacFocused while a remote DND toggle is settling.
    if (CFAbsoluteTimeGetCurrent() < self.suppressMacFocusSyncUntil) return;
    if (self.lastKnownMacFocused == nil) {
        self.lastKnownMacFocused = @(isFocused);
        if (!fromFSEvent) return;
    } else if (isFocused == [self.lastKnownMacFocused boolValue]) {
        return;
    } else {
        self.lastKnownMacFocused = @(isFocused);
    }
    if (self.deviceLinkConnected && self.keyboxLoaded && !self.keyboxExpired) {
        [self sendDaemonCommand:@{@"cmd": @"send_dnd", @"active": @(isFocused)}];
    }
}

- (void)pollMacFocusStatus {
    [self pollMacFocusStatusFromEvent:NO];
}

- (void)pollMacFocusStatusFromEvent:(BOOL)fromFSEvent {
    if (!self.deviceLinkConnected || !self.keyboxLoaded || self.keyboxExpired) return;
    if (CFAbsoluteTimeGetCurrent() < self.suppressMacFocusSyncUntil) return;

    BOOL directFocused = NO;
    if (readMacFocusDirectlyFromAssertionsJson(&directFocused)) {
        [self handleObservedMacFocus:directFocused fromFSEvent:fromFSEvent];
    }
}

- (void)runDndShortcutNamed:(NSString *)shortcutName completion:(void (^)(void))completion {
    dispatch_queue_t q = self.dndShortcutQueue ?: dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
    dispatch_async(q, ^{
        NSTask *t = [[NSTask alloc] init];
        t.executableURL = [NSURL fileURLWithPath:@"/usr/bin/shortcuts"];
        t.arguments = @[@"run", shortcutName];
        t.standardOutput = [NSPipe pipe];
        t.standardError = [NSPipe pipe];
        if ([t launchAndReturnError:nil]) {
            [t waitUntilExit];
        }
        if (completion) {
            dispatch_async(dispatch_get_main_queue(), completion);
        }
    });
}

- (void)executeRemoteDndShortcutForActive:(BOOL)active {
    NSString *shortcutName = active ? @"Relay DND On" : @"Relay DND Off";
    NSUInteger seq = ++self.remoteDndApplySeq;
    // Safety cap while shortcut runs; cleared shortly after NSTask exits so fast
    // follow-up Mac toggles are never dropped.
    self.suppressMacFocusSyncUntil = CFAbsoluteTimeGetCurrent() + 5.0;
    self.lastKnownMacFocused = @(active);
    __weak typeof(self) weakSelf = self;
    [self runDndShortcutNamed:shortcutName completion:^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s || s.isTerminating) return;
            if (s.remoteDndApplySeq != seq) return;
            s.suppressMacFocusSyncUntil = 0;
            // Re-read real Assertions.json in case the user toggled Focus while the shortcut was settling.
            [s pollMacFocusStatus];
        });
    }];
}

- (void)applyRemoteDndStateToMac:(BOOL)active {
    // Seed baseline from Assertions.json if we haven't read it yet, avoiding a redundant shortcut run on connect.
    if (self.lastKnownMacFocused == nil) {
        BOOL directFocused = NO;
        if (readMacFocusDirectlyFromAssertionsJson(&directFocused)) {
            self.lastKnownMacFocused = @(directFocused);
        }
    }
    // Skip redundant write if Mac already matches this state.
    if (self.lastKnownMacFocused != nil && [self.lastKnownMacFocused boolValue] == active) {
        return;
    }
    BOOL available = active ? self.hasRelayDndOnShortcut : self.hasRelayDndOffShortcut;
    if (!available) {
        __weak typeof(self) weakSelf = self;
        [self refreshDndShortcutsAvailabilityWithCompletion:^{
            RelayApp *s = weakSelf;
            if (!s) return;
            BOOL nowAvailable = active ? s.hasRelayDndOnShortcut : s.hasRelayDndOffShortcut;
            if (!nowAvailable) return;
            if (s.lastKnownMacFocused != nil && [s.lastKnownMacFocused boolValue] == active) return;
            [s executeRemoteDndShortcutForActive:active];
        }];
        return;
    }
    [self executeRemoteDndShortcutForActive:active];
}

static BOOL relayIsSessionLockedOrAsleep(void) {
    if (CGDisplayIsAsleep(CGMainDisplayID())) return YES;
    CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
    if (!dict) return NO;
    BOOL locked = [((__bridge NSDictionary *)dict)[@"CGSSessionScreenIsLocked"] boolValue];
    CFRelease(dict);
    return locked;
}

- (void)setupPowerAndNetworkObservers {
    NSNotificationCenter *ws = [[NSWorkspace sharedWorkspace] notificationCenter];
    [ws addObserver:self
           selector:@selector(onSystemWillSleep:)
               name:NSWorkspaceWillSleepNotification
             object:nil];
    [ws addObserver:self
           selector:@selector(onSystemDidWake:)
               name:NSWorkspaceDidWakeNotification
             object:nil];
    [ws addObserver:self
           selector:@selector(onScreensDidWake:)
               name:NSWorkspaceScreensDidWakeNotification
             object:nil];

    NSDistributedNotificationCenter *dnc = [NSDistributedNotificationCenter defaultCenter];
    [dnc addObserver:self
            selector:@selector(onScreenLocked:)
                name:@"com.apple.screenIsLocked"
              object:nil];
    [dnc addObserver:self
            selector:@selector(onScreenUnlocked:)
                name:@"com.apple.screenIsUnlocked"
              object:nil];

    // Watch macOS Wi-Fi / network transitions (e.g. Hotspot <-> Wi-Fi or switching routers)
    // so Relay immediately resets backoff and reconnects instead of waiting for keepalive timeout.
    nw_path_monitor_t monitor = nw_path_monitor_create();
    self.pathMonitor = monitor;
    __weak typeof(self) weakSelf = self;
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        BOOL satisfied = (nw_path_get_status(path) == nw_path_status_satisfied);
        BOOL usesWifi = nw_path_uses_interface_type(path, nw_interface_type_wifi);
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *strongSelf = weakSelf;
            if (!strongSelf || strongSelf.isTerminating) return;
            if (!strongSelf.hasSeenInitialNetworkPath) {
                strongSelf.hasSeenInitialNetworkPath = YES;
                strongSelf.lastPathSatisfied = satisfied;
                strongSelf.lastPathUsesWifi = usesWifi;
                return;
            }
            BOOL changed = (satisfied != strongSelf.lastPathSatisfied) || (usesWifi != strongSelf.lastPathUsesWifi);
            strongSelf.lastPathSatisfied = satisfied;
            strongSelf.lastPathUsesWifi = usesWifi;
            if (!changed || strongSelf.daemonPaused || strongSelf.systemSleeping || strongSelf.screenLocked) return;
            if (satisfied && usesWifi && !strongSelf.deviceLinkConnected) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (weakSelf && !weakSelf.isTerminating && !weakSelf.deviceLinkConnected &&
                        !weakSelf.daemonPaused && !weakSelf.systemSleeping && !weakSelf.screenLocked) {
                        [weakSelf sendDaemonCommand:@{@"cmd": @"reconnect"}];
                    }
                });
            } else if (!satisfied && strongSelf.deviceLinkConnected) {
                [strongSelf sendDaemonCommand:@{@"cmd": @"reconnect"}];
            }
        });
    });
    nw_path_monitor_set_queue(monitor, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    nw_path_monitor_start(monitor);
}

- (NSString *)launchAgentPlistPath {
    NSString *home = NSHomeDirectory();
    return [home stringByAppendingPathComponent:@"Library/LaunchAgents/com.relay.mac.plist"];
}

- (BOOL)isLaunchAtLoginEnabled {
    if ([[NSFileManager defaultManager] fileExistsAtPath:[self launchAgentPlistPath]]) {
        return YES;
    }
    if (@available(macOS 13.0, *)) {
        SMAppServiceStatus st = [SMAppService mainAppService].status;
        return (st == SMAppServiceStatusEnabled || st == SMAppServiceStatusRequiresApproval);
    }
    return NO;
}

- (void)toggleLaunchAtLogin {
    BOOL enable = ![self isLaunchAtLoginEnabled];
    NSString *plistPath = [self launchAgentPlistPath];
    NSFileManager *fm = [NSFileManager defaultManager];

    if (enable) {
        BOOL registeredWithSM = NO;
        if (@available(macOS 13.0, *)) {
            NSError *err = nil;
            SMAppService *svc = [SMAppService mainAppService];
            if ([svc registerAndReturnError:&err]) {
                SMAppServiceStatus st = svc.status;
                if (st == SMAppServiceStatusEnabled || st == SMAppServiceStatusRequiresApproval) {
                    registeredWithSM = YES;
                }
            }
        }
        if (registeredWithSM) {
            [fm removeItemAtPath:plistPath error:nil];
        } else {
            // Fallback for ad-hoc signed builds: standard user LaunchAgent
            NSString *dir = [plistPath stringByDeletingLastPathComponent];
            [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
            NSDictionary *plist = @{
                @"Label": @"com.relay.mac",
                @"ProgramArguments": @[@"/usr/bin/open", bundlePath],
                @"RunAtLoad": @YES,
                @"LimitLoadToSessionType": @"Aqua"
            };
            [plist writeToFile:plistPath atomically:YES];
        }
    } else {
        if (@available(macOS 13.0, *)) {
            NSError *err = nil;
            [[SMAppService mainAppService] unregisterAndReturnError:&err];
        }
        [fm removeItemAtPath:plistPath error:nil];
    }
}

- (void)syncDaemonPausedStateWithResumeDelay:(NSTimeInterval)resumeDelay {
    BOOL shouldPause = self.systemSleeping || self.screenLocked;
    if (shouldPause) {
        self.resumeGeneration++;
        if (self.appcastActive || self.appcastWindow != nil) {
            [self closeAppCastWindowAndStopDaemon:YES];
        }
        if (!self.daemonPaused) {
            self.daemonPaused = YES;
            self.bleNearby = NO;
            self.deviceLinkConnected = NO;
            self.appcastAvailable = NO;
            self.appcastWaitTimedOut = NO;
            [self.appcastWaitTimer invalidate];
            self.appcastWaitTimer = nil;
            [self updateStatusIcon];
            [self updateClipboardPollTimerState];
            [self refreshPopoverUI];
            [self sendDaemonCommand:@{@"cmd": @"set_paused", @"paused": @YES}];
        }
        return;
    }

    if (!self.daemonPaused) return;
    NSUInteger gen = ++self.resumeGeneration;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(resumeDelay * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RelayApp *s = weakSelf;
        if (!s || s.isTerminating || s.resumeGeneration != gen) return;
        if (s.systemSleeping || s.screenLocked || relayIsSessionLockedOrAsleep()) {
            return;
        }
        s.daemonPaused = NO;
        [s sendDaemonCommand:@{@"cmd": @"set_paused", @"paused": @NO}];
    });
}

- (void)onSystemWillSleep:(NSNotification *)note {
    (void)note;
    self.systemSleeping = YES;
    [self syncDaemonPausedStateWithResumeDelay:0];
}

- (void)onSystemDidWake:(NSNotification *)note {
    (void)note;
    // Brief DarkWake / PowerChime Lock-Screen wakes leave the session locked or display asleep;
    // keep the daemon paused until the Mac is genuinely awake and unlocked.
    self.systemSleeping = NO;
    self.screenLocked = relayIsSessionLockedOrAsleep();
    [self syncDaemonPausedStateWithResumeDelay:2.0];
}

- (void)onScreensDidWake:(NSNotification *)note {
    (void)note;
    if (!self.daemonPaused) return;
    self.systemSleeping = NO;
    self.screenLocked = relayIsSessionLockedOrAsleep();
    [self syncDaemonPausedStateWithResumeDelay:1.5];
}

- (void)onScreenLocked:(NSNotification *)note {
    (void)note;
    self.screenLocked = YES;
    [self syncDaemonPausedStateWithResumeDelay:0];
}

- (void)onScreenUnlocked:(NSNotification *)note {
    (void)note;
    self.screenLocked = NO;
    self.systemSleeping = NO;
    [self syncDaemonPausedStateWithResumeDelay:1.0];
}

- (void)startUniversalClipboardSync {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    self.lastPasteboardChangeCount = pb.changeCount;
    self.lastSyncedClipboardText = [pb stringForType:NSPasteboardTypeString] ?: @"";
    [self updateClipboardPollTimerState];
}

- (void)updateClipboardPollTimerState {
    // Only poll NSPasteboard.changeCount while connected with a valid attestation keybox.
    // macOS has no pasteboard-change notification; pausing when disconnected keeps idle timers at 0.
    BOOL shouldPoll = (self.deviceLinkConnected && self.keyboxLoaded && !self.keyboxExpired) || (self.appcastWindow != nil);
    if (shouldPoll && !self.clipboardPollTimer) {
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        self.lastPasteboardChangeCount = pb.changeCount;
        __weak typeof(self) weakSelf = self;
        self.clipboardPollTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                                  repeats:YES
                                                                    block:^(NSTimer * _Nonnull t) {
            (void)t;
            [weakSelf pollLocalClipboard];
        }];
        self.clipboardPollTimer.tolerance = 0.5;
    } else if (!shouldPoll && self.clipboardPollTimer) {
        [self.clipboardPollTimer invalidate];
        self.clipboardPollTimer = nil;
    }
}

- (void)pollLocalClipboard {
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    NSInteger cc = pb.changeCount;
    if (cc == self.lastPasteboardChangeCount) return;
    self.lastPasteboardChangeCount = cc;

    // Respect password managers & transient clipboard markers
    NSArray<NSPasteboardType> *types = pb.types ?: @[];
    for (NSPasteboardType t in types) {
        if ([t isEqualToString:@"org.nspasteboard.ConcealedType"] ||
            [t isEqualToString:@"org.nspasteboard.TransientType"] ||
            [t isEqualToString:@"org.nspasteboard.AutoGeneratedType"] ||
            [t isEqualToString:@"com.agilebits.onepassword"]) {
            return;
        }
    }

    NSString *txt = [pb stringForType:NSPasteboardTypeString];
    if (txt.length == 0 || txt.length > 262144) return;
    if ([txt isEqualToString:self.lastSyncedClipboardText]) return;
    self.lastSyncedClipboardText = txt;

    if (self.deviceLinkConnected && self.keyboxLoaded) {
        [self sendDaemonCommand:@{@"cmd": @"send_clipboard", @"text": txt}];
    }
    if (self.appcastWindow != nil) {
        [self sendDaemonCommand:@{@"cmd": @"appcast_clipboard", @"text": txt}];
    }
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    self.isTerminating = YES;
    if (self.pathMonitor) {
        nw_path_monitor_cancel(self.pathMonitor);
        self.pathMonitor = nil;
    }
    [[[NSWorkspace sharedWorkspace] notificationCenter] removeObserver:self];
    [[NSDistributedNotificationCenter defaultCenter] removeObserver:self];
    [self.appcastWaitTimer invalidate];
    self.appcastWaitTimer = nil;
    if (self.focusFSEventStream) {
        FSEventStreamStop(self.focusFSEventStream);
        FSEventStreamInvalidate(self.focusFSEventStream);
        FSEventStreamRelease(self.focusFSEventStream);
        self.focusFSEventStream = NULL;
    }
    [self.clipboardPollTimer invalidate];
    self.clipboardPollTimer = nil;
    [self.floatingPill hideAnimated:NO];
    if (self.daemonTask && self.daemonTask.isRunning) {
        [self.daemonTask terminate];
    }
}

#pragma mark - App Icon Cache & Labels

- (NSString *)labelForPackage:(NSString *)pkg {
    if (pkg.length == 0) return @"App";
    for (NSDictionary *entry in self.phoneApps) {
        if ([entry[@"package_name"] isEqualToString:pkg]) {
            NSString *lbl = entry[@"label"];
            if (lbl.length > 0) return lbl;
        }
    }
    return pkg;
}

- (NSImage *)iconForPackage:(NSString *)pkg label:(NSString *)label size:(CGFloat)size {
    if (pkg.length == 0) {
        return fallbackAppIconForPackage(@"app", label ?: @"App", size);
    }
    NSImage *cached = self.appIconCache[pkg];
    if (cached) {
        return cached;
    }
    NSString *diskPath = cachedIconPathForPackage(pkg);
    if (diskPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:diskPath]) {
        NSImage *raw = [[NSImage alloc] initWithContentsOfFile:diskPath];
        if (raw && raw.isValid && raw.size.width > 0) {
            NSImage *rounded = roundedAppIconFromImage(raw, 48.0);
            if (rounded) {
                self.appIconCache[pkg] = rounded;
                return rounded;
            }
        }
    }
    return fallbackAppIconForPackage(pkg, label, size);
}

- (void)requestMissingIconsForCurrentApps {
    if (!self.appcastAvailable || self.phoneApps.count == 0) return;
    NSMutableArray<NSString *> *missing = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSDictionary *entry in self.phoneApps) {
        NSString *pkg = entry[@"package_name"] ?: @"";
        if (pkg.length == 0) continue;
        if (self.appIconCache[pkg]) continue;
        NSString *diskPath = cachedIconPathForPackage(pkg);
        if (diskPath && [fm fileExistsAtPath:diskPath]) {
            NSImage *raw = [[NSImage alloc] initWithContentsOfFile:diskPath];
            if (raw && raw.isValid && raw.size.width > 0) {
                NSImage *rounded = roundedAppIconFromImage(raw, 48.0);
                if (rounded) {
                    self.appIconCache[pkg] = rounded;
                    continue;
                }
            }
        }
        [missing addObject:pkg];
    }
    if (missing.count > 0) {
        [self sendDaemonCommand:@{@"cmd": @"fetch_icons", @"packages": missing}];
    }
}

#pragma mark - Native macOS FileProvider (Finder Locations Sidebar)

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
                                   NSLog(@"Relay FileProvider addDomain error: %@", error);
                               }
                               [strongSelf refreshPopoverUI];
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
    // Wake fileproviderd immediately if it entered exponential backoff while off-LAN.
    NSError *unreachableErr = [NSError errorWithDomain:NSFileProviderErrorDomain
                                                  code:NSFileProviderErrorServerUnreachable
                                              userInfo:nil];
    [mgr signalErrorResolved:unreachableErr completionHandler:^(NSError * _Nullable error) {
        (void)error;
    }];
    [mgr signalEnumeratorForContainerItemIdentifier:NSFileProviderWorkingSetContainerItemIdentifier
                                  completionHandler:^(NSError * _Nullable error) {
                                      if (error) {
                                          NSLog(@"Relay FileProvider signal WorkingSet error: %@", error);
                                      }
                                  }];
    [mgr signalEnumeratorForContainerItemIdentifier:NSFileProviderRootContainerItemIdentifier
                                  completionHandler:^(NSError * _Nullable error) {
                                      if (error) {
                                          NSLog(@"Relay FileProvider signal Root error: %@", error);
                                      }
                                  }];
}

#pragma mark - Native macOS Notification Center

- (void)setupNotificationCenterRequestAuth:(BOOL)requestAuth {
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
    [self refreshNotificationAuthStatus];
    if (requestAuth) {
        [self requestNotificationAuthorizationIfNeeded];
    }
}

- (void)refreshNotificationAuthStatus {
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    __weak typeof(self) weakSelf = self;
    [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings * _Nonnull settings) {
        UNAuthorizationStatus st = settings.authorizationStatus;
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s) return;
            BOOL changed = (s.notifAuthStatus != st);
            s.notifAuthStatus = st;
            if (changed) {
                if (s.setupWindow && s.setupPageIndex == 0) {
                    [s refreshSetupWizardUI];
                }
                if (s.statusPopover.isShown && s.popoverVC.showingSettings) {
                    [s.popoverVC reloadAll];
                }
            }
        });
    }];
}

- (void)requestNotificationAuthorizationIfNeeded {
    if (self.notifAuthRequested) return;
    self.notifAuthRequested = YES;
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    __weak typeof(self) weakSelf = self;
    [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge)
                          completionHandler:^(BOOL granted, NSError * _Nullable error) {
                              (void)granted;
                              if (error) {
                                  NSLog(@"Relay UNUserNotificationCenter auth error: %@", error);
                              }
                              [weakSelf refreshNotificationAuthStatus];
                          }];
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    (void)center;
    BOOL isInitial = [notification.request.content.userInfo[@"is_initial"] boolValue];
    if (isInitial) {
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
        } else if ([response.actionIdentifier isEqualToString:UNNotificationDefaultActionIdentifier]) {
            // Clicking the notification banner opens that notification directly in AppCast!
            NSString *pkg = [userInfo[@"package_name"] isKindOfClass:[NSString class]] ? userInfo[@"package_name"] : @"";
            NSString *appLabel = [userInfo[@"app_name"] isKindOfClass:[NSString class]] ? userInfo[@"app_name"] : @"";
            if (appLabel.length == 0 && pkg.length > 0) {
                appLabel = [self labelForPackage:pkg];
            }
            if (self.appcastAvailable) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [NSApp activateIgnoringOtherApps:YES];
                    [self launchAppWithPackage:(pkg.length > 0 ? pkg : @"notification")
                                         label:(appLabel.length > 0 ? appLabel : self.deviceName)
                               notificationKey:key];
                });
            }
        }
    }
    completionHandler();
}

- (nullable UNNotificationAttachment *)notificationAttachmentForPackage:(NSString *)pkg
                                                                appName:(NSString *)appName
                                                          largeIconPath:(nullable NSString *)largeIconPath
                                                          smallIconPath:(nullable NSString *)smallIconPath
                                                           stagedPathOut:(NSString * _Nullable * _Nullable)stagedPathOut {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSImage *sourceImg = nil;
    BOOL clipRounded = YES;

    // 1. Prefer Android notification's rich large icon (sender avatar / thumbnail) if provided.
    if (largeIconPath.length > 0 && [fm fileExistsAtPath:largeIconPath]) {
        sourceImg = [[NSImage alloc] initWithContentsOfFile:largeIconPath];
    }

    // 2. Otherwise use the full-color cached Android app launcher icon (from AppCast icon cache).
    NSString *appIconPath = pkg.length > 0 ? cachedIconPathForPackage(pkg) : nil;
    BOOL appIconCached = (appIconPath.length > 0 && [fm fileExistsAtPath:appIconPath]);
    if (!sourceImg && appIconCached) {
        sourceImg = [[NSImage alloc] initWithContentsOfFile:appIconPath];
    }

    // Request the full-color app icon in the background if we don't have it cached yet.
    if (pkg.length > 0 && !appIconCached && self.appcastAvailable) {
        [self sendDaemonCommand:@{@"cmd": @"fetch_icons", @"packages": @[pkg]}];
    }

    // 3. Fallback to Android's monochrome small notification icon badged on a colored squircle.
    if (!sourceImg && smallIconPath.length > 0 && [fm fileExistsAtPath:smallIconPath]) {
        NSImage *glyph = [[NSImage alloc] initWithContentsOfFile:smallIconPath];
        if (glyph) {
            sourceImg = badgedSmallGlyphImage(glyph, pkg.length > 0 ? pkg : appName, 128.0);
            clipRounded = NO;
        }
    }

    // 4. Final deterministic squircle initial fallback so phone notifications always have a clean icon.
    if (!sourceImg && (pkg.length > 0 || appName.length > 0)) {
        sourceImg = fallbackAppIconForPackage(pkg.length > 0 ? pkg : appName,
                                              appName.length > 0 ? appName : pkg,
                                              128.0);
        clipRounded = NO;
    }

    if (!sourceImg) return nil;
    NSData *png = pngDataFromNotificationImage(sourceImg, 128.0, clipRounded);
    if (png.length == 0) return nil;

    NSString *cachesDir = [NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES) firstObject];
    NSString *stageDir = [[cachesDir stringByAppendingPathComponent:@"Relay"]
                          stringByAppendingPathComponent:@"notif_attachments"];
    [fm createDirectoryAtPath:stageDir withIntermediateDirectories:YES attributes:nil error:nil];

    // UNUserNotificationCenter moves attachment files into its own container, so always write a unique copy.
    NSString *uniquePath = [stageDir stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"%@.png", [[NSUUID UUID] UUIDString]]];
    if (![png writeToFile:uniquePath atomically:YES]) {
        return nil;
    }
    NSError *attErr = nil;
    UNNotificationAttachment *att = [UNNotificationAttachment attachmentWithIdentifier:[[NSUUID UUID] UUIDString]
                                                                                   URL:[NSURL fileURLWithPath:uniquePath]
                                                                               options:nil
                                                                                 error:&attErr];
    if (!att) {
        [fm removeItemAtPath:uniquePath error:nil];
        return nil;
    }
    if (stagedPathOut) {
        *stagedPathOut = uniquePath;
    }
    return att;
}

- (void)postNativeNotification:(NSDictionary *)ev {
    NSString *key = ev[@"key"] ?: @"";
    NSString *pkg = [ev[@"package_name"] isKindOfClass:[NSString class]] ? ev[@"package_name"] : @"";
    NSString *appName = ev[@"app_name"] ?: self.deviceName;
    NSString *title = ev[@"title"] ?: @"";
    NSString *text = ev[@"text"] ?: @"";
    NSString *largeIconPath = [ev[@"large_icon_path"] isKindOfClass:[NSString class]] ? ev[@"large_icon_path"] : nil;
    NSString *smallIconPath = [ev[@"small_icon_path"] isKindOfClass:[NSString class]] ? ev[@"small_icon_path"] : nil;
    BOOL canReply = [ev[@"can_reply"] boolValue];
    NSNumber *replyIdx = ev[@"reply_action_index"] ?: @(0);
    BOOL isInitial = [ev[@"is_initial"] boolValue];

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
        @"package_name": pkg,
        @"app_name": appName,
        @"reply_action_index": replyIdx,
        @"is_initial": @(isInitial)
    };

    NSString *stagedPath = nil;
    UNNotificationAttachment *att = [self notificationAttachmentForPackage:pkg
                                                                   appName:appName
                                                             largeIconPath:largeIconPath
                                                             smallIconPath:smallIconPath
                                                              stagedPathOut:&stagedPath];
    if (att) {
        content.attachments = @[att];
    }

    NSString *reqId = key.length > 0 ? [NSString stringWithFormat:@"relay-%lu", (unsigned long)key.hash] : [[NSUUID UUID] UUIDString];
    if (key.length > 0) {
        self.notifIdToKey[key] = reqId;
    }
    UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:reqId content:content trigger:nil];
    [[UNUserNotificationCenter currentNotificationCenter] addNotificationRequest:req withCompletionHandler:^(NSError * _Nullable err) {
        (void)err;
        if (stagedPath.length > 0) {
            [[NSFileManager defaultManager] removeItemAtPath:stagedPath error:nil];
        }
    }];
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

#pragma mark - Status Bar Item & Unified Popover

- (void)setupStatusItem {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    NSStatusBarButton *btn = self.statusItem.button;
    if (btn) {
        btn.target = self;
        btn.action = @selector(onTogglePopover:);
    }

    self.popoverVC = [[RelayPopoverController alloc] initWithApp:self];
    self.statusPopover = [[NSPopover alloc] init];
    self.statusPopover.contentViewController = self.popoverVC;
    self.statusPopover.contentSize = NSMakeSize(kPopoverWidth, kPopoverHeight);
    self.statusPopover.behavior = NSPopoverBehaviorTransient;
    self.statusPopover.animates = YES;
    self.statusPopover.delegate = self;

    [self updateStatusIcon];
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

- (void)refreshPopoverUI {
    if (self.popoverVC.isViewLoaded) {
        [self.popoverVC reloadAll];
    }
}

- (void)onTogglePopover:(id)sender {
    (void)sender;
    if (self.statusPopover.isShown) {
        [self.statusPopover performClose:nil];
        return;
    }
    NSStatusBarButton *btn = self.statusItem.button;
    if (!btn) return;

    self.popoverVC.showingSettings = NO;
    [self refreshNotificationAuthStatus];
    [self.popoverVC reloadAll];
    [self.statusPopover showRelativeToRect:btn.bounds ofView:btn preferredEdge:NSRectEdgeMinY];
    [NSApp activateIgnoringOtherApps:YES];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.popoverVC focusSearchIfReady];
    });
}

- (void)popoverDidClose:(NSNotification *)notification {
    (void)notification;
    if (self.popoverVC.isViewLoaded) {
        self.popoverVC.showingSettings = NO;
        self.popoverVC.searchQuery = @"";
        self.popoverVC.searchField.stringValue = @"";
        self.popoverVC.clearSearchBtn.hidden = YES;
    }
}

#pragma mark - Actions

- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label {
    [self launchAppWithPackage:pkg label:label notificationKey:nil];
}

- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label notificationKey:(nullable NSString *)notifKey {
    if (pkg.length == 0 && notifKey.length == 0) return;

    // Persist recents (top 4) for real packages
    if (pkg.length > 0 && ![pkg isEqualToString:@"notification"]) {
        [self.recentPackages removeObject:pkg];
        [self.recentPackages insertObject:pkg atIndex:0];
        if (self.recentPackages.count > 4) {
            [self.recentPackages removeObjectsInRange:NSMakeRange(4, self.recentPackages.count - 4)];
        }
        [[NSUserDefaults standardUserDefaults] setObject:self.recentPackages forKey:kRecentAppsDefaultsKey];
    }

    NSSize winSz = self.appcastWindow ? self.appcastWindow.contentView.bounds.size : [self preferredAppCastWindowSize];
    CGFloat scale = self.appcastWindow ? self.appcastWindow.backingScaleFactor : [NSScreen mainScreen].backingScaleFactor;
    int reqW = 848, reqH = 1440, reqDpi = 330;
    [self computeStreamParamsForWindowSize:winSz backingScale:scale outWidth:&reqW outHeight:&reqH outDpi:&reqDpi];

    BOOL alreadyStreaming = (self.appcastWindow != nil && self.appcastFirstFrameReceived);
    [self ensureAppCastWindowForPackage:pkg label:label width:reqW height:reqH];
    if (alreadyStreaming) {
        [self showStreamToast:[NSString stringWithFormat:@"Switched to %@", label.length > 0 ? label : pkg]];
    }

    NSMutableDictionary *cmd = [@{
        @"cmd": @"start_appcast",
        @"package_name": pkg ?: @"",
        @"width": @(reqW),
        @"height": @(reqH),
        @"dpi": @(reqDpi)
    } mutableCopy];
    if (notifKey.length > 0) {
        cmd[@"notification_key"] = notifKey;
    }
    [self sendDaemonCommand:cmd];
}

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
    if (self.deviceLinkConnected && self.fileProviderActive) {
        [self signalFileProviderRoot];
    }
}

- (void)onReconnect:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"reconnect"}];
}

- (void)onSelectDevice:(nullable NSString *)deviceName {
    if (deviceName.length > 0) {
        [self sendDaemonCommand:@{@"cmd": @"select_device", @"device_name": deviceName}];
    } else {
        [self sendDaemonCommand:@{@"cmd": @"select_device", @"device_name": [NSNull null]}];
    }
}

- (void)onOpenFinderFiles:(id)sender {
    (void)sender;
    if (!self.fileProviderActive) return;
    if (self.deviceLinkConnected) {
        [self signalFileProviderRoot];
    }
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
        if (!self.loginWindow && !self.appcastWindow && !self.setupWindow) {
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

- (void)onToggleKeyboxAutoUpdate:(id)sender {
    (void)sender;
    BOOL next = !self.keyboxAutoUpdate;
    self.keyboxAutoUpdate = next;
    [self refreshPopoverUI];
    [self sendDaemonCommand:@{@"cmd": @"set_keybox_auto_update", @"enabled": @(next)}];
}

- (void)onUpdateKeyboxNow:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"update_keybox_now"}];
}

- (void)onTriggerAppcastSetup:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"trigger_appcast_setup"}];
}

- (void)onRefreshAppList:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"list_apps"}];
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
    if (!self.appcastWindow) return;
    // Only paste what is already on the synced clipboard (Ctrl+V: KEYCODE_CTRL_LEFT=113 + KEYCODE_V=50).
    [self sendDaemonCommand:@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(0)}];
    [self sendDaemonCommand:@{@"cmd": @"appcast_key", @"keycode": @(50),  @"action": @(0)}];
    [self sendDaemonCommand:@{@"cmd": @"appcast_key", @"keycode": @(50),  @"action": @(1)}];
    [self sendDaemonCommand:@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(1)}];
}

- (void)onQuit:(id)sender {
    (void)sender;
    [NSApp terminate:nil];
}

#pragma mark - Rust Daemon Bridge

- (void)startDaemon {
    BOOL deferBle = (self.setupWindow != nil && !self.daemonBleEnabled) ||
                    ([CBManager authorization] != CBManagerAuthorizationAllowedAlways && self.setupWindow != nil);
    [self startDaemonDeferBle:deferBle];
}

- (void)startDaemonDeferBle:(BOOL)deferBle {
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

    NSString *dataDir = relayDataDirPath();
    NSMutableArray<NSString *> *daemonArgs = [@[
        @"--data-dir", dataDir,
        @"--mac-bridge", macBridgePath,
        @"--webdav-port", @"48921"
    ] mutableCopy];
    if (deferBle) {
        [daemonArgs addObject:@"--defer-ble"];
    }
    self.daemonBleEnabled = !deferBle;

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

    task.terminationHandler = ^(NSTask *t) {
        (void)t;
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *strongSelf = weakSelf;
            if (!strongSelf || strongSelf.isTerminating) return;
            NSLog(@"Relay daemon exited unexpectedly; restarting in 2s...");
            strongSelf.bleNearby = NO;
            strongSelf.deviceLinkConnected = NO;
            strongSelf.appcastAvailable = NO;
            [strongSelf updateStatusIcon];
            [strongSelf refreshPopoverUI];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (weakSelf && !weakSelf.isTerminating) {
                    [weakSelf startDaemon];
                }
            });
        });
    };

    NSError *err = nil;
    if (![task launchAndReturnError:&err]) {
        NSLog(@"Relay failed to launch daemon %@: %@", daemonPath, err);
    }
}

- (void)sendDaemonCommand:(NSDictionary *)cmd {
    NSFileHandle *stdinHandle = self.daemonStdin;
    if (!stdinHandle) return;
    NSData *json = [NSJSONSerialization dataWithJSONObject:cmd options:0 error:nil];
    if (!json) return;
    NSMutableData *line = [json mutableCopy];
    [line appendBytes:"\n" length:1];
    dispatch_async(self.daemonWriteQueue, ^{
        @try {
            [stdinHandle writeData:line];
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
            self.lanConnecting = [ev[@"lan_connecting"] boolValue];
            self.phoneWifiConnected = [ev[@"phone_wifi_connected"] isKindOfClass:[NSNumber class]] ? ev[@"phone_wifi_connected"] : nil;
            self.rssi = [ev[@"rssi"] isKindOfClass:[NSNumber class]] ? ev[@"rssi"] : nil;
            self.batteryPercent = [ev[@"battery_percent"] isKindOfClass:[NSNumber class]] ? ev[@"battery_percent"] : nil;
            self.cellProvider = [ev[@"cell_provider"] isKindOfClass:[NSString class]] ? ev[@"cell_provider"] : nil;
            self.hotspotAvailable = [ev[@"hotspot_available"] boolValue];
            self.hotspotActive = [ev[@"hotspot_active"] boolValue];
            self.hotspotSsid = [ev[@"hotspot_ssid"] isKindOfClass:[NSString class]] ? ev[@"hotspot_ssid"] : nil;
            self.wifiShareAvailable = [ev[@"wifi_share_available"] boolValue];
            self.wifiShareSsid = [ev[@"wifi_share_ssid"] isKindOfClass:[NSString class]] ? ev[@"wifi_share_ssid"] : nil;
            self.busyAction = [ev[@"busy_action"] isKindOfClass:[NSString class]] ? ev[@"busy_action"] : nil;
            self.signedIn = [ev[@"signed_in"] boolValue];
            self.accountEmail = [ev[@"account_email"] isKindOfClass:[NSString class]] ? ev[@"account_email"] : nil;
            self.credentialCount = [ev[@"credential_count"] isKindOfClass:[NSNumber class]] ? [ev[@"credential_count"] integerValue] : 0;
            self.lastSyncUnix = [ev[@"last_sync_unix"] isKindOfClass:[NSNumber class]] ? ev[@"last_sync_unix"] : nil;
            self.keyboxLoaded = [ev[@"keybox_loaded"] boolValue];
            self.keyboxSummary = [ev[@"keybox_summary"] isKindOfClass:[NSString class]] ? ev[@"keybox_summary"] : nil;
            self.keyboxExpired = [ev[@"keybox_expired"] boolValue];
            self.keyboxRevoked = [ev[@"keybox_revoked"] boolValue];
            self.keyboxExpiresAt = [ev[@"keybox_expires_at"] isKindOfClass:[NSString class]] ? ev[@"keybox_expires_at"] : nil;
            self.keyboxAutoUpdate = [ev[@"keybox_auto_update"] boolValue];
            self.attestationSent = [ev[@"attestation_sent"] boolValue];
            self.appcastAvailable = [ev[@"appcast_available"] boolValue];
            self.appcastActive = [ev[@"appcast_active"] boolValue];
            self.availableDevices = [ev[@"available_devices"] isKindOfClass:[NSArray class]] ? ev[@"available_devices"] : @[];
            self.preferredDevice = [ev[@"preferred_device"] isKindOfClass:[NSString class]] ? ev[@"preferred_device"] : nil;

            // Bound the "Loading apps…" spinner so it never spins forever if AppCast isn't offered.
            if (self.deviceLinkConnected && self.keyboxLoaded && !self.keyboxExpired && !self.appcastAvailable && self.phoneApps.count == 0) {
                if (!self.appcastWaitTimer && !self.appcastWaitTimedOut) {
                    __weak typeof(self) weakSelf = self;
                    self.appcastWaitTimer = [NSTimer scheduledTimerWithTimeInterval:25.0 repeats:NO block:^(NSTimer * _Nonnull t) {
                        (void)t;
                        RelayApp *s = weakSelf;
                        if (!s) return;
                        s.appcastWaitTimer = nil;
                        if (s.deviceLinkConnected && !s.appcastAvailable && s.phoneApps.count == 0) {
                            s.appcastWaitTimedOut = YES;
                            [s refreshPopoverUI];
                        }
                    }];
                }
            } else {
                [self.appcastWaitTimer invalidate];
                self.appcastWaitTimer = nil;
                if (self.appcastAvailable || !self.deviceLinkConnected || self.keyboxExpired) {
                    self.appcastWaitTimedOut = NO;
                }
            }

            if (wasConnected && !self.deviceLinkConnected && self.appcastWindow != nil) {
                [self closeAppCastWindowAndStopDaemon:NO];
            }

            [self updateStatusIcon];
            [self updateAppCastHeaderTitle];
            [self updateClipboardPollTimerState];
            [self refreshPopoverUI];

            if (self.signedIn) {
                self.setupSignInPending = NO;
            }
            if (self.setupWindow) {
                [self refreshSetupWizardUI];
            }

            if (self.deviceLinkConnected && !wasConnected) {
                // Seed initial Mac Focus baseline once when DeviceLink comes online.
                if (self.lastKnownMacFocused == nil) {
                    [self pollMacFocusStatus];
                }
                if (self.fileProviderActive) {
                    // Wait ~2.5s after TCP connect so Remote DeviceLink services (QuickAccessService)
                    // finish advertising before fileproviderd re-enumerates the working set & root.
                    __weak typeof(self) weakSelf = self;
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        if (weakSelf && weakSelf.deviceLinkConnected && weakSelf.fileProviderActive) {
                            [weakSelf signalFileProviderRoot];
                        }
                    });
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
                [self refreshPopoverUI];
                [self requestMissingIconsForCurrentApps];
            }
        } else if ([etype isEqualToString:@"app_icon"]) {
            NSString *pkg = [ev[@"package_name"] isKindOfClass:[NSString class]] ? ev[@"package_name"] : nil;
            NSString *path = [ev[@"path"] isKindOfClass:[NSString class]] ? ev[@"path"] : nil;
            if (pkg.length > 0 && path.length > 0) {
                NSImage *raw = [[NSImage alloc] initWithContentsOfFile:path];
                if (raw && raw.isValid && raw.size.width > 0) {
                    NSImage *rounded = roundedAppIconFromImage(raw, 48.0);
                    if (rounded) {
                        self.appIconCache[pkg] = rounded;
                        [self.popoverVC updateIconForPackage:pkg];
                        if ([pkg isEqualToString:self.appcastPackage] && self.appcastConnectingIcon) {
                            self.appcastConnectingIcon.image = rounded;
                        }
                    }
                }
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
                self.appcastPackage = pkg;
                self.appcastAppLabel = [self labelForPackage:pkg];
                self.appcastConnectingIcon.image = [self iconForPackage:pkg label:self.appcastAppLabel size:48.0];
                [self updateAppCastHeaderTitle];
            }
        } else if ([etype isEqualToString:@"appcast_clipboard"] || [etype isEqualToString:@"clipboard_received"]) {
            NSString *txt = [ev[@"text"] isKindOfClass:[NSString class]] ? ev[@"text"] : nil;
            if (txt.length > 0 && ![txt isEqualToString:self.lastSyncedClipboardText]) {
                self.lastSyncedClipboardText = txt;
                NSPasteboard *pb = [NSPasteboard generalPasteboard];
                [pb clearContents];
                [pb setString:txt forType:NSPasteboardTypeString];
                self.lastPasteboardChangeCount = pb.changeCount;
            }
        } else if ([etype isEqualToString:@"dnd_received"]) {
            BOOL active = [ev[@"active"] boolValue];
            [self applyRemoteDndStateToMac:active];
        } else if ([etype isEqualToString:@"action_result"]) {
            BOOL ok = [ev[@"ok"] boolValue];
            NSString *action = [ev[@"action"] isKindOfClass:[NSString class]] ? ev[@"action"] : @"";
            NSString *msg = ev[@"message"] ?: @"";
            if (!ok && [action isEqualToString:@"start_appcast"] && !self.appcastFirstFrameReceived) {
                [self closeAppCastWindowAndStopDaemon:NO];
            }
            BOOL isAppAction = ([action isEqualToString:@"google_login"] ||
                                [action isEqualToString:@"google_sign_out"] ||
                                [action isEqualToString:@"sync_credentials"] ||
                                [action isEqualToString:@"import_keybox"] ||
                                [action isEqualToString:@"update_keybox"] ||
                                [action isEqualToString:@"clear_keybox"]);
            NSString *bannerTitle = ok ? (isAppAction ? @"Relay" : self.deviceName) : @"Relay Error";
            [self postLocalBanner:bannerTitle body:msg];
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
