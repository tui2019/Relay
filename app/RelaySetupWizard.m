#import "RelayInternal.h"

@implementation RelayApp (SetupWizard)

#pragma mark - Setup Assistant Wizard

BOOL relayHasFullDiskAccess(void) {
    NSString *assertions = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/DoNotDisturb/DB/Assertions.json"];
    int fd = open(assertions.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        return YES;
    }
    if (errno == ENOENT) {
        NSString *dirPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/DoNotDisturb/DB"];
        DIR *dir = opendir(dirPath.fileSystemRepresentation);
        if (dir != NULL) {
            closedir(dir);
            return YES;
        }
    }
    return NO;
}

void relayOpenNotificationsSettings(void) {
    NSString *urlStr = @"x-apple.systempreferences:com.apple.preference.notifications";
    if (@available(macOS 13.0, *)) {
        urlStr = @"x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=com.relay.mac";
    }
    NSURL *url = [NSURL URLWithString:urlStr];
    if (url) {
        [[NSWorkspace sharedWorkspace] openURL:url];
    }
}

static NSString *relayDaemonExecutablePath(void) {
    NSString *resDir = [[NSBundle mainBundle] resourcePath];
    NSString *daemonPath = [resDir stringByAppendingPathComponent:@"relay-daemon"];
    if ([[NSFileManager defaultManager] isExecutableFileAtPath:daemonPath]) {
        return daemonPath;
    }
    return @"./core/target/release/relay-daemon";
}

/// Verify macOS Application Firewall permission against the EXACT current code signature / CDHash
/// of `relay-daemon` in `/Library/Preferences/com.apple.alf.plist` using Security.framework.
/// Note: `socketfilterfw --getappblocked <path>` only checks the file path and falsely reports
/// "permitted" after an app update changes an ad-hoc binary's CDHash; evaluating `reqdata` via
/// `SecStaticCodeCheckValidity` matches what macOS's actual firewall kernel check enforces.
static RelayFirewallState checkDaemonFirewallStateDirectly(NSString *daemonPath) {
    NSDictionary *alf = [NSDictionary dictionaryWithContentsOfFile:@"/Library/Preferences/com.apple.alf.plist"];
    if (![alf isKindOfClass:[NSDictionary class]]) {
        return RelayFirewallUnknown;
    }
    NSInteger globalState = [alf[@"globalstate"] integerValue];
    if (globalState == 0) {
        return RelayFirewallOff;
    }
    if (globalState >= 2) {
        return RelayFirewallBlocked;
    }

    NSURL *binURL = [NSURL fileURLWithPath:daemonPath];
    SecStaticCodeRef staticCode = NULL;
    if (SecStaticCodeCreateWithPath((__bridge CFURLRef)binURL, kSecCSDefaultFlags, &staticCode) != errSecSuccess || !staticCode) {
        return RelayFirewallNotPrompted;
    }

    RelayFirewallState result = RelayFirewallNotPrompted;
    NSArray *apps = alf[@"applications"];
    if ([apps isKindOfClass:[NSArray class]]) {
        for (id entry in apps) {
            if (![entry isKindOfClass:[NSDictionary class]]) continue;
            NSData *reqData = entry[@"reqdata"];
            if (![reqData isKindOfClass:[NSData class]] || reqData.length == 0) continue;
            SecRequirementRef req = NULL;
            if (SecRequirementCreateWithData((__bridge CFDataRef)reqData, kSecCSDefaultFlags, &req) == errSecSuccess && req) {
                OSStatus match = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, req);
                CFRelease(req);
                if (match == errSecSuccess) {
                    NSInteger st = [entry[@"state"] integerValue];
                    result = (st == 0) ? RelayFirewallAllowed : RelayFirewallBlocked;
                    break;
                }
            }
        }
    }
    CFRelease(staticCode);
    return result;
}

- (void)enableDaemonBleNow {
    if (self.daemonBleEnabled) return;
    self.daemonBleEnabled = YES;
    [self sendDaemonCommand:@{@"cmd": @"enable_ble"}];
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    (void)central;
    if ([CBManager authorization] == CBManagerAuthorizationAllowedAlways) {
        [self enableDaemonBleNow];
    }
    if (self.setupWindow && self.setupPageIndex == 0) {
        [self refreshSetupWizardUI];
    }
}

- (void)refreshFirewallStateAsync {
    if (self.setupFirewallCheckInFlight) return;
    self.setupFirewallCheckInFlight = YES;
    NSString *daemonPath = relayDaemonExecutablePath();
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        RelayFirewallState nextState = checkDaemonFirewallStateDirectly(daemonPath);
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) s = weakSelf;
            if (!s) return;
            s.setupFirewallCheckInFlight = NO;
            BOOL changed = (s.setupFirewallState != nextState);
            s.setupFirewallState = nextState;
            if ((nextState == RelayFirewallAllowed || nextState == RelayFirewallOff) && s.setupFirewallProbeSent) {
                s.setupFirewallProbeSent = NO;
                [s sendDaemonCommand:@{@"cmd": @"stop_firewall_probe"}];
            }
            if (changed && s.setupWindow && s.setupPageIndex == 0) {
                [s refreshSetupWizardUI];
            }
        });
    });
}

- (void)refreshSetupPermissionsNow {
    if ([CBManager authorization] == CBManagerAuthorizationAllowedAlways) {
        [self enableDaemonBleNow];
    }
    [self refreshNotificationAuthStatus];
    [self refreshFirewallStateAsync];
    if (self.setupWindow && self.setupPageIndex == 0) {
        [self refreshSetupWizardUI];
    }
}

- (void)startSetupPermPollTimerIfNeeded {
    if (self.setupPageIndex != 0 || !self.setupWindow) {
        [self.setupPermPollTimer invalidate];
        self.setupPermPollTimer = nil;
        return;
    }
    if (!self.setupPermPollTimer) {
        __weak typeof(self) weakSelf = self;
        self.setupPermPollTimer = [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
            (void)timer;
            RelayApp *s = weakSelf;
            if (!s || !s.setupWindow || s.setupPageIndex != 0) {
                [timer invalidate];
                return;
            }
            [s refreshSetupPermissionsNow];
        }];
    }
}

- (void)showSetupWizardStartingAtPage:(NSInteger)page {
    if (page < 0 || page > 2) page = 0;
    self.setupPageIndex = page;
    self.setupFirewallProbeSent = NO;
    [[NSUserDefaults standardUserDefaults] setObject:@(page) forKey:kSetupResumePageDefaultsKey];

    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    if (self.setupWindow) {
        [self refreshSetupWizardUI];
        [self startSetupPermPollTimerIfNeeded];
        [self refreshSetupPermissionsNow];
        [self.setupWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        return;
    }

    const CGFloat winW = 540.0;
    const CGFloat winH = 596.0;
    NSRect frame = NSMakeRect(0, 0, winW, winH);
    NSWindow *win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskFullSizeContentView)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    win.title = @"Relay Setup Assistant";
    win.titleVisibility = NSWindowTitleHidden;
    win.titlebarAppearsTransparent = YES;
    win.movableByWindowBackground = YES;
    win.opaque = NO;
    win.backgroundColor = [NSColor clearColor];
    win.hasShadow = YES;
    win.releasedWhenClosed = NO;
    win.delegate = self;
    [win standardWindowButton:NSWindowMiniaturizeButton].hidden = YES;
    [win standardWindowButton:NSWindowZoomButton].hidden = YES;
    [win center];

    NSVisualEffectView *fx = [[NSVisualEffectView alloc] initWithFrame:frame];
    fx.material = NSVisualEffectMaterialPopover;
    fx.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    fx.state = NSVisualEffectStateActive;
    fx.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    win.contentView = fx;

    NSView *root = [[RelayFlippedView alloc] initWithFrame:frame];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [fx addSubview:root];

    // Dynamic page content host (above footer)
    const CGFloat footerH = 62.0;
    NSView *contentHost = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(0, 0, winW, winH - footerH)];
    contentHost.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [root addSubview:contentHost];
    self.setupContentHost = contentHost;

    // Hairline divider above footer
    NSView *sep = [[NSView alloc] initWithFrame:NSMakeRect(0, winH - footerH, winW, 1.0)];
    sep.wantsLayer = YES;
    sep.layer.backgroundColor = [NSColor.separatorColor colorWithAlphaComponent:0.55].CGColor;
    [root addSubview:sep];

    // Footer buttons & step dots
    NSButton *backBtn = [NSButton buttonWithTitle:@"Back" target:self action:@selector(onSetupBack:)];
    backBtn.frame = NSMakeRect(24, winH - footerH + 17, 102, 28);
    backBtn.bezelStyle = NSBezelStyleRounded;
    backBtn.controlSize = NSControlSizeRegular;
    [root addSubview:backBtn];
    self.setupBackButton = backBtn;

    NSView *dotsHost = [[RelayFlippedView alloc] initWithFrame:NSMakeRect((winW - 64) / 2.0, winH - footerH + 28, 64, 8)];
    [root addSubview:dotsHost];
    self.setupDotsHost = dotsHost;

    NSButton *nextBtn = [NSButton buttonWithTitle:@"Continue" target:self action:@selector(onSetupNext:)];
    nextBtn.frame = NSMakeRect(winW - 24 - 122, winH - footerH + 17, 122, 28);
    nextBtn.bezelStyle = NSBezelStyleRounded;
    nextBtn.controlSize = NSControlSizeRegular;
    nextBtn.keyEquivalent = @"\r";
    [root addSubview:nextBtn];
    self.setupNextButton = nextBtn;

    self.setupWindow = win;
    [self refreshSetupWizardUI];
    [self startSetupPermPollTimerIfNeeded];
    [self refreshSetupPermissionsNow];

    [win makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)closeSetupWizardMarkingCompleted:(BOOL)completed openPopover:(BOOL)openPopover {
    [self.setupPermPollTimer invalidate];
    self.setupPermPollTimer = nil;
    self.setupBleRequester = nil;
    self.setupSignInPending = NO;
    if (self.setupFirewallProbeSent) {
        self.setupFirewallProbeSent = NO;
        [self sendDaemonCommand:@{@"cmd": @"stop_firewall_probe"}];
    }

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults removeObjectForKey:kSetupResumePageDefaultsKey];
    if (completed) {
        [defaults setBool:YES forKey:kSetupCompletedDefaultsKey];
    }

    if (self.setupWindow) {
        NSWindow *w = self.setupWindow;
        self.setupWindow = nil;
        self.setupContentHost = nil;
        self.setupBackButton = nil;
        self.setupNextButton = nil;
        self.setupDotsHost = nil;
        w.delegate = nil;
        [w orderOut:nil];
    }

    if (!self.loginWindow && !self.appcastWindow) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    }

    // Resume normal background discovery & notifications once setup closes
    [self enableDaemonBleNow];
    [self requestNotificationAuthorizationIfNeeded];

    if (openPopover) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.statusPopover.isShown) {
                [self onTogglePopover:nil];
            }
        });
    }
}

- (NSView *)makeTintedIconBadgeWithFrame:(NSRect)frame
                            cornerRadius:(CGFloat)radius
                              borderWidth:(CGFloat)borderWidth
                                   symbol:(NSString *)symbolName
                                pointSize:(CGFloat)ptSize
                                tintColor:(NSColor *)tint {
    NSView *badge = [[RelayFlippedView alloc] initWithFrame:frame];
    badge.wantsLayer = YES;
    badge.layer.cornerRadius = radius;
    badge.layer.cornerCurve = kCACornerCurveContinuous;
    badge.layer.backgroundColor = [tint colorWithAlphaComponent:0.15].CGColor;
    if (borderWidth > 0.0) {
        badge.layer.borderWidth = borderWidth;
        badge.layer.borderColor = [tint colorWithAlphaComponent:0.28].CGColor;
    }
    NSImage *img = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:@""];
    img = [img imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:ptSize weight:NSFontWeightMedium]];
    CGFloat inset = floor(MIN(frame.size.width, frame.size.height) * 0.18);
    NSImageView *iv = [[NSImageView alloc] initWithFrame:NSMakeRect(inset, inset, frame.size.width - inset * 2, frame.size.height - inset * 2)];
    iv.image = img;
    iv.imageScaling = NSImageScaleProportionallyDown;
    iv.contentTintColor = tint;
    [badge addSubview:iv];
    return badge;
}

- (NSView *)makeSetupHeroBadgeWithSymbol:(NSString *)symbolName tintColor:(NSColor *)tint {
    return [self makeTintedIconBadgeWithFrame:NSMakeRect((540.0 - 78.0) / 2.0, 34, 78, 78)
                                 cornerRadius:20.0
                                  borderWidth:1.0
                                       symbol:symbolName
                                    pointSize:36.0
                                    tintColor:tint];
}

- (NSView *)makeSetupCardAtY:(CGFloat)y height:(CGFloat)h {
    NSView *card = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(42, y, 456, h)];
    card.wantsLayer = YES;
    card.layer.cornerRadius = 12.0;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.layer.backgroundColor = [NSColor.labelColor colorWithAlphaComponent:0.048].CGColor;
    card.layer.borderWidth = 0.75;
    card.layer.borderColor = [NSColor.labelColor colorWithAlphaComponent:0.09].CGColor;
    return card;
}

- (NSView *)makeSetupPermissionRowAtY:(CGFloat)y
                               symbol:(NSString *)symbol
                            iconColor:(NSColor *)iconColor
                                title:(NSString *)title
                             optional:(BOOL)optional
                             subtitle:(NSString *)subtitle
                              granted:(BOOL)granted
                           grantedTxt:(NSString *)grantedTxt
                          actionTitle:(NSString *)actionTitle
                        actionPrimary:(BOOL)actionPrimary
                               action:(SEL)action {
    NSView *card = [self makeSetupCardAtY:y height:68.0];
    [card addSubview:[self makeTintedIconBadgeWithFrame:NSMakeRect(14, 15, 38, 38)
                                           cornerRadius:10.0
                                            borderWidth:0.0
                                                 symbol:symbol
                                              pointSize:17.0
                                              tintColor:iconColor]];

    NSMutableAttributedString *titleAttr = [[NSMutableAttributedString alloc]
        initWithString:title
            attributes:@{
                NSFontAttributeName: [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold],
                NSForegroundColorAttributeName: [NSColor labelColor],
            }];
    if (optional) {
        [titleAttr appendAttributedString:[[NSAttributedString alloc]
            initWithString:@"  Optional"
                attributes:@{
                    NSFontAttributeName: [NSFont systemFontOfSize:11.0 weight:NSFontWeightMedium],
                    NSForegroundColorAttributeName: [NSColor tertiaryLabelColor],
                }]];
    }
    NSTextField *titleLbl = [NSTextField labelWithAttributedString:titleAttr];
    titleLbl.frame = NSMakeRect(64, 11, 260, 18);
    [card addSubview:titleLbl];

    NSTextField *subLbl = [NSTextField wrappingLabelWithString:subtitle];
    subLbl.frame = NSMakeRect(64, 30, 260, 30);
    subLbl.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
    subLbl.textColor = [NSColor secondaryLabelColor];
    subLbl.maximumNumberOfLines = 2;
    [card addSubview:subLbl];

    if (granted) {
        NSView *pill = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(344, 21, 98, 26)];
        pill.wantsLayer = YES;
        pill.layer.cornerRadius = 13.0;
        pill.layer.backgroundColor = [NSColor.systemGreenColor colorWithAlphaComponent:0.15].CGColor;

        NSImage *chk = [NSImage imageWithSystemSymbolName:@"checkmark.circle.fill" accessibilityDescription:@""];
        chk = [chk imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:12.5 weight:NSFontWeightSemibold]];
        NSImageView *civ = [[NSImageView alloc] initWithFrame:NSMakeRect(10, 5, 16, 16)];
        civ.image = chk;
        civ.imageScaling = NSImageScaleProportionallyDown;
        civ.contentTintColor = [NSColor systemGreenColor];
        [pill addSubview:civ];

        NSTextField *gl = [NSTextField labelWithString:grantedTxt];
        gl.frame = NSMakeRect(30, 5, 62, 16);
        gl.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold];
        gl.textColor = [NSColor systemGreenColor];
        [pill addSubview:gl];
        [card addSubview:pill];
    } else {
        NSButton *btn = [NSButton buttonWithTitle:actionTitle target:self action:action];
        btn.frame = NSMakeRect(334, 20, 108, 28);
        btn.bezelStyle = NSBezelStyleRounded;
        btn.controlSize = NSControlSizeRegular;
        if (actionPrimary) {
            btn.bezelColor = [NSColor controlAccentColor];
        }
        [card addSubview:btn];
    }

    return card;
}

- (void)refreshSetupWizardUI {
    if (!self.setupWindow || !self.setupContentHost) return;

    for (NSView *sv in [self.setupContentHost.subviews copy]) {
        [sv removeFromSuperview];
    }
    for (NSView *sv in [self.setupDotsHost.subviews copy]) {
        [sv removeFromSuperview];
    }

    // Step indicator dots (3 pages)
    CGFloat dx = 10.0;
    for (NSInteger i = 0; i < 3; i++) {
        BOOL active = (i == self.setupPageIndex);
        CGFloat w = active ? 20.0 : 6.0;
        NSView *dot = [[NSView alloc] initWithFrame:NSMakeRect(dx, 1.0, w, 6.0)];
        dot.wantsLayer = YES;
        dot.layer.cornerRadius = 3.0;
        if (active) {
            dot.layer.backgroundColor = [NSColor controlAccentColor].CGColor;
        } else if (i < self.setupPageIndex) {
            dot.layer.backgroundColor = [[NSColor controlAccentColor] colorWithAlphaComponent:0.42].CGColor;
        } else {
            dot.layer.backgroundColor = [NSColor.tertiaryLabelColor colorWithAlphaComponent:0.55].CGColor;
        }
        [self.setupDotsHost addSubview:dot];
        dx += w + 6.0;
    }

    // Footer buttons
    if (self.setupPageIndex == 0) {
        self.setupBackButton.title = @"Skip Setup";
        self.setupNextButton.title = @"Continue";
    } else if (self.setupPageIndex == 1) {
        self.setupBackButton.title = @"Back";
        self.setupNextButton.title = self.signedIn ? @"Continue" : @"Skip for Now";
    } else {
        self.setupBackButton.title = @"Back";
        self.setupNextButton.title = @"Finish Setup";
    }

    NSString *heroSym = @"checkmark.shield.fill";
    NSColor *heroTint = [NSColor systemBlueColor];
    NSString *pageTitle = @"";
    NSString *pageSub = @"";

    if (self.setupPageIndex == 0) {
        heroSym = @"checkmark.shield.fill";
        heroTint = [NSColor systemBlueColor];
        pageTitle = @"Permissions";
        pageSub = @"Allow Relay to find your phone over Bluetooth, display phone notifications, accept local Wi-Fi connections, and sync Focus status.";
    } else if (self.setupPageIndex == 1) {
        heroSym = self.signedIn ? @"person.crop.circle.badge.checkmark" : @"person.crop.circle";
        heroTint = self.signedIn ? [NSColor systemGreenColor] : [NSColor systemBlueColor];
        pageTitle = @"Sign in with Google";
        pageSub = @"Connect your Google account to sync Nearby Presence keys directly from Google — no companion app on your phone needed.";
    } else {
        heroSym = @"slider.horizontal.3";
        heroTint = [NSColor systemIndigoColor];
        pageTitle = @"App Preferences";
        pageSub = @"Choose how Relay updates attestation keys and starts with your Mac. You can change these anytime in Settings.";
    }

    [self.setupContentHost addSubview:[self makeSetupHeroBadgeWithSymbol:heroSym tintColor:heroTint]];

    NSTextField *titleLbl = [NSTextField labelWithString:pageTitle];
    titleLbl.frame = NSMakeRect(40, 122, 460, 28);
    titleLbl.alignment = NSTextAlignmentCenter;
    titleLbl.font = [NSFont systemFontOfSize:22.0 weight:NSFontWeightBold];
    titleLbl.textColor = [NSColor labelColor];
    [self.setupContentHost addSubview:titleLbl];

    NSTextField *subLbl = [NSTextField wrappingLabelWithString:pageSub];
    subLbl.frame = NSMakeRect(56, 154, 428, 38);
    subLbl.alignment = NSTextAlignmentCenter;
    subLbl.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightRegular];
    subLbl.textColor = [NSColor secondaryLabelColor];
    subLbl.maximumNumberOfLines = 2;
    [self.setupContentHost addSubview:subLbl];

    if (self.setupPageIndex == 0) {
        // 1. Bluetooth
        CBManagerAuthorization bleAuth = [CBManager authorization];
        BOOL bleGranted = (bleAuth == CBManagerAuthorizationAllowedAlways);
        BOOL bleDenied = (bleAuth == CBManagerAuthorizationDenied || bleAuth == CBManagerAuthorizationRestricted);
        NSString *bleSub = bleDenied
            ? @"Denied in System Settings. Enable Relay under Privacy & Security → Bluetooth."
            : @"Required to find your phone nearby and trigger Instant Hotspot.";
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:202
                                                                   symbol:@"antenna.radiowaves.left.and.right"
                                                                iconColor:[NSColor systemBlueColor]
                                                                    title:@"Bluetooth"
                                                                 optional:NO
                                                                 subtitle:bleSub
                                                                  granted:bleGranted
                                                               grantedTxt:@"Allowed"
                                                              actionTitle:bleDenied ? @"Open Settings" : @"Allow"
                                                            actionPrimary:!bleDenied
                                                                   action:@selector(onSetupRequestBluetooth:)]];

        // 2. Notifications
        BOOL notifGranted = (self.notifAuthStatus == UNAuthorizationStatusAuthorized ||
                             self.notifAuthStatus == UNAuthorizationStatusProvisional);
        BOOL notifDenied = (self.notifAuthStatus == UNAuthorizationStatusDenied);
        NSString *notifSub = notifDenied
            ? @"Disabled in System Settings. Turn on Allow Notifications for Relay."
            : @"Show live phone notifications on your Mac with quick reply and dismiss.";
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:280
                                                                   symbol:@"bell.badge.fill"
                                                                iconColor:[NSColor systemRedColor]
                                                                    title:@"Notifications"
                                                                 optional:NO
                                                                 subtitle:notifSub
                                                                  granted:notifGranted
                                                               grantedTxt:@"Allowed"
                                                              actionTitle:notifDenied ? @"Open Settings" : @"Allow"
                                                            actionPrimary:!notifDenied
                                                                   action:@selector(onSetupRequestNotifications:)]];

        // 3. Incoming Network / Firewall (relay-daemon helper)
        BOOL fwGranted = (self.setupFirewallState == RelayFirewallAllowed || self.setupFirewallState == RelayFirewallOff);
        BOOL fwBlocked = (self.setupFirewallState == RelayFirewallBlocked);
        NSString *fwSub = @"Allow the relay-daemon helper to accept local Wi-Fi connections for AppCast & Files.";
        NSString *fwBtnTitle = @"Allow";
        if (self.setupFirewallState == RelayFirewallOff) {
            fwSub = @"macOS Firewall is off — incoming local connections are allowed automatically.";
        } else if (fwBlocked) {
            fwSub = @"Blocked by macOS Firewall. Allow relay-daemon in Network → Firewall.";
            fwBtnTitle = @"Open Settings";
        } else if (self.setupFirewallProbeSent) {
            fwSub = @"Click Allow on the macOS Firewall prompt, or open Firewall settings.";
            fwBtnTitle = @"Open Settings";
        }
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:358
                                                                   symbol:@"network"
                                                                iconColor:[NSColor systemIndigoColor]
                                                                    title:@"Incoming Network"
                                                                 optional:NO
                                                                 subtitle:fwSub
                                                                  granted:fwGranted
                                                               grantedTxt:@"Allowed"
                                                              actionTitle:fwBtnTitle
                                                            actionPrimary:(!fwBlocked && !self.setupFirewallProbeSent)
                                                                   action:@selector(onSetupRequestFirewall:)]];

        // 4. Full Disk Access (Optional — direct Assertions.json read for Focus sync)
        BOOL fdaGranted = relayHasFullDiskAccess();
        NSString *fdaSub = fdaGranted
            ? @"Reading macOS Focus status directly for Mac → Phone Do Not Disturb sync."
            : @"Enables Mac → Phone Do Not Disturb sync. Toggle Relay on in System Settings.";
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:436
                                                                   symbol:@"folder.badge.gearshape"
                                                                iconColor:[NSColor systemPurpleColor]
                                                                    title:@"Full Disk Access"
                                                                 optional:YES
                                                                 subtitle:fdaSub
                                                                  granted:fdaGranted
                                                               grantedTxt:@"Granted"
                                                              actionTitle:@"Open Settings"
                                                            actionPrimary:NO
                                                                   action:@selector(onSetupOpenFullDiskAccess:)]];
    } else if (self.setupPageIndex == 1) {
        NSView *card = [self makeSetupCardAtY:240 height:196.0];
        [self.setupContentHost addSubview:card];

        if (self.signedIn) {
            NSImage *chk = [NSImage imageWithSystemSymbolName:@"checkmark.circle.fill" accessibilityDescription:@""];
            chk = [chk imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:30.0 weight:NSFontWeightMedium]];
            NSImageView *civ = [[NSImageView alloc] initWithFrame:NSMakeRect((456.0 - 38.0) / 2.0, 26, 38, 38)];
            civ.image = chk;
            civ.imageScaling = NSImageScaleProportionallyDown;
            civ.contentTintColor = [NSColor systemGreenColor];
            [card addSubview:civ];

            NSString *emailText = self.accountEmail.length > 0 ? self.accountEmail : @"Google Account Connected";
            NSTextField *emailLbl = [NSTextField labelWithString:emailText];
            emailLbl.frame = NSMakeRect(24, 72, 408, 22);
            emailLbl.alignment = NSTextAlignmentCenter;
            emailLbl.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightSemibold];
            emailLbl.textColor = [NSColor labelColor];
            [card addSubview:emailLbl];

            NSString *detailText = nil;
            if (self.busyAction.length > 0) {
                detailText = self.busyAction;
            } else if (self.deviceLinkConnected && self.deviceName.length > 0) {
                detailText = [NSString stringWithFormat:@"Connected to %@ over Wi-Fi LAN", self.deviceName];
            } else if (self.credentialCount > 0 && self.deviceName.length > 0) {
                detailText = [NSString stringWithFormat:@"Synced %ld keys · Ready for %@", (long)self.credentialCount, self.deviceName];
            } else {
                detailText = @"Signed in and syncing Nearby Presence keys…";
            }
            NSTextField *detLbl = [NSTextField labelWithString:detailText];
            detLbl.frame = NSMakeRect(24, 98, 408, 18);
            detLbl.alignment = NSTextAlignmentCenter;
            detLbl.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightRegular];
            detLbl.textColor = [NSColor secondaryLabelColor];
            [card addSubview:detLbl];

            NSButton *switchBtn = [NSButton buttonWithTitle:@"Switch Account…" target:self action:@selector(onSetupSwitchGoogleAccount:)];
            switchBtn.frame = NSMakeRect((456.0 - 146.0) / 2.0, 138, 146, 28);
            switchBtn.bezelStyle = NSBezelStyleRounded;
            [card addSubview:switchBtn];
        } else if (self.setupSignInPending || [self.busyAction containsString:@"Google"] || [self.busyAction containsString:@"Sync"]) {
            NSProgressIndicator *spin = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect((456.0 - 28.0) / 2.0, 58, 28, 28)];
            spin.style = NSProgressIndicatorStyleSpinning;
            spin.controlSize = NSControlSizeRegular;
            [spin startAnimation:nil];
            [card addSubview:spin];

            NSTextField *waitLbl = [NSTextField labelWithString:@"Signing in and syncing Nearby Presence keys…"];
            waitLbl.frame = NSMakeRect(24, 102, 408, 20);
            waitLbl.alignment = NSTextAlignmentCenter;
            waitLbl.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightMedium];
            waitLbl.textColor = [NSColor secondaryLabelColor];
            [card addSubview:waitLbl];
        } else {
            NSImage *lockIm = [NSImage imageWithSystemSymbolName:@"lock.fill" accessibilityDescription:@""];
            lockIm = [lockIm imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:14.0 weight:NSFontWeightMedium]];
            NSImageView *liv = [[NSImageView alloc] initWithFrame:NSMakeRect((456.0 - 20.0) / 2.0, 26, 20, 20)];
            liv.image = lockIm;
            liv.imageScaling = NSImageScaleProportionallyDown;
            liv.contentTintColor = [NSColor secondaryLabelColor];
            [card addSubview:liv];

            NSTextField *infoLbl = [NSTextField wrappingLabelWithString:@"Your Google session is stored locally on this Mac with owner-only (0600) permissions and is used only to sync Nearby Presence keys."];
            infoLbl.frame = NSMakeRect(42, 54, 372, 44);
            infoLbl.alignment = NSTextAlignmentCenter;
            infoLbl.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
            infoLbl.textColor = [NSColor secondaryLabelColor];
            infoLbl.maximumNumberOfLines = 3;
            [card addSubview:infoLbl];

            NSButton *signInBtn = [NSButton buttonWithTitle:@"Sign in with Google" target:self action:@selector(onSetupSignInWithGoogle:)];
            signInBtn.frame = NSMakeRect((456.0 - 200.0) / 2.0, 122, 200, 34);
            signInBtn.bezelStyle = NSBezelStyleRounded;
            signInBtn.bezelColor = [NSColor controlAccentColor];
            signInBtn.controlSize = NSControlSizeLarge;
            [card addSubview:signInBtn];
        }
    } else {
        // Page 2: App Settings (Auto-update keybox + Start at Login)
        NSString *kbSub = @"Automatically download and verify valid attestation keyboxes for AppCast mirroring, Clipboard, and DND sync.";
        if (self.keyboxLoaded && self.keyboxExpiresAt.length > 0 && !self.keyboxExpired && !self.keyboxRevoked) {
            kbSub = [NSString stringWithFormat:@"Automatically keep attestation keyboxes up to date. Active keybox valid until %@.", self.keyboxExpiresAt];
        }
        NSView *kbCard = [self makeSetupCardAtY:228 height:86.0];
        {
            [kbCard addSubview:[self makeTintedIconBadgeWithFrame:NSMakeRect(14, 23, 40, 40)
                                                     cornerRadius:10.0
                                                      borderWidth:0.0
                                                           symbol:@"key.fill"
                                                        pointSize:18.0
                                                        tintColor:[NSColor systemBlueColor]]];

            NSTextField *t = [NSTextField labelWithString:@"Auto-update Attestation Keybox"];
            t.frame = NSMakeRect(66, 15, 314, 18);
            t.font = [NSFont systemFontOfSize:13.5 weight:NSFontWeightSemibold];
            t.textColor = [NSColor labelColor];
            [kbCard addSubview:t];

            NSTextField *s = [NSTextField wrappingLabelWithString:kbSub];
            s.frame = NSMakeRect(66, 36, 314, 38);
            s.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
            s.textColor = [NSColor secondaryLabelColor];
            s.maximumNumberOfLines = 2;
            [kbCard addSubview:s];

            NSSwitch *sw = [[NSSwitch alloc] initWithFrame:NSMakeRect(396, 31, 40, 24)];
            sw.state = self.keyboxAutoUpdate ? NSControlStateValueOn : NSControlStateValueOff;
            sw.target = self;
            sw.action = @selector(onSetupKeyboxSwitchChanged:);
            [kbCard addSubview:sw];
        }
        [self.setupContentHost addSubview:kbCard];

        NSView *loginCard = [self makeSetupCardAtY:328 height:86.0];
        {
            [loginCard addSubview:[self makeTintedIconBadgeWithFrame:NSMakeRect(14, 23, 40, 40)
                                                        cornerRadius:10.0
                                                         borderWidth:0.0
                                                              symbol:@"power.circle.fill"
                                                           pointSize:18.0
                                                           tintColor:[NSColor systemGreenColor]]];

            NSTextField *t = [NSTextField labelWithString:@"Start Relay at Login"];
            t.frame = NSMakeRect(66, 15, 314, 18);
            t.font = [NSFont systemFontOfSize:13.5 weight:NSFontWeightSemibold];
            t.textColor = [NSColor labelColor];
            [loginCard addSubview:t];

            NSTextField *s = [NSTextField wrappingLabelWithString:@"Launch Relay automatically in your menu bar whenever you log in to macOS."];
            s.frame = NSMakeRect(66, 36, 314, 38);
            s.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
            s.textColor = [NSColor secondaryLabelColor];
            s.maximumNumberOfLines = 2;
            [loginCard addSubview:s];

            NSSwitch *sw = [[NSSwitch alloc] initWithFrame:NSMakeRect(396, 31, 40, 24)];
            sw.state = [self isLaunchAtLoginEnabled] ? NSControlStateValueOn : NSControlStateValueOff;
            sw.target = self;
            sw.action = @selector(onSetupLoginSwitchChanged:);
            [loginCard addSubview:sw];
        }
        [self.setupContentHost addSubview:loginCard];

        NSTextField *hintLbl = [NSTextField labelWithString:@"You can revisit this Setup Assistant anytime from Relay → Settings."];
        hintLbl.frame = NSMakeRect(42, 438, 456, 18);
        hintLbl.alignment = NSTextAlignmentCenter;
        hintLbl.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
        hintLbl.textColor = [NSColor tertiaryLabelColor];
        [self.setupContentHost addSubview:hintLbl];
    }
}

- (void)onSetupRequestBluetooth:(id)sender {
    (void)sender;
    CBManagerAuthorization auth = [CBManager authorization];
    if (auth == CBManagerAuthorizationDenied || auth == CBManagerAuthorizationRestricted) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth"]];
        return;
    }
    if (!self.setupBleRequester) {
        self.setupBleRequester = [[CBCentralManager alloc] initWithDelegate:self
                                                                      queue:nil
                                                                    options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
    }
    [self refreshSetupWizardUI];
}

- (void)onSetupRequestNotifications:(id)sender {
    (void)sender;
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    __weak typeof(self) weakSelf = self;
    [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings * _Nonnull settings) {
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s) return;
            s.notifAuthStatus = settings.authorizationStatus;
            if (settings.authorizationStatus == UNAuthorizationStatusDenied) {
                relayOpenNotificationsSettings();
                [s refreshSetupWizardUI];
                return;
            }
            s.notifAuthRequested = YES;
            [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound | UNAuthorizationOptionBadge)
                                  completionHandler:^(BOOL granted, NSError * _Nullable error) {
                                      (void)granted;
                                      (void)error;
                                      [weakSelf refreshNotificationAuthStatus];
                                  }];
        });
    }];
}

- (void)onSetupRequestFirewall:(id)sender {
    (void)sender;
    if (self.setupFirewallState == RelayFirewallBlocked || self.setupFirewallProbeSent) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Firewall"]];
        return;
    }
    self.setupFirewallProbeSent = YES;
    [self sendDaemonCommand:@{@"cmd": @"probe_firewall"}];
    [self refreshSetupWizardUI];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self refreshFirewallStateAsync];
    });
}

- (void)onSetupOpenFullDiskAccess:(id)sender {
    (void)sender;
    // Save page 0 so if macOS restarts Relay after toggling Full Disk Access, the wizard resumes right here.
    [[NSUserDefaults standardUserDefaults] setObject:@(self.setupPageIndex) forKey:kSetupResumePageDefaultsKey];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"]];
}

- (void)onSetupSignInWithGoogle:(id)sender {
    (void)sender;
    [self showGoogleSignInWindow];
}

- (void)onSetupSwitchGoogleAccount:(id)sender {
    (void)sender;
    [self sendDaemonCommand:@{@"cmd": @"google_sign_out"}];
    self.signedIn = NO;
    self.accountEmail = nil;
    [self refreshSetupWizardUI];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self showGoogleSignInWindow];
    });
}

- (void)onSetupKeyboxSwitchChanged:(NSSwitch *)sender {
    BOOL enabled = (sender.state == NSControlStateValueOn);
    self.keyboxAutoUpdate = enabled;
    [self refreshPopoverUI];
    [self sendDaemonCommand:@{@"cmd": @"set_keybox_auto_update", @"enabled": @(enabled)}];
}

- (void)onSetupLoginSwitchChanged:(NSSwitch *)sender {
    BOOL desired = (sender.state == NSControlStateValueOn);
    if (desired != [self isLaunchAtLoginEnabled]) {
        [self toggleLaunchAtLogin];
        [self refreshPopoverUI];
    }
    sender.state = [self isLaunchAtLoginEnabled] ? NSControlStateValueOn : NSControlStateValueOff;
}

- (void)onSetupBack:(id)sender {
    (void)sender;
    if (self.setupPageIndex <= 0) {
        [self closeSetupWizardMarkingCompleted:YES openPopover:NO];
        return;
    }
    self.setupPageIndex -= 1;
    [[NSUserDefaults standardUserDefaults] setObject:@(self.setupPageIndex) forKey:kSetupResumePageDefaultsKey];
    [self startSetupPermPollTimerIfNeeded];
    if (self.setupPageIndex == 0) {
        [self refreshSetupPermissionsNow];
    }
    [self refreshSetupWizardUI];
}

- (void)onSetupNext:(id)sender {
    (void)sender;
    if (self.setupPageIndex >= 2) {
        [self closeSetupWizardMarkingCompleted:YES openPopover:YES];
        return;
    }
    self.setupPageIndex += 1;
    [[NSUserDefaults standardUserDefaults] setObject:@(self.setupPageIndex) forKey:kSetupResumePageDefaultsKey];
    [self startSetupPermPollTimerIfNeeded];
    [self refreshSetupWizardUI];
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
    if (!self.appcastWindow && !self.setupWindow) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    } else if (self.setupWindow) {
        [self.setupWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
    }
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
                    if (strongSelf.setupWindow) {
                        strongSelf.setupSignInPending = YES;
                        [strongSelf refreshSetupWizardUI];
                    }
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

@end
