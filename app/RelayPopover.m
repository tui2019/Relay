#import "RelayInternal.h"

@implementation RelayPopoverController

- (instancetype)initWithApp:(RelayApp *)app {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _app = app;
        _searchQuery = @"";
        _visibleTiles = [NSMutableArray array];
        _filteredApps = @[];
    }
    return self;
}

- (void)loadView {
    NSView *root = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, kPopoverHeight)];
    self.view = root;

    [self buildSignedOutView];
    [self buildMainView];
    [self buildSettingsView];

    [root addSubview:self.signedOutContainer];
    [root addSubview:self.mainContainer];
    [root addSubview:self.settingsContainer];

    [self reloadAll];
}

- (NSView *)makeDividerAtY:(CGFloat)y width:(CGFloat)w {
    NSView *line = [[NSView alloc] initWithFrame:NSMakeRect(0, y, w, 1.0)];
    line.wantsLayer = YES;
    line.layer.backgroundColor = [NSColor.separatorColor colorWithAlphaComponent:0.45].CGColor;
    return line;
}

- (void)buildSignedOutView {
    NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, 168.0)];
    self.signedOutContainer = v;

    NSTextField *title = [NSTextField labelWithString:@"Relay"];
    title.frame = NSMakeRect(16, 128, kPopoverWidth - 32, 20);
    title.font = [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    [v addSubview:title];

    NSTextField *sub = [NSTextField labelWithString:@"Sign in with Google to connect your Android phone."];
    sub.frame = NSMakeRect(16, 94, kPopoverWidth - 32, 30);
    sub.font = [NSFont systemFontOfSize:11.5];
    sub.textColor = [NSColor secondaryLabelColor];
    sub.lineBreakMode = NSLineBreakByWordWrapping;
    sub.maximumNumberOfLines = 2;
    [v addSubview:sub];

    NSButton *signIn = [NSButton buttonWithTitle:@"Sign in with Google…" target:self action:@selector(tapSignIn:)];
    signIn.bezelStyle = NSBezelStyleRounded;
    signIn.keyEquivalent = @"\r";
    signIn.frame = NSMakeRect(16, 50, kPopoverWidth - 32, 30);
    [v addSubview:signIn];

    [v addSubview:[self makeDividerAtY:34 width:kPopoverWidth]];

    RelayHoverButton *quit = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(kPopoverWidth - 72, 5, 64, 24)];
    quit.cornerRadius = 6.0;
    [quit configureIcon:@"power"
              iconColor:[NSColor secondaryLabelColor]
               iconSize:11.0
                  title:@"Quit"
             titleColor:[NSColor secondaryLabelColor]
               fontSize:11.5
                 weight:NSFontWeightRegular
               centered:YES];
    __weak typeof(self) weakSelf = self;
    quit.onClick = ^{ [weakSelf.app onQuit:nil]; };
    [v addSubview:quit];
}

- (void)buildMainView {
    NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, kPopoverHeight)];
    self.mainContainer = v;

    // 1. Header (top 44pt -> y = 424..468)
    self.statusDot = [[NSView alloc] initWithFrame:NSMakeRect(14, kPopoverHeight - 25, 7, 7)];
    self.statusDot.wantsLayer = YES;
    self.statusDot.layer.cornerRadius = 3.5;
    [v addSubview:self.statusDot];

    self.deviceTitleField = [NSTextField labelWithString:@"Android Phone"];
    self.deviceTitleField.frame = NSMakeRect(28, kPopoverHeight - 26, kPopoverWidth - 72, 16);
    self.deviceTitleField.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold];
    self.deviceTitleField.lineBreakMode = NSLineBreakByTruncatingTail;
    [v addSubview:self.deviceTitleField];

    self.connectionSubField = [NSTextField labelWithString:@"Searching…"];
    self.connectionSubField.frame = NSMakeRect(28, kPopoverHeight - 40, kPopoverWidth - 72, 13);
    self.connectionSubField.font = [NSFont systemFontOfSize:10.5];
    self.connectionSubField.textColor = [NSColor secondaryLabelColor];
    self.connectionSubField.lineBreakMode = NSLineBreakByTruncatingTail;
    [v addSubview:self.connectionSubField];

    __weak typeof(self) weakSelf = self;
    RelayHoverButton *refreshBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(kPopoverWidth - 36, kPopoverHeight - 35, 24, 24)];
    refreshBtn.cornerRadius = 6.0;
    refreshBtn.normalBackground = [NSColor.labelColor colorWithAlphaComponent:0.055];
    refreshBtn.hoverBackground = [NSColor.labelColor colorWithAlphaComponent:0.12];
    NSImage *refImg = [NSImage imageWithSystemSymbolName:@"arrow.clockwise" accessibilityDescription:@"Refresh Status"];
    refImg = [refImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium]];
    refreshBtn.image = refImg;
    refreshBtn.contentTintColor = [NSColor secondaryLabelColor];
    refreshBtn.toolTip = @"Refresh Battery & Hotspot Status";
    refreshBtn.onClick = ^{ [weakSelf.app onRefreshStatus:nil]; };
    [refreshBtn refreshAppearance];
    self.refreshBtn = refreshBtn;
    [v addSubview:refreshBtn];

    // 2. Quick Actions Row (compact left-aligned pills, 28pt tall — never stretched awkwardly!)
    self.quickActionsContainer = [[NSView alloc] initWithFrame:NSMakeRect(12, kPopoverHeight - 82, kPopoverWidth - 24, 28)];
    [v addSubview:self.quickActionsContainer];

    // Divider below quick actions (y = 374)
    CGFloat contentTopY = kPopoverHeight - 92.0;
    self.topDivider = [self makeDividerAtY:contentTopY width:kPopoverWidth];
    [v addSubview:self.topDivider];

    // 3a. Loaded Apps Area (y = 34..374)
    CGFloat footerH = 34.0;
    CGFloat appsH = contentTopY - footerH;
    self.appsLoadedArea = [[NSView alloc] initWithFrame:NSMakeRect(0, footerH, kPopoverWidth, appsH)];
    [v addSubview:self.appsLoadedArea];

    // Search bar box (tight 7pt radius, top of appsLoadedArea)
    NSView *searchBox = [[NSView alloc] initWithFrame:NSMakeRect(12, appsH - 36, kPopoverWidth - 24, 27)];
    searchBox.wantsLayer = YES;
    searchBox.layer.cornerRadius = 7.0;
    searchBox.layer.cornerCurve = kCACornerCurveContinuous;
    searchBox.layer.backgroundColor = [NSColor.labelColor colorWithAlphaComponent:0.065].CGColor;
    [self.appsLoadedArea addSubview:searchBox];

    NSImageView *mag = [[NSImageView alloc] initWithFrame:NSMakeRect(8, 6.5, 13, 13)];
    NSImage *magImg = [NSImage imageWithSystemSymbolName:@"magnifyingglass" accessibilityDescription:@"Search"];
    magImg = [magImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium]];
    mag.image = magImg;
    mag.contentTintColor = [NSColor secondaryLabelColor];
    [searchBox addSubview:mag];

    self.searchField = [[NSTextField alloc] initWithFrame:NSMakeRect(25, 4, searchBox.bounds.size.width - 48, 18)];
    self.searchField.bordered = NO;
    self.searchField.drawsBackground = NO;
    self.searchField.focusRingType = NSFocusRingTypeNone;
    self.searchField.font = [NSFont systemFontOfSize:12.0];
    self.searchField.placeholderString = @"Search apps";
    self.searchField.delegate = self;
    [searchBox addSubview:self.searchField];

    self.clearSearchBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(searchBox.bounds.size.width - 22, 4.5, 18, 18)];
    self.clearSearchBtn.cornerRadius = 9.0;
    NSImage *clrImg = [NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:@"Clear"];
    clrImg = [clrImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightRegular]];
    self.clearSearchBtn.image = clrImg;
    self.clearSearchBtn.contentTintColor = [NSColor secondaryLabelColor];
    self.clearSearchBtn.hidden = YES;
    self.clearSearchBtn.onClick = ^{
        weakSelf.searchField.stringValue = @"";
        weakSelf.searchQuery = @"";
        weakSelf.clearSearchBtn.hidden = YES;
        [weakSelf reloadGridOnly];
    };
    [searchBox addSubview:self.clearSearchBtn];

    // Grid ScrollView
    self.gridScrollView = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, appsH - 42)];
    self.gridScrollView.drawsBackground = NO;
    self.gridScrollView.hasVerticalScroller = YES;
    self.gridScrollView.autohidesScrollers = YES;
    self.gridScrollView.borderType = NSNoBorder;
    self.gridDocView = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, appsH - 42)];
    self.gridScrollView.documentView = self.gridDocView;
    self.gridScrollView.contentView.postsBoundsChangedNotifications = YES;
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onGridScrollBoundsChanged:)
                                                 name:NSViewBoundsDidChangeNotification
                                               object:self.gridScrollView.contentView];
    [self.appsLoadedArea addSubview:self.gridScrollView];

    // 3b. Loading / Disconnected Placeholder Area (clean quiet state — NEVER flashes "Enable App Mirroring"!)
    self.appsPlaceholderArea = [[NSView alloc] initWithFrame:NSMakeRect(0, footerH, kPopoverWidth, appsH)];
    [v addSubview:self.appsPlaceholderArea];

    self.loadingSpinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect((kPopoverWidth - 18) * 0.5, appsH * 0.5 + 8, 18, 18)];
    self.loadingSpinner.style = NSProgressIndicatorStyleSpinning;
    self.loadingSpinner.controlSize = NSControlSizeSmall;
    [self.appsPlaceholderArea addSubview:self.loadingSpinner];

    self.placeholderIcon = [[NSImageView alloc] initWithFrame:NSMakeRect((kPopoverWidth - 26) * 0.5, appsH * 0.5 + 6, 26, 26)];
    NSImage *slashImg = [NSImage imageWithSystemSymbolName:@"iphone.slash" accessibilityDescription:@"Disconnected"];
    slashImg = [slashImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:20 weight:NSFontWeightLight]];
    self.placeholderIcon.image = slashImg;
    self.placeholderIcon.contentTintColor = [NSColor.secondaryLabelColor colorWithAlphaComponent:0.75];
    [self.appsPlaceholderArea addSubview:self.placeholderIcon];

    self.placeholderLabel = [NSTextField labelWithString:@"Loading apps…"];
    self.placeholderLabel.frame = NSMakeRect(20, appsH * 0.5 - 20, kPopoverWidth - 40, 18);
    self.placeholderLabel.alignment = NSTextAlignmentCenter;
    self.placeholderLabel.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightMedium];
    self.placeholderLabel.textColor = [NSColor labelColor];
    [self.appsPlaceholderArea addSubview:self.placeholderLabel];

    self.placeholderSubtitle = [NSTextField labelWithString:@""];
    self.placeholderSubtitle.frame = NSMakeRect(20, appsH * 0.5 - 38, kPopoverWidth - 40, 16);
    self.placeholderSubtitle.alignment = NSTextAlignmentCenter;
    self.placeholderSubtitle.font = [NSFont systemFontOfSize:11.0];
    self.placeholderSubtitle.textColor = [NSColor secondaryLabelColor];
    self.placeholderSubtitle.hidden = YES;
    [self.appsPlaceholderArea addSubview:self.placeholderSubtitle];

    self.importKeyboxCta = [NSButton buttonWithTitle:@"Import keybox.xml…" target:self action:@selector(tapImportKeybox:)];
    self.importKeyboxCta.bezelStyle = NSBezelStyleRounded;
    self.importKeyboxCta.controlSize = NSControlSizeSmall;
    self.importKeyboxCta.frame = NSMakeRect((kPopoverWidth - 160) * 0.5, appsH * 0.5 - 70, 160, 24);
    self.importKeyboxCta.hidden = YES;
    [self.appsPlaceholderArea addSubview:self.importKeyboxCta];

    // 4. Footer (y = 0..34)
    [v addSubview:[self makeDividerAtY:footerH - 1.0 width:kPopoverWidth]];

    RelayHoverButton *settingsBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(6, 5, 88, 24)];
    settingsBtn.cornerRadius = 6.0;
    [settingsBtn configureIcon:@"gearshape"
                     iconColor:[NSColor secondaryLabelColor]
                      iconSize:11.5
                         title:@"Settings"
                    titleColor:[NSColor secondaryLabelColor]
                      fontSize:11.5
                        weight:NSFontWeightRegular
                      centered:NO];
    settingsBtn.onClick = ^{
        weakSelf.showingSettings = YES;
        [weakSelf reloadAll];
    };
    [v addSubview:settingsBtn];

    RelayHoverButton *quitBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(kPopoverWidth - 72, 5, 64, 24)];
    quitBtn.cornerRadius = 6.0;
    [quitBtn configureIcon:@"power"
                 iconColor:[NSColor secondaryLabelColor]
                  iconSize:11.0
                     title:@"Quit"
                titleColor:[NSColor secondaryLabelColor]
                  fontSize:11.5
                    weight:NSFontWeightRegular
                  centered:YES];
    quitBtn.onClick = ^{ [weakSelf.app onQuit:nil]; };
    [v addSubview:quitBtn];
}

- (void)buildSettingsView {
    NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, kPopoverHeight)];
    self.settingsContainer = v;

    __weak typeof(self) weakSelf = self;
    RelayHoverButton *backBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(8, kPopoverHeight - 31, 64, 24)];
    backBtn.cornerRadius = 6.0;
    [backBtn configureIcon:@"chevron.left"
                 iconColor:[NSColor labelColor]
                  iconSize:11.0
                     title:@"Back"
                titleColor:[NSColor labelColor]
                  fontSize:12.0
                    weight:NSFontWeightMedium
                  centered:YES];
    backBtn.onClick = ^{
        weakSelf.showingSettings = NO;
        [weakSelf reloadAll];
    };
    [v addSubview:backBtn];

    NSTextField *hdr = [NSTextField labelWithString:@"Settings"];
    hdr.frame = NSMakeRect(80, kPopoverHeight - 28, kPopoverWidth - 160, 18);
    hdr.alignment = NSTextAlignmentCenter;
    hdr.font = [NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
    hdr.textColor = [NSColor secondaryLabelColor];
    [v addSubview:hdr];

    CGFloat topY = kPopoverHeight - 38.0;
    CGFloat footerH = 34.0;
    [v addSubview:[self makeDividerAtY:topY width:kPopoverWidth]];

    self.settingsScrollView = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, footerH, kPopoverWidth, topY - footerH)];
    self.settingsScrollView.drawsBackground = NO;
    self.settingsScrollView.hasVerticalScroller = YES;
    self.settingsScrollView.autohidesScrollers = YES;
    self.settingsScrollView.borderType = NSNoBorder;
    self.settingsDocView = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(0, 0, kPopoverWidth, topY - footerH)];
    self.settingsScrollView.documentView = self.settingsDocView;
    [v addSubview:self.settingsScrollView];

    [v addSubview:[self makeDividerAtY:footerH - 1.0 width:kPopoverWidth]];

    RelayHoverButton *quitBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(kPopoverWidth - 102, 5, 94, 24)];
    quitBtn.cornerRadius = 6.0;
    [quitBtn configureIcon:@"power"
                 iconColor:[NSColor secondaryLabelColor]
                  iconSize:11.0
                     title:@"Quit Relay"
                titleColor:[NSColor secondaryLabelColor]
                  fontSize:11.5
                    weight:NSFontWeightRegular
                  centered:YES];
    quitBtn.onClick = ^{ [weakSelf.app onQuit:nil]; };
    [v addSubview:quitBtn];
}

- (void)tapSignIn:(id)sender {
    [self.app.statusPopover performClose:nil];
    [self.app onGoogleSignIn:sender];
}

- (void)tapImportKeybox:(id)sender {
    [self.app.statusPopover performClose:nil];
    [self.app onImportKeybox:sender];
}

- (RelayHoverButton *)makeQuickActionButtonWithIcon:(NSString *)sym
                                              title:(NSString *)title
                                             active:(BOOL)active
                                         activeTint:(NSColor *)tint
                                            enabled:(BOOL)enabled
                                              width:(CGFloat)width
                                             action:(void (^)(void))action {
    RelayHoverButton *btn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, width, 28)];
    btn.cornerRadius = 7.0;
    btn.enabled = enabled;
    NSColor *fg;
    if (active) {
        btn.normalBackground = [tint colorWithAlphaComponent:0.86];
        btn.hoverBackground = [tint colorWithAlphaComponent:0.96];
        fg = [NSColor whiteColor];
    } else {
        btn.normalBackground = [NSColor.labelColor colorWithAlphaComponent:0.068];
        btn.hoverBackground = [NSColor.labelColor colorWithAlphaComponent:0.13];
        fg = enabled ? [NSColor.labelColor colorWithAlphaComponent:0.90] : [NSColor tertiaryLabelColor];
    }
    [btn configureIcon:sym
             iconColor:fg
              iconSize:11.5
                 title:title
            titleColor:fg
              fontSize:11.5
                weight:NSFontWeightMedium
              centered:YES];
    btn.onClick = action;
    [btn refreshAppearance];
    return btn;
}

- (CGFloat)idealPillWidthForTitle:(NSString *)title {
    NSTextField *tmp = [NSTextField labelWithString:title ?: @""];
    tmp.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    [tmp sizeToFit];
    CGFloat textW = ceil(tmp.frame.size.width) + 2.0;
    return MAX(78.0, MIN(136.0, 12.0 + 13.0 + 6.0 + textW + 12.0));
}

- (void)layoutMainContainerForHeight:(CGFloat)targetH {
    CGFloat footerH = 34.0;
    CGFloat contentTopY = targetH - 92.0;
    CGFloat appsH = MAX(60.0, contentTopY - footerH);

    self.mainContainer.frame = NSMakeRect(0, 0, kPopoverWidth, targetH);
    self.statusDot.frame = NSMakeRect(14, targetH - 25, 7, 7);
    self.deviceTitleField.frame = NSMakeRect(28, targetH - 26, kPopoverWidth - 72, 16);
    self.connectionSubField.frame = NSMakeRect(28, targetH - 40, kPopoverWidth - 72, 13);
    self.refreshBtn.frame = NSMakeRect(kPopoverWidth - 36, targetH - 35, 24, 24);
    self.quickActionsContainer.frame = NSMakeRect(12, targetH - 82, kPopoverWidth - 24, 28);
    self.topDivider.frame = NSMakeRect(0, contentTopY, kPopoverWidth, 1.0);
    self.appsPlaceholderArea.frame = NSMakeRect(0, footerH, kPopoverWidth, appsH);

    if (targetH < 300.0) {
        // Compact BLE-only / disconnected layout (zero wasted vertical space)
        self.loadingSpinner.frame = NSMakeRect((kPopoverWidth - 16) * 0.5, appsH - 26, 16, 16);
        self.placeholderIcon.frame = NSMakeRect((kPopoverWidth - 20) * 0.5, appsH - 28, 20, 20);
        self.placeholderLabel.frame = NSMakeRect(16, appsH - 49, kPopoverWidth - 32, 17);
        self.placeholderSubtitle.frame = NSMakeRect(16, appsH - 66, kPopoverWidth - 32, 15);
    } else {
        self.loadingSpinner.frame = NSMakeRect((kPopoverWidth - 18) * 0.5, appsH * 0.5 + 8, 18, 18);
        self.placeholderIcon.frame = NSMakeRect((kPopoverWidth - 26) * 0.5, appsH * 0.5 + 6, 26, 26);
        self.placeholderLabel.frame = NSMakeRect(20, appsH * 0.5 - 20, kPopoverWidth - 40, 18);
        self.placeholderSubtitle.frame = NSMakeRect(20, appsH * 0.5 - 38, kPopoverWidth - 40, 16);
        self.importKeyboxCta.frame = NSMakeRect((kPopoverWidth - 160) * 0.5, appsH * 0.5 - 70, 160, 24);
    }
}

- (void)reloadAll {
    if (!self.isViewLoaded) return;
    RelayApp *a = self.app;
    BOOL needsSignIn = (!a.signedIn && a.credentialCount == 0);

    if (needsSignIn) {
        self.signedOutContainer.hidden = NO;
        self.mainContainer.hidden = YES;
        self.settingsContainer.hidden = YES;
        self.preferredContentSize = NSMakeSize(kPopoverWidth, 168.0);
        if (a.statusPopover.isShown) {
            a.statusPopover.contentSize = NSMakeSize(kPopoverWidth, 168.0);
        }
        return;
    }

    BOOL useCompactMain = (!self.showingSettings && !a.deviceLinkConnected);
    CGFloat targetH = useCompactMain ? 204.0 : kPopoverHeight;
    [self layoutMainContainerForHeight:targetH];

    self.preferredContentSize = NSMakeSize(kPopoverWidth, targetH);
    if (a.statusPopover.isShown) {
        a.statusPopover.contentSize = NSMakeSize(kPopoverWidth, targetH);
    }

    self.signedOutContainer.hidden = YES;
    self.mainContainer.hidden = self.showingSettings;
    self.settingsContainer.hidden = !self.showingSettings;

    if (self.showingSettings) {
        [self rebuildSettingsContent];
        return;
    }

    // Header status
    BOOL connected = a.deviceLinkConnected || a.hotspotActive;
    self.statusDot.layer.backgroundColor = (connected ? [NSColor systemGreenColor] : (a.bleNearby ? [NSColor systemOrangeColor] : [NSColor tertiaryLabelColor])).CGColor;
    self.deviceTitleField.stringValue = a.deviceName.length > 0 ? a.deviceName : @"Android Phone";

    NSString *sub = @"Searching for phone…";
    if (a.busyAction.length > 0) {
        sub = a.busyAction;
    } else if (a.hotspotActive) {
        sub = @"Instant Hotspot";
    } else if (a.deviceLinkConnected) {
        sub = @"Wi-Fi LAN";
    } else if (a.bleNearby) {
        sub = @"Nearby (Bluetooth LE)";
    }
    self.connectionSubField.stringValue = sub;

    // Quick Action Row (compact natural-width pills laid out cleanly left-to-right)
    for (NSView *sv in [self.quickActionsContainer.subviews copy]) {
        [sv removeFromSuperview];
    }
    __weak typeof(self) weakSelf = self;
    NSMutableArray<NSDictionary *> *specs = [NSMutableArray array];
    BOOL filesEnabled = a.deviceLinkConnected;
    [specs addObject:@{
        @"icon": @"folder.fill",
        @"title": @"Files",
        @"active": @NO,
        @"tint": [NSColor controlAccentColor],
        @"enabled": @(filesEnabled),
        @"action": ^{
            [weakSelf.app.statusPopover performClose:nil];
            [weakSelf.app onOpenFinderFiles:nil];
        }
    }];

    if (a.hotspotActive || (a.hotspotAvailable && !a.deviceLinkConnected)) {
        BOOL active = a.hotspotActive;
        [specs addObject:@{
            @"icon": @"personalhotspot",
            @"title": active ? @"Hotspot On" : @"Hotspot",
            @"active": @(active),
            @"tint": [NSColor systemGreenColor],
            @"enabled": @(a.busyAction.length == 0),
            @"action": ^{
                if (active) {
                    [weakSelf.app onStopHotspot:nil];
                } else {
                    [weakSelf.app onStartHotspot:nil];
                }
            }
        }];
    }

    if (!a.deviceLinkConnected && a.wifiShareAvailable && a.wifiShareSsid.length > 0) {
        [specs addObject:@{
            @"icon": @"wifi",
            @"title": a.wifiShareSsid,
            @"active": @NO,
            @"tint": [NSColor controlAccentColor],
            @"enabled": @(a.busyAction.length == 0),
            @"action": ^{
                [weakSelf.app onConnectPhoneWifi:nil];
            }
        }];
    }

    if (a.appcastActive || a.appcastWindow != nil) {
        [specs addObject:@{
            @"icon": @"stop.fill",
            @"title": @"Stop",
            @"active": @YES,
            @"tint": [NSColor systemRedColor],
            @"enabled": @YES,
            @"action": ^{
                [weakSelf.app onStopAppcast:nil];
            }
        }];
    }

    CGFloat availW = self.quickActionsContainer.bounds.size.width;
    CGFloat gap = 6.0;
    CGFloat totalIdeal = 0.0;
    NSMutableArray<NSNumber *> *widths = [NSMutableArray arrayWithCapacity:specs.count];
    for (NSDictionary *sp in specs) {
        CGFloat iw = [self idealPillWidthForTitle:sp[@"title"]];
        [widths addObject:@(iw)];
        totalIdeal += iw;
    }
    CGFloat totalGaps = specs.count > 1 ? gap * (CGFloat)(specs.count - 1) : 0.0;
    CGFloat scaleDown = (totalIdeal + totalGaps > availW && totalIdeal > 0) ? ((availW - totalGaps) / totalIdeal) : 1.0;

    CGFloat curX = 0.0;
    for (NSUInteger i = 0; i < specs.count; i++) {
        NSDictionary *sp = specs[i];
        CGFloat pw = floor([widths[i] doubleValue] * scaleDown);
        RelayHoverButton *btn = [self makeQuickActionButtonWithIcon:sp[@"icon"]
                                                              title:sp[@"title"]
                                                             active:[sp[@"active"] boolValue]
                                                         activeTint:sp[@"tint"]
                                                            enabled:[sp[@"enabled"] boolValue]
                                                              width:pw
                                                             action:sp[@"action"]];
        btn.frame = NSMakeRect(curX, 0, pw, 28);
        [self.quickActionsContainer addSubview:btn];
        curX += pw + gap;
    }

    // Apps Section: ONLY show once appcastAvailable && phoneApps.count > 0!
    // NEVER flash "Enable App Mirroring on Phone..." during initial load!
    if (a.appcastAvailable && a.phoneApps.count > 0) {
        self.appsLoadedArea.hidden = NO;
        self.appsPlaceholderArea.hidden = YES;
        [self.loadingSpinner stopAnimation:nil];
        [self reloadGridOnly];
    } else {
        self.appsLoadedArea.hidden = YES;
        self.appsPlaceholderArea.hidden = NO;
        void (^setIcon)(NSString *, NSColor *) = ^(NSString *sym, NSColor *tint) {
            NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:@""];
            img = [img imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:20 weight:NSFontWeightRegular]];
            self.placeholderIcon.image = img;
            self.placeholderIcon.contentTintColor = tint;
            self.placeholderIcon.hidden = NO;
        };

        if (a.deviceLinkConnected && a.keyboxLoaded && a.keyboxExpired) {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"exclamationmark.triangle.fill", [NSColor systemOrangeColor]);
            self.placeholderLabel.stringValue = @"Keybox expired";
            self.placeholderLabel.textColor = [NSColor labelColor];
            self.placeholderSubtitle.stringValue = a.keyboxExpiresAt.length > 0
                ? [NSString stringWithFormat:@"Expired %@ · App mirroring paused", a.keyboxExpiresAt]
                : @"Replace keybox.xml to resume app mirroring";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.title = @"Replace keybox.xml…";
            self.importKeyboxCta.hidden = NO;
        } else if (a.deviceLinkConnected && !a.keyboxLoaded) {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"key.fill", [NSColor.secondaryLabelColor colorWithAlphaComponent:0.80]);
            self.placeholderLabel.stringValue = @"App mirroring needs a keybox";
            self.placeholderLabel.textColor = [NSColor labelColor];
            self.placeholderSubtitle.stringValue = @"Files and notifications are active";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.title = @"Import keybox.xml…";
            self.importKeyboxCta.hidden = NO;
        } else if (a.deviceLinkConnected && a.keyboxLoaded && !a.appcastAvailable && a.appcastWaitTimedOut) {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"exclamationmark.triangle.fill", [NSColor systemOrangeColor]);
            self.placeholderLabel.stringValue = @"App mirroring unavailable";
            self.placeholderLabel.textColor = [NSColor labelColor];
            self.placeholderSubtitle.stringValue = @"Keybox may be revoked or setup needed";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.title = @"Replace keybox.xml…";
            self.importKeyboxCta.hidden = NO;
        } else if (a.deviceLinkConnected && a.keyboxLoaded) {
            self.loadingSpinner.hidden = NO;
            [self.loadingSpinner startAnimation:nil];
            self.placeholderIcon.hidden = YES;
            self.placeholderLabel.stringValue = @"Loading apps…";
            self.placeholderLabel.textColor = [NSColor secondaryLabelColor];
            self.placeholderSubtitle.hidden = YES;
            self.importKeyboxCta.hidden = YES;
        } else if (a.bleNearby && a.hotspotActive) {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"personalhotspot", [NSColor systemGreenColor]);
            self.placeholderLabel.stringValue = @"Connected via Instant Hotspot";
            self.placeholderLabel.textColor = [NSColor labelColor];
            self.placeholderSubtitle.stringValue = @"App streaming only works on Wi-Fi LAN";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.hidden = YES;
        } else if (a.bleNearby && a.lanConnecting) {
            self.loadingSpinner.hidden = NO;
            [self.loadingSpinner startAnimation:nil];
            self.placeholderIcon.hidden = YES;
            self.placeholderLabel.stringValue = [NSString stringWithFormat:@"Connecting to %@…", a.deviceName ?: @"phone"];
            self.placeholderLabel.textColor = [NSColor secondaryLabelColor];
            self.placeholderSubtitle.stringValue = @"Connecting over Wi-Fi LAN";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.hidden = YES;
        } else if (a.bleNearby) {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"wifi.slash", [NSColor.secondaryLabelColor colorWithAlphaComponent:0.80]);
            self.placeholderLabel.stringValue = @"App streaming only works on Wi-Fi LAN";
            self.placeholderLabel.textColor = [NSColor labelColor];
            if (a.phoneWifiConnected != nil && ![a.phoneWifiConnected boolValue]) {
                self.placeholderSubtitle.stringValue = [NSString stringWithFormat:@"%@ is not connected to Wi-Fi", a.deviceName ?: @"Phone"];
            } else {
                self.placeholderSubtitle.stringValue = @"Connect both devices to the same Wi-Fi";
            }
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.hidden = YES;
        } else {
            self.loadingSpinner.hidden = YES;
            [self.loadingSpinner stopAnimation:nil];
            setIcon(@"iphone.slash", [NSColor.secondaryLabelColor colorWithAlphaComponent:0.75]);
            self.placeholderLabel.stringValue = [NSString stringWithFormat:@"Searching for %@…", a.deviceName ?: @"phone"];
            self.placeholderLabel.textColor = [NSColor secondaryLabelColor];
            self.placeholderSubtitle.stringValue = @"App streaming only works on Wi-Fi LAN";
            self.placeholderSubtitle.hidden = NO;
            self.importKeyboxCta.hidden = YES;
        }
    }
}

- (void)reloadGridOnly {
    if (!self.isViewLoaded || self.appsLoadedArea.hidden) return;
    RelayApp *a = self.app;

    for (NSView *sv in [self.gridDocView.subviews copy]) {
        [sv removeFromSuperview];
    }
    [self.visibleTiles removeAllObjects];

    NSString *trimmed = [self.searchQuery stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *lower = trimmed.lowercaseString;

    NSMutableArray<NSDictionary *> *matches = [NSMutableArray array];
    for (NSDictionary *entry in a.phoneApps) {
        NSString *pkg = entry[@"package_name"] ?: @"";
        NSString *label = entry[@"label"] ?: pkg;
        if (pkg.length == 0) continue;
        if (lower.length == 0 ||
            [label.lowercaseString containsString:lower] ||
            [pkg.lowercaseString containsString:lower]) {
            [matches addObject:entry];
        }
    }

    if (lower.length > 0) {
        [matches sortUsingComparator:^NSComparisonResult(NSDictionary *x, NSDictionary *y) {
            NSString *lx = [(x[@"label"] ?: @"") lowercaseString];
            NSString *ly = [(y[@"label"] ?: @"") lowercaseString];
            BOOL px = [lx hasPrefix:lower];
            BOOL py = [ly hasPrefix:lower];
            if (px != py) return px ? NSOrderedAscending : NSOrderedDescending;
            return [lx localizedCaseInsensitiveCompare:ly];
        }];
    }
    self.filteredApps = matches;

    CGFloat padX = 10.0;
    CGFloat colGap = 6.0;
    CGFloat rowGap = 6.0;
    NSInteger cols = 4;
    CGFloat tileW = floor((kPopoverWidth - padX * 2.0 - colGap * (cols - 1)) / cols);
    CGFloat tileH = 66.0;
    CGFloat y = 4.0;

    __weak typeof(self) weakSelf = self;

    // Recent row (only when search is empty and at least 1 recent app matches installed phoneApps)
    if (lower.length == 0 && a.recentPackages.count > 0) {
        NSMutableArray<NSDictionary *> *recentEntries = [NSMutableArray array];
        for (NSString *rpkg in a.recentPackages) {
            for (NSDictionary *entry in a.phoneApps) {
                if ([entry[@"package_name"] isEqualToString:rpkg]) {
                    [recentEntries addObject:entry];
                    break;
                }
            }
            if (recentEntries.count >= 4) break;
        }
        if (recentEntries.count > 0) {
            for (NSUInteger i = 0; i < recentEntries.count; i++) {
                NSDictionary *entry = recentEntries[i];
                NSString *pkg = entry[@"package_name"] ?: @"";
                NSString *label = entry[@"label"] ?: pkg;
                CGFloat x = padX + (CGFloat)i * (tileW + colGap);
                NSImage *icon = [a iconForPackage:pkg label:label size:36.0];
                RelayAppTileButton *tile = [[RelayAppTileButton alloc] initWithFrame:NSMakeRect(x, y, tileW, tileH)
                                                                         packageName:pkg
                                                                               label:label
                                                                                icon:icon];
                tile.onClick = ^{
                    [weakSelf.app.statusPopover performClose:nil];
                    [weakSelf.app launchAppWithPackage:pkg label:label];
                };
                [self.gridDocView addSubview:tile];
                [self.visibleTiles addObject:tile];
            }
            y += tileH + 8.0;

            NSView *sep = [[NSView alloc] initWithFrame:NSMakeRect(12, y, kPopoverWidth - 24, 1.0)];
            sep.wantsLayer = YES;
            sep.layer.backgroundColor = [NSColor.separatorColor colorWithAlphaComponent:0.30].CGColor;
            [self.gridDocView addSubview:sep];
            y += 9.0;
        }
    }

    if (matches.count == 0) {
        NSTextField *none = [NSTextField labelWithString:@"No matching apps"];
        none.frame = NSMakeRect(16, y + 28, kPopoverWidth - 32, 18);
        none.alignment = NSTextAlignmentCenter;
        none.font = [NSFont systemFontOfSize:11.5];
        none.textColor = [NSColor secondaryLabelColor];
        [self.gridDocView addSubview:none];
        y += 70.0;
    } else {
        for (NSUInteger idx = 0; idx < matches.count; idx++) {
            NSDictionary *entry = matches[idx];
            NSString *pkg = entry[@"package_name"] ?: @"";
            NSString *label = entry[@"label"] ?: pkg;
            NSInteger col = (NSInteger)(idx % cols);
            NSInteger row = (NSInteger)(idx / cols);
            CGFloat x = padX + (CGFloat)col * (tileW + colGap);
            CGFloat ty = y + (CGFloat)row * (tileH + rowGap);
            NSImage *icon = [a iconForPackage:pkg label:label size:36.0];
            RelayAppTileButton *tile = [[RelayAppTileButton alloc] initWithFrame:NSMakeRect(x, ty, tileW, tileH)
                                                                     packageName:pkg
                                                                           label:label
                                                                            icon:icon];
            if (lower.length > 0 && idx == 0) {
                tile.forceHighlighted = YES;
            }
            tile.onClick = ^{
                [weakSelf.app.statusPopover performClose:nil];
                [weakSelf.app launchAppWithPackage:pkg label:label];
            };
            [self.gridDocView addSubview:tile];
            [self.visibleTiles addObject:tile];
        }
        NSInteger totalRows = (NSInteger)((matches.count + cols - 1) / cols);
        y += (CGFloat)totalRows * (tileH + rowGap) + 8.0;
    }

    CGFloat minH = self.gridScrollView.bounds.size.height;
    self.gridDocView.frame = NSMakeRect(0, 0, kPopoverWidth, MAX(minH, y));
}

- (void)onGridScrollBoundsChanged:(NSNotification *)note {
    (void)note;
    NSWindow *win = self.view.window;
    NSPoint winPt = win ? [win mouseLocationOutsideOfEventStream] : NSZeroPoint;
    NSPoint clipPt = [self.gridScrollView.contentView convertPoint:winPt fromView:nil];
    BOOL insideClip = win != nil && NSPointInRect(clipPt, self.gridScrollView.contentView.bounds);
    NSPoint docPt = insideClip ? [self.gridDocView convertPoint:winPt fromView:nil] : NSMakePoint(-1e6, -1e6);

    for (RelayAppTileButton *tile in self.visibleTiles) {
        BOOL shouldHover = insideClip && NSPointInRect(docPt, tile.frame);
        if (tile.isHovered != shouldHover) {
            tile.isHovered = shouldHover;
            [tile refreshAppearance];
        }
    }
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)updateIconForPackage:(NSString *)pkg {
    if (!self.isViewLoaded || pkg.length == 0) return;
    for (RelayAppTileButton *tile in self.visibleTiles) {
        if ([tile.packageName isEqualToString:pkg]) {
            tile.iconView.image = [self.app iconForPackage:pkg label:tile.appLabel size:36.0];
        }
    }
}

- (void)focusSearchIfReady {
    if (!self.isViewLoaded) return;
    if (!self.showingSettings && !self.appsLoadedArea.hidden && self.view.window) {
        [self.view.window makeFirstResponder:self.searchField];
    }
}

// NSTextFieldDelegate (live search + Return to launch top match + Esc to clear/close)
- (void)controlTextDidChange:(NSNotification *)obj {
    if (obj.object != self.searchField) return;
    self.searchQuery = self.searchField.stringValue ?: @"";
    self.clearSearchBtn.hidden = (self.searchQuery.length == 0);
    [self reloadGridOnly];
}

- (BOOL)control:(NSControl *)control textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector {
    (void)textView;
    if (control != self.searchField) return NO;
    if (commandSelector == @selector(insertNewline:)) {
        NSDictionary *first = self.filteredApps.firstObject;
        if (first) {
            NSString *pkg = first[@"package_name"] ?: @"";
            NSString *label = first[@"label"] ?: pkg;
            if (pkg.length > 0) {
                [self.app.statusPopover performClose:nil];
                [self.app launchAppWithPackage:pkg label:label];
            }
        }
        return YES;
    }
    if (commandSelector == @selector(cancelOperation:)) {
        if (self.searchQuery.length > 0) {
            self.searchField.stringValue = @"";
            self.searchQuery = @"";
            self.clearSearchBtn.hidden = YES;
            [self reloadGridOnly];
        } else {
            [self.app.statusPopover performClose:nil];
        }
        return YES;
    }
    return NO;
}

// Settings Sub-View Builder (all remaining items from the old Relay.m menu)
- (void)rebuildSettingsContent {
    for (NSView *sv in [self.settingsDocView.subviews copy]) {
        [sv removeFromSuperview];
    }
    RelayApp *a = self.app;
    __weak typeof(self) weakSelf = self;

    __block CGFloat y = 12.0;
    CGFloat cardX = 12.0;
    CGFloat cardW = kPopoverWidth - 24.0;

    void (^addSection)(NSString *, NSArray<NSView *> *) = ^(NSString *heading, NSArray<NSView *> *rows) {
        NSTextField *sec = [NSTextField labelWithString:heading];
        sec.frame = NSMakeRect(cardX + 6, y, cardW - 12, 13);
        sec.font = [NSFont systemFontOfSize:9.5 weight:NSFontWeightSemibold];
        sec.textColor = [NSColor secondaryLabelColor];
        [self.settingsDocView addSubview:sec];
        y += 17.0;

        CGFloat rowH = 28.0;
        CGFloat cardH = rows.count * rowH + 8.0;
        NSView *card = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(cardX, y, cardW, cardH)];
        card.wantsLayer = YES;
        card.layer.cornerRadius = 8.0;
        card.layer.cornerCurve = kCACornerCurveContinuous;
        card.layer.backgroundColor = [NSColor.labelColor colorWithAlphaComponent:0.048].CGColor;
        for (NSUInteger i = 0; i < rows.count; i++) {
            NSView *r = rows[i];
            r.frame = NSMakeRect(4, 4 + i * rowH, cardW - 8, rowH);
            [card addSubview:r];
        }
        [self.settingsDocView addSubview:card];
        y += cardH + 14.0;
    };

    NSView *(^makeInfoRow)(NSString *, NSColor *, NSString *) = ^NSView *(NSString *sym, NSColor *symColor, NSString *text) {
        NSView *row = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        NSImageView *iv = [[NSImageView alloc] initWithFrame:NSMakeRect(8, 6, 16, 16)];
        NSImage *im = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:@""];
        im = [im imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11.5 weight:NSFontWeightRegular]];
        iv.image = im;
        iv.imageScaling = NSImageScaleProportionallyDown;
        iv.contentTintColor = symColor;
        [row addSubview:iv];

        NSTextField *tf = [NSTextField labelWithString:text];
        tf.frame = NSMakeRect(28, 6, cardW - 42, 16);
        tf.font = [NSFont systemFontOfSize:11.5];
        tf.textColor = [NSColor secondaryLabelColor];
        tf.lineBreakMode = NSLineBreakByTruncatingTail;
        [row addSubview:tf];
        return row;
    };

    NSView *(^makeActionRow)(NSString *, NSString *, BOOL, BOOL, void (^)(void)) =
    ^NSView *(NSString *sym, NSString *title, BOOL destructive, BOOL enabled, void (^action)(void)) {
        RelayHoverButton *btn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        btn.cornerRadius = 6.0;
        btn.enabled = enabled;
        NSColor *iconCol = destructive ? [NSColor systemRedColor] : (enabled ? [NSColor secondaryLabelColor] : [NSColor tertiaryLabelColor]);
        NSColor *textCol = destructive ? [NSColor systemRedColor] : (enabled ? [NSColor labelColor] : [NSColor tertiaryLabelColor]);
        [btn configureIcon:sym
                 iconColor:iconCol
                  iconSize:11.5
                     title:title
                titleColor:textCol
                  fontSize:12.0
                    weight:NSFontWeightRegular
                  centered:NO];
        btn.onClick = action;
        return btn;
    };

    // 0. GENERAL (Launch at Login)
    NSMutableArray<NSView *> *genRows = [NSMutableArray array];
    {
        BOOL launchOnLogin = [a isLaunchAtLoginEnabled];
        RelayHoverButton *btn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        btn.cornerRadius = 6.0;
        [btn configureIcon:launchOnLogin ? @"checkmark.circle.fill" : @"circle"
                 iconColor:launchOnLogin ? [NSColor systemBlueColor] : [NSColor secondaryLabelColor]
                  iconSize:11.5
                     title:@"Start at Login"
                titleColor:[NSColor labelColor]
                  fontSize:12.0
                    weight:launchOnLogin ? NSFontWeightMedium : NSFontWeightRegular
                  centered:NO];
        btn.onClick = ^{
            [weakSelf.app toggleLaunchAtLogin];
            [weakSelf rebuildSettingsContent];
        };
        [genRows addObject:btn];
    }
    [genRows addObject:makeActionRow(@"wand.and.stars", @"Setup Assistant…", NO, YES, ^{
        [weakSelf.app.statusPopover performClose:nil];
        [weakSelf.app showSetupWizardStartingAtPage:0];
    })];
    if (a.notifAuthStatus == UNAuthorizationStatusDenied) {
        RelayHoverButton *notifBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        notifBtn.cornerRadius = 6.0;
        [notifBtn configureIcon:@"bell.slash.fill"
                      iconColor:[NSColor systemOrangeColor]
                       iconSize:11.5
                          title:@"Enable Notifications in System Settings"
                     titleColor:[NSColor systemOrangeColor]
                       fontSize:11.5
                         weight:NSFontWeightMedium
                       centered:NO];
        notifBtn.onClick = ^{
            relayOpenNotificationsSettings();
        };
        [genRows addObject:notifBtn];
    }
    if (!relayHasFullDiskAccess()) {
        RelayHoverButton *fdaBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        fdaBtn.cornerRadius = 6.0;
        [fdaBtn configureIcon:@"exclamationmark.triangle.fill"
                    iconColor:[NSColor systemOrangeColor]
                     iconSize:11.5
                        title:@"Grant Full Disk Access (Mac → Phone DND)"
                   titleColor:[NSColor systemOrangeColor]
                     fontSize:11.5
                       weight:NSFontWeightMedium
                     centered:NO];
        fdaBtn.onClick = ^{
            NSURL *url = [NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"];
            if (url) [[NSWorkspace sharedWorkspace] openURL:url];
        };
        [genRows addObject:fdaBtn];
    }
    addSection(@"GENERAL", genRows);

    // 1. CONNECTION
    NSMutableArray<NSView *> *connRows = [NSMutableArray array];
    [connRows addObject:makeActionRow(@"bolt.horizontal", @"Reconnect", NO, YES, ^{
        [weakSelf.app onReconnect:nil];
    })];
    [connRows addObject:makeActionRow(@"square.grid.2x2", @"Refresh App List", NO, a.appcastAvailable, ^{
        [weakSelf.app onRefreshAppList:nil];
    })];
    if (a.deviceLinkConnected && a.keyboxLoaded && !a.keyboxExpired && !a.appcastAvailable) {
        [connRows addObject:makeActionRow(@"iphone.badge.play", @"Enable App Streaming on Phone…", NO, YES, ^{
            [weakSelf.app onTriggerAppcastSetup:nil];
        })];
    }
    addSection(@"CONNECTION", connRows);

    // 1b. TARGET DEVICE (only shown when multiple Android devices exist)
    if (a.availableDevices.count > 1) {
        NSMutableArray<NSView *> *devRows = [NSMutableArray array];
        BOOL isAuto = (a.preferredDevice.length == 0);
        NSString *autoSym = isAuto ? @"checkmark.circle.fill" : @"sparkles";
        NSString *autoTitle = @"Automatic (Prefer Phone)";
        RelayHoverButton *autoBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        autoBtn.cornerRadius = 6.0;
        [autoBtn configureIcon:autoSym
                     iconColor:isAuto ? [NSColor systemBlueColor] : [NSColor secondaryLabelColor]
                      iconSize:11.5
                         title:autoTitle
                    titleColor:[NSColor labelColor]
                      fontSize:12.0
                        weight:isAuto ? NSFontWeightMedium : NSFontWeightRegular
                      centered:NO];
        autoBtn.onClick = ^{
            [weakSelf.app onSelectDevice:nil];
        };
        [devRows addObject:autoBtn];

        for (NSDictionary *dev in a.availableDevices) {
            NSString *name = [dev[@"name"] isKindOfClass:[NSString class]] ? dev[@"name"] : @"";
            if (name.length == 0) continue;
            NSString *ff = [dev[@"form_factor"] isKindOfClass:[NSString class]] ? dev[@"form_factor"] : @"phone";
            BOOL isSelected = (a.preferredDevice.length > 0 && [a.preferredDevice isEqualToString:name]);
            NSString *sym = isSelected
                ? @"checkmark.circle.fill"
                : ([ff isEqualToString:@"tablet"] ? @"ipad" : @"iphone");
            RelayHoverButton *btn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
            btn.cornerRadius = 6.0;
            [btn configureIcon:sym
                     iconColor:isSelected ? [NSColor systemBlueColor] : [NSColor secondaryLabelColor]
                      iconSize:11.5
                         title:name
                    titleColor:[NSColor labelColor]
                      fontSize:12.0
                        weight:isSelected ? NSFontWeightMedium : NSFontWeightRegular
                      centered:NO];
            btn.onClick = ^{
                [weakSelf.app onSelectDevice:name];
            };
            [devRows addObject:btn];
        }
        addSection(@"TARGET DEVICE", devRows);
    }

    // 2. ATTESTATION KEYBOX
    NSMutableArray<NSView *> *kbRows = [NSMutableArray array];
    if (a.keyboxLoaded) {
        if (a.keyboxRevoked) {
            [kbRows addObject:makeInfoRow(@"exclamationmark.triangle.fill", [NSColor systemOrangeColor], @"Revoked — update or replace keybox.xml")];
        } else if (a.keyboxExpired) {
            NSString *expLabel = a.keyboxExpiresAt.length > 0
                ? [NSString stringWithFormat:@"Expired %@ — replace keybox.xml", a.keyboxExpiresAt]
                : @"Expired — replace keybox.xml";
            [kbRows addObject:makeInfoRow(@"exclamationmark.triangle.fill", [NSColor systemOrangeColor], expLabel)];
        } else {
            NSString *validLabel = a.keyboxExpiresAt.length > 0
                ? [NSString stringWithFormat:@"Valid until %@", a.keyboxExpiresAt]
                : @"Keybox loaded";
            if (a.attestationSent) {
                validLabel = [NSString stringWithFormat:@"%@ · Active", validLabel];
            }
            [kbRows addObject:makeInfoRow(@"checkmark.seal.fill", [NSColor systemGreenColor], validLabel)];
        }
    }
    {
        BOOL autoUpd = a.keyboxAutoUpdate;
        RelayHoverButton *btn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(0, 0, cardW - 8, 28)];
        btn.cornerRadius = 6.0;
        [btn configureIcon:autoUpd ? @"checkmark.circle.fill" : @"circle"
                 iconColor:autoUpd ? [NSColor systemBlueColor] : [NSColor secondaryLabelColor]
                  iconSize:11.5
                     title:@"Auto-Update Keybox"
                titleColor:[NSColor labelColor]
                  fontSize:12.0
                    weight:autoUpd ? NSFontWeightMedium : NSFontWeightRegular
                  centered:NO];
        btn.onClick = ^{
            [weakSelf.app onToggleKeyboxAutoUpdate:nil];
        };
        [kbRows addObject:btn];
    }
    [kbRows addObject:makeActionRow(@"arrow.down.circle", a.keyboxLoaded ? @"Update Keybox Now" : @"Download Latest Keybox", NO, a.busyAction.length == 0, ^{
        [weakSelf.app onUpdateKeyboxNow:nil];
    })];
    if (a.keyboxLoaded) {
        [kbRows addObject:makeActionRow(@"doc.badge.arrow.up", @"Replace keybox.xml…", NO, YES, ^{
            [weakSelf.app.statusPopover performClose:nil];
            [weakSelf.app onImportKeybox:nil];
        })];
        [kbRows addObject:makeActionRow(@"trash", @"Remove Keybox", YES, YES, ^{
            [weakSelf.app onClearKeybox:nil];
        })];
    } else {
        [kbRows addObject:makeActionRow(@"doc.badge.arrow.up", @"Import keybox.xml…", NO, YES, ^{
            [weakSelf.app.statusPopover performClose:nil];
            [weakSelf.app onImportKeybox:nil];
        })];
    }
    addSection(@"ATTESTATION KEYBOX", kbRows);

    // 3. GOOGLE ACCOUNT
    NSMutableArray<NSView *> *acctRows = [NSMutableArray array];
    if (a.signedIn) {
        NSString *email = a.accountEmail.length > 0 ? a.accountEmail : @"Signed in";
        [acctRows addObject:makeInfoRow(@"person.circle.fill", [NSColor secondaryLabelColor], email)];
        [acctRows addObject:makeActionRow(@"arrow.triangle.2.circlepath", @"Sync Credentials Now", NO, a.busyAction.length == 0, ^{
            [weakSelf.app onSyncCredentials:nil];
        })];
        [acctRows addObject:makeActionRow(@"rectangle.portrait.and.arrow.right", @"Sign Out", YES, a.busyAction.length == 0, ^{
            [weakSelf.app onGoogleSignOut:nil];
        })];
    } else {
        [acctRows addObject:makeActionRow(@"person.crop.circle.badge.plus", @"Sign in with Google…", NO, a.busyAction.length == 0, ^{
            [weakSelf.app.statusPopover performClose:nil];
            [weakSelf.app onGoogleSignIn:nil];
        })];
    }
    addSection(@"GOOGLE ACCOUNT", acctRows);

    NSString *appVersion = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    if (appVersion.length > 0) {
        NSTextField *verLbl = [NSTextField labelWithString:[NSString stringWithFormat:@"Relay %@", appVersion]];
        verLbl.frame = NSMakeRect(cardX, y - 4, cardW, 14);
        verLbl.alignment = NSTextAlignmentCenter;
        verLbl.font = [NSFont systemFontOfSize:10.5 weight:NSFontWeightRegular];
        verLbl.textColor = [NSColor tertiaryLabelColor];
        [self.settingsDocView addSubview:verLbl];
        y += 20.0;
    }

    CGFloat minH = self.settingsScrollView.bounds.size.height;
    self.settingsDocView.frame = NSMakeRect(0, 0, kPopoverWidth, MAX(minH, y));
}

@end

