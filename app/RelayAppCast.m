#import "RelayInternal.h"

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

// ---------------------------------------------------------------------------
// Detached Bottom Floating Pill Controller (AirSync-Mac Newer UI: Back + Clipboard)

@implementation RelayApp (AppCast)

#pragma mark - AirSync-Mac Newer Stream Window (macOS 14 10pt Window + 24pt Hover Video + Free Resize)

- (NSSize)preferredAppCastWindowSize {
    NSRect vis = [NSScreen mainScreen].visibleFrame;
    CGFloat maxH = MAX(480.0, vis.size.height - 96.0);
    CGFloat maxW = MAX(320.0, vis.size.width - 96.0);
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    CGFloat savedW = [ud doubleForKey:kAppCastWinWDefaultsKey];
    CGFloat savedH = [ud doubleForKey:kAppCastWinHDefaultsKey];
    if (savedW >= 240.0 && savedH >= 320.0) {
        return NSMakeSize(MIN(maxW, round(savedW)), MIN(maxH, round(savedH)));
    }
    CGFloat h = MIN(kDefaultStreamWinHeight, maxH);
    CGFloat w = MIN(maxW, round(h * (kDefaultStreamWinWidth / kDefaultStreamWinHeight)));
    return NSMakeSize(MAX(340.0, w), h);
}

- (void)computeStreamParamsForWindowSize:(NSSize)sz
                            backingScale:(CGFloat)scale
                                outWidth:(int *)outW
                               outHeight:(int *)outH
                                  outDpi:(int *)outDpi {
    CGFloat s = scale > 0 ? scale : 2.0;
    double rawW = MAX(320.0, sz.width * s);
    double rawH = MAX(480.0, sz.height * s);
    double maxW = rawH > rawW ? 1080.0 : 1920.0;
    double maxH = rawH > rawW ? 1920.0 : 1080.0;
    double clamp = MIN(1.0, MIN(maxW / rawW, maxH / rawH));
    int w = MAX(320, ((int)llround((rawW * clamp) / 16.0)) * 16);
    int h = MAX(480, ((int)llround((rawH * clamp) / 16.0)) * 16);
    int dpi = (int)MAX(200, MIN(420, round(165.0 * s * clamp)));
    if (outW) *outW = w;
    if (outH) *outH = h;
    if (outDpi) *outDpi = dpi;
}

- (void)ensureAppCastWindowForPackage:(NSString *)pkg label:(NSString *)label width:(NSInteger)w height:(NSInteger)h {
    NSString *niceLabel = label.length > 0 ? label : [self labelForPackage:pkg];
    self.appcastPackage = pkg;
    self.appcastAppLabel = niceLabel;

    if (self.appcastWindow) {
        [self updateAppCastHeaderTitle];
        self.appcastConnectingIcon.image = [self iconForPackage:pkg label:niceLabel size:48.0];
        [self.appcastWindow makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
        return;
    }

    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    NSSize prefSz = [self preferredAppCastWindowSize];
    CGFloat winW = prefSz.width;
    CGFloat winH = prefSz.height;
    int defW = 848, defH = 1440, defDpi = 330;
    [self computeStreamParamsForWindowSize:prefSz
                              backingScale:[NSScreen mainScreen].backingScaleFactor
                                  outWidth:&defW
                                 outHeight:&defH
                                    outDpi:&defDpi];
    NSInteger reqW = w > 0 ? w : defW;
    NSInteger reqH = h > 0 ? h : defH;

    NSRect frame = NSMakeRect(0, 0, winW, winH);
    NSWindow *win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable | NSWindowStyleMaskFullSizeContentView)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    win.backgroundColor = [NSColor clearColor];
    win.opaque = NO;
    win.hasShadow = YES;
    win.titlebarAppearsTransparent = YES;
    win.titleVisibility = NSWindowTitleHidden;
    win.movableByWindowBackground = NO;
    win.restorable = NO;
    win.level = NSFloatingWindowLevel;
    win.minSize = NSMakeSize(240.0, 320.0);
    // Free resizing enabled (no contentAspectRatio lock!) — windowDidEndLiveResize resizes Android VirtualDisplay!
    win.delegate = self;
    win.releasedWhenClosed = NO;

    [win standardWindowButton:NSWindowCloseButton].hidden = YES;
    [win standardWindowButton:NSWindowMiniaturizeButton].hidden = YES;
    [win standardWindowButton:NSWindowZoomButton].hidden = YES;
    win.movable = NO;
    [win center];

    NSView *root = [[NSView alloc] initWithFrame:frame];
    root.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    root.wantsLayer = YES;
    root.layer.backgroundColor = [NSColor clearColor].CGColor;

    // Outer frosted macOS 14 window shell (tight 10pt corner radius)
    NSVisualEffectView *shell = [[NSVisualEffectView alloc] initWithFrame:root.bounds];
    shell.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    shell.material = NSVisualEffectMaterialHUDWindow;
    shell.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    shell.state = NSVisualEffectStateActive;
    shell.wantsLayer = YES;
    shell.layer.cornerRadius = kMacOS14WindowRadius;
    shell.layer.cornerCurve = kCACornerCurveContinuous;
    shell.layer.masksToBounds = YES;
    shell.layer.borderWidth = 0.75;
    shell.layer.borderColor = [NSColor.whiteColor colorWithAlphaComponent:0.14].CGColor;
    shell.alphaValue = 0.94;
    [root addSubview:shell];
    self.appcastOuterShell = shell;

    // Video clip container (10pt edge-to-edge normally, animates smoothly to 24pt inset on hover)
    NSView *clip = [[NSView alloc] initWithFrame:root.bounds];
    clip.wantsLayer = YES;
    clip.layer.masksToBounds = YES;
    clip.layer.cornerRadius = kMacOS14WindowRadius;
    clip.layer.cornerCurve = kCACornerCurveContinuous;
    clip.layer.backgroundColor = [NSColor clearColor].CGColor;
    [root addSubview:clip];
    self.appcastVideoClipView = clip;

    RelayAppCastView *videoView = [[RelayAppCastView alloc] initWithFrame:clip.bounds];
    videoView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    videoView.requestedWidth = reqW;
    videoView.requestedHeight = reqH;
    videoView.streamWidth = reqW;
    videoView.streamHeight = reqH;
    videoView.alphaValue = 0.0;
    __weak typeof(self) weakSelf = self;
    videoView.commandSink = ^(NSDictionary *cmd) {
        [weakSelf sendDaemonCommand:cmd];
    };
    videoView.onToggleControlsShortcut = ^{
        [weakSelf toggleMirrorControls];
    };
    videoView.onCloseShortcut = ^{
        [weakSelf closeAppCastWindowAndStopDaemon:YES];
    };
    videoView.onPasteShortcut = ^{
        [weakSelf onAppcastSendClipboard:nil];
    };
    videoView.onToastMessage = ^(NSString *msg) {
        [weakSelf showStreamToast:msg];
    };
    [clip addSubview:videoView];
    self.appcastView = videoView;

    // Loading overlay (centered app logo + spinner only — used on launch AND while resizing)
    NSView *conn = [[NSView alloc] initWithFrame:clip.bounds];
    conn.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [clip addSubview:conn];
    self.appcastConnectingOverlay = conn;

    NSImageView *iconView = [[NSImageView alloc] initWithFrame:NSMakeRect(0, 0, 48, 48)];
    iconView.image = [self iconForPackage:pkg label:niceLabel size:48.0];
    [conn addSubview:iconView];
    self.appcastConnectingIcon = iconView;

    NSProgressIndicator *spin = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(0, 0, 18, 18)];
    spin.style = NSProgressIndicatorStyleSpinning;
    spin.controlSize = NSControlSizeSmall;
    [spin startAnimation:nil];
    [conn addSubview:spin];
    self.appcastConnectingSpinner = spin;

    // Subtle toast pill inside video clip (container + vertically centered label)
    NSView *toastBox = [[NSView alloc] initWithFrame:NSMakeRect((winW - 140) * 0.5, 16, 140, 24)];
    toastBox.wantsLayer = YES;
    toastBox.layer.backgroundColor = [NSColor.blackColor colorWithAlphaComponent:0.76].CGColor;
    toastBox.layer.cornerRadius = 12.0;
    toastBox.layer.cornerCurve = kCACornerCurveContinuous;
    toastBox.layer.masksToBounds = YES;
    toastBox.alphaValue = 0.0;
    toastBox.autoresizingMask = NSViewMinXMargin | NSViewMaxXMargin | NSViewMaxYMargin;

    NSTextField *toast = [NSTextField labelWithString:@""];
    toast.alignment = NSTextAlignmentCenter;
    toast.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    toast.textColor = [NSColor whiteColor];
    [toastBox addSubview:toast];

    [clip addSubview:toastBox];
    self.appcastToastContainer = toastBox;
    self.appcastToastLabel = toast;

    // Hover-revealed 36pt draggable header
    RelayDragHeaderView *header = [[RelayDragHeaderView alloc] initWithFrame:NSMakeRect(0, winH - kHoverHeaderHeight, winW, kHoverHeaderHeight)];
    header.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    header.alphaValue = 0.0;
    header.hidden = YES;
    header.onMouseExit = ^{
        [weakSelf setAppCastHovering:NO];
    };
    [root addSubview:header];
    self.appcastHeaderView = header;

    NSTextField *hdrTitle = [NSTextField labelWithString:@""];
    hdrTitle.frame = NSMakeRect(66, 9, winW - 132, 18);
    hdrTitle.autoresizingMask = NSViewWidthSizable;
    hdrTitle.alignment = NSTextAlignmentCenter;
    hdrTitle.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold];
    hdrTitle.textColor = [NSColor.labelColor colorWithAlphaComponent:0.75];
    hdrTitle.lineBreakMode = NSLineBreakByTruncatingTail;
    [header addSubview:hdrTitle];
    self.appcastHeaderTitle = hdrTitle;

    // Bottom hover hint ("⌘B to toggle controls")
    NSTextField *hint = [NSTextField labelWithString:@"⌘B to toggle controls"];
    hint.frame = NSMakeRect(16, 6, winW - 32, 14);
    hint.autoresizingMask = NSViewWidthSizable | NSViewMaxYMargin;
    hint.alignment = NSTextAlignmentCenter;
    hint.font = [NSFont systemFontOfSize:10.0 weight:NSFontWeightMedium];
    hint.textColor = [NSColor.labelColor colorWithAlphaComponent:0.45];
    hint.alphaValue = 0.0;
    [root addSubview:hint];
    self.appcastControlsHint = hint;

    // Top 10pt invisible hover trigger strip
    RelayHoverTriggerView *trigger = [[RelayHoverTriggerView alloc] initWithFrame:NSMakeRect(0, winH - 10.0, winW, 10.0)];
    trigger.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    trigger.onMouseEnter = ^{
        [weakSelf setAppCastHovering:YES];
    };
    [root addSubview:trigger];
    self.appcastTopHoverStrip = trigger;

    win.contentView = root;
    self.appcastWindow = win;
    self.appcastHovering = NO;
    self.appcastFirstFrameReceived = NO;

    [self updateAppCastHeaderTitle];
    [self layoutAppCastVideoClipAnimated:NO];

    [win makeKeyAndOrderFront:nil];
    [win makeFirstResponder:videoView];
    [NSApp activateIgnoringOtherApps:YES];
    self.appcastWindowActive = YES;
    [self refreshPopoverUI];
}

- (void)updateAppCastHeaderTitle {
    if (!self.appcastWindow) return;
    NSString *appName = self.appcastAppLabel.length > 0 ? self.appcastAppLabel : [self labelForPackage:self.appcastPackage];
    NSString *t = [NSString stringWithFormat:@"%@ · %@", self.deviceName ?: @"Phone", appName];
    self.appcastWindow.title = t;
    self.appcastHeaderTitle.stringValue = t;
}

- (void)centerConnectingOverlaySubviews {
    if (!self.appcastConnectingOverlay) return;
    CGFloat w = self.appcastConnectingOverlay.bounds.size.width;
    CGFloat h = self.appcastConnectingOverlay.bounds.size.height;
    CGFloat iconSz = 48.0;
    if (self.appcastConnectingSpinner.hidden) {
        // Resize mode: dead-center ONLY the app logo (no spinner)
        self.appcastConnectingIcon.frame = NSMakeRect(floor((w - iconSz) * 0.5),
                                                      floor((h - iconSz) * 0.5),
                                                      iconSz,
                                                      iconSz);
    } else {
        // Initial launch mode: dead-center app logo + spinner together
        CGFloat spinSz = 18.0;
        CGFloat gap = 14.0;
        CGFloat totalH = iconSz + gap + spinSz;
        CGFloat blockY = floor((h - totalH) * 0.5);
        self.appcastConnectingSpinner.frame = NSMakeRect(floor((w - spinSz) * 0.5), blockY, spinSz, spinSz);
        self.appcastConnectingIcon.frame = NSMakeRect(floor((w - iconSz) * 0.5), blockY + spinSz + gap, iconSz, iconSz);
    }
}

- (void)layoutAppCastVideoClipAnimated:(BOOL)animated {
    if (!self.appcastWindow || !self.appcastVideoClipView) return;
    NSRect bounds = self.appcastWindow.contentView.bounds;
    NSRect targetFrame;
    CGFloat targetRadius;
    CGFloat shellAlpha;
    BOOL showingLoading = (!self.appcastFirstFrameReceived || self.appcastResizing);

    if (self.appcastHovering) {
        // AirSync-Mac hover inset inside 10pt macOS 14 window:
        // preserve window aspect ratio inside [top: 44, bottom: 24, sides: 8] so video never crops or letterboxes!
        CGFloat topInset = kHoverHeaderHeight + 8.0;
        CGFloat bottomInset = 24.0;
        CGFloat sideInset = 8.0;
        CGFloat availW = MAX(40.0, bounds.size.width - sideInset * 2.0);
        CGFloat availH = MAX(40.0, bounds.size.height - topInset - bottomInset);
        CGFloat fitScale = MIN(availW / MAX(bounds.size.width, 1.0), availH / MAX(bounds.size.height, 1.0));
        CGFloat fw = round(bounds.size.width * fitScale);
        CGFloat fh = round(bounds.size.height * fitScale);
        CGFloat fx = floor((bounds.size.width - fw) * 0.5);
        CGFloat fy = floor(bottomInset + (availH - fh) * 0.5);
        targetFrame = NSMakeRect(fx, fy, fw, fh);
        targetRadius = kHoverVideoRadius;
        shellAlpha = 0.94;
    } else {
        targetFrame = bounds;
        targetRadius = kMacOS14WindowRadius;
        shellAlpha = showingLoading ? 0.94 : 0.0;
    }

    if (!animated) {
        self.appcastVideoClipView.frame = targetFrame;
        self.appcastVideoClipView.layer.cornerRadius = targetRadius;
        self.appcastOuterShell.alphaValue = shellAlpha;
        [self centerConnectingOverlaySubviews];
        return;
    }

    CABasicAnimation *radAnim = [CABasicAnimation animationWithKeyPath:@"cornerRadius"];
    radAnim.fromValue = @(self.appcastVideoClipView.layer.presentationLayer ? self.appcastVideoClipView.layer.presentationLayer.cornerRadius : self.appcastVideoClipView.layer.cornerRadius);
    radAnim.toValue = @(targetRadius);
    radAnim.duration = 0.26;
    radAnim.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
    self.appcastVideoClipView.layer.cornerRadius = targetRadius;
    [self.appcastVideoClipView.layer addAnimation:radAnim forKey:@"cornerRadius"];

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.26;
        ctx.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
        self.appcastVideoClipView.animator.frame = targetFrame;
        self.appcastOuterShell.animator.alphaValue = shellAlpha;
        self.appcastControlsHint.animator.alphaValue = self.appcastHovering ? 1.0 : 0.0;
    } completionHandler:^{
        [self centerConnectingOverlaySubviews];
    }];
}

- (void)setAppCastHovering:(BOOL)hovering {
    if (!self.appcastWindow || self.appcastHovering == hovering) return;
    self.appcastHovering = hovering;

    self.appcastWindow.movable = hovering;
    [self.appcastWindow standardWindowButton:NSWindowCloseButton].hidden = !hovering;
    [self.appcastWindow standardWindowButton:NSWindowMiniaturizeButton].hidden = !hovering;
    [self.appcastWindow standardWindowButton:NSWindowZoomButton].hidden = YES;

    if (hovering) {
        self.appcastTopHoverStrip.hidden = YES;
        self.appcastHeaderView.hidden = NO;
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
            ctx.duration = 0.20;
            self.appcastHeaderView.animator.alphaValue = 1.0;
        } completionHandler:nil];
    } else {
        self.appcastTopHoverStrip.hidden = NO;
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
            ctx.duration = 0.18;
            self.appcastHeaderView.animator.alphaValue = 0.0;
        } completionHandler:^{
            if (!self.appcastHovering) {
                self.appcastHeaderView.hidden = YES;
            }
        }];
    }

    [self layoutAppCastVideoClipAnimated:YES];
}

- (void)showAppCastLoadingOverlayAnimated:(BOOL)animated showSpinner:(BOOL)showSpinner {
    if (!self.appcastWindow || !self.appcastConnectingOverlay) return;
    self.appcastConnectingIcon.image = [self iconForPackage:self.appcastPackage
                                                      label:self.appcastAppLabel
                                                       size:48.0];
    self.appcastConnectingSpinner.hidden = !showSpinner;
    if (showSpinner) {
        [self.appcastConnectingSpinner startAnimation:nil];
    } else {
        [self.appcastConnectingSpinner stopAnimation:nil];
    }
    [self centerConnectingOverlaySubviews];
    self.appcastConnectingOverlay.hidden = NO;

    if (!animated) {
        self.appcastView.alphaValue = 0.0;
        self.appcastConnectingOverlay.alphaValue = 1.0;
        self.appcastOuterShell.alphaValue = 0.94;
        return;
    }

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.18;
        ctx.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
        self.appcastView.animator.alphaValue = 0.0;
        self.appcastConnectingOverlay.animator.alphaValue = 1.0;
        self.appcastOuterShell.animator.alphaValue = 0.94;
    } completionHandler:nil];
}

- (void)hideAppCastLoadingOverlay {
    if (!self.appcastWindow) return;
    if (self.appcastResizeRevealBlock) {
        dispatch_block_cancel(self.appcastResizeRevealBlock);
        self.appcastResizeRevealBlock = nil;
    }
    self.appcastResizing = NO;
    [self.appcastConnectingSpinner stopAnimation:nil];

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.32;
        ctx.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
        self.appcastView.animator.alphaValue = 1.0;
        self.appcastConnectingOverlay.animator.alphaValue = 0.0;
        if (!self.appcastHovering) {
            self.appcastOuterShell.animator.alphaValue = 0.0;
        }
    } completionHandler:^{
        if (!self.appcastResizing && self.appcastFirstFrameReceived) {
            self.appcastConnectingOverlay.hidden = YES;
        }
    }];

    [self updateFloatingPillVisibility];
}

- (void)handleAppCastFrameRenderedWithWidth:(NSInteger)fw height:(NSInteger)fh {
    if (!self.appcastWindow) return;
    if (!self.appcastFirstFrameReceived) {
        self.appcastFirstFrameReceived = YES;
        [self hideAppCastLoadingOverlay];
        return;
    }
    if (self.appcastResizing && !self.appcastLiveResizeInProgress) {
        if (fw > 0 && fh > 0 && (fw != self.appcastResizePrevW || fh != self.appcastResizePrevH)) {
            [self hideAppCastLoadingOverlay];
        }
    }
}

- (void)toggleMirrorControls {
    self.showMirrorControls = !self.showMirrorControls;
    [[NSUserDefaults standardUserDefaults] setBool:self.showMirrorControls forKey:kShowControlsDefaultsKey];
    [self updateFloatingPillVisibility];
}

- (void)updateFloatingPillVisibility {
    if (!self.appcastWindow) {
        [self.floatingPill hideAnimated:NO];
        return;
    }
    if (self.appcastWindowActive && self.appcastFirstFrameReceived && self.showMirrorControls) {
        [self.floatingPill showRelativeToParent:self.appcastWindow];
    } else {
        [self.floatingPill hideAnimated:YES];
    }
}

- (void)showStreamToast:(NSString *)msg {
    if (!self.appcastWindow || !self.appcastToastContainer || !self.appcastToastLabel || msg.length == 0) return;
    if (self.appcastToastCancelBlock) {
        dispatch_block_cancel(self.appcastToastCancelBlock);
        self.appcastToastCancelBlock = nil;
    }
    self.appcastToastLabel.stringValue = msg;
    [self.appcastToastLabel sizeToFit];
    NSSize textSz = self.appcastToastLabel.frame.size;
    CGFloat w = MAX(72.0, ceil(textSz.width) + 24.0);
    CGFloat h = 24.0;
    CGFloat cw = self.appcastVideoClipView.bounds.size.width;
    self.appcastToastContainer.frame = NSMakeRect(floor((cw - w) * 0.5), 14.0, w, h);
    self.appcastToastLabel.frame = NSMakeRect(floor((w - textSz.width) * 0.5),
                                              floor((h - textSz.height) * 0.5),
                                              ceil(textSz.width),
                                              ceil(textSz.height));

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.16;
        self.appcastToastContainer.animator.alphaValue = 1.0;
    } completionHandler:nil];

    __weak typeof(self) weakSelf = self;
    dispatch_block_t hideBlock = dispatch_block_create(0, ^{
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
            ctx.duration = 0.24;
            weakSelf.appcastToastContainer.animator.alphaValue = 0.0;
        } completionHandler:nil];
    });
    self.appcastToastCancelBlock = hideBlock;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), hideBlock);
}

- (void)openAppCastWindowForPackage:(NSString *)pkg videoPort:(uint16_t)port width:(NSInteger)w height:(NSInteger)h {
    NSString *label = [self labelForPackage:pkg];
    BOOL reuseExistingWindow = (self.appcastWindow != nil && self.appcastSockFd < 0);
    if (!reuseExistingWindow && self.appcastWindow != nil) {
        [self closeAppCastWindowAndStopDaemon:NO];
    }

    [self ensureAppCastWindowForPackage:pkg label:label width:w height:h];
    if (w > 0 && h > 0) {
        self.appcastView.requestedWidth = w;
        self.appcastView.requestedHeight = h;
        self.appcastView.streamWidth = w;
        self.appcastView.streamHeight = h;
    }
    [self startAppCastVideoReaderOnPort:port];
}

- (void)closeAppCastWindowAndStopDaemon:(BOOL)notifyDaemon {
    self.appcastReaderActive = NO;
    if (self.appcastSockFd >= 0) {
        shutdown(self.appcastSockFd, SHUT_RDWR);
        close(self.appcastSockFd);
        self.appcastSockFd = -1;
    }
    if (self.appcastToastCancelBlock) {
        dispatch_block_cancel(self.appcastToastCancelBlock);
        self.appcastToastCancelBlock = nil;
    }
    if (self.appcastResizeRevealBlock) {
        dispatch_block_cancel(self.appcastResizeRevealBlock);
        self.appcastResizeRevealBlock = nil;
    }
    [self.floatingPill hideAnimated:NO];
    if (self.appcastWindow) {
        self.appcastWindow.delegate = nil;
        [self.appcastWindow orderOut:nil];
        self.appcastWindow = nil;
    }
    self.appcastOuterShell = nil;
    self.appcastHeaderView = nil;
    self.appcastHeaderTitle = nil;
    self.appcastTopHoverStrip = nil;
    self.appcastVideoClipView = nil;
    self.appcastView = nil;
    self.appcastConnectingOverlay = nil;
    self.appcastConnectingIcon = nil;
    self.appcastConnectingSpinner = nil;
    self.appcastControlsHint = nil;
    self.appcastToastContainer = nil;
    self.appcastToastLabel = nil;
    self.appcastPackage = nil;
    self.appcastAppLabel = nil;
    self.appcastHovering = NO;
    self.appcastFirstFrameReceived = NO;
    self.appcastResizing = NO;
    self.appcastLiveResizeInProgress = NO;
    self.appcastWindowActive = NO;

    if (!self.loginWindow && !self.setupWindow) {
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    }
    [self refreshPopoverUI];
    if (notifyDaemon) {
        [self sendDaemonCommand:@{@"cmd": @"stop_appcast"}];
    }
}

#pragma mark - NSWindowDelegate (Stream & Login Windows)

- (void)windowWillClose:(NSNotification *)notification {
    if (notification.object == self.loginWindow) {
        [self closeGoogleSignInWindow];
    } else if (notification.object == self.appcastWindow) {
        [self closeAppCastWindowAndStopDaemon:YES];
    } else if (notification.object == self.setupWindow) {
        [self closeSetupWizardMarkingCompleted:YES openPopover:NO];
    }
}

- (void)windowDidMove:(NSNotification *)notification {
    if (notification.object == self.appcastWindow) {
        [self.floatingPill updatePositionForParent:self.appcastWindow];
    }
}

- (void)windowDidResize:(NSNotification *)notification {
    if (notification.object == self.appcastWindow) {
        [self layoutAppCastVideoClipAnimated:NO];
        [self.floatingPill updatePositionForParent:self.appcastWindow];
    }
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    if (notification.object == self.appcastWindow) {
        self.appcastWindowActive = YES;
        [self pollLocalClipboard];
        [self updateFloatingPillVisibility];
    } else if (notification.object == self.setupWindow && self.setupPageIndex == 0) {
        [self refreshSetupPermissionsNow];
    }
}

- (void)windowDidResignKey:(NSNotification *)notification {
    if (notification.object == self.appcastWindow) {
        self.appcastWindowActive = NO;
        [self.appcastView releaseHeldModifiers];
        [self updateFloatingPillVisibility];
    }
}

- (void)windowWillStartLiveResize:(NSNotification *)notification {
    if (notification.object == self.appcastWindow && self.appcastFirstFrameReceived) {
        if (self.appcastResizeRevealBlock) {
            dispatch_block_cancel(self.appcastResizeRevealBlock);
            self.appcastResizeRevealBlock = nil;
        }
        self.appcastLiveResizeInProgress = YES;
        self.appcastResizing = YES;
        self.appcastResizePrevW = self.appcastView.streamWidth;
        self.appcastResizePrevH = self.appcastView.streamHeight;
        // Resizing shows ONLY the centered app logo (no spinner)
        [self showAppCastLoadingOverlayAnimated:YES showSpinner:NO];
    }
}

- (void)windowDidEndLiveResize:(NSNotification *)notification {
    if (notification.object == self.appcastWindow && self.appcastView && self.appcastWindow.contentView) {
        self.appcastLiveResizeInProgress = NO;
        // Use the full window bounds so resizing always fits edge-to-edge cleanly at any aspect ratio
        NSSize sz = self.appcastWindow.contentView.bounds.size;
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setDouble:sz.width forKey:kAppCastWinWDefaultsKey];
        [ud setDouble:sz.height forKey:kAppCastWinHDefaultsKey];

        int w = 848, h = 1440, dpi = 330;
        [self computeStreamParamsForWindowSize:sz
                                  backingScale:self.appcastWindow.backingScaleFactor
                                      outWidth:&w
                                     outHeight:&h
                                        outDpi:&dpi];
        self.appcastView.requestedWidth = w;
        self.appcastView.requestedHeight = h;
        [self sendDaemonCommand:@{
            @"cmd": @"appcast_resize",
            @"width": @(w),
            @"height": @(h),
            @"dpi": @(dpi)
        }];

        if (self.appcastResizing) {
            BOOL sameSize = (w == self.appcastResizePrevW && h == self.appcastResizePrevH);
            double fallbackDelay = sameSize ? 0.18 : 1.2;
            __weak typeof(self) weakSelf = self;
            dispatch_block_t reveal = dispatch_block_create(0, ^{
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (strongSelf && strongSelf.appcastResizing && !strongSelf.appcastLiveResizeInProgress) {
                    [strongSelf hideAppCastLoadingOverlay];
                }
            });
            self.appcastResizeRevealBlock = reveal;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(fallbackDelay * NSEC_PER_SEC)),
                           dispatch_get_main_queue(),
                           reveal);
        }
    }
}

#pragma mark - Hardware VideoToolbox & AudioToolbox Opus Stream Reader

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
        RelayOpusAudioPlayer *audioPlayer = [[RelayOpusAudioPlayer alloc] init];
        NSData *cachedSps = nil;
        NSData *cachedPps = nil;
        NSData *cachedVps = nil;

        uint8_t hdr[13];
        while (YES) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf || !strongSelf.appcastReaderActive) break;
            if (!readExactFd(fd, hdr, sizeof(hdr))) break;

            uint8_t flags = hdr[0];
            BOOL isAudio = (flags & 4) != 0;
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

            if (isAudio) {
                if (payData.length > 0) {
                    [audioPlayer enqueueOpusBytes:payData.bytes length:(UInt32)payData.length];
                }
                continue;
            }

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
                    [strongSelf handleAppCastFrameRenderedWithWidth:fw height:fh];
                }
                CFRelease(sampleBuf);
            });
        }

        [audioPlayer stop];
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

@end
