#import "RelayInternal.h"

NSString *const kFileProviderDomainId    = @"relay-android";
NSString *const kNotifCategoryDefault    = @"RELAY_NOTIF";
NSString *const kNotifCategoryReply      = @"RELAY_NOTIF_REPLY";
NSString *const kActionDismiss           = @"ACTION_DISMISS";
NSString *const kActionReply             = @"ACTION_REPLY";
NSString *const kRecentAppsDefaultsKey   = @"RelayRecentMirrorPackages";
NSString *const kShowControlsDefaultsKey = @"RelayShowMirrorControls";
NSString *const kAppCastWinWDefaultsKey  = @"RelayAppCastWindowWidth";
NSString *const kAppCastWinHDefaultsKey  = @"RelayAppCastWindowHeight";
NSString *const kSetupCompletedDefaultsKey  = @"RelaySetupCompleted";
NSString *const kSetupResumePageDefaultsKey = @"RelaySetupResumePage";

const CGFloat kDefaultStreamWinWidth  = 424.0;
const CGFloat kDefaultStreamWinHeight = 720.0;
const CGFloat kMacOS14WindowRadius    = 10.0;
const CGFloat kHoverVideoRadius       = 24.0;
const CGFloat kHoverHeaderHeight      = 36.0;
const CGFloat kPopoverWidth           = 312.0;
const CGFloat kPopoverHeight          = 468.0;

NSString *relayDataDirPath(void) {
    NSString *appSupport = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
    return [appSupport stringByAppendingPathComponent:@"Relay"];
}

NSString *sanitizedIconFilenameForPackage(NSString *pkg) {
    NSMutableString *out = [NSMutableString stringWithCapacity:pkg.length];
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    for (NSUInteger i = 0; i < pkg.length; i++) {
        unichar c = [pkg characterAtIndex:i];
        if ([allowed characterIsMember:c]) {
            [out appendFormat:@"%C", c];
        }
    }
    return out;
}

NSString *cachedIconPathForPackage(NSString *pkg) {
    NSString *safe = sanitizedIconFilenameForPackage(pkg);
    if (safe.length == 0) return nil;
    return [[[relayDataDirPath() stringByAppendingPathComponent:@"icons"]
             stringByAppendingPathComponent:safe]
            stringByAppendingPathExtension:@"png"];
}

// Deterministic squircle fallback icon while real PNG icons download from the phone
NSImage *fallbackAppIconForPackage(NSString *pkg, NSString *label, CGFloat size) {
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(size, size)];
    [img lockFocus];
    NSUInteger h = pkg.hash;
    CGFloat hue = (CGFloat)(h % 360) / 360.0;
    NSColor *topCol = [NSColor colorWithHue:hue saturation:0.62 brightness:0.86 alpha:1.0];
    NSColor *botCol = [NSColor colorWithHue:fmod(hue + 0.04, 1.0) saturation:0.72 brightness:0.64 alpha:1.0];

    NSRect rect = NSMakeRect(0, 0, size, size);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:rect xRadius:size * 0.26 yRadius:size * 0.26];
    NSGradient *grad = [[NSGradient alloc] initWithStartingColor:topCol endingColor:botCol];
    [grad drawInBezierPath:path angle:-90.0];

    NSString *letter = label.length > 0 ? [[label substringToIndex:1] uppercaseString] : @"?";
    NSDictionary *attrs = @{
        NSFontAttributeName: [NSFont systemFontOfSize:size * 0.46 weight:NSFontWeightSemibold],
        NSForegroundColorAttributeName: [NSColor whiteColor]
    };
    NSSize ts = [letter sizeWithAttributes:attrs];
    [letter drawAtPoint:NSMakePoint((size - ts.width) * 0.5, (size - ts.height) * 0.5) withAttributes:attrs];
    [img unlockFocus];
    return img;
}

NSImage *roundedAppIconFromImage(NSImage *src, CGFloat size) {
    if (!src) return nil;
    NSImage *out = [[NSImage alloc] initWithSize:NSMakeSize(size, size)];
    [out lockFocus];
    [[NSGraphicsContext currentContext] setImageInterpolation:NSImageInterpolationHigh];
    NSRect rect = NSMakeRect(0, 0, size, size);
    NSBezierPath *clip = [NSBezierPath bezierPathWithRoundedRect:rect xRadius:size * 0.24 yRadius:size * 0.24];
    [clip addClip];
    [src drawInRect:rect fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    [out unlockFocus];
    return out;
}

NSData *pngDataFromNotificationImage(NSImage *img, CGFloat targetSize, BOOL clipRounded) {
    if (!img) return nil;
    NSInteger px = (NSInteger)lrint(targetSize);
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:px
                      pixelsHigh:px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    if (!rep) return nil;
    [NSGraphicsContext saveGraphicsState];
    NSGraphicsContext *ctx = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
    [NSGraphicsContext setCurrentContext:ctx];
    ctx.imageInterpolation = NSImageInterpolationHigh;
    NSRect rect = NSMakeRect(0, 0, px, px);
    if (clipRounded) {
        NSBezierPath *clip = [NSBezierPath bezierPathWithRoundedRect:rect xRadius:px * 0.22 yRadius:px * 0.22];
        [clip addClip];
    }
    [img drawInRect:rect fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    [NSGraphicsContext restoreGraphicsState];
    return [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
}

NSImage *badgedSmallGlyphImage(NSImage *glyph, NSString *pkg, CGFloat size) {
    if (!glyph) return nil;
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(size, size)];
    [img lockFocus];
    [[NSGraphicsContext currentContext] setImageInterpolation:NSImageInterpolationHigh];
    NSUInteger h = pkg.hash;
    CGFloat hue = (CGFloat)(h % 360) / 360.0;
    NSColor *topCol = [NSColor colorWithHue:hue saturation:0.62 brightness:0.86 alpha:1.0];
    NSColor *botCol = [NSColor colorWithHue:fmod(hue + 0.04, 1.0) saturation:0.72 brightness:0.64 alpha:1.0];
    NSRect rect = NSMakeRect(0, 0, size, size);
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:rect xRadius:size * 0.24 yRadius:size * 0.24];
    NSGradient *grad = [[NSGradient alloc] initWithStartingColor:topCol endingColor:botCol];
    [grad drawInBezierPath:path angle:-90.0];

    CGFloat pad = size * 0.22;
    NSRect inner = NSMakeRect(pad, pad, size - pad * 2.0, size - pad * 2.0);
    [glyph drawInRect:inner fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
    [img unlockFocus];
    return img;
}

// ---------------------------------------------------------------------------
// Minimal Native AppKit UI Building Blocks
// ---------------------------------------------------------------------------


@implementation RelayNonFocusableWindow
- (BOOL)canBecomeKeyWindow { return NO; }
- (BOOL)canBecomeMainWindow { return NO; }
@end

@implementation RelayFlippedView
- (BOOL)isFlipped { return YES; }
@end

@implementation RelayHoverTriggerView
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.hoverArea) {
        [self removeTrackingArea:self.hoverArea];
    }
    self.hoverArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                  options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
                                                    owner:self
                                                 userInfo:nil];
    [self addTrackingArea:self.hoverArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    if (self.onMouseEnter) self.onMouseEnter();
}
@end

@implementation RelayDragHeaderView
- (BOOL)mouseDownCanMoveWindow { return YES; }

- (void)mouseDown:(NSEvent *)event {
    [self.window performWindowDragWithEvent:event];
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.hoverArea) {
        [self removeTrackingArea:self.hoverArea];
    }
    self.hoverArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                  options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
                                                    owner:self
                                                 userInfo:nil];
    [self addTrackingArea:self.hoverArea];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    if (self.onMouseExit) self.onMouseExit();
}
@end

@implementation RelayHoverButton

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.bordered = NO;
        self.buttonType = NSButtonTypeMomentaryChange;
        self.wantsLayer = YES;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        _cornerRadius = 7.0;
        _normalBackground = [NSColor clearColor];
        _hoverBackground = [NSColor.labelColor colorWithAlphaComponent:0.08];
        _highlightBackground = [NSColor.controlAccentColor colorWithAlphaComponent:0.22];
        self.target = self;
        self.action = @selector(handleClick:);
    }
    return self;
}

- (void)configureIcon:(NSString *)sym
            iconColor:(NSColor *)iconColor
             iconSize:(CGFloat)iconSize
                title:(NSString *)title
           titleColor:(NSColor *)titleColor
             fontSize:(CGFloat)fontSize
               weight:(NSFontWeight)weight
             centered:(BOOL)centered {
    self.title = @"";
    self.image = nil;
    for (NSView *sv in [self.subviews copy]) {
        [sv removeFromSuperview];
    }

    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;
    NSFont *font = [NSFont systemFontOfSize:fontSize weight:weight];
    CGFloat gap = 6.0;

    NSImageView *iv = nil;
    CGFloat imgBox = 0.0;
    if (sym.length > 0) {
        imgBox = centered ? iconSize : 16.0;
        iv = [[NSImageView alloc] initWithFrame:NSZeroRect];
        NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:title ?: @""];
        img = [img imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:iconSize weight:weight]];
        iv.image = img;
        iv.imageScaling = NSImageScaleProportionallyDown;
        iv.contentTintColor = iconColor ?: [NSColor labelColor];
        [self addSubview:iv];
    }

    NSTextField *lbl = [NSTextField labelWithString:title ?: @""];
    lbl.font = font;
    lbl.textColor = titleColor ?: [NSColor labelColor];
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    lbl.maximumNumberOfLines = 1;
    [lbl sizeToFit];
    [self addSubview:lbl];

    // NSButton is flipped (y = 0 at TOP); sizeToFit includes AppKit's internal cell padding
    CGFloat fitW = ceil(lbl.frame.size.width) + 2.0;
    CGFloat fitH = ceil(lbl.frame.size.height);
    CGFloat iy = floor((h - imgBox) * 0.5);
    CGFloat ly = floor((h - fitH) * 0.5);

    if (centered) {
        CGFloat textW = fitW;
        CGFloat totalW = (iv ? (imgBox + gap) : 0.0) + textW;
        CGFloat maxTotal = MAX(20.0, w - 8.0);
        if (totalW > maxTotal) {
            textW = MAX(10.0, maxTotal - (iv ? (imgBox + gap) : 0.0));
            totalW = maxTotal;
        }
        CGFloat startX = floor((w - totalW) * 0.5);
        if (iv) {
            iv.frame = NSMakeRect(startX, iy, imgBox, imgBox);
            lbl.frame = NSMakeRect(startX + imgBox + gap, ly, textW, fitH);
        } else {
            lbl.frame = NSMakeRect(startX, ly, textW, fitH);
        }
    } else {
        if (iv) {
            iv.frame = NSMakeRect(8.0, iy, imgBox, imgBox);
            lbl.frame = NSMakeRect(28.0, ly, MAX(20.0, w - 34.0), fitH);
        } else {
            lbl.frame = NSMakeRect(8.0, ly, MAX(20.0, w - 16.0), fitH);
        }
    }
}

- (NSView *)hitTest:(NSPoint)point {
    return NSPointInRect(point, self.frame) ? self : nil;
}

- (void)handleClick:(id)sender {
    (void)sender;
    if (self.onClick) self.onClick();
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.hoverArea) [self removeTrackingArea:self.hoverArea];
    self.hoverArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                  options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
                                                    owner:self
                                                 userInfo:nil];
    [self addTrackingArea:self.hoverArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    // Ensure sibling hover buttons in the same container never remain stuck highlighted
    for (NSView *sib in self.superview.subviews) {
        if (sib != self && [sib isKindOfClass:[RelayHoverButton class]]) {
            RelayHoverButton *other = (RelayHoverButton *)sib;
            if (other.isHovered) {
                other.isHovered = NO;
                [other refreshAppearance];
            }
        }
    }
    self.isHovered = YES;
    [self refreshAppearance];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    self.isHovered = NO;
    [self refreshAppearance];
}

- (void)setForceHighlighted:(BOOL)forceHighlighted {
    _forceHighlighted = forceHighlighted;
    [self refreshAppearance];
}

- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self refreshAppearance];
}

- (void)refreshAppearance {
    self.layer.cornerRadius = self.cornerRadius;
    NSColor *bg = self.normalBackground ?: [NSColor clearColor];
    if (self.forceHighlighted) {
        bg = self.highlightBackground ?: bg;
    } else if (self.isHovered && self.isEnabled) {
        bg = self.hoverBackground ?: bg;
    }
    self.layer.backgroundColor = bg.CGColor;
}

@end

@implementation RelayAppTileButton

- (instancetype)initWithFrame:(NSRect)frameRect packageName:(NSString *)pkg label:(NSString *)label icon:(NSImage *)icon {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.title = @"";
        self.cornerRadius = 7.0;
        _packageName = [pkg copy];
        _appLabel = [label copy];

        CGFloat w = frameRect.size.width;
        CGFloat iconSize = 36.0;
        // NSButton is flipped (y = 0 at TOP): icon on TOP, app name cleanly UNDER icon!
        _iconView = [[NSImageView alloc] initWithFrame:NSMakeRect(floor((w - iconSize) * 0.5), 6.0, iconSize, iconSize)];
        _iconView.imageScaling = NSImageScaleProportionallyUpOrDown;
        _iconView.image = icon;
        [self addSubview:_iconView];

        _nameField = [NSTextField labelWithString:label ?: pkg];
        _nameField.frame = NSMakeRect(2.0, 6.0 + iconSize + 4.0, w - 4.0, 14.0);
        _nameField.alignment = NSTextAlignmentCenter;
        _nameField.font = [NSFont systemFontOfSize:10.0 weight:NSFontWeightRegular];
        _nameField.textColor = [NSColor.labelColor colorWithAlphaComponent:0.90];
        _nameField.lineBreakMode = NSLineBreakByTruncatingTail;
        _nameField.maximumNumberOfLines = 1;
        [self addSubview:_nameField];

        self.toolTip = label;
    }
    return self;
}

- (NSView *)hitTest:(NSPoint)point {
    return NSPointInRect(point, self.frame) ? self : nil;
}

@end

// ---------------------------------------------------------------------------
// Hardware-Accelerated App Mirroring View (AVSampleBufferDisplayLayer + Input)
// ---------------------------------------------------------------------------

static int32_t macKeyToAndroidKeycode(NSEvent *ev) {
    // Map physical macOS virtual keycodes directly to Android KEYCODE_* so Shift,
    // Caps Lock, symbols, and Gboard hardware keyboard layouts (US / German / etc.)
    // all translate natively on Android's VirtualKeyboard (`kan.java:168`).
    switch (ev.keyCode) {
        // Letters (ANSI physical positions -> KEYCODE_A..Z = 29..54)
        case 0:  return 29; // A
        case 11: return 30; // B
        case 8:  return 31; // C
        case 2:  return 32; // D
        case 14: return 33; // E
        case 3:  return 34; // F
        case 5:  return 35; // G
        case 4:  return 36; // H
        case 34: return 37; // I
        case 38: return 38; // J
        case 40: return 39; // K
        case 37: return 40; // L
        case 46: return 41; // M
        case 45: return 42; // N
        case 31: return 43; // O
        case 35: return 44; // P
        case 12: return 45; // Q
        case 15: return 46; // R
        case 1:  return 47; // S
        case 17: return 48; // T
        case 32: return 49; // U
        case 9:  return 50; // V
        case 13: return 51; // W
        case 7:  return 52; // X
        case 16: return 53; // Y
        case 6:  return 54; // Z
        // Digits (KEYCODE_0..9 = 7..16)
        case 29: return 7;  // 0
        case 18: return 8;  // 1
        case 19: return 9;  // 2
        case 20: return 10; // 3
        case 21: return 11; // 4
        case 23: return 12; // 5
        case 22: return 13; // 6
        case 26: return 14; // 7
        case 28: return 15; // 8
        case 25: return 16; // 9
        // Punctuation (ANSI physical positions)
        case 50: return 68; // Grave (` / ~)
        case 27: return 69; // Minus (- / _)
        case 24: return 70; // Equals (= / +)
        case 33: return 71; // Left Bracket ([ / {)
        case 30: return 72; // Right Bracket (] / })
        case 42: return 73; // Backslash (\ / |)
        case 41: return 74; // Semicolon (; / :)
        case 39: return 75; // Apostrophe (' / ")
        case 43: return 55; // Comma (, / <)
        case 47: return 56; // Period (. / >)
        case 44: return 76; // Slash (/ / ?)
        // Editing & Navigation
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
        case 115: return 122;         // Home -> KEYCODE_MOVE_HOME
        case 119: return 123;         // End -> KEYCODE_MOVE_END
        case 116: return 92;          // Page Up -> KEYCODE_PAGE_UP
        case 121: return 93;          // Page Down -> KEYCODE_PAGE_DOWN
        default: break;
    }
    NSString *chars = ev.charactersIgnoringModifiers.lowercaseString;
    if (chars.length == 1) {
        unichar c = [chars characterAtIndex:0];
        if (c >= 'a' && c <= 'z') return 29 + (int32_t)(c - 'a');
        if (c >= '0' && c <= '9') return 7 + (int32_t)(c - '0');
    }
    return 0;
}

@implementation RelayAppCastView

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor blackColor].CGColor;
        _displayLayer = [AVSampleBufferDisplayLayer layer];
        // ResizeAspectFill eliminates thin 1-8px letterbox bars caused by Android VirtualDisplay's
        // 16px encoder alignment (`kan.java:100-104`) while keeping 1:1 square pixels edge-to-edge.
        _displayLayer.videoGravity = AVLayerVideoGravityResizeAspectFill;
        _displayLayer.backgroundColor = [NSColor blackColor].CGColor;
        _displayLayer.frame = self.bounds;
        _displayLayer.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
        [self.layer addSublayer:_displayLayer];
        _requestedWidth = 864;
        _requestedHeight = 1920;
        _streamWidth = 864;
        _streamHeight = 1920;
        _pressedKeycodes = [NSMutableSet set];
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
    CGFloat scale = MAX(bounds.width / sw, bounds.height / sh);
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

- (void)sendCtrlComboKeycode:(int32_t)kc {
    if (!self.commandSink) return;
    self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(0)}); // CTRL_LEFT down
    self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc),  @"action": @(0)}); // key down
    self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc),  @"action": @(1)}); // key up
    self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(1)}); // CTRL_LEFT up
}

- (void)releaseHeldModifiers {
    if (!self.commandSink) {
        [self.pressedKeycodes removeAllObjects];
        self.shiftHeld = NO;
        self.ctrlHeld = NO;
        self.altHeld = NO;
        return;
    }
    if (self.pressedKeycodes.count > 0) {
        NSArray<NSNumber *> *keys = [self.pressedKeycodes allObjects];
        [self.pressedKeycodes removeAllObjects];
        for (NSNumber *kc in keys) {
            self.commandSink(@{@"cmd": @"appcast_key", @"keycode": kc, @"action": @(1)});
        }
    }
    if (self.shiftHeld) {
        self.shiftHeld = NO;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(59), @"action": @(1)});
    }
    if (self.ctrlHeld) {
        self.ctrlHeld = NO;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(1)});
    }
    if (self.altHeld) {
        self.altHeld = NO;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(57), @"action": @(1)});
    }
}

- (void)flagsChanged:(NSEvent *)event {
    if (!self.commandSink) return;
    NSEventModifierFlags flags = event.modifierFlags;
    BOOL shiftNow = (flags & NSEventModifierFlagShift) != 0;
    BOOL ctrlNow  = (flags & NSEventModifierFlagControl) != 0;
    BOOL altNow   = (flags & NSEventModifierFlagOption) != 0;
    BOOL capsNow  = (flags & NSEventModifierFlagCapsLock) != 0;

    if (shiftNow != self.shiftHeld) {
        self.shiftHeld = shiftNow;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(59), @"action": @(shiftNow ? 0 : 1)});
    }
    if (ctrlNow != self.ctrlHeld) {
        self.ctrlHeld = ctrlNow;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(113), @"action": @(ctrlNow ? 0 : 1)});
    }
    if (altNow != self.altHeld) {
        self.altHeld = altNow;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(57), @"action": @(altNow ? 0 : 1)});
    }
    if (capsNow != self.capsLockState) {
        self.capsLockState = capsNow;
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(115), @"action": @(0)});
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(115), @"action": @(1)});
    }
}

- (BOOL)performKeyEquivalent:(NSEvent *)event {
    if ((event.modifierFlags & NSEventModifierFlagCommand) != 0) {
        NSString *ch = event.charactersIgnoringModifiers.lowercaseString;
        if ([ch isEqualToString:@"b"]) {
            if (self.onToggleControlsShortcut) self.onToggleControlsShortcut();
            return YES;
        }
        if ([ch isEqualToString:@"w"]) {
            if (self.onCloseShortcut) self.onCloseShortcut();
            return YES;
        }
        if ([ch isEqualToString:@"v"]) {
            if (self.onPasteShortcut) self.onPasteShortcut();
            return YES;
        }
        if ([ch isEqualToString:@"c"]) {
            [self sendCtrlComboKeycode:31]; // KEYCODE_C
            return YES;
        }
        if ([ch isEqualToString:@"x"]) {
            [self sendCtrlComboKeycode:52]; // KEYCODE_X
            return YES;
        }
        if ([ch isEqualToString:@"a"]) {
            [self sendCtrlComboKeycode:29]; // KEYCODE_A
            return YES;
        }
        if ([ch isEqualToString:@"z"]) {
            [self sendCtrlComboKeycode:54]; // KEYCODE_Z
            return YES;
        }
    }
    return [super performKeyEquivalent:event];
}

- (void)keyDown:(NSEvent *)event {
    if ((event.modifierFlags & NSEventModifierFlagCommand) != 0) {
        if (event.isARepeat) return;
        NSString *ch = event.charactersIgnoringModifiers.lowercaseString;
        if ([ch isEqualToString:@"b"]) {
            if (self.onToggleControlsShortcut) self.onToggleControlsShortcut();
            return;
        }
        if ([ch isEqualToString:@"w"]) {
            if (self.onCloseShortcut) self.onCloseShortcut();
            return;
        }
        if ([ch isEqualToString:@"v"]) {
            if (self.onPasteShortcut) self.onPasteShortcut();
            return;
        }
        return;
    }
    if (!self.commandSink) return;
    if (event.isARepeat) return; // Android VirtualKeyboard handles key repeat while held down
    if (event.keyCode == 53) { // Escape -> Android Back
        self.commandSink(@{@"cmd": @"appcast_back"});
        return;
    }
    int32_t kc = macKeyToAndroidKeycode(event);
    if (kc > 0) {
        [self.pressedKeycodes addObject:@(kc)];
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc), @"action": @(0)});
    }
}

- (void)keyUp:(NSEvent *)event {
    if (!self.commandSink || event.keyCode == 53) return;
    int32_t kc = macKeyToAndroidKeycode(event);
    if (kc <= 0) return;
    if ([self.pressedKeycodes containsObject:@(kc)]) {
        [self.pressedKeycodes removeObject:@(kc)];
        self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc), @"action": @(1)});
        return;
    }
    if ((event.modifierFlags & NSEventModifierFlagCommand) != 0) return;
    self.commandSink(@{@"cmd": @"appcast_key", @"keycode": @(kc), @"action": @(1)});
}

@end

@implementation RelayFloatingPillController

- (void)showRelativeToParent:(NSWindow *)parent {
    if (!parent || self.isDismissing) return;
    CGFloat w = 92.0;
    CGFloat h = 36.0;
    NSRect pf = parent.frame;
    CGFloat x = pf.origin.x + (pf.size.width - w) * 0.5;
    CGFloat startY = pf.origin.y - h * 0.5;
    CGFloat endY = pf.origin.y - h - 10.0;

    if (!self.window) {
        RelayNonFocusableWindow *panel = [[RelayNonFocusableWindow alloc]
            initWithContentRect:NSMakeRect(x, startY, w, h)
                      styleMask:NSWindowStyleMaskBorderless
                        backing:NSBackingStoreBuffered
                          defer:NO];
        panel.opaque = NO;
        panel.backgroundColor = [NSColor clearColor];
        panel.hasShadow = YES;
        panel.level = NSFloatingWindowLevel;
        panel.alphaValue = 0.0;

        NSView *container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, w, h)];
        container.wantsLayer = YES;
        container.layer.backgroundColor = [NSColor clearColor].CGColor;

        NSVisualEffectView *bg = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, w, h)];
        bg.material = NSVisualEffectMaterialHUDWindow;
        bg.blendingMode = NSVisualEffectBlendingModeBehindWindow;
        bg.state = NSVisualEffectStateActive;
        // Native macOS maskImage clips BOTH the WindowServer backdrop blur AND drop shadow
        // cleanly to the pill silhouette with zero rectangular outer window frame!
        NSImage *mask = [NSImage imageWithSize:NSMakeSize(w, h) flipped:NO drawingHandler:^BOOL(NSRect dstRect) {
            [[NSColor blackColor] setFill];
            [[NSBezierPath bezierPathWithRoundedRect:dstRect xRadius:h * 0.5 yRadius:h * 0.5] fill];
            return YES;
        }];
        bg.maskImage = mask;
        bg.wantsLayer = YES;
        bg.layer.cornerRadius = h * 0.5;
        bg.layer.cornerCurve = kCACornerCurveContinuous;
        bg.layer.masksToBounds = YES;
        bg.layer.borderWidth = 0.75;
        bg.layer.borderColor = [NSColor.whiteColor colorWithAlphaComponent:0.18].CGColor;
        [container addSubview:bg];

        __weak typeof(self) weakSelf = self;
        RelayHoverButton *backBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(12, 4, 28, 28)];
        backBtn.cornerRadius = 14.0;
        backBtn.hoverBackground = [NSColor.labelColor colorWithAlphaComponent:0.15];
        NSImage *backImg = [NSImage imageWithSystemSymbolName:@"arrowtriangle.left.fill" accessibilityDescription:@"Back"];
        backImg = [backImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightSemibold]];
        backBtn.image = backImg;
        backBtn.contentTintColor = [NSColor labelColor];
        backBtn.toolTip = @"Back (Esc)";
        backBtn.onClick = ^{
            if (weakSelf.onBack) weakSelf.onBack();
        };
        [bg addSubview:backBtn];

        RelayHoverButton *clipBtn = [[RelayHoverButton alloc] initWithFrame:NSMakeRect(52, 4, 28, 28)];
        clipBtn.cornerRadius = 14.0;
        clipBtn.hoverBackground = [NSColor.labelColor colorWithAlphaComponent:0.15];
        NSImage *clipImg = [NSImage imageWithSystemSymbolName:@"doc.on.clipboard.fill" accessibilityDescription:@"Paste"];
        clipImg = [clipImg imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:12 weight:NSFontWeightSemibold]];
        clipBtn.image = clipImg;
        clipBtn.contentTintColor = [NSColor labelColor];
        clipBtn.toolTip = @"Paste (⌘V)";
        clipBtn.onClick = ^{
            if (weakSelf.onClipboard) weakSelf.onClipboard();
        };
        [bg addSubview:clipBtn];

        panel.contentView = container;
        [panel invalidateShadow];
        self.window = panel;
        [parent addChildWindow:panel ordered:NSWindowAbove];

        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
            ctx.duration = 0.24;
            ctx.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseOut];
            [panel.animator setFrame:NSMakeRect(x, endY, w, h) display:YES];
            panel.animator.alphaValue = 1.0;
        } completionHandler:nil];
    } else {
        [self updatePositionForParent:parent];
    }
}

- (void)updatePositionForParent:(NSWindow *)parent {
    if (!self.window || !parent || self.isDismissing) return;
    NSRect pf = parent.frame;
    CGFloat w = self.window.frame.size.width;
    CGFloat h = self.window.frame.size.height;
    CGFloat x = pf.origin.x + (pf.size.width - w) * 0.5;
    CGFloat y = pf.origin.y - h - 10.0;
    [self.window setFrame:NSMakeRect(x, y, w, h) display:YES];
}

- (void)hideAnimated:(BOOL)animated {
    RelayNonFocusableWindow *panel = self.window;
    if (!panel) return;
    NSWindow *parent = panel.parentWindow;
    if (!animated || !parent || self.isDismissing) {
        if (parent) [parent removeChildWindow:panel];
        [panel orderOut:nil];
        if (self.window == panel) self.window = nil;
        self.isDismissing = NO;
        return;
    }

    self.isDismissing = YES;
    NSRect pf = parent.frame;
    CGFloat w = panel.frame.size.width;
    CGFloat h = panel.frame.size.height;
    CGFloat x = pf.origin.x + (pf.size.width - w) * 0.5;
    CGFloat targetY = pf.origin.y - h * 0.5;

    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx) {
        ctx.duration = 0.18;
        ctx.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseIn];
        [panel.animator setFrame:NSMakeRect(x, targetY, w, h) display:YES];
        panel.animator.alphaValue = 0.0;
    } completionHandler:^{
        [parent removeChildWindow:panel];
        [panel orderOut:nil];
        if (self.window == panel) self.window = nil;
        self.isDismissing = NO;
    }];
}

@end

typedef struct {
    const void *bytes;
    UInt32 byteLen;
    AudioStreamPacketDescription pktDesc;
    BOOL consumed;
} RelayOpusDecodeCtx;

static OSStatus relayOpusInputDataProc(
    AudioConverterRef inAudioConverter,
    UInt32 *ioNumberDataPackets,
    AudioBufferList *ioData,
    AudioStreamPacketDescription **outDataPacketDescription,
    void *inUserData
) {
    (void)inAudioConverter;
    RelayOpusDecodeCtx *ctx = (RelayOpusDecodeCtx *)inUserData;
    if (!ctx || ctx->consumed || ctx->bytes == NULL || ctx->byteLen == 0) {
        *ioNumberDataPackets = 0;
        return -1; // single-packet EOF sentinel
    }
    ctx->consumed = YES;
    ioData->mNumberBuffers = 1;
    ioData->mBuffers[0].mNumberChannels = 2;
    ioData->mBuffers[0].mData = (void *)ctx->bytes;
    ioData->mBuffers[0].mDataByteSize = ctx->byteLen;
    *ioNumberDataPackets = 1;
    if (outDataPacketDescription) {
        *outDataPacketDescription = &ctx->pktDesc;
    }
    return noErr;
}

static void relayAudioQueueOutputCallback(void *inUserData, AudioQueueRef inAQ, AudioQueueBufferRef inBuffer) {
    (void)inAQ;
    RelayOpusAudioPlayer *player = (__bridge RelayOpusAudioPlayer *)inUserData;
    if (!player || !inBuffer) return;
    [player recycleBufferPtr:inBuffer];
}

@implementation RelayOpusAudioPlayer

- (instancetype)init {
    self = [super init];
    if (self) {
        pthread_mutex_init(&_lock, NULL);
        AudioStreamBasicDescription opusDesc;
        memset(&opusDesc, 0, sizeof(opusDesc));
        opusDesc.mSampleRate = 48000.0;
        opusDesc.mFormatID = kAudioFormatOpus;
        opusDesc.mChannelsPerFrame = 2;
        opusDesc.mFramesPerPacket = 0; // variable Opus frame size (10/20/40/60ms)

        AudioStreamBasicDescription pcmDesc;
        memset(&pcmDesc, 0, sizeof(pcmDesc));
        pcmDesc.mSampleRate = 48000.0;
        pcmDesc.mFormatID = kAudioFormatLinearPCM;
        pcmDesc.mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked;
        pcmDesc.mBytesPerPacket = 4;
        pcmDesc.mFramesPerPacket = 1;
        pcmDesc.mBytesPerFrame = 4;
        pcmDesc.mChannelsPerFrame = 2;
        pcmDesc.mBitsPerChannel = 16;

        if (AudioConverterNew(&opusDesc, &pcmDesc, &_converter) != noErr) {
            _converter = NULL;
            return self;
        }
        if (AudioQueueNewOutput(&pcmDesc, relayAudioQueueOutputCallback, (__bridge void *)self,
                                NULL, NULL, 0, &_queue) != noErr) {
            AudioConverterDispose(_converter);
            _converter = NULL;
            _queue = NULL;
            return self;
        }
        UInt32 bufBytes = kOpusMaxFramesPerPacket * 4;
        for (int i = 0; i < kOpusAudioPoolSize; i++) {
            if (AudioQueueAllocateBuffer(_queue, bufBytes, &_pool[i]) == noErr && _pool[i] != NULL) {
                _freeStack[_freeTop++] = _pool[i];
            }
        }
    }
    return self;
}

- (void)recycleBufferPtr:(AudioQueueBufferRef)buf {
    pthread_mutex_lock(&_lock);
    if (!_stopped && _freeTop < kOpusAudioPoolSize) {
        _freeStack[_freeTop++] = buf;
    }
    pthread_mutex_unlock(&_lock);
}

- (void)enqueueOpusBytes:(const void *)bytes length:(UInt32)len {
    if (!_converter || !_queue || !bytes || len == 0 || _stopped) return;

    RelayOpusDecodeCtx ctx;
    ctx.bytes = bytes;
    ctx.byteLen = len;
    ctx.pktDesc.mStartOffset = 0;
    ctx.pktDesc.mVariableFramesInPacket = 0;
    ctx.pktDesc.mDataByteSize = len;
    ctx.consumed = NO;

    AudioBufferList abl;
    abl.mNumberBuffers = 1;
    abl.mBuffers[0].mNumberChannels = 2;
    abl.mBuffers[0].mData = _pcmScratch;
    abl.mBuffers[0].mDataByteSize = sizeof(_pcmScratch);

    UInt32 outFrames = kOpusMaxFramesPerPacket;
    OSStatus st = AudioConverterFillComplexBuffer(_converter, relayOpusInputDataProc, &ctx, &outFrames, &abl, NULL);
    if ((st != noErr && st != -1) || outFrames == 0) {
        return;
    }

    UInt32 outBytes = outFrames * 4;
    AudioQueueBufferRef buf = NULL;
    pthread_mutex_lock(&_lock);
    if (!_stopped && _freeTop > 0) {
        buf = _freeStack[--_freeTop];
    }
    pthread_mutex_unlock(&_lock);
    if (!buf || outBytes > buf->mAudioDataBytesCapacity) {
        return; // drop burst frame instead of growing latency
    }

    memcpy(buf->mAudioData, _pcmScratch, outBytes);
    buf->mAudioDataByteSize = outBytes;
    if (AudioQueueEnqueueBuffer(_queue, buf, 0, NULL) != noErr) {
        pthread_mutex_lock(&_lock);
        if (!_stopped && _freeTop < kOpusAudioPoolSize) {
            _freeStack[_freeTop++] = buf;
        }
        pthread_mutex_unlock(&_lock);
        return;
    }
    if (!_started) {
        _queuedSinceStart++;
        if (_queuedSinceStart >= 2) { // ~40ms pre-roll for glitch-free start
            if (AudioQueueStart(_queue, NULL) == noErr) {
                _started = YES;
            }
        }
    }
}

- (void)stop {
    pthread_mutex_lock(&_lock);
    if (_stopped) {
        pthread_mutex_unlock(&_lock);
        return;
    }
    _stopped = YES;
    _freeTop = 0;
    pthread_mutex_unlock(&_lock);

    if (_queue) {
        AudioQueueStop(_queue, true);
        AudioQueueDispose(_queue, true);
        _queue = NULL;
    }
    if (_converter) {
        AudioConverterDispose(_converter);
        _converter = NULL;
    }
}

- (void)dealloc {
    [self stop];
    pthread_mutex_destroy(&_lock);
}

@end

