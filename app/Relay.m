#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <Cocoa/Cocoa.h>
#import <CoreBluetooth/CoreBluetooth.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreServices/CoreServices.h>
#import <FileProvider/FileProvider.h>
#import <Network/Network.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <ServiceManagement/ServiceManagement.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <UserNotifications/UserNotifications.h>
#import <WebKit/WebKit.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

static NSString *const kFileProviderDomainId   = @"relay-android";
static NSString *const kNotifCategoryDefault   = @"RELAY_NOTIF";
static NSString *const kNotifCategoryReply     = @"RELAY_NOTIF_REPLY";
static NSString *const kActionDismiss          = @"ACTION_DISMISS";
static NSString *const kActionReply            = @"ACTION_REPLY";
static NSString *const kRecentAppsDefaultsKey  = @"RelayRecentMirrorPackages";
static NSString *const kShowControlsDefaultsKey = @"RelayShowMirrorControls";
static NSString *const kAppCastWinWDefaultsKey = @"RelayAppCastWindowWidth";
static NSString *const kAppCastWinHDefaultsKey = @"RelayAppCastWindowHeight";
static NSString *const kSetupCompletedDefaultsKey = @"RelaySetupCompleted";
static NSString *const kSetupResumePageDefaultsKey = @"RelaySetupResumePage";

typedef NS_ENUM(NSInteger, RelayFirewallState) {
    RelayFirewallUnknown = 0,
    RelayFirewallAllowed = 1,
    RelayFirewallOff = 2,
    RelayFirewallNotPrompted = 3,
    RelayFirewallBlocked = 4,
};

static const CGFloat kDefaultStreamWinWidth  = 424.0;
static const CGFloat kDefaultStreamWinHeight = 720.0;

static const CGFloat kMacOS14WindowRadius = 10.0;
static const CGFloat kHoverVideoRadius    = 24.0;
static const CGFloat kHoverHeaderHeight   = 36.0;
static const CGFloat kPopoverWidth        = 312.0;
static const CGFloat kPopoverHeight       = 468.0;

static NSString *fallbackMountPointPath(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Android Phone"];
}

static NSString *relayDataDirPath(void) {
    NSString *appSupport = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
    return [appSupport stringByAppendingPathComponent:@"Relay"];
}

static NSString *sanitizedIconFilenameForPackage(NSString *pkg) {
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

static NSString *cachedIconPathForPackage(NSString *pkg) {
    NSString *safe = sanitizedIconFilenameForPackage(pkg);
    if (safe.length == 0) return nil;
    return [[[relayDataDirPath() stringByAppendingPathComponent:@"icons"]
             stringByAppendingPathComponent:safe]
            stringByAppendingPathExtension:@"png"];
}

// Deterministic squircle fallback icon while real PNG icons download from the phone
static NSImage *fallbackAppIconForPackage(NSString *pkg, NSString *label, CGFloat size) {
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

static NSImage *roundedAppIconFromImage(NSImage *src, CGFloat size) {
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

static NSData *pngDataFromNotificationImage(NSImage *img, CGFloat targetSize, BOOL clipRounded) {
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

static NSImage *badgedSmallGlyphImage(NSImage *glyph, NSString *pkg, CGFloat size) {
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

// AirSync-Mac NonFocusableWindow: clicking detached floating pill buttons never steals focus from stream window
@interface RelayNonFocusableWindow : NSWindow
@end

@implementation RelayNonFocusableWindow
- (BOOL)canBecomeKeyWindow { return NO; }
- (BOOL)canBecomeMainWindow { return NO; }
@end

// Flipped container so vertical layouts & grid scroll views anchor naturally at top-left
@interface RelayFlippedView : NSView
@end

@implementation RelayFlippedView
- (BOOL)isFlipped { return YES; }
@end

// Invisible top-edge hover strip (reveals header when cursor touches top 10pt of stream window)
@interface RelayHoverTriggerView : NSView
@property (nonatomic, copy) void (^onMouseEnter)(void);
@property (nonatomic, strong) NSTrackingArea *hoverArea;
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

// Draggable transparent 36pt header bar (works seamlessly on macOS 14+ via performDragWithEvent:)
@interface RelayDragHeaderView : NSView
@property (nonatomic, copy) void (^onMouseExit)(void);
@property (nonatomic, strong) NSTrackingArea *hoverArea;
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

// Clean hoverable rounded button (no Aqua bezel, crisp hover tint & continuous corners)
@interface RelayHoverButton : NSButton
@property (nonatomic, assign) CGFloat cornerRadius;
@property (nonatomic, strong) NSColor *normalBackground;
@property (nonatomic, strong) NSColor *hoverBackground;
@property (nonatomic, strong) NSColor *highlightBackground;
@property (nonatomic, assign) BOOL forceHighlighted;
@property (nonatomic, assign) BOOL isHovered;
@property (nonatomic, strong) NSTrackingArea *hoverArea;
@property (nonatomic, copy) void (^onClick)(void);
- (void)configureIcon:(NSString *)sym
            iconColor:(NSColor *)iconColor
             iconSize:(CGFloat)iconSize
                title:(NSString *)title
           titleColor:(NSColor *)titleColor
             fontSize:(CGFloat)fontSize
               weight:(NSFontWeight)weight
             centered:(BOOL)centered;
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

// Clean app grid tile (36pt icon + 1-line truncated 10pt label, tight 7pt hover radius)
@interface RelayAppTileButton : RelayHoverButton
@property (nonatomic, copy) NSString *packageName;
@property (nonatomic, copy) NSString *appLabel;
@property (nonatomic, strong) NSImageView *iconView;
@property (nonatomic, strong) NSTextField *nameField;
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

typedef void (^RelayCommandSink)(NSDictionary *cmd);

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

@interface RelayAppCastView : NSView
@property (nonatomic, strong) AVSampleBufferDisplayLayer *displayLayer;
@property (nonatomic, copy) RelayCommandSink commandSink;
@property (nonatomic, copy) void (^onToggleControlsShortcut)(void);
@property (nonatomic, copy) void (^onCloseShortcut)(void);
@property (nonatomic, copy) void (^onPasteShortcut)(void);
@property (nonatomic, copy) void (^onToastMessage)(NSString *msg);
@property (nonatomic, assign) NSInteger requestedWidth;
@property (nonatomic, assign) NSInteger requestedHeight;
@property (nonatomic, assign) NSInteger streamWidth;
@property (nonatomic, assign) NSInteger streamHeight;
@property (nonatomic, assign) BOOL pointerDown;
@property (nonatomic, assign) BOOL shiftHeld;
@property (nonatomic, assign) BOOL ctrlHeld;
@property (nonatomic, assign) BOOL altHeld;
@property (nonatomic, assign) BOOL capsLockState;
@property (nonatomic, strong) NSMutableSet<NSNumber *> *pressedKeycodes;
- (void)releaseHeldModifiers;
@end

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

// ---------------------------------------------------------------------------
// Detached Bottom Floating Pill Controller (AirSync-Mac Newer UI: Back + Clipboard)
// ---------------------------------------------------------------------------

@interface RelayFloatingPillController : NSObject
@property (nonatomic, strong) RelayNonFocusableWindow *window;
@property (nonatomic, assign) BOOL isDismissing;
@property (nonatomic, copy) void (^onBack)(void);
@property (nonatomic, copy) void (^onClipboard)(void);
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

// ---------------------------------------------------------------------------
// Main RelayApp Interface
// ---------------------------------------------------------------------------

@class RelayPopoverController;

@interface RelayApp : NSObject <NSApplicationDelegate, UNUserNotificationCenterDelegate, WKNavigationDelegate, NSWindowDelegate, NSPopoverDelegate, CBCentralManagerDelegate>
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSPopover *statusPopover;
@property (nonatomic, strong) RelayPopoverController *popoverVC;
@property (nonatomic, strong) NSTask *daemonTask;
@property (nonatomic, strong) NSFileHandle *daemonStdin;
@property (nonatomic, strong) dispatch_queue_t daemonWriteQueue;
@property (nonatomic, strong) NSMutableData *stdoutBuffer;

// First-Launch Setup Assistant Wizard (3-step blurred centered macOS onboarding sheet)
@property (nonatomic, strong) NSWindow *setupWindow;
@property (nonatomic, strong) NSView *setupContentHost;
@property (nonatomic, strong) NSButton *setupBackButton;
@property (nonatomic, strong) NSButton *setupNextButton;
@property (nonatomic, strong) NSView *setupDotsHost;
@property (nonatomic, assign) NSInteger setupPageIndex;
@property (nonatomic, strong) NSTimer *setupPermPollTimer;
@property (nonatomic, strong) CBCentralManager *setupBleRequester;
@property (nonatomic, assign) RelayFirewallState setupFirewallState;
@property (nonatomic, assign) BOOL setupFirewallProbeSent;
@property (nonatomic, assign) BOOL setupFirewallCheckInFlight;
@property (nonatomic, assign) BOOL setupAutoCheckedOnLaunch;
@property (nonatomic, assign) BOOL setupSignInPending;
@property (nonatomic, assign) BOOL daemonBleEnabled;
@property (nonatomic, assign) BOOL notifAuthRequested;

// Native Google Sign-In WKWebView window (non-persistent store, native macOS Safari UA)
@property (nonatomic, strong) NSWindow *loginWindow;
@property (nonatomic, strong) WKWebView *loginWebView;
@property (nonatomic, strong) NSTimer *loginCookieTimer;
@property (nonatomic, assign) BOOL loginFinished;

// AirSync-Mac Newer Stream Window (macOS 14 10pt window radius + 24pt hover video inset + free resize)
@property (nonatomic, strong) NSWindow *appcastWindow;
@property (nonatomic, strong) NSVisualEffectView *appcastOuterShell;
@property (nonatomic, strong) RelayDragHeaderView *appcastHeaderView;
@property (nonatomic, strong) NSTextField *appcastHeaderTitle;
@property (nonatomic, strong) RelayHoverTriggerView *appcastTopHoverStrip;
@property (nonatomic, strong) NSView *appcastVideoClipView;
@property (nonatomic, strong) RelayAppCastView *appcastView;
@property (nonatomic, strong) NSView *appcastConnectingOverlay;
@property (nonatomic, strong) NSImageView *appcastConnectingIcon;
@property (nonatomic, strong) NSProgressIndicator *appcastConnectingSpinner;
@property (nonatomic, strong) NSTextField *appcastControlsHint;
@property (nonatomic, strong) NSView *appcastToastContainer;
@property (nonatomic, strong) NSTextField *appcastToastLabel;
@property (nonatomic, strong) dispatch_block_t appcastToastCancelBlock;
@property (nonatomic, strong) dispatch_block_t appcastResizeRevealBlock;
@property (nonatomic, strong) RelayFloatingPillController *floatingPill;
@property (nonatomic, assign) BOOL appcastHovering;
@property (nonatomic, assign) BOOL appcastFirstFrameReceived;
@property (nonatomic, assign) BOOL appcastResizing;
@property (nonatomic, assign) BOOL appcastLiveResizeInProgress;
@property (nonatomic, assign) NSInteger appcastResizePrevW;
@property (nonatomic, assign) NSInteger appcastResizePrevH;
@property (nonatomic, assign) BOOL appcastWindowActive;
@property (nonatomic, assign) BOOL showMirrorControls;

@property (nonatomic, assign) int appcastSockFd;
@property (nonatomic, assign) BOOL appcastReaderActive;
@property (nonatomic, copy) NSString *appcastPackage;
@property (nonatomic, copy) NSString *appcastAppLabel;
@property (nonatomic, strong) NSArray<NSDictionary *> *phoneApps;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSImage *> *appIconCache;
@property (nonatomic, strong) NSMutableArray<NSString *> *recentPackages;

// FileProvider & fallback mount state
@property (nonatomic, strong) NSFileProviderDomain *fpDomain;
@property (nonatomic, assign) BOOL fileProviderActive;
@property (nonatomic, assign) BOOL fallbackMounted;
@property (nonatomic, assign) BOOL fallbackMountInProgress;

// Live status state
@property (nonatomic, copy) NSString *deviceName;
@property (nonatomic, assign) BOOL bleNearby;
@property (nonatomic, assign) BOOL deviceLinkConnected;
@property (nonatomic, assign) BOOL lanConnecting;
@property (nonatomic, strong) NSNumber *phoneWifiConnected;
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
@property (nonatomic, assign) BOOL keyboxExpired;
@property (nonatomic, assign) BOOL keyboxRevoked;
@property (nonatomic, copy) NSString *keyboxExpiresAt;
@property (nonatomic, assign) BOOL keyboxAutoUpdate;
@property (nonatomic, assign) BOOL attestationSent;
@property (nonatomic, assign) BOOL appcastAvailable;
@property (nonatomic, assign) BOOL appcastActive;
@property (nonatomic, copy) NSArray<NSDictionary *> *availableDevices;
@property (nonatomic, copy) NSString *preferredDevice;
@property (nonatomic, strong) NSMutableSet<NSString *> *seenNotificationKeys;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *notifIdToKey;
@property (nonatomic, strong) NSTimer *clipboardPollTimer;
@property (nonatomic, assign) NSInteger lastPasteboardChangeCount;
@property (nonatomic, copy) NSString *lastSyncedClipboardText;
@property (nonatomic, assign) FSEventStreamRef focusFSEventStream;
@property (nonatomic, strong) NSNumber *lastKnownMacFocused;
@property (nonatomic, assign) NSTimeInterval suppressMacFocusSyncUntil;
@property (nonatomic, assign) NSTimeInterval lastRemoteDndApplyTime;
@property (nonatomic, assign) BOOL dndShortcutsChecked;
@property (nonatomic, assign) BOOL hasRelayDndOnShortcut;
@property (nonatomic, assign) BOOL hasRelayDndOffShortcut;
@property (nonatomic, assign) BOOL hasRelayDndStatusShortcut;
@property (nonatomic, assign) BOOL focusPollInFlight;
@property (nonatomic, assign) NSTimeInterval lastShortcutListRefresh;
@property (nonatomic, assign) BOOL appcastWaitTimedOut;
@property (nonatomic, strong) NSTimer *appcastWaitTimer;
@property (nonatomic, strong) nw_path_monitor_t pathMonitor;
@property (nonatomic, assign) BOOL hasSeenInitialNetworkPath;
@property (nonatomic, assign) BOOL lastPathSatisfied;
@property (nonatomic, assign) BOOL lastPathUsesWifi;
@property (nonatomic, assign) BOOL isTerminating;

- (NSImage *)iconForPackage:(NSString *)pkg label:(NSString *)label size:(CGFloat)size;
- (NSString *)labelForPackage:(NSString *)pkg;
- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label;
- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label notificationKey:(nullable NSString *)notifKey;
- (void)onGoogleSignIn:(id)sender;
- (void)onSyncCredentials:(id)sender;
- (void)onGoogleSignOut:(id)sender;
- (void)onStartHotspot:(id)sender;
- (void)onStopHotspot:(id)sender;
- (void)onConnectPhoneWifi:(id)sender;
- (void)onRefreshStatus:(id)sender;
- (void)onReconnect:(id)sender;
- (void)onSelectDevice:(nullable NSString *)deviceName;
- (void)onOpenFinderFiles:(id)sender;
- (void)onImportKeybox:(id)sender;
- (void)onClearKeybox:(id)sender;
- (void)onToggleKeyboxAutoUpdate:(id)sender;
- (void)onUpdateKeyboxNow:(id)sender;
- (void)onTriggerAppcastSetup:(id)sender;
- (void)onRefreshAppList:(id)sender;
- (void)onStopAppcast:(id)sender;
- (BOOL)isLaunchAtLoginEnabled;
- (void)toggleLaunchAtLogin;
- (void)showSetupWizardStartingAtPage:(NSInteger)page;
- (void)closeSetupWizardMarkingCompleted:(BOOL)completed openPopover:(BOOL)openPopover;
- (void)onQuit:(id)sender;
@end

// ---------------------------------------------------------------------------
// Unified Minimalistic Status Bar Popover Controller (Pure AppKit)
// ---------------------------------------------------------------------------

@interface RelayPopoverController : NSViewController <NSTextFieldDelegate>
@property (nonatomic, weak) RelayApp *app;
@property (nonatomic, assign) BOOL showingSettings;
@property (nonatomic, copy) NSString *searchQuery;

// Root containers
@property (nonatomic, strong) NSView *signedOutContainer;
@property (nonatomic, strong) NSView *mainContainer;
@property (nonatomic, strong) NSView *settingsContainer;

// Main header & quick actions
@property (nonatomic, strong) NSView *statusDot;
@property (nonatomic, strong) NSTextField *deviceTitleField;
@property (nonatomic, strong) NSTextField *connectionSubField;
@property (nonatomic, strong) RelayHoverButton *refreshBtn;
@property (nonatomic, strong) NSView *quickActionsContainer;
@property (nonatomic, strong) NSView *topDivider;

// Apps area
@property (nonatomic, strong) NSView *appsLoadedArea;
@property (nonatomic, strong) NSView *appsPlaceholderArea;
@property (nonatomic, strong) NSTextField *searchField;
@property (nonatomic, strong) RelayHoverButton *clearSearchBtn;
@property (nonatomic, strong) NSScrollView *gridScrollView;
@property (nonatomic, strong) RelayFlippedView *gridDocView;
@property (nonatomic, strong) NSMutableArray<RelayAppTileButton *> *visibleTiles;
@property (nonatomic, strong) NSArray<NSDictionary *> *filteredApps;

// Placeholder widgets
@property (nonatomic, strong) NSProgressIndicator *loadingSpinner;
@property (nonatomic, strong) NSImageView *placeholderIcon;
@property (nonatomic, strong) NSTextField *placeholderLabel;
@property (nonatomic, strong) NSTextField *placeholderSubtitle;
@property (nonatomic, strong) NSButton *importKeyboxCta;

// Settings scroll view
@property (nonatomic, strong) NSScrollView *settingsScrollView;
@property (nonatomic, strong) RelayFlippedView *settingsDocView;

- (instancetype)initWithApp:(RelayApp *)app;
- (void)reloadAll;
- (void)reloadGridOnly;
- (void)updateIconForPackage:(NSString *)pkg;
- (void)focusSearchIfReady;
@end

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

    if (a.hotspotActive || a.hotspotAvailable) {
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

    if (a.wifiShareAvailable && a.wifiShareSsid.length > 0) {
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

    CGFloat minH = self.settingsScrollView.bounds.size.height;
    self.settingsDocView.frame = NSMakeRect(0, 0, kPopoverWidth, MAX(minH, y));
}

@end

// ---------------------------------------------------------------------------
// RelayOpusAudioPlayer (Native AudioToolbox Opus -> 48kHz Stereo AudioQueue)
// ---------------------------------------------------------------------------

enum {
    kOpusAudioPoolSize = 12,
    kOpusMaxFramesPerPacket = 5760, // 120ms @ 48kHz
};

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

@interface RelayOpusAudioPlayer : NSObject {
    AudioConverterRef _converter;
    AudioQueueRef _queue;
    AudioQueueBufferRef _pool[kOpusAudioPoolSize];
    AudioQueueBufferRef _freeStack[kOpusAudioPoolSize];
    int _freeTop;
    int _queuedSinceStart;
    BOOL _started;
    BOOL _stopped;
    pthread_mutex_t _lock;
    int16_t _pcmScratch[kOpusMaxFramesPerPacket * 2];
}
- (void)enqueueOpusBytes:(const void *)bytes length:(UInt32)len;
- (void)recycleBufferPtr:(AudioQueueBufferRef)buf;
- (void)stop;
@end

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

// ---------------------------------------------------------------------------
// RelayApp Implementation
// ---------------------------------------------------------------------------

@implementation RelayApp

- (instancetype)init {
    self = [super init];
    if (self) {
        _deviceName = @"Android Phone";
        _webdavUrl = @"http://127.0.0.1:48921/";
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

/// Try reading ~/Library/DoNotDisturb/DB/Assertions.json directly in-process (works with 0 process
/// spawns when Full Disk Access is granted). Returns YES and sets *outFocused on success; returns NO
/// if TCC blocks reading so caller falls back to `Relay DND Status` Shortcut.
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
        [app pollMacFocusStatus];
    }
}

- (void)startFocusDndSync {
    // Pure kernel event-driven Focus/DND sync using FSEventStream on ~/Library/DoNotDisturb/DB.
    // - 0 timers, 0 wakeups/sec, 0.0% idle CPU & battery impact.
    // - Works WITHOUT Full Disk Access (FSEvents notifies on Assertions.json writes, then runs
    //   `Relay DND Status` Shortcut once only when Focus changes).
    // - If Full Disk Access IS granted, reads Assertions.json directly in-process with 0 spawns ever.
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
    self.lastShortcutListRefresh = CFAbsoluteTimeGetCurrent();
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
        BOOL hasOn = NO, hasOff = NO, hasStatus = NO;
        for (NSString *line in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([trimmed isEqualToString:@"Relay DND On"]) hasOn = YES;
            if ([trimmed isEqualToString:@"Relay DND Off"]) hasOff = YES;
            if ([trimmed isEqualToString:@"Relay DND Status"]) hasStatus = YES;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s) return;
            s.dndShortcutsChecked = YES;
            s.hasRelayDndOnShortcut = hasOn;
            s.hasRelayDndOffShortcut = hasOff;
            s.hasRelayDndStatusShortcut = hasStatus;
            if (completion) completion();
        });
    });
}

- (void)handleObservedMacFocus:(BOOL)isFocused {
    // Never let a poll overwrite lastKnownMacFocused while a remote DND toggle is settling.
    if (CFAbsoluteTimeGetCurrent() < self.suppressMacFocusSyncUntil) return;
    if (self.lastKnownMacFocused == nil) {
        self.lastKnownMacFocused = @(isFocused);
        return;
    }
    if (isFocused == [self.lastKnownMacFocused boolValue]) return;
    self.lastKnownMacFocused = @(isFocused);
    if (self.deviceLinkConnected && self.keyboxLoaded && !self.keyboxExpired) {
        [self sendDaemonCommand:@{@"cmd": @"send_dnd", @"active": @(isFocused)}];
    }
}

- (void)pollMacFocusStatus {
    if (!self.deviceLinkConnected || !self.keyboxLoaded || self.keyboxExpired) return;

    NSTimeInterval pollStartedAt = CFAbsoluteTimeGetCurrent();
    if (pollStartedAt < self.suppressMacFocusSyncUntil) {
        return;
    }

    // Fast path: if Full Disk Access is granted, read Assertions.json directly in-process (<0.1ms, 0 spawns!)
    BOOL directFocused = NO;
    if (readMacFocusDirectlyFromAssertionsJson(&directFocused)) {
        [self handleObservedMacFocus:directFocused];
        return;
    }

    // Fallback (no Full Disk Access): query once via "Relay DND Status" Shortcut on this FSEvent.
    if (!self.hasRelayDndStatusShortcut || !self.hasRelayDndOnShortcut || !self.hasRelayDndOffShortcut) {
        if (pollStartedAt - self.lastShortcutListRefresh > 120.0) {
            [self refreshDndShortcutsAvailabilityWithCompletion:nil];
        }
    }
    if (!self.hasRelayDndStatusShortcut || self.focusPollInFlight) {
        return;
    }

    self.focusPollInFlight = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.executableURL = [NSURL fileURLWithPath:@"/usr/bin/shortcuts"];
        t.arguments = @[@"run", @"Relay DND Status", @"--output-type", @"public.plain-text", @"--output-path", @"-"];
        NSPipe *out = [NSPipe pipe];
        t.standardOutput = out;
        t.standardError = [NSPipe pipe];
        BOOL ok = [t launchAndReturnError:nil];
        NSData *d = ok ? [out.fileHandleForReading readDataToEndOfFile] : nil;
        if (ok) [t waitUntilExit];
        int status = ok ? t.terminationStatus : -1;
        NSString *txt = d ? ([[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"") : @"";
        NSString *trimmed = [txt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSString *lower = [trimmed lowercaseString];
        BOOL isFocused = (lower.length > 0 &&
                          ![lower isEqualToString:@"0"] &&
                          ![lower isEqualToString:@"false"] &&
                          ![lower isEqualToString:@"off"]);
        dispatch_async(dispatch_get_main_queue(), ^{
            RelayApp *s = weakSelf;
            if (!s) return;
            s.focusPollInFlight = NO;
            // Discard stale poll results that began before a remote DND toggle was applied.
            if (status == 0 && pollStartedAt >= s.lastRemoteDndApplyTime) {
                [s handleObservedMacFocus:isFocused];
            }
        });
    });
}

- (void)runDndShortcutNamed:(NSString *)shortcutName {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.executableURL = [NSURL fileURLWithPath:@"/usr/bin/shortcuts"];
        t.arguments = @[@"run", shortcutName];
        t.standardOutput = [NSPipe pipe];
        t.standardError = [NSPipe pipe];
        if ([t launchAndReturnError:nil]) {
            [t waitUntilExit];
        }
    });
}

- (void)applyRemoteDndStateToMac:(BOOL)active {
    // Skip redundant write if Mac already matches this state
    if (self.lastKnownMacFocused != nil && [self.lastKnownMacFocused boolValue] == active) {
        return;
    }
    NSString *shortcutName = active ? @"Relay DND On" : @"Relay DND Off";
    BOOL available = active ? self.hasRelayDndOnShortcut : self.hasRelayDndOffShortcut;
    if (!available) {
        __weak typeof(self) weakSelf = self;
        [self refreshDndShortcutsAvailabilityWithCompletion:^{
            RelayApp *s = weakSelf;
            if (!s) return;
            BOOL nowAvailable = active ? s.hasRelayDndOnShortcut : s.hasRelayDndOffShortcut;
            if (!nowAvailable) return;
            if (s.lastKnownMacFocused != nil && [s.lastKnownMacFocused boolValue] == active) return;
            NSTimeInterval now = CFAbsoluteTimeGetCurrent();
            s.lastRemoteDndApplyTime = now;
            s.suppressMacFocusSyncUntil = now + 4.5;
            s.lastKnownMacFocused = @(active);
            [s runDndShortcutNamed:shortcutName];
        }];
        return;
    }
    NSTimeInterval now = CFAbsoluteTimeGetCurrent();
    self.lastRemoteDndApplyTime = now;
    self.suppressMacFocusSyncUntil = now + 4.5;
    self.lastKnownMacFocused = @(active);
    [self runDndShortcutNamed:shortcutName];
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
            if (!changed) return;
            if (satisfied && usesWifi && !strongSelf.deviceLinkConnected) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (weakSelf && !weakSelf.isTerminating && !weakSelf.deviceLinkConnected) {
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

- (void)onSystemWillSleep:(NSNotification *)note {
    (void)note;
    if (self.appcastActive || self.appcastWindow != nil) {
        [self closeAppCastWindowAndStopDaemon:YES];
    }
}

- (void)onSystemDidWake:(NSNotification *)note {
    (void)note;
    // Clear stale green connected state immediately on wake, then trigger a clean reconnect
    // once Wi-Fi & CoreBluetooth finish waking up.
    self.bleNearby = NO;
    self.deviceLinkConnected = NO;
    self.appcastAvailable = NO;
    self.appcastWaitTimedOut = NO;
    [self.appcastWaitTimer invalidate];
    self.appcastWaitTimer = nil;
    [self updateStatusIcon];
    [self refreshPopoverUI];

    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (weakSelf && !weakSelf.isTerminating) {
            [weakSelf sendDaemonCommand:@{@"cmd": @"reconnect"}];
        }
    });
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
    if (self.fallbackMounted) {
        [self unmountFallbackVolumeSync];
    }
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
                                   NSLog(@"Relay FileProvider addDomain error (falling back to WebDAV): %@", error);
                                   if (strongSelf.deviceLinkConnected) {
                                       [strongSelf autoMountFallbackIfNeeded];
                                   }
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
            [strongSelf refreshPopoverUI];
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
    if (requestAuth) {
        [self requestNotificationAuthorizationIfNeeded];
    }
}

- (void)requestNotificationAuthorizationIfNeeded {
    if (self.notifAuthRequested) return;
    self.notifAuthRequested = YES;
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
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

#pragma mark - Setup Assistant Wizard

static BOOL relayHasFullDiskAccess(void) {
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
    const CGFloat winH = 532.0;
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
    NSView *card = [self makeSetupCardAtY:y height:72.0];
    [card addSubview:[self makeTintedIconBadgeWithFrame:NSMakeRect(14, 17, 38, 38)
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
    titleLbl.frame = NSMakeRect(64, 13, 260, 18);
    [card addSubview:titleLbl];

    NSTextField *subLbl = [NSTextField wrappingLabelWithString:subtitle];
    subLbl.frame = NSMakeRect(64, 32, 260, 30);
    subLbl.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
    subLbl.textColor = [NSColor secondaryLabelColor];
    subLbl.maximumNumberOfLines = 2;
    [card addSubview:subLbl];

    if (granted) {
        NSView *pill = [[RelayFlippedView alloc] initWithFrame:NSMakeRect(344, 23, 98, 26)];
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
        btn.frame = NSMakeRect(334, 22, 108, 28);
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
        pageSub = @"Allow Relay to discover your Android phone over Bluetooth, accept local Wi-Fi connections, and read macOS Focus status.";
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
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:206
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

        // 2. Incoming Network / Firewall (relay-daemon helper)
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
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:288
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

        // 3. Full Disk Access (Optional — direct Assertions.json read for Focus sync)
        BOOL fdaGranted = relayHasFullDiskAccess();
        NSString *fdaSub = fdaGranted
            ? @"Reading macOS Focus status directly with zero Shortcuts overhead."
            : @"Enables instant, shortcut-free Do Not Disturb sync. Toggle Relay on in System Settings.";
        [self.setupContentHost addSubview:[self makeSetupPermissionRowAtY:370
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
        NSView *card = [self makeSetupCardAtY:216 height:196.0];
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
        NSView *kbCard = [self makeSetupCardAtY:212 height:86.0];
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

        NSView *loginCard = [self makeSetupCardAtY:312 height:86.0];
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
        hintLbl.frame = NSMakeRect(42, 418, 456, 18);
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
    if (self.fileProviderActive) {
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
                    self.appcastWaitTimer = [NSTimer scheduledTimerWithTimeInterval:10.0 repeats:NO block:^(NSTimer * _Nonnull t) {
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
