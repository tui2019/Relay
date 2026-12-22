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

extern NSString *const kFileProviderDomainId;
extern NSString *const kNotifCategoryDefault;
extern NSString *const kNotifCategoryReply;
extern NSString *const kActionDismiss;
extern NSString *const kActionReply;
extern NSString *const kRecentAppsDefaultsKey;
extern NSString *const kShowControlsDefaultsKey;
extern NSString *const kAppCastWinWDefaultsKey;
extern NSString *const kAppCastWinHDefaultsKey;
extern NSString *const kSetupCompletedDefaultsKey;
extern NSString *const kSetupResumePageDefaultsKey;

extern const CGFloat kDefaultStreamWinWidth;
extern const CGFloat kDefaultStreamWinHeight;
extern const CGFloat kMacOS14WindowRadius;
extern const CGFloat kHoverVideoRadius;
extern const CGFloat kHoverHeaderHeight;
extern const CGFloat kPopoverWidth;
extern const CGFloat kPopoverHeight;

typedef NS_ENUM(NSInteger, RelayFirewallState) {
    RelayFirewallUnknown = 0,
    RelayFirewallAllowed = 1,
    RelayFirewallOff = 2,
    RelayFirewallNotPrompted = 3,
    RelayFirewallBlocked = 4,
};

NSString *relayDataDirPath(void);
NSString *sanitizedIconFilenameForPackage(NSString *pkg);
NSString *cachedIconPathForPackage(NSString *pkg);
NSImage *fallbackAppIconForPackage(NSString *pkg, NSString *label, CGFloat size);
NSImage *roundedAppIconFromImage(NSImage *src, CGFloat size);
NSData *pngDataFromNotificationImage(NSImage *img, CGFloat targetSize, BOOL clipRounded);
NSImage *badgedSmallGlyphImage(NSImage *glyph, NSString *pkg, CGFloat size);

@class RelayPopoverController;

@interface RelayNonFocusableWindow : NSWindow
@end

@interface RelayFlippedView : NSView
@end

@interface RelayHoverTriggerView : NSView
@property (nonatomic, copy) void (^onMouseEnter)(void);
@property (nonatomic, strong) NSTrackingArea *hoverArea;
@end

@interface RelayDragHeaderView : NSView
@property (nonatomic, copy) void (^onMouseExit)(void);
@property (nonatomic, strong) NSTrackingArea *hoverArea;
@end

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
- (void)refreshAppearance;
@end

@interface RelayAppTileButton : RelayHoverButton
@property (nonatomic, copy) NSString *packageName;
@property (nonatomic, copy) NSString *appLabel;
@property (nonatomic, strong) NSImageView *iconView;
@property (nonatomic, strong) NSTextField *nameField;
- (instancetype)initWithFrame:(NSRect)frame packageName:(NSString *)pkg label:(NSString *)label icon:(NSImage *)icon;
@end

typedef void (^RelayCommandSink)(NSDictionary *cmd);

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

@interface RelayFloatingPillController : NSObject
@property (nonatomic, strong) RelayNonFocusableWindow *window;
@property (nonatomic, assign) BOOL isDismissing;
@property (nonatomic, copy) void (^onBack)(void);
@property (nonatomic, copy) void (^onClipboard)(void);
- (void)showRelativeToParent:(NSWindow *)parent;
- (void)hideAnimated:(BOOL)animated;
- (void)updatePositionForParent:(NSWindow *)parent;
@end

enum {
    kOpusAudioPoolSize = 12,
    kOpusMaxFramesPerPacket = 5760, // 120ms @ 48kHz
};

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

@interface RelayApp : NSObject <NSApplicationDelegate, UNUserNotificationCenterDelegate, NSPopoverDelegate>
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
@property (nonatomic, assign) UNAuthorizationStatus notifAuthStatus;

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

// FileProvider state
@property (nonatomic, strong) NSFileProviderDomain *fpDomain;
@property (nonatomic, assign) BOOL fileProviderActive;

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
@property (nonatomic, assign) NSUInteger remoteDndApplySeq;
@property (nonatomic, strong) dispatch_queue_t dndShortcutQueue;
@property (nonatomic, assign) BOOL dndShortcutsChecked;
@property (nonatomic, assign) BOOL hasRelayDndOnShortcut;
@property (nonatomic, assign) BOOL hasRelayDndOffShortcut;
@property (nonatomic, assign) BOOL appcastWaitTimedOut;
@property (nonatomic, strong) NSTimer *appcastWaitTimer;
@property (nonatomic, strong) nw_path_monitor_t pathMonitor;
@property (nonatomic, assign) BOOL hasSeenInitialNetworkPath;
@property (nonatomic, assign) BOOL lastPathSatisfied;
@property (nonatomic, assign) BOOL lastPathUsesWifi;
@property (nonatomic, assign) BOOL systemSleeping;
@property (nonatomic, assign) BOOL screenLocked;
@property (nonatomic, assign) BOOL daemonPaused;
@property (nonatomic, assign) NSUInteger resumeGeneration;
@property (nonatomic, assign) BOOL isTerminating;

- (NSImage *)iconForPackage:(NSString *)pkg label:(NSString *)label size:(CGFloat)size;
- (NSString *)labelForPackage:(NSString *)pkg;
- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label;
- (void)launchAppWithPackage:(NSString *)pkg label:(NSString *)label notificationKey:(NSString *)notifKey;
- (void)onGoogleSignIn:(id)sender;
- (void)onSyncCredentials:(id)sender;
- (void)onGoogleSignOut:(id)sender;
- (void)onStartHotspot:(id)sender;
- (void)onStopHotspot:(id)sender;
- (void)onConnectPhoneWifi:(id)sender;
- (void)onRefreshStatus:(id)sender;
- (void)onReconnect:(id)sender;
- (void)onSelectDevice:(NSString *)deviceName;
- (void)onOpenFinderFiles:(id)sender;
- (void)onImportKeybox:(id)sender;
- (void)onClearKeybox:(id)sender;
- (void)onToggleKeyboxAutoUpdate:(id)sender;
- (void)onUpdateKeyboxNow:(id)sender;
- (void)onTriggerAppcastSetup:(id)sender;
- (void)onRefreshAppList:(id)sender;
- (void)onStopAppcast:(id)sender;
- (void)onAppcastBack:(id)sender;
- (void)onAppcastSendClipboard:(id)sender;
- (BOOL)isLaunchAtLoginEnabled;
- (void)toggleLaunchAtLogin;
- (void)onQuit:(id)sender;
- (void)sendDaemonCommand:(NSDictionary *)cmd;
- (void)refreshPopoverUI;
- (void)onTogglePopover:(id)sender;
- (void)pollLocalClipboard;
- (void)pollMacFocusStatus;
- (void)pollMacFocusStatusFromEvent:(BOOL)fromFSEvent;
- (void)requestNotificationAuthorizationIfNeeded;
- (void)refreshNotificationAuthStatus;
@end

BOOL relayHasFullDiskAccess(void);
void relayOpenNotificationsSettings(void);

@interface RelayApp (SetupWizard) <CBCentralManagerDelegate, WKNavigationDelegate>
- (void)enableDaemonBleNow;
- (void)showSetupWizardStartingAtPage:(NSInteger)page;
- (void)closeSetupWizardMarkingCompleted:(BOOL)completed openPopover:(BOOL)openPopover;
- (void)refreshSetupWizardUI;
- (void)refreshSetupPermissionsNow;
- (void)showGoogleSignInWindow;
- (void)closeGoogleSignInWindow;
@end

@interface RelayApp (AppCast) <NSWindowDelegate>
- (NSSize)preferredAppCastWindowSize;
- (void)computeStreamParamsForWindowSize:(NSSize)sz backingScale:(CGFloat)scale outWidth:(int *)outW outHeight:(int *)outH outDpi:(int *)outDpi;
- (void)ensureAppCastWindowForPackage:(NSString *)pkg label:(NSString *)label width:(NSInteger)width height:(NSInteger)height;
- (void)openAppCastWindowForPackage:(NSString *)pkg videoPort:(uint16_t)videoPort width:(NSInteger)width height:(NSInteger)height;
- (void)closeAppCastWindowAndStopDaemon:(BOOL)notifyDaemon;
- (void)updateAppCastHeaderTitle;
- (void)showStreamToast:(NSString *)msg;
- (void)handleAppCastFrameRenderedWithWidth:(NSInteger)fw height:(NSInteger)fh;
- (void)layoutAppCastVideoClipAnimated:(BOOL)animated;
- (void)updateFloatingPillVisibility;
@end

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

