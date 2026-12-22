#import <Foundation/Foundation.h>
#import <FileProvider/FileProvider.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <ImageIO/ImageIO.h>
#import <CoreGraphics/CoreGraphics.h>

static NSString *const kDaemonBaseURL = @"http://127.0.0.1:48921";

static NSString *pathFromIdentifier(NSFileProviderItemIdentifier ident) {
    if ([ident isEqualToString:NSFileProviderRootContainerItemIdentifier] || ident.length == 0) {
        return @"/";
    }
    return ident;
}

static NSString *urlEncodeQueryValue(NSString *s) {
    NSMutableCharacterSet *allowed = [[NSCharacterSet URLQueryAllowedCharacterSet] mutableCopy];
    [allowed removeCharactersInString:@"&=+?#"];
    return [s stringByAddingPercentEncodingWithAllowedCharacters:allowed] ?: s;
}

static NSError *fpErrorForHTTP(NSInteger statusCode, NSError *netErr) {
    if (netErr != nil || statusCode == 503 || statusCode == 0) {
        return [NSError errorWithDomain:NSFileProviderErrorDomain
                                   code:NSFileProviderErrorServerUnreachable
                               userInfo:nil];
    }
    if (statusCode == 404) {
        return [NSError errorWithDomain:NSFileProviderErrorDomain
                                   code:NSFileProviderErrorNoSuchItem
                               userInfo:nil];
    }
    return [NSError errorWithDomain:NSFileProviderErrorDomain
                               code:NSFileProviderErrorServerUnreachable
                           userInfo:nil];
}

static BOOL isThumbnailImagePath(NSString *path) {
    NSString *ext = path.pathExtension;
    if (ext.length == 0) return NO;
    UTType *t = [UTType typeWithFilenameExtension:ext];
    return t != nil && [t conformsToType:UTTypeImage];
}

/// Convert the phone's `WEBP_LOSSLESS` thumbnail blob into compact JPEG data for Finder.
static NSData * _Nullable convertThumbnailToJPEG(NSData *rawData) {
    if (rawData.length == 0) return nil;
    CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)rawData, NULL);
    if (!src) return nil;
    CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
    CFRelease(src);
    if (!img) return nil;

    NSMutableData *out = [NSMutableData data];
    CGImageDestinationRef dst = CGImageDestinationCreateWithData(
        (__bridge CFMutableDataRef)out,
        (__bridge CFStringRef)UTTypeJPEG.identifier,
        1,
        NULL
    );
    if (dst) {
        NSDictionary *opts = @{ (__bridge NSString *)kCGImageDestinationLossyCompressionQuality: @(0.85) };
        CGImageDestinationAddImage(dst, img, (__bridge CFDictionaryRef)opts);
        BOOL ok = CGImageDestinationFinalize(dst);
        CFRelease(dst);
        CGImageRelease(img);
        return ok && out.length > 0 ? out : nil;
    }
    CGImageRelease(img);
    return nil;
}

#pragma mark - RelayItem

@interface RelayItem : NSObject <NSFileProviderItem>
@property (nonatomic, copy) NSFileProviderItemIdentifier itemIdentifier;
@property (nonatomic, copy) NSFileProviderItemIdentifier parentItemIdentifier;
@property (nonatomic, copy) NSString *filename;
@property (nonatomic, copy) UTType *contentType;
@property (nonatomic, copy) NSNumber *documentSize;
@property (nonatomic, copy) NSDate *contentModificationDate;
@property (nonatomic, strong) NSFileProviderItemVersion *itemVersion;
@property (nonatomic, assign) NSFileProviderItemCapabilities capabilities;
@end

@implementation RelayItem

+ (instancetype)rootItemWithName:(NSString *)name {
    RelayItem *it = [[RelayItem alloc] init];
    it.itemIdentifier = NSFileProviderRootContainerItemIdentifier;
    it.parentItemIdentifier = NSFileProviderRootContainerItemIdentifier;
    it.filename = name.length > 0 ? name : @"Android Phone";
    it.contentType = UTTypeFolder;
    it.capabilities = NSFileProviderItemCapabilitiesAllowsReading |
                      NSFileProviderItemCapabilitiesAllowsContentEnumerating |
                      NSFileProviderItemCapabilitiesAllowsAddingSubItems;
    it.itemVersion = [[NSFileProviderItemVersion alloc]
        initWithContentVersion:[@"root-1" dataUsingEncoding:NSUTF8StringEncoding]
               metadataVersion:[@"root-1" dataUsingEncoding:NSUTF8StringEncoding]];
    return it;
}

+ (nullable instancetype)itemFromJSON:(NSDictionary *)dict rootName:(NSString *)rootName {
    if (![dict isKindOfClass:[NSDictionary class]]) return nil;
    NSString *docId = [dict[@"document_id"] isKindOfClass:[NSString class]] ? dict[@"document_id"] : nil;
    if (docId.length == 0 || [docId isEqualToString:@"/"]) {
        return [self rootItemWithName:rootName];
    }
    if (![docId hasPrefix:@"/"]) {
        docId = [@"/" stringByAppendingString:docId];
    }

    NSString *mime = [dict[@"mime_type"] isKindOfClass:[NSString class]] ? dict[@"mime_type"] : @"";
    BOOL isDir = [mime isEqualToString:@"vnd.android.document/directory"];

    NSString *name = [dict[@"display_name"] isKindOfClass:[NSString class]] ? dict[@"display_name"] : nil;
    if (name.length == 0) {
        name = [docId lastPathComponent];
    }

    NSString *parentPath = [docId stringByDeletingLastPathComponent];
    NSFileProviderItemIdentifier parentId =
        (parentPath.length == 0 || [parentPath isEqualToString:@"/"])
            ? NSFileProviderRootContainerItemIdentifier
            : parentPath;

    NSNumber *sizeNum = [dict[@"size"] isKindOfClass:[NSNumber class]] ? dict[@"size"] : @(0);
    NSNumber *modMs = [dict[@"last_modified_ms"] isKindOfClass:[NSNumber class]] ? dict[@"last_modified_ms"] : @(0);
    NSTimeInterval modSec = modMs.doubleValue / 1000.0;
    NSDate *modDate = (modSec > 0) ? [NSDate dateWithTimeIntervalSince1970:modSec] : [NSDate date];

    UTType *ut = nil;
    if (isDir) {
        ut = UTTypeFolder;
    } else {
        NSString *ext = [name pathExtension];
        if (ext.length > 0) {
            ut = [UTType typeWithFilenameExtension:ext];
        }
        if (!ut && mime.length > 0) {
            ut = [UTType typeWithMIMEType:mime];
        }
        if (!ut) {
            ut = UTTypeData;
        }
    }

    NSString *verStr = [NSString stringWithFormat:@"%@-%@", modMs, sizeNum];
    NSData *verData = [verStr dataUsingEncoding:NSUTF8StringEncoding];

    RelayItem *it = [[RelayItem alloc] init];
    it.itemIdentifier = docId;
    it.parentItemIdentifier = parentId;
    it.filename = name;
    it.contentType = ut;
    it.documentSize = isDir ? nil : sizeNum;
    it.contentModificationDate = modDate;
    it.itemVersion = [[NSFileProviderItemVersion alloc] initWithContentVersion:verData
                                                               metadataVersion:verData];
    // Full read/write capabilities backed by QuickAccessService RPCs — removes read-only padlocks in Finder!
    if (isDir) {
        it.capabilities = NSFileProviderItemCapabilitiesAllowsReading |
                          NSFileProviderItemCapabilitiesAllowsContentEnumerating |
                          NSFileProviderItemCapabilitiesAllowsAddingSubItems |
                          NSFileProviderItemCapabilitiesAllowsRenaming |
                          NSFileProviderItemCapabilitiesAllowsDeleting |
                          NSFileProviderItemCapabilitiesAllowsReparenting;
    } else {
        it.capabilities = NSFileProviderItemCapabilitiesAllowsReading |
                          NSFileProviderItemCapabilitiesAllowsWriting |
                          NSFileProviderItemCapabilitiesAllowsRenaming |
                          NSFileProviderItemCapabilitiesAllowsDeleting |
                          NSFileProviderItemCapabilitiesAllowsReparenting;
    }
    return it;
}

@end

#pragma mark - RelayEnumerator

@interface RelayEnumerator : NSObject <NSFileProviderEnumerator>
@property (nonatomic, copy) NSFileProviderItemIdentifier containerId;
@property (nonatomic, copy) NSString *rootName;
@property (nonatomic, strong) NSURLSession *session;
@end

@implementation RelayEnumerator

- (instancetype)initWithContainerId:(NSFileProviderItemIdentifier)cid
                           rootName:(NSString *)rootName
                            session:(NSURLSession *)session {
    self = [super init];
    if (self) {
        _containerId = [cid copy];
        _rootName = [rootName copy];
        _session = session;
    }
    return self;
}

- (void)invalidate {
}

- (void)enumerateItemsForObserver:(id<NSFileProviderEnumerationObserver>)observer
                     startingAtPage:(NSFileProviderPage)page {
    (void)page;
    if ([self.containerId isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        [observer finishEnumeratingUpToPage:nil];
        return;
    }

    NSString *qaPath = [self.containerId isEqualToString:NSFileProviderWorkingSetContainerItemIdentifier]
        ? @"/"
        : pathFromIdentifier(self.containerId);
    NSString *urlStr = [NSString stringWithFormat:@"%@/_api/list?path=%@",
                        kDaemonBaseURL, urlEncodeQueryValue(qaPath)];
    NSURL *url = [NSURL URLWithString:urlStr];
    NSURLSessionDataTask *task =
        [self.session dataTaskWithURL:url
                    completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                        NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                               ? ((NSHTTPURLResponse *)response).statusCode
                                               : 0;
                        if (error || status != 200 || !data) {
                            [observer finishEnumeratingWithError:fpErrorForHTTP(status, error)];
                            return;
                        }
                        NSArray *arr = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                        if (![arr isKindOfClass:[NSArray class]]) {
                            [observer finishEnumeratingUpToPage:nil];
                            return;
                        }
                        NSMutableArray<id<NSFileProviderItem>> *items = [NSMutableArray arrayWithCapacity:arr.count];
                        for (NSDictionary *entry in arr) {
                            RelayItem *it = [RelayItem itemFromJSON:entry rootName:self.rootName];
                            if (it && ![it.itemIdentifier isEqualToString:NSFileProviderRootContainerItemIdentifier]) {
                                [items addObject:it];
                            }
                        }
                        if (items.count > 0) {
                            [observer didEnumerateItems:items];
                        }
                        [observer finishEnumeratingUpToPage:nil];
                    }];
    [task resume];
}

- (NSData *)currentBucketSyncAnchor {
    if ([self.containerId isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        return [@"trash-v1" dataUsingEncoding:NSUTF8StringEncoding];
    }
    long long bucket = (long long)floor([[NSDate date] timeIntervalSince1970] / 5.0);
    return [[NSString stringWithFormat:@"t-%lld", bucket] dataUsingEncoding:NSUTF8StringEncoding];
}

- (void)enumerateChangesForObserver:(id<NSFileProviderChangeObserver>)observer
                     fromSyncAnchor:(NSFileProviderSyncAnchor)syncAnchor {
    if ([self.containerId isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        [observer finishEnumeratingChangesUpToSyncAnchor:syncAnchor moreComing:NO];
        return;
    }
    NSData *cur = [self currentBucketSyncAnchor];
    if (syncAnchor != nil && [syncAnchor isEqualToData:cur]) {
        [observer finishEnumeratingChangesUpToSyncAnchor:cur moreComing:NO];
        return;
    }
    // QuickAccessService does not expose incremental delta journals; expiring the sync
    // anchor causes fileproviderd to cleanly re-enumerate and diff added/deleted items.
    NSError *expired = [NSError errorWithDomain:NSFileProviderErrorDomain
                                           code:NSFileProviderErrorSyncAnchorExpired
                                       userInfo:nil];
    [observer finishEnumeratingWithError:expired];
}

- (void)currentSyncAnchorWithCompletionHandler:(void (^)(NSFileProviderSyncAnchor _Nullable))completionHandler {
    completionHandler([self currentBucketSyncAnchor]);
}

@end

#pragma mark - RelayFileProvider (NSFileProviderReplicatedExtension)

@interface RelayDownloadRecord : NSObject
@property (nonatomic, strong) NSProgress *progress;
@property (nonatomic, strong) RelayItem *item;
@property (nonatomic, strong, nullable) NSURL *destURL;
@property (nonatomic, strong, nullable) NSError *moveError;
@property (nonatomic, copy) void (^completion)(NSURL * _Nullable, NSFileProviderItem _Nullable, NSError * _Nullable);
@end

@implementation RelayDownloadRecord
@end

@interface RelayFileProvider : NSObject <NSFileProviderReplicatedExtension, NSFileProviderThumbnailing, NSURLSessionDownloadDelegate>
@property (nonatomic, strong) NSFileProviderDomain *domain;
@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, RelayDownloadRecord *> *activeDownloads;
@end

@implementation RelayFileProvider

- (instancetype)initWithDomain:(NSFileProviderDomain *)domain {
    self = [super init];
    if (self) {
        _domain = domain;
        _activeDownloads = [NSMutableDictionary dictionary];
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 30.0;
        cfg.timeoutIntervalForResource = 600.0;
        _session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    }
    return self;
}

- (void)invalidate {
    [self.session invalidateAndCancel];
    @synchronized (self.activeDownloads) {
        [self.activeDownloads removeAllObjects];
    }
}

- (NSString *)rootDisplayName {
    return self.domain.displayName.length > 0 ? self.domain.displayName : @"Android Phone";
}

- (nullable id<NSFileProviderEnumerator>)enumeratorForContainerItemIdentifier:(NSFileProviderItemIdentifier)containerItemIdentifier
                                                                      request:(NSFileProviderRequest *)request
                                                                        error:(NSError * _Nullable __autoreleasing *)error {
    (void)request;
    (void)error;
    return [[RelayEnumerator alloc] initWithContainerId:containerItemIdentifier
                                                   rootName:[self rootDisplayName]
                                                    session:self.session];
}

- (void)statPath:(NSString *)qaPath
      completion:(void (^)(RelayItem * _Nullable, NSError * _Nullable))completion {
    NSString *urlStr = [NSString stringWithFormat:@"%@/_api/stat?path=%@",
                        kDaemonBaseURL, urlEncodeQueryValue(qaPath)];
    NSURLSessionDataTask *task =
        [self.session dataTaskWithURL:[NSURL URLWithString:urlStr]
                    completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                        NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                               ? ((NSHTTPURLResponse *)response).statusCode
                                               : 0;
                        if (error || status != 200 || !data) {
                            completion(nil, fpErrorForHTTP(status, error));
                            return;
                        }
                        NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                        RelayItem *item = [RelayItem itemFromJSON:dict rootName:[self rootDisplayName]];
                        if (!item) {
                            completion(nil, fpErrorForHTTP(404, nil));
                            return;
                        }
                        completion(item, nil);
                    }];
    [task resume];
}

- (void)uploadFileURL:(NSURL *)fileURL
               toPath:(NSString *)qaPath
           completion:(void (^)(NSError * _Nullable))completion {
    NSError *readErr = nil;
    NSData *body = [NSData dataWithContentsOfURL:fileURL options:0 error:&readErr];
    if (readErr && !body) {
        completion(readErr);
        return;
    }
    NSString *urlStr = [NSString stringWithFormat:@"%@/_api/write?path=%@",
                        kDaemonBaseURL, urlEncodeQueryValue(qaPath)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.HTTPMethod = @"PUT";
    [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = body ?: [NSData data];
    NSURLSessionDataTask *task =
        [self.session dataTaskWithRequest:req
                        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                            (void)data;
                            NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                                   ? ((NSHTTPURLResponse *)response).statusCode
                                                   : 0;
                            if (error || status != 200) {
                                completion(fpErrorForHTTP(status, error));
                                return;
                            }
                            completion(nil);
                        }];
    [task resume];
}

- (NSProgress *)itemForIdentifier:(NSFileProviderItemIdentifier)identifier
                          request:(NSFileProviderRequest *)request
                completionHandler:(void (^)(NSFileProviderItem _Nullable, NSError * _Nullable))completionHandler {
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    if ([identifier isEqualToString:NSFileProviderRootContainerItemIdentifier]) {
        progress.completedUnitCount = 1;
        completionHandler([RelayItem rootItemWithName:[self rootDisplayName]], nil);
        return progress;
    }

    NSString *qaPath = pathFromIdentifier(identifier);
    [self statPath:qaPath completion:^(RelayItem *item, NSError *err) {
        progress.completedUnitCount = 1;
        completionHandler(item, err);
    }];
    return progress;
}

- (NSProgress *)fetchContentsForItemWithIdentifier:(NSFileProviderItemIdentifier)itemIdentifier
                                           version:(nullable NSFileProviderItemVersion *)requestedVersion
                                           request:(NSFileProviderRequest *)request
                                 completionHandler:(void (^)(NSURL * _Nullable, NSFileProviderItem _Nullable, NSError * _Nullable))completionHandler {
    (void)requestedVersion;
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:100];
    NSString *qaPath = pathFromIdentifier(itemIdentifier);
    NSString *readUrlStr = [NSString stringWithFormat:@"%@/_api/read?path=%@",
                            kDaemonBaseURL, urlEncodeQueryValue(qaPath)];

    [self statPath:qaPath completion:^(RelayItem *item, NSError *serr) {
        if (serr || !item) {
            completionHandler(nil, nil, serr ?: fpErrorForHTTP(404, nil));
            return;
        }
        if (progress.isCancelled) {
            completionHandler(nil, nil, [NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError userInfo:nil]);
            return;
        }

        int64_t expectedBytes = item.documentSize ? item.documentSize.longLongValue : 0;
        progress.totalUnitCount = expectedBytes > 0 ? expectedBytes : 1;
        progress.completedUnitCount = 0;

        NSURLSessionDownloadTask *dlTask = [self.session downloadTaskWithURL:[NSURL URLWithString:readUrlStr]];
        RelayDownloadRecord *rec = [[RelayDownloadRecord alloc] init];
        rec.progress = progress;
        rec.item = item;
        rec.completion = completionHandler;

        @synchronized (self.activeDownloads) {
            self.activeDownloads[@(dlTask.taskIdentifier)] = rec;
        }
        __weak NSURLSessionDownloadTask *weakTask = dlTask;
        progress.cancellationHandler = ^{
            [weakTask cancel];
        };
        [dlTask resume];
    }];
    return progress;
}

#pragma mark - NSURLSessionDownloadDelegate

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten
 totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    (void)session;
    (void)bytesWritten;
    RelayDownloadRecord *rec = nil;
    @synchronized (self.activeDownloads) {
        rec = self.activeDownloads[@(downloadTask.taskIdentifier)];
    }
    if (!rec) return;
    if (totalBytesExpectedToWrite > 0 && rec.progress.totalUnitCount != totalBytesExpectedToWrite) {
        rec.progress.totalUnitCount = totalBytesExpectedToWrite;
    }
    if (rec.progress.totalUnitCount > 0) {
        rec.progress.completedUnitCount = MIN(totalBytesWritten, rec.progress.totalUnitCount);
    }
}

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    (void)session;
    RelayDownloadRecord *rec = nil;
    @synchronized (self.activeDownloads) {
        rec = self.activeDownloads[@(downloadTask.taskIdentifier)];
    }
    if (!rec) return;

    NSInteger status = [downloadTask.response isKindOfClass:[NSHTTPURLResponse class]]
                           ? ((NSHTTPURLResponse *)downloadTask.response).statusCode
                           : 0;
    if (status != 200 || !location) {
        rec.moveError = fpErrorForHTTP(status, nil);
        return;
    }
    NSString *tmpName = [NSString stringWithFormat:@"relay-%@-%@",
                         [[NSUUID UUID] UUIDString],
                         rec.item.filename ?: @"file"];
    NSURL *dest = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:tmpName]];
    NSError *mvErr = nil;
    [[NSFileManager defaultManager] moveItemAtURL:location toURL:dest error:&mvErr];
    if (mvErr) {
        rec.moveError = mvErr;
    } else {
        rec.destURL = dest;
    }
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(nullable NSError *)error {
    (void)session;
    RelayDownloadRecord *rec = nil;
    @synchronized (self.activeDownloads) {
        rec = self.activeDownloads[@(task.taskIdentifier)];
        [self.activeDownloads removeObjectForKey:@(task.taskIdentifier)];
    }
    if (!rec) return;

    if (error) {
        if (rec.destURL) {
            [[NSFileManager defaultManager] removeItemAtURL:rec.destURL error:nil];
        }
        if ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled) {
            rec.completion(nil, nil, [NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError userInfo:nil]);
        } else {
            NSInteger status = [task.response isKindOfClass:[NSHTTPURLResponse class]]
                                   ? ((NSHTTPURLResponse *)task.response).statusCode
                                   : 0;
            rec.completion(nil, nil, fpErrorForHTTP(status, error));
        }
        return;
    }
    if (rec.moveError || !rec.destURL) {
        rec.completion(nil, nil, rec.moveError ?: fpErrorForHTTP(500, nil));
        return;
    }
    rec.progress.completedUnitCount = rec.progress.totalUnitCount;
    rec.completion(rec.destURL, rec.item, nil);
}

- (NSProgress *)createItemBasedOnTemplate:(NSFileProviderItem)itemTemplate
                                   fields:(NSFileProviderItemFields)fields
                                 contents:(nullable NSURL *)url
                                  options:(NSFileProviderCreateItemOptions)options
                                  request:(NSFileProviderRequest *)request
                        completionHandler:(void (^)(NSFileProviderItem _Nullable, NSFileProviderItemFields, BOOL, NSError * _Nullable))completionHandler {
    (void)fields; (void)options; (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:2];
    NSString *parentPath = pathFromIdentifier(itemTemplate.parentItemIdentifier);
    NSString *name = itemTemplate.filename ?: @"Untitled";
    BOOL isDir = [itemTemplate.contentType conformsToType:UTTypeFolder];
    NSString *mime = isDir
                         ? @"vnd.android.document/directory"
                         : (itemTemplate.contentType.preferredMIMEType ?: @"application/octet-stream");

    NSString *urlStr = [NSString stringWithFormat:@"%@/_api/create?parent=%@&name=%@&mime=%@",
                        kDaemonBaseURL,
                        urlEncodeQueryValue(parentPath),
                        urlEncodeQueryValue(name),
                        urlEncodeQueryValue(mime)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.HTTPMethod = @"POST";
    NSURLSessionDataTask *task =
        [self.session dataTaskWithRequest:req
                        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                            NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                                   ? ((NSHTTPURLResponse *)response).statusCode
                                                   : 0;
                            if (error || status != 200 || !data) {
                                completionHandler(nil, 0, NO, fpErrorForHTTP(status, error));
                                return;
                            }
                            NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                            RelayItem *created = [RelayItem itemFromJSON:dict rootName:[self rootDisplayName]];
                            if (!created) {
                                completionHandler(nil, 0, NO, fpErrorForHTTP(500, nil));
                                return;
                            }
                            progress.completedUnitCount = 1;
                            if (!isDir && url != nil) {
                                NSString *createdPath = pathFromIdentifier(created.itemIdentifier);
                                [self uploadFileURL:url toPath:createdPath completion:^(NSError *werr) {
                                    progress.completedUnitCount = 2;
                                    if (werr) {
                                        completionHandler(nil, 0, NO, werr);
                                        return;
                                    }
                                    [self statPath:createdPath completion:^(RelayItem *updated, NSError *serr) {
                                        (void)serr;
                                        completionHandler(updated ?: created, 0, NO, nil);
                                    }];
                                }];
                            } else {
                                progress.completedUnitCount = 2;
                                completionHandler(created, 0, NO, nil);
                            }
                        }];
    [task resume];
    return progress;
}

- (NSProgress *)modifyItem:(NSFileProviderItem)item
               baseVersion:(NSFileProviderItemVersion *)version
             changedFields:(NSFileProviderItemFields)changedFields
                  contents:(nullable NSURL *)newContents
                   options:(NSFileProviderModifyItemOptions)options
                   request:(NSFileProviderRequest *)request
         completionHandler:(void (^)(NSFileProviderItem _Nullable, NSFileProviderItemFields, BOOL, NSError * _Nullable))completionHandler {
    (void)version; (void)options; (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:3];
    NSString *origPath = pathFromIdentifier(item.itemIdentifier);

    void (^finishWriteAndStat)(NSString *) = ^(NSString *curPath) {
        if ((changedFields & NSFileProviderItemContents) && newContents != nil) {
            [self uploadFileURL:newContents toPath:curPath completion:^(NSError *werr) {
                progress.completedUnitCount = 3;
                if (werr) {
                    completionHandler(nil, 0, NO, werr);
                    return;
                }
                [self statPath:curPath completion:^(RelayItem *updated, NSError *serr) {
                    completionHandler(updated, 0, NO, serr);
                }];
            }];
        } else {
            progress.completedUnitCount = 3;
            [self statPath:curPath completion:^(RelayItem *updated, NSError *serr) {
                completionHandler(updated, 0, NO, serr);
            }];
        }
    };

    void (^doRenameThenWrite)(NSString *) = ^(NSString *curPath) {
        progress.completedUnitCount = 1;
        if ((changedFields & NSFileProviderItemFilename) &&
            item.filename.length > 0 &&
            ![item.filename isEqualToString:[curPath lastPathComponent]]) {
            NSString *urlStr = [NSString stringWithFormat:@"%@/_api/rename?path=%@&name=%@",
                                kDaemonBaseURL,
                                urlEncodeQueryValue(curPath),
                                urlEncodeQueryValue(item.filename)];
            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
            req.HTTPMethod = @"POST";
            NSURLSessionDataTask *t =
                [self.session dataTaskWithRequest:req
                                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                                    NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]]
                                                       ? ((NSHTTPURLResponse *)resp).statusCode
                                                       : 0;
                                    if (err || st != 200 || !data) {
                                        completionHandler(nil, 0, NO, fpErrorForHTTP(st, err));
                                        return;
                                    }
                                    NSDictionary *d = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                                    NSString *newPath = [d[@"document_id"] isKindOfClass:[NSString class]]
                                                            ? d[@"document_id"]
                                                            : [[curPath stringByDeletingLastPathComponent]
                                                                  stringByAppendingPathComponent:item.filename];
                                    progress.completedUnitCount = 2;
                                    finishWriteAndStat(newPath);
                                }];
            [t resume];
        } else {
            progress.completedUnitCount = 2;
            finishWriteAndStat(curPath);
        }
    };

    if (changedFields & NSFileProviderItemParentItemIdentifier) {
        NSString *destParent = pathFromIdentifier(item.parentItemIdentifier);
        NSString *oldParent = [origPath stringByDeletingLastPathComponent];
        if (oldParent.length == 0) oldParent = @"/";
        if (![destParent isEqualToString:oldParent]) {
            NSString *urlStr = [NSString stringWithFormat:@"%@/_api/move?path=%@&dest=%@",
                                kDaemonBaseURL,
                                urlEncodeQueryValue(origPath),
                                urlEncodeQueryValue(destParent)];
            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
            req.HTTPMethod = @"POST";
            NSURLSessionDataTask *t =
                [self.session dataTaskWithRequest:req
                                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                                    (void)data;
                                    NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]]
                                                       ? ((NSHTTPURLResponse *)resp).statusCode
                                                       : 0;
                                    if (err || st != 200) {
                                        completionHandler(nil, 0, NO, fpErrorForHTTP(st, err));
                                        return;
                                    }
                                    NSString *movedPath = [destParent isEqualToString:@"/"]
                                                              ? [@"/" stringByAppendingString:[origPath lastPathComponent]]
                                                              : [destParent stringByAppendingPathComponent:[origPath lastPathComponent]];
                                    doRenameThenWrite(movedPath);
                                }];
            [t resume];
            return progress;
        }
    }

    doRenameThenWrite(origPath);
    return progress;
}

- (NSProgress *)deleteItemWithIdentifier:(NSFileProviderItemIdentifier)identifier
                             baseVersion:(NSFileProviderItemVersion *)version
                                 options:(NSFileProviderDeleteItemOptions)options
                                 request:(NSFileProviderRequest *)request
                       completionHandler:(void (^)(NSError * _Nullable))completionHandler {
    (void)version; (void)options; (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    NSString *qaPath = pathFromIdentifier(identifier);
    NSString *urlStr = [NSString stringWithFormat:@"%@/_api/delete?path=%@",
                        kDaemonBaseURL, urlEncodeQueryValue(qaPath)];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.HTTPMethod = @"POST";
    NSURLSessionDataTask *task =
        [self.session dataTaskWithRequest:req
                        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                            (void)data;
                            progress.completedUnitCount = 1;
                            NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                                   ? ((NSHTTPURLResponse *)response).statusCode
                                                   : 0;
                            if (error || status != 200) {
                                completionHandler(fpErrorForHTTP(status, error));
                                return;
                            }
                            completionHandler(nil);
                        }];
    [task resume];
    return progress;
}

#pragma mark - NSFileProviderThumbnailing

- (NSProgress *)fetchThumbnailsForItemIdentifiers:(NSArray<NSFileProviderItemIdentifier> *)itemIdentifiers
                                    requestedSize:(CGSize)size
                    perThumbnailCompletionHandler:(void (^)(NSFileProviderItemIdentifier identifier, NSData * _Nullable imageData, NSError * _Nullable error))perThumbnailCompletionHandler
                                completionHandler:(void (^)(NSError * _Nullable error))completionHandler {
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:MAX((int64_t)itemIdentifiers.count, 1)];
    if (itemIdentifiers.count == 0) {
        progress.completedUnitCount = 1;
        completionHandler(nil);
        return progress;
    }

    // Clamp to 32..96 px: Android encodes thumbnails as WEBP_LOSSLESS (~15 KB / ~60 ms at 96px vs
    // ~90 KB / ~400 ms at 192px), keeping large Finder photo batches well inside QuickLook's timeout.
    NSInteger reqW = (NSInteger)llround(size.width > 0 ? size.width : 96.0);
    NSInteger reqH = (NSInteger)llround(size.height > 0 ? size.height : 96.0);
    reqW = MIN(MAX(reqW, 32), 96);
    reqH = MIN(MAX(reqH, 32), 96);

    NSObject *lock = [[NSObject alloc] init];
    __block BOOL finished = NO;
    __block NSUInteger nextIndex = 0;
    __block NSUInteger completedCount = 0;
    const NSUInteger totalCount = itemIdentifiers.count;
    NSMutableSet<NSURLSessionDataTask *> *activeTasks = [NSMutableSet set];
    __block void (^pumpNext)(void) = nil;

    void (^finishOnce)(NSError * _Nullable) = ^(NSError * _Nullable err) {
        BOOL shouldCall = NO;
        @synchronized (lock) {
            if (!finished) {
                finished = YES;
                [activeTasks removeAllObjects];
                pumpNext = nil;
                shouldCall = YES;
            }
        }
        if (shouldCall) {
            completionHandler(err);
        }
    };

    progress.cancellationHandler = ^{
        NSArray<NSURLSessionDataTask *> *toCancel = nil;
        @synchronized (lock) {
            toCancel = [activeTasks allObjects];
            [activeTasks removeAllObjects];
        }
        for (NSURLSessionDataTask *t in toCancel) {
            [t cancel];
        }
        finishOnce([NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError userInfo:nil]);
    };

    // Bounded concurrency (up to 4 parallel workers) lets Android decode JPEGs across cores
    // while keeping QuickAccess responsive for full file downloads.
    __weak typeof(self) weakSelf = self;
    void (^pumpImpl)(void) = ^{
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) {
            finishOnce(nil);
            return;
        }
        for (;;) {
            NSFileProviderItemIdentifier ident = nil;
            @synchronized (lock) {
                if (finished || nextIndex >= totalCount) {
                    return;
                }
                ident = itemIdentifiers[nextIndex++];
            }

            NSString *qaPath = pathFromIdentifier(ident);
            if ([ident isEqualToString:NSFileProviderRootContainerItemIdentifier] || !isThumbnailImagePath(qaPath)) {
                perThumbnailCompletionHandler(ident, nil, nil);
                BOOL allDone = NO;
                @synchronized (lock) {
                    completedCount++;
                    progress.completedUnitCount = (int64_t)completedCount;
                    allDone = (completedCount >= totalCount);
                }
                if (allDone) {
                    finishOnce(nil);
                    return;
                }
                continue;
            }

            NSString *urlStr = [NSString stringWithFormat:@"%@/_api/thumb?path=%@&w=%ld&h=%ld",
                                kDaemonBaseURL, urlEncodeQueryValue(qaPath), (long)reqW, (long)reqH];
            __block NSURLSessionDataTask *task = nil;
            task = [strongSelf.session dataTaskWithURL:[NSURL URLWithString:urlStr]
                                     completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                                         BOOL isDone = NO;
                                         @synchronized (lock) {
                                             if (finished) return;
                                             if (task) [activeTasks removeObject:task];
                                         }
                                         NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]]
                                                                ? ((NSHTTPURLResponse *)response).statusCode
                                                                : 0;
                                         if (!error && status == 200 && data.length > 0) {
                                             NSData *jpeg = convertThumbnailToJPEG(data);
                                             perThumbnailCompletionHandler(ident, jpeg, nil);
                                         } else if (status == 204 || status == 404) {
                                             perThumbnailCompletionHandler(ident, nil, nil);
                                         } else {
                                             perThumbnailCompletionHandler(ident, nil, fpErrorForHTTP(status, error));
                                         }
                                         void (^nextBlock)(void) = nil;
                                         @synchronized (lock) {
                                             completedCount++;
                                             progress.completedUnitCount = (int64_t)completedCount;
                                             isDone = (completedCount >= totalCount);
                                             nextBlock = isDone ? nil : pumpNext;
                                         }
                                         if (isDone) {
                                             finishOnce(nil);
                                         } else if (nextBlock) {
                                             nextBlock();
                                         }
                                     }];
            @synchronized (lock) {
                if (finished) {
                    [task cancel];
                    return;
                }
                [activeTasks addObject:task];
            }
            [task resume];
            return;
        }
    };
    pumpNext = pumpImpl;

    const NSUInteger workers = MIN((NSUInteger)4, totalCount);
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
    for (NSUInteger i = 0; i < workers; i++) {
        dispatch_async(q, ^{
            void (^fn)(void) = nil;
            @synchronized (lock) {
                fn = pumpNext;
            }
            if (fn) fn();
        });
    }
    return progress;
}

@end
