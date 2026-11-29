#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <ImageIO/ImageIO.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <dispatch/dispatch.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// Optional fresh-CI-only research diagnostic. Never captures a display or asks
// for permission. Only the cropped top strip may be encoded or written.
static const size_t MaxWidth = 1024, MaxFrameHeight = 768, MaxStripHeight = 256, MaxPNGBytes = 512 * 1024;
static double ThumbnailNow(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static BOOL FiniteFrame(CGRect frame) {
    return isfinite(frame.origin.x) && isfinite(frame.origin.y) && isfinite(frame.size.width) && isfinite(frame.size.height) &&
           fabs(frame.origin.x) <= 65536 && fabs(frame.origin.y) <= 65536 && frame.size.width >= 1 && frame.size.height >= 1 &&
           frame.size.width <= 8192 && frame.size.height <= 8192;
}
static BOOL SameFrame(CGRect one, CGRect two) {
    return FiniteFrame(one) && FiniteFrame(two) && fabs(one.origin.x - two.origin.x) <= 1 && fabs(one.origin.y - two.origin.y) <= 1 &&
           fabs(one.size.width - two.size.width) <= 1 && fabs(one.size.height - two.size.height) <= 1;
}
static CGSize FramePixels(CGRect frame) {
    if (!FiniteFrame(frame)) return CGSizeZero;
    double scale = MIN(1.0, MIN((double)MaxWidth / frame.size.width, (double)MaxFrameHeight / frame.size.height));
    return CGSizeMake(MAX(1, floor(frame.size.width * scale)), MAX(1, floor(frame.size.height * scale)));
}
static BOOL AXFrame(AXUIElementRef window, pid_t owner, BOOL (^sameOwned)(pid_t), CGRect *frame) {
    pid_t pid = 0;
    if (!window || AXUIElementGetPid(window, &pid) != kAXErrorSuccess || pid != owner || !sameOwned(owner)) return NO;
    AXUIElementSetMessagingTimeout(window, 0.2f);
    CFTypeRef position = NULL, size = NULL;
    AXError p = AXUIElementCopyAttributeValue(window, kAXPositionAttribute, &position);
    AXError s = AXUIElementCopyAttributeValue(window, kAXSizeAttribute, &size);
    CGPoint point; CGSize dimensions; BOOL valid = NO;
    if (p == kAXErrorSuccess && s == kAXErrorSuccess && position && size && CFGetTypeID(position) == AXValueGetTypeID() &&
        CFGetTypeID(size) == AXValueGetTypeID() && AXValueGetType((AXValueRef)position) == kAXValueCGPointType &&
        AXValueGetType((AXValueRef)size) == kAXValueCGSizeType && AXValueGetValue((AXValueRef)position, kAXValueCGPointType, &point) &&
        AXValueGetValue((AXValueRef)size, kAXValueCGSizeType, &dimensions)) {
        *frame = CGRectMake(point.x, point.y, dimensions.width, dimensions.height); valid = FiniteFrame(*frame);
    }
    if (position) CFRelease(position); if (size) CFRelease(size);
    return valid;
}
static BOOL UniqueAXCandidate(AXUIElementRef app, AXUIElementRef initial, AXUIElementRef target, BOOL (^sameOwned)(pid_t)) {
    pid_t pid = 0;
    if (AXUIElementGetPid(app, &pid) != kAXErrorSuccess || !sameOwned(pid)) return NO;
    AXUIElementSetMessagingTimeout(app, 0.2f); CFIndex count = 0;
    if (AXUIElementGetAttributeValueCount(app, kAXWindowsAttribute, &count) != kAXErrorSuccess || count < 1 || count > 32) return NO;
    CFArrayRef rows = NULL;
    if (AXUIElementCopyAttributeValues(app, kAXWindowsAttribute, 0, count, &rows) != kAXErrorSuccess || !rows) return NO;
    NSUInteger newCount = 0, initialCount = 0; BOOL found = NO, valid = YES;
    for (id value in (__bridge NSArray *)rows) {
        if (CFGetTypeID((__bridge CFTypeRef)value) != AXUIElementGetTypeID()) { valid = NO; break; }
        AXUIElementRef window = (__bridge AXUIElementRef)value;
        if (AXUIElementGetPid(window, &pid) != kAXErrorSuccess || !sameOwned(pid)) { valid = NO; break; }
        if (CFEqual(window, initial)) initialCount++;
        else { newCount++; if (CFEqual(window, target)) found = YES; }
    }
    CFRelease(rows); return valid && initialCount == 1 && newCount == 1 && found;
}
static CGWindowID MatchWindowRows(NSArray *rows, pid_t owner, CGRect frame) {
    if (rows.count > 4096) return kCGNullWindowID;
    CGWindowID selected = kCGNullWindowID; NSUInteger count = 0;
    for (id value in rows) {
        if (![value isKindOfClass:NSDictionary.class]) continue;
        NSDictionary *row = value;
        NSNumber *pid = row[(__bridge id)kCGWindowOwnerPID], *number = row[(__bridge id)kCGWindowNumber];
        NSNumber *layer = row[(__bridge id)kCGWindowLayer], *onScreen = row[(__bridge id)kCGWindowIsOnscreen];
        id bounds = row[(__bridge id)kCGWindowBounds]; CGRect candidate;
        if (![pid isKindOfClass:NSNumber.class] || pid.intValue != owner || ![number isKindOfClass:NSNumber.class] ||
            number.unsignedLongLongValue == 0 || number.unsignedLongLongValue > UINT32_MAX ||
            ![layer isKindOfClass:NSNumber.class] || layer.integerValue != 0 || ![onScreen isKindOfClass:NSNumber.class] || !onScreen.boolValue ||
            ![bounds isKindOfClass:NSDictionary.class] || !CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)bounds, &candidate) || !SameFrame(frame, candidate)) continue;
        selected = number.unsignedIntValue; count++;
    }
    return count == 1 ? selected : kCGNullWindowID;
}
static CGWindowID MatchLiveWindow(pid_t owner, CGRect frame, CGWindowID required) {
    CFArrayRef rows = CGWindowListCopyWindowInfo(required ? kCGWindowListOptionIncludingWindow : kCGWindowListOptionOnScreenOnly, required);
    if (!rows) return kCGNullWindowID;
    CGWindowID selected = MatchWindowRows((__bridge NSArray *)rows, owner, frame); CFRelease(rows);
    return !required || selected == required ? selected : kCGNullWindowID;
}
static BOOL WaitResult(dispatch_semaphore_t signal, double end, BOOL (^mayContinue)(void)) {
    while (dispatch_semaphore_wait(signal, DISPATCH_TIME_NOW) != 0) {
        if (ThumbnailNow() >= end || !mayContinue()) return NO;
        [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.02]];
    }
    return ThumbnailNow() < end && mayContinue();
}
static NSData *TopStripPNG(CGImageRef frame, size_t *width, size_t *height) {
    if (!frame) return nil;
    size_t w = CGImageGetWidth(frame), h = CGImageGetHeight(frame);
    if (!w || h < 3 || w > MaxWidth || h > MaxFrameHeight || w * h > MaxWidth * MaxFrameHeight) return nil;
    h = MIN(h / 3, MaxStripHeight); // Never encode the whole frame, even for a short window.
    CGImageRef strip = CGImageCreateWithImageInRect(frame, CGRectMake(0, 0, w, h));
    if (!strip || CGImageGetWidth(strip) != w || CGImageGetHeight(strip) != h) { if (strip) CGImageRelease(strip); return nil; }
    NSMutableData *data = [NSMutableData data];
    CGImageDestinationRef output = CGImageDestinationCreateWithData((__bridge CFMutableDataRef)data, CFSTR("public.png"), 1, NULL);
    if (!output) { CGImageRelease(strip); return nil; }
    CGImageDestinationAddImage(output, strip, NULL);
    BOOL encoded = CGImageDestinationFinalize(output); CFRelease(output); CGImageRelease(strip);
    if (!encoded || !data.length || data.length > MaxPNGBytes) return nil;
    *width = w; *height = h; return data;
}
static BOOL WritePNG(int directory, NSData *data) {
    int fd = openat(directory, "owned-window-thumbnail.png", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return NO;
    struct stat created = {0}; BOOL identified = fstat(fd, &created) == 0;
    BOOL valid = identified && S_ISREG(created.st_mode) && created.st_uid == getuid() && (created.st_mode & 0777) == 0600;
    size_t written = 0;
    while (valid && written < data.length) {
        ssize_t amount = write(fd, (const char *)data.bytes + written, data.length - written);
        if (amount <= 0) valid = NO; else written += (size_t)amount;
    }
    valid = valid && fsync(fd) == 0;
    close(fd);
    if (!valid) {
        struct stat current;
        if (identified && fstatat(directory, "owned-window-thumbnail.png", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_dev == created.st_dev && current.st_ino == created.st_ino) unlinkat(directory, "owned-window-thumbnail.png", 0);
    }
    return valid;
}

NSDictionary *HONGAICaptureOwnedWindowThumbnail(AXUIElementRef app, AXUIElementRef initial, AXUIElementRef target,
                                               NSString *directory, double seconds, BOOL (^sameOwned)(pid_t), BOOL (^mayContinue)(void)) {
    NSMutableDictionary *result = [@{@"schema": @"hongai.owned-window-thumbnail.v1", @"status": @"NOT_CAPTURED", @"code": @"NOT_STARTED",
        @"scope": @"FRESH_CI_OWNED_SINGLE_WINDOW_TOP_STRIP", @"permissionCheckedHere": @YES,
        @"contentScope": @"MAY_INCLUDE_FRESH_UNAUTHENTICATED_PAGE_OR_DOM_TEXT",
        @"screenCaptureAccess": @NO, @"captureRequested": @NO, @"windowMappingVerified": @NO, @"identityReverifiedBeforeWrite": @NO,
        @"fullFramePersisted": @NO, @"otherWindowsCaptured": @NO, @"accountOrProfileRead": @NO,
        @"changesStage1Acceptance": @NO, @"pngWidth": @0, @"pngHeight": @0, @"pngBytes": @0} mutableCopy];
    int outputDirectory = -1;
    @try {
        if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion != 15 ||
            ![NSProcessInfo.processInfo.environment[@"GITHUB_ACTIONS"] isEqualToString:@"true"] ||
            ![NSProcessInfo.processInfo.environment[@"RUNNER_OS"] isEqualToString:@"macOS"] ||
            ![NSProcessInfo.processInfo.environment[@"RUNNER_ENVIRONMENT"] isEqualToString:@"github-hosted"])
            @throw @"FRESH_GITHUB_CI_REQUIRED";
        BOOL permission = CGPreflightScreenCaptureAccess(); result[@"screenCaptureAccess"] = @(permission);
        if (!permission) @throw @"SCREEN_CAPTURE_PERMISSION_NOT_PRESENT";
        if (!isfinite(seconds) || seconds <= 0 || seconds > 8) @throw @"DIAGNOSTIC_TIME_BUDGET_INVALID";
        double end = ThumbnailNow() + seconds;
        struct stat location;
        const char *outputPath = directory.fileSystemRepresentation;
        if (!directory.isAbsolutePath || !outputPath || lstat(outputPath, &location) != 0 || !S_ISDIR(location.st_mode) ||
            location.st_uid != getuid() || (location.st_mode & 0777) != 0700) @throw @"PRIVATE_NEW_OUTPUT_DIRECTORY_REQUIRED";
        outputDirectory = open(outputPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat opened;
        if (outputDirectory < 0 || fstat(outputDirectory, &opened) != 0 || opened.st_dev != location.st_dev || opened.st_ino != location.st_ino)
            @throw @"PRIVATE_OUTPUT_DIRECTORY_CHANGED";
        pid_t owner = 0; CGRect frame;
        if (AXUIElementGetPid(target, &owner) != kAXErrorSuccess || !sameOwned(owner) ||
            !UniqueAXCandidate(app, initial, target, sameOwned) || !AXFrame(target, owner, sameOwned, &frame)) @throw @"UNIQUE_OWNED_AX_WINDOW_NOT_VERIFIED";
        CGWindowID windowID = MatchLiveWindow(owner, frame, kCGNullWindowID);
        if (!windowID) @throw @"UNIQUE_CG_WINDOW_MAPPING_NOT_VERIFIED";
        __block SCShareableContent *content = nil; __block BOOL contentError = NO;
        dispatch_semaphore_t contentSignal = dispatch_semaphore_create(0);
        [SCShareableContent getShareableContentExcludingDesktopWindows:YES onScreenWindowsOnly:YES completionHandler:^(SCShareableContent *value, NSError *error) {
            content = value; contentError = error != nil; dispatch_semaphore_signal(contentSignal);
        }];
        if (!WaitResult(contentSignal, end, mayContinue)) @throw @"DIAGNOSTIC_TIMEOUT_OR_CANCELLED";
        if (contentError || !content || content.windows.count > 4096) @throw @"SINGLE_WINDOW_CAPTURE_METADATA_UNAVAILABLE";
        SCWindow *selected = nil; NSUInteger count = 0;
        for (SCWindow *window in content.windows) {
            // Never read SCWindow.title or another application's name.
            if (window.windowID == windowID && window.owningApplication.processID == owner && window.isOnScreen &&
                window.windowLayer == 0 && SameFrame(window.frame, frame)) { selected = window; count++; }
        }
        CGRect current;
        if (count != 1 || !sameOwned(owner) || !UniqueAXCandidate(app, initial, target, sameOwned) ||
            !AXFrame(target, owner, sameOwned, &current) || !SameFrame(current, frame) || MatchLiveWindow(owner, current, windowID) != windowID)
            @throw @"SINGLE_SC_WINDOW_IDENTITY_NOT_VERIFIED";
        result[@"windowMappingVerified"] = @YES;
        CGSize pixels = FramePixels(frame);
        SCStreamConfiguration *configuration = [SCStreamConfiguration new];
        configuration.width = (size_t)pixels.width; configuration.height = (size_t)pixels.height;
        configuration.showsCursor = NO; configuration.capturesAudio = NO; configuration.includeChildWindows = NO;
        configuration.ignoreShadowsSingleWindow = YES;
        SCContentFilter *filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:selected];
        __block id imageObject = nil; __block BOOL imageError = NO;
        dispatch_semaphore_t imageSignal = dispatch_semaphore_create(0);
        result[@"captureRequested"] = @YES;
        [SCScreenshotManager captureImageWithFilter:filter configuration:configuration completionHandler:^(CGImageRef image, NSError *error) {
            if (image) imageObject = CFBridgingRelease(CGImageRetain(image));
            imageError = error != nil; dispatch_semaphore_signal(imageSignal);
        }];
        if (!WaitResult(imageSignal, end, mayContinue)) @throw @"DIAGNOSTIC_TIMEOUT_OR_CANCELLED";
        if (imageError || !imageObject) @throw @"SINGLE_WINDOW_FRAME_NOT_OBSERVED";
        size_t width = 0, height = 0;
        NSData *png = TopStripPNG((__bridge CGImageRef)imageObject, &width, &height);
        imageObject = nil; // Complete window frame is never encoded or persisted.
        if (!png) @throw @"CROPPED_PNG_BOUND_OR_ENCODING_FAILED";
        if (ThumbnailNow() >= end || !mayContinue() || !sameOwned(owner) || !UniqueAXCandidate(app, initial, target, sameOwned) ||
            !AXFrame(target, owner, sameOwned, &current) || !SameFrame(current, frame) || MatchLiveWindow(owner, current, windowID) != windowID)
            @throw @"WINDOW_IDENTITY_CHANGED_BEFORE_PNG_WRITE";
        result[@"identityReverifiedBeforeWrite"] = @YES;
        if (!WritePNG(outputDirectory, png)) @throw @"EXCLUSIVE_PNG_WRITE_FAILED";
        result[@"pngWidth"] = @(width); result[@"pngHeight"] = @(height); result[@"pngBytes"] = @(png.length);
        result[@"status"] = @"CAPTURED_TOP_STRIP_ONLY"; result[@"code"] = @"OWNED_TOP_STRIP_DIAGNOSTIC_WRITTEN";
    } @catch (id error) {
        result[@"code"] = [error isKindOfClass:NSString.class] ? error : @"OWNED_WINDOW_DIAGNOSTIC_UNAVAILABLE";
    }
    if (outputDirectory >= 0) close(outputDirectory);
    return result;
}

NSDictionary *HONGAIThumbnailPolicyFixtures(void) {
    NSUInteger checks = 0;
    @try {
        CGRect frame = CGRectMake(10, 20, 600, 400);
        if (!SameFrame(frame, CGRectMake(10.5, 20.5, 600.5, 400.5))) @throw @"FAIL"; checks++;
        if (SameFrame(frame, CGRectMake(20, 40, 1200, 800))) @throw @"FAIL"; checks++;
        if (FiniteFrame(CGRectMake(NAN, 0, 10, 10)) || FiniteFrame(CGRectMake(0, 0, 0, 10))) @throw @"FAIL"; checks++;
        CGSize pixels = FramePixels(CGRectMake(0, 0, 8192, 8192));
        if (pixels.width != 768 || pixels.height != 768) @throw @"FAIL"; checks++;
        NSDictionary *(^row)(pid_t, CGWindowID) = ^NSDictionary *(pid_t pid, CGWindowID number) {
            return @{(__bridge id)kCGWindowOwnerPID: @(pid), (__bridge id)kCGWindowNumber: @(number), (__bridge id)kCGWindowLayer: @0,
                (__bridge id)kCGWindowIsOnscreen: @YES, (__bridge id)kCGWindowBounds: CFBridgingRelease(CGRectCreateDictionaryRepresentation(frame))};
        };
        if (MatchWindowRows(@[row(123, 456)], 123, frame) != 456 || MatchWindowRows(@[row(124, 456)], 123, frame) != 0) @throw @"FAIL"; checks++;
        if (MatchWindowRows(@[row(123, 456), row(123, 457)], 123, frame) != 0) @throw @"FAIL"; checks++;
        const size_t width = 4, height = 300; NSMutableData *raw = [NSMutableData dataWithLength:width * height * 4];
        unsigned char *bytes = raw.mutableBytes;
        for (size_t i = 0; i < width * height; i++) { bytes[i * 4] = i / width < MaxStripHeight ? 255 : 0; bytes[i * 4 + 2] = i / width < MaxStripHeight ? 0 : 255; bytes[i * 4 + 3] = 255; }
        CGDataProviderRef provider = CGDataProviderCreateWithCFData((__bridge CFDataRef)raw);
        CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
        CGImageRef image = CGImageCreate(width, height, 8, 32, width * 4, space, kCGImageAlphaLast, provider, NULL, NO, kCGRenderingIntentDefault);
        size_t outWidth = 0, outHeight = 0; NSData *png = TopStripPNG(image, &outWidth, &outHeight);
        CGImageRelease(image); CGDataProviderRelease(provider); CGColorSpaceRelease(space);
        if (!png || outWidth != width || outHeight != height / 3 || png.length > MaxPNGBytes) @throw @"FAIL"; checks++;
        CGImageSourceRef encoded = CGImageSourceCreateWithData((__bridge CFDataRef)png, NULL);
        CGImageRef decoded = encoded ? CGImageSourceCreateImageAtIndex(encoded, 0, NULL) : NULL;
        CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB(); NSMutableData *rendered = [NSMutableData dataWithLength:width * outHeight * 4];
        CGContextRef context = CGBitmapContextCreate(rendered.mutableBytes, width, outHeight, 8, width * 4, rgb, kCGImageAlphaPremultipliedLast);
        if (!decoded || !context) @throw @"FAIL";
        CGContextDrawImage(context, CGRectMake(0, 0, width, outHeight), decoded);
        const unsigned char *view = rendered.bytes; BOOL redOnly = YES;
        for (size_t i = 0; i < width * outHeight; i++) if (view[i * 4] < 250 || view[i * 4 + 2] > 5) redOnly = NO;
        CGContextRelease(context); CGColorSpaceRelease(rgb); CGImageRelease(decoded); CFRelease(encoded);
        if (!redOnly) @throw @"FAIL"; checks++;
    } @catch (id error) { (void)error; }
    return @{@"schema": @"hongai.thumbnail-policy-fixtures.v1", @"source": @"SYNTHETIC_FIXED_FIXTURE", @"checks": @(checks),
             @"status": checks == 8 ? @"PASS" : @"FAIL", @"realWindowCaptured": @NO};
}
