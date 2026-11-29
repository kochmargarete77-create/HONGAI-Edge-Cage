#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <dispatch/dispatch.h>
#include <libproc.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <time.h>
#include <unistd.h>

// Disposable CI only. All AX strings remain transient; output is fixed metadata.
static NSMutableDictionary *Report;
static NSMutableDictionary<NSNumber *, NSDictionary *> *Owned;
static NSRunningApplication *Official;
static NSString *BundlePath, *ExecutablePath;
static double Deadline, PhaseDeadline;
static pid_t RootPID;
static BOOL LaunchRequested;
static AXUIElementRef InputApp, InputWindow, InputPrompt;
static NSMutableDictionary *UIDiagnostics;
static AXUIElementRef InitialMainWindow;
static int ManualAXOriginal = -1;
static BOOL ManualAXEnableAccepted;
static NSString *ThumbnailDirectory;
extern NSDictionary *HONGAICaptureOwnedWindowThumbnail(AXUIElementRef, AXUIElementRef, AXUIElementRef, NSString *, double,
                                                       BOOL (^)(pid_t), BOOL (^)(void));
extern NSDictionary *HONGAIThumbnailPolicyFixtures(void);

static NSNumber *B(BOOL value) { return value ? @YES : @NO; }
static double Now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void Fail(NSString *code) { @throw [NSException exceptionWithName:@"ProbeFailure" reason:code userInfo:nil]; }
static BOOL Env(NSString *name, NSString *expected) { return [[NSProcessInfo.processInfo.environment objectForKey:name] isEqualToString:expected]; }
static void Stage(NSString *value) { Report[@"phase"] = value; PhaseDeadline = MIN(Deadline, Now() + 10); }
static void Check(void) {
    if (Now() >= Deadline) Fail(@"GUI_PROBE_LIFETIME_LIMIT");
    if (PhaseDeadline > 0 && Now() >= PhaseDeadline) Fail(@"GUI_PHASE_TIME_LIMIT");
    struct pollfd input = { STDIN_FILENO, POLLIN | POLLHUP, 0 };
    if (poll(&input, 1, 0) > 0 && (input.revents & (POLLIN | POLLHUP))) {
        char data[64]; ssize_t n = read(STDIN_FILENO, data, sizeof(data));
        if (n == 0) Fail(@"GUI_PROBE_CANCELLED_BY_EOF");
        Fail(@"GUI_PROBE_CANCELLED_BY_CONTROL");
    }
}
static void Pause(double seconds) {
    double end = Now() + seconds;
    while (Now() < end) {
        Check();
        [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.03]];
    }
}
static NSString *Canonical(NSString *path) { return [[NSURL fileURLWithPath:path] URLByResolvingSymlinksInPath].path; }
static NSDictionary *BasicProcess(pid_t pid) {
    struct proc_bsdinfo info;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return nil;
    return @{@"parent": @(info.pbi_ppid), @"seconds": @(info.pbi_start_tvsec), @"micros": @(info.pbi_start_tvusec)};
}
static NSString *RawProcessPath(pid_t pid) {
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(pid, path, sizeof(path)) <= 0) return nil;
    NSString *value = [[NSString alloc] initWithUTF8String:path];
    return value;
}
static BOOL SameBasic(NSDictionary *one, NSDictionary *two) {
    return one && two && [one[@"seconds"] isEqual:two[@"seconds"]] && [one[@"micros"] isEqual:two[@"micros"]];
}
static NSDictionary *Process(pid_t pid) {
    NSDictionary *before = BasicProcess(pid);
    NSString *raw = before ? RawProcessPath(pid) : nil;
    if (!raw) return nil;
    NSString *path = Canonical(raw); // Only exact root/owned/candidate identities reach here.
    NSDictionary *after = BasicProcess(pid);
    if (!path || !SameBasic(before, after) || ![raw isEqualToString:RawProcessPath(pid)]) return nil;
    return @{@"parent": before[@"parent"], @"seconds": before[@"seconds"], @"micros": before[@"micros"], @"path": path};
}
static BOOL Same(NSDictionary *one, NSDictionary *two) {
    return one && two && [one[@"seconds"] isEqual:two[@"seconds"]] &&
           [one[@"micros"] isEqual:two[@"micros"]] && [one[@"path"] isEqual:two[@"path"]];
}
static BOOL InsideBundle(NSDictionary *process) {
    return [process[@"path"] hasPrefix:[BundlePath stringByAppendingString:@"/"]];
}
static BOOL RawBundleCandidate(NSString *path) {
    return path && ([path isEqualToString:ExecutablePath] || [path hasPrefix:[BundlePath stringByAppendingString:@"/"]]);
}
static BOOL NotBefore(NSDictionary *child, NSDictionary *parent) {
    unsigned long long cs = [child[@"seconds"] unsignedLongLongValue], ps = [parent[@"seconds"] unsignedLongLongValue];
    return cs > ps || (cs == ps && [child[@"micros"] unsignedLongLongValue] >= [parent[@"micros"] unsignedLongLongValue]);
}
static NSSet<NSNumber *> *CandidatePIDs(NSDictionary<NSNumber *, NSDictionary *> *rows, NSDictionary *known) {
    // Pure selection: BSD identity/parent only. No NSURL/filesystem work here.
    NSMutableDictionary<NSNumber *, NSMutableArray *> *children = [NSMutableDictionary dictionary];
    for (NSNumber *pid in rows) {
        NSNumber *parent = rows[pid][@"parent"];
        if (!children[parent]) children[parent] = [NSMutableArray array];
        [children[parent] addObject:pid];
    }
    NSMutableSet *selected = [NSMutableSet setWithArray:known.allKeys];
    NSMutableArray *queue = [NSMutableArray array];
    NSMutableSet *visited = [NSMutableSet set];
    for (NSNumber *pid in known) if (SameBasic(known[pid], rows[pid])) { [queue addObject:pid]; [visited addObject:pid]; }
    for (NSUInteger index = 0; index < queue.count; index++) {
        if (queue.count > 4096) Fail(@"PROCESS_CANDIDATE_LIMIT");
        NSNumber *parent = queue[index];
        for (NSNumber *pid in children[parent]) {
            if ([visited containsObject:pid] || !NotBefore(rows[pid], rows[parent])) continue;
            [visited addObject:pid]; [selected addObject:pid]; [queue addObject:pid];
        }
    }
    if (selected.count > 4096) Fail(@"PROCESS_CANDIDATE_LIMIT");
    return selected;
}
static NSDictionary<NSNumber *, NSDictionary *> *Snapshot(BOOL fullBundleSweep) {
    int capacity = proc_listallpids(NULL, 0);
    if (capacity < 0 || capacity > 32768) Fail(@"PROCESS_SNAPSHOT_LIMIT");
    capacity += 128;
    pid_t *pids = calloc((size_t)capacity, sizeof(pid_t));
    if (!pids) Fail(@"PROCESS_SNAPSHOT_UNAVAILABLE");
    int count = proc_listallpids(pids, capacity * (int)sizeof(pid_t));
    if (count < 0 || count >= capacity) { free(pids); Fail(@"PROCESS_SNAPSHOT_UNAVAILABLE"); }
    NSMutableDictionary *basic = [NSMutableDictionary dictionary];
    double end = Now() + 3;
    for (int i = 0; i < count; i++) {
        if ((i % 32) == 0 && Now() >= end) { free(pids); Fail(@"PROCESS_SNAPSHOT_TIME_LIMIT"); }
        if (pids[i] <= 1) continue;
        NSDictionary *entry = BasicProcess(pids[i]);
        if (entry) basic[@(pids[i])] = entry;
    }
    free(pids);
    NSMutableSet *candidates = [CandidatePIDs(basic, Owned ?: @{}) mutableCopy];
    // A full sweep is required at preflight/handoff/cleanup. Kernel path strings
    // filter bundle candidates; unrelated paths are never canonicalized.
    if (fullBundleSweep) for (NSNumber *pid in basic) {
        if (Now() >= end) Fail(@"PROCESS_SNAPSHOT_TIME_LIMIT");
        if (![candidates containsObject:pid] && RawBundleCandidate(RawProcessPath(pid.intValue))) [candidates addObject:pid];
        if (candidates.count > 4096) Fail(@"PROCESS_CANDIDATE_LIMIT");
    }
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    for (NSNumber *pid in candidates) {
        if (Now() >= end) Fail(@"PROCESS_SNAPSHOT_TIME_LIMIT");
        NSDictionary *entry = Process(pid.intValue);
        if (entry) result[pid] = entry;
        else if (BasicProcess(pid.intValue)) Fail(@"PROCESS_CANDIDATE_IDENTITY_NOT_OBSERVED");
    }
    if (UIDiagnostics) {
        UIDiagnostics[@"processSnapshotMode"] = fullBundleSweep ? @"FULL_BUNDLE_PREFILTER" : @"OWNED_SUBTREE";
        UIDiagnostics[@"processSnapshotBasicCount"] = basic.count <= 4096 ? @(basic.count) : NSNull.null;
        UIDiagnostics[@"processSnapshotPreciseCandidateCount"] = @(candidates.count);
    }
    return result;
}
static void Track(NSDictionary<NSNumber *, NSDictionary *> *rows) {
    for (NSNumber *pid in Owned.allKeys) {
        if (rows[pid] && !Same(Owned[pid], rows[pid])) Fail(@"OWNED_PROCESS_IDENTITY_CHANGED");
    }
    BOOL changed = YES;
    while (changed) {
        changed = NO;
        for (NSNumber *pid in rows) {
            NSDictionary *entry = rows[pid];
            NSNumber *parent = entry[@"parent"];
            if (!Owned[pid] && InsideBundle(entry) && Same(Owned[parent], rows[parent])) {
                Owned[pid] = entry; changed = YES;
            }
        }
    }
}
static void Liveness(void) {
    Check(); NSDictionary *current = Process(RootPID);
    if (!Same(Owned[@(RootPID)], current)) {
        BOOL exists = BasicProcess(RootPID) != nil;
        Report[@"rootTerminationObserved"] = B(!exists);
        NSDictionary *rows = Snapshot(YES);
        for (NSNumber *pid in rows) {
            if (!Owned[pid] && [rows[pid][@"path"] isEqual:ExecutablePath]) Fail(@"PROCESS_HANDOFF_UNRESOLVED");
        }
        Fail(exists ? @"OWNED_PROCESS_IDENTITY_CHANGED" : @"OFFICIAL_GUI_PROCESS_EXITED");
    }
    Track(Snapshot(NO));
}
static void RequireAXOwner(AXUIElementRef element) {
    Check(); pid_t pid = 0;
    if (!element || AXUIElementGetPid(element, &pid) != kAXErrorSuccess || pid <= 1 ||
        !Owned[@(pid)] ||
        !Same(Owned[@(pid)], Process(pid))) Fail(@"AX_ELEMENT_OWNER_NOT_VERIFIED");
}
static id AX(AXUIElementRef element, CFStringRef attribute) {
    RequireAXOwner(element); AXUIElementSetMessagingTimeout(element, 0.2f);
    CFTypeRef value = NULL;
    if (AXUIElementCopyAttributeValue(element, attribute, &value) != kAXErrorSuccess || !value) return nil;
    return CFBridgingRelease(value);
}
static NSString *AXString(AXUIElementRef element, CFStringRef attribute, NSUInteger limit) {
    id value = AX(element, attribute);
    if (![value isKindOfClass:NSString.class] || [value length] > limit) return nil;
    return value;
}
static NSArray *AXChildren(AXUIElementRef element, CFStringRef attribute) {
    RequireAXOwner(element); AXUIElementSetMessagingTimeout(element, 0.2f);
    CFIndex count = 0;
    if (AXUIElementGetAttributeValueCount(element, attribute, &count) != kAXErrorSuccess) return @[];
    if (count < 0 || count > 512) Fail(@"AX_CHILDREN_LIMIT");
    if (count == 0) return @[];
    NSMutableArray *result = [NSMutableArray array];
    for (CFIndex start = 0; start < count; start += 64) {
        Check(); CFArrayRef array = NULL;
        if (AXUIElementCopyAttributeValues(element, attribute, start, MIN((CFIndex)64, count - start), &array) != kAXErrorSuccess || !array) return @[];
        [result addObjectsFromArray:CFBridgingRelease(array)];
    }
    return result;
}
static BOOL AXMayDescend(NSUInteger depth) { return depth < 32; }
static BOOL PruneConsoleControlSubtree(NSString *role, NSString *subrole) {
    // Keep the tab container/control hierarchy; omit only content-body branches
    // from the selection search, never from the later output-context read.
    if ([role isEqualToString:@"AXTabGroup"] || [role isEqualToString:@"AXRadioButton"] || [role isEqualToString:@"AXTab"])
        return NO;
    return [role isEqualToString:@"AXOutline"] || [role isEqualToString:@"AXStaticText"] || [role isEqualToString:@"AXTabPanel"] ||
           ([role isEqualToString:@"AXGroup"] && [subrole isEqualToString:@"AXTabPanel"]);
}
static NSArray *WalkExcludingMode(AXUIElementRef element, AXUIElementRef excluded, BOOL controlsOnly) {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableArray *queue = [NSMutableArray arrayWithObject:@{ @"element": (__bridge id)element, @"depth": @0 }];
    for (NSUInteger index = 0; index < queue.count; index++) {
        Check(); if (index >= 512) Fail(@"AX_TRAVERSAL_LIMIT");
        NSDictionary *node = queue[index];
        AXUIElementRef value = (__bridge AXUIElementRef)node[@"element"];
        if (excluded && CFEqual(value, excluded)) continue;
        [result addObject:(__bridge id)value];
        NSUInteger depth = [node[@"depth"] unsignedIntegerValue];
        if (!AXMayDescend(depth)) { UIDiagnostics[@"axTraversalDepthBoundObserved"] = @YES; continue; }
        if (controlsOnly) {
            NSString *role = AXString(value, kAXRoleAttribute, 80);
            NSString *subrole = [role isEqualToString:@"AXGroup"] ? AXString(value, kAXSubroleAttribute, 80) : nil;
            if (PruneConsoleControlSubtree(role, subrole)) continue;
        }
        for (id child in AXChildren(value, kAXChildrenAttribute)) {
            if (CFGetTypeID((__bridge CFTypeRef)child) != AXUIElementGetTypeID()) continue;
            [queue addObject:@{@"element": child, @"depth": @(depth + 1)}];
            if (queue.count > 512) Fail(@"AX_TRAVERSAL_LIMIT");
        }
    }
    return result;
}
static NSArray *WalkExcluding(AXUIElementRef element, AXUIElementRef excluded) { return WalkExcludingMode(element, excluded, NO); }
static NSArray *Walk(AXUIElementRef element) { return WalkExcluding(element, NULL); }
static NSArray *WalkConsoleControls(AXUIElementRef element) { return WalkExcludingMode(element, NULL, YES); }
static NSString *AXStatus(AXError error) {
    switch (error) {
        case kAXErrorSuccess: return @"OBSERVED";
        case kAXErrorNoValue: return @"NO_VALUE";
        case kAXErrorAttributeUnsupported: return @"UNSUPPORTED";
        case kAXErrorAPIDisabled: return @"API_DISABLED";
        case kAXErrorCannotComplete: return @"CANNOT_COMPLETE";
        default: return @"OTHER_AX_ERROR";
    }
}
static int ReadManualAccessibility(AXUIElementRef appAX, NSString *statusKey, NSString *valueKey, BOOL checking) {
    if (checking) RequireAXOwner(appAX);
    AXUIElementSetMessagingTimeout(appAX, 0.2f);
    CFTypeRef value = NULL;
    AXError error = AXUIElementCopyAttributeValue(appAX, CFSTR("AXManualAccessibility"), &value);
    UIDiagnostics[statusKey] = AXStatus(error); UIDiagnostics[valueKey] = @"UNKNOWN";
    if (error != kAXErrorSuccess || !value) { if (value) CFRelease(value); return -1; }
    if (CFGetTypeID(value) != CFBooleanGetTypeID()) {
        UIDiagnostics[statusKey] = @"TYPE_NOT_BOOLEAN"; CFRelease(value); return -1;
    }
    BOOL enabled = CFBooleanGetValue((CFBooleanRef)value); CFRelease(value);
    UIDiagnostics[valueKey] = enabled ? @"TRUE" : @"FALSE";
    return enabled ? 1 : 0;
}
static void EnableManualAccessibility(AXUIElementRef appAX) {
    RequireAXOwner(appAX);
    UIDiagnostics[@"manualAccessibilityEnableRequested"] = @NO;
    UIDiagnostics[@"manualAccessibilityRestoreRequested"] = @NO;
    UIDiagnostics[@"manualAccessibilityRestoreReadbackMatches"] = @NO;
    ManualAXOriginal = ReadManualAccessibility(appAX, @"manualAccessibilityOriginalReadStatus", @"manualAccessibilityOriginalValue", YES);
    Boolean settable = false;
    AXError check = AXUIElementIsAttributeSettable(appAX, CFSTR("AXManualAccessibility"), &settable);
    UIDiagnostics[@"manualAccessibilitySettableStatus"] = AXStatus(check);
    UIDiagnostics[@"manualAccessibilitySettable"] = B(check == kAXErrorSuccess && settable);
    if (check != kAXErrorSuccess || !settable) Fail(@"DOCUMENTED_RENDERER_ACCESSIBILITY_NOT_SETTABLE");
    if (ManualAXOriginal < 0) Fail(@"DOCUMENTED_RENDERER_ACCESSIBILITY_ORIGINAL_NOT_OBSERVED");
    if (ManualAXOriginal == 1) {
        UIDiagnostics[@"manualAccessibilityEnableStatus"] = @"ALREADY_TRUE_NOT_CHANGED";
    } else {
        RequireAXOwner(appAX);
        UIDiagnostics[@"manualAccessibilityEnableRequested"] = @YES;
        AXError enabled = AXUIElementSetAttributeValue(appAX, CFSTR("AXManualAccessibility"), kCFBooleanTrue);
        UIDiagnostics[@"manualAccessibilityEnableStatus"] = AXStatus(enabled);
        ManualAXEnableAccepted = (enabled == kAXErrorSuccess);
        if (!ManualAXEnableAccepted) Fail(@"DOCUMENTED_RENDERER_ACCESSIBILITY_REQUEST_FAILED");
        // Electron publicly implements a two-second deferred activation. A
        // false getter is not itself failure: it compares an exact AX mode.
        Pause(2.2);
    }
    ReadManualAccessibility(appAX, @"manualAccessibilityReadbackStatus", @"manualAccessibilityReadbackValue", YES);
}
static void RestoreManualAccessibility(AXUIElementRef appAX) {
    // This finally path must also work after cancellation/phase timeout. No
    // Check()/Liveness() calls, no global toggles, no process-name adoption.
    UIDiagnostics[@"manualAccessibilityRestoreRequested"] = @NO;
    UIDiagnostics[@"manualAccessibilityRestoreReadbackMatches"] = @NO;
    if (!ManualAXEnableAccepted) {
        UIDiagnostics[@"manualAccessibilityRestoreStatus"] = @"NOT_CHANGED"; return;
    }
    if (ManualAXOriginal < 0) {
        UIDiagnostics[@"manualAccessibilityRestoreStatus"] = @"SKIPPED_ORIGINAL_UNKNOWN"; return;
    }
    NSDictionary *current = Process(RootPID);
    if (!current) {
        UIDiagnostics[@"manualAccessibilityRestoreStatus"] = @"OWNED_PROCESS_EXITED_NO_STATE"; return;
    }
    pid_t owner = 0;
    if (!Same(Owned[@(RootPID)], current) || AXUIElementGetPid(appAX, &owner) != kAXErrorSuccess || owner != RootPID) {
        UIDiagnostics[@"manualAccessibilityRestoreStatus"] = @"OWNER_IDENTITY_CHANGED"; return;
    }
    AXUIElementSetMessagingTimeout(appAX, 0.2f);
    UIDiagnostics[@"manualAccessibilityRestoreRequested"] = @YES;
    AXError result = AXUIElementSetAttributeValue(appAX, CFSTR("AXManualAccessibility"), ManualAXOriginal ? kCFBooleanTrue : kCFBooleanFalse);
    UIDiagnostics[@"manualAccessibilityRestoreStatus"] = AXStatus(result);
    int after = ReadManualAccessibility(appAX, @"manualAccessibilityRestoreReadbackStatus", @"manualAccessibilityRestoreReadbackValue", NO);
    UIDiagnostics[@"manualAccessibilityRestoreReadbackMatches"] = B(result == kAXErrorSuccess && after == ManualAXOriginal);
}
static BOOL AXOwned(AXUIElementRef element) {
    pid_t pid = 0;
    return element && CFGetTypeID(element) == AXUIElementGetTypeID() &&
           AXUIElementGetPid(element, &pid) == kAXErrorSuccess && pid > 1 &&
           Owned[@(pid)] &&
           Same(Owned[@(pid)], Process(pid));
}
static NSArray *WindowSnapshot(AXUIElementRef appAX) {
    RequireAXOwner(appAX); AXUIElementSetMessagingTimeout(appAX, 0.2f);
    CFIndex count = 0;
    AXError error = AXUIElementGetAttributeValueCount(appAX, kAXWindowsAttribute, &count);
    UIDiagnostics[@"axWindowStatus"] = AXStatus(error);
    UIDiagnostics[@"axWindowCount"] = NSNull.null;
    if (error != kAXErrorSuccess) return @[];
    if (count < 0 || count > 32) { UIDiagnostics[@"axWindowStatus"] = @"LIMIT"; return @[]; }
    UIDiagnostics[@"axWindowCount"] = @(count);
    if (!count) { UIDiagnostics[@"axWindowStatus"] = @"EMPTY"; return @[]; }
    CFArrayRef windows = NULL;
    error = AXUIElementCopyAttributeValues(appAX, kAXWindowsAttribute, 0, count, &windows);
    UIDiagnostics[@"axWindowStatus"] = AXStatus(error);
    if (error != kAXErrorSuccess || !windows) return @[];
    return CFBridgingRelease(windows);
}
static BOOL DevToolsTitle(NSString *title) {
    return [title isEqualToString:@"DevTools"] || [title hasPrefix:@"DevTools - "] ||
           [title isEqualToString:@"Developer Tools"] || [title hasPrefix:@"Developer Tools - "];
}
static void WindowServerDiagnostics(void) {
    // Window metadata only, never capture pixels or read any window-name field.
    UIDiagnostics[@"windowServerStatus"] = @"UNAVAILABLE";
    UIDiagnostics[@"ownedWindowServerCount"] = NSNull.null;
    UIDiagnostics[@"ownedOnscreenNormalWindowCount"] = NSNull.null;
    if (![Report[@"screenCaptureAccess"] boolValue]) {
        UIDiagnostics[@"windowServerStatus"] = @"NOT_OBSERVED_WITHOUT_CAPTURE_PERMISSION";
        return; // Optional diagnostic only; not a requirement for the AX path.
    }
    CFArrayRef result = CGWindowListCopyWindowInfo(kCGWindowListOptionAll, kCGNullWindowID);
    if (!result) return;
    NSArray *rows = CFBridgingRelease(result);
    if (rows.count > 4096) { UIDiagnostics[@"windowServerStatus"] = @"LIMIT"; return; }
    NSUInteger total = 0, visible = 0;
    for (NSDictionary *entry in rows) {
        Check(); NSNumber *pid = entry[(__bridge id)kCGWindowOwnerPID];
        if (![pid isKindOfClass:NSNumber.class] || !Owned[pid] || !Same(Owned[pid], Process(pid.intValue))) continue;
        total++;
        NSNumber *layer = entry[(__bridge id)kCGWindowLayer], *onscreen = entry[(__bridge id)kCGWindowIsOnscreen];
        if ([layer isKindOfClass:NSNumber.class] && layer.integerValue == 0 &&
            [onscreen isKindOfClass:NSNumber.class] && onscreen.boolValue) visible++;
    }
    UIDiagnostics[@"windowServerStatus"] = @"OBSERVED";
    UIDiagnostics[@"ownedWindowServerCount"] = @(total);
    UIDiagnostics[@"ownedOnscreenNormalWindowCount"] = @(visible);
}
static NSArray *ObserveWindows(AXUIElementRef appAX) {
    Liveness();
    UIDiagnostics[@"applicationActive"] = B(Official.active);
    UIDiagnostics[@"applicationHidden"] = B(Official.hidden);
    UIDiagnostics[@"applicationFinishedLaunching"] = B(Official.finishedLaunching);
    UIDiagnostics[@"activationPolicy"] = Official.activationPolicy == NSApplicationActivationPolicyRegular ? @"REGULAR" :
        Official.activationPolicy == NSApplicationActivationPolicyAccessory ? @"ACCESSORY" :
        Official.activationPolicy == NSApplicationActivationPolicyProhibited ? @"PROHIBITED" : @"UNKNOWN";
    NSArray *windows = WindowSnapshot(appAX);
    NSUInteger owned = 0, standard = 0, devtools = 0, missing = 0, other = 0, unowned = 0;
    id focused = AX(appAX, kAXFocusedWindowAttribute);
    BOOL focusedOwned = focused && CFGetTypeID((__bridge CFTypeRef)focused) == AXUIElementGetTypeID() &&
        AXOwned((__bridge AXUIElementRef)focused);
    AXUIElementRef main = NULL;
    for (id entry in windows) {
        if (CFGetTypeID((__bridge CFTypeRef)entry) != AXUIElementGetTypeID() || !AXOwned((__bridge AXUIElementRef)entry)) { unowned++; continue; }
        AXUIElementRef window = (__bridge AXUIElementRef)entry; owned++;
        NSString *role = AXString(window, kAXRoleAttribute, 80), *subrole = AXString(window, kAXSubroleAttribute, 80);
        BOOL normal = [role isEqualToString:@"AXWindow"] && [subrole isEqualToString:@"AXStandardWindow"];
        if (normal) standard++;
        NSString *title = AXString(window, kAXTitleAttribute, 512);
        if (!title) missing++; else if (DevToolsTitle(title)) devtools++; else other++;
        id mainFlag = normal ? AX(window, kAXMainAttribute) : nil;
        if (normal && focusedOwned && CFEqual((__bridge CFTypeRef)focused, window) && mainFlag &&
            CFGetTypeID((__bridge CFTypeRef)mainFlag) == CFBooleanGetTypeID() && [mainFlag boolValue]) main = window;
    }
    UIDiagnostics[@"ownedAXWindowCount"] = @(owned);
    UIDiagnostics[@"ownedStandardWindowCount"] = @(standard);
    UIDiagnostics[@"unverifiedWindowOwnerCount"] = @(unowned);
    UIDiagnostics[@"devToolsTitleClassCount"] = @(devtools);
    UIDiagnostics[@"missingTitleCount"] = @(missing);
    UIDiagnostics[@"otherTitleCount"] = @(other);
    UIDiagnostics[@"focusedWindowOwned"] = B(focusedOwned);
    UIDiagnostics[@"uniqueMainWindowFocused"] = B(standard == 1 && main != NULL);
    if (!InitialMainWindow && standard == 1 && main && Official.active && Official.finishedLaunching)
        InitialMainWindow = (AXUIElementRef)CFRetain(main);
    return windows;
}
static NSArray *NewOwnedWindowCandidates(AXUIElementRef appAX) {
    NSMutableArray *found = [NSMutableArray array];
    for (id value in ObserveWindows(appAX)) {
        if (CFGetTypeID((__bridge CFTypeRef)value) != AXUIElementGetTypeID()) continue;
        AXUIElementRef window = (__bridge AXUIElementRef)value;
        if (!AXOwned(window) || (InitialMainWindow && CFEqual(window, InitialMainWindow))) continue;
        [found addObject:value];
    }
    UIDiagnostics[@"newOwnedWindowCount"] = @(found.count);
    UIDiagnostics[@"newDevToolsCandidateCount"] = @0; // A new window/title is not DevTools evidence.
    UIDiagnostics[@"newOwnedWindowObserved"] = B(found.count > 0);
    return found;
}
static AXUIElementRef DiscoverDevToolsMenu(AXUIElementRef appAX) {
    id bar = AX(appAX, kAXMenuBarAttribute);
    UIDiagnostics[@"menuBarObserved"] = B(bar && CFGetTypeID((__bridge CFTypeRef)bar) == AXUIElementGetTypeID());
    if (![UIDiagnostics[@"menuBarObserved"] boolValue]) return NULL;
    NSUInteger count = 0; AXUIElementRef selected = NULL;
    for (id top in AXChildren((__bridge AXUIElementRef)bar, kAXChildrenAttribute)) {
        AXUIElementRef menu = (__bridge AXUIElementRef)top;
        NSString *title = AXString(menu, kAXTitleAttribute, 128);
        BOOL developer = [title isEqualToString:@"Developer"], view = [title isEqualToString:@"View"];
        if (developer) UIDiagnostics[@"developerTopMenuObserved"] = @YES;
        if (view) UIDiagnostics[@"viewTopMenuObserved"] = @YES;
        if (!developer && !view) continue;
        for (id node in Walk(menu)) {
            AXUIElementRef item = (__bridge AXUIElementRef)node;
            NSString *role = AXString(item, kAXRoleAttribute, 80);
            NSString *label = AXString(item, kAXTitleAttribute, 128);
            if (![role isEqualToString:@"AXMenuItem"] || ![@[@"Toggle Developer Tools", @"Developer Tools", @"Open Developer Tools"] containsObject:label ?: @""]) continue;
            UIDiagnostics[@"devToolsMenuItemObserved"] = @YES;
            id enabled = AX(item, kAXEnabledAttribute);
            if (enabled && CFGetTypeID((__bridge CFTypeRef)enabled) == CFBooleanGetTypeID() && [enabled boolValue]) {
                count++; selected = item;
            }
        }
    }
    UIDiagnostics[@"enabledDevToolsMenuItemCount"] = @(count);
    return count == 1 && selected ? (AXUIElementRef)CFRetain(selected) : NULL;
}
static void CheckInputFocus(void) {
    if (!InputWindow || !InputApp) return;
    if (!Official.active) Fail(@"DEVTOOLS_INPUT_APPLICATION_NOT_ACTIVE");
    id window = AX(InputApp, kAXFocusedWindowAttribute);
    if (!window || !CFEqual((__bridge CFTypeRef)window, InputWindow)) Fail(@"DEVTOOLS_INPUT_WINDOW_FOCUS_CHANGED");
    if (InputPrompt) {
        id prompt = AX(InputApp, kAXFocusedUIElementAttribute);
        if (!prompt || !CFEqual((__bridge CFTypeRef)prompt, InputPrompt)) Fail(@"DEVTOOLS_INPUT_PROMPT_FOCUS_CHANGED");
    }
}
static void Key(CGKeyCode key, CGEventFlags flags) {
    Liveness(); CheckInputFocus();
    CGEventRef down = CGEventCreateKeyboardEvent(NULL, key, true);
    CGEventRef up = CGEventCreateKeyboardEvent(NULL, key, false);
    if (!down || !up) { if (down) CFRelease(down); if (up) CFRelease(up); Fail(@"PUBLIC_KEY_EVENT_UNAVAILABLE"); }
    CGEventSetFlags(down, flags); CGEventSetFlags(up, flags);
    CGEventPostToPid(RootPID, down); CGEventPostToPid(RootPID, up);
    CFRelease(down); CFRelease(up); Report[@"keyboardEventsSent"] = @YES;
    Pause(0.12);
}
static void Text(NSString *text) {
    if (text.length > 2048) Fail(@"FIXED_CONSOLE_EXPRESSION_LIMIT");
    for (NSUInteger start = 0; start < text.length; start += 16) {
        Liveness(); CheckInputFocus(); NSUInteger count = MIN((NSUInteger)16, text.length - start);
        UniChar characters[16]; [text getCharacters:characters range:NSMakeRange(start, count)];
        CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0, true);
        CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0, false);
        if (!down || !up) { if (down) CFRelease(down); if (up) CFRelease(up); Fail(@"PUBLIC_UNICODE_EVENT_UNAVAILABLE"); }
        CGEventKeyboardSetUnicodeString(down, count, characters);
        CGEventKeyboardSetUnicodeString(up, count, characters);
        CGEventPostToPid(RootPID, down); CGEventPostToPid(RootPID, up);
        CFRelease(down); CFRelease(up); Report[@"keyboardEventsSent"] = @YES;
        Pause(0.01);
    }
}
static BOOL ConsolePromptDOMIdentifier(NSString *domIdentifier, NSString *nativeIdentifier) {
    (void)nativeIdentifier;
    return [domIdentifier isEqualToString:@"console-prompt"];
}
static BOOL ConsoleInputRole(NSString *role) {
    return [role isEqualToString:@"AXTextArea"] || [role isEqualToString:@"AXTextField"];
}
static BOOL PromptCandidatePolicy(NSUInteger anchors, NSUInteger inputRoles, NSUInteger enabledInputs, BOOL complete, BOOL ancestry) {
    return anchors == 1 && inputRoles == 1 && enabledInputs == 1 && complete && ancestry;
}
static NSArray *PromptScopeChildren(AXUIElementRef element, BOOL *complete) {
    RequireAXOwner(element); AXUIElementSetMessagingTimeout(element, 0.2f);
    CFIndex count = 0;
    AXError error = AXUIElementGetAttributeValueCount(element, kAXChildrenAttribute, &count);
    // An unsupported/unset children relation describes an AX leaf. Permission,
    // stale-object and transport failures are not silently counted as empty.
    if (error == kAXErrorAttributeUnsupported || error == kAXErrorNoValue) return @[];
    if (error != kAXErrorSuccess || count < 0 || count > 512) { *complete = NO; return @[]; }
    NSMutableArray *children = [NSMutableArray array];
    for (CFIndex start = 0; start < count; start += 64) {
        Check(); CFArrayRef page = NULL;
        if (AXUIElementCopyAttributeValues(element, kAXChildrenAttribute, start, MIN((CFIndex)64, count - start), &page) != kAXErrorSuccess || !page) {
            *complete = NO; return @[];
        }
        for (id child in (__bridge NSArray *)page) {
            if (CFGetTypeID((__bridge CFTypeRef)child) != AXUIElementGetTypeID()) *complete = NO;
            else [children addObject:child];
        }
        CFRelease(page);
    }
    if (children.count != (NSUInteger)count) *complete = NO;
    return children;
}
static BOOL HasPromptAncestor(AXUIElementRef element, AXUIElementRef expected, AXUIElementRef window) {
    id cursor = (__bridge id)element;
    for (NSUInteger depth = 0; depth < 32 && cursor; depth++) {
        if (CFGetTypeID((__bridge CFTypeRef)cursor) != AXUIElementGetTypeID()) return NO;
        AXUIElementRef current = (__bridge AXUIElementRef)cursor;
        RequireAXOwner(current);
        if (CFEqual(current, expected)) return YES;
        if (CFEqual(current, window)) return NO;
        cursor = AX(current, kAXParentAttribute);
    }
    return NO;
}
static AXUIElementRef ConsolePrompt(AXUIElementRef window, AXUIElementRef *anchorOut) {
    *anchorOut = NULL;
    UIDiagnostics[@"consolePromptCount"] = @0;
    UIDiagnostics[@"consolePromptAnchorSource"] = @"NOT_OBSERVED";
    UIDiagnostics[@"consolePromptDOMScopeComplete"] = @NO;
    UIDiagnostics[@"consolePromptAncestryVerified"] = @NO;
    UIDiagnostics[@"consolePromptSelectionStatus"] = @"SEARCH_INCOMPLETE";
    for (NSString *key in @[@"consolePromptScopeNodeCount", @"consolePromptDOMAnchorCount", @"consolePromptInputRoleCount", @"consolePromptEnabledInputCount"])
        UIDiagnostics[key] = @0;
    [UIDiagnostics removeObjectForKey:@"consolePromptValueSettableStatus"];
    [UIDiagnostics removeObjectForKey:@"consolePromptValueSettable"];
    NSUInteger visited = 0;
    BOOL complete = YES;
    NSMutableArray *anchors = [NSMutableArray array];
    NSMutableArray *queue = [NSMutableArray arrayWithObject:@{@"element": (__bridge id)window, @"depth": @0}];
    for (NSUInteger index = 0; index < queue.count; index++) {
        Check(); if (++visited > 512) { complete = NO; break; }
        UIDiagnostics[@"consolePromptScopeNodeCount"] = @(visited);
        AXUIElementRef element = (__bridge AXUIElementRef)queue[index][@"element"];
        NSString *identifier = AXString(element, CFSTR("AXDOMIdentifier"), 128);
        if (ConsolePromptDOMIdentifier(identifier, nil)) {
            [anchors addObject:(__bridge id)element];
            continue; // Search its subtree separately at relative depth zero.
        }
        NSArray *children = PromptScopeChildren(element, &complete);
        NSUInteger depth = [queue[index][@"depth"] unsignedIntegerValue];
        if (!AXMayDescend(depth)) { if (children.count) complete = NO; continue; }
        for (id child in children) {
            [queue addObject:@{@"element": child, @"depth": @(depth + 1)}];
            if (queue.count > 512) { complete = NO; break; }
        }
        if (queue.count > 512) break;
    }
    UIDiagnostics[@"consolePromptDOMAnchorCount"] = @(anchors.count);
    if (!complete || anchors.count != 1) {
        UIDiagnostics[@"consolePromptSelectionStatus"] = !complete ? @"SEARCH_INCOMPLETE" : anchors.count ? @"ANCHOR_NOT_UNIQUE" : @"ANCHOR_NOT_OBSERVED";
        return NULL;
    }
    AXUIElementRef anchor = (__bridge AXUIElementRef)anchors[0];
    UIDiagnostics[@"consolePromptAnchorSource"] = @"AX_DOM_IDENTIFIER";
    NSUInteger inputRoles = 0, enabledInputs = 0, totalAnchors = 1; id selected = nil;
    NSUInteger windowVisited = visited;
    queue = [NSMutableArray arrayWithObject:@{@"element": (__bridge id)anchor, @"depth": @0}];
    for (NSUInteger index = 0; index < queue.count; index++) {
        Check(); if (++visited > 512) { complete = NO; break; }
        UIDiagnostics[@"consolePromptScopeNodeCount"] = @(visited);
        AXUIElementRef element = (__bridge AXUIElementRef)queue[index][@"element"];
        if (!CFEqual(element, anchor) && ConsolePromptDOMIdentifier(AXString(element, CFSTR("AXDOMIdentifier"), 128), nil)) totalAnchors++;
        if (ConsoleInputRole(AXString(element, kAXRoleAttribute, 80))) {
            inputRoles++;
            id enabled = AX(element, kAXEnabledAttribute);
            if (enabled && CFGetTypeID((__bridge CFTypeRef)enabled) == CFBooleanGetTypeID() && [enabled boolValue]) {
                enabledInputs++; selected = (__bridge id)element;
            }
        }
        NSArray *children = PromptScopeChildren(element, &complete);
        NSUInteger depth = [queue[index][@"depth"] unsignedIntegerValue];
        if (!AXMayDescend(depth)) { if (children.count) complete = NO; continue; }
        for (id child in children) {
            [queue addObject:@{@"element": child, @"depth": @(depth + 1)}];
            if (queue.count + windowVisited > 512) { complete = NO; break; }
        }
        if (queue.count + windowVisited > 512) break;
    }
    BOOL ancestry = selected && HasPromptAncestor((__bridge AXUIElementRef)selected, anchor, window) && HasPromptAncestor(anchor, window, window);
    UIDiagnostics[@"consolePromptInputRoleCount"] = @(inputRoles);
    UIDiagnostics[@"consolePromptDOMAnchorCount"] = @(totalAnchors);
    UIDiagnostics[@"consolePromptEnabledInputCount"] = @(enabledInputs);
    UIDiagnostics[@"consolePromptDOMScopeComplete"] = B(complete);
    UIDiagnostics[@"consolePromptAncestryVerified"] = B(ancestry);
    if (!PromptCandidatePolicy(totalAnchors, inputRoles, enabledInputs, complete, ancestry)) {
        UIDiagnostics[@"consolePromptSelectionStatus"] = !complete ? @"EDITOR_SCOPE_INCOMPLETE" : totalAnchors != 1 ? @"ANCHOR_NOT_UNIQUE" : inputRoles != 1 ? @"EDITOR_NOT_UNIQUE" :
            enabledInputs != 1 ? @"EDITOR_DISABLED_OR_UNKNOWN" : @"EDITOR_ANCESTRY_UNVERIFIED";
        return NULL;
    }
    AXUIElementRef editor = (__bridge AXUIElementRef)selected;
    RequireAXOwner(editor);
    Boolean valueSettable = false;
    AXError settable = AXUIElementIsAttributeSettable(editor, kAXValueAttribute, &valueSettable);
    UIDiagnostics[@"consolePromptValueSettableStatus"] = AXStatus(settable);
    UIDiagnostics[@"consolePromptValueSettable"] = B(settable == kAXErrorSuccess && valueSettable);
    UIDiagnostics[@"consolePromptSelectionStatus"] = @"FOCUSABLE_INPUT_CANDIDATE";
    UIDiagnostics[@"consolePromptCount"] = @1;
    *anchorOut = (AXUIElementRef)CFRetain(anchor);
    return (AXUIElementRef)CFRetain(editor);
}
static BOOL ConsoleMessagesDOMIdentifier(NSString *domIdentifier, NSString *nativeIdentifier) {
    (void)nativeIdentifier; // Explicitly not a fallback for DOM identity.
    return [domIdentifier isEqualToString:@"console-messages"];
}
static AXUIElementRef OutputContainer(AXUIElementRef prompt, AXUIElementRef window) {
    AXUIElementRef cursor = (AXUIElementRef)CFRetain(prompt);
    NSUInteger domReadable = 0, nativeReadable = 0;
    UIDiagnostics[@"consoleOutputIdentifierSource"] = @"NOT_OBSERVED";
    for (NSUInteger depth = 0; depth < 32; depth++) {
        if (CFEqual(cursor, window)) break; // Do not search outside this new owned window.
        NSString *identifier = AXString(cursor, CFSTR("AXDOMIdentifier"), 128);
        // Chromium's AXDOMIdentifier getter maps HTML id. Native AXIdentifier
        // is a distinct attribute: diagnose it, never use it as DOM-id proof.
        if (identifier) domReadable++;
        NSString *nativeIdentifier = AXString(cursor, kAXIdentifierAttribute, 128);
        if (nativeIdentifier) nativeReadable++;
        UIDiagnostics[@"consoleOutputDOMIdentifierReadableCount"] = @(domReadable);
        UIDiagnostics[@"consoleOutputNativeIdentifierReadableCount"] = @(nativeReadable);
        if (ConsoleMessagesDOMIdentifier(identifier, nativeIdentifier)) {
            UIDiagnostics[@"consoleOutputIdentifierSource"] = @"AX_DOM_IDENTIFIER"; return cursor;
        }
        id parent = AX(cursor, kAXParentAttribute);
        if (!parent || CFGetTypeID((__bridge CFTypeRef)parent) != AXUIElementGetTypeID()) break;
        AXUIElementRef next = (AXUIElementRef)CFRetain((__bridge CFTypeRef)parent);
        CFRelease(cursor); cursor = next;
    }
    CFRelease(cursor); return NULL;
}
static BOOL FixedControlLabel(AXUIElementRef element, NSString *expected) {
    // Only UI control metadata, never AXValue/AXStaticText/page content.
    for (id name in @[(__bridge id)kAXTitleAttribute, (__bridge id)kAXDescriptionAttribute, (__bridge id)kAXHelpAttribute]) {
        if ([AXString(element, (__bridge CFStringRef)name, 128) isEqualToString:expected]) return YES;
    }
    return NO;
}
static BOOL TabRole(NSString *role) {
    return [role isEqualToString:@"AXRadioButton"] || [role isEqualToString:@"AXTab"];
}
static AXUIElementRef NearestTabGroup(AXUIElementRef tab) {
    id cursor = AX(tab, kAXParentAttribute);
    for (NSUInteger depth = 0; depth < 32 && cursor; depth++) {
        if (CFGetTypeID((__bridge CFTypeRef)cursor) != AXUIElementGetTypeID()) return NULL;
        AXUIElementRef element = (__bridge AXUIElementRef)cursor;
        if ([AXString(element, kAXRoleAttribute, 80) isEqualToString:@"AXTabGroup"]) return (AXUIElementRef)CFRetain(element);
        cursor = AX(element, kAXParentAttribute);
    }
    return NULL;
}
static BOOL ConsoleTabSelected(AXUIElementRef tab) {
    // Read scalar selection only after identifying this specific DevTools control.
    for (id attribute in @[(__bridge id)kAXSelectedAttribute, (__bridge id)kAXValueAttribute]) {
        id value = AX(tab, (__bridge CFStringRef)attribute);
        if ([value isKindOfClass:NSNumber.class] && [value doubleValue] == 1.0) return YES;
    }
    return NO;
}
static BOOL VerifyDevToolsStructure(AXUIElementRef window) {
    // New-window identity is necessary, not sufficient. Titles never decide this gate.
    RequireAXOwner(window);
    UIDiagnostics[@"devToolsStructureMode"] = @"NOT_IDENTIFIED";
    UIDiagnostics[@"devToolsStructureVerified"] = @NO;
    UIDiagnostics[@"consoleOutputStructureCount"] = @0;
    for (NSString *key in @[@"panelsTabGroupCount", @"panelsConsoleTabCount", @"panelsCompanionTabCount", @"devToolsCustomizeButtonCount"])
        UIDiagnostics[key] = NSNull.null;
    // After the public Console action, actual prompt/output is the proof.
    // Do not require an English Panels group or toolbar mapping first.
    AXUIElementRef promptAnchor = NULL;
    AXUIElementRef prompt = ConsolePrompt(window, &promptAnchor);
    AXUIElementRef output = prompt ? OutputContainer(prompt, window) : NULL;
    BOOL direct = prompt && output;
    if (output) CFRelease(output);
    if (prompt) CFRelease(prompt);
    if (promptAnchor) CFRelease(promptAnchor);
    UIDiagnostics[@"consoleOutputStructureCount"] = @(direct ? 1 : 0);
    if (direct) {
        UIDiagnostics[@"devToolsStructureMode"] = @"DIRECT_CONSOLE_STRUCTURE";
        UIDiagnostics[@"devToolsStructureVerified"] = @YES;
        UIDiagnostics[@"newDevToolsCandidateCount"] = @1;
        return YES;
    }
    return NO;
}
static BOOL MainConsoleGroup(NSUInteger consoles, NSSet *companions) {
    return consoles == 1 && [companions containsObject:@"Elements"] &&
        ([companions containsObject:@"Sources"] || [companions containsObject:@"Network"]);
}
static AXUIElementRef UniqueMainConsoleTab(AXUIElementRef window) {
    NSMutableArray *groups = [NSMutableArray array];
    for (id value in WalkConsoleControls(window)) {
        AXUIElementRef element = (__bridge AXUIElementRef)value;
        NSString *role = AXString(element, kAXRoleAttribute, 80);
        BOOL tab = TabRole(role) || ([role isEqualToString:@"AXButton"] &&
            [AXString(element, kAXSubroleAttribute, 80) isEqualToString:@"AXTabButton"]);
        if (!tab) continue;
        BOOL console = FixedControlLabel(element, @"Console");
        NSMutableSet *labels = [NSMutableSet set];
        for (NSString *label in @[@"Elements", @"Sources", @"Network"]) if (FixedControlLabel(element, label)) [labels addObject:label];
        if (!console && !labels.count) continue;
        AXUIElementRef parent = NearestTabGroup(element);
        if (!parent) continue;
        NSMutableDictionary *group = nil;
        for (NSMutableDictionary *entry in groups) if (CFEqual((__bridge CFTypeRef)entry[@"element"], parent)) { group = entry; break; }
        if (!group) {
            group = [@{@"element": (__bridge id)parent, @"console": [NSMutableArray array], @"companions": [NSMutableSet set]} mutableCopy];
            [groups addObject:group];
        }
        CFRelease(parent);
        if (console) [group[@"console"] addObject:value];
        [group[@"companions"] unionSet:labels];
    }
    NSUInteger matched = 0; id selected = nil;
    for (NSDictionary *group in groups) if (MainConsoleGroup([group[@"console"] count], group[@"companions"])) {
        matched++; selected = group[@"console"][0];
    }
    UIDiagnostics[@"publicConsoleMatchingGroupCount"] = @(matched);
    UIDiagnostics[@"publicConsoleMatchingTabCount"] = @(matched == 1 ? 1 : 0);
    return matched == 1 && selected ? (AXUIElementRef)CFRetain((__bridge CFTypeRef)selected) : NULL;
}
static void SelectPublicConsole(AXUIElementRef appAX, AXUIElementRef window) {
    UIDiagnostics[@"publicConsoleSelectionRequested"] = @NO;
    UIDiagnostics[@"publicConsoleSelectionAction"] = @"NOT_REQUESTED";
    UIDiagnostics[@"publicConsoleSelectionStatus"] = @"NOT_STARTED";
    BOOL titleCandidate = DevToolsTitle(AXString(window, kAXTitleAttribute, 512));
    UIDiagnostics[@"publicDevToolsTitleCandidate"] = B(titleCandidate);
    if (!titleCandidate) return;
    NSArray *candidates = NewOwnedWindowCandidates(appAX);
    if (candidates.count != 1 || !CFEqual((__bridge CFTypeRef)candidates[0], window)) Fail(@"UNIQUE_DEVTOOLS_WINDOW_CHANGED");
    RequireAXOwner(window);
    InputApp = appAX; InputWindow = window; InputPrompt = NULL;
    AXUIElementPerformAction(window, kAXRaiseAction);
    AXUIElementSetAttributeValue(window, kAXMainAttribute, kCFBooleanTrue);
    Pause(0.15); CheckInputFocus();
    AXUIElementRef tab = UniqueMainConsoleTab(window);
    if (!tab) { UIDiagnostics[@"publicConsoleSelectionStatus"] = @"NO_UNIQUE_MAIN_CONSOLE_TAB"; return; }
    @try {
        id enabled = AX(tab, kAXEnabledAttribute);
        if (!enabled || CFGetTypeID((__bridge CFTypeRef)enabled) != CFBooleanGetTypeID() || ![enabled boolValue]) {
            UIDiagnostics[@"publicConsoleSelectionStatus"] = @"CONSOLE_TAB_DISABLED_OR_UNKNOWN"; return;
        }
        RequireAXOwner(tab); CheckInputFocus();
        UIDiagnostics[@"publicConsoleSelectionRequested"] = @YES;
        UIDiagnostics[@"publicConsoleSelectionAction"] = @"AX_PRESS_MAIN_CONSOLE_TAB";
        AXError action = AXUIElementPerformAction(tab, kAXPressAction);
        UIDiagnostics[@"consoleTabActionStatus"] = AXStatus(action);
        UIDiagnostics[@"publicConsoleSelectionStatus"] = action == kAXErrorSuccess ? @"AX_PRESS_ACCEPTED" : @"AX_PRESS_FAILED";
        if (action == kAXErrorSuccess) Pause(0.3);
        UIDiagnostics[@"publicConsoleSelectionSelected"] = B(ConsoleTabSelected(tab));
    } @finally { CFRelease(tab); }
}
static void KnownConsoleAXDiagnostics(AXUIElementRef window) {
    // Fixed role/attribute/label counts only. No AXValue, static text, DOM,
    // page source or raw attribute values are exported by this diagnostic.
    NSArray *nodes = Walk(window);
    NSUInteger web = 0, group = 0, tabs = 0, text = 0, label = 0, dom = 0, native = 0, messages = 0, prompt = 0;
    for (id value in nodes) {
        AXUIElementRef element = (__bridge AXUIElementRef)value;
        NSString *role = AXString(element, kAXRoleAttribute, 80);
        if ([role isEqualToString:@"AXWebArea"]) web++;
        if ([role isEqualToString:@"AXTabGroup"]) group++;
        BOOL tab = TabRole(role), entry = [role isEqualToString:@"AXTextArea"] || [role isEqualToString:@"AXTextField"];
        if (tab) { tabs++; if (FixedControlLabel(element, @"Console")) label++; }
        if (entry) text++;
        if (!tab && !entry && ![@[@"AXWebArea", @"AXTabGroup", @"AXGroup", @"AXScrollArea"] containsObject:role ?: @""]) continue;
        NSString *identifier = AXString(element, CFSTR("AXDOMIdentifier"), 128);
        if (identifier) dom++;
        if (AXString(element, kAXIdentifierAttribute, 128)) native++;
        if ([identifier isEqualToString:@"console-messages"]) messages++;
        if ([identifier isEqualToString:@"console-prompt"]) prompt++;
    }
    UIDiagnostics[@"knownAXNodeCount"] = @(nodes.count);
    UIDiagnostics[@"knownAXWebAreaCount"] = @(web);
    UIDiagnostics[@"knownAXTabGroupCount"] = @(group);
    UIDiagnostics[@"knownAXTabCount"] = @(tabs);
    UIDiagnostics[@"knownAXTextEntryCount"] = @(text);
    UIDiagnostics[@"knownConsoleLabelCount"] = @(label);
    UIDiagnostics[@"knownDOMIdentifierReadableCount"] = @(dom);
    UIDiagnostics[@"knownNativeIdentifierReadableCount"] = @(native);
    UIDiagnostics[@"knownConsoleMessagesDOMCount"] = @(messages);
    UIDiagnostics[@"knownConsolePromptDOMCount"] = @(prompt);
}
static void Focus(AXUIElementRef appAX, AXUIElementRef window, AXUIElementRef prompt) {
    Liveness();
    AXUIElementPerformAction(window, kAXRaiseAction);
    AXUIElementSetAttributeValue(window, kAXMainAttribute, kCFBooleanTrue);
    if (AXUIElementSetAttributeValue(prompt, kAXFocusedAttribute, kCFBooleanTrue) != kAXErrorSuccess)
        Fail(@"DEVTOOLS_CONSOLE_FOCUS_NOT_SET");
    id focused = AX(appAX, kAXFocusedUIElementAttribute);
    id focusedWindow = AX(appAX, kAXFocusedWindowAttribute);
    if (!focused || !focusedWindow || !CFEqual((__bridge CFTypeRef)focused, prompt) ||
        !CFEqual((__bridge CFTypeRef)focusedWindow, window)) Fail(@"DEVTOOLS_CONSOLE_FOCUS_NOT_VERIFIED");
    Report[@"consoleFocusVerified"] = @YES;
}
static NSString *Expression(NSString *marker) {
    // Split the marker in the echoed source so only a freshly executed log
    // contains the contiguous expected marker. No DOM/body/cookies read.
    NSString *one = [marker substringToIndex:marker.length / 2];
    NSString *two = [marker substringFromIndex:marker.length / 2];
    return [NSString stringWithFormat:
        @"(()=>{const m='%@'+'%@';console.log(m+' '+JSON.stringify({marker:m,origin:location.origin==='https://claude.ai'?'CLAUDE_HTTPS':'OTHER',topLevel:window===window.top,unauthenticatedRoute:/^\\/(login|signup|welcome|auth|oauth)(\\/|$)/.test(location.pathname),zone:Intl.DateTimeFormat().resolvedOptions().timeZone}));return undefined})()", one, two];
}
static NSDictionary *ParseMetadata(NSString *text, NSString *marker) {
    NSString *prefix = [marker stringByAppendingString:@" "];
    if (![text hasPrefix:prefix] || text.length > 2048) return nil;
    NSData *data = [[text substringFromIndex:prefix.length] dataUsingEncoding:NSUTF8StringEncoding];
    id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![object isKindOfClass:NSDictionary.class] || [object count] != 5) return nil;
    NSDictionary *value = object;
    if (![[NSSet setWithArray:value.allKeys] isEqualToSet:[NSSet setWithArray:@[@"marker", @"origin", @"topLevel", @"unauthenticatedRoute", @"zone"]]] ||
        ![value[@"marker"] isEqualToString:marker] ||
        ![@[@"CLAUDE_HTTPS", @"OTHER"] containsObject:value[@"origin"]] ||
        CFGetTypeID((__bridge CFTypeRef)value[@"topLevel"]) != CFBooleanGetTypeID() ||
        CFGetTypeID((__bridge CFTypeRef)value[@"unauthenticatedRoute"]) != CFBooleanGetTypeID() ||
        ![value[@"zone"] isKindOfClass:NSString.class]) return nil;
    NSString *zone = value[@"zone"];
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-/"];
    if (zone.length < 1 || zone.length > 96 || [zone rangeOfCharacterFromSet:allowed.invertedSet].location != NSNotFound) return nil;
    return value;
}
static NSString *BoundedConsoleText(AXUIElementRef element) {
    id count = AX(element, kAXNumberOfCharactersAttribute);
    if (![count isKindOfClass:NSNumber.class] || [count integerValue] < 1 || [count integerValue] > 2048) return nil;
    CFRange range = CFRangeMake(0, [count longValue]);
    AXValueRef request = AXValueCreate(kAXValueCFRangeType, &range);
    if (!request) Fail(@"AX_BOUNDED_TEXT_REQUEST_UNAVAILABLE");
    CFTypeRef value = NULL;
    Check(); AXUIElementSetMessagingTimeout(element, 0.2f);
    AXError error = AXUIElementCopyParameterizedAttributeValue(element, kAXStringForRangeParameterizedAttribute, request, &value);
    CFRelease(request);
    if (error != kAXErrorSuccess || !value) return nil;
    id text = CFBridgingRelease(value);
    return [text isKindOfClass:NSString.class] && [text length] <= 2048 ? text : nil;
}
static NSDictionary *ConsoleMetadata(AXUIElementRef output, AXUIElementRef promptAnchor, NSString *marker) {
    // Exclude the whole DOM prompt wrapper, including CodeMirror input and
    // its sibling eager-preview; only actual output-region messages remain.
    for (id entry in WalkExcluding(output, promptAnchor)) {
        AXUIElementRef element = (__bridge AXUIElementRef)entry;
        if (![AXString(element, kAXRoleAttribute, 80) isEqualToString:@"AXStaticText"]) continue;
        NSDictionary *value = ParseMetadata(BoundedConsoleText(element), marker);
        if (value) return value;
    }
    return nil;
}
static NSDictionary *ReadMetadata(AXUIElementRef appAX, AXUIElementRef window, NSString *marker) {
    NSArray *windows = NewOwnedWindowCandidates(appAX);
    if (windows.count != 1 || !CFEqual((__bridge CFTypeRef)windows[0], window))
        Fail(@"UNIQUE_DEVTOOLS_WINDOW_CHANGED");
    UIDiagnostics[@"newDevToolsCandidateCount"] = @1; // Previously verified structural window, rechecked unique.
    AXUIElementRef promptAnchor = NULL;
    AXUIElementRef prompt = ConsolePrompt(window, &promptAnchor);
    if (!prompt) Fail(@"UNIQUE_DEVTOOLS_CONSOLE_PROMPT_NOT_OBSERVED");
    Report[@"consolePromptIdentified"] = @YES;
    AXUIElementRef output = OutputContainer(prompt, window);
    UIDiagnostics[@"consoleOutputStructureCount"] = @(output ? 1 : 0);
    if (!output) { CFRelease(prompt); CFRelease(promptAnchor); Fail(@"DEVTOOLS_CONSOLE_OUTPUT_STRUCTURE_NOT_OBSERVED"); }
    Report[@"consoleOutputContainerIdentified"] = @YES;
    Report[@"devToolsOpened"] = @YES; // Structural evidence, never a title-only claim.
    @try {
        Focus(appAX, window, prompt);
        InputPrompt = prompt;
        Text(Expression(marker));
        if (ConsoleMetadata(output, promptAnchor, marker)) Fail(@"PRE_SUBMISSION_MARKER_ALREADY_PRESENT");
        Focus(appAX, window, prompt); Key(36, 0); // Return, without clipboard use.
        double end = MIN(Deadline, Now() + 10);
        while (Now() < end) {
            Liveness();
            NSDictionary *metadata = ConsoleMetadata(output, promptAnchor, marker);
            if (metadata) return metadata;
            Pause(0.2);
        }
        return nil;
    } @finally { InputPrompt = NULL; CFRelease(prompt); CFRelease(promptAnchor); CFRelease(output); }
}
static BOOL Cleanup(void) {
    if (!RootPID) return !LaunchRequested; // An unfinished request is not verified cleanup.
    @try {
        for (NSUInteger round = 0; round < 2; round++) {
            NSDictionary *rows = Snapshot(YES); Track(rows);
            NSMutableArray *order = [Owned.allKeys mutableCopy];
            [order removeObject:@(RootPID)]; [order addObject:@(RootPID)];
            for (NSNumber *pid in order) if (Same(Owned[pid], rows[pid])) kill(pid.intValue, round ? SIGKILL : SIGTERM);
            double end = Now() + (round ? 2 : 4);
            while (Now() < end) {
                BOOL remaining = NO; rows = Snapshot(YES);
                for (NSNumber *pid in Owned) if (Same(Owned[pid], rows[pid])) remaining = YES;
                if (!remaining) {
                    for (NSDictionary *entry in rows.allValues) if (InsideBundle(entry)) return NO;
                    return YES;
                }
                usleep(50000);
            }
        }
    } @catch (NSException *error) { (void)error; return NO; }
    return NO;
}
static int ProcessPolicyFixtures(void) {
    // Synthetic dictionaries only: no process inspection, GUI, account, or app launch.
    NSUInteger checks = 0; NSString *code = @"PROCESS_POLICY_FIXTURES_PASSED";
    @try {
        if (!Env(@"GITHUB_ACTIONS", @"true") || !Env(@"RUNNER_OS", @"macOS") || !Env(@"RUNNER_ENVIRONMENT", @"github-hosted"))
            Fail(@"DISPOSABLE_GITHUB_MACOS_CI_REQUIRED");
        BundlePath = @"/SYNTHETIC/Claude.app"; ExecutablePath = [BundlePath stringByAppendingString:@"/Contents/MacOS/Claude"];
        NSDictionary *(^basic)(NSUInteger, NSUInteger) = ^NSDictionary *(NSUInteger parent, NSUInteger seconds) {
            return @{@"parent": @(parent), @"seconds": @(seconds), @"micros": @0};
        };
        NSDictionary *root = @{ @"parent": @1, @"seconds": @10, @"micros": @0, @"path": ExecutablePath };
        NSDictionary *known = @{@100: root};
        NSSet *selected = CandidatePIDs(@{@100: basic(1, 10), @101: basic(100, 11), @102: basic(101, 12)}, known);
        if (![selected isEqualToSet:[NSSet setWithArray:@[@100, @101, @102]]]) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        NSMutableDictionary *many = [@{@100: basic(1, 10)} mutableCopy];
        for (NSUInteger i = 1000; i < 11000; i++) many[@(i)] = basic(1, 1);
        if (CandidatePIDs(many, known).count != 1) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (CandidatePIDs(@{@100: basic(1, 20), @101: basic(100, 21)}, known).count != 1)
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (CandidatePIDs(@{@100: basic(1, 10), @101: basic(100, 9)}, known).count != 1)
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (CandidatePIDs(@{@100: basic(1, 10), @101: basic(999, 11)}, known).count != 1)
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (CandidatePIDs(@{@100: basic(1, 10), @101: basic(1, 11)}, @{@100: root, @101: basic(100, 11)}).count != 2)
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (CandidatePIDs(@{@100: basic(101, 10), @101: basic(100, 10)}, known).count != 2)
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        if (RawBundleCandidate(@"/SYNTHETIC/Claude.app-other/Contents/MacOS/Claude") ||
            !RawBundleCandidate(@"/SYNTHETIC/Claude.app/Contents/Frameworks/Helper"))
            Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        Owned = [known mutableCopy];
        NSDictionary *outside = @{@"parent": @100, @"seconds": @11, @"micros": @0, @"path": @"/SYNTHETIC/unrelated"};
        Track(@{@100: root, @101: outside});
        if (Owned.count != 1) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        NSDictionary *inside = @{@"parent": @100, @"seconds": @11, @"micros": @0,
                                  @"path": @"/SYNTHETIC/Claude.app/Contents/Frameworks/Helper"};
        Track(@{@100: root, @101: inside});
        if (Owned.count != 2) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        BOOL rejected = NO;
        @try { Track(@{@100: @{@"parent": @1, @"seconds": @20, @"micros": @0, @"path": ExecutablePath}}); }
        @catch (NSException *error) { rejected = [error.reason isEqualToString:@"OWNED_PROCESS_IDENTITY_CHANGED"]; }
        if (!rejected) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
        NSMutableDictionary *tooMany = [@{@100: basic(1, 10)} mutableCopy];
        for (NSUInteger i = 1000; i < 5097; i++) tooMany[@(i)] = basic(100, 11);
        rejected = NO;
        @try { CandidatePIDs(tooMany, known); }
        @catch (NSException *error) { rejected = [error.reason isEqualToString:@"PROCESS_CANDIDATE_LIMIT"]; }
        if (!rejected) Fail(@"PROCESS_POLICY_SYNTHETIC_FIXTURE_FAILED"); checks++;
    } @catch (NSException *error) {
        code = [error.name isEqualToString:@"ProbeFailure"] ? error.reason : @"PROCESS_POLICY_FIXTURE_UNAVAILABLE";
    }
    BOOL passed = checks == 12 && [code isEqualToString:@"PROCESS_POLICY_FIXTURES_PASSED"];
    NSDictionary *value = @{@"schema": @"hongai.gui-process-policy-fixtures.v1", @"source": @"SYNTHETIC_FIXED_FIXTURE",
                            @"status": passed ? @"PASS" : @"FAIL", @"checks": @(checks), @"code": code};
    NSData *output = [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
    if (output) fwrite(output.bytes, 1, output.length, stdout);
    fputc('\n', stdout); return passed ? 0 : 2;
}
static int ConsolePolicyFixtures(void) {
    NSUInteger checks = 0;
    if (!Env(@"GITHUB_ACTIONS", @"true") || !Env(@"RUNNER_OS", @"macOS") || !Env(@"RUNNER_ENVIRONMENT", @"github-hosted")) return 2;
    if (DevToolsTitle(@"Developer Tools - https://example.invalid/login")) checks++;
    if (DevToolsTitle(@"DevTools - https://example.invalid/login") && DevToolsTitle(@"Developer Tools")) checks++;
    if (!DevToolsTitle(@"An ordinary page") && !DevToolsTitle(@"Page - Developer Tools") && !DevToolsTitle(@"Developer Tools Login")) checks++;
    if (!ConsoleMessagesDOMIdentifier(nil, @"console-messages")) checks++;
    if (ConsoleMessagesDOMIdentifier(@"console-messages", @"unrelated-native-id")) checks++;
    if (!ConsoleMessagesDOMIdentifier(@"console-prompt", @"console-messages") && !ConsoleMessagesDOMIdentifier(@"", @"console-messages")) checks++;
    if (AXMayDescend(12) && AXMayDescend(31)) checks++;
    if (!AXMayDescend(32) && !AXMayDescend(NSUIntegerMax)) checks++;
    if (PruneConsoleControlSubtree(@"AXOutline", nil) && PruneConsoleControlSubtree(@"AXStaticText", nil)) checks++;
    if (PruneConsoleControlSubtree(@"AXTabPanel", nil) && PruneConsoleControlSubtree(@"AXGroup", @"AXTabPanel")) checks++;
    if (!PruneConsoleControlSubtree(@"AXTabGroup", @"AXTabPanel") && !PruneConsoleControlSubtree(@"AXRadioButton", nil) &&
        !PruneConsoleControlSubtree(@"AXTab", nil) && !PruneConsoleControlSubtree(@"AXGroup", nil)) checks++;
    NSSet *companions = [NSSet setWithArray:@[@"Elements", @"Sources"]];
    if (MainConsoleGroup(1, companions) && !MainConsoleGroup(0, companions) && !MainConsoleGroup(2, companions) &&
        !MainConsoleGroup(1, [NSSet setWithObject:@"Elements"]) && !MainConsoleGroup(1, [NSSet setWithObject:@"Network"])) checks++;
    if (ConsolePromptDOMIdentifier(@"console-prompt", @"unrelated-native-id")) checks++;
    if (!ConsolePromptDOMIdentifier(nil, @"console-prompt") && !ConsolePromptDOMIdentifier(@"console-messages", @"console-prompt")) checks++;
    if (ConsoleInputRole(@"AXTextArea") && ConsoleInputRole(@"AXTextField") && !ConsoleInputRole(@"AXStaticText") && !ConsoleInputRole(@"AXGroup")) checks++;
    if (PromptCandidatePolicy(1, 1, 1, YES, YES) && !PromptCandidatePolicy(0, 1, 1, YES, YES) && !PromptCandidatePolicy(2, 1, 1, YES, YES)) checks++;
    if (!PromptCandidatePolicy(1, 0, 0, YES, YES) && !PromptCandidatePolicy(1, 2, 1, YES, YES) && !PromptCandidatePolicy(1, 1, 0, YES, YES)) checks++;
    if (!PromptCandidatePolicy(1, 1, 1, NO, YES) && !PromptCandidatePolicy(1, 1, 1, YES, NO)) checks++;
    NSDictionary *value = @{@"schema": @"hongai.console-policy-fixtures.v1", @"source": @"SYNTHETIC_FIXED_FIXTURE",
        @"checks": @(checks), @"status": checks == 18 ? @"PASS" : @"FAIL", @"realConsoleOpened": @NO};
    NSData *output = [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
    if (output) fwrite(output.bytes, 1, output.length, stdout);
    fputc('\n', stdout); return checks == 18 ? 0 : 2;
}
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 2 && strcmp(argv[1], "--snapshot-policy-fixtures") == 0) return ProcessPolicyFixtures();
        if (argc == 2 && strcmp(argv[1], "--console-policy-fixtures") == 0) return ConsolePolicyFixtures();
        if (argc == 2 && strcmp(argv[1], "--thumbnail-policy-fixtures") == 0) {
            if (!Env(@"GITHUB_ACTIONS", @"true") || !Env(@"RUNNER_OS", @"macOS") || !Env(@"RUNNER_ENVIRONMENT", @"github-hosted")) return 2;
            NSDictionary *value = HONGAIThumbnailPolicyFixtures();
            NSData *output = [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
            if (output) fwrite(output.bytes, 1, output.length, stdout);
            fputc('\n', stdout); return [value[@"status"] isEqualToString:@"PASS"] ? 0 : 2;
        }
        Report = [@{@"schema": @"hongai.official-devtools-gui-probe.v1", @"source": @"PUBLIC_BUILTIN_DEVTOOLS_GUI",
                    @"status": @"NOT_ACCEPTED", @"phase": @"PREFLIGHT", @"code": @"NOT_STARTED",
                    @"permissionsScope": @"CURRENT_GUI_BROKER_ONLY", @"permissionsCheckedHere": @NO,
                    @"settingsWritten": @NO, @"devToolsOpened": @NO, @"targetIdentified": @NO,
                    @"metadataReadbackAccepted": @NO, @"overrideRequested": @NO, @"readbackChanged": @NO,
                    @"consolePromptIdentified": @NO, @"consoleOutputContainerIdentified": @NO, @"consoleFocusVerified": @NO,
                    @"restored": @NO, @"cleanupVerified": @NO, @"rootTerminationObserved": @NO,
                    @"keyboardEventsSent": @NO, @"promptRequested": @NO, @"tccModified": @NO,
                    @"clipboardReadOrWritten": @NO, @"pageBodyOrNetworkRead": @NO,
                    @"pageBodyOrNetworkReadScope": @"NO_PROGRAMMATIC_BODY_OR_NETWORK_PAYLOAD_EXTRACTION",
                    @"nativeHardwareReadsCovered": @NO, @"helperAndMcpReadsCovered": @NO,
                    @"accountBusinessTested": @NO, @"fullEnvironmentAccepted": @NO,
                    @"firstLaunchReadsCovered": @NO, @"officialCodeModified": @NO} mutableCopy];
        Owned = [NSMutableDictionary dictionary]; Deadline = Now() + 140;
        UIDiagnostics = [NSMutableDictionary dictionary]; Report[@"uiDiagnostics"] = UIDiagnostics;
        UIDiagnostics[@"axTraversalMaximumDepth"] = @32;
        UIDiagnostics[@"axTraversalMaximumNodes"] = @512;
        NSString *errorCode = nil;
        @try {
            if ((argc != 6 && argc != 7) || !Env(@"GITHUB_ACTIONS", @"true") || !Env(@"RUNNER_OS", @"macOS") ||
                !Env(@"RUNNER_ENVIRONMENT", @"github-hosted")) Fail(@"DISPOSABLE_GITHUB_MACOS_CI_REQUIRED");
            if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion != 15)
                Fail(@"FIRST_GUI_TRIAL_MACOS15_REQUIRED");
            BundlePath = Canonical([NSString stringWithUTF8String:argv[1]]);
            ExecutablePath = Canonical([NSString stringWithUTF8String:argv[2]]);
            if (argc == 7) ThumbnailDirectory = [NSString stringWithUTF8String:argv[6]];
            NSString *runID = [NSString stringWithUTF8String:argv[3]];
            NSString *nonceOne = [NSString stringWithUTF8String:argv[4]];
            NSString *nonceTwo = [NSString stringWithUTF8String:argv[5]];
            NSCharacterSet *nonHex = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet];
            for (NSString *value in @[runID ?: @"", nonceOne ?: @"", nonceTwo ?: @""]) {
                if (value.length != 32 || [value rangeOfCharacterFromSet:nonHex].location != NSNotFound) Fail(@"UNIQUE_MARKERS_REQUIRED");
            }
            if ([nonceOne isEqualToString:nonceTwo] || [runID isEqualToString:nonceOne] || [runID isEqualToString:nonceTwo]) Fail(@"UNIQUE_MARKERS_REQUIRED");
            Report[@"runID"] = runID;
            BOOL ax = AXIsProcessTrusted(), events = CGPreflightPostEventAccess();
            Report[@"accessibilityTrusted"] = B(ax); Report[@"postEventAccess"] = B(events);
            Report[@"screenCaptureAccess"] = B(CGPreflightScreenCaptureAccess());
            Report[@"permissionsCheckedHere"] = @YES;
            if (!ax || !events) Fail(@"OWN_GUI_PERMISSIONS_NOT_AVAILABLE");
            for (NSDictionary *entry in Snapshot(YES).allValues) if (InsideBundle(entry)) Fail(@"EXISTING_OFFICIAL_PROCESS_REFUSES_GUI_TEST");
            NSBundle *bundle = [NSBundle bundleWithPath:BundlePath];
            if (![bundle.bundleIdentifier isEqualToString:@"com.anthropic.claudefordesktop"] ||
                ![Canonical(bundle.executablePath) isEqualToString:ExecutablePath]) Fail(@"OFFICIAL_APPLICATION_IDENTITY_MISMATCH");
            [NSApplication sharedApplication]; [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
            Stage(@"NORMAL_NS_WORKSPACE_LAUNCH");
            NSWorkspaceOpenConfiguration *configuration = [NSWorkspaceOpenConfiguration configuration];
            configuration.arguments = @[]; configuration.createsNewApplicationInstance = YES;
            configuration.activates = YES;
            configuration.allowsRunningApplicationSubstitution = NO; configuration.addsToRecentItems = NO;
            configuration.promptsUserIfNeeded = NO;
            __block BOOL completed = NO; __block BOOL launchFailed = NO;
            NSDate *requested = [NSDate date];
            LaunchRequested = YES;
            [[NSWorkspace sharedWorkspace] openApplicationAtURL:[NSURL fileURLWithPath:BundlePath]
                configuration:configuration completionHandler:^(NSRunningApplication *application, NSError *error) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Official = application; launchFailed = (error != nil || application == nil); completed = YES;
                    });
                }];
            double launchEnd = MIN(Deadline, Now() + 20);
            while (!completed && Now() < launchEnd) Pause(0.05);
            if (!completed || launchFailed || !Official || [Official isTerminated]) Fail(@"NORMAL_NS_WORKSPACE_LAUNCH_FAILED");
            if (![Canonical(Official.bundleURL.path) isEqualToString:BundlePath] ||
                ![Canonical(Official.executableURL.path) isEqualToString:ExecutablePath] || !Official.launchDate ||
                [Official.launchDate timeIntervalSinceDate:requested] < -1.5) Fail(@"RETURNED_APPLICATION_IDENTITY_NOT_VERIFIED");
            RootPID = Official.processIdentifier;
            NSDictionary *entry = Process(RootPID);
            if (RootPID <= 1 || ![entry[@"path"] isEqualToString:ExecutablePath]) Fail(@"RETURNED_PID_IDENTITY_NOT_VERIFIED");
            double started = [entry[@"seconds"] doubleValue] + [entry[@"micros"] doubleValue] / 1e6;
            if (started < requested.timeIntervalSince1970 - 1.5 || started > NSDate.date.timeIntervalSince1970 + 1)
                Fail(@"RETURNED_PID_START_TIME_NOT_VERIFIED");
            Owned[@(RootPID)] = entry;
            UIDiagnostics[@"activationRequestAccepted"] = B([Official activateWithOptions:NSApplicationActivateIgnoringOtherApps | NSApplicationActivateAllWindows]);
            AXUIElementRef appAX = AXUIElementCreateApplication(RootPID);
            AXUIElementRef menuAction = NULL;
            @try {
                Stage(@"WAITING_FOR_OWNED_MAIN_WINDOW");
                double uiEnd = MIN(Deadline, Now() + 8);
                while (Now() < uiEnd) {
                    ObserveWindows(appAX);
                    if (InitialMainWindow && [UIDiagnostics[@"uniqueMainWindowFocused"] boolValue] &&
                        Official.active && Official.finishedLaunching) break;
                    Pause(0.2);
                }
                WindowServerDiagnostics();
                if (!Official.active || !Official.finishedLaunching) Fail(@"OFFICIAL_UI_ACTIVATION_NOT_VERIFIED");
                if (!InitialMainWindow || ![UIDiagnostics[@"uniqueMainWindowFocused"] boolValue]) {
                    if ([UIDiagnostics[@"windowServerStatus"] isEqualToString:@"OBSERVED"] &&
                        [UIDiagnostics[@"ownedOnscreenNormalWindowCount"] integerValue] > 0)
                        Fail(@"OWNED_UI_VISIBLE_BUT_AX_MAIN_NOT_VERIFIED");
                    Fail(@"OWNED_MAIN_WINDOW_NOT_OBSERVED");
                }
                UIDiagnostics[@"initialMainWindowVerified"] = @YES;
                UIDiagnostics[@"initialActivationVerified"] = @YES;
                Stage(@"ENABLING_DOCUMENTED_RENDERER_ACCESSIBILITY");
                EnableManualAccessibility(appAX);
                InputApp = appAX; InputWindow = InitialMainWindow; InputPrompt = NULL;
                CheckInputFocus();
                Stage(@"DISCOVERING_PUBLIC_DEVTOOLS_MENU");
                menuAction = DiscoverDevToolsMenu(appAX);
                NSArray *candidates = @[];
                for (NSUInteger attempt = 0; attempt < 2 && !candidates.count; attempt++) {
                    Stage(attempt ? @"OPENING_DOCUMENTED_LEGACY_DEVTOOLS_SHORTCUT" : @"OPENING_DOCUMENTED_DEVTOOLS_SHORTCUT");
                    CGEventFlags flags = kCGEventFlagMaskCommand | kCGEventFlagMaskAlternate;
                    if (attempt) flags |= kCGEventFlagMaskShift;
                    Report[@"shortcutCandidate"] = attempt ? @"MCP_LEGACY_CMD_OPTION_SHIFT_I" : @"MCP_CURRENT_CMD_OPTION_I";
                    Key(34, flags);
                    double openEnd = MIN(Deadline, Now() + 5);
                    while (Now() < openEnd) {
                        candidates = NewOwnedWindowCandidates(appAX);
                        if (candidates.count) break;
                        Pause(0.2);
                    }
                    WindowServerDiagnostics();
                    if (!candidates.count && [UIDiagnostics[@"newOwnedWindowObserved"] boolValue])
                        Fail(@"OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_ATTRIBUTION");
                }
                if (!candidates.count && menuAction) {
                    Stage(@"OPENING_UNIQUE_PUBLIC_DEVTOOLS_MENU_ITEM");
                    CheckInputFocus(); RequireAXOwner(menuAction);
                    AXError result = AXUIElementPerformAction(menuAction, kAXPressAction);
                    UIDiagnostics[@"devToolsMenuActionStatus"] = AXStatus(result);
                    UIDiagnostics[@"devToolsMenuActionInvoked"] = B(result == kAXErrorSuccess);
                    double menuEnd = MIN(Deadline, Now() + 5);
                    while (result == kAXErrorSuccess && Now() < menuEnd) {
                        candidates = NewOwnedWindowCandidates(appAX);
                        if (candidates.count) break;
                        Pause(0.2);
                    }
                    WindowServerDiagnostics();
                }
                if (!candidates.count) Fail(@"BUILTIN_DEVTOOLS_WINDOWS_NOT_IDENTIFIED");
                if (candidates.count != 1) Fail(@"MULTIPLE_NEW_OWNED_WINDOWS_AMBIGUOUS");
                Stage(@"READING_FRESH_CONTENT_RENDERER_METADATA");
                NSMutableArray *matched = [NSMutableArray array];
                for (id value in candidates) {
                    Stage(@"READING_DEVTOOLS_WINDOW_METADATA");
                    AXUIElementRef window = (__bridge AXUIElementRef)value;
                    Stage(@"SELECTING_PUBLIC_CONSOLE_PANEL");
                    SelectPublicConsole(appAX, window);
                    Stage(@"VERIFYING_UNIQUE_NEW_WINDOW_DEVTOOLS_STRUCTURE");
                    double structureEnd = MIN(Deadline, Now() + 6);
                    BOOL structure = NO;
                    while (Now() < structureEnd) {
                        Liveness();
                        NSArray *current = NewOwnedWindowCandidates(appAX);
                        if (current.count != 1 || !CFEqual((__bridge CFTypeRef)current[0], window))
                            Fail(@"UNIQUE_DEVTOOLS_WINDOW_CHANGED");
                        structure = VerifyDevToolsStructure(window);
                        if (structure) break;
                        Pause(0.2);
                    }
                    if (!structure) {
                        Stage(@"DIAGNOSING_KNOWN_CONSOLE_AX_STRUCTURE");
                        KnownConsoleAXDiagnostics(window);
                        if (ThumbnailDirectory) {
                            Report[@"windowThumbnailDiagnostic"] = HONGAICaptureOwnedWindowThumbnail(appAX, InitialMainWindow, window,
                                ThumbnailDirectory, MIN(8.0, MAX(0.0, Deadline - Now())), ^BOOL(pid_t pid) {
                                    return pid > 1 && Owned[@(pid)] && Same(Owned[@(pid)], Process(pid));
                                }, ^BOOL(void) {
                                    struct pollfd input = {STDIN_FILENO, POLLIN | POLLHUP, 0};
                                    return Now() < Deadline && Same(Owned[@(RootPID)], Process(RootPID)) &&
                                           !(poll(&input, 1, 0) > 0 && (input.revents & (POLLIN | POLLHUP)));
                                });
                        }
                        Fail(@"OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_STRUCTURE"); // Diagnostic never changes Stage1 acceptance.
                    }
                    InputApp = appAX; InputWindow = window; InputPrompt = NULL;
                    AXUIElementPerformAction(window, kAXRaiseAction);
                    AXUIElementSetAttributeValue(window, kAXMainAttribute, kCFBooleanTrue);
                    Pause(0.15);
                    Stage(@"READING_DEVTOOLS_WINDOW_METADATA");
                    NSString *first = [NSString stringWithFormat:@"HONGAI_%@_%@", runID, nonceOne];
                    NSDictionary *before = ReadMetadata(appAX, window, first);
                    if (![before[@"origin"] isEqualToString:@"CLAUDE_HTTPS"] || ![before[@"topLevel"] boolValue] ||
                        ![before[@"unauthenticatedRoute"] boolValue]) continue;
                    [matched addObject:@{@"window": value, @"before": before}];
                }
                if (matched.count != 1) Fail(matched.count ? @"MULTIPLE_CONTENT_TARGETS_AMBIGUOUS" : @"FRESH_UNAUTHENTICATED_CONTENT_TARGET_NOT_IDENTIFIED");
                NSDictionary *before = matched[0][@"before"];
                AXUIElementRef window = (__bridge AXUIElementRef)matched[0][@"window"];
                InputWindow = window;
                Stage(@"CONFIRMING_SAME_DEVTOOLS_WINDOW_METADATA");
                NSString *second = [NSString stringWithFormat:@"HONGAI_%@_%@", runID, nonceTwo];
                NSDictionary *after = ReadMetadata(appAX, window, second);
                if (![after[@"origin"] isEqualToString:@"CLAUDE_HTTPS"] || ![after[@"topLevel"] boolValue] ||
                    ![after[@"unauthenticatedRoute"] boolValue] || ![after[@"zone"] isEqualToString:before[@"zone"]])
                    Fail(@"SAME_WINDOW_CONFIRMATION_READBACK_NOT_VERIFIED");
                Report[@"targetIdentified"] = @YES; Report[@"metadataReadbackAccepted"] = @YES;
                Report[@"originCategory"] = @"CLAUDE_HTTPS"; Report[@"initialTimeZone"] = before[@"zone"];
                Report[@"confirmationTimeZone"] = after[@"zone"]; Report[@"freshMarkersVerified"] = @YES;
                Report[@"sameDevToolsWindowObserved"] = @YES;
            } @finally {
                InputApp = NULL; InputWindow = NULL; InputPrompt = NULL;
                RestoreManualAccessibility(appAX);
                if (menuAction) CFRelease(menuAction);
                if (InitialMainWindow) { CFRelease(InitialMainWindow); InitialMainWindow = NULL; }
                CFRelease(appAX);
            }
            if (ManualAXEnableAccepted && ManualAXOriginal >= 0 &&
                ![UIDiagnostics[@"manualAccessibilityRestoreReadbackMatches"] boolValue])
                Fail(@"DOCUMENTED_RENDERER_ACCESSIBILITY_RESTORE_UNCONFIRMED");
            Report[@"status"] = @"READ_ONLY_RENDERER_METADATA_OBSERVED";
            Report[@"code"] = @"STAGE1_REAL_GUI_METADATA_READBACK";
        } @catch (NSException *error) {
            errorCode = [error.name isEqualToString:@"ProbeFailure"] ? error.reason : @"GUI_PROBE_UNAVAILABLE";
            Report[@"code"] = errorCode;
        }
        Report[@"cleanupVerified"] = B(Cleanup());
        if (![Report[@"cleanupVerified"] boolValue]) {
            Report[@"status"] = @"NOT_ACCEPTED";
            if (!errorCode) Report[@"code"] = @"OWNED_GUI_PROCESS_CLEANUP_REQUIRES_REVIEW";
        }
        NSData *output = [NSJSONSerialization dataWithJSONObject:Report options:0 error:NULL];
        if (output) fwrite(output.bytes, 1, output.length, stdout);
        fputc('\n', stdout); fflush(stdout);
        return [Report[@"status"] isEqualToString:@"READ_ONLY_RENDERER_METADATA_OBSERVED"] ? 0 : 2;
    }
}
