#import <AppKit/AppKit.h>
#import <dispatch/dispatch.h>
#include <stdio.h>
#include <stdlib.h>

// Own, disposable-CI launch broker. Never edits or signs the official app.
static void Finish(NSDictionary *record, int result) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:record options:0 error:nil];
    if (data) fwrite(data.bytes, 1, data.length, stdout);
    fputc('\n', stdout);
    fflush(stdout);
    exit(result);
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 6) Finish(@{@"type": @"error", @"code": @"WORKSPACE_BROKER_ARGUMENTS_INVALID"}, 2);
        NSMutableArray<NSString *> *values = [NSMutableArray array];
        for (int index = 1; index < argc; index++) {
            NSString *value = [NSString stringWithUTF8String:argv[index]];
            if (!value || (index != 3 && ![value isAbsolutePath]))
                Finish(@{@"type": @"error", @"code": @"WORKSPACE_BROKER_PATH_INVALID"}, 2);
            [values addObject:value];
        }
        BOOL startupBaseline = [values[2] isEqualToString:@"STARTUP_BASELINE"];
        NSScanner *portScanner = [NSScanner scannerWithString:values[2]];
        portScanner.charactersToBeSkipped = nil;
        NSInteger port = 0;
        NSCharacterSet *nonDigits = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
        if (!startupBaseline && ([values[2] length] != 5 || [values[2] rangeOfCharacterFromSet:nonDigits].location != NSNotFound ||
            ![portScanner scanInteger:&port] || !portScanner.isAtEnd || port < 49152 || port > 65535))
            Finish(@{@"type": @"error", @"code": @"WORKSPACE_BROKER_DEBUG_PORT_INVALID"}, 2);
        NSURL *applicationURL = [[NSURL fileURLWithPath:values[0] isDirectory:YES] URLByResolvingSymlinksInPath];
        NSURL *executableURL = [[NSURL fileURLWithPath:values[1]] URLByResolvingSymlinksInPath];
        NSBundle *bundle = [NSBundle bundleWithURL:applicationURL];
        if (![bundle.bundleIdentifier isEqualToString:@"com.anthropic.claudefordesktop"])
            Finish(@{@"type": @"error", @"code": @"WORKSPACE_BROKER_APP_IDENTITY_INVALID"}, 2);
        NSWorkspaceOpenConfiguration *configuration = [NSWorkspaceOpenConfiguration configuration];
        configuration.createsNewApplicationInstance = YES;
        configuration.allowsRunningApplicationSubstitution = NO;
        configuration.addsToRecentItems = NO;
        configuration.promptsUserIfNeeded = NO;
        // Test only Electron's documented debugging switch. Default profile is
        // allowed only for a preflight-verified fresh disposable CI user.
        configuration.arguments = startupBaseline ? @[] : @[[ @"--remote-debugging-port=" stringByAppendingString:values[2]]];
        // Normal user's HOME; only transient TMPDIR is private to this test.
        configuration.environment = @{@"HOME": values[3], @"TMPDIR": values[4]};
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            Finish(@{@"type": @"error", @"code": @"WORKSPACE_BROKER_REQUEST_TIMEOUT"}, 2);
        });
        [[NSWorkspace sharedWorkspace] openApplicationAtURL:applicationURL configuration:configuration
                                        completionHandler:^(NSRunningApplication *application, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (error || !application) {
                    NSString *domain = @"OTHER";
                    if ([error.domain isEqualToString:NSCocoaErrorDomain]) domain = @"NSCOCOA";
                    else if ([error.domain isEqualToString:NSPOSIXErrorDomain]) domain = @"NSPOSIX";
                    else if ([error.domain isEqualToString:NSOSStatusErrorDomain]) domain = @"NSOSSTATUS";
                    Finish(@{@"type": @"error", @"code": @"LAUNCHSERVICES_REQUEST_FAILED",
                             @"nativeErrorDomain": domain, @"nativeErrorCode": @(error.code)}, 2);
                }
                BOOL executableMatches = [[application.executableURL URLByResolvingSymlinksInPath].path isEqualToString:executableURL.path];
                BOOL bundleMatches = [[application.bundleURL URLByResolvingSymlinksInPath].path isEqualToString:applicationURL.path];
                if (!executableMatches || !bundleMatches)
                    Finish(@{@"type": @"error", @"code": @"LAUNCHSERVICES_RETURNED_DIFFERENT_APPLICATION"}, 2);
                if (application.processIdentifier <= 1 || [application isTerminated] || !application.launchDate)
                    Finish(@{@"type": @"error", @"code": @"LAUNCHSERVICES_APPLICATION_NOT_RUNNING"}, 2);
                Finish(@{@"type": @"launched", @"pid": @(application.processIdentifier),
                         @"executableMatches": @YES, @"bundleMatches": @YES,
                         @"launchEpochMillis": @((long long)(application.launchDate.timeIntervalSince1970 * 1000.0))}, 0);
            });
        }];
        [NSApp run];
    }
    return 2;
}
