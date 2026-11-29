#import <AppKit/AppKit.h>
#include <stdio.h>

// LaunchServices owns this short-lived process. The Go service is a separate
// child, so opening the .app again launches a fresh entry that can reuse it.
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        // Daily entry reuses saved configuration. `use` opens the workbench
        // itself when first setup or a prerequisite check is incomplete.
        NSMutableArray<NSString *> *arguments = [NSMutableArray arrayWithObjects:@"environment", @"use", nil];
        BOOL quiet = NO;
        for (int i = 1; i < argc; i++) {
            NSString *value = [NSString stringWithUTF8String:argv[i]];
            if (!value) return 2;
            if ([value hasPrefix:@"-psn_"]) continue;
            if ([value isEqualToString:@"--management"]) {
                // Explicit management entry never requests official activation.
                arguments[1] = @"open";
            } else if ([value isEqualToString:@"--no-browser"]) {
                quiet = YES;
                [arguments addObject:value];
            } else if ([value isEqualToString:@"--root"] || [value isEqualToString:@"--minutes"]) {
                if (++i >= argc) return 2;
                NSString *parameter = [NSString stringWithUTF8String:argv[i]];
                if (!parameter) return 2;
                [arguments addObject:value];
                [arguments addObject:parameter];
            } else if ([value isEqualToString:@"--launcher-version"]) {
                puts("HONGAI_NATIVE_SHORT_LIVED_LAUNCHER_V1");
                return 0;
            } else {
                return 2;
            }
        }
        NSURL *bundle = [[NSBundle mainBundle] bundleURL];
        NSURL *worker = [bundle URLByAppendingPathComponent:@"Contents/MacOS/hongai-environment"];
        NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:worker.path error:nil];
        if (!attributes || ![attributes[NSFileType] isEqual:NSFileTypeRegular]) return 2;
        NSTask *task = [[NSTask alloc] init];
        task.executableURL = worker;
        task.arguments = arguments;
        task.standardInput = [NSFileHandle fileHandleWithNullDevice];
        task.standardOutput = [NSFileHandle fileHandleWithNullDevice];
        task.standardError = [NSFileHandle fileHandleWithNullDevice];
        NSError *error = nil;
        if (![task launchAndReturnError:&error]) {
            if (!quiet) {
                NSAlert *alert = [[NSAlert alloc] init];
                alert.messageText = @"HONG AI 工作台暂未打开";
                alert.informativeText = @"无法启动安装包内的工作进程。请保留原有网络与登录资料，并将安装包版本交给服务人员检查。";
                [alert addButtonWithTitle:@"好"];
                [alert runModal];
            }
            return 2;
        }
        return 0;
    }
}
