#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Passive preflight of this executable only. No authorization requests,
// event creation/posting, screen capture, TCC writes, or client activation.
static int EnvironmentEquals(const char *key, const char *expected) {
    const char *value = getenv(key);
    return value != NULL && strcmp(value, expected) == 0;
}

static const char *JSONBoolean(int value) {
    return value ? "true" : "false";
}

int main(int argc, const char *argv[]) {
    (void)argv;
    if (argc != 1 || !EnvironmentEquals("GITHUB_ACTIONS", "true") ||
        !EnvironmentEquals("RUNNER_OS", "macOS") ||
        !EnvironmentEquals("RUNNER_ENVIRONMENT", "github-hosted")) {
        puts("{\"schema\":\"hongai.macos-permission-preflight.v1\","
             "\"status\":\"NOT_RUN\",\"code\":\"DISPOSABLE_GITHUB_MACOS_CI_REQUIRED\","
             "\"scope\":\"CURRENT_CI_BROKER_PROCESS_ONLY\",\"promptRequested\":false,"
             "\"noEventsSent\":true,\"noClientLaunch\":true,\"noProfileRead\":true,"
             "\"tccModified\":false,\"otherProcessPermissionVerified\":false}");
        return 2;
    }

    const int accessibilityTrusted = AXIsProcessTrusted();
    const int postEventAccess = CGPreflightPostEventAccess();
    const int screenCaptureAccess = CGPreflightScreenCaptureAccess();
    printf("{\"schema\":\"hongai.macos-permission-preflight.v1\","
           "\"status\":\"OBSERVED\",\"source\":\"PUBLIC_PASSIVE_PERMISSION_PREFLIGHT\","
           "\"scope\":\"CURRENT_CI_BROKER_PROCESS_ONLY\","
           "\"accessibilityTrusted\":%s,\"postEventAccess\":%s,\"screenCaptureAccess\":%s,"
           "\"promptRequested\":false,\"noEventsSent\":true,\"noClientLaunch\":true,"
           "\"noProfileRead\":true,\"tccModified\":false,"
           "\"otherProcessPermissionVerified\":false,\"guiInteractionVerified\":false,"
           "\"screenCaptureRequiredForEventCandidate\":false}\n",
           JSONBoolean(accessibilityTrusted), JSONBoolean(postEventAccess),
           JSONBoolean(screenCaptureAccess));
    return ferror(stdout) ? 2 : 0;
}
