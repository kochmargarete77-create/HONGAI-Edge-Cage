//go:build !windows && !darwin

package main

import "context"

func collectCoherencePlatform(context.Context) CoherencePlatformFacts {
	return CoherencePlatformFacts{NativeArch: "UNKNOWN", OSProcessArch: "UNKNOWN", ArchitectureSource: "UNSUPPORTED_PLATFORM", ArchitectureStatus: "UNKNOWN", Translation: "UNKNOWN", MemorySource: "NOT_OBSERVED", Locale: "UNKNOWN", Issues: []string{"WINDOWS_OR_MACOS_REQUIRED"}}
}
