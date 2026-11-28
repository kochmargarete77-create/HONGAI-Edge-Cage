//go:build windows

package main

import (
	"context"
	"testing"
	"unsafe"
)

func TestCoherenceWindowsReadOnlyAPIStructuresHaveNativeABI(t *testing.T) {
	if size := unsafe.Sizeof(coherenceWindowsMemoryStatus{}); size != 64 {
		t.Fatalf("MEMORYSTATUSEX ABI size = %d, want 64", size)
	}
	if size := unsafe.Sizeof(coherenceWindowsSystemTime{}); size != 16 {
		t.Fatalf("SYSTEMTIME ABI size = %d, want 16", size)
	}
	if size := unsafe.Sizeof(coherenceWindowsTimeZoneInformation{}); size != 172 {
		t.Fatalf("TIME_ZONE_INFORMATION ABI size = %d, want 172", size)
	}
}

func TestCoherenceWindowsArchitectureMappingSeparatesProcessFromHost(t *testing.T) {
	cases := []struct {
		process, native                              uint16
		nativeArch, processArch, translation, status string
	}{
		{0, 0x8664, "amd64", "amd64", "NATIVE", "OBSERVED"},
		{0, 0xaa64, "arm64", "arm64", "NATIVE", "OBSERVED"},
		{0, 0x014c, "386", "386", "NATIVE", "OBSERVED"},
		{0x014c, 0x8664, "amd64", "386", "TRANSLATED", "OBSERVED"},
		{0x8664, 0xaa64, "arm64", "amd64", "TRANSLATED", "OBSERVED"},
		{0x014c, 0xaa64, "arm64", "386", "TRANSLATED", "OBSERVED"},
		{0xa641, 0xaa64, "arm64", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
		{0x8664, 0x014c, "386", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
		{0, 0xffff, "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
	}
	for _, item := range cases {
		native, process, translated, status := coherenceWindowsArchitecture(item.process, item.native)
		if native != item.nativeArch || process != item.processArch || translated != item.translation || status != item.status {
			t.Fatalf("machines %#x/%#x: got %s/%s/%s/%s", item.process, item.native, native, process, translated, status)
		}
	}
}

func TestCoherenceWindowsOSOffsetHandlesBiasAndDaylightWithoutChangingTime(t *testing.T) {
	for _, item := range []struct {
		bias, standard, daylight int32
		zone                     uint32
		want                     int
	}{{480, 0, -60, 1, -28800}, {480, 0, -60, 2, -25200}, {-480, 0, 0, 0, 28800}} {
		got := coherenceWindowsOffset(item.bias, item.standard, item.daylight, item.zone)
		if got == nil || *got != item.want {
			t.Fatal("OS offset was not derived from the current zone's signed bias")
		}
	}
	if coherenceWindowsOffset(0, 0, 0, 0xffffffff) != nil || coherenceWindowsOffset(2000000000, 0, 0, 0) != nil {
		t.Fatal("unknown/invalid zone must remain unobserved")
	}
}

func TestCoherenceWindowsCancelledCollectionDoesNotInvokePlatformReads(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	facts := collectCoherencePlatform(ctx)
	if facts.ArchitectureStatus != "UNKNOWN" || facts.MemoryBytes != 0 || len(facts.Issues) != 1 || facts.Issues[0] != "READ_ONLY_COLLECTION_CANCELLED" {
		t.Fatal("cancelled collection must preserve missing facts")
	}
}
