//go:build windows

package main

import (
	"context"
	"regexp"
	"syscall"
	"unsafe"
)

type coherenceWindowsMemoryStatus struct {
	Length, MemoryLoad uint32
	TotalPhys          uint64
	AvailPhys          uint64
	TotalPageFile      uint64
	AvailPageFile      uint64
	TotalVirtual       uint64
	AvailVirtual       uint64
	AvailExtended      uint64
}

type coherenceWindowsSystemTime struct {
	Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds uint16
}

type coherenceWindowsTimeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate coherenceWindowsSystemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate coherenceWindowsSystemTime
	DaylightBias int32
}

func coherenceWindowsMachine(machine uint16) string {
	switch machine {
	case 0x014c:
		return "386"
	case 0x8664:
		return "amd64"
	case 0xaa64:
		return "arm64"
	default:
		return "UNKNOWN"
	}
}

func coherenceWindowsArchitecture(process, native uint16) (string, string, string, string) {
	nativeArch := coherenceWindowsMachine(native)
	if nativeArch == "UNKNOWN" {
		return nativeArch, "UNKNOWN", "UNKNOWN", "UNKNOWN"
	}
	// IMAGE_FILE_MACHINE_UNKNOWN means this target is not a WOW64 process.
	if process == 0 {
		return nativeArch, nativeArch, "NATIVE", "OBSERVED"
	}
	processArch := coherenceWindowsMachine(process)
	if (nativeArch == "amd64" && processArch == "386") || (nativeArch == "arm64" && (processArch == "amd64" || processArch == "386")) {
		return nativeArch, processArch, "TRANSLATED", "OBSERVED"
	}
	// Hybrid/unknown image types and impossible combinations need explicit
	// support; do not silently equate them with a known native process.
	return nativeArch, "UNKNOWN", "UNKNOWN", "UNKNOWN"
}

func coherenceWindowsOffset(bias, standardBias, daylightBias int32, zoneID uint32) *int {
	minutes := int64(bias)
	switch zoneID {
	case 0:
	case 1:
		minutes += int64(standardBias)
	case 2:
		minutes += int64(daylightBias)
	default:
		return nil
	}
	seconds := -minutes * 60
	if seconds < -24*60*60 || seconds > 24*60*60 {
		return nil
	}
	result := int(seconds)
	return &result
}

func collectCoherencePlatform(ctx context.Context) CoherencePlatformFacts {
	facts := CoherencePlatformFacts{NativeArch: "UNKNOWN", OSProcessArch: "UNKNOWN", ArchitectureSource: "WINDOWS_CURRENT_PROCESS_ISWOW64PROCESS2", ArchitectureStatus: "UNKNOWN", Translation: "UNKNOWN", MemorySource: "NOT_OBSERVED", Locale: "UNKNOWN"}
	cancelled := func() bool {
		if ctx.Err() != nil {
			facts.Issues = append(facts.Issues, "READ_ONLY_COLLECTION_CANCELLED")
			return true
		}
		return false
	}
	if cancelled() {
		return facts
	}
	kernel := syscall.NewLazyDLL("kernel32.dll")
	architecture := kernel.NewProc("IsWow64Process2")
	var processMachine, nativeMachine uint16
	if architecture.Find() == nil {
		// GetCurrentProcess's pseudo-handle requires no additional privilege.
		ok, _, _ := architecture.Call(^uintptr(0), uintptr(unsafe.Pointer(&processMachine)), uintptr(unsafe.Pointer(&nativeMachine)))
		if ok != 0 {
			facts.NativeArch, facts.OSProcessArch, facts.Translation, facts.ArchitectureStatus = coherenceWindowsArchitecture(processMachine, nativeMachine)
		}
	}
	if facts.ArchitectureStatus != "OBSERVED" {
		facts.Issues = append(facts.Issues, "CURRENT_PROCESS_ARCHITECTURE_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	var memory coherenceWindowsMemoryStatus
	memory.Length = uint32(unsafe.Sizeof(memory))
	ok, _, _ := kernel.NewProc("GlobalMemoryStatusEx").Call(uintptr(unsafe.Pointer(&memory)))
	if ok != 0 && memory.TotalPhys > 0 {
		facts.MemoryBytes, facts.MemorySource = memory.TotalPhys, "GLOBAL_MEMORY_STATUS_EX"
	} else {
		facts.Issues = append(facts.Issues, "PHYSICAL_MEMORY_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	active := kernel.NewProc("GetActiveProcessorCount")
	if active.Find() == nil {
		count, _, _ := active.Call(0xffff) // ALL_PROCESSOR_GROUPS, active logical CPUs.
		if count > 0 && count <= 1048576 {
			facts.LogicalCPUs = int(count)
		}
	}
	if facts.LogicalCPUs == 0 {
		facts.Issues = append(facts.Issues, "ACTIVE_LOGICAL_CPU_COUNT_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	var zone coherenceWindowsTimeZoneInformation
	zoneID, _, _ := kernel.NewProc("GetTimeZoneInformation").Call(uintptr(unsafe.Pointer(&zone)))
	facts.OSOffsetSeconds = coherenceWindowsOffset(zone.Bias, zone.StandardBias, zone.DaylightBias, uint32(zoneID))
	if facts.OSOffsetSeconds == nil {
		facts.Issues = append(facts.Issues, "OS_TIMEZONE_OFFSET_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	var locale [85]uint16 // LOCALE_NAME_MAX_LENGTH, including NUL.
	n, _, _ := kernel.NewProc("GetUserDefaultLocaleName").Call(uintptr(unsafe.Pointer(&locale[0])), uintptr(len(locale)))
	if n > 1 && n <= uintptr(len(locale)) {
		value := syscall.UTF16ToString(locale[:n])
		if regexp.MustCompile(`^[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})*$`).MatchString(value) {
			facts.Locale = value
		}
	}
	if facts.Locale == "UNKNOWN" {
		facts.Issues = append(facts.Issues, "OS_LOCALE_NOT_OBSERVED")
	}
	return facts
}
