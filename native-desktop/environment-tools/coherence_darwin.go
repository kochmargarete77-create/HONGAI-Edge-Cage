//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const coherenceMacTZifLimit = 1 << 20
const coherenceMacLocaleLimit = 128

// Bound the structures the standard-library TZif parser will construct, not
// only the input bytes. A small malformed file must not request huge counts or
// repeat enormous abbreviation strings. Normal TZif v1/v2/v3 system files and
// their 32-/64-bit sections fit these deliberately generous format limits.
func boundedCoherenceMacTZif(data []byte) bool {
	block := func(start, width int) (int, byte, bool) {
		if start < 0 || len(data)-start < 44 || !bytes.Equal(data[start:start+4], []byte("TZif")) {
			return 0, 0, false
		}
		version := data[start+4]
		if version != 0 && version != '2' && version != '3' && version != '4' {
			return 0, 0, false
		}
		var counts [6]uint32
		for i := range counts {
			counts[i] = binary.BigEndian.Uint32(data[start+20+i*4 : start+24+i*4])
		}
		utc, standard, leaps, transitions, zones, names := counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]
		if zones == 0 || zones > 256 || names == 0 || names > 4096 || transitions > 65536 || leaps > 4096 ||
			(utc != 0 && utc != zones) || (standard != 0 && standard != zones) {
			return 0, 0, false
		}
		length := uint64(transitions)*(uint64(width)+1) + uint64(zones)*6 + uint64(names) +
			uint64(leaps)*(uint64(width)+4) + uint64(utc) + uint64(standard)
		end := uint64(start) + 44 + length
		if end > uint64(len(data)) {
			return 0, 0, false
		}
		return int(end), version, true
	}
	if len(data) > coherenceMacTZifLimit {
		return false
	}
	end, version, ok := block(0, 4)
	if !ok {
		return false
	}
	if version == 0 {
		return end == len(data)
	}
	end, secondVersion, ok := block(end, 8)
	if !ok || secondVersion != version || len(data)-end > 4096 {
		return false
	}
	footer := data[end:]
	return len(footer) == 0 || len(footer) >= 2 && footer[0] == '\n' && footer[len(footer)-1] == '\n'
}

// The system path is deliberately resolved instead of rejecting its normal
// /etc -> /private/etc and /etc/localtime -> zoneinfo symlink chain. The final
// inode must be a bounded regular file, and the chain/inode are checked again
// before a result is accepted. No path or TZif contents leave this collector.
type coherenceMacTimeZoneFile struct {
	requested string
	resolved  string
	info      os.FileInfo
	data      []byte
}

func sameCoherenceMacTZifMetadata(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() &&
		os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && a.Mode() == b.Mode()
}

func (file coherenceMacTimeZoneFile) unchanged() bool {
	resolved, err := filepath.EvalSymlinks(file.requested)
	if err != nil || resolved != file.resolved {
		return false
	}
	info, err := os.Lstat(resolved)
	return err == nil && sameCoherenceMacTZifMetadata(file.info, info)
}

func readCoherenceMacTZif(ctx context.Context, path string) (coherenceMacTimeZoneFile, error) {
	bad := errors.New("SYSTEM_TZIF_NOT_OBSERVED")
	if ctx.Err() != nil {
		return coherenceMacTimeZoneFile{}, errors.New("READ_ONLY_COLLECTION_CANCELLED")
	}
	if !filepath.IsAbs(path) {
		return coherenceMacTimeZoneFile{}, bad
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return coherenceMacTimeZoneFile{}, bad
	}
	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 44 || info.Size() > coherenceMacTZifLimit {
		return coherenceMacTimeZoneFile{}, bad
	}
	// NONBLOCK avoids hanging on a FIFO if the final path is exchanged after
	// Lstat. NOFOLLOW rejects a newly substituted final-component symlink.
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return coherenceMacTimeZoneFile{}, bad
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameCoherenceMacTZifMetadata(info, opened) {
		return coherenceMacTimeZoneFile{}, bad
	}
	data, err := io.ReadAll(io.LimitReader(f, coherenceMacTZifLimit+1))
	after, statErr := f.Stat()
	if ctx.Err() != nil {
		return coherenceMacTimeZoneFile{}, errors.New("READ_ONLY_COLLECTION_CANCELLED")
	}
	if err != nil || statErr != nil || len(data) > coherenceMacTZifLimit || int64(len(data)) != opened.Size() ||
		!sameCoherenceMacTZifMetadata(opened, after) || !boundedCoherenceMacTZif(data) {
		return coherenceMacTimeZoneFile{}, bad
	}
	file := coherenceMacTimeZoneFile{path, resolved, after, data}
	if !file.unchanged() {
		return coherenceMacTimeZoneFile{}, errors.New("SYSTEM_TZIF_CHANGED_DURING_COLLECTION")
	}
	return file, nil
}

func coherenceMacOffsetFromFile(ctx context.Context, path string, observedAt time.Time) (int, error) {
	file, err := readCoherenceMacTZif(ctx, path)
	if err != nil {
		return 0, err
	}
	// Parsing supplied bytes does not consult TZ, ZONEINFO, time.Local or a
	// process-controlled IANA-name lookup. The system file supplies DST rules.
	location, err := time.LoadLocationFromTZData("HONGAI_SYSTEM_TZIF", file.data)
	if err != nil {
		return 0, errors.New("SYSTEM_TZIF_INVALID")
	}
	_, offset := observedAt.In(location).Zone()
	if ctx.Err() != nil {
		return 0, errors.New("READ_ONLY_COLLECTION_CANCELLED")
	}
	if !file.unchanged() {
		return 0, errors.New("SYSTEM_TZIF_CHANGED_DURING_COLLECTION")
	}
	// Reject malformed/extreme offset values rather than exporting them as an
	// independent system observation. This is not a location determination.
	if offset < -24*60*60 || offset > 24*60*60 {
		return 0, errors.New("SYSTEM_TZIF_OFFSET_OUTSIDE_LIMIT")
	}
	return offset, nil
}

type coherenceMacLocaleOutput struct{ bytes []byte }

func (output *coherenceMacLocaleOutput) Write(data []byte) (int, error) {
	if len(data) > coherenceMacLocaleLimit-len(output.bytes) {
		return 0, errors.New("READ_ONLY_LOCALE_OUTPUT_LIMIT")
	}
	output.bytes = append(output.bytes, data...)
	return len(data), nil
}

var coherenceMacLocalePattern = regexp.MustCompile(`^[A-Za-z]{2,8}([-_][A-Za-z0-9]{2,8})*(@[A-Za-z][A-Za-z0-9_-]*=[A-Za-z0-9_-]+(;[A-Za-z][A-Za-z0-9_-]*=[A-Za-z0-9_-]+)*)?$`)

func parseCoherenceMacLocale(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > coherenceMacLocaleLimit || !coherenceMacLocalePattern.MatchString(value) {
		return "UNKNOWN", errors.New("OS_LOCALE_PREFERENCE_INVALID")
	}
	return value, nil
}

func coherenceMacUserLocale(parent context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return "UNKNOWN", errors.New("READ_ONLY_COLLECTION_CANCELLED")
	}
	// CFPreferences' current-user global domain, queried as the calling user.
	// No LANG inference, broad preference dump, sudo, or preference write. The
	// minimal environment also avoids CFFIXED_USER_HOME overrides; user identity
	// remains the operating system's current UID/login context.
	command := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLocale")
	command.Env = []string{"LC_ALL=C", "LANG=C"}
	command.WaitDelay = time.Second
	var output coherenceMacLocaleOutput
	command.Stdout, command.Stderr = &output, io.Discard
	if command.Run() != nil {
		if ctx.Err() != nil {
			return "UNKNOWN", errors.New("READ_ONLY_COLLECTION_CANCELLED")
		}
		// Missing preference, denial and unavailable user preference services
		// all remain explicitly unobserved; do not invent a regional default.
		return "UNKNOWN", errors.New("OS_LOCALE_PREFERENCE_UNAVAILABLE")
	}
	return parseCoherenceMacLocale(string(output.bytes))
}

func coherenceMacMachine(value string) string {
	switch strings.TrimSpace(value) {
	case "x86_64":
		return "amd64"
	case "arm64":
		return "arm64"
	default:
		return "UNKNOWN"
	}
}

func coherenceMacArchitecture(machine string, armFeature, translated *bool) (string, string, string, string) {
	native := coherenceMacMachine(machine)
	if armFeature != nil && *armFeature {
		native = "arm64"
	}
	if translated == nil {
		return native, "UNKNOWN", "UNKNOWN", "UNKNOWN"
	}
	if *translated {
		if armFeature != nil && !*armFeature {
			return "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"
		}
		return "arm64", "amd64", "TRANSLATED", "OBSERVED"
	}
	if native == "UNKNOWN" || (armFeature != nil && !*armFeature && native == "arm64") || (armFeature != nil && *armFeature && coherenceMacMachine(machine) == "amd64") {
		return native, "UNKNOWN", "UNKNOWN", "UNKNOWN"
	}
	return native, native, "NATIVE", "OBSERVED"
}

type coherenceMacMemoryOutput struct{ bytes []byte }

func (output *coherenceMacMemoryOutput) Write(data []byte) (int, error) {
	if len(data) > 128-len(output.bytes) {
		return 0, errors.New("READ_ONLY_MEMORY_OUTPUT_LIMIT")
	}
	output.bytes = append(output.bytes, data...)
	return len(data), nil
}

func parseCoherenceMacMemory(value string) (uint64, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 20 {
		return 0, errors.New("PHYSICAL_MEMORY_VALUE_NOT_ACCEPTED")
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, errors.New("PHYSICAL_MEMORY_VALUE_NOT_ACCEPTED")
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n == 0 {
		return 0, errors.New("PHYSICAL_MEMORY_VALUE_NOT_ACCEPTED")
	}
	return n, nil
}

func coherenceMacMemory(parent context.Context) (uint64, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	// The frozen syscall package exposes only a uint32 sysctl helper. Sysctl's
	// string helper removes a trailing NUL, so never reinterpret its result as a
	// raw uint64. This fixed read-only command returns only bounded decimal RAM.
	command := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "hw.memsize")
	command.Env = []string{"LC_ALL=C", "LANG=C"}
	command.WaitDelay = time.Second
	var output coherenceMacMemoryOutput
	command.Stdout, command.Stderr = &output, io.Discard
	if command.Run() != nil {
		return 0, errors.New("PHYSICAL_MEMORY_NOT_OBSERVED")
	}
	return parseCoherenceMacMemory(string(output.bytes))
}

func collectCoherencePlatform(ctx context.Context) CoherencePlatformFacts {
	facts := CoherencePlatformFacts{NativeArch: "UNKNOWN", OSProcessArch: "UNKNOWN", ArchitectureSource: "DARWIN_CURRENT_PROCESS_SYSCTL", ArchitectureStatus: "UNKNOWN", Translation: "UNKNOWN", MemorySource: "NOT_OBSERVED", Locale: "UNKNOWN"}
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
	// These queries execute in this Go process, not an external sysctl process.
	machine, _ := syscall.Sysctl("hw.machine")
	var armFeature, translated *bool
	if value, err := syscall.SysctlUint32("hw.optional.arm64"); err == nil && value <= 1 {
		known := value == 1
		armFeature = &known
	}
	value, err := syscall.SysctlUint32("sysctl.proc_translated")
	if err == nil && value <= 1 {
		known := value == 1
		translated = &known
	} else if err == syscall.ENOENT {
		// Apple's documented current-process probe treats ENOENT as native.
		known := false
		translated = &known
	}
	facts.NativeArch, facts.OSProcessArch, facts.Translation, facts.ArchitectureStatus = coherenceMacArchitecture(machine, armFeature, translated)
	if facts.ArchitectureStatus != "OBSERVED" {
		facts.Issues = append(facts.Issues, "CURRENT_PROCESS_ARCHITECTURE_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	if count, err := syscall.SysctlUint32("hw.logicalcpu"); err == nil && count > 0 && count <= 1048576 {
		facts.LogicalCPUs = int(count)
	} else {
		facts.Issues = append(facts.Issues, "ACTIVE_LOGICAL_CPU_COUNT_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	if memory, err := coherenceMacMemory(ctx); err == nil {
		facts.MemoryBytes, facts.MemorySource = memory, "BOUNDED_NATIVE_SYSCTL_HWMEMSIZE"
	} else {
		facts.Issues = append(facts.Issues, "PHYSICAL_MEMORY_NOT_OBSERVED")
	}
	if cancelled() {
		return facts
	}
	if offset, err := coherenceMacOffsetFromFile(ctx, "/etc/localtime", time.Now()); err == nil {
		facts.OSOffsetSeconds = &offset
		facts.Issues = append(facts.Issues, "OS_TIMEZONE_OFFSET_SOURCE_SYSTEM_TZIF")
	} else {
		facts.Issues = append(facts.Issues, "OS_TIMEZONE_OFFSET_NOT_OBSERVED", safeEnvironmentCode(err))
	}
	if cancelled() {
		return facts
	}
	if locale, err := coherenceMacUserLocale(ctx); err == nil {
		facts.Locale = locale
		facts.Issues = append(facts.Issues, "OS_LOCALE_SOURCE_USER_GLOBAL_PREFERENCE")
	} else {
		facts.Issues = append(facts.Issues, "OS_LOCALE_NOT_OBSERVED", safeEnvironmentCode(err))
	}
	return facts
}
