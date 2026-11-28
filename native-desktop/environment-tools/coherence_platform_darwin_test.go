//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCoherenceMacArchitectureRetainsNativeAndTranslatedScopes(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		machine                                      string
		arm, translated                              *bool
		nativeArch, processArch, translation, status string
	}{
		{"arm64", &yes, &no, "arm64", "arm64", "NATIVE", "OBSERVED"},
		{"x86_64", &yes, &yes, "arm64", "amd64", "TRANSLATED", "OBSERVED"},
		{"x86_64", nil, &no, "amd64", "amd64", "NATIVE", "OBSERVED"},
		{"x86_64", &no, &no, "amd64", "amd64", "NATIVE", "OBSERVED"},
		{"arm64", &yes, nil, "arm64", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
		{"x86_64", &yes, &no, "arm64", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
		{"x86_64", &no, &yes, "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
		{"unknown", nil, &no, "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"},
	}
	for _, item := range cases {
		native, process, translated, status := coherenceMacArchitecture(item.machine, item.arm, item.translated)
		if native != item.nativeArch || process != item.processArch || translated != item.translation || status != item.status {
			t.Fatalf("architecture source scopes got %s/%s/%s/%s", native, process, translated, status)
		}
	}
}

func TestCoherenceMacMemoryParserAndWriterAreStrictAndBounded(t *testing.T) {
	if memory, err := parseCoherenceMacMemory("17179869184\n"); err != nil || memory != 17179869184 {
		t.Fatal("fixed decimal physical memory was not accepted")
	}
	for _, value := range []string{"", "0", "-1", "memory=17179869184", "18446744073709551616", "1\n2", "1e10"} {
		if _, err := parseCoherenceMacMemory(value); err == nil {
			t.Fatal("invalid memory must remain unobserved")
		}
	}
	var output coherenceMacMemoryOutput
	if _, err := output.Write(make([]byte, 128)); err != nil {
		t.Fatal("bounded output unexpectedly rejected its exact limit")
	}
	if _, err := output.Write([]byte{'1'}); err == nil || len(output.bytes) != 128 {
		t.Fatal("output limit must reject growth")
	}
}

func TestCoherenceMacCancelledCollectionDoesNotLaunchMemoryCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	facts := collectCoherencePlatform(ctx)
	if facts.ArchitectureStatus != "UNKNOWN" || facts.MemoryBytes != 0 || len(facts.Issues) != 1 || facts.Issues[0] != "READ_ONLY_COLLECTION_CANCELLED" {
		t.Fatal("cancelled collection must preserve missing facts")
	}
}

// A self-contained TZif v1 fixture has two real 2026 transition instants. This
// exercises DST without depending on the build machine's zone database.
func coherenceMacDSTFixture() []byte {
	var out bytes.Buffer
	out.WriteString("TZif")
	out.Write(make([]byte, 16))
	for _, count := range []uint32{0, 0, 0, 2, 2, 8} {
		_ = binary.Write(&out, binary.BigEndian, count)
	}
	for _, instant := range []time.Time{time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)} {
		_ = binary.Write(&out, binary.BigEndian, int32(instant.Unix()))
	}
	out.Write([]byte{1, 0})
	_ = binary.Write(&out, binary.BigEndian, int32(-8*3600))
	out.Write([]byte{0, 0})
	_ = binary.Write(&out, binary.BigEndian, int32(-7*3600))
	out.Write([]byte{1, 4})
	out.WriteString("STD\x00DST\x00")
	return out.Bytes()
}

func coherenceMacDSTFixtureV2() []byte {
	first := coherenceMacDSTFixture()
	first[4] = '2'
	var second bytes.Buffer
	second.Write(first[:44])
	for _, instant := range []time.Time{time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)} {
		_ = binary.Write(&second, binary.BigEndian, instant.Unix())
	}
	second.Write(first[52:])
	second.WriteString("\nSTD8DST,M3.2.0,M11.1.0\n")
	return append(first, second.Bytes()...)
}

func TestCoherenceMacTZifBothBlocksHaveBoundedCountsAndLengths(t *testing.T) {
	firstLength := len(coherenceMacDSTFixture())
	v2 := coherenceMacDSTFixtureV2()
	if !boundedCoherenceMacTZif(coherenceMacDSTFixture()) || !boundedCoherenceMacTZif(v2) {
		t.Fatal("ordinary v1/v2 timezone data rejected")
	}
	if location, err := time.LoadLocationFromTZData("FIXTURE_DST", v2); err != nil {
		t.Fatal("valid bounded v2 fixture was not parseable")
	} else if _, offset := time.Date(2040, 7, 1, 12, 0, 0, 0, time.UTC).In(location).Zone(); offset != -7*3600 {
		t.Fatal("v2 POSIX DST extension was lost")
	}
	for _, item := range []struct {
		name   string
		modify func([]byte) []byte
	}{
		{"first-huge-count", func(data []byte) []byte { binary.BigEndian.PutUint32(data[36:40], ^uint32(0)); return data }},
		{"second-huge-count", func(data []byte) []byte {
			binary.BigEndian.PutUint32(data[firstLength+36:firstLength+40], ^uint32(0))
			return data
		}},
		{"second-too-many-zones", func(data []byte) []byte {
			binary.BigEndian.PutUint32(data[firstLength+36:firstLength+40], 257)
			return data
		}},
		{"second-huge-names", func(data []byte) []byte {
			binary.BigEndian.PutUint32(data[firstLength+40:firstLength+44], 4097)
			return data
		}},
		{"second-truncated", func(data []byte) []byte { return data[:firstLength+44+4] }},
		{"second-invalid-magic", func(data []byte) []byte { data[firstLength] = 'X'; return data }},
		{"footer-over-limit", func(data []byte) []byte { return append(data, bytes.Repeat([]byte{'x'}, 4097)...) }},
	} {
		t.Run(item.name, func(t *testing.T) {
			data := item.modify(append([]byte(nil), v2...))
			if boundedCoherenceMacTZif(data) {
				t.Fatal("malformed/oversized timezone structures reached the decoder")
			}
		})
	}
}

func TestCoherenceMacTZifOffsetIgnoresProcessOverridesAndHandlesDST(t *testing.T) {
	root := testDirectory(t)
	zone := filepath.Join(root, "system-zone")
	if err := os.WriteFile(zone, coherenceMacDSTFixture(), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "localtime")
	if err := os.Symlink(zone, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TZ", "Asia/Shanghai")
	t.Setenv("ZONEINFO", filepath.Join(root, "not-a-zone-database"))
	for _, item := range []struct {
		instant time.Time
		offset  int
	}{
		{time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC), -8 * 3600},
		{time.Date(2026, 3, 8, 9, 59, 59, 0, time.UTC), -8 * 3600},
		{time.Date(2026, 3, 8, 10, 0, 0, 0, time.UTC), -7 * 3600},
		{time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC), -7 * 3600},
		{time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC), -8 * 3600},
	} {
		got, err := coherenceMacOffsetFromFile(context.Background(), link, item.instant)
		if err != nil || got != item.offset {
			t.Fatal("system bytes were replaced by process timezone or DST transition was lost")
		}
	}
}

func TestCoherenceMacTZifRejectsUnsafeOrChangedFiles(t *testing.T) {
	root := testDirectory(t)
	zone := filepath.Join(root, "zone")
	write := func() {
		t.Helper()
		if err := os.WriteFile(zone, coherenceMacDSTFixture(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	link := filepath.Join(root, "localtime")
	if err := os.Symlink(zone, link); err != nil {
		t.Fatal(err)
	}
	observed, err := readCoherenceMacTZif(context.Background(), link)
	if err != nil || !observed.unchanged() {
		t.Fatal("normal system-file snapshot unavailable")
	}
	// A same-size atomic replacement must be detected by inode identity.
	replacement := filepath.Join(root, "replacement")
	if err := os.WriteFile(replacement, coherenceMacDSTFixture(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, zone); err != nil {
		t.Fatal(err)
	}
	if observed.unchanged() {
		t.Fatal("replaced system timezone inode accepted")
	}
	observed, err = readCoherenceMacTZif(context.Background(), link)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other-zone")
	if err := os.WriteFile(other, coherenceMacDSTFixture(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if observed.unchanged() {
		t.Fatal("retargeted system timezone symlink accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(root, "large")
	f, err := os.Create(large)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(coherenceMacTZifLimit + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(root, "bad")
	if err := os.WriteFile(bad, bytes.Repeat([]byte{'x'}, 100), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, fifo, large, bad, filepath.Join(root, "missing"), "relative-zone"} {
		if _, err := coherenceMacOffsetFromFile(context.Background(), path, time.Now()); err == nil || !strings.HasPrefix(safeEnvironmentCode(err), "SYSTEM_TZIF_") {
			t.Fatal("unsafe/oversized/non-TZif source was not rejected with fixed code")
		}
	}
	for _, item := range []struct {
		name string
		data []byte
	}{
		{"invalid-header", append([]byte("TZif"), make([]byte, 50)...)},
		{"huge-count", func() []byte {
			data := coherenceMacDSTFixture()
			binary.BigEndian.PutUint32(data[36:40], ^uint32(0))
			return data
		}()},
		{"extreme-offset", func() []byte {
			data := coherenceMacDSTFixture()
			binary.BigEndian.PutUint32(data[54:58], 25*3600)
			return data
		}()},
	} {
		path := filepath.Join(root, item.name)
		if err := os.WriteFile(path, item.data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := coherenceMacOffsetFromFile(context.Background(), path, time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)); err == nil {
			t.Fatal("malformed count or extreme system offset was accepted")
		}
	}
	write()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := coherenceMacOffsetFromFile(ctx, zone, time.Now()); err == nil || err.Error() != "READ_ONLY_COLLECTION_CANCELLED" {
		t.Fatal("cancelled timezone collection did not remain unobserved")
	}
}

func TestCoherenceMacLocaleParserAndOutputAreBounded(t *testing.T) {
	for _, value := range []string{"en_US", "zh_Hans_CN", "fr-FR", "en_001", "en", "en_US@calendar=gregorian;currency=USD", "en_US@rg=gbzzzz\n"} {
		if got, err := parseCoherenceMacLocale(value); err != nil || got != strings.TrimSpace(value) {
			t.Fatal("ordinary current-user regional preference rejected")
		}
	}
	for _, value := range []string{"", "  ", "en_US\nzh_CN", "/Users/private", "en_US\x00secret", "(en_US)", "en_US;command", strings.Repeat("a", coherenceMacLocaleLimit+1)} {
		if got, err := parseCoherenceMacLocale(value); err == nil || got != "UNKNOWN" {
			t.Fatal("invalid regional preference was accepted or default invented")
		}
	}
	var output coherenceMacLocaleOutput
	if _, err := output.Write(make([]byte, coherenceMacLocaleLimit)); err != nil {
		t.Fatal("exact output limit rejected")
	}
	if _, err := output.Write([]byte{'x'}); err == nil || len(output.bytes) != coherenceMacLocaleLimit {
		t.Fatal("regional preference output grew past its limit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if value, err := coherenceMacUserLocale(ctx); err == nil || value != "UNKNOWN" || err.Error() != "READ_ONLY_COLLECTION_CANCELLED" {
		t.Fatal("cancelled preference collection launched or invented a default")
	}
}

func TestCoherenceMacNativeSystemOffsetAndUserLocaleSources(t *testing.T) {
	// Real macOS observations, independent of Claude/account/network activity.
	// Locale may legitimately have no explicit user key; absence remains unknown.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	t.Setenv("TZ", "Etc/GMT-11")
	t.Setenv("ZONEINFO", filepath.Join(testDirectory(t), "not-a-zone-database"))
	facts := collectCoherencePlatform(ctx)
	contains := func(code string) bool {
		for _, issue := range facts.Issues {
			if issue == code {
				return true
			}
		}
		return false
	}
	if facts.OSOffsetSeconds == nil || !contains("OS_TIMEZONE_OFFSET_SOURCE_SYSTEM_TZIF") || contains("OS_TIMEZONE_OFFSET_NOT_OBSERVED") {
		t.Fatal("native macOS system TZif offset was not independently observed")
	}
	if *facts.OSOffsetSeconds < -24*3600 || *facts.OSOffsetSeconds > 24*3600 {
		t.Fatal("native macOS offset outside accepted bounds")
	}
	if facts.Locale == "UNKNOWN" {
		if !contains("OS_LOCALE_NOT_OBSERVED") || contains("OS_LOCALE_SOURCE_USER_GLOBAL_PREFERENCE") {
			t.Fatal("missing locale was silently treated as an observed preference")
		}
	} else if got, err := parseCoherenceMacLocale(facts.Locale); err != nil || got != facts.Locale || !contains("OS_LOCALE_SOURCE_USER_GLOBAL_PREFERENCE") || contains("OS_LOCALE_NOT_OBSERVED") {
		t.Fatal("native locale lacks a bounded explicit preference source")
	}
	// If the normal native user context exposes the explicit key, the minimal
	// collector environment must expose the same value. This catches accidentally
	// querying another/no user's preference domain after environment sanitation.
	command := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLocale")
	command.WaitDelay = time.Second
	var reference coherenceMacLocaleOutput
	command.Stdout, command.Stderr = &reference, io.Discard
	if command.Run() == nil {
		if locale, err := parseCoherenceMacLocale(string(reference.bytes)); err == nil && locale != facts.Locale {
			t.Fatal("minimal environment did not preserve the actual user's regional preference")
		}
	}
}
