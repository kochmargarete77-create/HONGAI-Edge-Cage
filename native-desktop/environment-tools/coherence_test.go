package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coherenceFixture() []coherenceSnapshot {
	offset := -8 * 3600
	a := coherenceSnapshot{ID: "fixture-a", StartedUTC: "2026-11-27T00:00:00Z", CompletedUTC: "2026-11-27T00:00:01Z", Platform: "windows", WorkbenchArch: "amd64", ClientObservationStatus: "SUCCESS", TimeZone: "America/Los_Angeles", ProcessOffsetSeconds: offset,
		Hardware: CoherencePlatformFacts{NativeArch: "amd64", OSProcessArch: "amd64", ArchitectureStatus: "OBSERVED", ArchitectureSource: "FIXTURE", Translation: "NATIVE", MemoryBytes: 16 << 30, MemorySource: "FIXTURE", LogicalCPUs: 8, OSOffsetSeconds: &offset, Locale: "en-US"},
		Client:   coherenceClientFacts{Installed: true, SignatureVerified: true, IdentityShapeVerified: true, Kind: "REGISTERED_MSIX_OR_NOT_INSTALLED", Version: "6.0.0.0", PackageArchitectures: "x64", ProfileCandidateExists: true}}
	b := a
	b.ID = "fixture-b"
	b.StartedUTC, b.CompletedUTC = "2026-11-27T00:00:02Z", "2026-11-27T00:00:03Z"
	return []coherenceSnapshot{a, b}
}

func coherenceStatus(t *testing.T, report coherenceReport, id string) string {
	t.Helper()
	for _, rule := range report.Rules {
		if rule.ID == id {
			return rule.Status
		}
	}
	t.Fatalf("missing rule %s", id)
	return ""
}

func TestCoherenceConsistentFixtureRetainsCriticalCoverageGaps(t *testing.T) {
	r := evaluateCoherence(coherenceFixture(), "SYNTHETIC_TEST")
	if r.Result != "OBSERVED_RELATIONS_CONSISTENT_WITH_GAPS" || r.Counts["PASS"] != 8 || r.Counts["NOT_TESTED"] != 4 || len(r.Rules) != 14 {
		t.Fatalf("unexpected result/counts: %s %#v", r.Result, r.Counts)
	}
	if r.FullEnvironmentAccepted || r.TargetClientReadback || r.HardwareIdentityChanged || r.HostNetworkChanged || r.AuthenticationRead || r.AuthenticationChanged || r.ClientLaunched {
		t.Fatal("diagnostic fixture escalated into a product or target-process claim")
	}
	if r.EvidenceOrigin != "SYNTHETIC_TEST" {
		t.Fatal("fixture evidence relabeled as real capture")
	}
}

func TestCoherenceContradictionInFirstSnapshotIsNotLost(t *testing.T) {
	s := coherenceFixture()
	s[0].Hardware.OSProcessArch = "arm64"
	r := evaluateCoherence(s, "SYNTHETIC_TEST")
	if coherenceStatus(t, r, "R01") != "FAIL" || r.Result != "OBSERVED_CONTRADICTION_FOUND" {
		t.Fatal("first snapshot ABI contradiction lost")
	}
}

func TestCoherenceMacUniversalPackageAndTranslatedWorkbench(t *testing.T) {
	s := coherenceFixture()
	for i := range s {
		s[i].Platform = "darwin"
		s[i].Hardware.NativeArch = "arm64"
		s[i].Hardware.Translation = "TRANSLATED"
		s[i].Client.PackageArchitectures = "CpuAmd64 CpuArm64"
	}
	r := evaluateCoherence(s, "SYNTHETIC_TEST")
	if coherenceStatus(t, r, "R02") != "PASS" || coherenceStatus(t, r, "R04") != "PASS" || coherenceStatus(t, r, "R11") != "NOT_TESTED" {
		t.Fatal("universal slices confused with selected client process ABI")
	}
}

func TestCoherenceArchitectureCompatibilityAndUnknownEvidence(t *testing.T) {
	for _, tc := range []struct{ name, host, packageArch, observed, want string }{
		{"intel-arm-only", "amd64", "CpuArm64", "OBSERVED", "FAIL"},
		{"arm-intel-needs-client-proof", "arm64", "CpuAmd64", "OBSERVED", "REVIEW"},
		{"neutral-is-not-runtime-proof", "amd64", "neutral", "OBSERVED", "UNKNOWN"},
		{"missing-native-evidence", "amd64", "x64", "UNKNOWN", "UNKNOWN"},
		{"substring-is-not-architecture", "arm64", "notarm64", "OBSERVED", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := coherenceFixture()
			for i := range s {
				s[i].Platform = "darwin"
				s[i].Hardware.NativeArch = tc.host
				s[i].Hardware.ArchitectureStatus = tc.observed
				s[i].Client.PackageArchitectures = tc.packageArch
			}
			if got := coherenceStatus(t, evaluateCoherence(s, "SYNTHETIC_TEST"), "R04"); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCoherenceMissingAndChangedEvidenceRequireReview(t *testing.T) {
	s := coherenceFixture()
	s[0].Hardware.MemoryBytes = 0
	s[1].Hardware.OSOffsetSeconds = nil
	s[1].ClientObservationStatus = "WINDOWS_OFFICIAL_CLIENT_INVENTORY_FAILED"
	r := evaluateCoherence(s, "SYNTHETIC_TEST")
	for _, id := range []string{"R03", "R04", "R05", "R06", "R07"} {
		if coherenceStatus(t, r, id) != "UNKNOWN" {
			t.Fatalf("missing evidence accepted for %s", id)
		}
	}
	s = coherenceFixture()
	s[1].Hardware.MemoryBytes += 4 << 30
	s[1].Client.Version = "6.0.1.0"
	r = evaluateCoherence(s, "SYNTHETIC_TEST")
	if coherenceStatus(t, r, "R06") != "REVIEW" || coherenceStatus(t, r, "R07") != "REVIEW" || r.FullEnvironmentAccepted {
		t.Fatal("changed evidence accepted silently")
	}
}

func TestCoherencePreferencesDoNotImplyGeographicFraud(t *testing.T) {
	s := coherenceFixture()
	for i := range s {
		s[i].Hardware.Locale = "zh-CN"
	}
	r := evaluateCoherence(s, "SYNTHETIC_TEST")
	if coherenceStatus(t, r, "R08") != "PASS" || coherenceStatus(t, r, "R10") != "INFO" || r.Counts["FAIL"] != 0 {
		t.Fatal("user language inferred as a hardware or network contradiction")
	}
	s[1].ProcessOffsetSeconds = 8 * 3600
	if coherenceStatus(t, evaluateCoherence(s, "SYNTHETIC_TEST"), "R05") != "REVIEW" {
		t.Fatal("clock offset mismatch must be explained")
	}
}

func TestCoherenceIncompleteRunIsNotAccepted(t *testing.T) {
	r := evaluateCoherence(coherenceFixture()[:1], "SYNTHETIC_TEST")
	if r.Result != "INSUFFICIENT_EVIDENCE" || r.Counts["PASS"] != 0 || r.FullEnvironmentAccepted {
		t.Fatal("partial run accepted")
	}
}

func TestCoherenceFirstSnapshotClockAndTranslationCannotBeHidden(t *testing.T) {
	s := coherenceFixture()
	wrong := 8 * 3600
	s[0].Hardware.OSOffsetSeconds = &wrong
	r := evaluateCoherence(s, "SYNTHETIC_TEST")
	if coherenceStatus(t, r, "R05") != "REVIEW" || r.Result != "REVIEW_REQUIRED" {
		t.Fatal("first snapshot clock inconsistency hidden by second sample")
	}
	s = coherenceFixture()
	s[0].Hardware.Translation = "UNKNOWN"
	if coherenceStatus(t, evaluateCoherence(s, "SYNTHETIC_TEST"), "R02") != "REVIEW" {
		t.Fatal("first snapshot execution-mode gap hidden")
	}
}

func TestCoherenceEqualIncompleteClientMetadataIsNotContinuityProof(t *testing.T) {
	s := coherenceFixture()
	for i := range s {
		s[i].Client.Version = ""
		s[i].Client.Kind = ""
		s[i].Client.SignatureVerified = false
		s[i].Client.IdentityShapeVerified = false
	}
	if coherenceStatus(t, evaluateCoherence(s, "SYNTHETIC_TEST"), "R07") != "UNKNOWN" {
		t.Fatal("equal missing fields treated as stable verified identity")
	}
}

func TestCoherenceHTMLIsEscapedAndManifestMatches(t *testing.T) {
	dir, err := reserveCoherenceDirectory(filepath.Join(t.TempDir(), "owned-reports"))
	if err != nil {
		t.Fatal(err)
	}
	r := evaluateCoherence(coherenceFixture(), "SYNTHETIC_TEST")
	r.CoverageNotes = append(r.CoverageNotes, "<script>alert(1)</script>")
	path, err := saveCoherenceReport(dir, r)
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(page), "<script>") || !strings.Contains(string(page), "&lt;script&gt;") || !strings.Contains(string(page), "default-src &#39;none&#39;") && !strings.Contains(string(page), "default-src 'none'") {
		t.Fatal("unsafe or invalid offline HTML")
	}
	var manifest struct {
		Files map[string]string `json:"files"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS.json"))
	if err != nil || json.Unmarshal(data, &manifest) != nil || len(manifest.Files) != 2 {
		t.Fatal("manifest invalid")
	}
	for name, expected := range manifest.Files {
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || digest(content) != expected {
			t.Fatal("manifest does not match report bytes")
		}
	}
}

func TestCoherenceRejectsRepeatedAndInvalidWindowEvidence(t *testing.T) {
	for _, name := range []string{"repeated", "missing-time", "overlap", "backwards", "oversized-window", "unknown-origin"} {
		t.Run(name, func(t *testing.T) {
			s := coherenceFixture()
			origin := "SYNTHETIC_TEST"
			switch name {
			case "repeated":
				s[1] = s[0]
			case "missing-time":
				s[0].StartedUTC = ""
			case "overlap":
				s[1].StartedUTC = s[0].StartedUTC
			case "backwards":
				s[0].CompletedUTC = "2026-11-26T23:59:59Z"
			case "oversized-window":
				s[1].StartedUTC, s[1].CompletedUTC = "2026-11-27T00:02:00Z", "2026-11-27T00:02:01Z"
			case "unknown-origin":
				origin = "UNVERIFIED_USER_IMPORT"
			}
			r := evaluateCoherence(s, origin)
			if r.Result != "INSUFFICIENT_EVIDENCE" || r.Counts["PASS"] != 0 || r.FullEnvironmentAccepted {
				t.Fatal("unsupported evidence accepted")
			}
		})
	}
}

func TestCoherenceWindowsArmX86PackageRequiresClientProof(t *testing.T) {
	s := coherenceFixture()
	for i := range s {
		s[i].Hardware.NativeArch = "arm64"
		s[i].Client.PackageArchitectures = "x86"
	}
	if coherenceStatus(t, evaluateCoherence(s, "SYNTHETIC_TEST"), "R04") != "REVIEW" {
		t.Fatal("possible Windows ARM x86 compatibility labeled as contradiction")
	}
}

func TestCoherenceOutputPreservesUnknownFilesAndCapsGrowth(t *testing.T) {
	root := filepath.Join(t.TempDir(), "owned-reports")
	for i := 0; i < 20; i++ {
		if _, err := reserveCoherenceDirectory(root); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reserveCoherenceDirectory(root); err == nil || err.Error() != "COHERENCE_REPORT_LIMIT_REACHED_KEEP_EXISTING" {
		t.Fatal("report growth cap missing")
	}
	unknown := filepath.Join(t.TempDir(), "customer-existing")
	if err := os.Mkdir(unknown, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(unknown, "customer.txt")
	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveCoherenceDirectory(unknown); err == nil {
		t.Fatal("unowned directory accepted")
	}
	if content, _ := os.ReadFile(path); string(content) != "preserve" {
		t.Fatal("customer file changed")
	}
}

func TestCoherenceClientIdentityAndSafeTokens(t *testing.T) {
	if !coherenceIdentityShape("windows", OfficialClient{ApplicationID: "Claude_pzs8sxrjxfjjc!Claude"}) || coherenceIdentityShape("windows", OfficialClient{ApplicationID: "Other!Claude"}) || !coherenceIdentityShape("darwin", OfficialClient{ApplicationID: "com.anthropic.claudefordesktop"}) {
		t.Fatal("installation identity shape check invalid")
	}
	if coherenceSafeToken("secret\n/path", 100) != "UNKNOWN" || coherenceSafeToken(strings.Repeat("a", 101), 100) != "UNKNOWN" {
		t.Fatal("unbounded raw text accepted")
	}
}
