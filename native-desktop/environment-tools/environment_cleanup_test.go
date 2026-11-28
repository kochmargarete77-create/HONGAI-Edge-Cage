package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func cleanupOwnedFixture(t *testing.T) string {
	t.Helper()
	root := testDirectory(t)
	if err := saveEnvironmentOwner(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestEnvironmentCleanupReadOnlyCheckAndMissingFileRepair(t *testing.T) {
	root := cleanupOwnedFixture(t)
	before, _ := os.ReadDir(root)
	check := environmentCleanupSummary(root)
	if check.Status != "MISSING_PROTECTION" || !check.OwnedRootVerified || len(check.Findings) != 3 {
		t.Fatal("missing protection was not distinguished from invalid ownership")
	}
	after, _ := os.ReadDir(root)
	if len(before) != len(after) {
		t.Fatal("read-only cleanup summary created files")
	}
	check = refreshEnvironmentCleanupProtection(root)
	if check.Status != "READY" || !check.MarkerReady || !check.GuideReady || !check.AgentInstructionsReady {
		t.Fatal("owned protection initialization failed", check.Code)
	}
	for name, want := range environmentCleanupFiles() {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("protection file was not persisted exactly")
		}
	}
}

func TestEnvironmentCleanupBudgetScopeAndNoCustomerDetails(t *testing.T) {
	root := cleanupOwnedFixture(t)
	secret := "CUSTOMER_PROXY_CREDENTIAL_CANARY_7db8"
	privateBytes := []byte(secret + "|198.51.100.44|CUSTOMER_HOST_IDENTIFIER")
	if err := os.WriteFile(filepath.Join(root, "environment-settings.sealed"), privateBytes, 0600); err != nil {
		t.Fatal(err)
	}
	check := refreshEnvironmentCleanupProtection(root)
	budget := check.Budget
	if budget.TargetMinimumBytes != 10_000_000_000 || budget.TargetMaximumBytes != 15_000_000_000 || budget.MaximumBytes != 20_000_000_000 ||
		!budget.NoMinimumOccupancyRequired || !budget.SmallerWhenFunctionallyCompletePreferred ||
		!budget.OfficialClaudeExcluded || !budget.OfficialClaudeReportedSeparate || budget.HardQuotaEnforced || check.ExternalIntercept || check.AutomaticDeletion {
		t.Fatal("cleanup policy misstates budget, enforcement or deletion")
	}
	data, _ := json.Marshal(check)
	all := string(data)
	for _, contents := range environmentCleanupFiles() {
		all += string(contents)
	}
	for _, forbidden := range []string{secret, "198.51.100.44", "CUSTOMER_HOST_IDENTIFIER", root, "userId\""} {
		if strings.Contains(all, forbidden) {
			t.Fatal("customer details entered cleanup policy or UI summary")
		}
	}
	got, _ := os.ReadFile(filepath.Join(root, "environment-settings.sealed"))
	if !bytes.Equal(got, privateBytes) || len(check.Groups) != 3 {
		t.Fatal("settings were changed or protection groups omitted")
	}
}

func TestEnvironmentCleanupExistingAgentsIsPreservedAndReported(t *testing.T) {
	root := cleanupOwnedFixture(t)
	want := []byte("CUSTOMER_EXISTING_AGENTS_MUST_SURVIVE\n")
	p := filepath.Join(root, environmentCleanupAgentsName)
	if err := os.WriteFile(p, want, 0600); err != nil {
		t.Fatal(err)
	}
	check := refreshEnvironmentCleanupProtection(root)
	if check.Status != "REVIEW_REQUIRED" || check.Code != "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED" || check.AgentInstructionsReady || !check.MarkerReady || !check.GuideReady {
		t.Fatal("customer AGENTS conflict was not reported independently")
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, want) {
		t.Fatal("customer AGENTS was overwritten")
	}
}

func TestEnvironmentCleanupChangedMarkerAndDirectoryConflictsStayUntouched(t *testing.T) {
	for _, name := range []string{environmentCleanupMarkerName, environmentCleanupGuideName, environmentCleanupAgentsName} {
		t.Run(name, func(t *testing.T) {
			root := cleanupOwnedFixture(t)
			p := filepath.Join(root, name)
			if err := os.Mkdir(p, 0700); err != nil {
				t.Fatal(err)
			}
			check := refreshEnvironmentCleanupProtection(root)
			if check.Code != "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED" {
				t.Fatal("same-name directory was accepted")
			}
			info, err := os.Lstat(p)
			if err != nil || !info.IsDir() {
				t.Fatal("same-name directory changed")
			}
		})
	}
	root := cleanupOwnedFixture(t)
	want := []byte(`{"owner":"SOME_OTHER_PRODUCT","revision":"future"}`)
	p := filepath.Join(root, environmentCleanupMarkerName)
	if err := os.WriteFile(p, want, 0600); err != nil {
		t.Fatal(err)
	}
	check := refreshEnvironmentCleanupProtection(root)
	got, _ := os.ReadFile(p)
	if check.MarkerReady || check.Code != "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED" || !bytes.Equal(want, got) {
		t.Fatal("unknown marker was accepted or replaced")
	}
}

func TestEnvironmentCleanupUnownedAndLinkedRootsNeverReceiveFiles(t *testing.T) {
	unowned := testDirectory(t)
	check := refreshEnvironmentCleanupProtection(unowned)
	if check.OwnedRootVerified || check.Code != "CLEANUP_OWNED_REAL_ENVIRONMENT_REQUIRED" {
		t.Fatal("unowned path was accepted")
	}
	for name := range environmentCleanupFiles() {
		if _, err := os.Lstat(filepath.Join(unowned, name)); !os.IsNotExist(err) {
			t.Fatal("protection was created in an unowned path")
		}
	}
	target := cleanupOwnedFixture(t)
	alias := filepath.Join(unowned, "linked-environment")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal("cannot exercise required link rejection fixture", err)
	}
	check = refreshEnvironmentCleanupProtection(alias)
	if check.OwnedRootVerified {
		t.Fatal("link alias root was accepted")
	}
	for name := range environmentCleanupFiles() {
		if _, err := os.Lstat(filepath.Join(target, name)); !os.IsNotExist(err) {
			t.Fatal("link alias caused writes in its target")
		}
	}
}

func TestEnvironmentCleanupLinkedMarkerCannotTouchOutsideFile(t *testing.T) {
	root := cleanupOwnedFixture(t)
	outside := filepath.Join(testDirectory(t), "customer-notes.txt")
	want := []byte("OUTSIDE_CUSTOMER_DOCUMENT_CANARY")
	if err := os.WriteFile(outside, want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, environmentCleanupMarkerName)); err != nil {
		t.Fatal("cannot exercise required marker link fixture", err)
	}
	check := refreshEnvironmentCleanupProtection(root)
	got, _ := os.ReadFile(outside)
	if check.MarkerReady || check.Code != "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED" || !bytes.Equal(got, want) {
		t.Fatal("linked marker was followed or outside file was changed")
	}
}

func TestEnvironmentCleanupConcurrentAndRepeatedRefreshIsIdempotent(t *testing.T) {
	root := cleanupOwnedFixture(t)
	var workers sync.WaitGroup
	results := make(chan EnvironmentCleanupSummary, 8)
	for index := 0; index < 8; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			results <- refreshEnvironmentCleanupProtection(root)
		}()
	}
	workers.Wait()
	close(results)
	for result := range results {
		if result.Status != "READY" {
			t.Fatal("concurrent initialization lost protection", result.Code)
		}
	}
	for name, want := range environmentCleanupFiles() {
		p := filepath.Join(root, name)
		before, _ := os.Stat(p)
		refreshEnvironmentCleanupProtection(root)
		after, _ := os.Stat(p)
		got, _ := os.ReadFile(p)
		if !os.SameFile(before, after) || before.ModTime() != after.ModTime() || !bytes.Equal(got, want) {
			t.Fatal("normal refresh rewrote an existing protection file")
		}
	}
}

func TestEnvironmentCleanupExistingInstallRepairPreservesRuntimeAndReceipt(t *testing.T) {
	root, receipt := fixtureEnvironment(t)
	before, err := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Delete only these exact test-created files to simulate a pre-marker install.
	for name := range environmentCleanupFiles() {
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	next, err := installEnvironment(root, receipt.Runtime)
	after, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if err != nil || next.Runtime != receipt.Runtime || !bytes.Equal(before, after) || environmentCleanupSummary(root).Status != "READY" {
		t.Fatal("normal installation repair changed runtime/receipt or missed protection", err)
	}
}

func TestEnvironmentCleanupSettingsLoadRepairsMissingMarkerWithoutInventingSettings(t *testing.T) {
	root := cleanupOwnedFixture(t)
	if _, err := loadEnvironmentSettings(root); err == nil {
		t.Fatal("missing settings were invented")
	}
	if environmentCleanupSummary(root).Status != "READY" {
		t.Fatal("normal settings load did not add missing owned protection")
	}
	if _, err := os.Lstat(filepath.Join(root, "environment-settings.sealed")); !os.IsNotExist(err) {
		t.Fatal("cleanup refresh created settings or login context")
	}
}

func TestEnvironmentCleanupConflictDoesNotBreakInstallAndStopsUnsafeRemoval(t *testing.T) {
	root, receipt := fixtureEnvironment(t)
	p := filepath.Join(root, environmentCleanupAgentsName)
	want := []byte("CUSTOMER_EDITED_AGENTS_KEEP_ME")
	if err := os.WriteFile(p, want, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := installEnvironment(root, receipt.Runtime); err != nil {
		t.Fatal("cleanup warning broke an otherwise working installation", err)
	}
	if _, err := removeEnvironment(root); err == nil || err.Error() != "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED" {
		t.Fatal("removal did not preserve the conflicting customer instruction file")
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, want) {
		t.Fatal("conflict handling changed a customer instruction file")
	}
}
