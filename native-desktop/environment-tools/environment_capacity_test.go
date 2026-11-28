package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	capacity "hongai.local/native-capacity"
)

func runtimeCapacityFixture(t *testing.T, options environmentRuntimeCopyOptions) (string, string, EnvironmentReceipt) {
	t.Helper()
	base := testDirectory(t)
	root := filepath.Join(base, "HONG AI 专用环境")
	source := filepath.Join(base, "HONG AI runtime fixture")
	if err := os.WriteFile(source, []byte("HONGAI_SYNTHETIC_RUNTIME_CAPACITY_V1"), 0700); err != nil {
		t.Fatal(err)
	}
	receipt, err := installEnvironmentWithRuntimeCopy(root, source, options)
	if err != nil {
		t.Fatal(err)
	}
	return root, source, receipt
}

func openFixtureCapacity(t *testing.T, root string, options capacity.Options) *capacity.Ledger {
	t.Helper()
	binding, err := loadEnvironmentCapacityBinding(root)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := capacity.Open(binding.ControlRoot, options)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

func lowRuntimeSpace(string) (capacity.Space, error) {
	return capacity.Space{AvailableBytes: 1, AllocationUnit: 4096, VolumeKey: "SYNTHETIC_LOW_SPACE"}, nil
}

func TestEnvironmentRuntimeCopyHasRealSharedLedgerAndNarrowScope(t *testing.T) {
	root, source, receipt := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	if receipt.RuntimeCapacity == nil || receipt.RuntimeCapacity.Scope != "RUNTIME_COPY" ||
		receipt.RuntimeCapacity.SourceSHA256 != receipt.RuntimeSHA || receipt.RuntimeCapacity.PayloadBytes == 0 ||
		receipt.RuntimeCapacity.FullDeploymentMeasured || receipt.RuntimeCapacity.InstalledWritersIntegrated {
		t.Fatal("runtime copy was not guarded or claimed unsupported complete writer coverage")
	}
	actual, err := readRuntimeBytes(receipt.Runtime)
	if err != nil || digest(actual) != receipt.RuntimeSHA {
		t.Fatal("actual copied runtime not matched to receipt")
	}
	ledger := openFixtureCapacity(t, root, capacity.Options{})
	m := ledger.PrivateManifest()
	if len(m.Resources) != 2 || m.LedgerID != receipt.RuntimeCapacity.LedgerID || samePath(m.ControlRoot, root) ||
		environmentPathInside(root, m.ControlRoot) || !samePath(filepath.Dir(m.ControlRoot), filepath.Dir(root)) {
		t.Fatal("dedicated data/source/control catalog was not physical and separate")
	}
	for _, entry := range m.Exclusions {
		if entry.Mode != "POLICY_OUTSIDE_CATALOG" || entry.Path != "" {
			t.Fatal("capacity adapter scanned or fabricated external installation absence")
		}
	}
	measurement := ledger.Measure(context.Background())
	if !measurement.CatalogComplete || !measurement.WithinDesignBudget || measurement.ActiveReservations != 0 ||
		measurement.FullDeploymentMeasured || measurement.InstalledWritersIntegrated || !measurement.PolicyOnlyExclusions {
		t.Fatal("real post-copy measurement was not complete within its narrow catalog")
	}
	var total uint64
	for _, resource := range measurement.Resources {
		if resource.ID != "control" {
			total += resource.LogicalBytes
		}
	}
	var dataBytes uint64
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			info, e := entry.Info()
			if e != nil {
				return e
			}
			dataBytes += uint64(info.Size())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sourceInfo, _ := os.Stat(source)
	if total != dataBytes+uint64(sourceInfo.Size()) {
		t.Fatal("source or shared runtime/data bytes were counted twice or omitted")
	}
}

func TestEnvironmentRuntimeSourceInsideDataIsColocatedAndCountedOnce(t *testing.T) {
	base := testDirectory(t)
	root := filepath.Join(base, "owned-environment")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveEnvironmentOwner(root); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(root, "runtime-seed")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	name := "hongai-environment"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	source := filepath.Join(stage, name)
	if err := os.WriteFile(source, []byte("HONGAI_SYNTHETIC_COLOCATED_SOURCE"), 0700); err != nil {
		t.Fatal(err)
	}
	receipt, err := installEnvironment(root, source)
	if err != nil {
		t.Fatal(err)
	}
	ledger := openFixtureCapacity(t, root, capacity.Options{})
	m := ledger.PrivateManifest()
	if len(m.Resources) != 1 || m.Resources[0].Kind != "data" {
		t.Fatal("colocated program was also registered as overlapping program bytes")
	}
	for _, role := range m.Roles {
		if (role.Kind == "program" || role.Kind == "dependency" || role.Kind == "update" || role.Kind == "recovery") &&
			(role.Mode != "COLOCATED" || role.Evidence.SHA256 != receipt.RuntimeSHA) {
			t.Fatal("shared role lost actual initial source hash evidence")
		}
	}
	if r := ledger.Measure(context.Background()); !r.CatalogComplete || len(r.Resources) != 2 {
		t.Fatal("shared data catalog did not measure exactly once")
	}
}

func TestEnvironmentCapacityUnknownLedgerDoesNotBlockExistingSameRuntime(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	control, _ := environmentCapacityControlRoot(root)
	if err := os.WriteFile(filepath.Join(control, "unknown-support-marker"), []byte("SYNTHETIC_UNKNOWN_CONTROL"), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	got, err := installEnvironmentWithRuntimeCopy(root, old.Runtime,
		environmentRuntimeCopyOptions{Capacity: capacity.Options{SpaceProbe: lowRuntimeSpace}})
	if err != nil || got.Runtime != old.Runtime {
		t.Fatalf("new capacity issue prevented an existing verified runtime reopening: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("same runtime reopen altered installation receipt")
	}
}

func TestEnvironmentCapacityFailedNewCopyPreservesReceiptLauncherAndOldRuntime(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	beforeReceipt, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	launcherName := "HONGAI-Environment.command"
	if runtime.GOOS == "windows" {
		launcherName = "HONGAI-Environment.cmd"
	}
	beforeLauncher, _ := os.ReadFile(filepath.Join(root, launcherName))
	source := filepath.Join(filepath.Dir(root), "new-source-fixture")
	if err := os.WriteFile(source, []byte("HONGAI_SYNTHETIC_RUNTIME_CAPACITY_V2"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err := installEnvironmentWithRuntimeCopy(root, source,
		environmentRuntimeCopyOptions{Capacity: capacity.Options{SpaceProbe: lowRuntimeSpace}})
	if err == nil || !strings.Contains(err.Error(), "CAPACITY") || strings.Contains(err.Error(), "REBIND_REQUIRED") {
		t.Fatal("low-space source update copied a new runtime")
	}
	afterReceipt, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	afterLauncher, _ := os.ReadFile(filepath.Join(root, launcherName))
	actual, actualErr := readRuntimeBytes(old.Runtime)
	if !bytes.Equal(beforeReceipt, afterReceipt) || !bytes.Equal(beforeLauncher, afterLauncher) ||
		actualErr != nil || digest(actual) != old.RuntimeSHA {
		t.Fatal("failed runtime staging changed current installation or recovery runtime")
	}
	if got, e := installEnvironment(root, old.Runtime); e != nil || got.Runtime != old.Runtime {
		t.Fatal("existing verified runtime became unusable after capacity denial")
	}
}

func TestEnvironmentCapacityUnknownExistingSiblingIsNeverAdopted(t *testing.T) {
	base := testDirectory(t)
	root := filepath.Join(base, "owned-environment")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveEnvironmentOwner(root); err != nil {
		t.Fatal(err)
	}
	control, err := environmentCapacityControlRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(control, "customer-do-not-touch")
	if err = os.WriteFile(marker, []byte("SYNTHETIC_PREEXISTING_OWNER"), 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(base, "self-fixture")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	if _, err = installEnvironment(root, source); err == nil || err.Error() != "ENVIRONMENT_CAPACITY_UNKNOWN_EXISTING_CONTROL" {
		t.Fatalf("unknown sibling was adopted: %v", err)
	}
	if _, err = os.Stat(marker); err != nil {
		t.Fatal("unknown controller content was removed")
	}
	if _, err = os.Stat(filepath.Join(root, "environment-receipt.json")); !os.IsNotExist(err) {
		t.Fatal("denied bootstrap created installation receipt")
	}
}

func TestEnvironmentCapacityUnknownSpacePreventsBootstrapAndRetainsNoClaim(t *testing.T) {
	base := testDirectory(t)
	root := filepath.Join(base, "new-environment")
	source := filepath.Join(base, "runtime-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	options := environmentRuntimeCopyOptions{Capacity: capacity.Options{SpaceProbe: func(string) (capacity.Space, error) {
		return capacity.Space{}, errors.New("SYNTHETIC_SPACE_UNKNOWN")
	}}}
	if _, err := installEnvironmentWithRuntimeCopy(root, source, options); err == nil {
		t.Fatal("unknown free space initialized runtime capacity")
	}
	control, _ := environmentCapacityControlRoot(root)
	if _, err := os.Stat(control); !os.IsNotExist(err) {
		t.Fatal("failed preflight retained an empty directory that would block retry")
	}
	if _, err := os.Stat(filepath.Join(root, environmentCapacityBindingFile)); !os.IsNotExist(err) {
		t.Fatal("failed capacity preflight emitted an ownership binding")
	}
	if _, err := installEnvironment(root, source); err != nil {
		t.Fatalf("retry after an empty-controller preflight failure was blocked: %v", err)
	}
}

func TestEnvironmentCapacityFirstLowSpaceFailureCanRetryAfterSpaceRestored(t *testing.T) {
	base := testDirectory(t)
	root := filepath.Join(base, "retry-environment")
	source := filepath.Join(base, "runtime-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_LOW_SPACE_FIRST_BOOTSTRAP"), 0700)
	if _, err := installEnvironmentWithRuntimeCopy(root, source,
		environmentRuntimeCopyOptions{Capacity: capacity.Options{SpaceProbe: lowRuntimeSpace}}); err == nil || !strings.Contains(err.Error(), "FREE_TOO_LOW") {
		t.Fatalf("initial known low-space preflight was not a fixed refusal: %v", err)
	}
	control, _ := environmentCapacityControlRoot(root)
	if _, err := os.Stat(control); !os.IsNotExist(err) {
		t.Fatal("initial low-space refusal left a foreign-looking empty controller")
	}
	if _, err := installEnvironment(root, source); err != nil {
		t.Fatalf("restored space could not retry the same installation: %v", err)
	}
}

func TestEnvironmentCapacityBudgetRefusalPreservesExistingRecovery(t *testing.T) {
	budget := capacity.DefaultBudget()
	budget.MaximumBytes = 1 << 20
	options := environmentRuntimeCopyOptions{Budget: budget}
	root, _, old := runtimeCapacityFixture(t, options)
	before, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if err := os.WriteFile(filepath.Join(root, "synthetic-growing-data"), bytes.Repeat([]byte("x"), 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(root), "budget-update-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_BUDGET_UPDATE"), 0700)
	if _, err := installEnvironmentWithRuntimeCopy(root, source, options); err == nil || !strings.Contains(err.Error(), "BUDGET") {
		t.Fatal("over-budget update wrote a new runtime")
	}
	after, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("budget denial changed active receipt")
	}
	if actual, err := readRuntimeBytes(old.Runtime); err != nil || digest(actual) != old.RuntimeSHA {
		t.Fatal("budget denial removed or changed recovery runtime")
	}
	if _, err := installEnvironmentWithRuntimeCopy(root, old.Runtime, options); err != nil {
		t.Fatal("budget denial blocked existing installed runtime")
	}
}

func TestEnvironmentCapacityCorruptBindingIsNotRecreated(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	bad := []byte(`{"schema":"wrong-customer-binding"}`)
	if err := os.WriteFile(filepath.Join(root, environmentCapacityBindingFile), bad, 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(root), "new-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_NEW_RUNTIME"), 0700)
	if _, err := installEnvironment(root, source); err == nil || err.Error() != "ENVIRONMENT_CAPACITY_BINDING_INVALID" {
		t.Fatalf("corrupt binding was treated as new or recreated: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(root, environmentCapacityBindingFile))
	if !bytes.Equal(bad, after) {
		t.Fatal("corrupt binding was overwritten")
	}
	if _, err := installEnvironment(root, old.Runtime); err != nil {
		t.Fatal("unrelated capacity-binding fault blocked current verified runtime")
	}
}

func TestEnvironmentCapacityAliasesAndOversizedSourceNeverPublish(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	source := filepath.Join(filepath.Dir(root), "oversized-source")
	f, err := os.OpenFile(source, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(32<<20 + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if _, err = installEnvironment(root, source); err == nil || !strings.Contains(err.Error(), "RUNTIME_SIZE") {
		t.Fatalf("oversized runtime passed pre-copy bound: %v", err)
	}
	alias := filepath.Join(filepath.Dir(root), "environment-alias")
	if err = os.Symlink(root, alias); err != nil {
		// Some Windows accounts cannot create links. No link permissions are
		// changed; the existing platform suite covers denied-link behavior.
		t.Log("symlink creation unavailable; oversized-source rejection still verified")
		return
	}
	if _, err = installEnvironment(alias, old.Runtime); err == nil {
		t.Fatal("alias environment root bypassed the physical catalog")
	}
}

func TestEnvironmentCapacityBindingContainsNoClientOrCredentialInventory(t *testing.T) {
	root, _, _ := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	data, err := os.ReadFile(filepath.Join(root, environmentCapacityBindingFile))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if json.Unmarshal(data, &values) != nil || len(values) != 5 {
		t.Fatal("unexpected private binding shape")
	}
	for _, name := range []string{"schema", "root", "userId", "controlRoot", "ledgerId"} {
		if _, ok := values[name]; !ok {
			t.Fatal("private ownership binding omitted expected field")
		}
	}
}

func TestEnvironmentCapacityUpgradeRetainsDifferentSourceAndExistingTicket(t *testing.T) {
	root, oldSource, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	before := openFixtureCapacity(t, root, capacity.Options{})
	previous := before.PrivateManifest()
	held := []byte("SYNTHETIC_HELD_DATA_RESERVATION")
	ticket, _, err := before.Reserve(context.Background(), capacity.Plan{ResourceID: environmentCapacityDataResource,
		RelativePath: "held-fixture-data", Bytes: uint64(len(held)), SHA256: digest(held), Purpose: "DATA"})
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(root), "next-external-source")
	newBytes := []byte("HONGAI_SYNTHETIC_REAL_UPGRADE_V2")
	if err = os.WriteFile(source, newBytes, 0700); err != nil {
		t.Fatal(err)
	}
	installed, err := installEnvironment(root, source)
	if err != nil {
		t.Fatalf("different-path normal runtime upgrade failed: %v", err)
	}
	if installed.PreviousRuntime != old.Runtime || installed.Runtime == old.Runtime || installed.RuntimeSHA != digest(newBytes) {
		t.Fatal("new receipt failed to retain the actual old runtime")
	}
	actual, err := readRuntimeBytes(old.Runtime)
	if err != nil || digest(actual) != old.RuntimeSHA {
		t.Fatal("successful upgrade changed recovery runtime bytes")
	}
	after := openFixtureCapacity(t, root, capacity.Options{})
	next := after.PrivateManifest()
	if next.LedgerID != previous.LedgerID || next.Revision != previous.Revision ||
		next.ProgramBindingRevision != previous.ProgramBindingRevision+1 || len(next.ProgramBindingHistory) != 1 {
		t.Fatal("normal update reset ledger/ticket revision or lost source audit")
	}
	retainedCount := 0
	for _, resource := range next.Resources {
		if samePath(resource.Path, oldSource) {
			if resource.Kind != "program" || resource.Mode != "FILE" || !resource.RetainedOldVersion || resource.ExpectedSHA256 != old.RuntimeSHA {
				t.Fatal("old source was no longer hash-registered as retained actual bytes")
			}
			retainedCount++
		}
	}
	if retainedCount != 1 {
		t.Fatal("old source was omitted or double-counted")
	}
	measurement := after.Measure(context.Background())
	if !measurement.CatalogComplete || measurement.ActiveReservations != 1 || measurement.OutstandingReservedBytes == 0 ||
		measurement.RetainedOldVersionBytes < uint64(len(actual)) {
		t.Fatal("upgrade lost held reservation or retained source peak")
	}
	if _, err = before.CopyNew(context.Background(), ticket.ID, bytes.NewReader(held)); err == nil {
		t.Fatal("stale pre-CAS ledger instance remained writable")
	}
	if _, err = after.CopyNew(context.Background(), ticket.ID, bytes.NewReader(held)); err != nil {
		t.Fatalf("same ticket was not preserved through normal source rebind: %v", err)
	}
}

func TestEnvironmentCapacitySamePathSourceUpdateKeepsRealOldRuntime(t *testing.T) {
	root, source, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	before := openFixtureCapacity(t, root, capacity.Options{}).PrivateManifest()
	newBytes := []byte("HONGAI_SYNTHETIC_SAME_PATH_NEW_RELEASE")
	if err := os.WriteFile(source, newBytes, 0700); err != nil {
		t.Fatal(err)
	}
	selectedSource := source
	if runtime.GOOS == "windows" {
		selectedSource = strings.ToUpper(source)
	}
	next, err := installEnvironment(root, selectedSource)
	if err != nil {
		t.Fatalf("normal replacement of external source failed: %v", err)
	}
	ledger := openFixtureCapacity(t, root, capacity.Options{})
	manifest := ledger.PrivateManifest()
	if manifest.LedgerID != before.LedgerID || manifest.Revision != before.Revision || len(manifest.Resources) != 2 {
		t.Fatal("same-path upgrade rebuilt ledger or registered duplicate source")
	}
	if next.RuntimeSHA != digest(newBytes) || next.PreviousRuntime != old.Runtime {
		t.Fatal("same-path update did not preserve exact previous runtime receipt")
	}
	if actual, e := readRuntimeBytes(old.Runtime); e != nil || digest(actual) != old.RuntimeSHA {
		t.Fatal("same-path source replacement modified installed old runtime")
	}
	if r := ledger.Measure(context.Background()); !r.CatalogComplete || r.CurrentLogicalBytes < uint64(len(newBytes)*2) {
		t.Fatal("post-update actual data/source bytes omitted")
	}
}

func TestEnvironmentCapacityHistoricalSourcePromotionDoesNotDoubleCount(t *testing.T) {
	root, originalSource, original := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	secondSource := filepath.Join(filepath.Dir(root), "second-source")
	if err := os.WriteFile(secondSource, []byte("HONGAI_SYNTHETIC_SECOND_RELEASE"), 0700); err != nil {
		t.Fatal(err)
	}
	second, err := installEnvironment(root, secondSource)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := installEnvironment(root, originalSource)
	if err != nil || restored.RuntimeSHA != original.RuntimeSHA || restored.PreviousRuntime != second.Runtime {
		t.Fatalf("verified historical external source could not be promoted: %v", err)
	}
	ledger := openFixtureCapacity(t, root, capacity.Options{})
	m := ledger.PrivateManifest()
	if len(m.ProgramBindingHistory) != 2 || m.ProgramBindingHistory[1].PromotedResourceID == "" || len(m.Resources) != 3 {
		t.Fatal("history promotion retained duplicate physical FILE registrations")
	}
	seen := map[string]bool{}
	for _, resource := range m.Resources {
		key := resource.Path
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if seen[key] {
			t.Fatal("same physical source path was counted twice after promotion")
		}
		seen[key] = true
	}
	if r := ledger.Measure(context.Background()); !r.CatalogComplete || !r.WithinDesignBudget {
		t.Fatal("historical-source promotion broke subsequent actual measurement")
	}
}

func TestEnvironmentCapacityUpgradeRejectsChangedPriorRuntimeWithoutRebinding(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	before := openFixtureCapacity(t, root, capacity.Options{}).ManifestDigest()
	if err := os.WriteFile(old.Runtime, []byte("SYNTHETIC_CHANGED_INSTALLED_RUNTIME"), 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(root), "new-source-for-invalid-prior")
	_ = os.WriteFile(source, []byte("HONGAI_SYNTHETIC_NEW_RELEASE"), 0700)
	if _, err := installEnvironment(root, source); err == nil || err.Error() != "INSTALLED_ENVIRONMENT_RUNTIME_CHANGED" {
		t.Fatalf("invalid prior runtime was accepted as source rebind evidence: %v", err)
	}
	if current := openFixtureCapacity(t, root, capacity.Options{}).ManifestDigest(); current != before {
		t.Fatal("invalid prior runtime still rewrote the capacity manifest")
	}
}

func TestEnvironmentCleanupKnownR2UpgradePreservesSettingsAndReceipt(t *testing.T) {
	root, _, _ := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	if err := saveEnvironmentSettings(root, fixtureSettings()); err != nil {
		t.Fatal(err)
	}
	beforeSettings, _ := os.ReadFile(filepath.Join(root, "environment-settings.sealed"))
	beforeReceipt, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	for name, hash := range environmentCleanupR2SHA256 {
		data, err := os.ReadFile(filepath.Join("testdata", "cleanup-r2", name))
		if err != nil || digest(data) != hash {
			t.Fatal("known r2 source fixture/hash no longer matches archived release bytes")
		}
		if err = os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if summary := refreshEnvironmentCleanupProtection(root); summary.Status != "READY" || summary.Revision != environmentCleanupRevision {
		t.Fatal("known exact r2 product documents required manual conflict repair")
	}
	for name, data := range environmentCleanupFiles() {
		actual, _ := os.ReadFile(filepath.Join(root, name))
		if !bytes.Equal(actual, data) {
			t.Fatal("known r2 protection document did not migrate to current exact bytes")
		}
	}
	afterSettings, _ := os.ReadFile(filepath.Join(root, "environment-settings.sealed"))
	afterReceipt, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if !bytes.Equal(beforeSettings, afterSettings) || !bytes.Equal(beforeReceipt, afterReceipt) {
		t.Fatal("cleanup-document compatibility migration changed settings or runtime receipt")
	}
}

func TestEnvironmentCleanupModifiedR2OrCustomerAgentsRemainUntouched(t *testing.T) {
	root, _, _ := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	old, err := os.ReadFile(filepath.Join("testdata", "cleanup-r2", environmentCleanupAgentsName))
	if err != nil {
		t.Fatal(err)
	}
	want := append(old, []byte("\nCUSTOMER_ADDED_KEEP_THIS_INSTRUCTION\n")...)
	if err = os.WriteFile(filepath.Join(root, environmentCleanupAgentsName), want, 0600); err != nil {
		t.Fatal(err)
	}
	if summary := refreshEnvironmentCleanupProtection(root); summary.Status == "READY" {
		t.Fatal("modified customer AGENTS was silently claimed as current product document")
	}
	actual, _ := os.ReadFile(filepath.Join(root, environmentCleanupAgentsName))
	if !bytes.Equal(actual, want) {
		t.Fatal("unknown customer modification was overwritten")
	}
}

func TestEnvironmentCleanupProtectsBootstrapWitnessAndSiblingLedger(t *testing.T) {
	policy := environmentCleanupPolicy()
	protected := map[string]bool{}
	for _, group := range policy.Groups {
		if group.ID == "CORE_PROTECTED" {
			for _, path := range group.Paths {
				protected[path] = true
			}
		}
	}
	if !protected[environmentCapacityBootstrapFile] || !protected[environmentCapacityBindingFile] {
		t.Fatal("capacity recovery identity or binding omitted from core protection list")
	}
	for _, text := range []string{environmentCleanupGuide, environmentCleanupAgents} {
		if !strings.Contains(text, environmentCapacityBootstrapFile) || !strings.Contains(text, environmentCapacityBindingFile) ||
			!strings.Contains(text, "同级") {
			t.Fatal("cleanup instructions omitted bootstrap proof or sibling-scope warning")
		}
	}
}

func preparedRuntimeBootstrap(t *testing.T) (string, string, *capacity.Ledger, capacity.BootstrapSpec) {
	t.Helper()
	base := testDirectory(t)
	root := filepath.Join(base, "bootstrap-environment")
	source := filepath.Join(base, "runtime-source")
	_ = os.WriteFile(source, []byte("HONGAI_SYNTHETIC_BOOTSTRAP_SOURCE"), 0700)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveEnvironmentOwner(root); err != nil {
		t.Fatal(err)
	}
	if err := secureEnvironmentDataRoot(root); err != nil {
		t.Fatal(err)
	}
	control, err := environmentCapacityControlRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	created, _ := os.Lstat(control)
	if err = verifyEnvironmentCapacityControl(root, control, true, created); err != nil {
		t.Fatal(err)
	}
	data, _ := readRuntimeBytes(source)
	m := environmentCapacityManifest(root, source, digest(data), environmentRuntimeCopyOptions{})
	m.LedgerID = randomName()
	spec := capacity.BootstrapSpec{DataResourceID: environmentCapacityDataResource,
		WitnessRelativePath: environmentCapacityBootstrapFile, ExpectedLedgerID: m.LedgerID, NewControlIdentity: created}
	ledger, state, err := capacity.CreateWithBootstrap(context.Background(), control, m, capacity.Options{}, spec)
	if err != nil || !state.InitializationCompleted {
		t.Fatalf("real file bootstrap fixture failed: %v", err)
	}
	return root, source, ledger, spec
}

func expectedRuntimeBinding(t *testing.T, root string, ledger *capacity.Ledger) []byte {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(environmentCapacityBinding{Schema: "hongai.environment-capacity-binding.v1", Root: root,
		UserID: u.Uid, ControlRoot: ledger.PrivateManifest().ControlRoot, LedgerID: ledger.PrivateManifest().LedgerID})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEnvironmentCapacityWitnessResumesSameInitializedOrPartialLedger(t *testing.T) {
	for _, mode := range []string{"BEFORE_BINDING", "PARTIAL_MANIFEST"} {
		t.Run(mode, func(t *testing.T) {
			root, source, before, _ := preparedRuntimeBootstrap(t)
			m := before.PrivateManifest()
			witness, _ := os.ReadFile(filepath.Join(root, environmentCapacityBootstrapFile))
			if mode == "PARTIAL_MANIFEST" {
				path := filepath.Join(m.ControlRoot, "manifest.json")
				original, err := os.ReadFile(path)
				if err != nil || len(original) < 160 {
					t.Fatal("incomplete manifest fixture")
				}
				// Fault injection touches only this fixture's exact owned file.
				if err = os.WriteFile(path, original[:137], 0600); err != nil {
					t.Fatal(err)
				}
			}
			installed, err := installEnvironment(root, source)
			if err != nil || installed.RuntimeCapacity == nil || installed.RuntimeCapacity.LedgerID != m.LedgerID {
				t.Fatalf("owned partial initialization did not resume the original ledger: %v", err)
			}
			after := openFixtureCapacity(t, root, capacity.Options{})
			witnessAfter, _ := os.ReadFile(filepath.Join(root, environmentCapacityBootstrapFile))
			if after.PrivateManifest().LedgerID != m.LedgerID || !bytes.Equal(witness, witnessAfter) {
				t.Fatal("initialization recovery reset its ledger or witness")
			}
		})
	}
}

// Child fault harness never launches an installed/official client. os.Exit(77)
// exercises real handle/OS-lock loss while retaining the original metadata ticket.
func TestEnvironmentCapacityBootstrapMetadataChildExitFixture(t *testing.T) {
	if os.Getenv("HONGAI_BOOTSTRAP_CRASH_FIXTURE") != "1" {
		return
	}
	control, id := os.Getenv("HONGAI_BOOTSTRAP_CONTROL"), os.Getenv("HONGAI_BOOTSTRAP_TICKET")
	ledger, err := capacity.Open(control, capacity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.CopyNew(context.Background(), id, &bootstrapCrashReader{})
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash fixture returned without forced process exit")
}

type bootstrapCrashReader struct{ emitted bool }

func (r *bootstrapCrashReader) Read(p []byte) (int, error) {
	if r.emitted {
		os.Exit(77)
	}
	r.emitted = true
	// The expected binding starts with this exact prefix in the parent fixture.
	return copy(p, []byte(`{"schema":"hongai.environment-capacity-binding.v1"`)), nil
}

func TestEnvironmentCapacityBindingResumesOriginalTicketAfterRealChildExit(t *testing.T) {
	root, source, before, _ := preparedRuntimeBootstrap(t)
	expected := expectedRuntimeBinding(t, root, before)
	m := before.PrivateManifest()
	plan := capacity.Plan{ResourceID: environmentCapacityDataResource, RelativePath: environmentCapacityBindingFile,
		Bytes: uint64(len(expected)), SHA256: digest(expected), Purpose: "DATA"}
	ticket, _, err := before.Reserve(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binary, "-test.run=^TestEnvironmentCapacityBootstrapMetadataChildExitFixture$")
	child.Env = mergedEnvironment(os.Environ(), map[string]string{"HONGAI_BOOTSTRAP_CRASH_FIXTURE": "1",
		"HONGAI_BOOTSTRAP_CONTROL": m.ControlRoot, "HONGAI_BOOTSTRAP_TICKET": ticket.ID}, runtime.GOOS == "windows")
	if err = child.Run(); err == nil || child.ProcessState == nil || child.ProcessState.ExitCode() != 77 {
		t.Fatal("metadata child did not stop at the actual partial-write boundary")
	}
	if _, err = os.Stat(filepath.Join(root, ".hongai-capacity-stage-"+ticket.ID)); err != nil {
		t.Fatal("crash fixture did not leave the original identified stage")
	}
	installed, err := installEnvironment(root, source)
	if err != nil || installed.RuntimeCapacity == nil || installed.RuntimeCapacity.LedgerID != m.LedgerID {
		t.Fatalf("metadata original ticket was not resumed through production install: %v", err)
	}
	actual, _ := os.ReadFile(filepath.Join(root, environmentCapacityBindingFile))
	after := openFixtureCapacity(t, root, capacity.Options{})
	if !bytes.Equal(expected, actual) || after.PrivateManifest().LedgerID != m.LedgerID || after.Measure(context.Background()).ActiveReservations != 0 {
		t.Fatal("metadata recovery changed expected payload, reset ledger or left the old ticket unresolved")
	}
}

func TestEnvironmentCapacityMissingWitnessDoesNotResetOrBlockCurrentRuntime(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	path := filepath.Join(root, environmentCapacityBootstrapFile)
	data, _ := os.ReadFile(path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(root), "new-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_NEW_SOURCE_AFTER_WITNESS_LOSS"), 0700)
	if _, err := installEnvironment(root, source); err == nil || err.Error() != "ENVIRONMENT_CAPACITY_BOOTSTRAP_MISSING_REVIEW_REQUIRED" {
		t.Fatalf("missing recovery identity was silently recreated: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("missing witness was invented")
	}
	if _, err := installEnvironment(root, old.Runtime); err != nil {
		t.Fatal("missing witness blocked an existing verified runtime")
	}
	// Restore only this exact test-created fixture before cleanup assertions.
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentCapacitySharedRootDeniedBeforeOwnerOrACLWrites(t *testing.T) {
	base := testDirectory(t)
	source := filepath.Join(base, "source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	for _, name := range []string{"Desktop", "Downloads", "Documents", "Applications", "Program Files"} {
		root := filepath.Join(base, name)
		if err := os.Mkdir(root, 0750); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Lstat(root)
		if _, err := installEnvironment(root, source); err == nil || err.Error() != "DEDICATED_ENVIRONMENT_DIRECTORY_REQUIRED" {
			t.Fatalf("shared root was not refused before installation: %s %v", name, err)
		}
		after, _ := os.Lstat(root)
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 0 || !os.SameFile(before, after) || before.Mode() != after.Mode() {
			t.Fatal("shared root refusal changed directory or created ownership/protection metadata")
		}
	}
}

func fixtureConfiguredHome(t *testing.T, home string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	} else {
		t.Setenv("HOME", home)
	}
}

func TestEnvironmentCapacityConfiguredHomePhysicalIdentityIsRejected(t *testing.T) {
	base := testDirectory(t)
	home := filepath.Join(base, "HONG AI 自定义 Home")
	if err := os.Mkdir(home, 0750); err != nil {
		t.Fatal(err)
	}
	fixtureConfiguredHome(t, home)
	if err := environmentNewRootHomeIdentityCheck(home); err == nil || err.Error() != "DEDICATED_ENVIRONMENT_DIRECTORY_REQUIRED" {
		t.Fatal("physical identity equality did not reject a custom home outside Users/home")
	}
	source := filepath.Join(base, "own-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	before, _ := os.Lstat(home)
	alias := filepath.Join(base, "hong ai 自定义 home")
	if info, err := os.Stat(alias); err == nil && os.SameFile(before, info) {
		// Actual case-insensitive fixture identity, never the real customer's home.
		if _, err := installEnvironment(alias, source); err == nil || err.Error() != "DEDICATED_ENVIRONMENT_DIRECTORY_REQUIRED" {
			t.Fatalf("home case alias reached ownership/ACL installation: %v", err)
		}
	} else {
		t.Log("native fixture volume has no case alias; direct physical equality guard still verified")
	}
	after, _ := os.Lstat(home)
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatal("configured-home refusal created metadata or changed directory permissions")
	}
}

func TestEnvironmentCapacityUnknownHomeIdentityFailsBeforeOwnership(t *testing.T) {
	base := testDirectory(t)
	fixtureConfiguredHome(t, filepath.Join(base, "missing-configured-home"))
	root := filepath.Join(base, "own-environment")
	source := filepath.Join(base, "own-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	if _, err := installEnvironment(root, source); err == nil || err.Error() != "ENVIRONMENT_HOME_IDENTITY_UNAVAILABLE" {
		t.Fatalf("unknown configured home identity was treated as safe: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("unknown home check left ownership, lock or protection writes")
	}
}

func TestEnvironmentCapacityVerifiedLegacyHomeRootKeepsCurrentRuntime(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	fixtureConfiguredHome(t, root)
	before, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	got, err := installEnvironment(root, old.Runtime)
	if err != nil || got.Runtime != old.Runtime {
		t.Fatal("new home admission policy blocked a verified existing runtime")
	}
	after, _ := os.ReadFile(filepath.Join(root, "environment-receipt.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("legacy same-runtime reuse rewrote the install receipt")
	}
}
