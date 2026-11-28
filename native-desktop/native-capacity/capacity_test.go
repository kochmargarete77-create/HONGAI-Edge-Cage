package capacity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixtureLocation struct {
	base, root                 string
	baseIdentity, rootIdentity os.FileInfo
}

// Resolve an existing explicit directory only. The caller, not this helper,
// must create HONGAI_TEST_ROOT so setup never follows an unknown MkdirAll parent.
func canonicalFixtureDirectory(path string) (string, os.FileInfo, error) {
	absolute, err := cleanAbsolute(path)
	if err != nil {
		return "", nil, failure("FIXTURE_ABSOLUTE_EXISTING_DIRECTORY_REQUIRED")
	}
	if os.PathSeparator == '\\' && strings.EqualFold(filepath.VolumeName(absolute), "C:") {
		return "", nil, failure("FIXTURE_C_DRIVE_REJECTED")
	}
	before, err := checkedPath(absolute, true)
	if err != nil {
		return "", nil, failure("FIXTURE_LINK_OR_UNKNOWN_DIRECTORY_REJECTED")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", nil, failure("FIXTURE_RESOLUTION_FAILED")
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", nil, failure("FIXTURE_RESOLUTION_FAILED")
	}
	resolved = filepath.Clean(resolved)
	if os.PathSeparator == '\\' && strings.EqualFold(filepath.VolumeName(resolved), "C:") {
		return "", nil, failure("FIXTURE_C_DRIVE_REJECTED")
	}
	after, err := checkedPath(resolved, true)
	if err != nil || !os.SameFile(before, after) {
		return "", nil, failure("FIXTURE_DIRECTORY_IDENTITY_CHANGED")
	}
	return resolved, after, nil
}

func fixtureCleanupTarget(location fixtureLocation) (string, error) {
	base, baseInfo, err := canonicalFixtureDirectory(location.base)
	if err != nil {
		return "", err
	}
	root, rootInfo, err := canonicalFixtureDirectory(location.root)
	if err != nil {
		return "", err
	}
	if pathKey(base) != pathKey(location.base) || pathKey(root) != pathKey(location.root) || !os.SameFile(location.baseIdentity, baseInfo) || !os.SameFile(location.rootIdentity, rootInfo) {
		return "", failure("FIXTURE_CLEANUP_IDENTITY_CHANGED_RETAIN_FILES")
	}
	if pathKey(filepath.Dir(root)) != pathKey(base) || !strings.HasPrefix(filepath.Base(root), "capacity-") {
		return "", failure("FIXTURE_CLEANUP_NOT_OWNED_DIRECT_CHILD")
	}
	relative, err := filepath.Rel(base, root)
	if err != nil || filepath.IsAbs(relative) || relative == "." || relative == ".." || strings.ContainsAny(relative, "/\\") {
		return "", failure("FIXTURE_CLEANUP_RESOLVED_TARGET_ESCAPES_TEST_ROOT")
	}
	// Recheck the exact final target after resolution and containment checks.
	final, err := checkedPath(root, true)
	if err != nil || !os.SameFile(location.rootIdentity, final) {
		return "", failure("FIXTURE_CLEANUP_TARGET_CHANGED_RETAIN_FILES")
	}
	return root, nil
}

// Fixtures never use testing.T.TempDir(), whose default could be the C drive.
func fixtureRoot(t *testing.T) string {
	t.Helper()
	base, baseIdentity, err := canonicalFixtureDirectory(os.Getenv("HONGAI_TEST_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := os.MkdirTemp(base, "capacity-")
	if err != nil {
		t.Fatal(err)
	}
	root, rootIdentity, err := canonicalFixtureDirectory(created)
	if err != nil {
		t.Fatal(err)
	}
	location := fixtureLocation{base, root, baseIdentity, rootIdentity}
	if _, err = fixtureCleanupTarget(location); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		target, err := fixtureCleanupTarget(location)
		if err != nil {
			t.Error(err)
			return
		}
		// target is resolved, retains its creation identity, and is still a
		// non-reparse direct child of the original canonical test root.
		if err = os.RemoveAll(target); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestFixtureCleanupRefusesReplacedLinkedOrEscapingTargets(t *testing.T) {
	for _, which := range []string{"valid", "replaced-root", "replaced-base", "linked-root", "outside-base"} {
		t.Run(which, func(t *testing.T) {
			outer := fixtureRoot(t)
			base := filepath.Join(outer, "explicit-test-base")
			if err := os.Mkdir(base, 0700); err != nil {
				t.Fatal(err)
			}
			base, baseIdentity, err := canonicalFixtureDirectory(base)
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.MkdirTemp(base, "capacity-")
			if err != nil {
				t.Fatal(err)
			}
			root, rootIdentity, err := canonicalFixtureDirectory(root)
			if err != nil {
				t.Fatal(err)
			}
			location := fixtureLocation{base, root, baseIdentity, rootIdentity}
			sentinel := filepath.Join(root, "retained-sentinel")
			switch which {
			case "replaced-root":
				if err = os.Rename(root, root+"-old"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			case "replaced-base":
				if err = os.Rename(base, base+"-old"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(base, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			case "linked-root":
				if err = os.Rename(root, root+"-old"); err != nil {
					t.Fatal(err)
				}
				other := filepath.Join(outer, "unrelated-root")
				if err = os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(other, root); err != nil {
					t.Skip("fixture token cannot create symlink")
				}
				sentinel = filepath.Join(other, "retained-sentinel")
			case "outside-base":
				other := filepath.Join(outer, "capacity-unrelated")
				if err = os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
				location.root, location.rootIdentity, err = canonicalFixtureDirectory(other)
				if err != nil {
					t.Fatal(err)
				}
				sentinel = filepath.Join(other, "retained-sentinel")
			}
			mustWrite(t, sentinel, []byte("retain on rejected cleanup"))
			target, err := fixtureCleanupTarget(location)
			if which == "valid" {
				if err != nil || pathKey(target) != pathKey(root) {
					t.Fatal("valid owned target rejected", err)
				}
			} else if err == nil {
				t.Fatal("unsafe cleanup target accepted")
			}
			// Validation itself never removes either the replaced target or unrelated
			// data. The separately verified outer fixture owns this synthetic test.
			if b, e := os.ReadFile(sentinel); e != nil || string(b) != "retain on rejected cleanup" {
				t.Fatal("cleanup validation altered sentinel")
			}
		})
	}
	outer := fixtureRoot(t)
	if _, _, err := canonicalFixtureDirectory(filepath.Join(outer, "missing-parent", "missing-root")); err == nil {
		t.Fatal("missing fixture root accepted")
	}
	if _, err := os.Stat(filepath.Join(outer, "missing-parent")); !os.IsNotExist(err) {
		t.Fatal("setup created unknown parent")
	}
	if os.PathSeparator == '\\' {
		if _, _, err := canonicalFixtureDirectory(`C:\Windows`); err == nil {
			t.Fatal("C drive fixture accepted")
		}
	}
}

func mustWrite(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	base, control, program, data, update, recovery, business string
	manifest                                                 Manifest
	ledger                                                   *Ledger
}

func fixtureDeclaration(t *testing.T) fixture {
	t.Helper()
	f := fixture{base: fixtureRoot(t)}
	f.control = filepath.Join(f.base, "control")
	f.program = filepath.Join(f.base, "Downloads", "hongai.exe")
	f.data = filepath.Join(f.base, "product-data")
	f.update = filepath.Join(f.base, "product-update")
	f.recovery = filepath.Join(f.base, "product-recovery")
	f.business = filepath.Join(f.base, "customer-business")
	for _, p := range []string{f.control, filepath.Dir(f.program), f.data, f.update, f.recovery, f.business} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	program := []byte("fixture compiled program; no secret")
	mustWrite(t, f.program, program)
	mustWrite(t, filepath.Join(f.data, "existing.bin"), []byte("existing product state"))
	mustWrite(t, filepath.Join(f.recovery, "keep.bin"), []byte("never automatically delete recovery"))
	mustWrite(t, filepath.Join(f.business, "PRIVATE-CUSTOMER-FILE"), []byte("never scan or report this project"))
	e := Evidence{ID: "fixture-build", SHA256: digest([]byte("reviewed fixture build"))}
	f.manifest = Manifest{Resources: []Resource{
		{ID: "program", Kind: "program", Path: f.program, Mode: "FILE", ExpectedSHA256: digest(program), Evidence: e},
		{ID: "state", Kind: "data", Path: f.data, Mode: "DIRECTORY", Dedicated: true, Writable: true, Evidence: e},
		{ID: "updates", Kind: "update", Path: f.update, Mode: "DIRECTORY", Dedicated: true, Writable: true, Evidence: e},
		{ID: "backups", Kind: "recovery", Path: f.recovery, Mode: "DIRECTORY", Dedicated: true, Writable: true, RetainedOldVersion: true, Evidence: e},
	}, Roles: []Role{
		{Kind: "program", Mode: "RESOURCE", Resources: []string{"program"}},
		{Kind: "dependency", Mode: "EMBEDDED", Resources: []string{"program"}, Evidence: e},
		{Kind: "data", Mode: "RESOURCE", Resources: []string{"state"}},
		{Kind: "cache", Mode: "NOT_USED_BY_BUILD", Evidence: e},
		{Kind: "update", Mode: "RESOURCE", Resources: []string{"updates"}},
		{Kind: "recovery", Mode: "RESOURCE", Resources: []string{"backups"}},
	}, Exclusions: []Exclusion{
		{Kind: "official_claude", Mode: "NOT_INSTALLED", Evidence: e},
		{Kind: "business_project", Mode: "OUTSIDE_CATALOG", Path: f.business, Evidence: e},
	}}
	return f
}

func newFixture(t *testing.T, o Options) fixture {
	t.Helper()
	f := fixtureDeclaration(t)
	var err error
	f.ledger, err = Create(f.control, f.manifest, o)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func planFor(name string, b []byte) Plan {
	return Plan{"state", name, uint64(len(b)), digest(b), "DATA"}
}
func validReport(t *testing.T, l *Ledger) Report {
	t.Helper()
	r := l.Measure(context.Background())
	if !r.CatalogComplete || !r.WithinDesignBudget {
		t.Fatalf("measurement not valid: %#v", r.Findings)
	}
	return r
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("operation unexpectedly succeeded")
	}
}

func TestCatalogMeasuresRealFilesAndNoSharedParent(t *testing.T) {
	f := newFixture(t, Options{})
	// An unrelated hard-linked sibling makes a parent scan fail. FILE resources
	// must inspect exactly their registered file, not this shared Downloads root.
	sibling := filepath.Join(filepath.Dir(f.program), "unregistered-sibling")
	mustWrite(t, sibling, bytes.Repeat([]byte("x"), 50000))
	if err := os.Link(sibling, sibling+"-link"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(f.control, "manifest.json"))
	r := validReport(t, f.ledger)
	if len(r.Resources) != 5 || len(r.Roles) != 6 || r.RetainedOldVersionBytes == 0 {
		t.Fatalf("catalog accounting missing: %+v", r)
	}
	var logical, allocated, charged uint64
	for _, u := range r.Resources {
		if u.Status != "MEASURED" {
			t.Fatal(u)
		}
		logical += u.LogicalBytes
		allocated += u.AllocatedBytes
		charged += u.ChargedBytes
		if u.ID == "program" && u.Files != 1 {
			t.Fatal("single file scanned siblings")
		}
	}
	if logical != r.CurrentLogicalBytes || allocated != r.CurrentAllocatedBytes || charged != r.StableChargedBytes || r.ProjectedUpdatePeakBytes != charged {
		t.Fatal("inconsistent totals")
	}
	if r.FullDeploymentMeasured || r.InstalledWritersIntegrated || r.OSHardQuotaEnforced || r.ExternalWritesIntercepted || r.PowerLossDurabilityAccepted || r.DirectoryMetadataIncluded {
		t.Fatal("unsupported completion claim")
	}
	if !r.OfficialClaudeExcluded || !r.BusinessProjectsExcluded || !r.Budget.NoMinimumOccupancyRequired || !r.Budget.SmallerWhenCompletePreferred {
		t.Fatal("scope missing")
	}
	projection, _ := json.Marshal(r)
	for _, secret := range []string{f.base, "PRIVATE-CUSTOMER-FILE", "existing.bin", f.program, "customer-business", "VolumeKey"} {
		if bytes.Contains(projection, []byte(secret)) {
			t.Fatalf("projection contains local path or project detail: %q", secret)
		}
	}
	after, _ := os.ReadFile(filepath.Join(f.control, "manifest.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("read-only measurement modified catalog")
	}
	entries, _ := os.ReadDir(filepath.Join(f.control, "reservations"))
	if len(entries) != 0 {
		t.Fatal("measurement created reservations")
	}
	if data, _ := os.ReadFile(filepath.Join(f.business, "PRIVATE-CUSTOMER-FILE")); string(data) != "never scan or report this project" {
		t.Fatal("business project changed")
	}
}

func TestReservedCopyCommitAndUnusedCancellation(t *testing.T) {
	f := newFixture(t, Options{})
	body := bytes.Repeat([]byte("payload"), 2000)
	res, preview, err := f.ledger.Reserve(context.Background(), planFor("new.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	if res.PlannedAdditionalBytes != uint64(len(body)) || res.ProjectedUpdatePeakBytes <= preview.StableChargedBytes+uint64(len(body)) {
		t.Fatal("reservation omits record/transient peak")
	}
	r := validReport(t, f.ledger)
	if r.ActiveReservations != 1 || r.OutstandingReservedBytes <= res.ReservedBytes {
		t.Fatal("persistent reservation omits control transient")
	}
	result, err := f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "COMMITTED_NEW_FILE" || result.RecoveryAutomaticallyDeleted {
		t.Fatal(result)
	}
	actual, _ := os.ReadFile(filepath.Join(f.data, "new.bin"))
	if !bytes.Equal(actual, body) {
		t.Fatal("copied content differs")
	}
	r = validReport(t, f.ledger)
	if r.ActiveReservations != 0 {
		t.Fatal("successful copy retained ticket")
	}
	_, _, err = f.ledger.Reserve(context.Background(), planFor("new.bin", body))
	reject(t, err)
	res, _, err = f.ledger.Reserve(context.Background(), planFor("unused.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.CancelUnused(context.Background(), res.ID); err != nil {
		t.Fatal(err)
	}
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("unused ticket not released")
	}
}

func TestKnownFinalEOFLargeCopyKeepsActualAllocationWithinOriginalTicket(t *testing.T) {
	for _, size := range []int{65536, 65537, 15601152} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			f := newFixture(t, Options{})
			body := bytes.Repeat([]byte("P"), size)
			res, _, err := f.ledger.Reserve(context.Background(), planFor("large-native-payload.bin", body))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader(body)); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(filepath.Join(f.data, "large-native-payload.bin"))
			if err != nil {
				t.Fatal(err)
			}
			logical, allocated, err := fileFacts(file)
			file.Close()
			if err != nil || logical != uint64(size) || allocated > res.ReservedBytes {
				t.Fatal("actual copy exceeds its unchanged ticket", logical, allocated, res.ReservedBytes, err)
			}
			if validReport(t, f.ledger).ActiveReservations != 0 {
				t.Fatal("large copy did not reconcile")
			}
		})
	}
}

func coLocatedDeclaration(t *testing.T) fixture {
	t.Helper()
	f := fixtureDeclaration(t)
	e := f.manifest.Resources[1].Evidence
	for i := range f.manifest.Roles {
		r := &f.manifest.Roles[i]
		if r.Kind == "data" || r.Kind == "cache" || r.Kind == "update" || r.Kind == "recovery" {
			r.Mode = "COLOCATED"
			r.Resources = []string{"state"}
			r.Evidence = e
		}
	}
	for i := range f.manifest.Exclusions {
		f.manifest.Exclusions[i].Mode = "POLICY_OUTSIDE_CATALOG"
		f.manifest.Exclusions[i].Path = ""
	}
	return f
}

func TestCoLocatedRolesShareOnePhysicalBudgetAndAuthorizePurposes(t *testing.T) {
	f := coLocatedDeclaration(t)
	l, err := Create(f.control, f.manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := validReport(t, l)
	states := 0
	for _, u := range r.Resources {
		if u.ID == "state" {
			states++
			if u.Files != 1 {
				t.Fatal("shared data files miscounted")
			}
		}
	}
	if states != 1 {
		t.Fatal("shared directory counted repeatedly")
	}
	if r.RetainedOldVersionBreakdownKnown {
		t.Fatal("co-located backup bytes falsely classified separately")
	}
	body := []byte("shared physical resource")
	var reservations []Reservation
	for i, purpose := range []string{"DATA", "CACHE", "UPDATE_STAGING", "RECOVERY_BACKUP"} {
		p := planFor(fmt.Sprintf("co-located-%d.bin", i), body)
		p.Purpose = purpose
		res, _, e := l.Reserve(context.Background(), p)
		if e != nil {
			t.Fatal(purpose, e)
		}
		reservations = append(reservations, res)
	}
	r = validReport(t, l)
	if r.ActiveReservations != 4 || r.PlannedAdditionalBytes != uint64(len(body))*4 || r.ProjectedUpdatePeakBytes != r.StableChargedBytes+r.OutstandingReservedBytes {
		t.Fatal("co-located reservation peak duplicated or missing")
	}
	for _, res := range reservations {
		if _, err = l.CopyNew(context.Background(), res.ID, bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	r = validReport(t, l)
	if r.ActiveReservations != 0 {
		t.Fatal("co-located copies retained tickets")
	}
	for _, role := range r.Roles {
		if role.Mode == "COLOCATED" && role.IntegrityBasis != "SHARED_DATA_DIRECTORY_CAPACITY_ONLY_NOT_PROGRAM_HASH_ATTESTATION" {
			t.Fatal("shared capacity claimed program attestation")
		}
	}
}

func TestCoLocatedPurposeRequiresExplicitRoleNotRootKind(t *testing.T) {
	f := coLocatedDeclaration(t)
	for i := range f.manifest.Roles {
		r := &f.manifest.Roles[i]
		if r.Kind == "data" || r.Kind == "cache" {
			r.Mode = "NOT_USED_BY_BUILD"
			r.Resources = nil
		}
	}
	l, err := Create(f.control, f.manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("role authorization")
	for _, purpose := range []string{"DATA", "CACHE", "PROGRAM", "UNKNOWN"} {
		p := planFor("unauthorized-"+purpose+".bin", body)
		p.Purpose = purpose
		_, _, err = l.Reserve(context.Background(), p)
		reject(t, err)
	}
	p := planFor("explicit-update.bin", body)
	p.Purpose = "UPDATE_STAGING"
	res, _, err := l.Reserve(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.CancelUnused(context.Background(), res.ID); err != nil {
		t.Fatal(err)
	}
	if validReport(t, l).ActiveReservations != 0 {
		t.Fatal("unauthorized purpose created ticket")
	}
}

func TestCoLocatedDeclarationRejectsFileSharedRootAndMissingEvidence(t *testing.T) {
	for _, which := range []string{"file", "not-dedicated", "wrong-kind", "missing-evidence", "policy-with-path"} {
		t.Run(which, func(t *testing.T) {
			f := coLocatedDeclaration(t)
			switch which {
			case "file":
				for i := range f.manifest.Roles {
					if f.manifest.Roles[i].Kind == "update" {
						f.manifest.Roles[i].Resources = []string{"program"}
					}
				}
			case "not-dedicated":
				f.manifest.Resources[1].Dedicated = false
			case "wrong-kind":
				f.manifest.Resources[1].Kind = "update"
			case "missing-evidence":
				for i := range f.manifest.Roles {
					if f.manifest.Roles[i].Kind == "update" {
						f.manifest.Roles[i].Evidence = Evidence{}
					}
				}
			case "policy-with-path":
				f.manifest.Exclusions[0].Path = f.business
			}
			_, err := Create(f.control, f.manifest, Options{})
			reject(t, err)
			entries, _ := os.ReadDir(f.control)
			if len(entries) != 0 {
				t.Fatal("invalid co-location wrote metadata")
			}
		})
	}
}

func TestPolicyExclusionDoesNotAssertAbsenceEnumerateOrLeakRoots(t *testing.T) {
	f := coLocatedDeclaration(t)
	claude := filepath.Join(f.base, "official-claude-present-but-not-enumerated")
	if err := os.Mkdir(claude, 0700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(claude, "UNREGISTERED-CLAUDE-STATE"), []byte("not installed status must not be inferred"))
	l, err := Create(f.control, f.manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := validReport(t, l)
	if !r.PolicyOnlyExclusions || r.ExclusionPathsEnumerated || r.ExcludedResourceAbsenceVerified || r.FullDeploymentMeasured {
		t.Fatal("policy exclusion incorrectly claimed discovery or absence")
	}
	if len(r.Exclusions) != 2 {
		t.Fatal("missing exclusion scope")
	}
	for _, excluded := range r.Exclusions {
		if excluded.Mode != "POLICY_OUTSIDE_CATALOG" || excluded.ExplicitPathDeclared {
			t.Fatal("policy exclusion turned into explicit path or absence")
		}
	}
	projection, _ := json.Marshal(r)
	for _, private := range []string{f.base, f.control, f.program, f.business, claude, "UNREGISTERED-CLAUDE-STATE", "NOT_INSTALLED"} {
		if bytes.Contains(projection, []byte(private)) {
			t.Fatalf("policy projection leaks/asserts %q", private)
		}
	}
	if b, e := os.ReadFile(filepath.Join(claude, "UNREGISTERED-CLAUDE-STATE")); e != nil || string(b) != "not installed status must not be inferred" {
		t.Fatal("policy exclusion touched official data")
	}
}

func TestCoLocatedProgramRoleIsCapacityOnlyAndDoesNotRelaxFileHash(t *testing.T) {
	f := coLocatedDeclaration(t)
	for i := range f.manifest.Roles {
		r := &f.manifest.Roles[i]
		if r.Kind == "program" {
			r.Mode = "COLOCATED"
			r.Resources = []string{"state"}
			r.Evidence = f.manifest.Resources[1].Evidence
		}
	}
	l, err := Create(f.control, f.manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := validReport(t, l)
	found := false
	for _, role := range r.Roles {
		if role.Kind == "program" {
			found = true
			if role.Mode != "COLOCATED" || role.IntegrityBasis != "SHARED_DATA_DIRECTORY_CAPACITY_ONLY_NOT_PROGRAM_HASH_ATTESTATION" {
				t.Fatal("co-located program claimed integrity")
			}
		}
	}
	if !found {
		t.Fatal("program role absent")
	}
	mustWrite(t, f.program, []byte("registered immutable file hash changed"))
	if r = l.Measure(context.Background()); r.CatalogComplete || r.Status != "UNKNOWN" {
		t.Fatal("co-location relaxed immutable file hash check")
	}
}

func TestUnsafeDeclarations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fixture)
	}{
		{"reserved control ID", func(f *fixture) { f.manifest.Resources[0].ID = "control" }},
		{"resource overlap", func(f *fixture) { f.manifest.Resources[2].Path = filepath.Join(f.data, "child") }},
		{"exclusion overlap", func(f *fixture) { f.manifest.Exclusions[1].Path = f.data }},
		{"generic shared root", func(f *fixture) { f.manifest.Resources[1].Path = filepath.Dir(f.program) }},
		{"directory not dedicated", func(f *fixture) { f.manifest.Resources[1].Dedicated = false }},
		{"write program file", func(f *fixture) { f.manifest.Resources[0].Writable = true }},
		{"invent embedded directory", func(f *fixture) { f.manifest.Roles[1].Resources = []string{"state"} }},
		{"unused role no evidence", func(f *fixture) { f.manifest.Roles[3].Evidence = Evidence{} }},
		{"implicit exclusions", func(f *fixture) { f.manifest.Exclusions = nil }},
		{"invalid max budget", func(f *fixture) { f.manifest.Budget = DefaultBudget(); f.manifest.Budget.MaximumBytes = 20000000001 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureDeclaration(t)
			tc.mutate(&f)
			_, err := Create(f.control, f.manifest, Options{})
			reject(t, err)
			entries, _ := os.ReadDir(f.control)
			if len(entries) != 0 {
				t.Fatal("invalid declaration created ledger data")
			}
		})
	}
}

func TestUnknownMeasurementsRefuseWrites(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *fixture)
	}{
		{"missing registered root", func(t *testing.T, f *fixture) {
			if err := os.Rename(f.update, f.update+"-missing"); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing role", func(t *testing.T, f *fixture) { f.manifest.Roles = f.manifest.Roles[:5] }},
		{"program hash changed", func(t *testing.T, f *fixture) { mustWrite(t, f.program, []byte("changed program")) }},
		{"hardlink", func(t *testing.T, f *fixture) {
			if err := os.Link(filepath.Join(f.data, "existing.bin"), filepath.Join(f.data, "alias.bin")); err != nil {
				t.Fatal(err)
			}
		}},
		{"uncommitted metadata", func(t *testing.T, f *fixture) {
			mustWrite(t, filepath.Join(f.control, "reservations", "pending-abandoned"), []byte("partial"))
		}},
		{"unknown control file", func(t *testing.T, f *fixture) {
			mustWrite(t, filepath.Join(f.control, "unexpected"), []byte("unknown"))
		}},
		{"reservation duplicate JSON", func(t *testing.T, f *fixture) {
			b := []byte(`{"schema":"x","schema":"y"}`)
			b = append(b, bytes.Repeat([]byte(" "), recordBytes-len(b))...)
			mustWrite(t, filepath.Join(f.control, "reservations", "r-"+strings.Repeat("a", 32)+".json"), b)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureDeclaration(t)
			var err error
			f.ledger, err = Create(f.control, f.manifest, Options{})
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, &f)
			if tc.name == "missing role" {
				m := f.ledger.PrivateManifest()
				m.Roles = f.manifest.Roles
				b, _ := json.Marshal(m)
				mustWrite(t, filepath.Join(f.control, "manifest.json"), b)
				f.ledger, err = Open(f.control, Options{})
				if err != nil {
					t.Fatal(err)
				}
			}
			r := f.ledger.Measure(context.Background())
			if r.CatalogComplete || r.WithinDesignBudget || r.Status != "UNKNOWN" {
				t.Fatalf("unknown was accepted: %+v", r)
			}
			_, _, err = f.ledger.Reserve(context.Background(), planFor("blocked.bin", []byte("x")))
			reject(t, err)
			if _, err = os.Stat(filepath.Join(f.data, "blocked.bin")); !os.IsNotExist(err) {
				t.Fatal("unknown wrote target")
			}
			if _, err = os.Stat(filepath.Join(f.recovery, "keep.bin")); err != nil {
				t.Fatal("recovery removed")
			}
		})
	}
}

func TestSymlinksAreUnknownAndCannotEscape(t *testing.T) {
	f := newFixture(t, Options{})
	link := filepath.Join(f.data, "outside")
	if err := os.Symlink(f.business, link); err != nil {
		t.Skip("symlink creation unavailable to this fixture token")
	}
	r := f.ledger.Measure(context.Background())
	if r.CatalogComplete || r.Status != "UNKNOWN" {
		t.Fatal("symlink accepted")
	}
	_, _, err := f.ledger.Reserve(context.Background(), planFor("outside/secret.bin", []byte("x")))
	reject(t, err)
	if _, err = os.Stat(filepath.Join(f.business, "secret.bin")); !os.IsNotExist(err) {
		t.Fatal("escaped owned root")
	}
}

func TestPhysicalIdentityExclusionsAndCaseAliases(t *testing.T) {
	t.Run("same inode outside lexical root", func(t *testing.T) {
		f := fixtureDeclaration(t)
		alias := filepath.Join(f.business, "official-alias.exe")
		if err := os.Link(f.program, alias); err != nil {
			t.Fatal(err)
		}
		f.manifest.Exclusions[1].Path = alias
		if same, err := physicalOverlap(f.program, alias); err != nil || !same {
			t.Fatal("file identity alias missed", err)
		}
		_, err := Create(f.control, f.manifest, Options{})
		reject(t, err)
		entries, _ := os.ReadDir(f.control)
		if len(entries) != 0 {
			t.Fatal("physical overlap wrote metadata")
		}
	})
	t.Run("volume-specific case behavior", func(t *testing.T) {
		f := fixtureDeclaration(t)
		alias := filepath.Join(f.base, strings.ToUpper(filepath.Base(f.data)))
		info, err := os.Lstat(alias)
		if err == nil {
			original, _ := os.Lstat(f.data)
			if !os.SameFile(info, original) {
				t.Fatal("unexpected case fixture")
			}
			if same, e := physicalOverlap(f.data, alias); e != nil || !same {
				t.Fatal("case-insensitive alias missed", e)
			}
			f.manifest.Exclusions[1].Path = alias
			_, err = Create(f.control, f.manifest, Options{})
			reject(t, err)
		} else if os.IsNotExist(err) {
			if err = os.Mkdir(alias, 0700); err != nil {
				t.Fatal(err)
			}
			if same, e := physicalOverlap(f.data, alias); e != nil || same {
				t.Fatal("case-sensitive distinct paths conflated", e)
			}
		} else {
			t.Fatal(err)
		}
	})
}

func TestReservationLimitRejectsBeforeSelfBricking(t *testing.T) {
	f := newFixture(t, Options{MaximumReservations: 2})
	body := []byte("limited")
	one, _, err := f.ledger.Reserve(context.Background(), planFor("limit-one.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	two, _, err := f.ledger.Reserve(context.Background(), planFor("limit-two.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.ledger.Reserve(context.Background(), planFor("limit-three.bin", body))
	reject(t, err)
	if r := validReport(t, f.ledger); r.ActiveReservations != 2 {
		t.Fatal("limit rejection changed existing reservations")
	}
	if err = f.ledger.CancelUnused(context.Background(), one.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.CancelUnused(context.Background(), two.ID); err != nil {
		t.Fatal(err)
	}
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("ledger could not recover at exact bound")
	}
}

func TestUnregisteredProtectedAndEscapingWritesRejected(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("x")
	for _, name := range []string{"../escape", "/absolute", "x\\y", "C:/x", "x:y", "a//b", "a/./b", ".hongai-capacity-stage-owned", "absent-parent/new.bin"} {
		_, _, err := f.ledger.Reserve(context.Background(), planFor(name, body))
		if err == nil {
			t.Fatalf("unsafe plan accepted: %q", name)
		}
	}
	for _, id := range []string{"unregistered", "program", "control"} {
		p := planFor("new.bin", body)
		p.ResourceID = id
		_, _, err := f.ledger.Reserve(context.Background(), p)
		reject(t, err)
	}
	p := planFor("new.bin", body)
	p.Purpose = "RECOVERY_BACKUP"
	_, _, err := f.ledger.Reserve(context.Background(), p)
	reject(t, err)
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("rejected plan left ticket")
	}
}

func TestLowDiskAndUnknownSpaceRefuseWithoutChanges(t *testing.T) {
	for _, which := range []string{"low", "unknown"} {
		t.Run(which, func(t *testing.T) {
			probe := func(string) (Space, error) {
				if which == "unknown" {
					return Space{}, failure("fixture-unknown")
				}
				return Space{AvailableBytes: 1, AllocationUnit: 4096, VolumeKey: "fixture-volume"}, nil
			}
			f := newFixture(t, Options{MinimumFreeBytes: 1})
			f.ledger.options.SpaceProbe = probe
			before, _ := os.ReadFile(filepath.Join(f.recovery, "keep.bin"))
			_, _, err := f.ledger.Reserve(context.Background(), planFor("low.bin", []byte("x")))
			reject(t, err)
			entries, _ := os.ReadDir(filepath.Join(f.control, "reservations"))
			if len(entries) != 0 {
				t.Fatal("low-space/unknown created transaction")
			}
			after, _ := os.ReadFile(filepath.Join(f.recovery, "keep.bin"))
			if !bytes.Equal(before, after) {
				t.Fatal("low disk altered recovery")
			}
		})
	}
}

func TestDistinctWriteDomainsCannotMultiplySharedFreePool(t *testing.T) {
	f := newFixture(t, Options{MinimumFreeBytes: 1})
	f.ledger.options.SpaceProbe = func(p string) (Space, error) {
		key := "readonly"
		if p == f.data {
			key = "data-mount"
		}
		if p == f.control {
			key = "control-mount"
		}
		return Space{AvailableBytes: 90000, AllocationUnit: 4096, VolumeKey: key}, nil
	}
	body := bytes.Repeat([]byte("p"), 32768)
	one, _, err := f.ledger.Reserve(context.Background(), planFor("pool-one.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.ledger.Reserve(context.Background(), planFor("pool-two.bin", body))
	reject(t, err)
	if validReport(t, f.ledger).ActiveReservations != 1 {
		t.Fatal("shared-pool rejection changed existing reservation")
	}
	if err = f.ledger.CancelUnused(context.Background(), one.ID); err != nil {
		t.Fatal(err)
	}
}

func TestHashMismatchKeepsConservativeCrashState(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("right")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("bad.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ledger.CopyNew(context.Background(), res.ID, strings.NewReader("wrong"))
	reject(t, err)
	r := f.ledger.Measure(context.Background())
	if r.Status != "UNKNOWN" || r.ActiveReservations != 1 || r.OutstandingReservedBytes == 0 {
		t.Fatal("failed copy lost reservation")
	}
	reject(t, f.ledger.CancelUnused(context.Background(), res.ID))
	reject(t, f.ledger.ReconcileCommitted(context.Background(), res.ID))
	if _, err = os.Stat(filepath.Join(f.recovery, "keep.bin")); err != nil {
		t.Fatal("failure deleted recovery")
	}
}

func TestBootstrapPreflightsBeforeWritingAnyMetadata(t *testing.T) {
	for _, which := range []string{"missing-role", "missing-resource", "low-disk", "unknown-space", "over-budget"} {
		t.Run(which, func(t *testing.T) {
			f := fixtureDeclaration(t)
			o := Options{}
			switch which {
			case "missing-role":
				f.manifest.Roles = f.manifest.Roles[:5]
			case "missing-resource":
				if err := os.Rename(f.data, f.data+"-missing"); err != nil {
					t.Fatal(err)
				}
			case "low-disk":
				o.SpaceProbe = func(p string) (Space, error) { s, e := nativeSpace(p); s.AvailableBytes = 1; return s, e }
			case "unknown-space":
				o.SpaceProbe = func(string) (Space, error) { return Space{}, failure("fixture") }
			case "over-budget":
				f.manifest.Budget = DefaultBudget()
				f.manifest.Budget.MaximumBytes = 1
			}
			_, err := Create(f.control, f.manifest, o)
			reject(t, err)
			entries, err := os.ReadDir(f.control)
			if err != nil || len(entries) != 0 {
				t.Fatal("bootstrap refusal left metadata")
			}
		})
	}
}

func TestExcessInputNeverWritesExtraByte(t *testing.T) {
	f := newFixture(t, Options{})
	body := bytes.Repeat([]byte("a"), 100)
	res, _, err := f.ledger.Reserve(context.Background(), planFor("excess.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader(append(body, 'b')))
	reject(t, err)
	info, err := os.Stat(filepath.Join(f.data, ".hongai-capacity-stage-"+res.ID))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > int64(len(body)) {
		t.Fatal("extra byte reached file")
	}
	if _, err = os.Stat(filepath.Join(f.data, "excess.bin")); !os.IsNotExist(err) {
		t.Fatal("oversized source published target")
	}
	if f.ledger.Measure(context.Background()).Status != "UNKNOWN" {
		t.Fatal("failed source not held for review")
	}
}

func TestReservationChargeTamperIsUnknown(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("charge")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("tamper.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	release, err := f.ledger.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := f.ledger.selectedReservation(res.ID)
	if err != nil {
		release()
		t.Fatal(err)
	}
	rec.PayloadCharge = rec.Plan.Bytes
	err = f.ledger.writeRecord(rec, true)
	release()
	if err != nil {
		t.Fatal(err)
	}
	r := f.ledger.Measure(context.Background())
	if r.Status != "UNKNOWN" || r.CatalogComplete || r.WithinDesignBudget {
		t.Fatal("undercharged ticket accepted")
	}
	_, err = f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader(body))
	reject(t, err)
}

func TestCopyRechecksSpaceAndUnknownFirstPassPersists(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("capacity")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("space-changed.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	f.ledger.options.SpaceProbe = func(p string) (Space, error) { s, e := nativeSpace(p); s.AvailableBytes = 1; return s, e }
	_, err = f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader(body))
	reject(t, err)
	if _, err = os.Stat(filepath.Join(f.data, ".hongai-capacity-stage-"+res.ID)); !os.IsNotExist(err) {
		t.Fatal("low disk started stage")
	}
	if err = f.ledger.CancelUnused(context.Background(), res.ID); err != nil {
		t.Fatal(err)
	}
	calls := 0
	f.ledger.options.SpaceProbe = func(p string) (Space, error) {
		calls++
		if calls == 1 {
			return Space{}, failure("fixture first unknown")
		}
		return nativeSpace(p)
	}
	if r := f.ledger.Measure(context.Background()); r.Status != "UNKNOWN" || r.CatalogComplete {
		t.Fatal("second pass erased first uncertainty")
	}
}

func TestExplicitReconcileOnlyVerifiedCompletedTarget(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("completed before crash")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("done.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	release, err := f.ledger.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := f.ledger.selectedReservation(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Phase = "COPYING"
	err = f.ledger.writeRecord(rec, true)
	release()
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(f.data, "done.bin"), []byte("wrong"))
	reject(t, f.ledger.ReconcileCommitted(context.Background(), res.ID))
	mustWrite(t, filepath.Join(f.data, "done.bin"), body)
	if err = f.ledger.ReconcileCommitted(context.Background(), res.ID); err != nil {
		t.Fatal(err)
	}
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("verified complete ticket not released")
	}
}

func TestConcurrentCopiesAndDuplicateDestination(t *testing.T) {
	f := newFixture(t, Options{})
	body := bytes.Repeat([]byte("c"), 8193)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l, e := Open(f.control, Options{})
			if e != nil {
				results <- e
				return
			}
			r, _, e := l.Reserve(context.Background(), planFor(fmt.Sprintf("copy-%d.bin", i), body))
			if e == nil {
				_, e = l.CopyNew(context.Background(), r.ID, bytes.NewReader(body))
			}
			results <- e
		}(i)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("concurrent copies leaked ticket")
	}
	res, _, err := f.ledger.Reserve(context.Background(), planFor("same.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.ledger.Reserve(context.Background(), planFor("same.bin", body))
	reject(t, err)
	if err = f.ledger.CancelUnused(context.Background(), res.ID); err != nil {
		t.Fatal(err)
	}
}

type exitReader struct{}

func (exitReader) Read([]byte) (int, error) { os.Exit(77); return 0, io.EOF }

// Executed only by subprocess fixtures, never against a customer installation.
func TestCapacityProcessHelper(t *testing.T) {
	action := os.Getenv("HONGAI_CAPACITY_HELPER")
	if action == "" {
		return
	}
	l, err := Open(os.Getenv("HONGAI_CAPACITY_CONTROL"), Options{})
	if err != nil {
		fmt.Print("OPEN_FAILED")
		os.Exit(4)
	}
	body := bytes.Repeat([]byte("p"), 32768)
	res, _, err := l.Reserve(context.Background(), planFor(os.Getenv("HONGAI_CAPACITY_DEST"), body))
	if err != nil {
		fmt.Print("REFUSED")
		os.Exit(0)
	}
	if action == "reserve-exit" {
		fmt.Print("RESERVED")
		os.Exit(0)
	}
	if action == "crash-copy" {
		_, _ = l.CopyNew(context.Background(), res.ID, exitReader{})
		os.Exit(9)
	}
	if action == "hold-lock" {
		release, e := l.acquire(context.Background())
		if e != nil {
			os.Exit(8)
		}
		defer release()
		fmt.Print("LOCKED")
		time.Sleep(2 * time.Second)
		os.Exit(0)
	}
	os.Exit(6)
}

func helperCommand(t *testing.T, f fixture, action, dest string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestCapacityProcessHelper$")
	cmd.Env = append(os.Environ(), "HONGAI_CAPACITY_HELPER="+action, "HONGAI_CAPACITY_CONTROL="+f.control, "HONGAI_CAPACITY_DEST="+dest)
	return cmd
}

func TestCrossProcessReservationsEnforceBudgetAndSurviveExit(t *testing.T) {
	f := fixtureDeclaration(t)
	f.manifest.Budget = DefaultBudget()
	f.manifest.Budget.MaximumBytes = 180000
	var err error
	f.ledger, err = Create(f.control, f.manifest, Options{})
	if err != nil {
		t.Fatal(err)
	}
	initial := validReport(t, f.ledger)
	var wg sync.WaitGroup
	outputs := make(chan string, 8)
	failures := make(chan error, 8)
	for i := 0; i < 8; i++ {
		cmd := helperCommand(t, f, "reserve-exit", fmt.Sprintf("process-%d.bin", i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, e := cmd.CombinedOutput()
			if e != nil {
				failures <- e
			}
			outputs <- string(b)
		}()
	}
	wg.Wait()
	close(outputs)
	close(failures)
	for e := range failures {
		t.Fatal(e)
	}
	accepted, refused := 0, 0
	for s := range outputs {
		if s == "RESERVED" {
			accepted++
		} else if s == "REFUSED" {
			refused++
		} else {
			t.Fatalf("unexpected helper output %q", s)
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatalf("budget race did not exercise limit: accepted=%d refused=%d", accepted, refused)
	}
	r := validReport(t, f.ledger)
	if r.ActiveReservations != accepted || r.ProjectedUpdatePeakBytes > f.manifest.Budget.MaximumBytes || r.ProjectedUpdatePeakBytes <= initial.ProjectedUpdatePeakBytes {
		t.Fatal("subprocess reservation was lost or overcommitted")
	}
	if !r.Budget.NoMinimumOccupancyRequired {
		t.Fatal("introduced artificial minimum")
	}
}

func TestProcessCrashDuringCopyIsUnknownAndRecoveryUntouched(t *testing.T) {
	f := newFixture(t, Options{})
	cmd := helperCommand(t, f, "crash-copy", "crashed.bin")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("crash helper did not exit: %q", out)
	}
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 77 {
		t.Fatalf("unexpected crash helper: %v %q", err, out)
	}
	l, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := l.Measure(context.Background())
	if r.Status != "UNKNOWN" || r.ActiveReservations != 1 || r.OutstandingReservedBytes == 0 {
		t.Fatal("crash released conservative charge")
	}
	recs, err := l.readReservations()
	if err != nil || len(recs) != 1 || recs[0].Phase != "COPYING" {
		t.Fatal("crash state not persisted")
	}
	reject(t, l.CancelUnused(context.Background(), recs[0].ID))
	reject(t, l.ReconcileCommitted(context.Background(), recs[0].ID))
	if data, _ := os.ReadFile(filepath.Join(f.recovery, "keep.bin")); string(data) != "never automatically delete recovery" {
		t.Fatal("crash changed recovery")
	}
}

func TestCancelledLockAndStrictMetadata(t *testing.T) {
	f := newFixture(t, Options{})
	release, err := f.ledger.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, err = f.ledger.acquire(ctx)
	reject(t, err)
	release()
	for _, b := range [][]byte{[]byte(`{"schema":"x","schema":"y"}`), []byte(`{"schema":"x","unexpected":true}`), []byte(`{} {}`)} {
		var m Manifest
		reject(t, strictJSON(b, &m))
	}
	if _, err = Open(f.control, Options{MaximumEntries: -1}); err == nil {
		t.Fatal("negative scan bound accepted")
	}
	_, err = add(^uint64(0), 1)
	reject(t, err)
	_, err = multiply(^uint64(0), 512)
	reject(t, err)
	_, err = round(^uint64(0), 4096)
	reject(t, err)
}
