package capacity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func sourceRebindPlan(t *testing.T, f fixture, l *Ledger) ProgramSourceRebind {
	t.Helper()
	newPath := filepath.Join(filepath.Dir(f.program), "new-hongai.exe")
	body := []byte("new official product source fixture")
	mustWrite(t, newPath, body)
	receipt := []byte("caller verified old runtime receipt fixture")
	mustWrite(t, filepath.Join(f.data, "preserved-runtime-receipt.json"), receipt)
	mustWrite(t, filepath.Join(f.data, "preserved-old-runtime.bin"), []byte("old installed runtime remains charged"))
	return ProgramSourceRebind{ResourceID: "program", ExpectedOldManifestSHA256: l.ManifestDigest(), NewPath: newPath, NewExpectedSHA256: digest(body), Evidence: Evidence{"new-release", digest(body)}, PreservedRuntimeEvidence: Evidence{"preserved-runtime", digest(receipt)}}
}

func ticketBytes(t *testing.T, l *Ledger, id string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(l.root, "reservations", "r-"+id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProgramSourceRebindPreservesHeldReservationAndOldRuntime(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("held future data")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("held.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	beforeTicket := ticketBytes(t, f.ledger, res.ID)
	oldIdentity := f.ledger.PrivateManifest()
	p := sourceRebindPlan(t, f, f.ledger)
	// The legitimate installer may already have replaced or removed the external
	// program source. The old installed copy in data must remain charged.
	if err = os.Remove(f.program); err != nil {
		t.Fatal(err)
	}
	result, err := f.ledger.RebindProgramSource(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "PROGRAM_SOURCE_REBOUND_REOPEN_REQUIRED" || result.ProgramBindingRevision != 1 || result.ResourceRevision != oldIdentity.Revision || result.HeldReservations != 1 || result.HeldReservedBytes == 0 || result.RuntimeReceiptVerifiedByCore {
		t.Fatal(result)
	}
	if !bytes.Equal(beforeTicket, ticketBytes(t, f.ledger, res.ID)) {
		t.Fatal("source update rewrote held ticket")
	}
	l, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	after := l.PrivateManifest()
	if after.LedgerID != oldIdentity.LedgerID || after.Revision != oldIdentity.Revision || after.Budget != oldIdentity.Budget || l.ManifestDigest() != result.ManifestSHA256 {
		t.Fatal("source update changed ledger identity/budget")
	}
	r := validReport(t, l)
	if r.ActiveReservations != 1 || r.OutstandingReservedBytes != result.HeldReservedBytes {
		t.Fatal("held reservation lost after source change")
	}
	if data, e := os.ReadFile(filepath.Join(f.data, "preserved-old-runtime.bin")); e != nil || string(data) != "old installed runtime remains charged" {
		t.Fatal("old runtime removed")
	}
	// Every stale instance mutation, including release/reconcile, must reopen.
	_, _, err = f.ledger.Reserve(context.Background(), planFor("stale.bin", body))
	reject(t, err)
	reject(t, f.ledger.CancelUnused(context.Background(), res.ID))
	reject(t, f.ledger.ReconcileCommitted(context.Background(), res.ID))
	if _, err = l.CopyNew(context.Background(), res.ID, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if validReport(t, l).ActiveReservations != 0 {
		t.Fatal("original ticket could not commit after rebind")
	}
}

func TestProgramSourceRebindSamePathNewHashAndConcurrentCAS(t *testing.T) {
	f := newFixture(t, Options{})
	p := sourceRebindPlan(t, f, f.ledger)
	newBody := []byte("replaced in place by legitimate installer")
	mustWrite(t, f.program, newBody)
	p.NewPath = f.program
	p.NewExpectedSHA256 = digest(newBody)
	p.Evidence = Evidence{"new-release", digest(newBody)}
	l1, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	l2, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, l := range []*Ledger{l1, l2} {
		wg.Add(1)
		go func(l *Ledger) { defer wg.Done(); _, e := l.RebindProgramSource(context.Background(), p); results <- e }(l)
	}
	wg.Wait()
	close(results)
	won, lost := 0, 0
	for e := range results {
		if e == nil {
			won++
		} else {
			lost++
		}
	}
	if won != 1 || lost != 1 {
		t.Fatal("CAS did not have exactly one winner", won, lost)
	}
	l, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := l.PrivateManifest()
	if m.ProgramBindingRevision != 1 || len(m.ProgramBindingHistory) != 1 {
		t.Fatal("duplicate history from competing rebind")
	}
	validReport(t, l)
}

func TestProgramSourceRetainsOldExactFileAndPromotesHistoryWithoutDoubleCount(t *testing.T) {
	f := newFixture(t, Options{})
	p := sourceRebindPlan(t, f, f.ledger)
	oldSource, _ := os.ReadFile(f.program)
	body := []byte("held across portable source changes")
	ticket, _, err := f.ledger.Reserve(context.Background(), planFor("portable-held.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	ticketBefore := ticketBytes(t, f.ledger, ticket.ID)
	first, err := f.ledger.RebindProgramSource(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if first.RetainedPreviousResourceID == "" || first.PromotedResourceID != "" {
		t.Fatal("old portable source was not retained")
	}
	l, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := l.PrivateManifest()
	retained := 0
	for _, r := range m.Resources {
		if r.ID == first.RetainedPreviousResourceID {
			retained++
			if r.Path != f.program || !r.RetainedOldVersion || r.Kind != "program" || r.Mode != "FILE" || r.ExpectedSHA256 != digest(oldSource) {
				t.Fatal("retained file changed identity/registration")
			}
		}
	}
	if retained != 1 {
		t.Fatal("retained source registration missing or duplicated")
	}
	validReport(t, l)
	back := p
	back.ExpectedOldManifestSHA256 = l.ManifestDigest()
	back.NewPath = f.program
	back.NewExpectedSHA256 = digest(oldSource)
	back.Evidence = Evidence{"reverified-release", digest(oldSource)}
	second, err := l.RebindProgramSource(context.Background(), back)
	if err != nil {
		t.Fatal(err)
	}
	if second.PromotedResourceID != first.RetainedPreviousResourceID || second.RetainedPreviousResourceID == "" {
		t.Fatal("historical source was not promoted")
	}
	l, err = Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	m = l.PrivateManifest()
	oldPathCount, newPathCount := 0, 0
	for _, r := range m.Resources {
		if r.Path == f.program {
			oldPathCount++
		}
		if r.Path == p.NewPath {
			newPathCount++
		}
		if r.ID == first.RetainedPreviousResourceID {
			t.Fatal("promoted duplicate resource remained")
		}
	}
	if oldPathCount != 1 || newPathCount != 1 {
		t.Fatal("source promotion double-counted or dropped a physical file")
	}
	r := validReport(t, l)
	if r.ActiveReservations != 1 || r.OutstandingReservedBytes != second.HeldReservedBytes || !bytes.Equal(ticketBefore, ticketBytes(t, l, ticket.ID)) {
		t.Fatal("portable rebind lost or rewrote reservation")
	}
	if _, err = l.CopyNew(context.Background(), ticket.ID, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
}

func TestProgramSourceRebindKeepsCopyingStageHeldAndBlocked(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("crashed copy destination")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("copying.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ledger.CopyNew(context.Background(), res.ID, bytes.NewReader([]byte("partial")))
	reject(t, err)
	before := ticketBytes(t, f.ledger, res.ID)
	stagePath := filepath.Join(f.data, ".hongai-capacity-stage-"+res.ID)
	stageBefore, _ := os.ReadFile(stagePath)
	p := sourceRebindPlan(t, f, f.ledger)
	if err = os.Remove(f.program); err != nil {
		t.Fatal(err)
	}
	result, err := f.ledger.RebindProgramSource(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if result.HeldCopyingReservations != 1 || !result.NormalWritesRequireRecovery {
		t.Fatal("copying state falsely cleared", result)
	}
	if !bytes.Equal(before, ticketBytes(t, f.ledger, res.ID)) {
		t.Fatal("copying ticket modified")
	}
	stageAfter, _ := os.ReadFile(stagePath)
	if !bytes.Equal(stageBefore, stageAfter) {
		t.Fatal("copying stage modified")
	}
	l, err := Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := l.Measure(context.Background())
	if r.CatalogComplete || r.Status != "UNKNOWN" || r.ActiveReservations != 1 || r.OutstandingReservedBytes != result.HeldReservedBytes {
		t.Fatal("normal writes were unblocked or held budget lost")
	}
	_, _, err = l.Reserve(context.Background(), planFor("still-blocked.bin", body))
	reject(t, err)
}

func TestProgramSourceFailureNeverChangesOldManifest(t *testing.T) {
	for _, which := range []string{"bad-cas", "wrong-resource", "new-path-in-data", "new-hash", "unknown-data", "low-disk", "unknown-space", "budget", "missing-runtime-evidence", "old-source-tampered", "old-parent-unreachable", "source-alias"} {
		t.Run(which, func(t *testing.T) {
			f := newFixture(t, Options{})
			p := sourceRebindPlan(t, f, f.ledger)
			before, err := os.ReadFile(filepath.Join(f.control, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			switch which {
			case "bad-cas":
				p.ExpectedOldManifestSHA256 = digest([]byte("not the current manifest"))
			case "wrong-resource":
				p.ResourceID = "state"
			case "new-path-in-data":
				p.NewPath = filepath.Join(f.data, "new-program.exe")
				mustWrite(t, p.NewPath, []byte("new"))
				p.NewExpectedSHA256 = digest([]byte("new"))
			case "new-hash":
				p.NewExpectedSHA256 = digest([]byte("mismatch"))
			case "unknown-data":
				if err = os.Rename(f.data, f.data+"-missing"); err != nil {
					t.Fatal(err)
				}
			case "low-disk":
				f.ledger.options.SpaceProbe = func(path string) (Space, error) { s, e := nativeSpace(path); s.AvailableBytes = 1; return s, e }
			case "unknown-space":
				f.ledger.options.SpaceProbe = func(string) (Space, error) { return Space{}, failure("fixture") }
			case "budget":
				// Simulate a stricter valid catalog, reopen it, then supply a source
				// whose actual bytes put the replacement beyond that fixed budget.
				m := f.ledger.PrivateManifest()
				m.Budget.MaximumBytes = 100000
				b, _ := json.Marshal(m)
				mustWrite(t, filepath.Join(f.control, "manifest.json"), b)
				f.ledger, err = Open(f.control, Options{})
				if err != nil {
					t.Fatal(err)
				}
				before = b
				p.ExpectedOldManifestSHA256 = f.ledger.ManifestDigest()
				large := bytes.Repeat([]byte("n"), 200000)
				mustWrite(t, p.NewPath, large)
				p.NewExpectedSHA256 = digest(large)
				p.Evidence = Evidence{"new-release", digest(large)}
			case "missing-runtime-evidence":
				p.PreservedRuntimeEvidence = Evidence{}
			case "old-source-tampered":
				mustWrite(t, f.program, []byte("modified old source must not be silently dropped"))
			case "old-parent-unreachable":
				moved := filepath.Join(f.base, "separate-new-source")
				if err = os.Mkdir(moved, 0700); err != nil {
					t.Fatal(err)
				}
				newBody, _ := os.ReadFile(p.NewPath)
				p.NewPath = filepath.Join(moved, "new.exe")
				mustWrite(t, p.NewPath, newBody)
				if err = os.Rename(filepath.Dir(f.program), filepath.Dir(f.program)+"-missing"); err != nil {
					t.Fatal(err)
				}
			case "source-alias":
				if err = os.Remove(p.NewPath); err != nil {
					t.Fatal(err)
				}
				if err = os.Link(f.program, p.NewPath); err != nil {
					t.Fatal(err)
				}
				oldBody, _ := os.ReadFile(f.program)
				p.NewExpectedSHA256 = digest(oldBody)
			}
			_, err = f.ledger.RebindProgramSource(context.Background(), p)
			reject(t, err)
			after, e := os.ReadFile(filepath.Join(f.control, "manifest.json"))
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("failed source binding modified manifest")
			}
			entries, _ := os.ReadDir(f.control)
			if len(entries) != 3 {
				t.Fatal("preflight failure left metadata")
			}
		})
	}
}

func TestProgramSourceMetadataReplacementPeakIsReservedBeforeWrite(t *testing.T) {
	f := newFixture(t, Options{})
	p := sourceRebindPlan(t, f, f.ledger)
	before := validReport(t, f.ledger)
	file, err := os.Open(p.NewPath)
	if err != nil {
		t.Fatal(err)
	}
	logical, allocated, err := fileFacts(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	charge := logical
	if allocated > charge {
		charge = allocated
	}
	m := f.ledger.PrivateManifest()
	m.Budget.MaximumBytes = before.StableChargedBytes + charge + 1
	b, _ := json.MarshalIndent(m, "", "  ")
	mustWrite(t, filepath.Join(f.control, "manifest.json"), b)
	f.ledger, err = Open(f.control, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p.ExpectedOldManifestSHA256 = f.ledger.ManifestDigest()
	oldManifest, _ := os.ReadFile(filepath.Join(f.control, "manifest.json"))
	_, err = f.ledger.RebindProgramSource(context.Background(), p)
	if err == nil || err.Error() != "CAPACITY_PROGRAM_SOURCE_METADATA_PEAK_EXCEEDED_NO_WRITE" {
		t.Fatal("metadata replacement peak not independently gated", err)
	}
	current, _ := os.ReadFile(filepath.Join(f.control, "manifest.json"))
	if !bytes.Equal(oldManifest, current) {
		t.Fatal("metadata peak failure modified manifest")
	}
}

func TestProgramSourceRetainedHistoryLimitRejectsBeforeWriting(t *testing.T) {
	f := newFixture(t, Options{})
	p := sourceRebindPlan(t, f, f.ledger)
	old := f.ledger.PrivateManifest()
	for i := 0; i < maximumRetainedProgramSources; i++ {
		r := old.Resources[0]
		r.ID = fmt.Sprintf("historic-%d", i)
		r.Path = filepath.Join(filepath.Dir(f.program), fmt.Sprintf("historic-%d.exe", i))
		r.RetainedOldVersion = true
		old.Resources = append(old.Resources, r)
	}
	id, _ := randomID()
	audit := ProgramBindingAudit{BindingID: id, ResourceID: "program", PreviousManifestSHA256: f.ledger.ManifestDigest(), PreviousSourceSHA256: old.Resources[0].ExpectedSHA256, SourceSHA256: p.NewExpectedSHA256, SourceEvidence: p.Evidence, PreservedRuntimeEvidence: p.PreservedRuntimeEvidence, ProgramBindingRevision: 1, CreatedUTC: "fixture", RetainedPreviousResourceID: "retained-" + id[:24]}
	replacement := old.Resources[0]
	replacement.Path = p.NewPath
	replacement.ExpectedSHA256 = p.NewExpectedSHA256
	replacement.Evidence = p.Evidence
	_, err := proposedProgramSource(old, replacement, audit)
	reject(t, err)
	if entries, _ := os.ReadDir(f.control); len(entries) != 3 {
		t.Fatal("history limit created control metadata")
	}
}

func TestSourceTransitionCannotAlterDataRootsRolesBudgetOrTicketRevision(t *testing.T) {
	f := newFixture(t, Options{})
	p := sourceRebindPlan(t, f, f.ledger)
	old := f.ledger.PrivateManifest()
	for _, which := range []string{"budget", "data-path", "roles", "resource-revision", "ledger-id", "exclusions"} {
		t.Run(which, func(t *testing.T) {
			next := cloneManifest(old)
			next.ProgramBindingRevision++
			id, _ := randomID()
			next.ProgramBindingHistory = append(next.ProgramBindingHistory, ProgramBindingAudit{BindingID: id, ResourceID: "program", PreviousManifestSHA256: f.ledger.ManifestDigest(), PreviousSourceSHA256: old.Resources[0].ExpectedSHA256, SourceSHA256: p.NewExpectedSHA256, SourceEvidence: p.Evidence, PreservedRuntimeEvidence: p.PreservedRuntimeEvidence, ProgramBindingRevision: 1, CreatedUTC: "fixture"})
			next.Resources[0].Path = p.NewPath
			next.Resources[0].ExpectedSHA256 = p.NewExpectedSHA256
			next.Resources[0].Evidence = p.Evidence
			switch which {
			case "budget":
				next.Budget.MaximumBytes--
			case "data-path":
				next.Resources[1].Path = f.business
			case "roles":
				next.Roles[0].Evidence = p.Evidence
			case "resource-revision":
				next.Revision++
			case "ledger-id":
				next.LedgerID = id
			case "exclusions":
				next.Exclusions[0].Mode = "POLICY_OUTSIDE_CATALOG"
			}
			reject(t, validateProgramSourceTransition(old, next, f.ledger.ManifestDigest()))
		})
	}
}

func TestUncommittedProgramMetadataIsExplicitlyRecoverableWithoutTicketLoss(t *testing.T) {
	f := newFixture(t, Options{})
	body := []byte("held through pending recovery")
	ticket, _, err := f.ledger.Reserve(context.Background(), planFor("pending-held.bin", body))
	if err != nil {
		t.Fatal(err)
	}
	p := sourceRebindPlan(t, f, f.ledger)
	old := f.ledger.PrivateManifest()
	next := cloneManifest(old)
	next.ProgramBindingRevision++
	id, _ := randomID()
	next.ProgramBindingHistory = append(next.ProgramBindingHistory, ProgramBindingAudit{BindingID: id, ResourceID: "program", PreviousManifestSHA256: f.ledger.ManifestDigest(), PreviousSourceSHA256: old.Resources[0].ExpectedSHA256, SourceSHA256: p.NewExpectedSHA256, SourceEvidence: p.Evidence, PreservedRuntimeEvidence: p.PreservedRuntimeEvidence, ProgramBindingRevision: 1, CreatedUTC: "fixture"})
	next.Resources[0].Path = p.NewPath
	next.Resources[0].ExpectedSHA256 = p.NewExpectedSHA256
	next.Resources[0].Evidence = p.Evidence
	if err = validateProgramSourceTransition(old, next, f.ledger.ManifestDigest()); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(next)
	pending := filepath.Join(f.control, ".hongai-program-source-"+id+".pending")
	mustWrite(t, pending, b)
	beforeTicket := ticketBytes(t, f.ledger, ticket.ID)
	if r := f.ledger.Measure(context.Background()); r.Status != "UNKNOWN" {
		t.Fatal("pending proposal did not block normal writes")
	}
	if err = f.ledger.DiscardUncommittedProgramSource(context.Background(), id, f.ledger.ManifestDigest()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeTicket, ticketBytes(t, f.ledger, ticket.ID)) {
		t.Fatal("pending recovery modified ticket")
	}
	if validReport(t, f.ledger).ActiveReservations != 1 {
		t.Fatal("pending recovery lost reservation")
	}
	mustWrite(t, pending, []byte("partial manifest"))
	reject(t, f.ledger.DiscardUncommittedProgramSource(context.Background(), id, f.ledger.ManifestDigest()))
	if _, err = os.Stat(pending); err != nil {
		t.Fatal("corrupt proposal automatically deleted")
	}
}
