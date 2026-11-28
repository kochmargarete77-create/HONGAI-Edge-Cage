package capacity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func bootstrapDeclaration(t *testing.T) (fixture, BootstrapSpec) {
	t.Helper()
	f := fixtureDeclaration(t)
	id, err := randomID()
	if err != nil {
		t.Fatal(err)
	}
	f.manifest.LedgerID = id
	info, err := os.Lstat(f.control)
	if err != nil {
		t.Fatal(err)
	}
	return f, BootstrapSpec{DataResourceID: "state", WitnessRelativePath: "environment-capacity-bootstrap.json", ExpectedLedgerID: id, NewControlIdentity: info}
}

func initializedBootstrap(t *testing.T) (fixture, BootstrapSpec) {
	t.Helper()
	f, s := bootstrapDeclaration(t)
	l, state, err := CreateWithBootstrap(context.Background(), f.control, f.manifest, Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	if !state.InitializationCompleted || state.RecoveryRequired || state.LedgerID != s.ExpectedLedgerID {
		t.Fatal(state)
	}
	f.ledger = l
	return f, s
}

func TestBootstrapWitnessIsBudgetedBeforeAnyInitializationWrite(t *testing.T) {
	f, s := bootstrapDeclaration(t)
	o := normalizedOptions(Options{})
	m, mb, err := preparedBootstrapManifest(f.control, f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	var stable uint64
	for _, r := range m.Resources {
		u, e := scanResource(r, o)
		if e != nil {
			t.Fatal(e)
		}
		stable += u.charged
	}
	space, err := nativeSpace(f.control)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := round(uint64(len(mb)), space.AllocationUnit)
	if err != nil {
		t.Fatal(err)
	}
	m.Budget.MaximumBytes = stable + metadata + space.AllocationUnit + 1
	m, mb, err = preparedBootstrapManifest(f.control, m)
	if err != nil {
		t.Fatal(err)
	}
	if err = preflightInitialization(m, o, uint64(len(mb))); err != nil {
		t.Fatal("ordinary manifest must fit this fixture", err)
	}
	_, _, err = CreateWithBootstrap(context.Background(), f.control, m, o, s)
	if err == nil || err.Error() != "CAPACITY_BOOTSTRAP_BUDGET_EXCEEDED_NO_WRITE" {
		t.Fatal("witness not independently budgeted", err)
	}
	if entries, _ := os.ReadDir(f.control); len(entries) != 0 {
		t.Fatal("budget rejection initialized control")
	}
	if _, err = os.Stat(filepath.Join(f.data, s.WitnessRelativePath)); !os.IsNotExist(err) {
		t.Fatal("budget rejection wrote witness")
	}
}

func TestBootstrapResumesKnownPartialCreateWithoutNewLedger(t *testing.T) {
	for _, phase := range []string{"before-reservations", "after-reservations", "after-lock", "manifest-prefix"} {
		t.Run(phase, func(t *testing.T) {
			f, s := initializedBootstrap(t)
			initial, err := os.ReadFile(filepath.Join(f.control, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			if phase == "manifest-prefix" {
				mustWrite(t, filepath.Join(f.control, "manifest.json"), initial[:73])
			} else {
				if err = os.Remove(filepath.Join(f.control, "manifest.json")); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "before-reservations" || phase == "after-reservations" {
				if err = os.Remove(filepath.Join(f.control, "ledger.lock")); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "before-reservations" {
				if err = os.Remove(filepath.Join(f.control, "reservations")); err != nil {
					t.Fatal(err)
				}
			}
			s.ExpectedLedgerID = "" // authenticated discovery, not a name-only hint
			l, state, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, s)
			if err != nil {
				t.Fatal(err)
			}
			if !state.InitializationCompleted || state.RecoveryRequired || l.PrivateManifest().LedgerID != f.manifest.LedgerID {
				t.Fatal("partial retry changed ledger or stayed incomplete", state)
			}
			after, _ := os.ReadFile(filepath.Join(f.control, "manifest.json"))
			if !bytes.Equal(initial, after) {
				t.Fatal("partial retry changed prepared manifest")
			}
			validReport(t, l)
		})
	}
}

func TestBootstrapRejectsUnknownDirectoryReplacementUserAndManifest(t *testing.T) {
	for _, which := range []string{"no-witness", "unknown-control", "control-replaced", "data-replaced", "wrong-user", "bad-partial", "budget-mutated", "held-without-manifest"} {
		t.Run(which, func(t *testing.T) {
			f, s := initializedBootstrap(t)
			var heldID string
			var heldBefore []byte
			switch which {
			case "no-witness":
				if err := os.Remove(filepath.Join(f.data, s.WitnessRelativePath)); err != nil {
					t.Fatal(err)
				}
			case "unknown-control":
				mustWrite(t, filepath.Join(f.control, "foreign-file"), []byte("retain unknown"))
			case "control-replaced":
				if err := os.Rename(f.control, f.control+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.control, 0700); err != nil {
					t.Fatal(err)
				}
			case "data-replaced":
				witness, _ := os.ReadFile(filepath.Join(f.data, s.WitnessRelativePath))
				if err := os.Rename(f.data, f.data+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(f.data, 0700); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(f.data, s.WitnessRelativePath), witness)
			case "wrong-user":
				b, err := os.ReadFile(filepath.Join(f.data, s.WitnessRelativePath))
				if err != nil {
					t.Fatal(err)
				}
				var w bootstrapWitness
				if strictJSON(b, &w) != nil {
					t.Fatal("fixture witness")
				}
				w.UserProofSHA256 = digest([]byte("different user"))
				b, _ = json.Marshal(w)
				mustWrite(t, filepath.Join(f.data, s.WitnessRelativePath), b)
			case "bad-partial":
				mustWrite(t, filepath.Join(f.control, "manifest.json"), []byte("not the initial manifest prefix"))
			case "budget-mutated":
				m := f.ledger.PrivateManifest()
				m.Budget.MaximumBytes--
				b, _ := json.Marshal(m)
				mustWrite(t, filepath.Join(f.control, "manifest.json"), b)
			case "held-without-manifest":
				res, _, err := f.ledger.Reserve(context.Background(), planFor("held.bin", []byte("held")))
				if err != nil {
					t.Fatal(err)
				}
				heldID = res.ID
				heldBefore = ticketBytes(t, f.ledger, res.ID)
				if err = os.Remove(filepath.Join(f.control, "manifest.json")); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, s)
			reject(t, err)
			if heldID != "" && !bytes.Equal(heldBefore, ticketBytes(t, f.ledger, heldID)) {
				t.Fatal("retry cleared or rewrote held ticket")
			}
			if which == "control-replaced" {
				entries, _ := os.ReadDir(f.control)
				if len(entries) != 0 {
					t.Fatal("adopted replacement control")
				}
			}
			if which == "unknown-control" {
				if b, _ := os.ReadFile(filepath.Join(f.control, "foreign-file")); string(b) != "retain unknown" {
					t.Fatal("removed unknown content")
				}
			}
		})
	}
}

func TestBootstrapInitializedRetryPreservesReservationsAndPrivateProof(t *testing.T) {
	f, s := initializedBootstrap(t)
	body := []byte("unfinished metadata")
	res, _, err := f.ledger.Reserve(context.Background(), planFor("binding.json", body))
	if err != nil {
		t.Fatal(err)
	}
	before := ticketBytes(t, f.ledger, res.ID)
	l, state, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, BootstrapSpec{DataResourceID: s.DataResourceID, WitnessRelativePath: s.WitnessRelativePath})
	if err != nil {
		t.Fatal(err)
	}
	if l.PrivateManifest().LedgerID != f.manifest.LedgerID || state.LedgerID != f.manifest.LedgerID || !bytes.Equal(before, ticketBytes(t, l, res.ID)) {
		t.Fatal("initialized retry did not preserve ledger/ticket")
	}
	projection, _ := json.Marshal(state)
	if bytes.Contains(projection, []byte(f.base)) {
		t.Fatal("public bootstrap state leaked roots")
	}
	if r := validReport(t, l); r.FullDeploymentMeasured || r.PowerLossDurabilityAccepted {
		t.Fatal("bootstrap claimed deployment/durability acceptance")
	}
}

func TestBootstrapWitnessSurvivesProgramSourceCASWithoutResettingLedger(t *testing.T) {
	f, s := initializedBootstrap(t)
	p := sourceRebindPlan(t, f, f.ledger)
	res, _, err := f.ledger.Reserve(context.Background(), planFor("held-after-update.bin", []byte("held")))
	if err != nil {
		t.Fatal(err)
	}
	before := ticketBytes(t, f.ledger, res.ID)
	result, err := f.ledger.RebindProgramSource(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	l, state, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	if state.LedgerID != f.manifest.LedgerID || l.ManifestDigest() != result.ManifestSHA256 || l.PrivateManifest().ProgramBindingRevision != 1 || !bytes.Equal(before, ticketBytes(t, l, res.ID)) {
		t.Fatal("initial witness reset newer initialized source/ledger")
	}
	inspection, err := InspectBootstrap(f.control, f.data, s)
	if err != nil || inspection.State != "OWNED_WITNESS_ONLY" {
		t.Fatal("read-only inspection rejected upgraded source", err)
	}
}

type interruptedMetadataReader struct {
	body     []byte
	returned bool
}

func (r *interruptedMetadataReader) Read(p []byte) (int, error) {
	if r.returned {
		return 0, errors.New("fixture interrupted source")
	}
	r.returned = true
	n := len(r.body) / 2
	copy(p, r.body[:n])
	return n, nil
}

func bootstrapMetadataInterrupted(t *testing.T) (fixture, BootstrapSpec, Reservation, []byte) {
	t.Helper()
	f, s := initializedBootstrap(t)
	body := []byte(`{"schema":"product-binding","message":"stable full expected metadata"}`)
	res, _, err := f.ledger.Reserve(context.Background(), planFor("binding.json", body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ledger.CopyNew(context.Background(), res.ID, &interruptedMetadataReader{body: body})
	reject(t, err)
	return f, s, res, body
}

func TestBootstrapKnownMetadataResumesOriginalPrefixAndTicket(t *testing.T) {
	f, s, res, body := bootstrapMetadataInterrupted(t)
	if r := f.ledger.Measure(context.Background()); r.Status != "UNKNOWN" {
		t.Fatal("interrupted metadata not held")
	}
	l, state, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	if !state.RecoveryRequired {
		t.Fatal("unfinished metadata not reported for recovery")
	}
	found, err := l.FindBootstrapMetadataReservation(context.Background(), s, planFor("binding.json", body))
	if err != nil || !found.Found || found.ID != res.ID || found.Phase != "COPYING" {
		t.Fatal("original ticket not found", found, err)
	}
	result, err := l.ResumeBootstrapMetadata(context.Background(), s, res.ID, body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "COMMITTED_BOOTSTRAP_METADATA" || result.RecoveryAutomaticallyDeleted {
		t.Fatal(result)
	}
	actual, _ := os.ReadFile(filepath.Join(f.data, "binding.json"))
	if !bytes.Equal(actual, body) {
		t.Fatal("metadata not completed")
	}
	if validReport(t, l).ActiveReservations != 0 {
		t.Fatal("original completed ticket not reconciled")
	}
}

func TestBootstrapMetadataRecoversActualProcessCrashOnSameOriginalTicket(t *testing.T) {
	f, s := initializedBootstrap(t)
	cmd := helperCommand(t, f, "crash-copy", "binding.json")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("child did not crash: %q", out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 77 {
		t.Fatalf("unexpected child crash %v %q", err, out)
	}
	body := bytes.Repeat([]byte("p"), 32768)
	l, state, err := ResumeWithBootstrap(context.Background(), f.control, f.data, Options{}, s)
	if err != nil || !state.RecoveryRequired {
		t.Fatal("crashed original ledger was not recovered as owned", err)
	}
	match, err := l.FindBootstrapMetadataReservation(context.Background(), s, planFor("binding.json", body))
	if err != nil || !match.Found || match.Phase != "COPYING" {
		t.Fatal("original crashed ticket missing", err)
	}
	if _, err = l.ResumeBootstrapMetadata(context.Background(), s, match.ID, body); err != nil {
		t.Fatal(err)
	}
	if validReport(t, l).ActiveReservations != 0 {
		t.Fatal("original crashed ticket not committed")
	}
}

func TestBootstrapMetadataRejectsNonPrefixIdentityChangesAndDoublePublication(t *testing.T) {
	for _, which := range []string{"wrong-prefix", "replaced-stage", "stage-and-target", "wrong-expected", "oversized", "low-space"} {
		t.Run(which, func(t *testing.T) {
			f, s, res, body := bootstrapMetadataInterrupted(t)
			stage := filepath.Join(f.data, ".hongai-capacity-stage-"+res.ID)
			beforeTicket := ticketBytes(t, f.ledger, res.ID)
			switch which {
			case "wrong-prefix":
				mustWrite(t, stage, []byte("not expected metadata"))
			case "replaced-stage":
				old, _ := os.ReadFile(stage)
				if err := os.Rename(stage, stage+"-original"); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, stage, old)
			case "stage-and-target":
				mustWrite(t, filepath.Join(f.data, "binding.json"), body)
			case "wrong-expected":
				body = []byte("different metadata")
			case "oversized":
				body = bytes.Repeat([]byte("m"), 65537)
			case "low-space":
				f.ledger.options.SpaceProbe = func(p string) (Space, error) { s, e := nativeSpace(p); s.AvailableBytes = 1; return s, e }
			}
			_, err := f.ledger.ResumeBootstrapMetadata(context.Background(), s, res.ID, body)
			reject(t, err)
			if !bytes.Equal(beforeTicket, ticketBytes(t, f.ledger, res.ID)) {
				t.Fatal("failed metadata resume changed original ticket")
			}
			if _, err = os.Stat(stage); err != nil {
				t.Fatal("failed metadata resume removed stage")
			}
		})
	}
}

func TestBootstrapMetadataReconcilesExistingSameIdentityTarget(t *testing.T) {
	f, s, res, body := bootstrapMetadataInterrupted(t)
	stage := filepath.Join(f.data, ".hongai-capacity-stage-"+res.ID)
	// Complete the original inode and publish it, simulating a process crash
	// after link/unlink but before ticket reconciliation.
	mustWrite(t, stage, body)
	if err := os.Link(stage, filepath.Join(f.data, "binding.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(stage); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ledger.ResumeBootstrapMetadata(context.Background(), s, res.ID, body); err != nil {
		t.Fatal(err)
	}
	if validReport(t, f.ledger).ActiveReservations != 0 {
		t.Fatal("published metadata ticket not reconciled")
	}
}

func TestBootstrapRequiresThisCallCreationProofAndNoSecretOutput(t *testing.T) {
	f, s := bootstrapDeclaration(t)
	s.NewControlIdentity = nil
	_, _, err := CreateWithBootstrap(context.Background(), f.control, f.manifest, Options{}, s)
	reject(t, err)
	if entries, _ := os.ReadDir(f.control); len(entries) != 0 {
		t.Fatal("no creation proof wrote control")
	}
	if strings.Contains(err.Error(), f.base) {
		t.Fatal("error leaked private root")
	}
}
