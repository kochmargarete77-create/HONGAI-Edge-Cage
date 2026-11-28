package capacity

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

const maxBootstrapWitnessBytes = 2 << 20

// NewControlIdentity must be captured immediately after the caller's exclusive
// Mkdir in this operation. It is not permission to adopt a preexisting directory.
// A retry uses ResumeWithBootstrap and a fully verified durable witness instead.
type BootstrapSpec struct {
	DataResourceID      string
	WitnessRelativePath string
	ExpectedLedgerID    string // required for first Create; optional for authenticated witness discovery
	NewControlIdentity  os.FileInfo
}

type BootstrapState struct {
	State                       string `json:"state"`
	LedgerID                    string `json:"ledgerId"`
	WitnessSHA256               string `json:"witnessSha256"`
	InitializationCompleted     bool   `json:"initializationCompleted"`
	RecoveryRequired            bool   `json:"recoveryRequired"`
	PowerLossDurabilityAccepted bool   `json:"powerLossDurabilityAccepted"`
}

// Private local proof only. UID is hashed; no token, account, IP or hardware ID
// is collected. The caller separately validates that DataRoot is product-owned.
type bootstrapWitness struct {
	Schema                string   `json:"schema"`
	Owner                 string   `json:"owner"`
	DataResourceID        string   `json:"dataResourceId"`
	WitnessRelativePath   string   `json:"witnessRelativePath"`
	DataRoot              string   `json:"dataRoot"`
	ControlRoot           string   `json:"controlRoot"`
	DataIdentity          string   `json:"dataIdentity"`
	ControlIdentity       string   `json:"controlIdentity"`
	UserProofSHA256       string   `json:"userProofSha256"`
	InitialManifestSHA256 string   `json:"initialManifestSha256"`
	InitialManifest       Manifest `json:"initialManifest"`
}

func bootstrapUserProof() (string, error) {
	u, err := user.Current()
	if err != nil || u.Uid == "" {
		return "", failure("CAPACITY_BOOTSTRAP_USER_IDENTITY_UNKNOWN")
	}
	return digest([]byte("hongai-capacity-bootstrap-user-v1|" + u.Uid)), nil
}

func bootstrapData(m Manifest, s BootstrapSpec) (Resource, error) {
	if !tokenPattern.MatchString(s.DataResourceID) || !validRelative(s.WitnessRelativePath) || strings.Contains(s.WitnessRelativePath, "/") {
		return Resource{}, failure("CAPACITY_BOOTSTRAP_SPEC_INVALID")
	}
	for _, r := range m.Resources {
		if r.ID == s.DataResourceID {
			if r.Kind != "data" || r.Mode != "DIRECTORY" || !r.Dedicated || !r.Writable {
				return Resource{}, failure("CAPACITY_BOOTSTRAP_DEDICATED_DATA_REQUIRED")
			}
			return r, nil
		}
	}
	return Resource{}, failure("CAPACITY_BOOTSTRAP_DATA_RESOURCE_UNKNOWN")
}

func preparedBootstrapManifest(control string, m Manifest) (Manifest, []byte, error) {
	root, err := cleanAbsolute(control)
	if err != nil {
		return m, nil, err
	}
	if m.Schema == "" {
		m.Schema = "hongai.capacity-catalog.v1"
	}
	if m.Owner == "" {
		m.Owner = Owner
	}
	if m.Version == 0 {
		m.Version = 1
	}
	if m.Revision == 0 {
		m.Revision = 1
	}
	if m.Budget.MaximumBytes == 0 {
		m.Budget = DefaultBudget()
	}
	m.ControlRoot = root
	if !idPattern.MatchString(m.LedgerID) {
		return m, nil, failure("CAPACITY_BOOTSTRAP_EXPLICIT_LEDGER_ID_REQUIRED")
	}
	if err = validateManifest(m, root); err != nil {
		return m, nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil || len(b) > maxMetadataBytes {
		return m, nil, failure("CAPACITY_CATALOG_TOO_LARGE")
	}
	return m, b, nil
}

func createBootstrapWitness(control string, m Manifest, manifestBytes []byte, s BootstrapSpec) (bootstrapWitness, []byte, error) {
	var w bootstrapWitness
	data, err := bootstrapData(m, s)
	if err != nil {
		return w, nil, err
	}
	if s.ExpectedLedgerID != m.LedgerID {
		return w, nil, failure("CAPACITY_BOOTSTRAP_LEDGER_ID_MISMATCH")
	}
	info, err := checkedPath(control, true)
	if err != nil || s.NewControlIdentity == nil || !os.SameFile(s.NewControlIdentity, info) {
		return w, nil, failure("CAPACITY_BOOTSTRAP_NEW_CONTROL_PROOF_REQUIRED")
	}
	entries, err := os.ReadDir(control)
	if err != nil || len(entries) != 0 {
		return w, nil, failure("CAPACITY_BOOTSTRAP_EMPTY_NEW_CONTROL_REQUIRED")
	}
	di, err := bootstrapDirectoryIdentity(data.Path)
	if err != nil {
		return w, nil, err
	}
	ci, err := bootstrapDirectoryIdentity(control)
	if err != nil {
		return w, nil, err
	}
	ui, err := bootstrapUserProof()
	if err != nil {
		return w, nil, err
	}
	w = bootstrapWitness{"hongai.capacity-bootstrap-witness.v1", Owner, s.DataResourceID, s.WitnessRelativePath, data.Path, control, di, ci, ui, digest(manifestBytes), m}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil || len(b) > maxBootstrapWitnessBytes {
		return w, nil, failure("CAPACITY_BOOTSTRAP_WITNESS_TOO_LARGE")
	}
	return w, b, nil
}

// Includes the witness and initialization metadata before either is written.
// During partial recovery it also counts the existing private control files.
func bootstrapPreflight(w bootstrapWitness, o Options, newWitnessBytes, manifestBytes uint64) error {
	m := w.InitialManifest
	if err := preflightInitialization(m, o, manifestBytes); err != nil {
		return err
	}
	l := &Ledger{root: m.ControlRoot, manifest: m, options: o}
	var stable uint64
	var fingerprint string
	for pass := 0; pass < 2; pass++ {
		var total uint64
		parts := []string{}
		resources := append([]Resource(nil), m.Resources...)
		resources = append(resources, Resource{ID: "control", Kind: "data", Path: m.ControlRoot, Mode: "DIRECTORY", Dedicated: true})
		for _, r := range resources {
			u, err := scanResource(r, o)
			if err != nil {
				return failure("CAPACITY_BOOTSTRAP_SNAPSHOT_UNKNOWN")
			}
			total, err = add(total, u.charged)
			if err != nil {
				return err
			}
			parts = append(parts, r.ID+strings.Join(u.fingerprints, "|"))
		}
		fp := digest([]byte(strings.Join(parts, "\n")))
		if pass == 0 {
			stable = total
			fingerprint = fp
		} else if stable != total || fingerprint != fp {
			return failure("CAPACITY_BOOTSTRAP_SNAPSHOT_CHANGED")
		}
	}
	data, err := bootstrapData(m, BootstrapSpec{DataResourceID: w.DataResourceID, WitnessRelativePath: w.WitnessRelativePath})
	if err != nil {
		return err
	}
	ds, err := l.space(data.Path)
	if err != nil || ds.VolumeKey == "" {
		return failure("CAPACITY_BOOTSTRAP_SPACE_UNKNOWN")
	}
	cs, err := l.space(m.ControlRoot)
	if err != nil || cs.VolumeKey == "" {
		return failure("CAPACITY_BOOTSTRAP_SPACE_UNKNOWN")
	}
	var witnessCharge uint64
	if newWitnessBytes > 0 {
		witnessCharge, err = round(newWitnessBytes, ds.AllocationUnit)
		if err != nil {
			return err
		}
		witnessCharge, err = add(witnessCharge, ds.AllocationUnit)
		if err != nil {
			return err
		}
	}
	manifestCharge, err := round(manifestBytes, cs.AllocationUnit)
	if err != nil {
		return err
	}
	manifestCharge, err = add(manifestCharge, cs.AllocationUnit)
	if err != nil {
		return err
	}
	extra, err := add(witnessCharge, manifestCharge)
	if err != nil {
		return err
	}
	peak, err := add(stable, extra)
	if err != nil {
		return err
	}
	if peak > m.Budget.MaximumBytes {
		return failure("CAPACITY_BOOTSTRAP_BUDGET_EXCEEDED_NO_WRITE")
	}
	needed, err := add(extra, o.MinimumFreeBytes)
	if err != nil {
		return err
	}
	if cs.AvailableBytes < needed || (newWitnessBytes > 0 && ds.AvailableBytes < needed) {
		return failure("CAPACITY_BOOTSTRAP_LOW_SPACE_NO_WRITE")
	}
	return nil
}

func bootstrapState(w bootstrapWitness, b []byte, state string, complete, recovery bool) BootstrapState {
	return BootstrapState{State: state, LedgerID: w.InitialManifest.LedgerID, WitnessSHA256: digest(b), InitializationCompleted: complete, RecoveryRequired: recovery}
}

// InspectBootstrap validates only the durable local ownership witness. It
// performs no initialization, ledger opening, ticket mutation or cleanup.
func InspectBootstrap(control, dataRoot string, s BootstrapSpec) (BootstrapState, error) {
	w, b, err := readBootstrapWitness(control, dataRoot, s)
	if err != nil {
		return BootstrapState{}, err
	}
	return bootstrapState(w, b, "OWNED_WITNESS_ONLY", false, false), nil
}

func bootstrapInitializedManifestMatches(w bootstrapWitness, current Manifest, raw []byte) bool {
	initial := w.InitialManifest
	if current.LedgerID != initial.LedgerID || current.Revision != initial.Revision || current.Schema != initial.Schema || current.Owner != initial.Owner || current.Version != initial.Version || current.Budget != initial.Budget || pathKey(current.ControlRoot) != pathKey(initial.ControlRoot) {
		return false
	}
	a, _ := json.Marshal(initial.Roles)
	b, _ := json.Marshal(current.Roles)
	if !bytes.Equal(a, b) {
		return false
	}
	a, _ = json.Marshal(initial.Exclusions)
	b, _ = json.Marshal(current.Exclusions)
	if !bytes.Equal(a, b) {
		return false
	}
	if current.ProgramBindingRevision == 0 {
		return digest(raw) == w.InitialManifestSHA256
	}
	base := map[string]Resource{}
	for _, r := range initial.Resources {
		base[r.ID] = r
	}
	retained := map[string]bool{}
	lastHash := map[string]string{}
	for _, r := range initial.Resources {
		if r.Kind == "program" && r.Mode == "FILE" {
			lastHash[r.ID] = r.ExpectedSHA256
		}
	}
	for _, audit := range current.ProgramBindingHistory {
		if lastHash[audit.ResourceID] == "" || lastHash[audit.ResourceID] != audit.PreviousSourceSHA256 {
			return false
		}
		lastHash[audit.ResourceID] = audit.SourceSHA256
		if audit.RetainedPreviousResourceID != "" {
			retained[audit.RetainedPreviousResourceID] = true
		}
		if audit.PromotedResourceID != "" {
			if !retained[audit.PromotedResourceID] {
				return false
			}
			delete(retained, audit.PromotedResourceID)
		}
	}
	for _, r := range current.Resources {
		if original, ok := base[r.ID]; ok {
			if original.Kind == "program" && original.Mode == "FILE" {
				copy := r
				copy.Path = original.Path
				copy.ExpectedSHA256 = original.ExpectedSHA256
				copy.Evidence = original.Evidence
				if copy != original || r.ExpectedSHA256 != lastHash[r.ID] {
					return false
				}
			} else if r != original {
				return false
			}
			delete(base, r.ID)
		} else {
			if !retained[r.ID] || r.Kind != "program" || r.Mode != "FILE" || !r.RetainedOldVersion || r.Writable {
				return false
			}
			delete(retained, r.ID)
		}
	}
	return len(base) == 0 && len(retained) == 0
}

func CreateWithBootstrap(ctx context.Context, control string, m Manifest, o Options, s BootstrapSpec) (*Ledger, BootstrapState, error) {
	var empty BootstrapState
	if contextOK(ctx) != nil {
		return nil, empty, failure("CAPACITY_CANCELLED")
	}
	o = normalizedOptions(o)
	if o.MaximumEntries < 1 || o.MaximumDepth < 1 || o.MaximumReservations < 1 || o.MaximumReservations > maximumReservations {
		return nil, empty, failure("CAPACITY_SCAN_OPTIONS_INVALID")
	}
	prepared, manifestBytes, err := preparedBootstrapManifest(control, m)
	if err != nil {
		return nil, empty, err
	}
	w, wb, err := createBootstrapWitness(prepared.ControlRoot, prepared, manifestBytes, s)
	if err != nil {
		return nil, empty, err
	}
	data, _ := bootstrapData(prepared, s)
	if _, err = os.Lstat(filepath.Join(data.Path, s.WitnessRelativePath)); !os.IsNotExist(err) {
		return nil, empty, failure("CAPACITY_BOOTSTRAP_EXISTING_WITNESS_REQUIRES_RESUME")
	}
	if err = bootstrapPreflight(w, o, uint64(len(wb)), uint64(len(manifestBytes))); err != nil {
		return nil, empty, err
	}
	anchor, err := os.OpenRoot(data.Path)
	if err != nil {
		return nil, empty, failure("CAPACITY_BOOTSTRAP_DATA_OPEN_FAILED")
	}
	defer anchor.Close()
	f, err := anchor.OpenFile(s.WitnessRelativePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, empty, failure("CAPACITY_BOOTSTRAP_WITNESS_CONFLICT")
	}
	_, we := f.Write(wb)
	se := f.Sync()
	ce := f.Close()
	state := bootstrapState(w, wb, "OWNED_BOOTSTRAP_RECOVERY_REQUIRED", false, true)
	if we != nil || se != nil || ce != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_WITNESS_WRITE_REVIEW_REQUIRED")
	}
	verified, err := readRegular(filepath.Join(data.Path, s.WitnessRelativePath), maxBootstrapWitnessBytes)
	if err != nil || !bytes.Equal(verified, wb) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_WITNESS_WRITE_REVIEW_REQUIRED")
	}
	l, err := Create(prepared.ControlRoot, prepared, o)
	if err != nil {
		return nil, state, err
	}
	return l, bootstrapState(w, wb, "OWNED_INITIALIZED", true, false), nil
}

func readBootstrapWitness(control string, dataRoot string, s BootstrapSpec) (bootstrapWitness, []byte, error) {
	var w bootstrapWitness
	if !validRelative(s.WitnessRelativePath) || strings.Contains(s.WitnessRelativePath, "/") {
		return w, nil, failure("CAPACITY_BOOTSTRAP_SPEC_INVALID")
	}
	b, err := readRegular(filepath.Join(dataRoot, s.WitnessRelativePath), maxBootstrapWitnessBytes)
	if err != nil {
		return w, nil, failure("CAPACITY_BOOTSTRAP_WITNESS_NOT_VERIFIED")
	}
	if strictJSON(b, &w) != nil || w.Schema != "hongai.capacity-bootstrap-witness.v1" || w.Owner != Owner || w.DataResourceID != s.DataResourceID || w.WitnessRelativePath != s.WitnessRelativePath || pathKey(w.ControlRoot) != pathKey(control) || pathKey(w.DataRoot) != pathKey(dataRoot) {
		return w, nil, failure("CAPACITY_BOOTSTRAP_WITNESS_NOT_VERIFIED")
	}
	m, mb, err := preparedBootstrapManifest(control, w.InitialManifest)
	if err != nil || m.LedgerID != w.InitialManifest.LedgerID || digest(mb) != w.InitialManifestSHA256 || (s.ExpectedLedgerID != "" && s.ExpectedLedgerID != m.LedgerID) {
		return w, nil, failure("CAPACITY_BOOTSTRAP_WITNESS_LEDGER_MISMATCH")
	}
	data, err := bootstrapData(m, s)
	if err != nil || pathKey(data.Path) != pathKey(dataRoot) {
		return w, nil, failure("CAPACITY_BOOTSTRAP_WITNESS_DATA_MISMATCH")
	}
	di, err := bootstrapDirectoryIdentity(dataRoot)
	if err != nil || di != w.DataIdentity {
		return w, nil, failure("CAPACITY_BOOTSTRAP_DATA_IDENTITY_CHANGED")
	}
	ci, err := bootstrapDirectoryIdentity(control)
	if err != nil || ci != w.ControlIdentity {
		return w, nil, failure("CAPACITY_BOOTSTRAP_CONTROL_IDENTITY_CHANGED")
	}
	ui, err := bootstrapUserProof()
	if err != nil || ui != w.UserProofSHA256 {
		return w, nil, failure("CAPACITY_BOOTSTRAP_USER_IDENTITY_CHANGED")
	}
	return w, b, nil
}

// Resume does not infer ownership from a deterministic control name. It needs
// the durable witness plus exact data/control native identities and user proof.
// Missing/partial manifest is repaired only while reservations are empty and
// its existing bytes are a prefix of the originally prepared manifest.
func ResumeWithBootstrap(ctx context.Context, control, dataRoot string, o Options, s BootstrapSpec) (*Ledger, BootstrapState, error) {
	var empty BootstrapState
	if contextOK(ctx) != nil {
		return nil, empty, failure("CAPACITY_CANCELLED")
	}
	o = normalizedOptions(o)
	if o.MaximumEntries < 1 || o.MaximumDepth < 1 || o.MaximumReservations < 1 || o.MaximumReservations > maximumReservations {
		return nil, empty, failure("CAPACITY_SCAN_OPTIONS_INVALID")
	}
	w, wb, err := readBootstrapWitness(control, dataRoot, s)
	if err != nil {
		return nil, empty, err
	}
	state := bootstrapState(w, wb, "OWNED_BOOTSTRAP_RECOVERY_REQUIRED", false, true)
	entries, err := os.ReadDir(control)
	if err != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_CONTROL_UNREADABLE")
	}
	for _, e := range entries {
		if e.Name() != "manifest.json" && e.Name() != "ledger.lock" && e.Name() != "reservations" {
			return nil, state, failure("CAPACITY_BOOTSTRAP_UNKNOWN_CONTROL_CONTENT")
		}
	}
	manifestPath := filepath.Join(control, "manifest.json")
	if existing, e := readRegular(manifestPath, maxMetadataBytes); e == nil {
		var current Manifest
		if strictJSON(existing, &current) == nil && validateManifest(current, control) == nil {
			if !bootstrapInitializedManifestMatches(w, current, existing) {
				return nil, state, failure("CAPACITY_BOOTSTRAP_INITIALIZED_LEDGER_MISMATCH")
			}
			data, e := bootstrapData(current, s)
			if e != nil || pathKey(data.Path) != pathKey(dataRoot) {
				return nil, state, failure("CAPACITY_BOOTSTRAP_INITIALIZED_DATA_MISMATCH")
			}
			l, e := Open(control, o)
			if e != nil {
				return nil, state, e
			}
			r := l.Measure(ctx)
			return l, bootstrapState(w, wb, "OWNED_INITIALIZED", true, !r.CatalogComplete || !r.WithinDesignBudget), nil
		}
	}
	// No unknown reservation may be erased or hidden by rebuilding a manifest.
	reservationPath := filepath.Join(control, "reservations")
	if info, e := os.Lstat(reservationPath); e == nil {
		if linked(info) || !info.IsDir() {
			return nil, state, failure("CAPACITY_BOOTSTRAP_RESERVATION_DIRECTORY_UNKNOWN")
		}
		children, e := os.ReadDir(reservationPath)
		if e != nil || len(children) != 0 {
			return nil, state, failure("CAPACITY_BOOTSTRAP_HELD_RESERVATIONS_REQUIRE_REVIEW")
		}
	} else if !os.IsNotExist(e) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_RESERVATION_DIRECTORY_UNKNOWN")
	}
	_, mb, err := preparedBootstrapManifest(control, w.InitialManifest)
	if err != nil {
		return nil, state, err
	}
	if _, e := os.Lstat(manifestPath); e == nil {
		safe, e := readRegular(manifestPath, maxMetadataBytes)
		if e != nil || len(safe) > len(mb) || !bytes.HasPrefix(mb, safe) {
			return nil, state, failure("CAPACITY_BOOTSTRAP_PARTIAL_MANIFEST_UNKNOWN")
		}
	} else if !os.IsNotExist(e) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_PARTIAL_MANIFEST_UNKNOWN")
	}
	if _, e := os.Lstat(filepath.Join(control, "ledger.lock")); e == nil {
		if _, e = readRegular(filepath.Join(control, "ledger.lock"), 0); e != nil {
			return nil, state, e
		}
	} else if !os.IsNotExist(e) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_UNKNOWN")
	}
	if err = bootstrapPreflight(w, o, 0, uint64(len(mb))); err != nil {
		return nil, state, err
	}
	anchor, err := os.OpenRoot(control)
	if err != nil {
		return nil, state, failure("CAPACITY_CONTROL_OPEN_FAILED")
	}
	defer anchor.Close()
	if _, e := anchor.Lstat("reservations"); os.IsNotExist(e) {
		if e = anchor.Mkdir("reservations", 0700); e != nil {
			return nil, state, failure("CAPACITY_BOOTSTRAP_RESERVATION_CREATE_FAILED")
		}
	}
	if _, e := anchor.Lstat("ledger.lock"); os.IsNotExist(e) {
		f, e := anchor.OpenFile("ledger.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_CREATE_FAILED")
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_SYNC_FAILED")
		}
	}
	lockBefore, err := checkedPath(filepath.Join(control, "ledger.lock"), false)
	if err != nil || lockBefore.Size() != 0 {
		return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_UNKNOWN")
	}
	lock, err := anchor.OpenFile("ledger.lock", os.O_RDWR, 0)
	if err != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_UNKNOWN")
	}
	defer lock.Close()
	lockOpened, err := lock.Stat()
	if err != nil || !os.SameFile(lockBefore, lockOpened) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_LOCK_UNKNOWN")
	}
	if _, _, err = fileFacts(lock); err != nil {
		return nil, state, err
	}
	unlock, err := lockHandle(ctx, lock)
	if err != nil {
		return nil, state, err
	}
	defer unlock()
	if _, _, err = readBootstrapWitness(control, dataRoot, s); err != nil {
		return nil, state, err
	}
	entries, err = os.ReadDir(control)
	if err != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_CONTROL_UNREADABLE")
	}
	for _, e := range entries {
		if e.Name() != "manifest.json" && e.Name() != "ledger.lock" && e.Name() != "reservations" {
			return nil, state, failure("CAPACITY_BOOTSTRAP_UNKNOWN_CONTROL_CONTENT")
		}
	}
	if current, e := readRegular(manifestPath, maxMetadataBytes); e == nil && bytes.Equal(current, mb) {
		l, e := Open(control, o)
		if e != nil {
			return nil, state, e
		}
		r := l.measureLocked(ctx)
		return l, bootstrapState(w, wb, "OWNED_INITIALIZED", true, !r.CatalogComplete || !r.WithinDesignBudget), nil
	}
	children, err := os.ReadDir(reservationPath)
	if err != nil || len(children) != 0 {
		return nil, state, failure("CAPACITY_BOOTSTRAP_HELD_RESERVATIONS_REQUIRE_REVIEW")
	}
	if err = bootstrapPreflight(w, o, 0, uint64(len(mb))); err != nil {
		return nil, state, err
	}
	flags := os.O_RDWR
	if _, e := anchor.Lstat("manifest.json"); os.IsNotExist(e) {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := anchor.OpenFile("manifest.json", flags, 0600)
	if err != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_MANIFEST_OPEN_FAILED")
	}
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || linked(before) {
		f.Close()
		return nil, state, failure("CAPACITY_BOOTSTRAP_MANIFEST_IDENTITY_UNKNOWN")
	}
	old, err := readRegular(manifestPath, maxMetadataBytes)
	if err != nil || len(old) > len(mb) || !bytes.HasPrefix(mb, old) {
		f.Close()
		return nil, state, failure("CAPACITY_BOOTSTRAP_PARTIAL_MANIFEST_UNKNOWN")
	}
	now, err := os.Lstat(manifestPath)
	if err != nil || !os.SameFile(before, now) {
		f.Close()
		return nil, state, failure("CAPACITY_BOOTSTRAP_MANIFEST_IDENTITY_UNKNOWN")
	}
	if _, err = f.Seek(int64(len(old)), 0); err == nil {
		_, err = f.Write(mb[len(old):])
	}
	syncErr := f.Sync()
	f.Close()
	if err != nil || syncErr != nil {
		return nil, state, failure("CAPACITY_BOOTSTRAP_MANIFEST_COMPLETION_FAILED")
	}
	verified, err := readRegular(manifestPath, maxMetadataBytes)
	if err != nil || !bytes.Equal(verified, mb) {
		return nil, state, failure("CAPACITY_BOOTSTRAP_MANIFEST_COMPLETION_FAILED")
	}
	l, err := Open(control, o)
	if err != nil {
		return nil, state, err
	}
	return l, bootstrapState(w, wb, "OWNED_INITIALIZED", true, false), nil
}
