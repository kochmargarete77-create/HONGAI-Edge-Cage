package capacity

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Only a registered read-only program FILE may be rebound. The caller must
// validate the old installed runtime receipt and new signed release source;
// this library records those evidence digests and measures the actual roots.
// There is intentionally no field for changing data roots, roles or budgets.
type ProgramSourceRebind struct {
	ResourceID                string   `json:"resourceId"`
	ExpectedOldManifestSHA256 string   `json:"expectedOldManifestSha256"`
	NewPath                   string   `json:"newPath"` // local/private input only
	NewExpectedSHA256         string   `json:"newExpectedSha256"`
	Evidence                  Evidence `json:"evidence"`
	PreservedRuntimeEvidence  Evidence `json:"preservedRuntimeEvidence"`
}

type ProgramSourceRebindResult struct {
	Status                                string `json:"status"`
	BindingID                             string `json:"bindingId"`
	ResourceID                            string `json:"resourceId"`
	ManifestSHA256                        string `json:"manifestSha256"`
	ProgramBindingRevision                uint64 `json:"programBindingRevision"`
	ResourceRevision                      uint64 `json:"resourceRevision"`
	HeldReservations                      int    `json:"heldReservations"`
	HeldCopyingReservations               int    `json:"heldCopyingReservations"`
	HeldReservedBytes                     uint64 `json:"heldReservedBytes"`
	ProjectedMetadataReplacementPeakBytes uint64 `json:"projectedMetadataReplacementPeakBytes"`
	NormalWritesRequireRecovery           bool   `json:"normalWritesRequireRecovery"`
	RuntimeReceiptVerifiedByCore          bool   `json:"runtimeReceiptVerifiedByCore"` // false; caller verifies receipt semantics
	RetainedPreviousResourceID            string `json:"retainedPreviousResourceId,omitempty"`
	PromotedResourceID                    string `json:"promotedResourceId,omitempty"`
}

func cloneManifest(m Manifest) Manifest {
	b, _ := json.Marshal(m)
	var out Manifest
	_ = json.Unmarshal(b, &out)
	return out
}

func proposedProgramSource(old Manifest, replacement Resource, audit ProgramBindingAudit) (Manifest, error) {
	var active Resource
	found := false
	for _, r := range old.Resources {
		if r.ID == audit.ResourceID {
			active = r
			found = true
			break
		}
	}
	if !found || active.Kind != "program" || active.Mode != "FILE" || active.Writable || active.RetainedOldVersion || active.ExpectedSHA256 != audit.PreviousSourceSHA256 {
		return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_FILE_REQUIRED")
	}
	if replacement.ID != active.ID || replacement.ExpectedSHA256 != audit.SourceSHA256 || replacement.Evidence != audit.SourceEvidence {
		return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_EVIDENCE_MISMATCH")
	}
	allowed := cloneManifest(old)
	allowed.ProgramBindingRevision++
	allowed.ProgramBindingHistory = append(allowed.ProgramBindingHistory, audit)
	if audit.PromotedResourceID != "" {
		promoted := false
		resources := make([]Resource, 0, len(allowed.Resources))
		for _, r := range allowed.Resources {
			if r.ID == audit.PromotedResourceID {
				if r.ID == active.ID || r.Kind != "program" || r.Mode != "FILE" || r.Writable || !r.RetainedOldVersion || r.Path != replacement.Path || r.ExpectedSHA256 != replacement.ExpectedSHA256 {
					return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_PROMOTION_INVALID")
				}
				promoted = true
			} else {
				resources = append(resources, r)
			}
		}
		if !promoted {
			return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_PROMOTION_INVALID")
		}
		allowed.Resources = resources
		for i := range allowed.Roles {
			seen := map[string]bool{}
			refs := []string{}
			for _, id := range allowed.Roles[i].Resources {
				if id == audit.PromotedResourceID {
					id = active.ID
				}
				if !seen[id] {
					refs = append(refs, id)
					seen[id] = true
				}
			}
			if len(allowed.Roles[i].Resources) > 0 {
				allowed.Roles[i].Resources = refs
			}
		}
	}
	for i := range allowed.Resources {
		if allowed.Resources[i].ID == active.ID {
			allowed.Resources[i].Path = replacement.Path
			allowed.Resources[i].ExpectedSHA256 = replacement.ExpectedSHA256
			allowed.Resources[i].Evidence = replacement.Evidence
		}
	}
	if audit.RetainedPreviousResourceID != "" {
		if active.Path == replacement.Path || !tokenPattern.MatchString(audit.RetainedPreviousResourceID) {
			return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_RETENTION_INVALID")
		}
		retained := 0
		for _, r := range allowed.Resources {
			if r.ID == audit.RetainedPreviousResourceID {
				return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_RETENTION_INVALID")
			}
			if r.Kind == "program" && r.RetainedOldVersion {
				retained++
			}
		}
		if retained >= maximumRetainedProgramSources {
			return Manifest{}, failure("CAPACITY_PROGRAM_SOURCE_HISTORY_LIMIT_NO_WRITE")
		}
		active.ID = audit.RetainedPreviousResourceID
		active.RetainedOldVersion = true
		allowed.Resources = append(allowed.Resources, active)
	}
	return allowed, nil
}

func (l *Ledger) previousProgramSourceExists(r Resource) (bool, error) {
	// Only exact file absence in an existing, reachable, non-linked parent is
	// accepted. Missing/unreachable volumes or parent directories are UNKNOWN.
	parent := filepath.Dir(r.Path)
	if _, err := checkedPath(parent, true); err != nil {
		return false, failure("CAPACITY_OLD_PROGRAM_SOURCE_LOCATION_UNKNOWN")
	}
	s, err := l.space(parent)
	if err != nil || s.VolumeKey == "" || s.AllocationUnit == 0 {
		return false, failure("CAPACITY_OLD_PROGRAM_SOURCE_LOCATION_UNKNOWN")
	}
	info, err := os.Lstat(r.Path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, failure("CAPACITY_OLD_PROGRAM_SOURCE_LOCATION_UNKNOWN")
	}
	anchor, err := os.OpenRoot(parent)
	if err != nil {
		return false, failure("CAPACITY_OLD_PROGRAM_SOURCE_LOCATION_UNKNOWN")
	}
	defer anchor.Close()
	if _, _, _, err = accountFile(anchor, filepath.Base(r.Path), info, r.ExpectedSHA256); err != nil {
		return false, failure("CAPACITY_OLD_PROGRAM_SOURCE_CHANGED_OR_UNKNOWN")
	}
	return true, nil
}

// Enforces the same narrow mutation surface for normal commit and explicit
// pending-metadata recovery. Resource Revision (including all ticket bindings)
// stays unchanged. ProgramBindingRevision is its independent source epoch.
func validateProgramSourceTransition(old, next Manifest, expected string) error {
	if old.ProgramBindingRevision == ^uint64(0) || next.ProgramBindingRevision != old.ProgramBindingRevision+1 || len(next.ProgramBindingHistory) != len(old.ProgramBindingHistory)+1 {
		return failure("CAPACITY_PROGRAM_SOURCE_TRANSITION_INVALID")
	}
	audit := next.ProgramBindingHistory[len(next.ProgramBindingHistory)-1]
	if audit.PreviousManifestSHA256 != expected || audit.ProgramBindingRevision != next.ProgramBindingRevision {
		return failure("CAPACITY_PROGRAM_SOURCE_CAS_MISMATCH")
	}
	var replacement Resource
	for _, r := range next.Resources {
		if r.ID == audit.ResourceID {
			replacement = r
			break
		}
	}
	allowed, err := proposedProgramSource(old, replacement, audit)
	if err != nil {
		return err
	}
	a, _ := json.Marshal(allowed)
	b, _ := json.Marshal(next)
	if !bytes.Equal(a, b) {
		return failure("CAPACITY_PROGRAM_SOURCE_UNRELATED_CHANGE_REJECTED")
	}
	return validateManifest(next, old.ControlRoot)
}

func (l *Ledger) programSourceSnapshot(ctx context.Context) Report {
	one := l.measureOnceWithHeld(true)
	two := l.measureOnceWithHeld(true)
	if !one.CatalogComplete || contextOK(ctx) != nil || one.fingerprint != two.fingerprint || one.OutstandingReservedBytes != two.OutstandingReservedBytes {
		two.finding("control", "CAPACITY_PROGRAM_SOURCE_SNAPSHOT_UNKNOWN")
		two.CatalogComplete = false
		two.WithinDesignBudget = false
		two.Status = "UNKNOWN"
	}
	two.Scope = "PROGRAM_SOURCE_REBIND_PREFLIGHT_HELD_TRANSACTIONS_COUNTED_NOT_RECOVERED"
	return two
}

// RebindProgramSource uses digest CAS and the existing OS ledger lock. It never
// recreates a ledger, changes resource Revision or modifies/releases tickets.
// A recognized COPYing stage is counted in addition to its full held ticket;
// committing a new source does not authorize normal writes before recovery.
func (l *Ledger) RebindProgramSource(ctx context.Context, p ProgramSourceRebind) (ProgramSourceRebindResult, error) {
	var out ProgramSourceRebindResult
	if !hashPattern.MatchString(p.ExpectedOldManifestSHA256) || p.ExpectedOldManifestSHA256 != l.manifestDigest {
		return out, failure("CAPACITY_PROGRAM_SOURCE_CAS_MISMATCH")
	}
	if !hashPattern.MatchString(p.NewExpectedSHA256) || !validEvidence(p.Evidence) || !validEvidence(p.PreservedRuntimeEvidence) {
		return out, failure("CAPACITY_PROGRAM_SOURCE_EVIDENCE_REQUIRED")
	}
	clean, err := cleanAbsolute(p.NewPath)
	if err != nil || clean != p.NewPath {
		return out, failure("CAPACITY_PROGRAM_SOURCE_PATH_INVALID")
	}
	release, err := l.acquire(ctx)
	if err != nil {
		return out, err
	}
	defer release()
	resource, err := l.resource(p.ResourceID)
	if err != nil || resource.Kind != "program" || resource.Mode != "FILE" || resource.Writable || resource.RetainedOldVersion {
		return out, failure("CAPACITY_PROGRAM_SOURCE_FILE_REQUIRED")
	}
	if resource.Path == p.NewPath && resource.ExpectedSHA256 == p.NewExpectedSHA256 && resource.Evidence == p.Evidence {
		return out, failure("CAPACITY_PROGRAM_SOURCE_CHANGE_REQUIRED")
	}
	if l.manifest.ProgramBindingRevision == ^uint64(0) {
		return out, failure("CAPACITY_PROGRAM_SOURCE_REVISION_EXHAUSTED")
	}
	id, err := randomID()
	if err != nil {
		return out, err
	}
	audit := ProgramBindingAudit{BindingID: id, ResourceID: p.ResourceID, PreviousManifestSHA256: p.ExpectedOldManifestSHA256, PreviousSourceSHA256: resource.ExpectedSHA256, SourceSHA256: p.NewExpectedSHA256, SourceEvidence: p.Evidence, PreservedRuntimeEvidence: p.PreservedRuntimeEvidence, ProgramBindingRevision: l.manifest.ProgramBindingRevision + 1, CreatedUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	if resource.Path != p.NewPath {
		if oldInfo, e := os.Lstat(resource.Path); e == nil {
			if newInfo, e := os.Lstat(p.NewPath); e == nil && os.SameFile(oldInfo, newInfo) {
				return out, failure("CAPACITY_PROGRAM_SOURCE_PATH_ALIAS_REJECTED")
			}
		}
		exists, e := l.previousProgramSourceExists(resource)
		if e != nil {
			return out, e
		}
		if exists {
			audit.RetainedPreviousResourceID = "retained-" + id[:24]
		}
		for _, r := range l.manifest.Resources {
			if r.ID != resource.ID && r.Path == p.NewPath {
				if r.Kind != "program" || r.Mode != "FILE" || !r.RetainedOldVersion || r.ExpectedSHA256 != p.NewExpectedSHA256 {
					return out, failure("CAPACITY_PROGRAM_SOURCE_PROMOTION_INVALID")
				}
				audit.PromotedResourceID = r.ID
			}
		}
	}
	replacement := resource
	replacement.Path = p.NewPath
	replacement.ExpectedSHA256 = p.NewExpectedSHA256
	replacement.Evidence = p.Evidence
	next, err := proposedProgramSource(l.manifest, replacement, audit)
	if err != nil {
		return out, err
	}
	if err = validateProgramSourceTransition(l.manifest, next, p.ExpectedOldManifestSHA256); err != nil {
		return out, err
	}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil || len(b) > maxMetadataBytes {
		return out, failure("CAPACITY_PROGRAM_SOURCE_CATALOG_TOO_LARGE")
	}
	// On-disk manifest is still old. Candidate scans the NEW source, all actual
	// other roots, existing old runtime copies and every held reservation.
	candidate := &Ledger{root: l.root, manifest: next, options: l.options, manifestDigest: l.manifestDigest}
	r := candidate.programSourceSnapshot(ctx)
	if !r.CatalogComplete || !r.WithinDesignBudget {
		return out, failure("CAPACITY_PROGRAM_SOURCE_UNKNOWN_OR_OVER_BUDGET_NO_WRITE")
	}
	s, ok := r.spaces["control"]
	if !ok {
		return out, failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
	}
	metadata, err := round(uint64(len(b)), s.AllocationUnit)
	if err != nil {
		return out, err
	}
	metadata, err = add(metadata, s.AllocationUnit)
	if err != nil {
		return out, err
	}
	peak, err := add(r.ProjectedUpdatePeakBytes, metadata)
	if err != nil {
		return out, err
	}
	if peak > l.manifest.Budget.MaximumBytes {
		return out, failure("CAPACITY_PROGRAM_SOURCE_METADATA_PEAK_EXCEEDED_NO_WRITE")
	}
	if err = l.freeSpaceAccepts(r, "", 0, metadata); err != nil {
		return out, err
	}
	out = ProgramSourceRebindResult{Status: "RECOVERY_REVIEW_REQUIRED", BindingID: id, ResourceID: p.ResourceID, ProgramBindingRevision: next.ProgramBindingRevision, ResourceRevision: next.Revision, HeldReservations: r.ActiveReservations, HeldReservedBytes: r.OutstandingReservedBytes, ProjectedMetadataReplacementPeakBytes: peak}
	out.RetainedPreviousResourceID = audit.RetainedPreviousResourceID
	out.PromotedResourceID = audit.PromotedResourceID
	for _, record := range r.reservations {
		if record.Phase == "COPYING" {
			out.HeldCopyingReservations++
			out.NormalWritesRequireRecovery = true
		}
	}
	anchor, err := os.OpenRoot(l.root)
	if err != nil {
		return out, failure("CAPACITY_CONTROL_OPEN_FAILED")
	}
	defer anchor.Close()
	name := ".hongai-program-source-" + id + ".pending"
	f, err := anchor.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return out, failure("CAPACITY_PROGRAM_SOURCE_PENDING_CREATE_FAILED")
	}
	_, writeErr := f.Write(b)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return out, failure("CAPACITY_PROGRAM_SOURCE_PENDING_RETAINED_REVIEW")
	}
	verified, err := readRegular(filepath.Join(l.root, name), maxMetadataBytes)
	if err != nil || !bytes.Equal(verified, b) {
		return out, failure("CAPACITY_PROGRAM_SOURCE_PENDING_RETAINED_REVIEW")
	}
	oldBytes, err := readRegular(filepath.Join(l.root, "manifest.json"), maxMetadataBytes)
	if err != nil || digest(oldBytes) != p.ExpectedOldManifestSHA256 {
		return out, failure("CAPACITY_PROGRAM_SOURCE_CAS_FAILED_PENDING_RETAINED")
	}
	if contextOK(ctx) != nil {
		return out, failure("CAPACITY_PROGRAM_SOURCE_CANCELLED_PENDING_RETAINED")
	}
	if err = anchor.Rename(name, "manifest.json"); err != nil {
		return out, failure("CAPACITY_PROGRAM_SOURCE_REPLACE_FAILED_PENDING_RETAINED")
	}
	committed, err := readRegular(filepath.Join(l.root, "manifest.json"), maxMetadataBytes)
	if err != nil || !bytes.Equal(committed, b) {
		return out, failure("CAPACITY_PROGRAM_SOURCE_COMMIT_REVIEW_REQUIRED")
	}
	out.Status = "PROGRAM_SOURCE_REBOUND_REOPEN_REQUIRED"
	out.ManifestSHA256 = digest(b)
	return out, nil
}

// Explicit recovery discards only a fully verified, uncommitted private
// manifest proposal. It does not delete resources, runtime copies or tickets.
// Partial/corrupt proposals require review rather than automatic deletion.
func (l *Ledger) DiscardUncommittedProgramSource(ctx context.Context, bindingID, expectedCurrentManifestSHA256 string) error {
	if !idPattern.MatchString(bindingID) || expectedCurrentManifestSHA256 != l.manifestDigest {
		return failure("CAPACITY_PROGRAM_SOURCE_RECOVERY_CAS_MISMATCH")
	}
	release, err := l.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	name := ".hongai-program-source-" + bindingID + ".pending"
	b, err := readRegular(filepath.Join(l.root, name), maxMetadataBytes)
	if err != nil {
		return failure("CAPACITY_PROGRAM_SOURCE_PENDING_NOT_VERIFIED")
	}
	var next Manifest
	if strictJSON(b, &next) != nil || len(next.ProgramBindingHistory) == 0 || next.ProgramBindingHistory[len(next.ProgramBindingHistory)-1].BindingID != bindingID {
		return failure("CAPACITY_PROGRAM_SOURCE_PENDING_NOT_VERIFIED")
	}
	if err = validateProgramSourceTransition(l.manifest, next, expectedCurrentManifestSHA256); err != nil {
		return err
	}
	anchor, err := os.OpenRoot(l.root)
	if err != nil {
		return failure("CAPACITY_CONTROL_OPEN_FAILED")
	}
	defer anchor.Close()
	if err = anchor.Remove(name); err != nil {
		return failure("CAPACITY_PROGRAM_SOURCE_PENDING_REMOVE_FAILED")
	}
	return nil
}
