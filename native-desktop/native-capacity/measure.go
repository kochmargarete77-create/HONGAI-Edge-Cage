package capacity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Finding struct {
	ResourceID string `json:"resourceId"`
	Code       string `json:"code"`
}
type ResourceUsage struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	Mode           string `json:"mode"`
	LogicalBytes   uint64 `json:"logicalBytes"`
	AllocatedBytes uint64 `json:"allocatedBytes"`
	ChargedBytes   uint64 `json:"chargedBytes"`
	Files          int    `json:"files"`
	Status         string `json:"status"`
}
type RoleObservation struct {
	Kind           string `json:"kind"`
	Mode           string `json:"mode"`
	EvidenceID     string `json:"evidenceId"`
	IntegrityBasis string `json:"integrityBasis"`
}

type ExclusionObservation struct {
	Kind                 string `json:"kind"`
	Mode                 string `json:"mode"`
	EvidenceID           string `json:"evidenceId"`
	ExplicitPathDeclared bool   `json:"explicitPathDeclared"`
}

// Report intentionally has no absolute or relative filesystem paths. Registry
// paths and transaction destinations belong only in the private local ledger.
type Report struct {
	Schema                           string                 `json:"schema"`
	Status                           string                 `json:"status"`
	ObservedUTC                      string                 `json:"observedUtc"`
	Scope                            string                 `json:"scope"`
	Revision                         uint64                 `json:"revision"`
	ProgramBindingRevision           uint64                 `json:"programBindingRevision"`
	Budget                           Budget                 `json:"budget"`
	Resources                        []ResourceUsage        `json:"resources"`
	Roles                            []RoleObservation      `json:"roles"`
	Exclusions                       []ExclusionObservation `json:"exclusions"`
	ExclusionPathsEnumerated         bool                   `json:"exclusionPathsEnumerated"`
	ExcludedResourceAbsenceVerified  bool                   `json:"excludedResourceAbsenceVerified"`
	PolicyOnlyExclusions             bool                   `json:"policyOnlyExclusions"`
	RetainedOldVersionBreakdownKnown bool                   `json:"retainedOldVersionBreakdownKnown"`
	Findings                         []Finding              `json:"findings"`
	CatalogComplete                  bool                   `json:"catalogComplete"`
	CurrentLogicalBytes              uint64                 `json:"currentLogicalBytes"`
	CurrentAllocatedBytes            uint64                 `json:"currentAllocatedBytes"`
	StableChargedBytes               uint64                 `json:"stableChargedBytes"`
	PlannedAdditionalBytes           uint64                 `json:"plannedAdditionalBytes"`
	RetainedOldVersionBytes          uint64                 `json:"retainedOldVersionBytes"`
	OutstandingReservedBytes         uint64                 `json:"outstandingReservedBytes"`
	ProjectedUpdatePeakBytes         uint64                 `json:"projectedUpdatePeakBytes"`
	WithinDesignBudget               bool                   `json:"withinDesignBudget"`
	ActiveReservations               int                    `json:"activeReservations"`
	FullDeploymentMeasured           bool                   `json:"fullDeploymentMeasured"`
	OfficialClaudeExcluded           bool                   `json:"officialClaudeExcluded"`
	BusinessProjectsExcluded         bool                   `json:"businessProjectsExcluded"`
	OSHardQuotaEnforced              bool                   `json:"osHardQuotaEnforced"`
	ExternalWritesIntercepted        bool                   `json:"externalWritesIntercepted"`
	InstalledWritersIntegrated       bool                   `json:"installedWritersIntegrated"`
	PowerLossDurabilityAccepted      bool                   `json:"powerLossDurabilityAccepted"`
	DirectoryMetadataIncluded        bool                   `json:"directoryMetadataIncluded"`
	SuppliedSpaceProbe               bool                   `json:"suppliedSpaceProbe"`
	ControlledWriterAPIScope         string                 `json:"controlledWriterApiScope"`
	fingerprint                      string
	spaces                           map[string]Space
	reservations                     []reservationRecord
}

func newReport(l *Ledger) Report {
	return Report{Schema: "hongai.capacity-measurement.v1", Status: "UNKNOWN", ObservedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Scope: "EXPLICIT_CATALOG_CURRENT_FILES_AND_CONSERVATIVE_RESERVATIONS_NOT_FULL_DEPLOYMENT", Revision: l.manifest.Revision, ProgramBindingRevision: l.manifest.ProgramBindingRevision, Budget: l.manifest.Budget,
		Resources: []ResourceUsage{}, Roles: []RoleObservation{}, Exclusions: []ExclusionObservation{}, Findings: []Finding{}, OfficialClaudeExcluded: true, BusinessProjectsExcluded: true,
		SuppliedSpaceProbe: l.options.SpaceProbe != nil, ControlledWriterAPIScope: "NEW_FILES_THROUGH_THIS_LEDGER_ONLY_NO_OVERWRITE_NO_RECOVERY_DELETION", spaces: map[string]Space{}}
}
func (r *Report) finding(id, code string) {
	if len(r.Findings) < 32 {
		r.Findings = append(r.Findings, Finding{id, code})
	}
}

type treeUsage struct {
	logical, allocated, charged uint64
	files                       int
	fingerprints                []string
}

func accountFile(root *os.Root, name string, before os.FileInfo, expected string) (uint64, uint64, string, error) {
	if linked(before) || !before.Mode().IsRegular() {
		return 0, 0, "", failure("CAPACITY_LINK_OR_SPECIAL_FILE_REJECTED")
	}
	f, err := root.Open(name)
	if err != nil {
		return 0, 0, "", failure("CAPACITY_FILE_UNREADABLE")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return 0, 0, "", failure("CAPACITY_FILE_CHANGED")
	}
	logical, allocated, err := fileFacts(f)
	if err != nil {
		return 0, 0, "", err
	}
	if expected != "" {
		h := sha256.New()
		if _, err = io.Copy(h, f); err != nil {
			return 0, 0, "", failure("CAPACITY_PROGRAM_HASH_UNREADABLE")
		}
		if hex.EncodeToString(h.Sum(nil)) != expected {
			return 0, 0, "", failure("CAPACITY_REGISTERED_PROGRAM_HASH_CHANGED")
		}
	}
	end, err := root.Lstat(name)
	if err != nil || linked(end) || !os.SameFile(before, end) || end.Size() != before.Size() || !end.ModTime().Equal(before.ModTime()) {
		return 0, 0, "", failure("CAPACITY_FILE_CHANGED")
	}
	logical2, allocated2, err := fileFacts(f)
	if err != nil || logical != logical2 || allocated != allocated2 {
		return 0, 0, "", failure("CAPACITY_FILE_ALLOCATION_CHANGED")
	}
	return logical, allocated, name + "|" + identityText(end) + "|" + stringMustJSON([]uint64{logical, allocated}), nil
}
func stringMustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func scanResource(resource Resource, o Options) (treeUsage, error) {
	return scanResourceWithStages(resource, o, nil)
}

func scanResourceWithStages(resource Resource, o Options, knownStages map[string]reservationRecord) (treeUsage, error) {
	u := treeUsage{}
	initial, err := checkedPath(resource.Path, resource.Mode == "DIRECTORY")
	if err != nil {
		return u, err
	}
	openPath := resource.Path
	if resource.Mode == "FILE" {
		openPath = filepath.Dir(resource.Path)
	}
	root, err := os.OpenRoot(openPath)
	if err != nil {
		return u, failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer root.Close()
	addFile := func(name string, info os.FileInfo, expected string) error {
		logical, allocated, fp, e := accountFile(root, name, info, expected)
		if e != nil {
			return e
		}
		charged := logical
		if allocated > charged {
			charged = allocated
		}
		if u.logical, e = add(u.logical, logical); e != nil {
			return e
		}
		if u.allocated, e = add(u.allocated, allocated); e != nil {
			return e
		}
		if u.charged, e = add(u.charged, charged); e != nil {
			return e
		}
		u.files++
		u.fingerprints = append(u.fingerprints, fp)
		if u.files > o.MaximumEntries {
			return failure("CAPACITY_ENTRY_LIMIT_UNKNOWN")
		}
		return nil
	}
	if resource.Mode == "FILE" {
		if err = addFile(filepath.Base(resource.Path), initial, resource.ExpectedSHA256); err != nil {
			return u, err
		}
	} else {
		var walk func(string, int) error
		entries := 0
		walk = func(dir string, depth int) error {
			if depth > o.MaximumDepth {
				return failure("CAPACITY_DEPTH_LIMIT_UNKNOWN")
			}
			before, e := root.Lstat(dir)
			if e != nil || linked(before) || !before.IsDir() {
				return failure("CAPACITY_DIRECTORY_UNKNOWN_OR_LINKED")
			}
			f, e := root.Open(dir)
			if e != nil {
				return failure("CAPACITY_DIRECTORY_UNREADABLE")
			}
			defer f.Close()
			for {
				batch, e := f.ReadDir(128)
				for _, entry := range batch {
					entries++
					if entries > o.MaximumEntries {
						return failure("CAPACITY_ENTRY_LIMIT_UNKNOWN")
					}
					name := entry.Name()
					if strings.ContainsAny(name, "\x00\r\n") {
						return failure("CAPACITY_UNSAFE_ENTRY_UNKNOWN")
					}
					path := name
					if dir != "." {
						path = dir + "/" + name
					}
					info, se := root.Lstat(path)
					if se != nil || linked(info) {
						return failure("CAPACITY_ENTRY_UNKNOWN_OR_LINKED")
					}
					if strings.HasPrefix(name, ".hongai-capacity-stage-") {
						record, known := knownStages[path]
						if !known || record.Phase != "COPYING" || record.Plan.ResourceID != resource.ID || !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) > record.PayloadCharge {
							return failure("CAPACITY_INCOMPLETE_TRANSACTION_REVIEW_REQUIRED")
						}
					}
					if info.IsDir() {
						if se = walk(path, depth+1); se != nil {
							return se
						}
					} else {
						if se = addFile(path, info, ""); se != nil {
							return se
						}
						if record, known := knownStages[path]; known {
							file, e := root.Open(path)
							if e != nil {
								return failure("CAPACITY_STAGE_ALLOCATION_UNKNOWN")
							}
							logical, allocated, e := fileFacts(file)
							file.Close()
							if e != nil || logical > record.PayloadCharge || allocated > record.PayloadCharge {
								return failure("CAPACITY_STAGE_ALLOCATION_UNKNOWN")
							}
						}
					}
				}
				if e == io.EOF {
					break
				}
				if e != nil {
					return failure("CAPACITY_DIRECTORY_READ_FAILED")
				}
			}
			after, e := root.Lstat(dir)
			if e != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				return failure("CAPACITY_DIRECTORY_CHANGED_DURING_SCAN")
			}
			u.fingerprints = append(u.fingerprints, dir+"|"+identityText(after))
			return nil
		}
		if err = walk(".", 0); err != nil {
			return u, err
		}
	}
	end, err := checkedPath(resource.Path, resource.Mode == "DIRECTORY")
	if err != nil || !os.SameFile(initial, end) {
		return u, failure("CAPACITY_RESOURCE_ROOT_CHANGED")
	}
	sort.Strings(u.fingerprints)
	return u, nil
}

func (l *Ledger) measureOnce() Report {
	return l.measureOnceWithHeld(false)
}

func (l *Ledger) measureOnceWithHeld(allowHeld bool) Report {
	r := newReport(l)
	current, err := readRegular(filepath.Join(l.root, "manifest.json"), maxMetadataBytes)
	if err != nil || digest(current) != l.manifestDigest {
		r.finding("control", "CAPACITY_CATALOG_CHANGED_REOPEN_REQUIRED")
		return r
	}
	if err = catalogPhysicalSafety(l.manifest, l.root); err != nil {
		r.finding("control", err.Error())
		return r
	}
	roles := map[string]bool{}
	sharedRecovery := false
	for _, role := range l.manifest.Roles {
		roles[role.Kind] = true
		basis := "DECLARED_BUILD_EVIDENCE_NOT_RUNTIME_INTEGRITY"
		if role.Mode == "RESOURCE" {
			basis = "REGISTERED_RESOURCE_CURRENT_FILES"
		}
		if role.Mode == "COLOCATED" {
			basis = "SHARED_DATA_DIRECTORY_CAPACITY_ONLY_NOT_PROGRAM_HASH_ATTESTATION"
			if role.Kind == "recovery" {
				sharedRecovery = true
			}
		}
		r.Roles = append(r.Roles, RoleObservation{role.Kind, role.Mode, role.Evidence.ID, basis})
	}
	for _, excluded := range l.manifest.Exclusions {
		r.Exclusions = append(r.Exclusions, ExclusionObservation{excluded.Kind, excluded.Mode, excluded.Evidence.ID, excluded.Mode == "OUTSIDE_CATALOG"})
		if excluded.Mode == "POLICY_OUTSIDE_CATALOG" {
			r.PolicyOnlyExclusions = true
		}
	}
	for _, kind := range kinds {
		if !roles[kind] {
			r.finding(kind, "CAPACITY_ROLE_NOT_DECLARED")
		}
	}
	records, err := l.readReservations()
	if err != nil {
		r.finding("control", "CAPACITY_RESERVATION_STATE_UNKNOWN")
	} else {
		r.reservations = records
		r.ActiveReservations = len(records)
		for _, record := range records {
			if record.Phase != "RESERVED" && !allowHeld {
				r.finding(record.Plan.ResourceID, "CAPACITY_CRASH_RESERVATION_REVIEW_REQUIRED")
			}
			if r.OutstandingReservedBytes, err = add(r.OutstandingReservedBytes, record.PayloadCharge); err != nil {
				r.finding("control", "CAPACITY_SIZE_OVERFLOW")
			}
			if r.OutstandingReservedBytes, err = add(r.OutstandingReservedBytes, record.ControlTransientCharge); err != nil {
				r.finding("control", "CAPACITY_SIZE_OVERFLOW")
			}
			if r.PlannedAdditionalBytes, err = add(r.PlannedAdditionalBytes, record.Plan.Bytes); err != nil {
				r.finding("control", "CAPACITY_SIZE_OVERFLOW")
			}
		}
	}
	resources := append([]Resource(nil), l.manifest.Resources...)
	resources = append(resources, Resource{ID: "control", Kind: "data", Path: l.root, Mode: "DIRECTORY", Dedicated: true})
	fingerprints := []string{}
	for _, resource := range resources {
		usage := ResourceUsage{ID: resource.ID, Kind: resource.Kind, Mode: resource.Mode, Status: "UNKNOWN"}
		var knownStages map[string]reservationRecord
		if allowHeld {
			knownStages = map[string]reservationRecord{}
			for _, record := range records {
				if record.Phase == "COPYING" && record.Plan.ResourceID == resource.ID {
					knownStages[".hongai-capacity-stage-"+record.ID] = record
				}
			}
		}
		scanned, e := scanResourceWithStages(resource, l.options, knownStages)
		if e != nil {
			r.finding(resource.ID, e.Error())
		} else {
			usage.LogicalBytes, usage.AllocatedBytes, usage.ChargedBytes, usage.Files, usage.Status = scanned.logical, scanned.allocated, scanned.charged, scanned.files, "MEASURED"
			if r.CurrentLogicalBytes, e = add(r.CurrentLogicalBytes, scanned.logical); e != nil {
				r.finding(resource.ID, "CAPACITY_SIZE_OVERFLOW")
			}
			if r.CurrentAllocatedBytes, e = add(r.CurrentAllocatedBytes, scanned.allocated); e != nil {
				r.finding(resource.ID, "CAPACITY_SIZE_OVERFLOW")
			}
			if r.StableChargedBytes, e = add(r.StableChargedBytes, scanned.charged); e != nil {
				r.finding(resource.ID, "CAPACITY_SIZE_OVERFLOW")
			}
			if resource.RetainedOldVersion || resource.Kind == "recovery" {
				if r.RetainedOldVersionBytes, e = add(r.RetainedOldVersionBytes, scanned.charged); e != nil {
					r.finding(resource.ID, "CAPACITY_SIZE_OVERFLOW")
				}
			}
			fingerprints = append(fingerprints, resource.ID+"|"+strings.Join(scanned.fingerprints, ";"))
		}
		p := resource.Path
		if resource.Mode == "FILE" {
			p = filepath.Dir(p)
		}
		space, e := l.space(p)
		if e != nil || space.AllocationUnit == 0 || space.AllocationUnit > 16<<20 || space.VolumeKey == "" {
			r.finding(resource.ID, "CAPACITY_VOLUME_SPACE_UNKNOWN")
		} else {
			r.spaces[resource.ID] = space
		}
		r.Resources = append(r.Resources, usage)
	}
	// Recompute charges from current volume allocation units. A modified ticket
	// must not understate future payload or atomic metadata replacement space.
	for _, record := range records {
		space, payloadOK := r.spaces[record.Plan.ResourceID]
		control, controlOK := r.spaces["control"]
		payload, e1 := round(record.Plan.Bytes, space.AllocationUnit)
		payload, e2 := add(payload, space.AllocationUnit)
		transient, e3 := round(recordBytes, control.AllocationUnit)
		if !payloadOK || !controlOK || e1 != nil || e2 != nil || e3 != nil || payload != record.PayloadCharge || transient != record.ControlTransientCharge {
			r.finding("control", "CAPACITY_RESERVATION_CHARGE_UNKNOWN")
		}
	}
	peak, e := add(r.StableChargedBytes, r.OutstandingReservedBytes)
	if e != nil {
		r.finding("control", "CAPACITY_SIZE_OVERFLOW")
	}
	r.ProjectedUpdatePeakBytes = peak
	sort.Strings(fingerprints)
	r.fingerprint = digest([]byte(strings.Join(fingerprints, "\n")))
	r.CatalogComplete = len(r.Findings) == 0
	r.RetainedOldVersionBreakdownKnown = r.CatalogComplete && !sharedRecovery
	if r.CatalogComplete {
		r.WithinDesignBudget = peak <= l.manifest.Budget.MaximumBytes
		if r.WithinDesignBudget {
			r.Status = "CATALOG_WITHIN_DESIGN_BUDGET"
		} else {
			r.Status = "CATALOG_OVER_DESIGN_BUDGET"
		}
	}
	return r
}

func (l *Ledger) measureLocked(ctx context.Context) Report {
	r := l.measureOnce()
	if contextOK(ctx) != nil {
		r.finding("control", "CAPACITY_CANCELLED")
		r.Status = "UNKNOWN"
		r.CatalogComplete = false
		r.WithinDesignBudget = false
		return r
	}
	second := l.measureOnce()
	if !r.CatalogComplete || contextOK(ctx) != nil || r.fingerprint != second.fingerprint || r.OutstandingReservedBytes != second.OutstandingReservedBytes {
		second.finding("control", "CAPACITY_MEASUREMENT_CHANGED_BETWEEN_PASSES")
		second.Status = "UNKNOWN"
		second.CatalogComplete = false
		second.WithinDesignBudget = false
	}
	return second
}

// Measure never creates files or reservations. OS advisory locks synchronize
// cooperating writers only. Uncontrolled changes are not globally intercepted.
func (l *Ledger) Measure(ctx context.Context) Report {
	release, err := l.acquire(ctx)
	if err != nil {
		r := newReport(l)
		r.finding("control", err.Error())
		return r
	}
	defer release()
	return l.measureLocked(ctx)
}
