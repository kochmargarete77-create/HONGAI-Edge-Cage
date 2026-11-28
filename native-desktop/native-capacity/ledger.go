package capacity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Plan struct {
	ResourceID   string `json:"resourceId"`
	RelativePath string `json:"relativePath"` // Private reservation only.
	Bytes        uint64 `json:"bytes"`
	SHA256       string `json:"sha256"`
	Purpose      string `json:"purpose"` // DATA, CACHE, UPDATE_STAGING, RECOVERY_BACKUP
}
type reservationRecord struct {
	Schema                 string `json:"schema"`
	LedgerID               string `json:"ledgerId"`
	Revision               uint64 `json:"revision"`
	ID                     string `json:"id"`
	Phase                  string `json:"phase"`
	Plan                   Plan   `json:"plan"`
	PayloadCharge          uint64 `json:"payloadCharge"`
	ControlTransientCharge uint64 `json:"controlTransientCharge"`
	CreatedUTC             string `json:"createdUtc"`
	StageIdentity          string `json:"stageIdentity,omitempty"`
}
type Reservation struct {
	ID                       string `json:"id"`
	ResourceID               string `json:"resourceId"`
	PlannedAdditionalBytes   uint64 `json:"plannedAdditionalBytes"`
	ReservedBytes            uint64 `json:"reservedBytes"`
	RetainedOldVersionBytes  uint64 `json:"retainedOldVersionBytes"`
	ProjectedUpdatePeakBytes uint64 `json:"projectedUpdatePeakBytes"`
}
type WriteResult struct {
	Status                       string `json:"status"`
	ResourceID                   string `json:"resourceId"`
	Bytes                        uint64 `json:"bytes"`
	SHA256                       string `json:"sha256"`
	RecoveryAutomaticallyDeleted bool   `json:"recoveryAutomaticallyDeleted"`
}

// Create uses only an explicitly chosen, existing EMPTY private control root.
// It does not create any resource, Claude directory, project or fake role root.
func Create(controlRoot string, m Manifest, o Options) (*Ledger, error) {
	root, err := cleanAbsolute(controlRoot)
	if err != nil {
		return nil, err
	}
	if _, err = checkedPath(root, true); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		return nil, failure("CAPACITY_EMPTY_CONTROL_DIRECTORY_REQUIRED")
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
	if m.LedgerID == "" {
		m.LedgerID, err = randomID()
		if err != nil {
			return nil, err
		}
	}
	m.ControlRoot = root
	if err = validateManifest(m, root); err != nil {
		return nil, err
	}
	o = normalizedOptions(o)
	if o.MaximumEntries < 1 || o.MaximumDepth < 1 || o.MaximumReservations < 1 || o.MaximumReservations > maximumReservations {
		return nil, failure("CAPACITY_SCAN_OPTIONS_INVALID")
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil || len(b) > maxMetadataBytes {
		return nil, failure("CAPACITY_CATALOG_TOO_LARGE")
	}
	if err = preflightInitialization(m, o, uint64(len(b))); err != nil {
		return nil, err
	}
	anchor, err := os.OpenRoot(root)
	if err != nil {
		return nil, failure("CAPACITY_CONTROL_OPEN_FAILED")
	}
	defer anchor.Close()
	// Exclusive creations and a non-usable partial initialization fail closed.
	if err = anchor.Mkdir("reservations", 0700); err != nil {
		return nil, failure("CAPACITY_CONTROL_INITIALIZATION_CONFLICT")
	}
	lock, err := anchor.OpenFile("ledger.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, failure("CAPACITY_CONTROL_INITIALIZATION_CONFLICT")
	}
	if err = lock.Sync(); err != nil {
		lock.Close()
		return nil, failure("CAPACITY_CONTROL_SYNC_FAILED")
	}
	lock.Close()
	f, err := anchor.OpenFile("manifest.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, failure("CAPACITY_CONTROL_INITIALIZATION_CONFLICT")
	}
	_, writeErr := f.Write(b)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return nil, failure("CAPACITY_CONTROL_INITIALIZATION_INCOMPLETE")
	}
	return Open(root, o)
}

// Bootstrap is also a controlled write. Require a stable real resource snapshot
// and charge the new manifest before creating the private ledger metadata.
func preflightInitialization(m Manifest, o Options, manifestBytes uint64) error {
	roles := map[string]bool{}
	for _, r := range m.Roles {
		roles[r.Kind] = true
	}
	for _, kind := range kinds {
		if !roles[kind] {
			return failure("CAPACITY_INCOMPLETE_CATALOG_NO_INITIALIZATION")
		}
	}
	l := &Ledger{root: m.ControlRoot, manifest: m, options: o}
	var stable uint64
	first := map[string]string{}
	for pass := 0; pass < 2; pass++ {
		var measured uint64
		for _, resource := range m.Resources {
			u, err := scanResource(resource, o)
			if err != nil {
				return failure("CAPACITY_RESOURCE_UNKNOWN_NO_INITIALIZATION")
			}
			fp := digest([]byte(strings.Join(u.fingerprints, "\n")))
			if pass == 0 {
				first[resource.ID] = fp
			} else if first[resource.ID] != fp {
				return failure("CAPACITY_RESOURCE_CHANGED_NO_INITIALIZATION")
			}
			measured, err = add(measured, u.charged)
			if err != nil {
				return err
			}
			p := resource.Path
			if resource.Mode == "FILE" {
				p = filepath.Dir(p)
			}
			s, e := l.space(p)
			if e != nil || s.VolumeKey == "" || s.AllocationUnit == 0 || s.AllocationUnit > 16<<20 {
				return failure("CAPACITY_VOLUME_SPACE_UNKNOWN_NO_INITIALIZATION")
			}
		}
		if pass == 0 {
			stable = measured
		} else if stable != measured {
			return failure("CAPACITY_RESOURCE_CHANGED_NO_INITIALIZATION")
		}
	}
	s, err := l.space(m.ControlRoot)
	if err != nil || s.VolumeKey == "" {
		return failure("CAPACITY_VOLUME_SPACE_UNKNOWN_NO_INITIALIZATION")
	}
	metadata, err := round(manifestBytes, s.AllocationUnit)
	if err != nil {
		return err
	}
	metadata, err = add(metadata, s.AllocationUnit)
	if err != nil {
		return err
	}
	peak, err := add(stable, metadata)
	if err != nil {
		return err
	}
	if peak > m.Budget.MaximumBytes {
		return failure("CAPACITY_DESIGN_BUDGET_EXCEEDED_NO_INITIALIZATION")
	}
	required, err := add(metadata, o.MinimumFreeBytes)
	if err != nil {
		return err
	}
	if s.AvailableBytes < required {
		return failure("CAPACITY_DISK_FREE_TOO_LOW_NO_INITIALIZATION")
	}
	return nil
}

func Open(controlRoot string, o Options) (*Ledger, error) {
	root, err := cleanAbsolute(controlRoot)
	if err != nil {
		return nil, err
	}
	if _, err = checkedPath(root, true); err != nil {
		return nil, err
	}
	b, err := readRegular(filepath.Join(root, "manifest.json"), maxMetadataBytes)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err = strictJSON(b, &m); err != nil {
		return nil, err
	}
	if err = validateManifest(m, root); err != nil {
		return nil, err
	}
	o = normalizedOptions(o)
	if o.MaximumEntries < 1 || o.MaximumDepth < 1 || o.MaximumReservations < 1 || o.MaximumReservations > maximumReservations {
		return nil, failure("CAPACITY_SCAN_OPTIONS_INVALID")
	}
	l := &Ledger{root: root, manifest: m, options: o, manifestDigest: digest(b)}
	if _, err = checkedPath(filepath.Join(root, "reservations"), true); err != nil {
		return nil, err
	}
	if _, err = readRegular(filepath.Join(root, "ledger.lock"), 0); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Ledger) acquire(ctx context.Context) (func(), error) {
	if contextOK(ctx) != nil {
		return nil, failure("CAPACITY_CANCELLED")
	}
	if _, err := checkedPath(l.root, true); err != nil {
		return nil, err
	}
	path := filepath.Join(l.root, "ledger.lock")
	before, err := checkedPath(path, false)
	if err != nil || before.Size() != 0 {
		return nil, failure("CAPACITY_LOCK_IDENTITY_UNKNOWN")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, failure("CAPACITY_LOCK_UNAVAILABLE")
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		f.Close()
		return nil, failure("CAPACITY_LOCK_IDENTITY_CHANGED")
	}
	if _, _, err = fileFacts(f); err != nil {
		f.Close()
		return nil, err
	}
	unlock, err := lockHandle(ctx, f)
	if err != nil {
		f.Close()
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, current) {
		unlock()
		f.Close()
		return nil, failure("CAPACITY_LOCK_IDENTITY_CHANGED")
	}
	b, err := readRegular(filepath.Join(l.root, "manifest.json"), maxMetadataBytes)
	if err != nil || digest(b) != l.manifestDigest {
		unlock()
		f.Close()
		return nil, failure("CAPACITY_CATALOG_CHANGED_REOPEN_REQUIRED")
	}
	return func() { unlock(); f.Close() }, nil
}

func (l *Ledger) readReservations() ([]reservationRecord, error) {
	entries, err := os.ReadDir(l.root)
	if err != nil {
		return nil, failure("CAPACITY_CONTROL_DIRECTORY_UNREADABLE")
	}
	for _, e := range entries {
		if e.Name() != "manifest.json" && e.Name() != "ledger.lock" && e.Name() != "reservations" {
			return nil, failure("CAPACITY_UNKNOWN_CONTROL_FILE")
		}
	}
	root := filepath.Join(l.root, "reservations")
	if _, err = checkedPath(root, true); err != nil {
		return nil, err
	}
	entries, err = os.ReadDir(root)
	if err != nil || len(entries) > l.options.MaximumReservations {
		return nil, failure("CAPACITY_RESERVATION_COUNT_UNKNOWN")
	}
	records := []reservationRecord{}
	targets := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "r-") || !strings.HasSuffix(name, ".json") {
			return nil, failure("CAPACITY_UNCOMMITTED_LEDGER_METADATA")
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "r-"), ".json")
		if !idPattern.MatchString(id) {
			return nil, failure("CAPACITY_RESERVATION_NAME_INVALID")
		}
		b, e := readRegular(filepath.Join(root, name), recordBytes)
		if e != nil || len(b) != recordBytes {
			return nil, failure("CAPACITY_RESERVATION_INCOMPLETE")
		}
		var record reservationRecord
		if strictJSON(b, &record) != nil || record.Schema != "hongai.capacity-reservation.v1" || record.LedgerID != l.manifest.LedgerID || record.Revision != l.manifest.Revision || record.ID != id || (record.Phase != "RESERVED" && record.Phase != "COPYING") || record.PayloadCharge < record.Plan.Bytes || record.PayloadCharge > l.manifest.Budget.MaximumBytes || record.ControlTransientCharge < recordBytes || record.ControlTransientCharge > l.manifest.Budget.MaximumBytes || (record.StageIdentity != "" && (!hashPattern.MatchString(record.StageIdentity) || record.Phase == "RESERVED")) {
			return nil, failure("CAPACITY_RESERVATION_INVALID")
		}
		if _, e = l.validatePlan(record.Plan); e != nil {
			return nil, failure("CAPACITY_RESERVATION_PLAN_INVALID")
		}
		key := record.Plan.ResourceID + "|" + pathKey(record.Plan.RelativePath)
		if targets[key] {
			return nil, failure("CAPACITY_DUPLICATE_RESERVED_DESTINATION")
		}
		targets[key] = true
		records = append(records, record)
	}
	return records, nil
}

func (l *Ledger) validatePlan(p Plan) (Resource, error) {
	resource, err := l.resource(p.ResourceID)
	if err != nil {
		return resource, err
	}
	if resource.Mode != "DIRECTORY" || !resource.Writable {
		return resource, failure("CAPACITY_REGISTERED_RESOURCE_IS_PROTECTED")
	}
	if !validRelative(p.RelativePath) || !hashPattern.MatchString(p.SHA256) || p.Bytes > l.manifest.Budget.MaximumBytes {
		return resource, failure("CAPACITY_WRITE_PLAN_INVALID")
	}
	requiredRole := map[string]string{"DATA": "data", "CACHE": "cache", "UPDATE_STAGING": "update", "RECOVERY_BACKUP": "recovery"}[p.Purpose]
	if requiredRole == "" {
		return resource, failure("CAPACITY_PURPOSE_DOES_NOT_MATCH_RESOURCE")
	}
	for _, role := range l.manifest.Roles {
		if role.Kind != requiredRole || (role.Mode != "RESOURCE" && role.Mode != "COLOCATED") {
			continue
		}
		for _, id := range role.Resources {
			if id == resource.ID {
				return resource, nil
			}
		}
	}
	return resource, failure("CAPACITY_WRITE_PURPOSE_NOT_EXPLICITLY_AUTHORIZED")
}

func (l *Ledger) writeRecord(record reservationRecord, replace bool) error {
	b, err := json.Marshal(record)
	if err != nil || len(b) > recordBytes {
		return failure("CAPACITY_RESERVATION_METADATA_TOO_LARGE")
	}
	b = append(b, bytes.Repeat([]byte(" "), recordBytes-len(b))...)
	root, err := os.OpenRoot(filepath.Join(l.root, "reservations"))
	if err != nil {
		return failure("CAPACITY_RESERVATION_STORE_UNAVAILABLE")
	}
	defer root.Close()
	name := "r-" + record.ID + ".json"
	pending := "pending-" + record.ID
	f, err := root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return failure("CAPACITY_UNCOMMITTED_LEDGER_METADATA")
	}
	_, writeErr := f.Write(b)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return failure("CAPACITY_RESERVATION_PERSISTENCE_INCOMPLETE")
	}
	if replace {
		if _, err = readRegular(filepath.Join(l.root, "reservations", name), recordBytes); err != nil {
			return err
		}
		if err = root.Rename(pending, name); err != nil {
			return failure("CAPACITY_RESERVATION_UPDATE_FAILED")
		}
	} else {
		// Link publishes a fully written record without overwriting an existing
		// ID on either Windows or Unix. A crash between link/remove is UNKNOWN.
		if err = root.Link(pending, name); err != nil {
			return failure("CAPACITY_RESERVATION_COMMIT_CONFLICT")
		}
		if err = root.Remove(pending); err != nil {
			return failure("CAPACITY_UNCOMMITTED_LEDGER_METADATA")
		}
	}
	verified, err := readRegular(filepath.Join(l.root, "reservations", name), recordBytes)
	if err != nil || !bytes.Equal(verified, b) {
		return failure("CAPACITY_RESERVATION_READBACK_FAILED")
	}
	return nil
}

func (l *Ledger) freeSpaceAccepts(report Report, extraID string, extraPayload, extraControl uint64) error {
	needed := map[string]uint64{}
	available := map[string]uint64{}
	for _, s := range report.spaces {
		if old, ok := available[s.VolumeKey]; !ok || s.AvailableBytes < old {
			available[s.VolumeKey] = s.AvailableBytes
		}
	}
	for _, record := range report.reservations {
		s, ok := report.spaces[record.Plan.ResourceID]
		if !ok {
			return failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
		}
		n, err := add(needed[s.VolumeKey], record.PayloadCharge)
		if err != nil {
			return err
		}
		needed[s.VolumeKey] = n
		control, ok := report.spaces["control"]
		if !ok {
			return failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
		}
		n, err = add(needed[control.VolumeKey], record.ControlTransientCharge)
		if err != nil {
			return err
		}
		needed[control.VolumeKey] = n
	}
	if extraPayload > 0 {
		s, ok := report.spaces[extraID]
		if !ok {
			return failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
		}
		n, err := add(needed[s.VolumeKey], extraPayload)
		if err != nil {
			return err
		}
		needed[s.VolumeKey] = n
	}
	if extraControl > 0 {
		s, ok := report.spaces["control"]
		if !ok {
			return failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
		}
		n, err := add(needed[s.VolumeKey], extraControl)
		if err != nil {
			return err
		}
		needed[s.VolumeKey] = n
	}
	// Volume/mount identifiers do not prove independent free-space pools: APFS
	// volumes may share a container, and Windows mount aliases can share a disk.
	// Conservatively assume all participating write domains share their pool.
	// This may refuse a safe multi-disk write, but never multiplies shared free.
	var totalNeeded uint64
	for _, n := range needed {
		var err error
		totalNeeded, err = add(totalNeeded, n)
		if err != nil {
			return err
		}
	}
	withFloor, err := add(totalNeeded, l.options.MinimumFreeBytes)
	if err != nil {
		return err
	}
	for key := range needed {
		if available[key] < withFloor {
			return failure("CAPACITY_DISK_FREE_TOO_LOW_NO_WRITE")
		}
	}
	return nil
}

// Reserve serializes the current snapshot and all reservations using an OS
// process lock. It persists the worst-case delta before returning a ticket.
// Existing program/recovery bytes are never subtracted as future deletion.
func (l *Ledger) Reserve(ctx context.Context, p Plan) (Reservation, Report, error) {
	var empty Reservation
	resource, err := l.validatePlan(p)
	if err != nil {
		return empty, newReport(l), err
	}
	release, err := l.acquire(ctx)
	if err != nil {
		return empty, newReport(l), err
	}
	defer release()
	r := l.measureLocked(ctx)
	if !r.CatalogComplete {
		return empty, r, failure("CAPACITY_UNKNOWN_CATALOG_REFUSES_RESERVATION")
	}
	if len(r.reservations) >= l.options.MaximumReservations {
		return empty, r, failure("CAPACITY_RESERVATION_LIMIT_NO_WRITE")
	}
	for _, record := range r.reservations {
		if record.Plan.ResourceID == p.ResourceID && pathKey(record.Plan.RelativePath) == pathKey(p.RelativePath) {
			return empty, r, failure("CAPACITY_DESTINATION_ALREADY_RESERVED")
		}
	}
	if _, err = checkedPath(resource.Path, true); err != nil {
		return empty, r, err
	}
	anchor, err := os.OpenRoot(resource.Path)
	if err != nil {
		return empty, r, failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer anchor.Close()
	if err = checkedDestination(anchor, p.RelativePath); err != nil {
		return empty, r, err
	}
	space, ok := r.spaces[p.ResourceID]
	if !ok {
		return empty, r, failure("CAPACITY_VOLUME_SPACE_UNKNOWN")
	}
	payload, err := round(p.Bytes, space.AllocationUnit)
	if err != nil {
		return empty, r, err
	}
	// Reserve one additional allocation unit for observed filesystem allocation
	// granularity. This is file accounting, not a promise about global FS metadata.
	payload, err = add(payload, space.AllocationUnit)
	if err != nil {
		return empty, r, err
	}
	controlCharge, err := round(recordBytes, r.spaces["control"].AllocationUnit)
	if err != nil {
		return empty, r, err
	}
	// One permanent record plus one future atomic-replacement record must fit.
	controlTotal, err := add(controlCharge, controlCharge)
	if err != nil {
		return empty, r, err
	}
	peak, err := add(r.ProjectedUpdatePeakBytes, payload)
	if err != nil {
		return empty, r, err
	}
	peak, err = add(peak, controlTotal)
	if err != nil {
		return empty, r, err
	}
	r.PlannedAdditionalBytes, err = add(r.PlannedAdditionalBytes, p.Bytes)
	if err != nil {
		return empty, r, err
	}
	r.ProjectedUpdatePeakBytes = peak
	if peak > l.manifest.Budget.MaximumBytes {
		r.WithinDesignBudget = false
		r.Status = "CATALOG_PROJECTED_OVER_DESIGN_BUDGET"
		return empty, r, failure("CAPACITY_DESIGN_BUDGET_EXCEEDED_NO_WRITE")
	}
	if err = l.freeSpaceAccepts(r, p.ResourceID, payload, controlTotal); err != nil {
		return empty, r, err
	}
	id, err := randomID()
	if err != nil {
		return empty, r, err
	}
	record := reservationRecord{Schema: "hongai.capacity-reservation.v1", LedgerID: l.manifest.LedgerID, Revision: l.manifest.Revision, ID: id, Phase: "RESERVED", Plan: p, PayloadCharge: payload, ControlTransientCharge: controlCharge, CreatedUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	if err = l.writeRecord(record, false); err != nil {
		return empty, r, err
	}
	return Reservation{id, p.ResourceID, p.Bytes, payload, r.RetainedOldVersionBytes, peak}, r, nil
}

func (l *Ledger) selectedReservation(id string) (reservationRecord, error) {
	if !idPattern.MatchString(id) {
		return reservationRecord{}, failure("CAPACITY_RESERVATION_ID_INVALID")
	}
	records, err := l.readReservations()
	if err != nil {
		return reservationRecord{}, err
	}
	for _, record := range records {
		if record.ID == id {
			return record, nil
		}
	}
	return reservationRecord{}, failure("CAPACITY_RESERVATION_NOT_FOUND")
}

// CopyNew holds the same OS lock during this controlled copy. Other controlled
// copies serialize; no byte can be written before a valid persistent ticket.
// Errors retain the ticket/stage for explicit recovery; no recovery is deleted.
func (l *Ledger) CopyNew(ctx context.Context, id string, input io.Reader) (WriteResult, error) {
	var empty WriteResult
	if input == nil {
		return empty, failure("CAPACITY_INPUT_REQUIRED")
	}
	release, err := l.acquire(ctx)
	if err != nil {
		return empty, err
	}
	defer release()
	record, err := l.selectedReservation(id)
	if err != nil {
		return empty, err
	}
	if record.Phase != "RESERVED" {
		return empty, failure("CAPACITY_INCOMPLETE_TRANSACTION_REVIEW_REQUIRED")
	}
	r := l.measureLocked(ctx)
	if !r.CatalogComplete || !r.WithinDesignBudget {
		return empty, failure("CAPACITY_UNKNOWN_OR_OVER_BUDGET_NO_COPY")
	}
	if err = l.freeSpaceAccepts(r, "", 0, 0); err != nil {
		return empty, err
	}
	resource, err := l.validatePlan(record.Plan)
	if err != nil {
		return empty, err
	}
	if _, err = checkedPath(resource.Path, true); err != nil {
		return empty, err
	}
	root, err := os.OpenRoot(resource.Path)
	if err != nil {
		return empty, failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer root.Close()
	if err = checkedDestination(root, record.Plan.RelativePath); err != nil {
		return empty, err
	}
	record.Phase = "COPYING"
	if err = l.writeRecord(record, true); err != nil {
		return empty, err
	}
	stage := ".hongai-capacity-stage-" + id
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return empty, failure("CAPACITY_STAGE_CREATE_FAILED_RESERVATION_RETAINED")
	}
	defer f.Close()
	record.StageIdentity, err = nativeFileIdentity(f)
	if err != nil {
		return empty, err
	}
	if err = l.writeRecord(record, true); err != nil {
		return empty, err
	}
	// Fix the final EOF before large sequential writes. NTFS otherwise grows
	// allocation speculatively up to roughly a MiB beyond a streaming EOF. This
	// does not increase the ticket or relax its actual-allocation guard. Small
	// bounded bootstrap metadata keeps its literal written prefix for resume.
	if record.Plan.Bytes > 64<<10 {
		if err = f.Truncate(int64(record.Plan.Bytes)); err != nil {
			return empty, failure("CAPACITY_STAGE_FINAL_EOF_FAILED_RESERVATION_RETAINED")
		}
		logical, allocated, e := fileFacts(f)
		if e != nil || logical != record.Plan.Bytes || allocated > record.PayloadCharge {
			return empty, failure("CAPACITY_STAGE_ALLOCATION_UNKNOWN_RESERVATION_RETAINED")
		}
	}
	h := sha256.New()
	var total uint64
	buffer := make([]byte, 64<<10)
	for {
		if contextOK(ctx) != nil {
			return empty, failure("CAPACITY_COPY_CANCELLED_RESERVATION_RETAINED")
		}
		n, readErr := input.Read(buffer)
		if n < 0 || n > len(buffer) {
			return empty, failure("CAPACITY_SOURCE_READER_INVALID")
		}
		if uint64(n) > record.Plan.Bytes-total {
			return empty, failure("CAPACITY_SOURCE_EXCEEDS_RESERVATION_RETAINED")
		}
		if n > 0 {
			if _, err = f.Write(buffer[:n]); err != nil {
				return empty, failure("CAPACITY_STAGE_WRITE_FAILED_RESERVATION_RETAINED")
			}
			h.Write(buffer[:n])
			total += uint64(n)
			logical, allocated, e := fileFacts(f)
			if e != nil || logical > record.PayloadCharge || allocated > record.PayloadCharge {
				return empty, failure("CAPACITY_STAGE_ALLOCATION_UNKNOWN_RESERVATION_RETAINED")
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return empty, failure("CAPACITY_SOURCE_READ_FAILED_RESERVATION_RETAINED")
		}
		if n == 0 {
			select {
			case <-ctx.Done():
				return empty, failure("CAPACITY_COPY_CANCELLED_RESERVATION_RETAINED")
			case <-time.After(time.Millisecond):
			}
		}
	}
	if total != record.Plan.Bytes || hex.EncodeToString(h.Sum(nil)) != record.Plan.SHA256 {
		return empty, failure("CAPACITY_SOURCE_LENGTH_OR_HASH_MISMATCH_RESERVATION_RETAINED")
	}
	if err = f.Sync(); err != nil {
		return empty, failure("CAPACITY_STAGE_SYNC_FAILED_RESERVATION_RETAINED")
	}
	if err = f.Close(); err != nil {
		return empty, failure("CAPACITY_STAGE_CLOSE_FAILED_RESERVATION_RETAINED")
	}
	if err = checkedDestination(root, record.Plan.RelativePath); err != nil {
		return empty, err
	}
	// Hard-link + unlink is an atomic no-overwrite publication. The temporary
	// same-root link exists only while the global cooperating-writer lock is held.
	if err = root.Link(stage, record.Plan.RelativePath); err != nil {
		return empty, failure("CAPACITY_DESTINATION_PUBLICATION_FAILED_RESERVATION_RETAINED")
	}
	if err = root.Remove(stage); err != nil {
		return empty, failure("CAPACITY_STAGE_LINK_REVIEW_REQUIRED")
	}
	if err = l.reconcileCommittedLocked(record); err != nil {
		return empty, err
	}
	return WriteResult{"COMMITTED_NEW_FILE", resource.ID, total, record.Plan.SHA256, false}, nil
}

func (l *Ledger) removeReservation(id string) error {
	root, err := os.OpenRoot(filepath.Join(l.root, "reservations"))
	if err != nil {
		return failure("CAPACITY_RESERVATION_STORE_UNAVAILABLE")
	}
	defer root.Close()
	if err = root.Remove("r-" + id + ".json"); err != nil {
		return failure("CAPACITY_RESERVATION_RELEASE_FAILED")
	}
	return nil
}

func (l *Ledger) reconcileCommittedLocked(record reservationRecord) error {
	resource, err := l.validatePlan(record.Plan)
	if err != nil {
		return err
	}
	if _, err = checkedPath(resource.Path, true); err != nil {
		return err
	}
	root, err := os.OpenRoot(resource.Path)
	if err != nil {
		return failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer root.Close()
	if _, err = root.Lstat(".hongai-capacity-stage-" + record.ID); !os.IsNotExist(err) {
		return failure("CAPACITY_STAGE_PRESENT_REVIEW_NO_RELEASE")
	}
	before, err := root.Lstat(record.Plan.RelativePath)
	if err != nil || uint64(before.Size()) != record.Plan.Bytes {
		return failure("CAPACITY_COMMITTED_TARGET_NOT_VERIFIED_NO_RELEASE")
	}
	logical, allocated, _, err := accountFile(root, record.Plan.RelativePath, before, record.Plan.SHA256)
	if err != nil || logical != record.Plan.Bytes || allocated > record.PayloadCharge {
		return failure("CAPACITY_COMMITTED_TARGET_NOT_VERIFIED_NO_RELEASE")
	}
	if record.StageIdentity != "" {
		f, e := root.Open(record.Plan.RelativePath)
		if e != nil {
			return failure("CAPACITY_COMMITTED_TARGET_IDENTITY_CHANGED")
		}
		id, e := nativeFileIdentity(f)
		f.Close()
		if e != nil || id != record.StageIdentity {
			return failure("CAPACITY_COMMITTED_TARGET_IDENTITY_CHANGED")
		}
	}
	return l.removeReservation(record.ID)
}

// Explicit recovery only: release a crashed ticket iff the exact destination is
// complete, hashes correctly, has no stage/link, and the OS lock is exclusive.
func (l *Ledger) ReconcileCommitted(ctx context.Context, id string) error {
	release, err := l.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	record, err := l.selectedReservation(id)
	if err != nil {
		return err
	}
	return l.reconcileCommittedLocked(record)
}

// CancelUnused never deletes data or recovery files. It releases only a ticket
// for which both its stage and destination are absent under the OS lock.
func (l *Ledger) CancelUnused(ctx context.Context, id string) error {
	release, err := l.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	record, err := l.selectedReservation(id)
	if err != nil {
		return err
	}
	resource, err := l.validatePlan(record.Plan)
	if err != nil {
		return err
	}
	if _, err = checkedPath(resource.Path, true); err != nil {
		return err
	}
	root, err := os.OpenRoot(resource.Path)
	if err != nil {
		return failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer root.Close()
	for _, name := range []string{".hongai-capacity-stage-" + id, record.Plan.RelativePath} {
		if _, err = root.Lstat(name); !os.IsNotExist(err) {
			return failure("CAPACITY_TRANSACTION_FILES_PRESENT_REVIEW_NO_RELEASE")
		}
	}
	return l.removeReservation(id)
}
