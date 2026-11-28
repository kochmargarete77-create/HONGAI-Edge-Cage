package capacity

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
)

const maxBootstrapMetadataBytes = 64 << 10

type BootstrapMetadataReservation struct {
	Found bool   `json:"found"`
	ID    string `json:"id,omitempty"`
	Phase string `json:"phase,omitempty"`
}

func (l *Ledger) verifiedBootstrapForMetadata(s BootstrapSpec) (Resource, error) {
	data, err := bootstrapData(l.manifest, s)
	if err != nil {
		return data, err
	}
	w, _, err := readBootstrapWitness(l.root, data.Path, s)
	if err != nil {
		return data, err
	}
	if w.InitialManifest.LedgerID != l.manifest.LedgerID || w.InitialManifest.Revision != l.manifest.Revision {
		return data, failure("CAPACITY_BOOTSTRAP_METADATA_LEDGER_MISMATCH")
	}
	return data, nil
}

// Finds an existing original ticket only for a complete known bounded metadata
// plan in this witnessed data root. It does not create, reset or release it.
func (l *Ledger) FindBootstrapMetadataReservation(ctx context.Context, s BootstrapSpec, p Plan) (BootstrapMetadataReservation, error) {
	var empty BootstrapMetadataReservation
	release, err := l.acquire(ctx)
	if err != nil {
		return empty, err
	}
	defer release()
	if _, err = l.verifiedBootstrapForMetadata(s); err != nil {
		return empty, err
	}
	if p.ResourceID != s.DataResourceID || p.Purpose != "DATA" || p.Bytes > maxBootstrapMetadataBytes {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_PLAN_INVALID")
	}
	if _, err = l.validatePlan(p); err != nil {
		return empty, err
	}
	records, err := l.readReservations()
	if err != nil {
		return empty, err
	}
	for _, record := range records {
		if record.Plan.ResourceID == p.ResourceID && pathKey(record.Plan.RelativePath) == pathKey(p.RelativePath) {
			if record.Plan != p {
				return empty, failure("CAPACITY_BOOTSTRAP_METADATA_PLAN_CHANGED")
			}
			return BootstrapMetadataReservation{true, record.ID, record.Phase}, nil
		}
	}
	return empty, nil
}

// Completes the original <=64KiB metadata ticket. Existing stage bytes must be
// an exact prefix of expected and retain the native file identity recorded
// before any payload byte was originally written. No truncate/reset/delete of
// unknown files or replacement ticket is permitted.
func (l *Ledger) ResumeBootstrapMetadata(ctx context.Context, s BootstrapSpec, ticketID string, expected []byte) (WriteResult, error) {
	var empty WriteResult
	if len(expected) > maxBootstrapMetadataBytes {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_TOO_LARGE")
	}
	release, err := l.acquire(ctx)
	if err != nil {
		return empty, err
	}
	defer release()
	data, err := l.verifiedBootstrapForMetadata(s)
	if err != nil {
		return empty, err
	}
	record, err := l.selectedReservation(ticketID)
	if err != nil {
		return empty, err
	}
	if record.Plan.ResourceID != data.ID || record.Plan.Purpose != "DATA" || record.Plan.Bytes != uint64(len(expected)) || record.Plan.SHA256 != digest(expected) {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_EXPECTED_BYTES_MISMATCH")
	}
	r := l.programSourceSnapshot(ctx)
	if !r.CatalogComplete || !r.WithinDesignBudget {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_SNAPSHOT_UNKNOWN")
	}
	if err = l.freeSpaceAccepts(r, "", 0, 0); err != nil {
		return empty, err
	}
	root, err := os.OpenRoot(data.Path)
	if err != nil {
		return empty, failure("CAPACITY_RESOURCE_OPEN_FAILED")
	}
	defer root.Close()
	stage := ".hongai-capacity-stage-" + record.ID
	stageInfo, stageErr := root.Lstat(stage)
	targetInfo, targetErr := root.Lstat(record.Plan.RelativePath)
	stageExists := stageErr == nil
	targetExists := targetErr == nil
	if (stageErr != nil && !os.IsNotExist(stageErr)) || (targetErr != nil && !os.IsNotExist(targetErr)) {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_PATH_UNKNOWN")
	}
	if stageExists && targetExists {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_AND_TARGET_PRESENT")
	}
	if targetExists {
		if record.StageIdentity == "" || linked(targetInfo) {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_TARGET_IDENTITY_UNKNOWN")
		}
		if err = l.reconcileCommittedLocked(record); err != nil {
			return empty, err
		}
		return WriteResult{"COMMITTED_BOOTSTRAP_METADATA", data.ID, record.Plan.Bytes, record.Plan.SHA256, false}, nil
	}
	var f *os.File
	var prefix []byte
	if stageExists {
		if record.Phase != "COPYING" || record.StageIdentity == "" || linked(stageInfo) || !stageInfo.Mode().IsRegular() {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_UNKNOWN")
		}
		prefix, err = readRegular(filepath.Join(data.Path, stage), maxBootstrapMetadataBytes)
		if err != nil || len(prefix) > len(expected) || !bytes.HasPrefix(expected, prefix) {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_NOT_EXPECTED_PREFIX")
		}
		f, err = root.OpenFile(stage, os.O_RDWR, 0)
		if err != nil {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_OPEN_FAILED")
		}
		opened, e := f.Stat()
		if e != nil || !os.SameFile(stageInfo, opened) {
			f.Close()
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_CHANGED")
		}
		id, e := nativeFileIdentity(f)
		if e != nil || id != record.StageIdentity {
			f.Close()
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_CHANGED")
		}
	} else {
		if record.StageIdentity != "" {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_DISAPPEARED")
		}
		if err = checkedDestination(root, record.Plan.RelativePath); err != nil {
			return empty, err
		}
		record.Phase = "COPYING"
		if err = l.writeRecord(record, true); err != nil {
			return empty, err
		}
		f, err = root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_CREATE_FAILED")
		}
		record.StageIdentity, err = nativeFileIdentity(f)
		if err != nil {
			f.Close()
			return empty, err
		}
		if err = l.writeRecord(record, true); err != nil {
			f.Close()
			return empty, err
		}
	}
	defer f.Close()
	logical, allocated, err := fileFacts(f)
	if err != nil || logical != uint64(len(prefix)) || allocated > record.PayloadCharge {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_ALLOCATION_UNKNOWN")
	}
	if contextOK(ctx) != nil {
		return empty, failure("CAPACITY_CANCELLED")
	}
	if _, err = f.Seek(int64(len(prefix)), 0); err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_SEEK_FAILED")
	}
	n, err := f.Write(expected[len(prefix):])
	if err != nil || n != len(expected)-len(prefix) {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_WRITE_RETAINED")
	}
	logical, allocated, err = fileFacts(f)
	if err != nil || logical != record.Plan.Bytes || allocated > record.PayloadCharge {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_ALLOCATION_UNKNOWN")
	}
	if err = f.Sync(); err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_SYNC_RETAINED")
	}
	if err = f.Close(); err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_CLOSE_RETAINED")
	}
	now, err := root.Lstat(stage)
	if err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_CHANGED")
	}
	if _, _, _, err = accountFile(root, stage, now, record.Plan.SHA256); err != nil {
		return empty, err
	}
	file, err := root.Open(stage)
	if err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_CHANGED")
	}
	id, err := nativeFileIdentity(file)
	file.Close()
	if err != nil || id != record.StageIdentity {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_STAGE_IDENTITY_CHANGED")
	}
	if err = checkedDestination(root, record.Plan.RelativePath); err != nil {
		return empty, err
	}
	if err = root.Link(stage, record.Plan.RelativePath); err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_PUBLICATION_RETAINED")
	}
	if err = root.Remove(stage); err != nil {
		return empty, failure("CAPACITY_BOOTSTRAP_METADATA_PUBLICATION_RETAINED")
	}
	if err = l.reconcileCommittedLocked(record); err != nil {
		return empty, err
	}
	return WriteResult{"COMMITTED_BOOTSTRAP_METADATA", data.ID, record.Plan.Bytes, record.Plan.SHA256, false}, nil
}
