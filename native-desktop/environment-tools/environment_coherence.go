package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

type environmentCoherencePointer struct {
	Schema string `json:"schema"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Re-evaluate untrusted/cacheable structure rather than trusting supplied counts,
// rule text or acceptance flags. The returned value owns its maps and slices.
func freezeEnvironmentCoherence(report coherenceReport) (coherenceReport, error) {
	bad := errors.New("COHERENCE_REPORT_INVALID")
	if report.Schema != "hongai.real-coherence.v1" || report.Version != coherenceVersion ||
		(report.EvidenceOrigin != "LOCAL_REAL_READ_ONLY_CAPTURE" && report.EvidenceOrigin != "SYNTHETIC_TEST") ||
		!regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(report.RunID) || len(report.Samples) > 2 {
		return coherenceReport{}, bad
	}
	if _, err := time.Parse(time.RFC3339Nano, report.GeneratedUTC); err != nil {
		return coherenceReport{}, bad
	}
	expected := evaluateCoherence(report.Samples, report.EvidenceOrigin)
	expected.RunID, expected.GeneratedUTC = report.RunID, report.GeneratedUTC
	a, err := json.Marshal(report)
	b, compareError := json.Marshal(expected)
	if err != nil || compareError != nil || len(a) >= environmentSupportExportBytes || !bytes.Equal(a, b) {
		return coherenceReport{}, bad
	}
	var frozen coherenceReport
	if json.Unmarshal(b, &frozen) != nil {
		return coherenceReport{}, bad
	}
	return frozen, nil
}

func readEnvironmentCoherencePointer(root string) (environmentCoherencePointer, error) {
	var pointer environmentCoherencePointer
	path := filepath.Join(root, "real-coherence-last.json")
	info, err := os.Lstat(path)
	if err != nil {
		return pointer, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1024 {
		return environmentCoherencePointer{}, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	data, err := readSmall(path)
	if err != nil || len(data) > 1024 {
		return environmentCoherencePointer{}, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	object, err := parseObject(data)
	if err != nil || len(object) != 3 {
		return environmentCoherencePointer{}, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&pointer) != nil ||
		pointer.Schema != "hongai.coherence-pointer.v1" || !environmentSupportExportName.MatchString(pointer.File) ||
		!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(pointer.SHA256) {
		return environmentCoherencePointer{}, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	return pointer, nil
}

func loadEnvironmentCoherence(root string) (*coherenceReport, error) {
	if !validEnvironmentOwner(root) {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	pointer, err := readEnvironmentCoherencePointer(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	directory, err := validateEnvironmentDiagnosticsDirectory(root)
	if err != nil {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	path := filepath.Join(directory, pointer.File)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() >= environmentSupportExportBytes {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	data, err := readSmall(path)
	if err != nil || digest(data) != pointer.SHA256 {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	var record struct {
		Schema string          `json:"schema"`
		Kind   string          `json:"recordKind"`
		Report coherenceReport `json:"realCoherenceReport"`
	}
	if json.Unmarshal(data, &record) != nil || record.Schema != "hongai.environment-support.v1" || record.Kind != "REAL_COHERENCE_LOCAL_RECORD" {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	frozen, err := freezeEnvironmentCoherence(record.Report)
	if err != nil {
		return nil, errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	return &frozen, nil
}

func saveEnvironmentCoherence(root string, report coherenceReport) error {
	return saveEnvironmentCoherenceGated(root, report, nil)
}

func saveEnvironmentCoherenceGated(root string, report coherenceReport, gate func(func() error) error) error {
	frozen, err := freezeEnvironmentCoherence(report)
	if err != nil {
		return err
	}
	// An invalid existing pointer is preserved, never treated as permission to
	// overwrite a customer's later edits. Old report bytes are never replaced.
	if _, err := readEnvironmentCoherencePointer(root); err != nil && !os.IsNotExist(err) {
		return errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	path, err := saveEnvironmentSupportExport(root, map[string]any{
		"schema": "hongai.environment-support.v1", "version": environmentVersion, "recordKind": "REAL_COHERENCE_LOCAL_RECORD",
		"scope": "LOCAL_COARSE_FACT_RECORD_NOT_A_CUSTOMER_ATTESTATION", "realCoherenceReport": frozen,
		"containsCredentials": false, "containsRawIPOrPaths": false, "fullEnvironmentAccepted": false,
	})
	if err != nil {
		return err
	}
	data, err := readSmall(path)
	if err != nil {
		return errors.New("COHERENCE_RECORD_READBACK_FAILED")
	}
	release, err := environmentTransitionGuard(root)
	if err != nil {
		return errors.New("COHERENCE_RECORD_POINTER_BUSY")
	}
	defer release()
	if !validEnvironmentOwner(root) {
		return errors.New("COHERENCE_RECORD_OWNERSHIP_CHANGED")
	}
	if _, err := readEnvironmentCoherencePointer(root); err != nil && !os.IsNotExist(err) {
		return errors.New("COHERENCE_STORED_RECORD_REQUIRES_REVIEW")
	}
	encoded, _ := json.Marshal(environmentCoherencePointer{"hongai.coherence-pointer.v1", filepath.Base(path), digest(data)})
	commit := func() error { return atomicReplace(filepath.Join(root, "real-coherence-last.json"), encoded) }
	if gate != nil {
		return gate(commit)
	}
	return commit()
}

func environmentCoherenceSummary(report *coherenceReport, status string) map[string]any {
	switch status {
	case "NOT_RUN", "RUNNING", "COMPLETED", "COMPLETED_UNSAVED", "FAILED", "CANCELLED", "PREVIOUS_SESSION", "RESTORE_REVIEW":
	default:
		status = "UNKNOWN"
	}
	result := map[string]any{"scope": "RELATION_STATUS_ONLY_NO_HARDWARE_VALUES_OR_PREFERENCES", "state": status,
		"fullEnvironmentAccepted": false, "targetClientReadback": false, "containsRawIPOrPaths": false}
	if report == nil {
		return result
	}
	frozen, err := freezeEnvironmentCoherence(*report)
	if err != nil {
		result["state"] = "RESTORE_REVIEW"
		return result
	}
	result["evidenceOrigin"] = frozen.EvidenceOrigin
	result["observedUtc"] = frozen.GeneratedUTC
	result["result"] = frozen.Result
	result["counts"] = frozen.Counts
	result["currentRunCompleted"] = status == "COMPLETED" || status == "COMPLETED_UNSAVED"
	result["savedForReopen"] = status == "COMPLETED" || status == "PREVIOUS_SESSION"
	statuses := []map[string]string{}
	for _, rule := range frozen.Rules {
		statuses = append(statuses, map[string]string{"id": rule.ID, "status": rule.Status})
	}
	result["rules"] = statuses
	return result
}
