package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func fixtureCoherenceReport() coherenceReport {
	return evaluateCoherence(coherenceFixture(), "SYNTHETIC_TEST")
}

func TestEnvironmentCoherenceWorksWithoutProxyAccountOrOtherHelpers(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	var collects atomic.Int32
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "coherence-session", environmentOperations{
		coherence: func(context.Context) (coherenceReport, error) {
			collects.Add(1)
			return fixtureCoherenceReport(), nil
		},
		inventory: func(context.Context) (EnvironmentInventory, error) {
			t.Error("unexpected inventory helper")
			return EnvironmentInventory{}, nil
		},
		probe: func(context.Context, EnvironmentSettings) (ProxyObservation, error) {
			t.Error("unexpected network probe")
			return ProxyObservation{}, nil
		},
		launch: func(context.Context, OfficialClient) error { t.Error("unexpected client launch"); return nil },
	})
	defer s.cancel()
	if response := environmentSecurityRequest(s, "/api/action", `{"action":"coherence"}`); response.Code != 202 {
		t.Fatalf("unconfigured check rejected: %d", response.Code)
	}
	waitEnvironmentAction(t, s)
	s.mu.Lock()
	if s.settings != nil || s.probe != nil || s.coherenceStatus != "COMPLETED" || s.coherence == nil || s.coherence.Counts["PASS"] != 8 || collects.Load() != 1 {
		t.Fatal("coherence action did not run independently and save")
	}
	s.mu.Unlock()
	if _, err := os.Lstat(filepath.Join(root, "environment-settings.sealed")); !os.IsNotExist(err) {
		t.Fatal("read-only check initialized proxy settings")
	}
	req := httptest.NewRequest("GET", s.baseURL+"/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+s.token)
	response := httptest.NewRecorder()
	s.ServeHTTP(response, req)
	var state struct {
		Status string           `json:"realCoherenceStatus"`
		Report *coherenceReport `json:"realCoherence"`
	}
	if json.Unmarshal(response.Body.Bytes(), &state) != nil || state.Status != "COMPLETED" || state.Report == nil || state.Report.FullEnvironmentAccepted {
		t.Fatal("status did not retain scope and completed check")
	}

	reopened := newEnvironmentServer(root, s.baseURL, "other-session", environmentOperations{})
	defer reopened.cancel()
	if reopened.coherenceStatus != "PREVIOUS_SESSION" || reopened.coherence == nil || reopened.coherence.RunID != state.Report.RunID {
		t.Fatal("reopened workbench did not distinguish restored history")
	}
}

func TestEnvironmentCoherenceRejectsForgedResultsAndFreezesMutableInputs(t *testing.T) {
	r := fixtureCoherenceReport()
	frozen, err := freezeEnvironmentCoherence(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Counts["PASS"] = 999
	r.Rules[0].Reason = "MUTATED_AFTER_SUBMISSION"
	r.Samples[0].Hardware.NativeArch = "other"
	if frozen.Counts["PASS"] != 8 || frozen.Rules[0].Reason == "MUTATED_AFTER_SUBMISSION" || frozen.Samples[0].Hardware.NativeArch != "amd64" {
		t.Fatal("cached report shares mutable input")
	}
	for _, mode := range []string{"counts", "acceptance", "rules", "source"} {
		t.Run(mode, func(t *testing.T) {
			r := fixtureCoherenceReport()
			switch mode {
			case "counts":
				r.Counts["PASS"]++
			case "acceptance":
				r.FullEnvironmentAccepted = true
			case "rules":
				r.Rules[0].Reason = canary
			case "source":
				r.EvidenceOrigin = "UNVERIFIED_IMPORT"
			}
			if _, err := freezeEnvironmentCoherence(r); err == nil {
				t.Fatal("forged result accepted")
			}
		})
	}
}

func TestEnvironmentCoherenceFailureAndCancellationDoNotPromoteOldResults(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	old := fixtureCoherenceReport()
	if err := saveEnvironmentCoherence(root, old); err != nil {
		t.Fatal(err)
	}
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "failure-session", environmentOperations{coherence: func(context.Context) (coherenceReport, error) {
		return coherenceReport{}, errors.New("COHERENCE_COLLECTOR_UNAVAILABLE")
	}})
	defer s.cancel()
	if err := s.startAction("coherence"); err != nil {
		t.Fatal(err)
	}
	waitEnvironmentAction(t, s)
	if s.coherenceStatus != "FAILED" || s.coherence.RunID != old.RunID || environmentCoherenceSummary(s.coherence, s.coherenceStatus)["currentRunCompleted"] != false {
		t.Fatal("old report promoted after failed check")
	}
	started, unblock := make(chan struct{}), make(chan struct{})
	s.ops.coherence = func(context.Context) (coherenceReport, error) {
		close(started)
		<-unblock
		return fixtureCoherenceReport(), nil
	}
	if err := s.startAction("coherence"); err != nil {
		t.Fatal(err)
	}
	<-started
	if response := environmentSecurityRequest(s, "/api/stop", `{}`); response.Code != 200 {
		t.Fatal("stop failed")
	}
	close(unblock)
	waitEnvironmentAction(t, s)
	if s.coherenceStatus != "CANCELLED" || s.coherence.RunID != old.RunID {
		t.Fatal("cancelled check replaced old data")
	}
	restored, err := loadEnvironmentCoherence(root)
	if err != nil || restored.RunID != old.RunID {
		t.Fatal("cancelled check wrote a newer successful record")
	}
}

func TestEnvironmentCoherenceStorageLimitKeepsCurrentResultExplicitlyUnsaved(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	old := fixtureCoherenceReport()
	if err := saveEnvironmentCoherence(root, old); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < environmentSupportExportLimit; i++ {
		if _, err := saveEnvironmentSupportExport(root, map[string]any{"schema": "hongai.environment-support.v1"}); err != nil {
			t.Fatal(err)
		}
	}
	current := fixtureCoherenceReport()
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "storage-session", environmentOperations{coherence: func(context.Context) (coherenceReport, error) { return current, nil }})
	defer s.cancel()
	if err := s.startAction("coherence"); err != nil {
		t.Fatal(err)
	}
	waitEnvironmentAction(t, s)
	if s.coherenceStatus != "COMPLETED_UNSAVED" || s.coherence.RunID != current.RunID || s.lastCode != "COHERENCE_RECORD_SAVE_FAILED" {
		t.Fatal("storage failure disguised as saved result")
	}
	restored, err := loadEnvironmentCoherence(root)
	if err != nil || restored.RunID != old.RunID {
		t.Fatal("previous durable result was changed")
	}
}

func TestEnvironmentCoherenceTamperPreservationAndRecoverableUninstall(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	if err := saveEnvironmentCoherence(root, fixtureCoherenceReport()); err != nil {
		t.Fatal(err)
	}
	pointer, err := readEnvironmentCoherencePointer(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "diagnostics", pointer.File)
	original, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(original, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEnvironmentCoherence(root); err == nil {
		t.Fatal("changed report accepted")
	}
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "tamper-session", environmentOperations{})
	defer s.cancel()
	if s.coherenceStatus != "RESTORE_REVIEW" || s.coherence != nil {
		t.Fatal("invalid history shown as successful")
	}
	pointerPath := filepath.Join(root, "real-coherence-last.json")
	if err := os.WriteFile(pointerPath, []byte(canary), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveEnvironmentCoherence(root, fixtureCoherenceReport()); err == nil {
		t.Fatal("customer-edited pointer overwritten")
	}
	if content, _ := os.ReadFile(pointerPath); string(content) != canary {
		t.Fatal("edited pointer lost")
	}
	removed, err := removeEnvironment(root)
	if err != nil {
		t.Fatal(err)
	}
	retained := filepath.Join(removed["recoveryDirectory"].(string), "diagnostics", pointer.File)
	if content, err := os.ReadFile(retained); err != nil || string(content) != string(append(original, ' ')) {
		t.Fatal("recoverable uninstall changed record bytes")
	}
}

func TestEnvironmentCoherenceSupportProjectionExcludesRawFacts(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	r := fixtureCoherenceReport()
	summary := environmentCoherenceSummary(&r, "COMPLETED")
	encoded, _ := json.Marshal(summary)
	for _, forbidden := range []string{"America/Los_Angeles", "en-US", "17179869184", "Cpu", "profile", "FIXTURE"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("raw fact leaked into diagnostic summary")
		}
	}
	if summary["currentRunCompleted"] != true || summary["fullEnvironmentAccepted"] != false {
		t.Fatal("summary scope invalid")
	}
	if err := saveEnvironmentCoherence(root, r); err != nil {
		t.Fatal(err)
	}
	report, err := environmentSupportReport(context.Background(), root, func(context.Context) (EnvironmentInventory, error) { return EnvironmentInventory{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	projected := report["realCoherenceSummary"].(map[string]any)
	if projected["state"] != "PREVIOUS_SESSION" || projected["currentRunCompleted"] != false {
		t.Fatal("CLI support confused restored history with current check")
	}
}

func TestEnvironmentCoherenceCancelledStagingLeavesPreviousPointer(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	old := fixtureCoherenceReport()
	if err := saveEnvironmentCoherence(root, old); err != nil {
		t.Fatal(err)
	}
	called := false
	err := saveEnvironmentCoherenceGated(root, fixtureCoherenceReport(), func(func() error) error {
		called = true
		return errors.New("COHERENCE_COLLECTION_CANCELLED")
	})
	if err == nil || !called {
		t.Fatal("commit gate was bypassed")
	}
	restored, err := loadEnvironmentCoherence(root)
	if err != nil || restored.RunID != old.RunID {
		t.Fatal("cancelled stage replaced durable history")
	}
}

func TestEnvironmentCoherencePointerCommitAndStopHaveOneWinner(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "commit-session", environmentOperations{})
	defer s.cancel()
	report := fixtureCoherenceReport()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if err := s.commitCoherence(cancelled, &report, func() error { called = true; return nil }); err == nil || called {
		t.Fatal("cancel-before-commit permitted a write")
	}
	entered, unblock, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- s.commitCoherence(context.Background(), &report, func() error { close(entered); <-unblock; return nil })
	}()
	<-entered
	stopped := make(chan struct{})
	go func() { s.markClosing(); close(stopped) }()
	close(unblock)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	<-stopped
	if s.coherenceStatus != "COMPLETED" || s.coherence == nil || s.coherence.RunID != report.RunID || !s.closing {
		t.Fatal("completed commit relabeled by later stop")
	}
	if err := s.commitCoherence(context.Background(), &report, func() error { t.Fatal("write admitted after stop"); return nil }); err == nil {
		t.Fatal("stopped server permitted commit")
	}
}

func TestEnvironmentCoherencePointerUnknownEditsArePreserved(t *testing.T) {
	root, _ := fixtureEnvironment(t)
	if err := saveEnvironmentCoherence(root, fixtureCoherenceReport()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "real-coherence-last.json")
	var fields map[string]any
	data, _ := os.ReadFile(path)
	if json.Unmarshal(data, &fields) != nil {
		t.Fatal("fixture pointer invalid")
	}
	fields["customerNote"] = "PRESERVE_THIS_EDIT"
	changed, _ := json.Marshal(fields)
	if err := os.WriteFile(path, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveEnvironmentCoherence(root, fixtureCoherenceReport()); err == nil {
		t.Fatal("unknown pointer edit overwritten")
	}
	if after, _ := os.ReadFile(path); string(after) != string(changed) {
		t.Fatal("customer edit changed")
	}
}
