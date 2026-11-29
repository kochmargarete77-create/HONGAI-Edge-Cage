package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureReloadSettings(t *testing.T) (string, []byte) {
	t.Helper()
	root, _ := fixtureEnvironment(t)
	if err := saveEnvironmentSettings(root, fixtureSettings()); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(filepath.Join(root, "environment-settings.sealed"))
	if err != nil {
		t.Fatal(err)
	}
	return root, sealed
}

func reloadProtectedSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		// The existing bounded event log may record fixed recovery result codes.
		// No configuration, key, owner, receipt or cleanup marker is exempted.
		if strings.HasPrefix(rel, "environment-events.jsonl") || rel == "environment-events.lock" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		result[rel] = digest(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func assertReloadProtectedUnchanged(t *testing.T, root string, before map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(before, reloadProtectedSnapshot(t, root)) {
		t.Fatal("reload changed non-audit fixture files")
	}
}

func TestEnvironmentReloadSettingsRecoversExistingCiphertextWithoutRewriting(t *testing.T) {
	root, sealed := fixtureReloadSettings(t)
	var reads atomic.Int32
	var available atomic.Bool
	loader := func(ctx context.Context, root string) (EnvironmentSettings, error) {
		reads.Add(1)
		if !available.Load() {
			return EnvironmentSettings{}, errors.New("KEYCHAIN_ACCESS_NOT_AUTHORIZED_OR_UNAVAILABLE")
		}
		return readExistingEnvironmentSettings(ctx, root)
	}
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "reload-fixture", environmentOperations{readSettings: loader})
	defer s.cancel()
	if s.configurationIssue == "" || s.settings != nil || reads.Load() != 1 {
		t.Fatal("initial temporary read failure was not preserved")
	}
	before := reloadProtectedSnapshot(t, root)
	for n := 0; n < 2; n++ {
		r := httptest.NewRequest("GET", s.baseURL+"/api/status", nil)
		r.Header.Set("Authorization", "Bearer "+s.token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("status unavailable")
		}
	}
	if reads.Load() != 1 {
		t.Fatal("status view retried encrypted storage")
	}
	old := fixtureSettings()
	old.ProxyURL = "http://127.0.0.1:17897"
	oldProbe := &ProxyObservation{Status: "STALE_FIXTURE_PROBE", Matched: true}
	s.settings, s.probe = &old, oldProbe
	if response := environmentSecurityRequest(s, "/api/action", `{"action":"reload-settings"}`); response.Code != 202 {
		t.Fatalf("explicit retry rejected: %d", response.Code)
	}
	waitEnvironmentAction(t, s)
	if s.settings == nil || *s.settings != old || s.probe != oldProbe || s.configurationIssue == "" {
		t.Fatal("failed retry discarded cached information or cleared review state")
	}
	for _, action := range []string{"probe", "launch"} {
		if err := s.startAction(action); err == nil || err.Error() != "EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED" {
			t.Fatal("cached settings bypassed unreadable-configuration admission")
		}
	}
	input, _ := json.Marshal(fixtureSettings())
	if response := environmentSecurityRequest(s, "/api/settings", string(input)); response.Code != 409 {
		t.Fatal("save bypassed unreadable-configuration admission")
	}
	available.Store(true)
	for n := 0; n < 2; n++ {
		if response := environmentSecurityRequest(s, "/api/action", `{"action":"reload-settings"}`); response.Code != 202 {
			t.Fatalf("recovery rejected: %d", response.Code)
		}
		waitEnvironmentAction(t, s)
		if s.settings == nil || *s.settings != fixtureSettings() || s.configurationIssue != "" || s.probe != nil || s.lastCode != "SETTINGS_RELOADED_EXISTING_CIPHERTEXT" {
			t.Fatal("successful recovery did not update cache and clear stale probe")
		}
	}
	got, err := os.ReadFile(filepath.Join(root, "environment-settings.sealed"))
	if err != nil || !bytes.Equal(got, sealed) {
		t.Fatal("recovery rewrote original encrypted settings")
	}
	assertReloadProtectedUnchanged(t, root, before)
	audit, err := os.ReadFile(filepath.Join(root, "environment-events.jsonl"))
	if err != nil || bytes.Contains(audit, []byte(fixtureSettings().ExpectedExit)) || bytes.Contains(audit, []byte(fixtureSettings().ProxyURL)) {
		t.Fatal("recovery audit missing or contains settings payload")
	}
}

func TestEnvironmentReloadSettingsRejectsUnreadableOrInvalidCiphertext(t *testing.T) {
	for _, kind := range []string{"corrupt", "invalid-decoded-settings"} {
		t.Run(kind, func(t *testing.T) {
			root, _ := fixtureReloadSettings(t)
			ciphertext := []byte("CORRUPT_FIXTURE_CIPHERTEXT")
			if kind == "invalid-decoded-settings" {
				invalid := fixtureSettings()
				invalid.Version = -1
				plain, _ := json.Marshal(invalid)
				var err error
				ciphertext, err = platformSeal(plain, root)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "environment-settings.sealed"), ciphertext, 0600); err != nil {
				t.Fatal(err)
			}
			s := newEnvironmentServer(root, "http://127.0.0.1:19001", "reload-invalid", environmentOperations{})
			defer s.cancel()
			old := fixtureSettings()
			s.settings = &old
			before := reloadProtectedSnapshot(t, root)
			for n := 0; n < 2; n++ {
				if err := s.startAction("reload-settings"); err != nil {
					t.Fatal(err)
				}
				waitEnvironmentAction(t, s)
				if s.configurationIssue == "" || s.settings == nil || *s.settings != old || s.lastCode != "EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED" {
					t.Fatal("unreadable or invalid ciphertext was accepted")
				}
			}
			assertReloadProtectedUnchanged(t, root, before)
		})
	}
}

func TestEnvironmentReloadSettingsStopAndCancellationDiscardLateRead(t *testing.T) {
	for _, termination := range []string{"stop", "cancel"} {
		t.Run(termination, func(t *testing.T) {
			root, _ := fixtureReloadSettings(t)
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			loader := func(ctx context.Context, root string) (EnvironmentSettings, error) {
				if calls.Add(1) == 1 {
					return EnvironmentSettings{}, errors.New("TEMPORARILY_UNAVAILABLE")
				}
				close(started)
				<-release
				// Deliberately return a valid result after cancellation. Admission
				// must still prevent this late value replacing the old cache.
				return readExistingEnvironmentSettings(context.Background(), root)
			}
			s := newEnvironmentServer(root, "http://127.0.0.1:19001", "reload-cancel", environmentOperations{readSettings: loader})
			defer s.cancel()
			old := fixtureSettings()
			old.ProxyURL = "http://127.0.0.1:17897"
			oldProbe := &ProxyObservation{Status: "PRIOR_FIXTURE_PROBE"}
			s.settings, s.probe = &old, oldProbe
			before := reloadProtectedSnapshot(t, root)
			if err := s.startAction("reload-settings"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("reload did not reach reader")
			}
			for _, action := range []string{"reload-settings", "inventory", "probe", "launch"} {
				if err := s.startAction(action); err == nil || err.Error() != "OPERATION_ALREADY_RUNNING" {
					close(release)
					t.Fatal("operation started while settings reload was pending")
				}
			}
			if termination == "stop" {
				if response := environmentSecurityRequest(s, "/api/stop", `{}`); response.Code != 200 {
					close(release)
					t.Fatal("stop was rejected")
				}
			} else {
				s.cancel()
			}
			close(release)
			waitEnvironmentAction(t, s)
			s.workers.Wait()
			if s.settings == nil || *s.settings != old || s.probe != oldProbe || s.configurationIssue == "" || s.lastCode != "SETTINGS_RELOAD_CANCELLED" {
				t.Fatal("late cancelled result replaced cached state")
			}
			if err := s.startAction("reload-settings"); err == nil || err.Error() != "WORKBENCH_IS_STOPPING" {
				t.Fatal("retry was admitted after cancellation")
			}
			assertReloadProtectedUnchanged(t, root, before)
		})
	}
}

func TestEnvironmentReloadSettingsRequiresExistingRequestProtections(t *testing.T) {
	root, _ := fixtureReloadSettings(t)
	var calls atomic.Int32
	s := newEnvironmentServer(root, "http://127.0.0.1:19001", "reload-protected", environmentOperations{readSettings: func(context.Context, string) (EnvironmentSettings, error) {
		calls.Add(1)
		return fixtureSettings(), nil
	}})
	defer s.cancel()
	before := reloadProtectedSnapshot(t, root)
	for _, test := range []struct {
		name, token, origin, contentType, host, body string
		status                                       int
	}{
		{"missing-token", "", s.baseURL, "application/json", "127.0.0.1:19001", `{"action":"reload-settings"}`, 401},
		{"wrong-origin", s.token, "http://evil.example", "application/json", "127.0.0.1:19001", `{"action":"reload-settings"}`, 403},
		{"wrong-host", s.token, s.baseURL, "application/json", "evil.example:19001", `{"action":"reload-settings"}`, 403},
		{"non-json", s.token, s.baseURL, "text/plain", "127.0.0.1:19001", `{"action":"reload-settings"}`, 415},
		{"duplicate", s.token, s.baseURL, "application/json", "127.0.0.1:19001", `{"action":"reload-settings","action":"launch"}`, 400},
		{"oversized", s.token, s.baseURL, "application/json", "127.0.0.1:19001", `{"action":"reload-settings"}` + strings.Repeat(" ", 1025), 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, s.baseURL+"/api/action", strings.NewReader(test.body))
			r.Host = test.host
			r.Header.Set("Authorization", "Bearer "+test.token)
			r.Header.Set("Origin", test.origin)
			r.Header.Set("Content-Type", test.contentType)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("request protection returned %d, want %d", w.Code, test.status)
			}
		})
	}
	if calls.Load() != 1 {
		t.Fatal("rejected request invoked encrypted-settings reader")
	}
	assertReloadProtectedUnchanged(t, root, before)
}

func TestEnvironmentReloadSettingsAuditFailuresRemainExplicit(t *testing.T) {
	for _, failure := range []string{"before-read", "after-read"} {
		t.Run(failure, func(t *testing.T) {
			root, _ := fixtureReloadSettings(t)
			var calls atomic.Int32
			loader := func(ctx context.Context, root string) (EnvironmentSettings, error) {
				if calls.Add(1) == 1 {
					return EnvironmentSettings{}, errors.New("TEMPORARILY_UNAVAILABLE")
				}
				settings, err := readExistingEnvironmentSettings(ctx, root)
				if err == nil {
					err = os.WriteFile(filepath.Join(root, "environment-events.jsonl"), []byte("CORRUPT_FIXTURE_AUDIT\n"), 0600)
				}
				return settings, err
			}
			s := newEnvironmentServer(root, "http://127.0.0.1:19001", "reload-audit", environmentOperations{readSettings: loader})
			defer s.cancel()
			before := reloadProtectedSnapshot(t, root)
			if failure == "before-read" {
				if err := os.WriteFile(filepath.Join(root, "environment-events.jsonl"), []byte("CORRUPT_FIXTURE_AUDIT\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := s.startAction("reload-settings"); err == nil || calls.Load() != 1 || s.configurationIssue == "" {
					t.Fatal("corrupt preexisting audit did not block recovery read")
				}
			} else {
				if err := s.startAction("reload-settings"); err != nil {
					t.Fatal(err)
				}
				waitEnvironmentAction(t, s)
				if s.lastCode != "ACTION_COMPLETED_AUDIT_REVIEW_REQUIRED" || s.settings == nil || *s.settings != fixtureSettings() {
					t.Fatal("successful read with failed completion audit was not surfaced")
				}
			}
			assertReloadProtectedUnchanged(t, root, before)
		})
	}
}
