//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestMacBundleLaunchServicesReopenAndRealCoherence(t *testing.T) {
	app := os.Getenv("HONGAI_MAC_TEST_APP")
	if app == "" {
		t.Skip("BUNDLED_APP_SECOND_PHASE_VALIDATION_REQUIRED")
	}
	if !filepath.IsAbs(app) {
		t.Fatal("absolute built app required")
	}
	root := filepath.Join(testDirectory(t), "native-app-session")
	t.Cleanup(func() {
		_ = exec.Command("/usr/bin/security", "delete-generic-password", "-a", keychainTestAccount(root), "-s", "com.hongai.environment.mcp-privacy").Run()
	})
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return os.ErrPermission }}
	defer client.CloseIdleConnections()
	var active *workbenchAddress
	request := func(address workbenchAddress, route string, body []byte) ([]byte, error) {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		r, err := http.NewRequest(method, address.BaseURL+route, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+address.Token)
		r.Header.Set("Origin", address.BaseURL)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(r)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return nil, os.ErrInvalid
		}
		return io.ReadAll(io.LimitReader(response.Body, 256*1024))
	}
	t.Cleanup(func() {
		if active != nil {
			_, _ = request(*active, "/api/stop", []byte(`{}`))
		}
	})
	launch := func() workbenchAddress {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/open", "-W", app, "--args", "--root", root, "--no-browser", "--minutes", "2")
		if command.Run() != nil {
			t.Fatal("LaunchServices did not complete the short-lived launcher")
		}
		deadline := time.Now().Add(35 * time.Second)
		for time.Now().Before(deadline) {
			sealed, err := readSmall(filepath.Join(root, "workbench-address.sealed"))
			if err == nil {
				plain, err := platformOpen(sealed, root)
				var address workbenchAddress
				if err == nil && json.Unmarshal(plain, &address) == nil && address.PID > 0 && validEnvironmentBrowserAddress(address.BaseURL+"/#"+address.Token) {
					if _, err = request(address, "/api/ping", nil); err == nil {
						active = &address
						return address
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("native workbench did not become ready")
		return workbenchAddress{}
	}
	status := func(address workbenchAddress) map[string]json.RawMessage {
		deadline := time.Now().Add(85 * time.Second)
		for time.Now().Before(deadline) {
			data, err := request(address, "/api/status", nil)
			var result map[string]json.RawMessage
			if err == nil && json.Unmarshal(data, &result) == nil && string(result["busy"]) == "false" {
				return result
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("native workbench action timed out")
		return nil
	}
	stop := func(address workbenchAddress) {
		if _, err := request(address, "/api/stop", []byte(`{}`)); err != nil {
			t.Fatal("owned workbench stop failed")
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Lstat(filepath.Join(root, "workbench-active.lock")); os.IsNotExist(err) {
				active = nil
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("owned workbench did not release its lease")
	}
	first := launch()
	_ = status(first)
	second := launch()
	if first.PID != second.PID || first.Instance != second.Instance {
		t.Fatal("second app open duplicated the resident worker")
	}
	if _, err := request(second, "/api/action", []byte(`{"action":"coherence"}`)); err != nil {
		t.Fatal("unconfigured real check failed")
	}
	checked := status(second)
	var report coherenceReport
	if string(checked["realCoherenceStatus"]) != `"COMPLETED"` || json.Unmarshal(checked["realCoherence"], &report) != nil || report.EvidenceOrigin != "LOCAL_REAL_READ_ONLY_CAPTURE" || report.FullEnvironmentAccepted {
		t.Fatal("native real check scope or persistence failed")
	}
	for _, sample := range report.Samples {
		if sample.Hardware.OSOffsetSeconds == nil || sample.Hardware.ArchitectureStatus != "OBSERVED" {
			t.Fatal("native Mac facts remain unwired")
		}
	}
	stop(second)
	third := launch()
	restored := status(third)
	var previous coherenceReport
	if string(restored["realCoherenceStatus"]) != `"PREVIOUS_SESSION"` || json.Unmarshal(restored["realCoherence"], &previous) != nil || previous.RunID != report.RunID {
		t.Fatal("reopened app did not preserve history correctly")
	}
	stop(third)
	evidence := map[string]any{"scope": "NATIVE_MAC_LAUNCH_SERVICES_AND_OWN_WORKBENCH_ONLY", "architecture": runtime.GOARCH, "firstOpen": true, "secondOpenReusesWorker": true, "realCoherenceSaved": true, "closeReopenRestoresAsHistory": true, "officialClaudeLaunched": false, "customerAuthenticationRead": false, "hostNetworkChanged": false, "fullEnvironmentAccepted": false}
	if path := os.Getenv("HONGAI_MAC_LAUNCH_EVIDENCE"); path != "" {
		data, _ := json.MarshalIndent(evidence, "", "  ")
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("evidence write failed")
		}
	}
}
