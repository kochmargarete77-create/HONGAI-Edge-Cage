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
	"reflect"
	"runtime"
	"testing"
	"time"
)

// Exercise the actual compiled Cocoa argument forwarding against a self-owned
// shell worker. No official app or Go environment-use path is executed here.
func assertMacNativeLauncherArguments(t *testing.T, installedApp string) {
	t.Helper()
	launcher := filepath.Join(installedApp, "Contents", "MacOS", "hongai-workbench-launcher")
	launcherBytes, err := os.ReadFile(launcher)
	if err != nil || len(launcherBytes) == 0 {
		t.Fatal("compiled native launcher is required")
	}
	for _, fixture := range []struct {
		name    string
		args    []string
		want    []string
		rejects bool
	}{
		{name: "daily-default", want: []string{"environment", "use"}},
		{name: "explicit-management", args: []string{"--management"}, want: []string{"environment", "open"}},
		{name: "daily-private-path-and-options", args: []string{"--root", "/fixture/客户 '资料 100%/Data", "--no-browser", "--minutes", "2"}, want: []string{"environment", "use", "--root", "/fixture/客户 '资料 100%/Data", "--no-browser", "--minutes", "2"}},
		{name: "management-options", args: []string{"--root", "/fixture/management", "--management", "--no-browser", "--minutes", "3"}, want: []string{"environment", "open", "--root", "/fixture/management", "--no-browser", "--minutes", "3"}},
		{name: "launch-services-argument", args: []string{"-psn_0_12345", "--management"}, want: []string{"environment", "open"}},
		{name: "unknown-argument-rejected", args: []string{"--not-supported"}, rejects: true},
		{name: "missing-root-rejected", args: []string{"--root"}, rejects: true},
		{name: "missing-minutes-rejected", args: []string{"--minutes"}, rejects: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			base := testDirectory(t)
			app := filepath.Join(base, "Own Launcher Fixture.app")
			macOS := filepath.Join(app, "Contents", "MacOS")
			if err := os.MkdirAll(macOS, 0700); err != nil {
				t.Fatal(err)
			}
			info := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>hongai-workbench-launcher</string><key>CFBundleIdentifier</key><string>com.hongai.fixture.launcher</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>`
			if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(info), 0600); err != nil {
				t.Fatal(err)
			}
			entry := filepath.Join(macOS, "hongai-workbench-launcher")
			if err := os.WriteFile(entry, launcherBytes, 0700); err != nil {
				t.Fatal(err)
			}
			capture := filepath.Join(base, "own-worker-arguments")
			ready := filepath.Join(base, "own-worker-complete")
			worker := "#!/bin/sh\nset -eu\nprintf '%s\\000' \"$@\" > " + shellQuote(capture) + "\nprintf 'READY' > " + shellQuote(ready) + "\n"
			if err := os.WriteFile(filepath.Join(macOS, "hongai-environment"), []byte(worker), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := exec.CommandContext(ctx, entry, fixture.args...).Run()
			if fixture.rejects {
				if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 {
					t.Fatal("invalid argument did not fail before worker launch")
				}
				if _, err := os.Lstat(capture); !os.IsNotExist(err) {
					t.Fatal("rejected argument still ran the worker")
				}
				return
			}
			if err != nil {
				t.Fatal("native launcher did not start the own fixture worker")
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if complete, err := os.ReadFile(ready); err != nil || string(complete) != "READY" {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				captured, err := os.ReadFile(capture)
				if err == nil && len(captured) > 0 && captured[len(captured)-1] == 0 {
					var actual []string
					for _, arg := range bytes.Split(captured[:len(captured)-1], []byte{0}) {
						actual = append(actual, string(arg))
					}
					if !reflect.DeepEqual(actual, fixture.want) {
						t.Fatal("compiled native launcher forwarded the wrong operation or options")
					}
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("own fixture worker did not record its arguments")
		})
	}
}

func TestMacBundleLaunchServicesReopenAndRealCoherence(t *testing.T) {
	app := os.Getenv("HONGAI_MAC_TEST_APP")
	if app == "" {
		t.Skip("BUNDLED_APP_SECOND_PHASE_VALIDATION_REQUIRED")
	}
	if !filepath.IsAbs(app) {
		t.Fatal("absolute built app required")
	}
	assertMacNativeLauncherArguments(t, app)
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
	evidence := map[string]any{"scope": "NATIVE_MAC_LAUNCH_SERVICES_AND_OWN_WORKBENCH_ONLY", "architecture": runtime.GOARCH, "compiledLauncherArgumentCases": 8, "defaultLauncherCommand": "environment use", "explicitManagementCommand": "environment open", "launcherFixtureWorkerOnly": true, "firstOpen": true, "secondOpenReusesWorker": true, "realCoherenceSaved": true, "closeReopenRestoresAsHistory": true, "officialClaudeLaunched": false, "customerAuthenticationRead": false, "configuredAccountWorkflowAccepted": false, "hostNetworkChanged": false, "fullEnvironmentAccepted": false}
	if path := os.Getenv("HONGAI_MAC_LAUNCH_EVIDENCE"); path != "" {
		data, _ := json.MarshalIndent(evidence, "", "  ")
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("evidence write failed")
		}
	}
}
