//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Fixtures below exercise only our decision boundary. They are not signatures,
// actual official processes or evidence that Claude consumed an environment.
func windowsActivationFixture(t *testing.T) (OfficialClient, windowsOfficialInventoryRecord, windowsProcessIdentity) {
	t.Helper()
	full := "Claude_6.28899.6.0_x64__pzs8sxrjxfjjc"
	image := filepath.Join(testDirectory(t), "HONG AI 工具测试", "WindowsApps", full, "Claude.exe")
	c := OfficialClient{Installed: true, Verified: true, Kind: "REGISTERED_MSIX_OR_NOT_INSTALLED", Version: "6.28899.6.0", Architecture: "X64", ApplicationID: "Claude_pzs8sxrjxfjjc!Claude", Path: image}
	r := windowsOfficialInventoryRecord{Installed: true, Verified: true, Version: c.Version, Architecture: c.Architecture, ID: c.ApplicationID, Path: c.Path, PackageFullName: full}
	p := windowsProcessIdentity{PID: 321, ImagePath: image, PackageFullName: full, ApplicationID: c.ApplicationID, ProcessArchitecture: "amd64", NativeArchitecture: "amd64", Translation: "NATIVE", Running: true}
	return c, r, p
}

func TestWindowsActivationRequiresActualProcessIdentityBeforeSuccess(t *testing.T) {
	c, fresh, p := windowsActivationFixture(t)
	activations, inspections := 0, 0
	ops := windowsActivationOperations{
		inventory: func(context.Context) (windowsOfficialInventoryRecord, error) { return fresh, nil },
		activate: func(_ context.Context, id string) (uint32, error) {
			activations++
			if id != c.ApplicationID {
				t.Fatal("wrong AppModel identity")
			}
			return p.PID, nil
		},
		inspect: func(_ context.Context, pid uint32) (windowsProcessIdentity, error) {
			inspections++
			if pid != p.PID {
				t.Fatal("not inspecting activation-returned PID")
			}
			return p, nil
		},
	}
	r, err := activateWindowsOfficialClient(context.Background(), c, ops)
	if err != nil || activations != 1 || inspections != 1 || r.PID != p.PID || !r.ProcessIdentityVerified || !r.SignatureReverified || r.Status != "PROCESS_IDENTITY_VERIFIED_ACCOUNT_TEST_PENDING" {
		t.Fatal("verified fixture path not accepted", err)
	}
	if r.ModelConsumed || r.HardwareReadPathsVerified || r.AccountRead || r.HostNetworkModified {
		t.Fatal("process identity overstated as environment/account proof")
	}
}

func TestWindowsActivationRejectsUnverifiedOrChangedRegistrationWithoutLaunch(t *testing.T) {
	base, fresh, _ := windowsActivationFixture(t)
	for _, item := range []struct {
		name         string
		changeClient func(*OfficialClient)
		changeFresh  func(*windowsOfficialInventoryRecord)
	}{
		{"unverified", func(c *OfficialClient) { c.Verified = false }, nil},
		{"not-installed", func(c *OfficialClient) { c.Installed = false }, nil},
		{"different-family", func(c *OfficialClient) { c.ApplicationID = "OtherFamily!Claude" }, nil},
		{"unknown-architecture", func(c *OfficialClient) { c.Architecture = "neutral" }, nil},
		{"fresh-signature-failed", nil, func(r *windowsOfficialInventoryRecord) { r.Verified = false }},
		{"version-updated", nil, func(r *windowsOfficialInventoryRecord) { r.Version = "6.28899.7.0" }},
		{"path-changed", nil, func(r *windowsOfficialInventoryRecord) { r.Path = filepath.Join(filepath.Dir(r.Path), "other.exe") }},
		{"package-identity-unavailable", nil, func(r *windowsOfficialInventoryRecord) { r.PackageFullName = "" }},
		{"package-full-name-version-conflict", nil, func(r *windowsOfficialInventoryRecord) { r.PackageFullName = "Claude_6.28899.7.0_x64__pzs8sxrjxfjjc" }},
		{"package-full-name-architecture-conflict", nil, func(r *windowsOfficialInventoryRecord) { r.PackageFullName = "Claude_6.28899.6.0_arm64__pzs8sxrjxfjjc" }},
	} {
		t.Run(item.name, func(t *testing.T) {
			c, r := base, fresh
			if item.changeClient != nil {
				item.changeClient(&c)
			}
			if item.changeFresh != nil {
				item.changeFresh(&r)
			}
			ops := windowsActivationOperations{inventory: func(context.Context) (windowsOfficialInventoryRecord, error) { return r, nil }, activate: func(context.Context, string) (uint32, error) {
				t.Fatal("unverified/stale registration activated")
				return 0, nil
			}, inspect: func(context.Context, uint32) (windowsProcessIdentity, error) {
				t.Fatal("unexpected process read")
				return windowsProcessIdentity{}, nil
			}}
			readback, err := activateWindowsOfficialClient(context.Background(), c, ops)
			if err == nil || readback.ProcessIdentityVerified {
				t.Fatal("bad registration accepted")
			}
		})
	}
}

func TestWindowsActivationRejectsMissingMismatchedOrExitedProcess(t *testing.T) {
	c, fresh, base := windowsActivationFixture(t)
	for _, item := range []struct {
		name            string
		change          func(*windowsProcessIdentity)
		inspectionError error
		pid             uint32
	}{
		{"no-pid", nil, nil, 0},
		{"read-failed", nil, errors.New("OWN_FIXTURE_PROCESS_UNREADABLE"), 321},
		{"different-pid", func(p *windowsProcessIdentity) { p.PID++ }, nil, 321},
		{"exited", func(p *windowsProcessIdentity) { p.Running = false }, nil, 321},
		{"different-package", func(p *windowsProcessIdentity) { p.PackageFullName = "Claude_6.28899.7.0_x64__pzs8sxrjxfjjc" }, nil, 321},
		{"unpackaged", func(p *windowsProcessIdentity) { p.PackageFullName = "" }, nil, 321},
		{"different-image", func(p *windowsProcessIdentity) { p.ImagePath = filepath.Join(filepath.Dir(p.ImagePath), "broker.exe") }, nil, 321},
		{"different-aumid", func(p *windowsProcessIdentity) { p.ApplicationID = "Claude_pzs8sxrjxfjjc!Other" }, nil, 321},
		{"different-architecture", func(p *windowsProcessIdentity) { p.ProcessArchitecture = "arm64" }, nil, 321},
		{"unknown-native", func(p *windowsProcessIdentity) { p.NativeArchitecture = "UNKNOWN" }, nil, 321},
		{"invented-native", func(p *windowsProcessIdentity) { p.NativeArchitecture = "made-up" }, nil, 321},
		{"unknown-translation", func(p *windowsProcessIdentity) { p.Translation = "UNKNOWN" }, nil, 321},
		{"contradictory-translation", func(p *windowsProcessIdentity) { p.Translation = "TRANSLATED" }, nil, 321},
	} {
		t.Run(item.name, func(t *testing.T) {
			p := base
			if item.change != nil {
				item.change(&p)
			}
			ops := windowsActivationOperations{inventory: func(context.Context) (windowsOfficialInventoryRecord, error) { return fresh, nil }, activate: func(context.Context, string) (uint32, error) { return item.pid, nil }, inspect: func(context.Context, uint32) (windowsProcessIdentity, error) {
				if item.pid == 0 {
					t.Fatal("PID zero inspected")
				}
				return p, item.inspectionError
			}}
			r, err := activateWindowsOfficialClient(context.Background(), c, ops)
			if err == nil || r.ProcessIdentityVerified || r.Status != "NOT_VERIFIED" {
				t.Fatal("unverified process reported success")
			}
		})
	}
}

func TestWindowsActivationCancellationDoesNotLaunchOrAcceptLateResult(t *testing.T) {
	c, fresh, p := windowsActivationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := windowsActivationOperations{inventory: func(context.Context) (windowsOfficialInventoryRecord, error) {
		t.Fatal("cancelled inventory called")
		return fresh, nil
	}}
	if _, err := activateWindowsOfficialClient(ctx, c, never); err == nil {
		t.Fatal("cancelled activation accepted")
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	ops := windowsActivationOperations{inventory: func(context.Context) (windowsOfficialInventoryRecord, error) { return fresh, nil }, activate: func(context.Context, string) (uint32, error) { cancel(); return p.PID, nil }, inspect: func(context.Context, uint32) (windowsProcessIdentity, error) {
		t.Fatal("late activation accepted")
		return p, nil
	}}
	if r, err := activateWindowsOfficialClient(ctx, c, ops); err == nil || r.ProcessIdentityVerified {
		t.Fatal("late cancelled result accepted")
	}
}

func TestWindowsImageComparisonPreservesUnicodeAndPathBoundary(t *testing.T) {
	c, _, _ := windowsActivationFixture(t)
	if !windowsSameImage(c.Path, strings.ToUpper(c.Path)) || !windowsSameImage(c.Path, `\\?\`+c.Path) {
		t.Fatal("equivalent Windows image spelling rejected")
	}
	if windowsSameImage(c.Path, c.Path+".other") || windowsSameImage(c.Path, "Claude.exe") {
		t.Fatal("different/relative image accepted")
	}
}

func TestWindowsProcessIdentityReadsOnlyOwnFixtureUsingActualAPIs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := readWindowsProcessIdentity(ctx, uint32(os.Getpid()))
	self, pathErr := os.Executable()
	if err != nil || pathErr != nil || !p.Running || p.PID != uint32(os.Getpid()) || !windowsSameImage(p.ImagePath, self) || p.ProcessArchitecture != runtime.GOARCH {
		t.Fatal("real own-process identity read failed", err)
	}
	if p.NativeArchitecture == "UNKNOWN" || p.Translation == "UNKNOWN" {
		t.Fatal("real architecture missing")
	}
	// The unmodified test process is not promoted into a packaged application.
	if p.PackageFullName != "" || p.ApplicationID != "" {
		t.Fatal("unexpected package identity on standalone fixture")
	}
	c, fresh, _ := windowsActivationFixture(t)
	c.Path = self
	fresh.Path = self
	ops := windowsActivationOperations{inventory: func(context.Context) (windowsOfficialInventoryRecord, error) { return fresh, nil }, activate: func(context.Context, string) (uint32, error) { return uint32(os.Getpid()), nil }, inspect: readWindowsProcessIdentity}
	if r, err := activateWindowsOfficialClient(ctx, c, ops); err == nil || r.ProcessIdentityVerified {
		t.Fatal("real unpackaged process masqueraded as official package")
	}
}

func TestWindowsAppModelCOMRejectsUninstalledFixtureWithoutClaudeLaunch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// This synthetic package does not exist. No genuine app/Claude AUMID is
	// supplied. The native public COM call must return failure, not PID success.
	pid, err := activateWindowsApplication(ctx, fmt.Sprintf("HONGAI.UninstalledFixture.%d!NoApplication", os.Getpid()))
	if err == nil || pid != 0 {
		t.Fatal("nonexistent fixture activation reported success")
	}
	if err.Error() != "OFFICIAL_APPMODEL_ACTIVATION_FAILED" {
		t.Fatal("native COM entry could not reach the activation method", err)
	}
}
