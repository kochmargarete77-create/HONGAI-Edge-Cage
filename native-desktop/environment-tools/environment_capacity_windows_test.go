//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureCapacityACLHash(t *testing.T, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := windowsEnvironmentCommand(ctx,
		`$a=Get-Acl -LiteralPath $env:HONGAI_ACL_FIXTURE;[Console]::Write($a.Sddl)`,
		map[string]string{"HONGAI_ACL_FIXTURE": path}).Output()
	if err != nil || len(output) < 1 || len(output) > 16<<10 {
		t.Fatal("fixture ACL could not be read")
	}
	return digest(output)
}

func TestEnvironmentCapacitySharedWindowsRootACLUnchanged(t *testing.T) {
	base := testDirectory(t)
	source := filepath.Join(base, "own-source")
	_ = os.WriteFile(source, []byte("SYNTHETIC_RUNTIME"), 0700)
	for _, name := range []string{"Desktop", "Downloads", "Documents"} {
		root := filepath.Join(base, name)
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		before := fixtureCapacityACLHash(t, root)
		if _, err := installEnvironment(root, source); err == nil || !strings.Contains(err.Error(), "DEDICATED") {
			t.Fatal("unowned shared fixture directory was not rejected before hardening")
		}
		if after := fixtureCapacityACLHash(t, root); after != before {
			t.Fatal("shared-root refusal modified the actual Windows security descriptor")
		}
	}
}

func TestEnvironmentCapacityExistingControllerACLIsReadOnlyAndBlocksNewCopy(t *testing.T) {
	root, _, old := runtimeCapacityFixture(t, environmentRuntimeCopyOptions{})
	control, _ := environmentCapacityControlRoot(root)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Only this self-created fixture receives an extra rule. The production
	// adapter must report the conflict without resetting that existing ACL.
	script := `$p=$env:HONGAI_ACL_FIXTURE;$a=Get-Acl -LiteralPath $p;$id=New-Object Security.Principal.SecurityIdentifier('S-1-1-0');$r=New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow);$a.AddAccessRule($r);(Get-Item -LiteralPath $p -Force).SetAccessControl($a)`
	if err := windowsEnvironmentCommand(ctx, script, map[string]string{"HONGAI_ACL_FIXTURE": control}).Run(); err != nil {
		t.Fatal("test-owned controller ACL fault injection failed")
	}
	before := fixtureCapacityACLHash(t, control)
	source := filepath.Join(filepath.Dir(root), "new-source-for-acl-fixture")
	_ = os.WriteFile(source, []byte("SYNTHETIC_SOURCE_AFTER_ACL_CONFLICT"), 0700)
	if _, err := installEnvironment(root, source); err == nil || err.Error() != "ENVIRONMENT_CAPACITY_CONTROL_PRIVATE_ACL_NOT_VERIFIED" {
		t.Fatalf("existing broad controller ACL did not stop the new copy: %v", err)
	}
	if after := fixtureCapacityACLHash(t, control); after != before {
		t.Fatal("new-copy refusal silently rewrote an existing controller ACL")
	}
	if got, err := installEnvironment(root, old.Runtime); err != nil || got.Runtime != old.Runtime {
		t.Fatal("controller ACL conflict blocked the existing verified runtime")
	}
}
