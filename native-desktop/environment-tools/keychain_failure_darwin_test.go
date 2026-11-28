//go:build darwin

package main

import (
	"errors"
	"os/exec"
	"testing"
)

func TestMacKeychainLookupDenialCannotAuthorizeNewKey(t *testing.T) {
	for _, item := range []struct {
		code    string
		missing bool
	}{{"44", true}, {"51", false}, {"128", false}, {"236", false}, {"1", false}, {"0", false}} {
		err := exec.Command("/bin/sh", "-c", "exit "+item.code).Run()
		if keychainLookupWasNotFound(err) != item.missing {
			t.Fatalf("incorrect missing-item classification for exit %s", item.code)
		}
	}
	if keychainLookupWasNotFound(errors.New("process failed")) {
		t.Fatal("non-exit failure treated as permission to create")
	}
}

func TestMacKeychainRealMissingOwnedFixtureIsRecognized(t *testing.T) {
	root := testDirectory(t)
	// This fresh, never-created account belongs only to this random fixture.
	err := exec.Command("/usr/bin/security", "find-generic-password", "-a", keychainAccount(root), "-s", "com.hongai.environment.mcp-privacy", "-w").Run()
	if !keychainLookupWasNotFound(err) {
		t.Fatal("native missing-item exit was not recognized")
	}
}
