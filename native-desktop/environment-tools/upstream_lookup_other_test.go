//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSelectedUpstreamResolvesChosenSymlinkWithoutLooseningOtherGuards(t *testing.T) {
	root := testDirectory(t)
	target := upstreamFixtureFile(t, filepath.Join(root, "Cellar", "v1", "bin"), "selected-tool")
	bin := filepath.Join(root, "bin")
	if e := os.Mkdir(bin, 0700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(bin, "selected-tool")
	if e := os.Symlink(target, link); e != nil {
		t.Fatal(e)
	}
	b, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": bin}}, fixturePolicy())
	if e != nil || b.Program != target {
		t.Fatalf("SELECTED_HOMEBREW_STYLE_LINK_NOT_RESOLVED: %v", e)
	}
	if _, e := realPath(link, false); e == nil {
		t.Fatal("GENERAL_PATH_GUARD_WAS_LOOSENED")
	}
}

func TestSelectedUpstreamRejectsNonExecutableAndBrokenLinks(t *testing.T) {
	root := testDirectory(t)
	p := upstreamFixtureFile(t, root, "selected-tool")
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": root}}, fixturePolicy()); e == nil {
		t.Fatal("NON_EXECUTABLE_ACCEPTED")
	}
	if e := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "broken-tool")); e != nil {
		t.Fatal(e)
	}
	if _, e := commandBinding(map[string]any{"command": "broken-tool", "env": map[string]any{"PATH": root}}, fixturePolicy()); e == nil {
		t.Fatal("BROKEN_LINK_ACCEPTED")
	}
}
