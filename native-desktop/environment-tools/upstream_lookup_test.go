package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func upstreamFixtureFile(t *testing.T, dir, name string) string {
	t.Helper()
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, name)
	// These lookup-only fixtures are deliberately not executable programs.
	if e := os.WriteFile(p, []byte("HONGAI_LOOKUP_ONLY_FIXTURE_DO_NOT_EXECUTE"), 0700); e != nil {
		t.Fatal(e)
	}
	return p
}

func upstreamFixtureName() string {
	if runtime.GOOS == "windows" {
		return "selected-tool.exe"
	}
	return "selected-tool"
}

func isolatedParentPath(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("PATH", dir)
	if runtime.GOOS == "windows" {
		t.Setenv("PATHEXT", ".EXE;.COM;.BAT;.CMD")
	}
}

func TestSelectedUpstreamUsesExplicitChildPathWhenParentMissing(t *testing.T) {
	root := testDirectory(t)
	parent := filepath.Join(root, "parent-empty")
	if e := os.Mkdir(parent, 0700); e != nil {
		t.Fatal(e)
	}
	child := filepath.Join(root, "HONG AI 工具路径")
	expected := upstreamFixtureFile(t, child, upstreamFixtureName())
	isolatedParentPath(t, parent)
	if _, e := exec.LookPath("selected-tool"); e == nil {
		t.Fatal("FIXTURE_PARENT_LOOKUP_MUST_FAIL")
	}
	node := map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": child}, "args": []any{"literal & value", "中文 with spaces"}}
	b, e := commandBinding(node, fixturePolicy())
	if e != nil {
		t.Fatal(e)
	}
	if b.Program != expected || b.Env["PATH"] != child || !reflect.DeepEqual(b.Args, []string{"literal & value", "中文 with spaces"}) {
		t.Fatal("CHILD_PATH_OR_LITERAL_ARGUMENTS_NOT_PRESERVED")
	}
	if os.Getenv("PATH") != parent {
		t.Fatal("PARENT_ENVIRONMENT_CHANGED")
	}
}

func TestSelectedUpstreamChildPathWinsOverDifferentParentFile(t *testing.T) {
	root := testDirectory(t)
	parent := filepath.Join(root, "parent")
	child := filepath.Join(root, "child")
	upstreamFixtureFile(t, parent, upstreamFixtureName())
	want := upstreamFixtureFile(t, child, upstreamFixtureName())
	isolatedParentPath(t, parent)
	b, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": child}}, fixturePolicy())
	if e != nil || b.Program != want {
		t.Fatalf("SELECTED_CHILD_PATH_NOT_USED: %v", e)
	}
}

func TestSelectedUpstreamExplicitPathNeverFallsBack(t *testing.T) {
	root := testDirectory(t)
	parent := filepath.Join(root, "parent")
	upstreamFixtureFile(t, parent, upstreamFixtureName())
	isolatedParentPath(t, parent)
	for _, child := range []string{filepath.Join(root, "missing"), "", ".", "relative", parent + string(os.PathListSeparator), "" + string(os.PathListSeparator) + parent} {
		if _, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": child}}, fixturePolicy()); e == nil {
			t.Fatal("INVALID_OR_MISSING_EXPLICIT_PATH_FELL_BACK")
		}
	}
}

func TestSelectedUpstreamNoExplicitPathKeepsParentLookup(t *testing.T) {
	root := testDirectory(t)
	want := upstreamFixtureFile(t, root, upstreamFixtureName())
	isolatedParentPath(t, root)
	b, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"SELECTED_ONLY": "value"}}, fixturePolicy())
	if e != nil || b.Program != want || b.Env["SELECTED_ONLY"] != "value" {
		t.Fatalf("EXISTING_PARENT_LOOKUP_CHANGED: %v", e)
	}
}

func TestSelectedUpstreamAbsoluteCommandIgnoresUnrelatedPath(t *testing.T) {
	root := testDirectory(t)
	want := upstreamFixtureFile(t, root, upstreamFixtureName())
	b, e := commandBinding(map[string]any{"command": want, "env": map[string]any{"PATH": "relative"}}, fixturePolicy())
	if e != nil || b.Program != want {
		t.Fatalf("ABSOLUTE_COMMAND_CHANGED: %v", e)
	}
}

func TestSelectedUpstreamValidatesEnvironmentBeforeLookup(t *testing.T) {
	for _, env := range []any{nil, "PATH", map[string]any{"PATH": 1}, map[string]any{"": "value"}, map[string]any{"BAD=KEY": "value"}, map[string]any{"PATH": "\x00"}} {
		_, e := commandBinding(map[string]any{"command": "HONGAI_DEFINITELY_MISSING_TOOL", "env": env}, fixturePolicy())
		if e == nil || e.Error() != "UPSTREAM_ENVIRONMENT_INVALID" {
			t.Fatalf("ENV_MUST_BE_VALIDATED_BEFORE_LOOKUP: %v", e)
		}
	}
}

func TestSelectedUpstreamEnvironmentCaseCollisionPolicy(t *testing.T) {
	for _, names := range [][2]string{{"PATH", "Path"}, {"TOKEN", "token"}, {"PATHEXT", "PathExt"}} {
		node := map[string]any{"env": map[string]any{names[0]: "one", names[1]: "two"}}
		if _, e := selectedUpstreamEnvironment(node, true); e == nil || e.Error() != "UPSTREAM_ENVIRONMENT_CASE_COLLISION" {
			t.Fatal("WINDOWS_ENVIRONMENT_COLLISION_ACCEPTED")
		}
		if _, e := selectedUpstreamEnvironment(node, false); e != nil {
			t.Fatal("CASE_SENSITIVE_ENVIRONMENT_REJECTED")
		}
	}
}

func TestSelectedUpstreamRejectsDirectoryAndDoesNotInterpretShellText(t *testing.T) {
	root := testDirectory(t)
	if e := os.Mkdir(filepath.Join(root, upstreamFixtureName()), 0700); e != nil {
		t.Fatal(e)
	}
	for _, command := range []string{"selected-tool", "selected-tool && echo value", "selected-tool; echo value", "selected-tool\x00"} {
		if _, e := commandBinding(map[string]any{"command": command, "env": map[string]any{"PATH": root}}, fixturePolicy()); e == nil {
			t.Fatal("DIRECTORY_OR_SHELL_TEXT_ACCEPTED")
		}
	}
}

func TestSelectedUpstreamSearchesExplicitPathInOrder(t *testing.T) {
	root := testDirectory(t)
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	want := upstreamFixtureFile(t, first, upstreamFixtureName())
	upstreamFixtureFile(t, second, upstreamFixtureName())
	b, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": strings.Join([]string{first, second}, string(os.PathListSeparator))}}, fixturePolicy())
	if e != nil || b.Program != want {
		t.Fatalf("EXPLICIT_PATH_ORDER_CHANGED: %v", e)
	}
}
