package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestSelectedUpstreamWindowsCaseInsensitivePathAndExtensions(t *testing.T) {
	root := testDirectory(t)
	want := upstreamFixtureFile(t, root, "selected-tool.exe")
	b, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"Path": root, "PathExt": ".EXE"}}, fixturePolicy())
	if e != nil || b.Program != want || b.Env["Path"] != root {
		t.Fatalf("WINDOWS_SELECTED_PATH_NOT_USED: %v", e)
	}
	_, e = commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": root, "Path": root}}, fixturePolicy())
	if e == nil || e.Error() != "UPSTREAM_ENVIRONMENT_CASE_COLLISION" {
		t.Fatal("WINDOWS_SELECTED_PATH_COLLISION_ACCEPTED")
	}
}

func TestSelectedUpstreamWindowsRetainsNpmShimWhitelist(t *testing.T) {
	for _, name := range []string{"npm", "npx"} {
		root := filepath.Join(testDirectory(t), "Node tools 中文")
		upstreamFixtureFile(t, root, name+".cmd")
		nodeExe := upstreamFixtureFile(t, root, "node.exe")
		script := upstreamFixtureFile(t, filepath.Join(root, "node_modules", "npm", "bin"), name+"-cli.js")
		b, e := commandBinding(map[string]any{"command": name, "env": map[string]any{"PATH": root, "PATHEXT": ".CMD"}, "args": []any{"--version", "literal & data"}}, fixturePolicy())
		if e != nil || b.Program != nodeExe || !reflect.DeepEqual(b.Args, []string{script, "--version", "literal & data"}) {
			t.Fatalf("NARROW_NPM_SHIM_CONVERSION_CHANGED: %v", e)
		}
	}
}

func TestSelectedUpstreamWindowsRejectsArbitraryShellShims(t *testing.T) {
	root := testDirectory(t)
	for _, ext := range []string{".cmd", ".bat"} {
		upstreamFixtureFile(t, root, "arbitrary"+ext)
		_, e := commandBinding(map[string]any{"command": "arbitrary" + ext, "env": map[string]any{"PATH": root}}, fixturePolicy())
		if e == nil || e.Error() != "WINDOWS_COMMAND_SHIM_NOT_SUPPORTED" {
			t.Fatal("ARBITRARY_SHELL_SHIM_ACCEPTED")
		}
	}
}

func TestSelectedUpstreamWindowsRejectsMalformedOrAmbiguousExtensions(t *testing.T) {
	root := testDirectory(t)
	upstreamFixtureFile(t, root, "selected-tool")
	for _, value := range []string{`\evil.exe`, `..\evil`, ".EXE:.CMD"} {
		if _, e := upstreamPathExtensions(map[string]string{"PATHEXT": value}); e == nil {
			t.Fatal("SEARCH_EXTENSION_PATH_ACCEPTED")
		}
	}
	_, e := commandBinding(map[string]any{"command": "selected-tool", "env": map[string]any{"PATH": root, "PATHEXT": ""}}, fixturePolicy())
	if e == nil || e.Error() != "UPSTREAM_EXECUTABLE_EXTENSION_REQUIRED" {
		t.Fatal("EXTENSIONLESS_FILE_COULD_BE_RELOOKED_UP_BY_PARENT_PATHEXT")
	}
}

func TestSelectedUpstreamWindowsMissingNpmTargetsStillRejected(t *testing.T) {
	root := testDirectory(t)
	upstreamFixtureFile(t, root, "npx.cmd")
	node := map[string]any{"command": "npx", "env": map[string]any{"PATH": root, "PATHEXT": ".CMD"}}
	if _, e := commandBinding(node, fixturePolicy()); e == nil || e.Error() != "NATIVE_NODE_SHIM_TARGET_MISSING" {
		t.Fatal("MISSING_NODE_SHIM_TARGET_ACCEPTED")
	}
	upstreamFixtureFile(t, root, "node.exe")
	if _, e := commandBinding(node, fixturePolicy()); e == nil || e.Error() != "NATIVE_NPM_SHIM_TARGET_MISSING" {
		t.Fatal("MISSING_NPM_SCRIPT_ACCEPTED")
	}
}

func TestSelectedUpstreamWindowsExplicitExtensionIsLiteral(t *testing.T) {
	root := testDirectory(t)
	upstreamFixtureFile(t, root, "selected-tool.exe.exe")
	upstreamFixtureFile(t, root, "selected-tool.exe.cmd")
	node := map[string]any{"command": "selected-tool.exe", "env": map[string]any{"PATH": root, "PATHEXT": ".EXE;.CMD"}}
	if _, e := commandBinding(node, fixturePolicy()); e == nil || e.Error() != "UPSTREAM_EXECUTABLE_MISSING" {
		t.Fatal("EXPLICIT_EXTENSION_REINTERPRETED_AS_ANOTHER_FILE")
	}
	want := upstreamFixtureFile(t, root, "selected-tool.exe")
	b, e := commandBinding(node, fixturePolicy())
	if e != nil || b.Program != want {
		t.Fatalf("EXPLICIT_EXTENSION_LITERAL_FILE_NOT_SELECTED: %v", e)
	}
}
