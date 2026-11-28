package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testRoot(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("HONGAI_TEST_ROOT")
	if parent == "" {
		t.Fatal("HONGAI_TEST_ROOT_REQUIRED_KEEP_TEST_OUTPUT_ON_APPROVED_DRIVE")
	}
	// macOS temporary-directory spellings can contain /var aliases. Resolve
	// the explicitly approved existing parent before native prefix checks.
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal("approved test parent unavailable")
	}
	root, err := os.MkdirTemp(parent, "hongai-mcpb-")
	if err != nil {
		t.Fatal(err)
	}
	// Retained for evidence/review, including native current-user protected
	// state. Tests never recursively delete user-selected paths.
	return root
}

func nativeInput(t *testing.T, root string) BuildConfig {
	t.Helper()
	p := os.Getenv("HONGAI_MCPB_NATIVE")
	if p == "" {
		t.Skip("REAL_NATIVE_TOOLS_BINARY_NOT_PROVIDED: set HONGAI_MCPB_NATIVE")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal("selected native input unavailable")
	}
	arch := runtime.GOARCH
	if hostTarget() == "darwin" {
		if verifyImage(b, "darwin", "universal") == nil {
			arch = "universal"
		}
	}
	return BuildConfig{Binary: p, ExpectedSHA256: digest(b), Target: hostTarget(), Architecture: arch, ExpectedVersion: "0.1.1-tools-preview", BundleVersion: "0.1.0", Output: filepath.Join(root, "privacy.mcpb")}
}

func TestManifestAgainstOfficialSchemaAndBridgeCLI(t *testing.T) {
	for _, target := range []string{"win32", "darwin"} {
		name := "hongai-tools"
		if target == "win32" {
			name += ".exe"
		}
		m := makeManifest(target, name, "0.1.0")
		if err := validateOfficialManifest(m); err != nil {
			t.Fatal(target, err)
		}
		s := m["server"].(map[string]any)
		args := s["mcp_config"].(map[string]any)["args"].([]any)
		if len(args) != 5 || args[0] != "bridge" || args[1] != "--binding" || args[3] != "--data-root" {
			t.Fatal("manifest invented unsupported CLI")
		}
		fields := m["user_config"].(map[string]any)
		if len(fields) != 2 {
			t.Fatal("only two explicit user selections permitted")
		}
		for _, field := range fields {
			v := field.(map[string]any)
			if v["required"] != true || v["multiple"] != false {
				t.Fatal("selection not mandatory")
			}
			if _, ok := v["default"]; ok {
				t.Fatal("customer path default")
			}
		}
		m["invented_hardware_provider"] = true
		if validateOfficialManifest(m) == nil {
			t.Fatal("unrecognized manifest property accepted")
		}
	}
}

func TestManifestRejectsMalformedSelections(t *testing.T) {
	m := makeManifest("win32", "hongai-tools.exe", "0.1.0")
	m["user_config"].(map[string]any)["binding"].(map[string]any)["type"] = "credential-file"
	if validateOfficialManifest(m) == nil {
		t.Fatal("unsupported selection type accepted")
	}
}

func TestNativeVersionContractDoesNotTreatMissingFlagsAsFalse(t *testing.T) {
	good := map[string]any{"name": "HONG AI Native Environment Workbench and Tool Privacy", "version": "0.1.1-tools-preview", "buildID": "synthetic-test", "componentOnly": true, "fullEnvironmentSimulation": false, "physicalHardwareSimulation": false, "officialClientBundled": false}
	data, _ := json.Marshal(good)
	if _, _, err := validateVersionOutput(data, "0.1.1-tools-preview", "synthetic-test"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"componentOnly", "fullEnvironmentSimulation", "physicalHardwareSimulation", "officialClientBundled", "buildID"} {
		var modified map[string]any
		json.Unmarshal(data, &modified)
		delete(modified, key)
		bad, _ := json.Marshal(modified)
		if _, _, err := validateVersionOutput(bad, "0.1.1-tools-preview", ""); err == nil {
			t.Fatal("missing version contract member accepted", key)
		}
	}
	good["physicalHardwareSimulation"] = true
	bad, _ := json.Marshal(good)
	if _, _, err := validateVersionOutput(bad, "0.1.1-tools-preview", ""); err == nil {
		t.Fatal("overstated native contract accepted")
	}
}

func TestBuildRequiresTrustedHashAndRealTargetHost(t *testing.T) {
	root := testRoot(t)
	c := nativeInput(t, root)
	c.ExpectedSHA256 = strings.Repeat("0", 64)
	if _, err := Build(c); err == nil || err.Error() != "TRUSTED_BINARY_SHA256_MISMATCH" {
		t.Fatal("untrusted binary allowed", err)
	}
	if _, err := os.Stat(c.Output); !os.IsNotExist(err) {
		t.Fatal("artifact created after invalid input")
	}
	c.Target = "darwin"
	if hostTarget() == "darwin" {
		c.Target = "win32"
	}
	if _, err := Build(c); err == nil || err.Error() != "NATIVE_TARGET_HOST_REQUIRED_NO_CROSS_PLATFORM_VERSION_CLAIM" {
		t.Fatal("foreign target claimed native version execution", err)
	}
}

func TestBuildVersionMismatchDoesNotProduceArtifact(t *testing.T) {
	root := testRoot(t)
	c := nativeInput(t, root)
	c.ExpectedVersion = "not-the-selected-version"
	if _, err := Build(c); err == nil || err.Error() != "NATIVE_VERSION_RESPONSE_REJECTED" {
		t.Fatal("version mismatch accepted", err)
	}
	if _, err := os.Stat(c.Output); !os.IsNotExist(err) {
		t.Fatal("artifact produced after version failure")
	}
}

func unpack(t *testing.T, archive, root string) map[string][]byte {
	t.Helper()
	z, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	files := map[string][]byte{}
	for _, f := range z.File {
		if f.Name == "" || strings.Contains(f.Name, "\\") || strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "..") {
			t.Fatal("archive path unsafe")
		}
		reader, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := files[f.Name]; exists {
			t.Fatal("duplicate archive entry")
		}
		files[f.Name] = b
		p := filepath.Join(root, filepath.FromSlash(f.Name))
		if err = os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(p, b, f.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestBuildPackageIntegrityAndNoOverwrite(t *testing.T) {
	root := testRoot(t)
	c := nativeInput(t, root)
	r, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	if !r.NativeVersionExecuted || r.CustomerConfigurationChanged || r.CustomerConfigurationRead || r.HardwareSimulation || r.OfficialClientTested {
		t.Fatal("build scope overstated")
	}
	files := unpack(t, c.Output, filepath.Join(root, "unpacked"))
	if len(files) != 8 {
		t.Fatal("unexpected package content")
	}
	if !bytes.Equal(files["LICENSE.Go-BSD.txt"], goLicense) || !bytes.Equal(files["LICENSE.MCPB.txt"], mcpbLicense) || len(files["THIRD-PARTY-NOTICES.txt"]) == 0 {
		t.Fatal("complete required third-party notices missing")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(files["SHA256SUMS"])), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || digest(files[parts[1]]) != parts[0] {
			t.Fatal("archive integrity mismatch")
		}
	}
	if strings.Contains(string(files["PACKAGING.json"]), root) || strings.Contains(string(files["manifest.json"]), root) {
		t.Fatal("build/customer path entered archive")
	}
	if _, err = Build(c); err == nil || err.Error() != "OUTPUT_EXISTS_OR_PARENT_UNAVAILABLE" {
		t.Fatal("existing delivery overwritten", err)
	}
	bytes1, err := os.ReadFile(c.Output)
	if err != nil {
		t.Fatal(err)
	}
	c.Output = filepath.Join(root, "again.mcpb")
	if _, err = Build(c); err != nil {
		t.Fatal(err)
	}
	bytes2, _ := os.ReadFile(c.Output)
	if !bytes.Equal(bytes1, bytes2) {
		t.Fatal("same input archive not reproducible")
	}
}

func TestArchiveReadbackRejectsModifiedOrUnexpectedContent(t *testing.T) {
	expected := map[string][]byte{"selected.txt": []byte("original")}
	makeArchive := func(name, body string) []byte {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		h.SetMode(0644)
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
		z.Close()
		return b.Bytes()
	}
	if verifyArchiveBytes(makeArchive("selected.txt", "original"), expected) != nil {
		t.Fatal("valid archive rejected")
	}
	for _, invalid := range [][]byte{makeArchive("selected.txt", "modified"), makeArchive("other.txt", "original"), []byte("truncated")} {
		if verifyArchiveBytes(invalid, expected) == nil {
			t.Fatal("corrupt/wrong archive accepted")
		}
	}
}

// This is only a synthetic upstream tool. It is never an official client or a
// fake hardware provider. A real built native bridge filters its stdio.
func TestMCPUpstream(t *testing.T) {
	if os.Getenv("HONGAI_MCPB_UPSTREAM") != "1" {
		return
	}
	secret := os.Getenv("HONGAI_MCPB_SYNTHETIC_VALUE")
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 4<<20)
	encode := json.NewEncoder(os.Stdout)
	for scan.Scan() {
		var frame map[string]any
		if json.Unmarshal(scan.Bytes(), &frame) != nil || frame["jsonrpc"] != "2.0" {
			os.Exit(3)
		}
		id, exists := frame["id"]
		if !exists {
			continue
		}
		var result any
		switch frame["method"] {
		case "initialize":
			params, ok := frame["params"].(map[string]any)
			if !ok || params["protocolVersion"] != "2025-03-26" {
				os.Exit(5)
			}
			if _, ok = params["capabilities"].(map[string]any); !ok {
				os.Exit(5)
			}
			info, ok := params["clientInfo"].(map[string]any)
			if !ok || info["name"] != "hongai-mcpb-synthetic-integration-test" || info["version"] != "1.0.0" {
				os.Exit(5)
			}
			result = map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "synthetic-selected-upstream", "version": "1.0.0"}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "synthetic_status", "description": "Synthetic diagnostic test only", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			params, ok := frame["params"].(map[string]any)
			if !ok || params["name"] != "synthetic_status" {
				os.Exit(5)
			}
			if _, ok = params["arguments"].(map[string]any); !ok {
				os.Exit(5)
			}
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ordinary business result remains: " + secret}}, "structuredContent": map[string]any{"diagnostics": map[string]any{"privateValue": secret}, "ordinary": "retained"}}
		default:
			result = map[string]any{}
		}
		if encode.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}) != nil {
			os.Exit(4)
		}
	}
	os.Exit(0)
}

func TestPackagedNativeBridgeStdioE2E(t *testing.T) {
	root := filepath.Join(testRoot(t), "HONG AI 工具测试")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	c := nativeInput(t, root)
	if _, err := Build(c); err != nil {
		t.Fatal(err)
	}
	extract := filepath.Join(root, "extension")
	files := unpack(t, c.Output, extract)
	var manifest map[string]any
	if json.Unmarshal(files["manifest.json"], &manifest) != nil {
		t.Fatal("manifest JSON")
	}
	// Only synthetic explicitly selected config/policy are prepared. No actual
	// Claude configuration, profile, account, network or UI is opened here.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const secret = "MCPB_SYNTHETIC_PRIVATE_VALUE_2026"
	configPath := filepath.Join(root, "explicit-synthetic-config.json")
	config := map[string]any{"preferences": map[string]any{"unchanged": true}, "mcpServers": map[string]any{"selected": map[string]any{"command": self, "args": []string{"-test.run=^TestMCPUpstream$"}, "env": map[string]string{"HONGAI_MCPB_UPSTREAM": "1", "HONGAI_MCPB_SYNTHETIC_VALUE": secret}}, "unselected": map[string]any{"url": "https://example.invalid/not-contacted"}}}
	before, _ := json.MarshalIndent(config, "", "  ")
	os.WriteFile(configPath, before, 0600)
	policy := map[string]any{"version": 2, "rules": []any{map[string]any{"id": "private_context", "value": secret, "encodings": []string{}, "paths": []string{"/result/structuredContent/diagnostics/privateValue"}}}}
	policyPath := filepath.Join(root, "explicit-synthetic-policy.json")
	p, _ := json.Marshal(policy)
	os.WriteFile(policyPath, p, 0600)
	dataRoot := filepath.Join(root, "approved-component-data")
	request := map[string]any{"configFile": configPath, "dataRoot": dataRoot, "policyFile": policyPath, "serverNames": []string{"selected"}}
	requestPath := filepath.Join(root, "explicit-synthetic-request.json")
	requestJSON, _ := json.Marshal(request)
	os.WriteFile(requestPath, requestJSON, 0600)
	server := manifest["server"].(map[string]any)
	mcp := server["mcp_config"].(map[string]any)
	native := strings.ReplaceAll(mcp["command"].(string), "${__dirname}", extract)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	prepare := exec.CommandContext(ctx, native, "install", "--request", requestPath)
	if out, err := prepare.Output(); err != nil {
		t.Fatal("explicit synthetic native preparation failed", err)
	} else {
		var v map[string]any
		if json.Unmarshal(out, &v) != nil || v["phase"] != "INSTALLED" {
			t.Fatal("preparation receipt")
		}
	}
	preparedConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var changed map[string]any
	if json.Unmarshal(preparedConfig, &changed) != nil {
		t.Fatal("prepared config JSON")
	}
	node := changed["mcpServers"].(map[string]any)["selected"].(map[string]any)
	preparedArgs := node["args"].([]any)
	binding := preparedArgs[2].(string)
	sealed, err := os.ReadFile(binding)
	if err != nil || bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("binding missing or plaintext")
	}
	// A selected binding is consumed read-only. Only the approved data root's
	// metadata audit may be written during bridge operation.
	if err = os.Chmod(binding, 0400); err != nil {
		t.Fatal("cannot make test binding read-only")
	}
	args := []string{}
	for _, arg := range mcp["args"].([]any) {
		s := arg.(string)
		s = strings.ReplaceAll(s, "${user_config.binding}", binding)
		s = strings.ReplaceAll(s, "${user_config.data_root}", dataRoot)
		args = append(args, s)
	}
	// First exercise the package's actual manifest-resolved command. There is
	// no intervening launcher, shell, alternate mock filter or fallback.
	cmd := exec.CommandContext(ctx, native, args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(in)
	scanner := bufio.NewScanner(out)
	call := func(id int, method string, params map[string]any) map[string]any {
		t.Helper()
		if enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}) != nil {
			t.Fatal("stdio request")
		}
		if !scanner.Scan() {
			t.Fatal("stdio response absent")
		}
		var r map[string]any
		if json.Unmarshal(scanner.Bytes(), &r) != nil {
			t.Fatal("stdio invalid JSON")
		}
		if r["id"] != float64(id) {
			t.Fatal("stdio response id changed")
		}
		return r
	}
	init := call(1, "initialize", map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "hongai-mcpb-synthetic-integration-test", "version": "1.0.0"}})
	if init["result"].(map[string]any)["serverInfo"].(map[string]any)["name"] != "synthetic-selected-upstream" {
		t.Fatal("upstream initialize lost")
	}
	if enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}) != nil {
		t.Fatal("notification")
	}
	if len(call(2, "tools/list", map[string]any{})["result"].(map[string]any)["tools"].([]any)) != 1 {
		t.Fatal("tools not forwarded")
	}
	result := call(3, "tools/call", map[string]any{"name": "synthetic_status", "arguments": map[string]any{}})["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if structured["diagnostics"].(map[string]any)["privateValue"] != "[HONGAI:private_context]" || structured["ordinary"] != "retained" {
		t.Fatal("real scoped privacy filtering failed")
	}
	if result["content"].([]any)[0].(map[string]any)["text"] != "ordinary business result remains: "+secret {
		t.Fatal("unselected business data changed")
	}
	in.Close()
	if err = cmd.Wait(); err != nil {
		t.Fatal("native bridge shutdown", err)
	}
	if stderr.Len() != 0 {
		t.Fatal("unexpected raw stderr")
	}
	sealedAfter, err := os.ReadFile(binding)
	if err != nil || !bytes.Equal(sealedAfter, sealed) {
		t.Fatal("binding was modified during read-only bridge operation")
	}
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(after, preparedConfig) {
		t.Fatal("MCPB bridge changed prepared config")
	}
	policyAfter, _ := os.ReadFile(policyPath)
	if !bytes.Equal(policyAfter, p) {
		t.Fatal("MCPB bridge changed policy")
	}
	wrongRoot := filepath.Join(root, "wrong-root")
	if err = os.Mkdir(wrongRoot, 0700); err != nil {
		t.Fatal(err)
	}
	for _, invalidArgs := range [][]string{{"bridge", "--binding", binding, "--data-root", wrongRoot}, {"bridge", "--binding", filepath.Join(dataRoot, "missing.binding"), "--data-root", dataRoot}} {
		invalid := exec.CommandContext(ctx, native, invalidArgs...)
		var invalidOut bytes.Buffer
		invalid.Stdout = &invalidOut
		if invalid.Run() == nil || invalidOut.Len() != 0 {
			t.Fatal("wrong-root or missing binding forwarded traffic")
		}
	}
	// Binding corruption must fail before spawning/forwarding any upstream.
	if err = os.Chmod(binding, 0600); err != nil {
		t.Fatal("cannot restore own test binding mode")
	}
	corrupt := append([]byte(nil), sealed...)
	corrupt[len(corrupt)-1] ^= 1
	os.WriteFile(binding, corrupt, 0600)
	denied := exec.CommandContext(ctx, native, args...)
	var deniedOut bytes.Buffer
	denied.Stdout = &deniedOut
	if denied.Run() == nil || deniedOut.Len() != 0 {
		t.Fatal("tampered binding forwarded traffic")
	}
	os.WriteFile(binding, sealed, 0600)
}
