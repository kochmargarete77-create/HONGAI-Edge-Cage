package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type Binding struct {
	Version int               `json:"version"`
	Program string            `json:"program"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env,omitempty"`
	Policy  Policy            `json:"policy"`
}
type Request struct {
	ConfigFile  string   `json:"configFile"`
	DataRoot    string   `json:"dataRoot"`
	PolicyFile  string   `json:"policyFile"`
	ServerNames []string `json:"serverNames"`
}
type Receipt struct {
	Version         int               `json:"version"`
	ConfigFile      string            `json:"configFile"`
	BeforeSHA       string            `json:"beforeSha256"`
	AfterSHA        string            `json:"afterSha256"`
	PolicySHA       string            `json:"policySha256"`
	Stage           string            `json:"stage"`
	WrappedServers  int               `json:"wrappedServers"`
	ConfigCommitted bool              `json:"configCommitted"`
	RuntimeFile     string            `json:"runtimeFile"`
	RuntimeSHA      string            `json:"runtimeSha256"`
	ServerNames     []string          `json:"serverNames,omitempty"`
	BindingSHA256   map[string]string `json:"bindingSha256,omitempty"`
}

func copyRuntime(source, target string) (string, error) {
	source, e := realPath(source, false)
	if e != nil {
		return "", errors.New("CURRENT_RUNTIME_SOURCE_UNAVAILABLE")
	}
	in, e := os.Open(source)
	if e != nil {
		return "", errors.New("CURRENT_RUNTIME_UNREADABLE")
	}
	defer in.Close()
	info, e := in.Stat()
	if e != nil || info.Size() < 1 || info.Size() > 32*1024*1024 {
		return "", errors.New("RUNTIME_SIZE_OUTSIDE_LIMIT")
	}
	out, e := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		return "", errors.New("RUNTIME_COPY_CREATE_FAILED")
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, 32*1024*1024+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	if e != nil || syncErr != nil || closeErr != nil || n != info.Size() {
		return "", errors.New("RUNTIME_COPY_INCOMPLETE")
	}
	end, e := in.Stat()
	if e != nil || end.Size() != info.Size() || !end.ModTime().Equal(info.ModTime()) {
		return "", errors.New("RUNTIME_SOURCE_CHANGED")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func assertCustomerIdentity() error {
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		return errors.New("RUN_AS_CUSTOMER_USER_NOT_ROOT")
	}
	if runtime.GOOS == "windows" {
		u, e := user.Current()
		if e != nil {
			return errors.New("CURRENT_USER_IDENTITY_UNAVAILABLE")
		}
		if u.Uid == "S-1-5-18" || u.Uid == "S-1-5-19" || u.Uid == "S-1-5-20" {
			return errors.New("RUN_AS_CUSTOMER_USER_NOT_SYSTEM_SERVICE")
		}
	}
	return nil
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func randomName() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic("SECURE_RANDOM_FAILED")
	}
	return hex.EncodeToString(b)
}
func realPath(p string, directory bool) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("ABSOLUTE_LOCAL_PATH_REQUIRED")
	}
	abs := filepath.Clean(p)
	resolved, e := filepath.EvalSymlinks(abs)
	if e != nil {
		return "", errors.New("PATH_UNAVAILABLE")
	}
	equal := abs == resolved
	if runtime.GOOS == "windows" {
		equal = strings.EqualFold(abs, resolved)
	}
	if !equal {
		return "", errors.New("LINK_PATH_REQUIRES_REVIEW")
	}
	info, e := os.Lstat(abs)
	if e != nil || info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
		return "", errors.New("PATH_TYPE_MISMATCH")
	}
	return abs, nil
}
func readSmall(p string) ([]byte, error) {
	p, e := realPath(p, false)
	if e != nil {
		return nil, e
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, errors.New("LOCAL_FILE_UNREADABLE")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() > maximumFrame {
		return nil, errors.New("LOCAL_FILE_TOO_LARGE")
	}
	b := make([]byte, info.Size())
	if _, e = ioReadFull(f, b); e != nil {
		return nil, errors.New("LOCAL_FILE_CHANGED")
	}
	return b, nil
}
func parseObject(b []byte) (map[string]any, error) {
	if len(b) >= 3 && string(b[:3]) == "\xef\xbb\xbf" {
		b = b[3:]
	}
	v, e := strictJSON(b)
	if e != nil {
		return nil, errors.New("LOCAL_JSON_INVALID_CONTENT_NOT_LOGGED")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("JSON_OBJECT_REQUIRED")
	}
	return m, nil
}
func decodeFile(p string, v any) error {
	b, e := readSmall(p)
	if e != nil {
		return e
	}
	if _, e = parseObject(b); e != nil {
		return e
	}
	if len(b) >= 3 && string(b[:3]) == "\xef\xbb\xbf" {
		b = b[3:]
	}
	if json.Unmarshal(b, v) != nil {
		return errors.New("LOCAL_TYPED_JSON_INVALID")
	}
	return nil
}
func writeNew(p string, b []byte) error {
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errors.New("OWNED_FILE_CREATE_FAILED")
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return errors.New("OWNED_FILE_WRITE_FAILED")
	}
	return nil
}
func atomicReplace(p string, b []byte) error {
	parent, e := realPath(filepath.Dir(p), true)
	if e != nil {
		return e
	}
	tmp := filepath.Join(parent, ".hongai-"+randomName()+".pending")
	if e = writeNew(tmp, b); e != nil {
		return e
	}
	defer os.Remove(tmp)
	return replaceFile(tmp, p)
}
func ensureRoot(p string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) == filepath.VolumeName(p)+string(os.PathSeparator) {
		return "", errors.New("SPECIFIC_DATA_DIRECTORY_REQUIRED")
	}
	if _, e := os.Lstat(p); os.IsNotExist(e) {
		if _, e = realPath(filepath.Dir(p), true); e != nil {
			return "", e
		}
		if e = os.Mkdir(p, 0700); e != nil {
			return "", errors.New("DATA_DIRECTORY_CREATE_FAILED")
		}
	}
	return realPath(p, true)
}
func commandBinding(node map[string]any, policy Policy) (Binding, error) {
	command, ok := node["command"].(string)
	if !ok || command == "" {
		return Binding{}, errors.New("SELECTED_SERVER_IS_NOT_LOCAL_STDIO")
	}
	program, e := exec.LookPath(command)
	if e != nil {
		return Binding{}, errors.New("UPSTREAM_EXECUTABLE_MISSING")
	}
	program, e = filepath.Abs(program)
	if e != nil {
		return Binding{}, e
	}
	args := []string{}
	if raw, ok := node["args"]; ok {
		list, ok := raw.([]any)
		if !ok {
			return Binding{}, errors.New("UPSTREAM_ARGUMENTS_INVALID")
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return Binding{}, errors.New("UPSTREAM_ARGUMENTS_INVALID")
			}
			args = append(args, s)
		}
	}
	if runtime.GOOS == "windows" && (strings.EqualFold(filepath.Ext(program), ".cmd") || strings.EqualFold(filepath.Ext(program), ".bat")) {
		base := strings.ToLower(filepath.Base(program))
		entry := ""
		if base == "npx.cmd" {
			entry = "npx-cli.js"
		}
		if base == "npm.cmd" {
			entry = "npm-cli.js"
		}
		nodeExe := filepath.Join(filepath.Dir(program), "node.exe")
		script := filepath.Join(filepath.Dir(program), "node_modules", "npm", "bin", entry)
		if entry == "" {
			return Binding{}, errors.New("WINDOWS_COMMAND_SHIM_NOT_SUPPORTED")
		}
		if _, e = realPath(nodeExe, false); e != nil {
			return Binding{}, errors.New("NATIVE_NODE_SHIM_TARGET_MISSING")
		}
		if _, e = realPath(script, false); e != nil {
			return Binding{}, errors.New("NATIVE_NPM_SHIM_TARGET_MISSING")
		}
		program = nodeExe
		args = append([]string{script}, args...)
	}
	if _, e = realPath(program, false); e != nil {
		return Binding{}, e
	}
	env := map[string]string{}
	if raw, ok := node["env"]; ok {
		m, ok := raw.(map[string]any)
		if !ok {
			return Binding{}, errors.New("UPSTREAM_ENVIRONMENT_INVALID")
		}
		for k, v := range m {
			s, ok := v.(string)
			if !ok || k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(s, 0) {
				return Binding{}, errors.New("UPSTREAM_ENVIRONMENT_INVALID")
			}
			env[k] = s
		}
		if runtime.GOOS == "windows" {
			seen := map[string]bool{}
			for key := range env {
				folded := strings.ToUpper(key)
				if seen[folded] {
					return Binding{}, errors.New("UPSTREAM_ENVIRONMENT_CASE_COLLISION")
				}
				seen[folded] = true
			}
		}
	}
	return Binding{Version: 1, Program: program, Args: args, Env: env, Policy: policy}, nil
}

// Selection is an exact JSON key set. Sorting must not trim, case-fold or
// otherwise rename customer keys, and duplicates never imply extra coverage.
func normalizedMCPSelection(names []string) ([]string, error) {
	if len(names) == 0 || len(names) > 64 {
		return nil, errors.New("EXPLICIT_SERVER_SELECTION_REQUIRED")
	}
	result := append([]string(nil), names...)
	sort.Strings(result)
	for i, name := range result {
		if name == "" {
			return nil, errors.New("EXPLICIT_SERVER_SELECTION_REQUIRED")
		}
		if i > 0 && result[i-1] == name {
			return nil, errors.New("DUPLICATE_SERVER_SELECTION")
		}
	}
	return result, nil
}

func sameMCPSelection(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func plainMCPInstallPath(actual, expected string, directory bool) bool {
	if !filepath.IsAbs(actual) || filepath.Clean(actual) != actual || !samePath(actual, expected) {
		return false
	}
	if _, err := realPath(actual, directory); err != nil {
		return false
	}
	info, err := os.Lstat(actual)
	approved, expectedError := os.Lstat(expected)
	if err != nil || expectedError != nil || !os.SameFile(info, approved) || !plainMCPInstallObject(info) || !plainMCPInstallObject(approved) {
		return false
	}
	return true
}

// Both installed and pending-receipt reuse take this read-only path. Old v1
// receipts lack per-server binding digests: their complete active selection and
// each upstream binding require proof from exact wrappers and the intact,
// encrypted original configuration. Count or matching policy alone is no proof.
func verifyInstalledMCP(root, configPath string, current []byte, servers map[string]any, r *Receipt, selected []string, policySHA string) error {
	if r == nil || r.Version != 1 || !samePath(r.ConfigFile, configPath) || r.AfterSHA != digest(current) || r.PolicySHA != policySHA {
		return errors.New("EXISTING_INSTALLATION_OR_POLICY_CHANGED_REVIEW_NO_OVERWRITE")
	}
	id := strings.TrimPrefix(filepath.Base(r.Stage), "revision-")
	if !filepath.IsAbs(r.Stage) || filepath.Clean(r.Stage) != r.Stage || !samePath(filepath.Dir(r.Stage), root) ||
		filepath.Base(r.Stage) != "revision-"+id || len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" ||
		r.WrappedServers < 1 || r.WrappedServers > 64 {
		return errors.New("MCP_INSTALLATION_INTEGRITY_REVIEW_REQUIRED")
	}
	if !plainMCPInstallPath(filepath.Dir(r.Stage), root, true) || !plainMCPInstallPath(r.Stage, r.Stage, true) {
		return errors.New("MCP_INSTALLATION_INTEGRITY_REVIEW_REQUIRED")
	}
	runtimeName := "hongai-tools"
	if runtime.GOOS == "windows" {
		runtimeName += ".exe"
	}
	if !plainMCPInstallPath(r.RuntimeFile, filepath.Join(r.Stage, runtimeName), false) || len(r.RuntimeSHA) != 64 || strings.Trim(r.RuntimeSHA, "0123456789abcdef") != "" {
		return errors.New("MCP_INSTALLED_RUNTIME_REVIEW_REQUIRED")
	}
	actual, e := readRuntimeBytes(r.RuntimeFile)
	if e != nil || digest(actual) != r.RuntimeSHA {
		return errors.New("MCP_INSTALLED_RUNTIME_REVIEW_REQUIRED")
	}
	// The original spelling is part of DPAPI/AEAD context. Its real parent has
	// already been checked as the same approved root; do not re-key it from the
	// casing of a repeated Windows request.
	boundRoot := filepath.Dir(r.Stage)
	legacy := r.BindingSHA256 == nil
	var originalServers map[string]any
	if legacy {
		backupPath := filepath.Join(r.Stage, "original-config.protected")
		if !plainMCPInstallPath(backupPath, backupPath, false) {
			return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
		}
		backup, e := readSmall(backupPath)
		if e != nil {
			return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
		}
		original, e := platformOpen(backup, boundRoot)
		if e != nil || digest(original) != r.BeforeSHA {
			return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
		}
		configuration, e := parseObject(original)
		if e != nil {
			return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
		}
		var ok bool
		originalServers, ok = configuration["mcpServers"].(map[string]any)
		if !ok {
			return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
		}
	} else if len(r.BindingSHA256) != r.WrappedServers {
		return errors.New("MCP_RECORDED_BINDING_DIGESTS_REVIEW_REQUIRED")
	}
	var found []string
	provedBindingHashes := make(map[string]string)
	for name, raw := range servers {
		node, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		command, ok := node["command"].(string)
		if !ok || !samePath(command, r.RuntimeFile) {
			continue
		}
		args, ok := node["args"].([]any)
		bindingFile := filepath.Join(r.Stage, digest([]byte(name))+".binding")
		if !ok || len(args) != 5 || args[0] != "bridge" || args[1] != "--binding" || args[3] != "--data-root" {
			return errors.New("MCP_INSTALLED_WRAPPER_REVIEW_REQUIRED")
		}
		bindingArg, bindingOK := args[2].(string)
		rootArg, rootOK := args[4].(string)
		if !bindingOK || !rootOK || !plainMCPInstallPath(command, r.RuntimeFile, false) ||
			!plainMCPInstallPath(bindingArg, bindingFile, false) || rootArg != boundRoot || !plainMCPInstallPath(rootArg, boundRoot, true) {
			return errors.New("MCP_INSTALLED_WRAPPER_REVIEW_REQUIRED")
		}
		if _, exists := node["env"]; exists {
			return errors.New("MCP_INSTALLED_WRAPPER_REVIEW_REQUIRED")
		}
		// Hash and decrypt the same bounded snapshot, not a second path open.
		sealed, e := readSmall(bindingArg)
		if e != nil {
			return errors.New("MCP_INSTALLED_BINDING_REVIEW_REQUIRED")
		}
		sealedSHA := digest(sealed)
		if !legacy {
			expected, ok := r.BindingSHA256[name]
			if !ok || len(expected) != 64 || strings.Trim(expected, "0123456789abcdef") != "" || expected != sealedSHA {
				return errors.New("MCP_INSTALLED_BINDING_DIGEST_REVIEW_REQUIRED")
			}
		}
		plain, e := platformOpen(sealed, boundRoot)
		var binding Binding
		if e != nil || json.Unmarshal(plain, &binding) != nil || binding.Version != 1 || !filepath.IsAbs(binding.Program) {
			return errors.New("MCP_INSTALLED_BINDING_REVIEW_REQUIRED")
		}
		if _, e = newFilter(binding.Policy); e != nil {
			return errors.New("MCP_INSTALLED_BINDING_POLICY_REVIEW_REQUIRED")
		}
		bindingPolicy, e := json.Marshal(binding.Policy)
		if e != nil || digest(bindingPolicy) != policySHA {
			return errors.New("MCP_INSTALLED_BINDING_POLICY_REVIEW_REQUIRED")
		}
		if legacy {
			originalNode, ok := originalServers[name].(map[string]any)
			if !ok {
				return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
			}
			// Legacy proof necessarily requires the recorded original upstream
			// to remain resolvable. Do not guess a replacement from its basename.
			expected, e := commandBinding(originalNode, binding.Policy)
			if e != nil {
				return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
			}
			expectedJSON, e := json.Marshal(expected)
			actualJSON, actualError := json.Marshal(binding)
			if e != nil || actualError != nil || digest(expectedJSON) != digest(actualJSON) {
				return errors.New("MCP_LEGACY_BINDING_PROOF_REVIEW_REQUIRED")
			}
		}
		provedBindingHashes[name] = sealedSHA
		found = append(found, name)
	}
	sort.Strings(found)
	if len(found) != r.WrappedServers || !sameMCPSelection(found, selected) {
		return errors.New("EXISTING_SERVER_SELECTION_CHANGED_REVIEW_NO_OVERWRITE")
	}
	if r.ServerNames != nil {
		recorded, e := normalizedMCPSelection(r.ServerNames)
		if e != nil || !sameMCPSelection(recorded, found) {
			return errors.New("MCP_RECORDED_SELECTION_REVIEW_REQUIRED")
		}
	}
	// Do not call an earlier snapshot current after decrypting/checking payloads.
	// This does not claim to lock out unrelated editors of the official config.
	last, e := readSmall(configPath)
	if e != nil || digest(last) != r.AfterSHA {
		return errors.New("CONFIG_CHANGED_DURING_INSTALL_VERIFICATION_NOT_REPLACED")
	}
	// This is only an in-memory result. Normal legacy ALREADY_INSTALLED remains
	// read-only; successful pending recovery persists the newly proved metadata.
	r.ServerNames = append([]string(nil), selected...)
	r.BindingSHA256 = provedBindingHashes
	return nil
}

func install(request Request, self string) (map[string]any, error) {
	if e := assertCustomerIdentity(); e != nil {
		return nil, e
	}
	selectedNames, e := normalizedMCPSelection(request.ServerNames)
	if e != nil {
		return nil, e
	}
	configPath, e := realPath(request.ConfigFile, false)
	if e != nil {
		return nil, e
	}
	root, e := ensureRoot(request.DataRoot)
	if e != nil {
		return nil, e
	}
	if configPath == filepath.Join(root, "installation.json") {
		return nil, errors.New("CONFIG_OVERLAPS_INTERNAL_STATE")
	}
	lock := filepath.Join(root, "installation.lock")
	if e = writeNew(lock, []byte("HONGAI_INSTALL_OWNER\n")); e != nil {
		return nil, errors.New("INSTALLATION_BUSY_OR_INCOMPLETE_REVIEW_LOCK")
	}
	defer os.Remove(lock)
	before, e := readSmall(configPath)
	if e != nil {
		return nil, e
	}
	config, e := parseObject(before)
	if e != nil {
		return nil, e
	}
	servers, ok := config["mcpServers"].(map[string]any)
	if !ok {
		return nil, errors.New("EXISTING_MCP_SERVERS_REQUIRED_NO_INVENTED_TOOLS")
	}
	for _, name := range selectedNames {
		if _, ok := servers[name].(map[string]any); !ok {
			return nil, errors.New("SELECTED_SERVER_NOT_FOUND")
		}
	}
	var policy Policy
	if e = decodeFile(request.PolicyFile, &policy); e != nil {
		return nil, e
	}
	if _, e = newFilter(policy); e != nil {
		return nil, e
	}
	policyJSON, _ := json.Marshal(policy)
	receiptPath := filepath.Join(root, "installation.json")
	pending := filepath.Join(root, "installation.pending.json")
	if _, e = os.Lstat(receiptPath); e == nil {
		var r Receipt
		if e = decodeFile(receiptPath, &r); e != nil {
			return nil, e
		}
		if !r.ConfigCommitted {
			return nil, errors.New("MCP_INSTALLATION_INTEGRITY_REVIEW_REQUIRED")
		}
		if e = verifyInstalledMCP(root, configPath, before, servers, &r, selectedNames, digest(policyJSON)); e != nil {
			return nil, e
		}
		return map[string]any{"phase": "ALREADY_INSTALLED", "wrappedServers": r.WrappedServers, "loginStateChanged": false, "hostNetworkChanged": false}, nil
	} else if !os.IsNotExist(e) {
		return nil, errors.New("MCP_INSTALLATION_RECEIPT_UNREADABLE")
	}
	if _, e = os.Lstat(pending); e == nil {
		var r Receipt
		if e = decodeFile(pending, &r); e != nil {
			return nil, e
		}
		if e = verifyInstalledMCP(root, configPath, before, servers, &r, selectedNames, digest(policyJSON)); e != nil {
			return nil, e
		}
		r.ConfigCommitted = true
		r.ServerNames = selectedNames
		b, _ := json.MarshalIndent(r, "", "  ")
		if e = atomicReplace(receiptPath, b); e != nil {
			return nil, e
		}
		os.Remove(pending)
		return map[string]any{"phase": "INSTALLED_RECEIPT_RECOVERED", "wrappedServers": r.WrappedServers, "loginStateChanged": false, "hostNetworkChanged": false}, nil
	} else if !os.IsNotExist(e) {
		return nil, errors.New("MCP_PENDING_RECEIPT_UNREADABLE")
	}
	bindings := map[string]Binding{}
	for _, name := range selectedNames {
		node := servers[name].(map[string]any)
		b, e := commandBinding(node, policy)
		if e != nil {
			return nil, e
		}
		if samePath(b.Program, self) {
			return nil, errors.New("RECURSIVE_WRAPPER_REJECTED")
		}
		bindings[name] = b
	}
	stage := filepath.Join(root, "revision-"+randomName())
	if e = os.Mkdir(stage, 0700); e != nil {
		return nil, e
	}
	runtimeName := "hongai-tools"
	if runtime.GOOS == "windows" {
		runtimeName += ".exe"
	}
	installedRuntime := filepath.Join(stage, runtimeName)
	runtimeSHA, e := copyRuntime(self, installedRuntime)
	if e != nil {
		return nil, e
	}
	backup, e := platformSeal(before, root)
	if e != nil {
		return nil, e
	}
	if e = writeNew(filepath.Join(stage, "original-config.protected"), backup); e != nil {
		return nil, e
	}
	bindingHashes := make(map[string]string, len(bindings))
	for name, binding := range bindings {
		plain, _ := json.Marshal(binding)
		sealed, e := platformSeal(plain, root)
		if e != nil {
			return nil, e
		}
		bindingFile := filepath.Join(stage, digest([]byte(name))+".binding")
		if e = writeNew(bindingFile, sealed); e != nil {
			return nil, e
		}
		bindingHashes[name] = digest(sealed)
		node := servers[name].(map[string]any)
		node["command"] = installedRuntime
		node["args"] = []string{"bridge", "--binding", bindingFile, "--data-root", root}
		delete(node, "env")
	}
	after, e := json.MarshalIndent(config, "", "  ")
	if e != nil {
		return nil, e
	}
	r := Receipt{Version: 1, ConfigFile: configPath, BeforeSHA: digest(before), AfterSHA: digest(after), PolicySHA: digest(policyJSON), Stage: stage, WrappedServers: len(bindings), ConfigCommitted: false, RuntimeFile: installedRuntime, RuntimeSHA: runtimeSHA, ServerNames: selectedNames, BindingSHA256: bindingHashes}
	journal, _ := json.MarshalIndent(r, "", "  ")
	if e = writeNew(pending, journal); e != nil {
		return nil, e
	}
	check, e := readSmall(configPath)
	if e != nil || digest(check) != r.BeforeSHA {
		return nil, errors.New("CONFIG_CHANGED_DURING_PREPARATION_NOT_REPLACED")
	}
	if e = atomicReplace(configPath, after); e != nil {
		return nil, e
	}
	r.ConfigCommitted = true
	journal, _ = json.MarshalIndent(r, "", "  ")
	if e = atomicReplace(receiptPath, journal); e != nil {
		return nil, errors.New("CONFIG_COMMITTED_RECEIPT_PENDING_RETRY_SAME_REQUEST")
	}
	os.Remove(pending)
	return map[string]any{"phase": "INSTALLED", "wrappedServers": len(bindings), "backupEncrypted": true, "loginStateChanged": false, "hostNetworkChanged": false, "fullEnvironmentSimulation": false}, nil
}
func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
func restore(root string) (map[string]any, error) {
	if e := assertCustomerIdentity(); e != nil {
		return nil, e
	}
	root, e := realPath(root, true)
	if e != nil {
		return nil, e
	}
	lock := filepath.Join(root, "installation.lock")
	if e = writeNew(lock, []byte("HONGAI_RESTORE_OWNER\n")); e != nil {
		return nil, errors.New("INSTALLATION_BUSY_OR_INCOMPLETE_REVIEW_LOCK")
	}
	defer os.Remove(lock)
	var r Receipt
	if e = decodeFile(filepath.Join(root, "installation.json"), &r); e != nil {
		return nil, e
	}
	if r.Version != 1 || !strings.HasPrefix(r.Stage, root+string(os.PathSeparator)) || !strings.HasPrefix(filepath.Base(r.Stage), "revision-") {
		return nil, errors.New("OWNED_RECEIPT_INVALID")
	}
	current, e := readSmall(r.ConfigFile)
	if e != nil || digest(current) != r.AfterSHA {
		return nil, errors.New("CONFIG_CHANGED_SINCE_INSTALL_DO_NOT_OVERWRITE")
	}
	sealed, e := readSmall(filepath.Join(r.Stage, "original-config.protected"))
	if e != nil {
		return nil, e
	}
	before, e := platformOpen(sealed, root)
	if e != nil {
		return nil, e
	}
	if digest(before) != r.BeforeSHA {
		return nil, errors.New("BACKUP_INTEGRITY_FAILED")
	}
	if e = atomicReplace(r.ConfigFile, before); e != nil {
		return nil, e
	}
	if e = replaceFile(filepath.Join(root, "installation.json"), filepath.Join(root, "restored-"+randomName()+".json")); e != nil {
		return nil, errors.New("CONFIG_RESTORED_RECEIPT_ARCHIVE_FAILED")
	}
	return map[string]any{"phase": "RESTORED", "originalConfigBytesRestored": true, "recoveryDataDeleted": false, "loginStateChanged": false, "hostNetworkChanged": false}, nil
}
