package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func mcpIntegrityFixture(t *testing.T, selected ...string) (Request, string, Receipt) {
	t.Helper()
	root := testDirectory(t)
	upstream, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	request, _ := makeRequest(t, root, upstream)
	if len(selected) != 0 {
		request.ServerNames = selected
	}
	configBytes, err := readSmall(request.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	config, err := parseObject(configBytes)
	if err != nil {
		t.Fatal(err)
	}
	otherProgram := filepath.Join(root, "other-upstream-fixture")
	if runtime.GOOS == "windows" {
		otherProgram += ".exe"
	}
	if err := os.WriteFile(otherProgram, []byte("OWN_UPSTREAM_PLACEHOLDER_NEVER_EXECUTED"), 0700); err != nil {
		t.Fatal(err)
	}
	config["mcpServers"].(map[string]any)["other"] = map[string]any{"command": otherProgram, "args": []string{"--other-own-tool"}, "env": map[string]string{"OWN_SECOND_TOOL": "SECOND_FIXTURE_ONLY"}}
	encoded, _ := json.MarshalIndent(config, "", "  ")
	if err := os.WriteFile(request.ConfigFile, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(root, "own-wrapper-fixture")
	if err := os.WriteFile(wrapper, []byte("SELF_OWNED_CONFIG_ONLY_WRAPPER_NEVER_EXECUTED"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := install(request, wrapper); err != nil {
		t.Fatal(err)
	}
	var receipt Receipt
	if err := decodeFile(filepath.Join(request.DataRoot, "installation.json"), &receipt); err != nil {
		t.Fatal(err)
	}
	return request, wrapper, receipt
}

func assertMCPInstallFailurePreservesFiles(t *testing.T, request Request, wrapper string) {
	t.Helper()
	paths := []string{request.ConfigFile, filepath.Join(request.DataRoot, "installation.json"), filepath.Join(request.DataRoot, "installation.pending.json")}
	before := map[string][]byte{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err == nil {
			before[path] = data
		}
	}
	result, err := install(request, wrapper)
	if err == nil {
		t.Fatalf("invalid existing deployment reported success: phase=%v", result["phase"])
	}
	for _, path := range paths {
		after, readError := os.ReadFile(path)
		expected, existed := before[path]
		if (!existed && !os.IsNotExist(readError)) || (existed && (readError != nil || !bytes.Equal(expected, after))) {
			t.Fatal("rejected repeated install changed config or recovery metadata")
		}
	}
}

// These two cases reproduce the original early-ALREADY_INSTALLED P2 without
// starting a client, bridge, upstream program, or changing the host network.
func TestMCPInstallIntegrityRegressionRejectsChangedSelection(t *testing.T) {
	request, wrapper, _ := mcpIntegrityFixture(t)
	request.ServerNames = []string{"other"}
	assertMCPInstallFailurePreservesFiles(t, request, wrapper)
}

func TestMCPInstallIntegrityRegressionRejectsMissingRuntime(t *testing.T) {
	request, wrapper, receipt := mcpIntegrityFixture(t)
	if filepath.Dir(receipt.Stage) != request.DataRoot || filepath.Dir(receipt.RuntimeFile) != receipt.Stage {
		t.Fatal("fixture runtime escaped its own product root")
	}
	if err := os.Remove(receipt.RuntimeFile); err != nil {
		t.Fatal(err)
	}
	assertMCPInstallFailurePreservesFiles(t, request, wrapper)
}

func TestMCPInstallIntegrityRegressionRejectsBindingSwap(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, pending := range []bool{false, true} {
			name := "new/installed"
			if legacy {
				name = "legacy/installed"
			}
			if pending {
				name = strings.TrimSuffix(name, "installed") + "pending"
			}
			t.Run(name, func(t *testing.T) {
				request, wrapper, receipt := mcpIntegrityFixture(t, "files", "other")
				metaPath := filepath.Join(request.DataRoot, "installation.json")
				if pending {
					pendingPath := filepath.Join(request.DataRoot, "installation.pending.json")
					if err := os.Rename(metaPath, pendingPath); err != nil {
						t.Fatal(err)
					}
					metaPath = pendingPath
				}
				if legacy || pending {
					data, err := os.ReadFile(metaPath)
					if err != nil {
						t.Fatal(err)
					}
					metadata, err := parseObject(data)
					if err != nil {
						t.Fatal(err)
					}
					if legacy {
						delete(metadata, "serverNames")
						delete(metadata, "bindingSha256")
					}
					if pending {
						metadata["configCommitted"] = false
					}
					encoded, _ := json.MarshalIndent(metadata, "", "  ")
					if err := os.WriteFile(metaPath, encoded, 0600); err != nil {
						t.Fatal(err)
					}
				}
				a := filepath.Join(receipt.Stage, digest([]byte("files"))+".binding")
				b := filepath.Join(receipt.Stage, digest([]byte("other"))+".binding")
				bindingA, errA := loadBinding(a, request.DataRoot)
				bindingB, errB := loadBinding(b, request.DataRoot)
				if errA != nil || errB != nil || bindingA.Program == bindingB.Program || reflect.DeepEqual(bindingA.Args, bindingB.Args) || reflect.DeepEqual(bindingA.Env, bindingB.Env) {
					t.Fatal("swap fixture must have distinct upstream program, arguments and environment")
				}
				sealedB, err := os.ReadFile(b)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(a, sealedB, 0600); err != nil {
					t.Fatal(err)
				}
				assertMCPInstallFailurePreservesFiles(t, request, wrapper)
			})
		}
	}
}

func TestMCPInstallIntegritySelectionValidation(t *testing.T) {
	for _, selected := range [][]string{{"missing"}, {"files", "files"}, {""}, {"Files"}, {" files"}} {
		request, wrapper, _ := mcpIntegrityFixture(t)
		request.ServerNames = selected
		assertMCPInstallFailurePreservesFiles(t, request, wrapper)
	}
}

func TestMCPInstallIntegritySameSetAndDifferentInstallerSource(t *testing.T) {
	request, _, receipt := mcpIntegrityFixture(t, "other", "files")
	if !reflect.DeepEqual(receipt.ServerNames, []string{"files", "other"}) {
		t.Fatal("installation did not record the exact normalized selection")
	}
	if len(receipt.BindingSHA256) != 2 {
		t.Fatal("installation did not record both selected binding digests")
	}
	request.ServerNames = []string{"files", "other"}
	newInstaller := filepath.Join(filepath.Dir(request.DataRoot), "new-installer-source")
	if err := os.WriteFile(newInstaller, []byte("NEW_CLI_SOURCE_IS_NOT_THE_EXISTING_REGISTERED_RUNTIME"), 0700); err != nil {
		t.Fatal(err)
	}
	configBefore, _ := os.ReadFile(request.ConfigFile)
	receiptPath := filepath.Join(request.DataRoot, "installation.json")
	receiptBefore, _ := os.ReadFile(receiptPath)
	result, err := install(request, newInstaller)
	if err != nil || result["phase"] != "ALREADY_INSTALLED" {
		t.Fatal("same exact selection or different CLI installer source broke registered-runtime reuse")
	}
	configAfter, _ := os.ReadFile(request.ConfigFile)
	receiptAfter, _ := os.ReadFile(receiptPath)
	if !bytes.Equal(configBefore, configAfter) || !bytes.Equal(receiptBefore, receiptAfter) {
		t.Fatal("verified repeated install rewrote config or receipt")
	}
}

func TestMCPInstallIntegrityOriginalWindowsRootSpelling(t *testing.T) {
	if runtime.GOOS != "windows" {
		return // Windows case folding is not a portable Mac pathname assumption.
	}
	request, wrapper, _ := mcpIntegrityFixture(t)
	receiptPath := filepath.Join(request.DataRoot, "installation.json")
	before, _ := os.ReadFile(receiptPath)
	request.DataRoot = strings.ToUpper(request.DataRoot)
	result, err := install(request, wrapper)
	if err != nil || result["phase"] != "ALREADY_INSTALLED" {
		t.Fatal("same Windows directory spelling change replaced the cryptographic root")
	}
	after, _ := os.ReadFile(receiptPath)
	if !bytes.Equal(before, after) {
		t.Fatal("case-only repeat changed the receipt")
	}
}

func TestMCPInstallIntegrityPayloadAndPendingDamage(t *testing.T) {
	for _, pending := range []bool{false, true} {
		mode := "installed"
		if pending {
			mode = "pending"
		}
		for _, kind := range []string{"runtime-missing", "runtime-changed", "binding-missing", "binding-corrupt", "binding-policy-changed", "different-selection"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				request, wrapper, receipt := mcpIntegrityFixture(t)
				if pending {
					if err := os.Rename(filepath.Join(request.DataRoot, "installation.json"), filepath.Join(request.DataRoot, "installation.pending.json")); err != nil {
						t.Fatal(err)
					}
				}
				bindingPath := filepath.Join(receipt.Stage, digest([]byte("files"))+".binding")
				switch kind {
				case "runtime-missing":
					if err := os.Remove(receipt.RuntimeFile); err != nil {
						t.Fatal(err)
					}
				case "runtime-changed":
					if err := os.WriteFile(receipt.RuntimeFile, []byte("CHANGED_OWN_WRAPPER_BYTES"), 0700); err != nil {
						t.Fatal(err)
					}
				case "binding-missing":
					if err := os.Remove(bindingPath); err != nil {
						t.Fatal(err)
					}
				case "binding-corrupt":
					sealed, err := os.ReadFile(bindingPath)
					if err != nil || len(sealed) == 0 {
						t.Fatal("fixture binding was not created")
					}
					sealed[len(sealed)-1] ^= 1
					if err := os.WriteFile(bindingPath, sealed, 0600); err != nil {
						t.Fatal(err)
					}
				case "binding-policy-changed":
					binding, err := loadBinding(bindingPath, request.DataRoot)
					if err != nil {
						t.Fatal(err)
					}
					binding.Policy = Policy{Version: 1}
					plain, _ := json.Marshal(binding)
					sealed, err := platformSeal(plain, request.DataRoot)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(bindingPath, sealed, 0600); err != nil {
						t.Fatal(err)
					}
				case "different-selection":
					request.ServerNames = []string{"other"}
				}
				assertMCPInstallFailurePreservesFiles(t, request, wrapper)
			})
		}
	}
}

func TestMCPInstallIntegrityLegacyReceiptProvesActualSelection(t *testing.T) {
	for _, pending := range []bool{false, true} {
		request, wrapper, receipt := mcpIntegrityFixture(t)
		path := filepath.Join(request.DataRoot, "installation.json")
		if pending {
			path = filepath.Join(request.DataRoot, "installation.pending.json")
			if err := os.Rename(filepath.Join(request.DataRoot, "installation.json"), path); err != nil {
				t.Fatal(err)
			}
			receipt.ConfigCommitted = false
		}
		receipt.ServerNames = nil
		receipt.BindingSHA256 = nil
		encoded, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(path, encoded, 0600); err != nil {
			t.Fatal(err)
		}
		configBefore, _ := os.ReadFile(request.ConfigFile)
		result, err := install(request, wrapper)
		want := "ALREADY_INSTALLED"
		if pending {
			want = "INSTALLED_RECEIPT_RECOVERED"
		}
		if err != nil || result["phase"] != want {
			t.Fatal("valid legacy wrapper selection was not proved without guessing")
		}
		if after, _ := os.ReadFile(request.ConfigFile); !bytes.Equal(configBefore, after) {
			t.Fatal("legacy proof changed official config bytes")
		}
		if !pending {
			if after, _ := os.ReadFile(path); !bytes.Equal(encoded, after) {
				t.Fatal("legacy read-only reuse rewrote its receipt")
			}
		} else {
			var recovered Receipt
			if err := decodeFile(filepath.Join(request.DataRoot, "installation.json"), &recovered); err != nil || !reflect.DeepEqual(recovered.ServerNames, []string{"files"}) || len(recovered.BindingSHA256) != 1 {
				t.Fatal("pending recovery did not record its proved selection")
			}
		}
	}
}

func TestMCPInstallIntegrityLegacyNeedsIntactOriginalProof(t *testing.T) {
	for _, kind := range []string{"missing-backup", "corrupt-backup", "before-hash-mismatch", "unresolvable-original-upstream"} {
		t.Run(kind, func(t *testing.T) {
			request, wrapper, receipt := mcpIntegrityFixture(t, "other")
			receipt.ServerNames = nil
			receipt.BindingSHA256 = nil
			backup := filepath.Join(receipt.Stage, "original-config.protected")
			switch kind {
			case "missing-backup":
				if err := os.Remove(backup); err != nil {
					t.Fatal(err)
				}
			case "corrupt-backup":
				data, err := os.ReadFile(backup)
				if err != nil || len(data) == 0 {
					t.Fatal("fixture backup unavailable")
				}
				data[len(data)-1] ^= 1
				if err := os.WriteFile(backup, data, 0600); err != nil {
					t.Fatal(err)
				}
			case "before-hash-mismatch":
				receipt.BeforeSHA = digest([]byte("NOT_THE_ORIGINAL_BACKUP"))
			case "unresolvable-original-upstream":
				path := filepath.Join(filepath.Dir(request.DataRoot), "other-upstream-fixture")
				if runtime.GOOS == "windows" {
					path += ".exe"
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			metadata, _ := json.MarshalIndent(receipt, "", "  ")
			if err := os.WriteFile(filepath.Join(request.DataRoot, "installation.json"), metadata, 0600); err != nil {
				t.Fatal(err)
			}
			assertMCPInstallFailurePreservesFiles(t, request, wrapper)
		})
	}
}

func TestMCPInstallIntegrityLegacyCannotUseUnregisteredWrapperPaths(t *testing.T) {
	for _, kind := range []string{"binding-outside-stage", "runtime-outside-stage", "wrong-arguments", "nonplain-runtime-command", "nonplain-binding-argument", "nonplain-root-argument", "unproved-count"} {
		t.Run(kind, func(t *testing.T) {
			request, wrapper, receipt := mcpIntegrityFixture(t)
			data, _ := readSmall(request.ConfigFile)
			config, _ := parseObject(data)
			node := config["mcpServers"].(map[string]any)["files"].(map[string]any)
			receipt.ServerNames = nil
			receipt.BindingSHA256 = nil
			switch kind {
			case "binding-outside-stage":
				args := node["args"].([]any)
				args[2] = filepath.Join(filepath.Dir(request.DataRoot), filepath.Base(args[2].(string)))
			case "runtime-outside-stage":
				receipt.RuntimeFile = wrapper
				node["command"] = wrapper
			case "wrong-arguments":
				node["args"].([]any)[0] = "version"
			case "nonplain-runtime-command":
				node["command"] = receipt.Stage + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(receipt.RuntimeFile)
			case "nonplain-binding-argument":
				args := node["args"].([]any)
				args[2] = receipt.Stage + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(args[2].(string))
			case "nonplain-root-argument":
				node["args"].([]any)[4] = request.DataRoot + string(os.PathSeparator) + "."
			case "unproved-count":
				receipt.WrappedServers++
			}
			// Model a legacy record with a hash-fixed but unprovable wrapper
			// shape; merely passing AfterSHA must not authorize reuse.
			updated, _ := json.MarshalIndent(config, "", "  ")
			receipt.AfterSHA = digest(updated)
			if err := os.WriteFile(request.ConfigFile, updated, 0600); err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.MarshalIndent(receipt, "", "  ")
			if err := os.WriteFile(filepath.Join(request.DataRoot, "installation.json"), encoded, 0600); err != nil {
				t.Fatal(err)
			}
			assertMCPInstallFailurePreservesFiles(t, request, wrapper)
		})
	}
}

func TestMCPInstallIntegrityWindowsActualBridgeRootMustKeepSpelling(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	request, wrapper, receipt := mcpIntegrityFixture(t)
	data, _ := readSmall(request.ConfigFile)
	config, _ := parseObject(data)
	node := config["mcpServers"].(map[string]any)["files"].(map[string]any)
	node["args"].([]any)[4] = strings.ToUpper(request.DataRoot)
	updated, _ := json.MarshalIndent(config, "", "  ")
	receipt.AfterSHA = digest(updated)
	receipt.ServerNames = nil
	receipt.BindingSHA256 = nil
	if err := os.WriteFile(request.ConfigFile, updated, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.MarshalIndent(receipt, "", "  ")
	if err := os.WriteFile(filepath.Join(request.DataRoot, "installation.json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	assertMCPInstallFailurePreservesFiles(t, request, wrapper)
}

func TestMCPInstallIntegrityLinkedPayloadIsNotApproved(t *testing.T) {
	for _, kind := range []string{"runtime", "binding"} {
		t.Run(kind, func(t *testing.T) {
			request, wrapper, receipt := mcpIntegrityFixture(t)
			path := receipt.RuntimeFile
			if kind == "binding" {
				path = filepath.Join(receipt.Stage, digest([]byte("files"))+".binding")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(filepath.Dir(request.DataRoot), "own-link-target")
			if err := os.WriteFile(outside, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				if os.Getenv("GITHUB_ACTIONS") == "true" {
					t.Fatal("native CI must support the own symlink rejection fixture")
				}
				t.Skip("local own symlink fixture unavailable; native CI is required")
			}
			assertMCPInstallFailurePreservesFiles(t, request, wrapper)
			if after, _ := os.ReadFile(outside); !bytes.Equal(data, after) {
				t.Fatal("link rejection changed its external own fixture target")
			}
		})
	}
}

func TestMCPInstallIntegrityRechecksConfigBeforeSuccess(t *testing.T) {
	request, _, receipt := mcpIntegrityFixture(t)
	data, _ := readSmall(request.ConfigFile)
	config, _ := parseObject(data)
	servers := config["mcpServers"].(map[string]any)
	var policy Policy
	if err := decodeFile(request.PolicyFile, &policy); err != nil {
		t.Fatal(err)
	}
	policyBytes, _ := json.Marshal(policy)
	changed := []byte(`{"customer":"edited-while-verification-was-in-progress"}`)
	if err := os.WriteFile(request.ConfigFile, changed, 0600); err != nil {
		t.Fatal(err)
	}
	err := verifyInstalledMCP(request.DataRoot, request.ConfigFile, data, servers, &receipt, []string{"files"}, digest(policyBytes))
	if err == nil || err.Error() != "CONFIG_CHANGED_DURING_INSTALL_VERIFICATION_NOT_REPLACED" {
		t.Fatal("verification accepted an earlier config snapshot as current")
	}
	if after, _ := os.ReadFile(request.ConfigFile); !bytes.Equal(after, changed) {
		t.Fatal("verification overwrote a customer edit")
	}
}
