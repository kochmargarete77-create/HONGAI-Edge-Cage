package main

// This adapter guards only the workbench manager's new runtime payload copy.
// It does not intercept settings, logs, official clients, MCP, or OS writes.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	capacity "hongai.local/native-capacity"
)

const environmentCapacityBindingFile = "environment-capacity-binding.json"
const environmentCapacityBootstrapFile = "environment-capacity-bootstrap.json"
const environmentCapacityDataResource = "EnvironmentData"
const environmentCapacitySourceResource = "RuntimeSource"

func environmentDedicatedDirectoryAllowed(path string) bool {
	return capacity.ValidateDedicatedDirectory(path) == nil
}

// Textual home checks are insufficient on case-insensitive or normalizing
// volumes. Only metadata for the selected root and configured home is read;
// neither directory is enumerated and no home permissions are modified.
func environmentNewRootHomeIdentityCheck(root string) error {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("ENVIRONMENT_HOME_IDENTITY_UNAVAILABLE")
	}
	homeInfo, err := os.Stat(home)
	if err != nil || !homeInfo.IsDir() {
		return errors.New("ENVIRONMENT_HOME_IDENTITY_UNAVAILABLE")
	}
	rootInfo, err := os.Stat(root)
	if err != nil || !rootInfo.IsDir() {
		return errors.New("ENVIRONMENT_ROOT_IDENTITY_UNAVAILABLE")
	}
	if os.SameFile(homeInfo, rootInfo) {
		return errors.New("DEDICATED_ENVIRONMENT_DIRECTORY_REQUIRED")
	}
	return nil
}

type environmentRuntimeCopyOptions struct {
	Capacity capacity.Options // Tests may supply a labeled space probe; production leaves nil.
	Budget   capacity.Budget  // Empty means the shared default policy.
}

type EnvironmentRuntimeCapacityReceipt struct {
	Scope                      string `json:"scope"`
	LedgerID                   string `json:"ledgerId"`
	SourceSHA256               string `json:"sourceSha256"`
	PayloadBytes               uint64 `json:"payloadBytes"`
	ProjectedUpdatePeakBytes   uint64 `json:"projectedUpdatePeakBytes"`
	MaximumDesignBytes         uint64 `json:"maximumDesignBytes"`
	InstalledWritersIntegrated bool   `json:"installedWritersIntegrated"`
	FullDeploymentMeasured     bool   `json:"fullDeploymentMeasured"`
}

// Stored only in an already owned DataRoot and created exclusively through the
// ledger. An unknown preexisting sibling is never adopted on directory name alone.
type environmentCapacityBinding struct {
	Schema      string `json:"schema"`
	Root        string `json:"root"`
	UserID      string `json:"userId"`
	ControlRoot string `json:"controlRoot"`
	LedgerID    string `json:"ledgerId"`
}

func environmentCapacityControlRoot(root string) (string, error) {
	if !validEnvironmentOwner(root) {
		return "", errors.New("ENVIRONMENT_CAPACITY_OWNERSHIP_REQUIRED")
	}
	u, err := user.Current()
	if err != nil || u.Uid == "" {
		return "", errors.New("ENVIRONMENT_CAPACITY_IDENTITY_UNAVAILABLE")
	}
	key := filepath.Clean(root)
	if os.PathSeparator == '\\' {
		key = strings.ToLower(key)
	}
	return filepath.Join(filepath.Dir(root), ".hongai-environment-capacity-"+digest([]byte(key + "|" + u.Uid))[:24]), nil
}

func loadEnvironmentCapacityBinding(root string) (environmentCapacityBinding, error) {
	var b environmentCapacityBinding
	control, err := environmentCapacityControlRoot(root)
	if err != nil {
		return b, err
	}
	u, err := user.Current()
	if err != nil || decodeFile(filepath.Join(root, environmentCapacityBindingFile), &b) != nil ||
		b.Schema != "hongai.environment-capacity-binding.v1" || !samePath(b.Root, root) ||
		b.UserID != u.Uid || !samePath(b.ControlRoot, control) || len(b.LedgerID) != 32 ||
		strings.Trim(b.LedgerID, "0123456789abcdef") != "" {
		return b, errors.New("ENVIRONMENT_CAPACITY_BINDING_INVALID")
	}
	return b, nil
}

// Uninstall only verifies ownership; it never repairs initialization, resumes a
// ticket, or writes a manifest while deciding which data may be retained.
func validEnvironmentCapacityBootstrap(root, control string) bool {
	wanted, err := environmentCapacityControlRoot(root)
	if err != nil || !samePath(wanted, control) {
		return false
	}
	expected := ""
	if _, err = os.Lstat(filepath.Join(root, environmentCapacityBindingFile)); err == nil {
		binding, e := loadEnvironmentCapacityBinding(root)
		if e != nil {
			return false
		}
		expected = binding.LedgerID
	} else if !os.IsNotExist(err) {
		return false
	}
	state, err := capacity.InspectBootstrap(control, root, capacity.BootstrapSpec{
		DataResourceID: environmentCapacityDataResource, WitnessRelativePath: environmentCapacityBootstrapFile, ExpectedLedgerID: expected})
	return err == nil && state.LedgerID != "" && verifyEnvironmentCapacityControl(root, control, false, nil) == nil
}

func environmentCapacityManifest(root, source, sourceSHA string, options environmentRuntimeCopyOptions) capacity.Manifest {
	evidence := capacity.Evidence{ID: "InitialRuntimeSource", SHA256: sourceSHA}
	resources := []capacity.Resource{{ID: environmentCapacityDataResource, Kind: "data", Path: root,
		Mode: "DIRECTORY", Dedicated: true, Writable: true, Evidence: evidence}}
	inside := environmentPathInside(root, source)
	program := capacity.Role{Kind: "program", Mode: "COLOCATED", Resources: []string{environmentCapacityDataResource}, Evidence: evidence}
	dependency := capacity.Role{Kind: "dependency", Mode: "COLOCATED", Resources: []string{environmentCapacityDataResource}, Evidence: evidence}
	if !inside {
		resources = append(resources, capacity.Resource{ID: environmentCapacitySourceResource, Kind: "program",
			Path: source, Mode: "FILE", ExpectedSHA256: sourceSHA, Evidence: evidence})
		program = capacity.Role{Kind: "program", Mode: "RESOURCE", Resources: []string{environmentCapacitySourceResource}}
		dependency = capacity.Role{Kind: "dependency", Mode: "EMBEDDED", Resources: []string{environmentCapacitySourceResource}, Evidence: evidence}
	}
	roles := []capacity.Role{program, dependency,
		{Kind: "data", Mode: "RESOURCE", Resources: []string{environmentCapacityDataResource}},
		{Kind: "cache", Mode: "COLOCATED", Resources: []string{environmentCapacityDataResource}, Evidence: evidence},
		{Kind: "update", Mode: "COLOCATED", Resources: []string{environmentCapacityDataResource}, Evidence: evidence},
		{Kind: "recovery", Mode: "COLOCATED", Resources: []string{environmentCapacityDataResource}, Evidence: evidence}}
	budget := options.Budget
	if budget.MaximumBytes == 0 {
		budget = capacity.DefaultBudget()
	}
	policy := capacity.Evidence{ID: "OutsideCatalogPolicyV1", SHA256: digest([]byte("HONGAI_RUNTIME_COPY_NO_OFFICIAL_OR_BUSINESS_PATH_ENUMERATION_V1"))}
	return capacity.Manifest{Budget: budget, Resources: resources, Roles: roles,
		Exclusions: []capacity.Exclusion{{Kind: "official_claude", Mode: "POLICY_OUTSIDE_CATALOG", Evidence: policy},
			{Kind: "business_project", Mode: "POLICY_OUTSIDE_CATALOG", Evidence: policy}}}
}

func environmentPathInside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func environmentCapacityCatalogMatches(root string, ledger *capacity.Ledger, binding environmentCapacityBinding) error {
	m := ledger.PrivateManifest()
	if m.LedgerID != binding.LedgerID || !samePath(m.ControlRoot, binding.ControlRoot) {
		return errors.New("ENVIRONMENT_CAPACITY_LEDGER_IDENTITY_MISMATCH")
	}
	retained := map[string]bool{}
	for _, transition := range m.ProgramBindingHistory {
		if transition.ResourceID != environmentCapacitySourceResource {
			return errors.New("ENVIRONMENT_CAPACITY_CATALOG_SCOPE_CHANGED")
		}
		if transition.RetainedPreviousResourceID != "" {
			if len(transition.BindingID) != 32 || transition.RetainedPreviousResourceID != "retained-"+transition.BindingID[:24] {
				return errors.New("ENVIRONMENT_CAPACITY_CATALOG_SCOPE_CHANGED")
			}
			retained[transition.RetainedPreviousResourceID] = true
		}
		if transition.PromotedResourceID != "" {
			if !retained[transition.PromotedResourceID] {
				return errors.New("ENVIRONMENT_CAPACITY_CATALOG_SCOPE_CHANGED")
			}
			delete(retained, transition.PromotedResourceID)
		}
	}
	dataCount, sourceCount, retainedCount := 0, 0, 0
	for _, resource := range m.Resources {
		if resource.ID == environmentCapacityDataResource && resource.Kind == "data" && resource.Mode == "DIRECTORY" && resource.Dedicated && resource.Writable && samePath(resource.Path, root) {
			dataCount++
		} else if resource.ID == environmentCapacitySourceResource && resource.Kind == "program" && resource.Mode == "FILE" && !resource.Writable && !environmentPathInside(root, resource.Path) {
			sourceCount++
		} else if retained[resource.ID] && resource.Kind == "program" && resource.Mode == "FILE" && !resource.Writable && resource.RetainedOldVersion && !environmentPathInside(root, resource.Path) {
			retainedCount++
		} else {
			return errors.New("ENVIRONMENT_CAPACITY_CATALOG_SCOPE_CHANGED")
		}
	}
	if dataCount != 1 || sourceCount > 1 || retainedCount != len(retained) {
		return errors.New("ENVIRONMENT_CAPACITY_CATALOG_SCOPE_CHANGED")
	}
	return nil
}

// Caller holds environment-install.lock. A short, separate transition guard
// serializes bootstrap; its release must run before releasing the outer lease.
func openEnvironmentRuntimeCapacity(ctx context.Context, root, source, sourceSHA string, options environmentRuntimeCopyOptions) (*capacity.Ledger, error) {
	control, err := environmentCapacityControlRoot(root)
	if err != nil {
		return nil, err
	}
	release, err := environmentTransitionGuard(root)
	if err != nil {
		return nil, err
	}
	defer release()
	var binding environmentCapacityBinding
	bindingExists := false
	if _, err = os.Lstat(filepath.Join(root, environmentCapacityBindingFile)); err == nil {
		binding, err = loadEnvironmentCapacityBinding(root)
		if err != nil {
			return nil, err
		}
		bindingExists = true
	} else if !os.IsNotExist(err) {
		return nil, errors.New("ENVIRONMENT_CAPACITY_BINDING_UNREADABLE")
	}
	spec := capacity.BootstrapSpec{DataResourceID: environmentCapacityDataResource, WitnessRelativePath: environmentCapacityBootstrapFile,
		ExpectedLedgerID: binding.LedgerID}
	var ledger *capacity.Ledger
	if _, witnessError := os.Lstat(filepath.Join(root, environmentCapacityBootstrapFile)); witnessError == nil {
		// No binding may exist yet after a failed first initialization/copy.
		// Only the core's full witness verification can authenticate that case.
		if _, err = capacity.InspectBootstrap(control, root, spec); err != nil {
			return nil, err
		}
		if err = verifyEnvironmentCapacityControl(root, control, false, nil); err != nil {
			return nil, err
		}
		var state capacity.BootstrapState
		ledger, state, err = capacity.ResumeWithBootstrap(ctx, control, root, options.Capacity, spec)
		if err != nil {
			return nil, err
		}
		if !state.InitializationCompleted || ledger == nil {
			return nil, errors.New("ENVIRONMENT_CAPACITY_OWNED_BOOTSTRAP_RECOVERY_REQUIRED")
		}
		spec.ExpectedLedgerID = state.LedgerID
	} else if !os.IsNotExist(witnessError) {
		return nil, errors.New("ENVIRONMENT_CAPACITY_BOOTSTRAP_UNREADABLE")
	} else {
		if bindingExists {
			return nil, errors.New("ENVIRONMENT_CAPACITY_BOOTSTRAP_MISSING_REVIEW_REQUIRED")
		}
		// Mkdir is exclusive. An unknown preexisting sibling is not adopted;
		// authenticated partial initialization is handled only by Resume above.
		if err = os.Mkdir(control, 0700); err != nil {
			return nil, errors.New("ENVIRONMENT_CAPACITY_UNKNOWN_EXISTING_CONTROL")
		}
		created, e := os.Lstat(control)
		if e != nil {
			return nil, errors.New("ENVIRONMENT_CAPACITY_CONTROL_IDENTITY_UNKNOWN")
		}
		removeOwnEmpty := func() {
			// Never remove a witnessed controller, even if presently empty.
			if _, e := os.Lstat(filepath.Join(root, environmentCapacityBootstrapFile)); !os.IsNotExist(e) {
				return
			}
			if now, e := os.Lstat(control); e == nil && os.SameFile(created, now) {
				_ = os.Remove(control)
			}
		}
		if err = verifyEnvironmentCapacityControl(root, control, true, created); err != nil {
			removeOwnEmpty()
			return nil, err
		}
		m := environmentCapacityManifest(root, source, sourceSHA, options)
		m.LedgerID = randomName()
		spec.ExpectedLedgerID = m.LedgerID
		spec.NewControlIdentity = created
		var state capacity.BootstrapState
		ledger, state, err = capacity.CreateWithBootstrap(ctx, control, m, options.Capacity, spec)
		if err != nil {
			removeOwnEmpty()
			return nil, err
		}
		if ledger == nil || !state.InitializationCompleted || state.LedgerID != m.LedgerID {
			return nil, errors.New("ENVIRONMENT_CAPACITY_BOOTSTRAP_NOT_VERIFIED")
		}
	}
	if options.Budget.MaximumBytes != 0 && ledger.PrivateManifest().Budget != options.Budget {
		return nil, errors.New("ENVIRONMENT_CAPACITY_BUDGET_POLICY_CHANGED")
	}
	if err = ensureEnvironmentCapacityBinding(ctx, root, control, ledger, spec); err != nil {
		return nil, err
	}
	binding, err = loadEnvironmentCapacityBinding(root)
	if err != nil {
		return nil, err
	}
	if err = environmentCapacityCatalogMatches(root, ledger, binding); err != nil {
		return nil, err
	}
	return ledger, nil
}

func ensureEnvironmentCapacityBinding(ctx context.Context, root, control string, ledger *capacity.Ledger, spec capacity.BootstrapSpec) error {
	u, err := user.Current()
	if err != nil {
		return errors.New("ENVIRONMENT_CAPACITY_IDENTITY_UNAVAILABLE")
	}
	binding := environmentCapacityBinding{Schema: "hongai.environment-capacity-binding.v1", Root: root,
		UserID: u.Uid, ControlRoot: control, LedgerID: ledger.PrivateManifest().LedgerID}
	encoded, err := json.Marshal(binding)
	if err != nil {
		return errors.New("ENVIRONMENT_CAPACITY_BINDING_ENCODING_FAILED")
	}
	plan := capacity.Plan{ResourceID: environmentCapacityDataResource, RelativePath: environmentCapacityBindingFile,
		Bytes: uint64(len(encoded)), SHA256: digest(encoded), Purpose: "DATA"}
	exists := false
	if _, err = os.Lstat(filepath.Join(root, environmentCapacityBindingFile)); err == nil {
		actual, e := readSmall(filepath.Join(root, environmentCapacityBindingFile))
		if e != nil || !bytes.Equal(actual, encoded) {
			return errors.New("ENVIRONMENT_CAPACITY_BINDING_CHANGED_REVIEW_REQUIRED")
		}
		exists = true
	} else if !os.IsNotExist(err) {
		return errors.New("ENVIRONMENT_CAPACITY_BINDING_UNREADABLE")
	}
	held, err := ledger.FindBootstrapMetadataReservation(ctx, spec, plan)
	if err != nil {
		return err
	}
	if held.Found {
		_, err = ledger.ResumeBootstrapMetadata(ctx, spec, held.ID, encoded)
		return err
	}
	if exists {
		return nil
	}
	ticket, _, err := ledger.Reserve(ctx, plan)
	if err != nil {
		return err
	}
	_, err = ledger.CopyNew(ctx, ticket.ID, bytes.NewReader(encoded))
	return err
}

func copyEnvironmentRuntimeCapacity(root, source, target, sourceSHA string, old EnvironmentReceipt, options environmentRuntimeCopyOptions) (string, *EnvironmentRuntimeCapacityReceipt, error) {
	var empty *EnvironmentRuntimeCapacityReceipt
	if !validEnvironmentOwner(root) || !ownedEnvironmentRuntime(root, target) {
		return "", empty, errors.New("ENVIRONMENT_CAPACITY_RUNTIME_TARGET_NOT_OWNED")
	}
	source, err := realPath(source, false)
	if err != nil {
		return "", empty, errors.New("CURRENT_RUNTIME_SOURCE_UNAVAILABLE")
	}
	data, err := readRuntimeBytes(source)
	if err != nil || digest(data) != sourceSHA {
		return "", empty, errors.New("ENVIRONMENT_RUNTIME_SOURCE_CHANGED")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ledger, err := openEnvironmentRuntimeCapacity(ctx, root, source, sourceSHA, options)
	if err != nil {
		return "", empty, err
	}
	ledger, err = refreshEnvironmentRuntimeCapacitySource(ctx, root, source, sourceSHA, old, ledger, options.Capacity)
	if err != nil {
		return "", empty, err
	}
	measurement := ledger.Measure(ctx)
	if !measurement.CatalogComplete || !measurement.WithinDesignBudget {
		return "", empty, errors.New("ENVIRONMENT_CAPACITY_UNKNOWN_OR_OVER_BUDGET_NO_RUNTIME_COPY")
	}
	relative, err := filepath.Rel(root, target)
	if err != nil {
		return "", empty, errors.New("ENVIRONMENT_CAPACITY_RUNTIME_TARGET_NOT_OWNED")
	}
	// The core requires an existing, verified destination parent. Only an
	// exclusive empty directory is created here; no runtime payload is written
	// until Reserve has persisted its ticket. Failed reservation removes only
	// this unchanged empty directory, never old runtime or recovery material.
	if err = os.Mkdir(filepath.Dir(target), 0700); err != nil {
		return "", empty, errors.New("ENVIRONMENT_RUNTIME_STAGE_CREATE_FAILED")
	}
	stageIdentity, err := os.Lstat(filepath.Dir(target))
	if err != nil {
		return "", empty, errors.New("ENVIRONMENT_RUNTIME_STAGE_IDENTITY_UNKNOWN")
	}
	ticket, _, err := ledger.Reserve(ctx, capacity.Plan{ResourceID: environmentCapacityDataResource,
		RelativePath: filepath.ToSlash(relative), Bytes: uint64(len(data)), SHA256: sourceSHA, Purpose: "UPDATE_STAGING"})
	if err != nil {
		if now, e := os.Lstat(filepath.Dir(target)); e == nil && os.SameFile(stageIdentity, now) {
			_ = os.Remove(filepath.Dir(target))
		}
		return "", empty, err
	}
	result, err := ledger.CopyNew(ctx, ticket.ID, bytes.NewReader(data))
	if err != nil {
		return "", empty, err
	}
	if result.Status != "COMMITTED_NEW_FILE" || result.SHA256 != sourceSHA || result.Bytes != uint64(len(data)) {
		return "", empty, errors.New("ENVIRONMENT_CAPACITY_RUNTIME_COPY_NOT_VERIFIED")
	}
	if currentSource, e := readRuntimeBytes(source); e != nil || digest(currentSource) != sourceSHA {
		return "", empty, errors.New("ENVIRONMENT_RUNTIME_SOURCE_CHANGED_AFTER_COPY")
	}
	if err = os.Chmod(target, 0700); err != nil {
		return "", empty, errors.New("ENVIRONMENT_RUNTIME_EXECUTABLE_MODE_FAILED")
	}
	return result.SHA256, &EnvironmentRuntimeCapacityReceipt{Scope: "RUNTIME_COPY", LedgerID: ledger.PrivateManifest().LedgerID,
		SourceSHA256: sourceSHA, PayloadBytes: result.Bytes, ProjectedUpdatePeakBytes: ticket.ProjectedUpdatePeakBytes,
		MaximumDesignBytes: measurement.Budget.MaximumBytes}, nil
}

func verifyEnvironmentCapacityControl(root, control string, establish bool, created os.FileInfo) error {
	wanted, err := environmentCapacityControlRoot(root)
	if err != nil || !samePath(wanted, control) {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_PATH_MISMATCH")
	}
	canonical, err := realPath(control, true)
	if err != nil || !samePath(canonical, wanted) {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_PATH_NOT_REAL")
	}
	before, err := os.Lstat(control)
	if err != nil || (establish && (created == nil || !os.SameFile(created, before))) {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_IDENTITY_CHANGED")
	}
	if establish {
		entries, e := os.ReadDir(control)
		if e != nil || len(entries) != 0 {
			return errors.New("ENVIRONMENT_CAPACITY_NEW_CONTROL_NOT_EMPTY")
		}
	}
	if err = environmentCapacityControlPrivacy(control, establish); err != nil {
		return err
	}
	after, err := os.Lstat(control)
	if err != nil || !os.SameFile(before, after) {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_IDENTITY_CHANGED")
	}
	return nil
}

// The restricted core CAS is deliberately the only source-refresh route; no
// ledger is rebuilt and no reservation or retained runtime is reset/deleted.
func refreshEnvironmentRuntimeCapacitySource(ctx context.Context, root, source, sourceSHA string, old EnvironmentReceipt, ledger *capacity.Ledger, options capacity.Options) (*capacity.Ledger, error) {
	for _, resource := range ledger.PrivateManifest().Resources {
		if resource.ID == environmentCapacitySourceResource {
			if samePath(resource.Path, source) && resource.ExpectedSHA256 == sourceSHA {
				return ledger, nil
			}
			if old.Schema != "hongai.environment-install.v1" || !samePath(old.Root, root) || !ownedEnvironmentRuntime(root, old.Runtime) {
				return nil, errors.New("ENVIRONMENT_CAPACITY_PRIOR_RUNTIME_RECEIPT_REQUIRED")
			}
			actual, err := readRuntimeBytes(old.Runtime)
			if err != nil || digest(actual) != old.RuntimeSHA {
				return nil, errors.New("INSTALLED_ENVIRONMENT_RUNTIME_CHANGED")
			}
			previous := ledger.PrivateManifest()
			newSourcePath := source
			if samePath(resource.Path, source) {
				// Keep the registered spelling for a Windows case-only alias;
				// this is a same-path update, not an extra physical source root.
				newSourcePath = resource.Path
			}
			result, err := ledger.RebindProgramSource(ctx, capacity.ProgramSourceRebind{
				ResourceID: environmentCapacitySourceResource, ExpectedOldManifestSHA256: ledger.ManifestDigest(),
				NewPath: newSourcePath, NewExpectedSHA256: sourceSHA,
				Evidence:                 capacity.Evidence{ID: "RuntimeUpgradeSource", SHA256: sourceSHA},
				PreservedRuntimeEvidence: capacity.Evidence{ID: "VerifiedPriorRuntimeReceipt", SHA256: old.RuntimeSHA}})
			if err != nil {
				return nil, err
			}
			if result.Status != "PROGRAM_SOURCE_REBOUND_REOPEN_REQUIRED" {
				return nil, errors.New("ENVIRONMENT_CAPACITY_SOURCE_REBIND_NOT_VERIFIED")
			}
			reopened, err := capacity.Open(previous.ControlRoot, options)
			if err != nil {
				return nil, err
			}
			if reopened.ManifestDigest() != result.ManifestSHA256 || reopened.PrivateManifest().LedgerID != previous.LedgerID ||
				reopened.PrivateManifest().Revision != previous.Revision {
				return nil, errors.New("ENVIRONMENT_CAPACITY_SOURCE_REBIND_IDENTITY_CHANGED")
			}
			binding, err := loadEnvironmentCapacityBinding(root)
			if err != nil {
				return nil, err
			}
			if err = environmentCapacityCatalogMatches(root, reopened, binding); err != nil {
				return nil, err
			}
			return reopened, nil
		}
	}
	if !environmentPathInside(root, source) {
		return nil, errors.New("ENVIRONMENT_CAPACITY_SOURCE_LAYOUT_REBIND_REQUIRED")
	}
	return ledger, nil
}
