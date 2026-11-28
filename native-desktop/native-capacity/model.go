// Package capacity measures an explicit HONG AI deployment catalog and guards
// new files written through this package. It is not an operating-system quota
// or an interceptor for other applications, processes or installer writes.
package capacity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const Owner = "HONGAI_DEPLOYMENT_CAPACITY"
const recordBytes = 8192
const maxMetadataBytes = 1 << 20
const maximumReservations = 4096
const maximumRetainedProgramSources = 64

var kinds = []string{"program", "dependency", "data", "cache", "update", "recovery"}
var tokenPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func failure(code string) error { return errors.New(code) }
func digest(b []byte) string    { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", failure("CAPACITY_RANDOM_UNAVAILABLE")
	}
	return hex.EncodeToString(b), nil
}

// Evidence identifies reviewed build/catalog evidence, not a vendor signature.
// Only symbolic IDs and digests are allowed; no credentials or support URLs.
type Evidence struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// A file resource scans exactly that file, never its shared parent directory.
// Directory resources must be explicitly dedicated to this product. Declaring
// a generic Desktop, Downloads, home or application-data directory is rejected.
type Resource struct {
	ID                 string   `json:"id"`
	Kind               string   `json:"kind"`
	Path               string   `json:"path"` // Private local ledger only, never in Report.
	Mode               string   `json:"mode"` // FILE or DIRECTORY
	Dedicated          bool     `json:"dedicated"`
	Writable           bool     `json:"writable"`
	ExpectedSHA256     string   `json:"expectedSha256,omitempty"`
	RetainedOldVersion bool     `json:"retainedOldVersion"`
	Evidence           Evidence `json:"evidence"`
}

// All six roles need an explicit declaration. RESOURCE identifies real roots;
// EMBEDDED requires a real program resource (e.g. statically linked Go);
// COLOCATED explicitly shares one dedicated data directory with build evidence
// but does not claim executable integrity or independently classified bytes;
// NOT_USED_BY_BUILD requires build evidence, not a fabricated empty directory.
type Role struct {
	Kind      string   `json:"kind"`
	Mode      string   `json:"mode"`
	Resources []string `json:"resources,omitempty"`
	Evidence  Evidence `json:"evidence"`
}

type Exclusion struct {
	Kind     string   `json:"kind"`           // official_claude or business_project
	Path     string   `json:"path,omitempty"` // Never traversed or measured.
	Mode     string   `json:"mode"`           // OUTSIDE_CATALOG, NOT_INSTALLED or POLICY_OUTSIDE_CATALOG
	Evidence Evidence `json:"evidence"`
}

type Budget struct {
	RangeStartBytes              uint64 `json:"budgetRangeStartBytes"`
	RangeEndBytes                uint64 `json:"budgetRangeEndBytes"`
	MaximumBytes                 uint64 `json:"maximumDesignBytes"`
	NoMinimumOccupancyRequired   bool   `json:"noMinimumOccupancyRequired"`
	SmallerWhenCompletePreferred bool   `json:"smallerWhenCompletePreferred"`
}

func DefaultBudget() Budget {
	return Budget{10_000_000_000, 15_000_000_000, 20_000_000_000, true, true}
}

// Manifest and all absolute paths stay in a local private control directory.
// This initial module never asserts complete installed-product/OS-cache
// coverage. Installer/writer integration must be verified separately.
type Manifest struct {
	Schema                 string                `json:"schema"`
	Owner                  string                `json:"owner"`
	Version                int                   `json:"version"`
	Revision               uint64                `json:"revision"`
	ProgramBindingRevision uint64                `json:"programBindingRevision,omitempty"`
	ProgramBindingHistory  []ProgramBindingAudit `json:"programBindingHistory,omitempty"`
	LedgerID               string                `json:"ledgerId"`
	ControlRoot            string                `json:"controlRoot"`
	Budget                 Budget                `json:"budget"`
	Resources              []Resource            `json:"resources"`
	Roles                  []Role                `json:"roles"`
	Exclusions             []Exclusion           `json:"exclusions"`
}

// Program source history is committed atomically with the manifest. It records
// external caller evidence, not a claim that this library validated a runtime
// receipt's application-specific semantics. No source paths appear here.
type ProgramBindingAudit struct {
	BindingID                  string   `json:"bindingId"`
	ResourceID                 string   `json:"resourceId"`
	PreviousManifestSHA256     string   `json:"previousManifestSha256"`
	PreviousSourceSHA256       string   `json:"previousSourceSha256"`
	SourceSHA256               string   `json:"sourceSha256"`
	SourceEvidence             Evidence `json:"sourceEvidence"`
	PreservedRuntimeEvidence   Evidence `json:"preservedRuntimeEvidence"`
	ProgramBindingRevision     uint64   `json:"programBindingRevision"`
	CreatedUTC                 string   `json:"createdUtc"`
	RetainedPreviousResourceID string   `json:"retainedPreviousResourceId,omitempty"`
	PromotedResourceID         string   `json:"promotedResourceId,omitempty"`
}

func (l *Ledger) ManifestDigest() string { return l.manifestDigest }

type Space struct {
	AvailableBytes uint64
	AllocationUnit uint64
	VolumeKey      string // Internal comparison only; never serialized in Report.
}

type Options struct {
	MinimumFreeBytes    uint64
	MaximumEntries      int
	MaximumDepth        int
	MaximumReservations int // bounded cooperative concurrency; default/hard max 4096
	// A test-only supplied probe is labeled in reports; use nil in production.
	SpaceProbe func(string) (Space, error)
}

type Ledger struct {
	root           string
	manifest       Manifest
	options        Options
	manifestDigest string
}

func (l *Ledger) PrivateManifest() Manifest {
	b, _ := json.Marshal(l.manifest)
	var out Manifest
	_ = json.Unmarshal(b, &out)
	return out
}

func validEvidence(e Evidence) bool {
	return tokenPattern.MatchString(e.ID) && hashPattern.MatchString(e.SHA256)
}
func validKind(kind string) bool {
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func cleanAbsolute(p string) (string, error) {
	if !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\r\n") || strings.HasPrefix(p, `\\`) {
		return "", failure("CAPACITY_ABSOLUTE_LOCAL_PATH_REQUIRED")
	}
	p = filepath.Clean(p)
	if filepath.Dir(p) == p {
		return "", failure("CAPACITY_FILESYSTEM_ROOT_REJECTED")
	}
	if strings.Contains(strings.TrimPrefix(p, filepath.VolumeName(p)), ":") {
		return "", failure("CAPACITY_ALTERNATE_STREAM_REJECTED")
	}
	return p, nil
}

func pathKey(p string) string {
	if os.PathSeparator == '\\' {
		return strings.ToLower(filepath.Clean(p))
	}
	return filepath.Clean(p)
}
func overlaps(a, b string) bool {
	a, b = pathKey(a), pathKey(b)
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}

func validateManifest(m Manifest, root string) error {
	if m.Schema != "hongai.capacity-catalog.v1" || m.Owner != Owner || m.Version != 1 || m.Revision < 1 || !idPattern.MatchString(m.LedgerID) || pathKey(m.ControlRoot) != pathKey(root) {
		return failure("CAPACITY_CATALOG_IDENTITY_INVALID")
	}
	if m.Budget.MaximumBytes == 0 || m.Budget.MaximumBytes > 20_000_000_000 || m.Budget.RangeStartBytes != 10_000_000_000 || m.Budget.RangeEndBytes != 15_000_000_000 || !m.Budget.NoMinimumOccupancyRequired || !m.Budget.SmallerWhenCompletePreferred {
		return failure("CAPACITY_BUDGET_POLICY_INVALID")
	}
	if len(m.Resources) == 0 || len(m.Resources) > 128 || len(m.Roles) > 6 || len(m.Exclusions) > 64 {
		return failure("CAPACITY_CATALOG_SIZE_INVALID")
	}
	if len(m.ProgramBindingHistory) > maximumReservations || uint64(len(m.ProgramBindingHistory)) != m.ProgramBindingRevision {
		return failure("CAPACITY_PROGRAM_BINDING_HISTORY_INVALID")
	}
	for i, a := range m.ProgramBindingHistory {
		if a.ProgramBindingRevision != uint64(i)+1 || !idPattern.MatchString(a.BindingID) || !tokenPattern.MatchString(a.ResourceID) || !hashPattern.MatchString(a.PreviousManifestSHA256) || !hashPattern.MatchString(a.PreviousSourceSHA256) || !hashPattern.MatchString(a.SourceSHA256) || !validEvidence(a.SourceEvidence) || !validEvidence(a.PreservedRuntimeEvidence) {
			return failure("CAPACITY_PROGRAM_BINDING_HISTORY_INVALID")
		}
	}
	seen := map[string]bool{}
	paths := []string{root}
	for _, r := range m.Resources {
		p, err := cleanAbsolute(r.Path)
		if err != nil || p != r.Path || !tokenPattern.MatchString(r.ID) || r.ID == "control" || seen[r.ID] || !validKind(r.Kind) || !validEvidence(r.Evidence) {
			return failure("CAPACITY_RESOURCE_DECLARATION_INVALID")
		}
		seen[r.ID] = true
		if r.Mode != "FILE" && r.Mode != "DIRECTORY" {
			return failure("CAPACITY_RESOURCE_MODE_INVALID")
		}
		if r.Mode == "FILE" && (r.Writable || !hashPattern.MatchString(r.ExpectedSHA256)) {
			return failure("CAPACITY_PROGRAM_FILE_NEEDS_HASH_AND_READ_ONLY_REGISTRATION")
		}
		if r.Mode == "DIRECTORY" {
			if !r.Dedicated {
				return failure("CAPACITY_SHARED_DIRECTORY_REJECTED")
			}
			if err := ValidateDedicatedDirectory(p); err != nil {
				return err
			}
		}
		for _, other := range paths {
			if overlaps(p, other) {
				return failure("CAPACITY_REGISTERED_ROOTS_OVERLAP")
			}
		}
		paths = append(paths, p)
	}
	roleSeen := map[string]bool{}
	for _, r := range m.Roles {
		if !validKind(r.Kind) || roleSeen[r.Kind] {
			return failure("CAPACITY_ROLE_DECLARATION_INVALID")
		}
		roleSeen[r.Kind] = true
		if r.Mode == "NOT_USED_BY_BUILD" {
			if len(r.Resources) != 0 || !validEvidence(r.Evidence) {
				return failure("CAPACITY_UNUSED_ROLE_NEEDS_BUILD_EVIDENCE")
			}
			continue
		}
		if r.Mode != "RESOURCE" && r.Mode != "EMBEDDED" && r.Mode != "COLOCATED" {
			return failure("CAPACITY_ROLE_MODE_INVALID")
		}
		if len(r.Resources) == 0 || ((r.Mode == "EMBEDDED" || r.Mode == "COLOCATED") && !validEvidence(r.Evidence)) {
			return failure("CAPACITY_ROLE_RESOURCE_EVIDENCE_REQUIRED")
		}
		ids := map[string]bool{}
		for _, id := range r.Resources {
			if !seen[id] || ids[id] {
				return failure("CAPACITY_ROLE_UNKNOWN_RESOURCE")
			}
			ids[id] = true
			for _, res := range m.Resources {
				if res.ID == id && ((r.Mode == "RESOURCE" && res.Kind != r.Kind) || (r.Mode == "EMBEDDED" && (res.Kind != "program" || res.Mode != "FILE")) || (r.Mode == "COLOCATED" && (res.Kind != "data" || res.Mode != "DIRECTORY" || !res.Dedicated))) {
					return failure("CAPACITY_ROLE_RESOURCE_KIND_MISMATCH")
				}
			}
		}
	}
	excluded := map[string]bool{}
	for _, e := range m.Exclusions {
		if (e.Kind != "official_claude" && e.Kind != "business_project") || !validEvidence(e.Evidence) {
			return failure("CAPACITY_EXCLUSION_EVIDENCE_INVALID")
		}
		excluded[e.Kind] = true
		if e.Mode == "POLICY_OUTSIDE_CATALOG" {
			if e.Path != "" {
				return failure("CAPACITY_POLICY_EXCLUSION_PATH_REJECTED")
			}
			continue
		}
		if e.Mode == "NOT_INSTALLED" {
			if e.Path != "" {
				return failure("CAPACITY_UNUSED_EXCLUSION_PATH_REJECTED")
			}
			continue
		}
		p, err := cleanAbsolute(e.Path)
		if err != nil || e.Mode != "OUTSIDE_CATALOG" || p != e.Path {
			return failure("CAPACITY_EXCLUSION_PATH_INVALID")
		}
		for _, owned := range paths {
			if overlaps(p, owned) {
				return failure("CAPACITY_EXCLUSION_OVERLAPS_OWNED_RESOURCE")
			}
		}
	}
	if !excluded["official_claude"] || !excluded["business_project"] {
		return failure("CAPACITY_EXCLUSIONS_MUST_BE_EXPLICIT")
	}
	return catalogPhysicalSafety(m, root)
}

func normalizedOptions(o Options) Options {
	if o.MinimumFreeBytes == 0 {
		o.MinimumFreeBytes = 256 << 20
	}
	if o.MaximumEntries == 0 {
		o.MaximumEntries = 100000
	}
	if o.MaximumDepth == 0 {
		o.MaximumDepth = 64
	}
	if o.MaximumReservations == 0 {
		o.MaximumReservations = maximumReservations
	}
	return o
}

func (l *Ledger) resource(id string) (Resource, error) {
	for _, r := range l.manifest.Resources {
		if r.ID == id {
			return r, nil
		}
	}
	return Resource{}, failure("CAPACITY_UNREGISTERED_WRITE_RESOURCE")
}
func (l *Ledger) space(p string) (Space, error) {
	if l.options.SpaceProbe != nil {
		return l.options.SpaceProbe(p)
	}
	return nativeSpace(p)
}
func contextOK(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return failure("CAPACITY_CANCELLED")
	}
	return nil
}
