package capacity

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Compare leaf identity against the other explicit path's ancestors. This
// handles case/Unicode aliases on case-insensitive APFS without treating every
// Mac volume as case-insensitive, and never enumerates a shared parent folder.
func physicalOverlap(a, b string) (bool, error) {
	type identities struct {
		leaf  os.FileInfo
		chain []os.FileInfo
	}
	read := func(p string) (identities, error) {
		var out identities
		first := true
		for {
			info, err := os.Lstat(p)
			if err != nil {
				if !os.IsNotExist(err) {
					return out, failure("CAPACITY_PHYSICAL_PATH_IDENTITY_UNKNOWN")
				}
			} else {
				if linked(info) {
					return out, failure("CAPACITY_LINK_PATH_REJECTED")
				}
				if first {
					out.leaf = info
				}
				out.chain = append(out.chain, info)
			}
			next := filepath.Dir(p)
			if next == p {
				break
			}
			p = next
			first = false
		}
		return out, nil
	}
	one, err := read(a)
	if err != nil {
		return false, err
	}
	two, err := read(b)
	if err != nil {
		return false, err
	}
	if one.leaf != nil {
		for _, ancestor := range two.chain {
			if os.SameFile(one.leaf, ancestor) {
				return true, nil
			}
		}
	}
	if two.leaf != nil {
		for _, ancestor := range one.chain {
			if os.SameFile(two.leaf, ancestor) {
				return true, nil
			}
		}
	}
	return false, nil
}

func catalogPhysicalSafety(m Manifest, root string) error {
	owned := []string{root}
	for _, resource := range m.Resources {
		for _, prior := range owned {
			same, err := physicalOverlap(resource.Path, prior)
			if err != nil {
				return err
			}
			if same {
				return failure("CAPACITY_PHYSICAL_OWNED_ROOTS_OVERLAP")
			}
		}
		owned = append(owned, resource.Path)
	}
	for _, excluded := range m.Exclusions {
		if excluded.Mode != "OUTSIDE_CATALOG" {
			continue
		}
		for _, path := range owned {
			same, err := physicalOverlap(excluded.Path, path)
			if err != nil {
				return err
			}
			if same {
				return failure("CAPACITY_PHYSICAL_EXCLUSION_OVERLAPS_OWNED")
			}
		}
	}
	return nil
}

func checkedPath(path string, directory bool) (os.FileInfo, error) {
	p, err := cleanAbsolute(path)
	if err != nil {
		return nil, err
	}
	chain := []string{}
	cursor := p
	for {
		chain = append(chain, cursor)
		next := filepath.Dir(cursor)
		if next == cursor {
			break
		}
		cursor = next
	}
	for i := len(chain) - 1; i >= 0; i-- {
		info, err := os.Lstat(chain[i])
		if err != nil {
			return nil, failure("CAPACITY_REGISTERED_PATH_MISSING_OR_UNREADABLE")
		}
		if linked(info) {
			return nil, failure("CAPACITY_LINK_PATH_REJECTED")
		}
		if i != 0 && !info.IsDir() {
			return nil, failure("CAPACITY_PARENT_NOT_DIRECTORY")
		}
		if i == 0 {
			if info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
				return nil, failure("CAPACITY_PATH_TYPE_UNKNOWN")
			}
			return info, nil
		}
	}
	return nil, failure("CAPACITY_PATH_UNKNOWN")
}

func strictJSON(data []byte, out any) error {
	// Duplicate member names are rejected before typed decoding; arbitrary JSON
	// must not silently select the last policy/reservation value.
	d := json.NewDecoder(bytes.NewReader(data))
	var visit func() error
	visit = func() error {
		t, err := d.Token()
		if err != nil {
			return failure("CAPACITY_LEDGER_JSON_INVALID")
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, e := d.Token()
					s, ok := k.(string)
					if e != nil || !ok || seen[s] {
						return failure("CAPACITY_LEDGER_JSON_DUPLICATE")
					}
					seen[s] = true
					if e = visit(); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return failure("CAPACITY_LEDGER_JSON_INVALID")
				}
			case '[':
				for d.More() {
					if e := visit(); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return failure("CAPACITY_LEDGER_JSON_INVALID")
				}
			default:
				return failure("CAPACITY_LEDGER_JSON_INVALID")
			}
		}
		return nil
	}
	if err := visit(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return failure("CAPACITY_LEDGER_JSON_TRAILING")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return failure("CAPACITY_LEDGER_SCHEMA_REJECTED")
	}
	return nil
}

func readRegular(path string, maximum int64) ([]byte, error) {
	before, err := checkedPath(path, false)
	if err != nil {
		return nil, err
	}
	if before.Size() < 0 || before.Size() > maximum {
		return nil, failure("CAPACITY_METADATA_SIZE_LIMIT")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, failure("CAPACITY_LOCAL_READ_FAILED")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, failure("CAPACITY_FILE_CHANGED")
	}
	if _, _, err = fileFacts(f); err != nil {
		return nil, err
	}
	// The empty process-lock file is verified by handle/size, without reading
	// its locked byte range. Windows rejects that read while another process
	// legitimately owns the advisory lock, including for an empty file.
	var b []byte
	if maximum != 0 {
		b, err = io.ReadAll(io.LimitReader(f, maximum+1))
		if err != nil || int64(len(b)) > maximum {
			return nil, failure("CAPACITY_METADATA_SIZE_LIMIT")
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, failure("CAPACITY_FILE_CHANGED")
	}
	return b, nil
}

func validRelative(name string) bool {
	if name == "" || filepath.IsAbs(name) || filepath.VolumeName(name) != "" || strings.ContainsAny(name, "\\:\x00\r\n") {
		return false
	}
	for _, p := range strings.Split(name, "/") {
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, ".hongai-capacity-") {
			return false
		}
		if os.PathSeparator == '\\' {
			// Avoid Win32 aliases, alternate paths and device names. Relative
			// destinations are literal new files, never device handles.
			if strings.TrimRight(p, ". ") != p {
				return false
			}
			base := strings.ToUpper(strings.SplitN(p, ".", 2)[0])
			if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || (len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9') {
				return false
			}
		}
	}
	return true
}

func checkedDestination(root *os.Root, relative string) error {
	if !validRelative(relative) {
		return failure("CAPACITY_RELATIVE_DESTINATION_REJECTED")
	}
	parts := strings.Split(relative, "/")
	cursor := ""
	for _, part := range parts[:len(parts)-1] {
		if cursor != "" {
			cursor += "/"
		}
		cursor += part
		info, err := root.Lstat(cursor)
		if err != nil || !info.IsDir() || linked(info) {
			return failure("CAPACITY_DESTINATION_PARENT_UNKNOWN_OR_LINKED")
		}
	}
	if _, err := root.Lstat(relative); !os.IsNotExist(err) {
		return failure("CAPACITY_EXISTING_DESTINATION_NOT_OVERWRITTEN")
	}
	return nil
}

func add(a, b uint64) (uint64, error) {
	if ^uint64(0)-a < b {
		return 0, failure("CAPACITY_SIZE_OVERFLOW")
	}
	return a + b, nil
}
func multiply(a, b uint64) (uint64, error) {
	if b != 0 && a > ^uint64(0)/b {
		return 0, failure("CAPACITY_SIZE_OVERFLOW")
	}
	return a * b, nil
}
func round(n, unit uint64) (uint64, error) {
	if unit == 0 || unit > 16<<20 {
		return 0, failure("CAPACITY_ALLOCATION_UNIT_UNKNOWN")
	}
	v, err := add(n, unit-1)
	if err != nil {
		return 0, err
	}
	return v / unit * unit, nil
}
