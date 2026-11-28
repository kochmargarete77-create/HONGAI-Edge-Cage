package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// The unmodified official v0.3 schema is mirrored with provenance in schema/.
//
//go:embed schema/mcpb-manifest-v0.3.schema.json
var officialSchema []byte

func makeManifest(target, binaryName, version string) map[string]any {
	return map[string]any{
		"manifest_version": "0.3", "name": "hongai-tool-privacy",
		"display_name": "HONG AI Tool Privacy", "version": version,
		"description":      "Privacy bridge for one explicitly selected, previously prepared local stdio MCP server.",
		"long_description": "Uses an existing current-user encrypted binding and approved data directory. Does not scan files, prepare bindings, change Claude configuration, install Claude, replace hardware signals, or control other client traffic. The chosen policy covers only declared supported fields and encodings. The original configured server remains responsible for its own permissions and behavior.",
		"author":           map[string]any{"name": "HONG AI"},
		"server": map[string]any{
			"type": "binary", "entry_point": "server/" + binaryName,
			"mcp_config": map[string]any{
				"command": "${__dirname}/server/" + binaryName,
				"args":    []any{"bridge", "--binding", "${user_config.binding}", "--data-root", "${user_config.data_root}"},
			},
		},
		"compatibility":   map[string]any{"platforms": []any{target}},
		"tools_generated": true,
		"user_config": map[string]any{
			"binding":   map[string]any{"type": "file", "title": "Prepared protected binding", "description": "Select one existing .binding file prepared for this customer account and this approved data root. Do not select a request, policy, or Claude profile.", "required": true, "multiple": false},
			"data_root": map[string]any{"type": "directory", "title": "Approved component data directory", "description": "Select the same existing native-tools data root used to create this binding. It is not a general file-access grant. Bridge audit counts are written here.", "required": true, "multiple": false},
		},
	}
}

// validateOfficialManifest implements the JSON Schema keywords used by the
// mirrored official schema. Unknown keywords fail closed rather than silently
// pretending to implement a general-purpose JSON Schema engine.
func validateOfficialManifest(value any) error {
	var schema map[string]any
	if json.Unmarshal(officialSchema, &schema) != nil {
		return errors.New("OFFICIAL_SCHEMA_UNREADABLE")
	}
	if err := schemaValue(value, schema, schema); err != nil {
		return errors.New("OFFICIAL_MANIFEST_SCHEMA_REJECTED")
	}
	return nil
}

func schemaValue(value any, s, root map[string]any) error {
	for key := range s {
		switch key {
		case "$schema", "description", "type", "properties", "required", "additionalProperties", "items", "enum", "const", "pattern", "minLength", "anyOf", "$ref", "format":
		default:
			return fmt.Errorf("unsupported schema keyword %s", key)
		}
	}
	if ref, ok := s["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "#/") {
			return errors.New("external schema ref")
		}
		var resolved any = root
		for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			p = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
			m, ok := resolved.(map[string]any)
			if !ok {
				return errors.New("schema ref")
			}
			resolved = m[p]
		}
		r, ok := resolved.(map[string]any)
		if !ok {
			return errors.New("schema ref")
		}
		return schemaValue(value, r, root)
	}
	if alternatives, ok := s["anyOf"].([]any); ok {
		matched := false
		for _, candidate := range alternatives {
			if schemaValue(value, candidate.(map[string]any), root) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("no schema alternative")
		}
	}
	if expected, exists := s["const"]; exists && !reflect.DeepEqual(value, expected) {
		return errors.New("schema const")
	}
	if values, ok := s["enum"].([]any); ok {
		found := false
		for _, candidate := range values {
			if reflect.DeepEqual(candidate, value) {
				found = true
			}
		}
		if !found {
			return errors.New("schema enum")
		}
	}
	if kind, ok := s["type"].(string); ok {
		valid := false
		switch kind {
		case "object":
			_, valid = value.(map[string]any)
		case "array":
			_, valid = value.([]any)
		case "string":
			_, valid = value.(string)
		case "boolean":
			_, valid = value.(bool)
		case "number":
			_, valid = value.(float64)
		default:
			return errors.New("schema type unsupported")
		}
		if !valid {
			return errors.New("schema type")
		}
	}
	if text, ok := value.(string); ok {
		if pattern, ok := s["pattern"].(string); ok {
			re, err := regexp.Compile(pattern)
			if err != nil || !re.MatchString(text) {
				return errors.New("schema pattern")
			}
		}
		if n, ok := s["minLength"].(float64); ok && len([]rune(text)) < int(n) {
			return errors.New("schema minLength")
		}
		// Our generated manifest uses no formatted values. Reject instead of
		// treating format as verified if this changes in a future generation.
		if _, exists := s["format"]; exists {
			return errors.New("schema format requires explicit implementation")
		}
	}
	if object, ok := value.(map[string]any); ok {
		if required, ok := s["required"].([]any); ok {
			for _, key := range required {
				if _, exists := object[key.(string)]; !exists {
					return errors.New("schema required")
				}
			}
		}
		properties, _ := s["properties"].(map[string]any)
		for key, child := range object {
			if prop, exists := properties[key]; exists {
				if err := schemaValue(child, prop.(map[string]any), root); err != nil {
					return err
				}
				continue
			}
			if extra, exists := s["additionalProperties"]; exists {
				switch v := extra.(type) {
				case bool:
					if !v {
						return errors.New("schema additional property")
					}
				case map[string]any:
					if err := schemaValue(child, v, root); err != nil {
						return err
					}
				default:
					return errors.New("schema additional property unsupported")
				}
			}
		}
	}
	if array, ok := value.([]any); ok {
		if item, exists := s["items"].(map[string]any); exists {
			for _, child := range array {
				if err := schemaValue(child, item, root); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
