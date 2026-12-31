package tool

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// CoerceInput repairs the cheap, unambiguous type mismatches that LLM tool
// calls routinely produce before schema validation: a numeric string where an
// integer is expected, "true"/"false" where a boolean is expected, a single
// value where an array is expected, a JSON-encoded string where an object is
// expected and vice versa. It never guesses on values: anything it cannot
// convert is left untouched for ValidateInput to reject with a clear error.
func CoerceInput(schema map[string]any, raw json.RawMessage) json.RawMessage {
	if schema == nil || len(raw) == 0 {
		return raw
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	out, changed := coerceValue(schema, v)
	if !changed {
		return raw
	}
	b, err := json.Marshal(out)
	if err != nil {
		return raw
	}
	return b
}

func coerceValue(schema map[string]any, v any) (any, bool) {
	typ, _ := schema["type"].(string)
	switch typ {
	case "object":
		switch t := v.(type) {
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(t), &m) == nil {
				c, _ := coerceObject(schema, m)
				return c, true // type conversion happened even if no nested field changed
			}
		case map[string]any:
			return coerceObject(schema, t)
		}
	case "array":
		if items, ok := schema["items"].(map[string]any); ok {
			if arr, ok := v.([]any); ok {
				changed := false
				out := make([]any, len(arr))
				for i, el := range arr {
					c, ch := coerceValue(items, el)
					out[i] = c
					changed = changed || ch
				}
				if changed {
					return out, true
				}
				return v, false
			}
			// A single scalar where an array is expected: wrap it if it already
			// satisfies the item schema.
			if c, _ := coerceValue(items, v); validateValue(items, c, "") == nil {
				return []any{c}, true
			}
		}
	case "string":
		switch t := v.(type) {
		case float64, bool:
			return fmt.Sprintf("%v", t), true
		case map[string]any, []any:
			if b, err := json.Marshal(t); err == nil {
				return string(b), true
			}
		}
	case "integer":
		if str, ok := v.(string); ok {
			var f float64
			if _, err := fmt.Sscanf(strings.TrimSpace(str), "%g", &f); err == nil && f == float64(int64(f)) {
				return f, true
			}
		}
	case "number":
		if str, ok := v.(string); ok {
			var f float64
			if _, err := fmt.Sscanf(strings.TrimSpace(str), "%g", &f); err == nil {
				return f, true
			}
		}
	case "boolean":
		if str, ok := v.(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "true", "1", "yes":
				return true, true
			case "false", "0", "no":
				return false, true
			}
		}
	}
	return v, false
}

func coerceObject(schema map[string]any, m map[string]any) (any, bool) {
	props, _ := schema["properties"].(map[string]any)
	changed := false
	for key, val := range m {
		ps, ok := props[key].(map[string]any)
		if !ok {
			continue
		}
		c, ch := coerceValue(ps, val)
		if ch {
			m[key] = c
			changed = true
		}
	}
	return m, changed
}

// SchemaHint renders a compact, model-readable description of the expected
// properties and their types, used to make a schema rejection a one-shot repair
// prompt instead of a bare error.
func SchemaHint(schema map[string]any) string {
	if schema == nil {
		return ""
	}
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return ""
	}
	req := toStrings(schema["required"])
	reqSet := map[string]bool{}
	for _, r := range req {
		reqSet[r] = true
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		ps, _ := props[k].(map[string]any)
		typ, _ := ps["type"].(string)
		if typ == "array" {
			if items, ok := ps["items"].(map[string]any); ok {
				if it, _ := items["type"].(string); it != "" {
					typ = "array<" + it + ">"
				}
			}
		}
		if typ == "" {
			typ = "any"
		}
		label := k + ": " + typ
		if reqSet[k] {
			label += " (required)"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

// ValidateInput checks a raw JSON input against a minimal subset of JSON Schema
// sufficient for tool inputs: object type, required properties, and per-property
// primitive type checks (string/number/integer/boolean/array/object). It never
// panics; a non-nil error means the input is invalid (FR-04.5, NFR-07).
func ValidateInput(schema map[string]any, raw json.RawMessage) error {
	if schema == nil {
		return nil
	}
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	return validateValue(schema, v, "")
}

func validateValue(schema map[string]any, v any, path string) error {
	typ, _ := schema["type"].(string)
	switch typ {
	case "object", "":
		m, ok := v.(map[string]any)
		if !ok {
			if typ == "" {
				return nil
			}
			return fmt.Errorf("%s: expected object", at(path))
		}
		for _, req := range toStrings(schema["required"]) {
			if _, present := m[req]; !present {
				return fmt.Errorf("%s: missing required property %q", at(path), req)
			}
		}
		props, _ := schema["properties"].(map[string]any)
		for key, val := range m {
			ps, ok := props[key].(map[string]any)
			if !ok {
				continue // unknown property — tolerate
			}
			if err := validateValue(ps, val, join(path, key)); err != nil {
				return err
			}
		}
	case "string":
		if _, ok := v.(string); !ok {
			return fmt.Errorf("%s: expected string", at(path))
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			return fmt.Errorf("%s: expected integer", at(path))
		}
	case "number":
		if _, ok := v.(float64); !ok {
			return fmt.Errorf("%s: expected number", at(path))
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", at(path))
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", at(path))
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range arr {
				if err := validateValue(items, el, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func at(path string) string {
	if path == "" {
		return "input"
	}
	return strings.TrimPrefix(path, ".")
}
