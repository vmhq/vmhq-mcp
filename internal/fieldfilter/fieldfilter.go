// Package fieldfilter implements dotted-path JSON field projection with
// prototype-pollution guards and Miniflux { total, entries } awareness.
package fieldfilter

import "strings"

// ParsedField is a field name split into path segments.
type ParsedField struct {
	Raw  string
	Path []string
}

var forbiddenSegments = map[string]struct{}{
	"__proto__":   {},
	"constructor": {},
	"prototype":   {},
}

// Parse splits field paths on "." and drops any path containing forbidden segments.
func Parse(fields []string) []ParsedField {
	out := make([]ParsedField, 0, len(fields))
	for _, field := range fields {
		parts := strings.Split(field, ".")
		forbidden := false
		for _, seg := range parts {
			if _, bad := forbiddenSegments[seg]; bad {
				forbidden = true
				break
			}
		}
		if !forbidden {
			out = append(out, ParsedField{Raw: field, Path: parts})
		}
	}
	return out
}

func getByPath(record map[string]any, path []string) (any, bool) {
	var current any = record
	for _, key := range path {
		obj, ok := current.(map[string]any)
		if !ok || obj == nil {
			return nil, false
		}
		val, exists := obj[key]
		if !exists {
			return nil, false
		}
		current = val
	}
	return current, true
}

func setByPath(target map[string]any, path []string, value any) {
	current := target
	for i := 0; i < len(path)-1; i++ {
		key := path[i]
		next, ok := current[key].(map[string]any)
		if !ok || next == nil {
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
}

func isJSONNumber(v any) bool {
	switch v.(type) {
	case float64, float32, int, int64, int32, uint, uint64, uint32:
		return true
	default:
		return false
	}
}

// Filter projects parsedFields onto decoded JSON data (slices, maps, or primitives).
func Filter(data any, parsedFields []ParsedField) any {
	switch typed := data.(type) {
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = Filter(item, parsedFields)
		}
		return out
	case map[string]any:
		if typed == nil {
			return nil
		}
		// Miniflux entry lists are wrapped as {total, entries: [...]}.
		if entries, ok := typed["entries"].([]any); ok {
			if total, ok := typed["total"]; ok && isJSONNumber(total) {
				return map[string]any{
					"total":   total,
					"entries": Filter(entries, parsedFields),
				}
			}
		}

		filtered := make(map[string]any, len(parsedFields))
		for _, pf := range parsedFields {
			// Literal key first (supports top-level keys containing dots).
			if val, exists := typed[pf.Raw]; exists {
				filtered[pf.Raw] = val
				continue
			}
			if val, found := getByPath(typed, pf.Path); found {
				setByPath(filtered, pf.Path, val)
			}
		}
		return filtered
	default:
		return data
	}
}
