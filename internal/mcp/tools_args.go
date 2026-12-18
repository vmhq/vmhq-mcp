package mcp

import (
	"errors"
	"fmt"
	"math"
)

func stringArg(args map[string]any, key string) (string, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func boolArg(args map[string]any, key string) (bool, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func intArg(args map[string]any, key string) (int, bool, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false, true
	}
	switch n := v.(type) {
	case float64:
		if math.Trunc(n) != n {
			return 0, true, false
		}
		return int(n), true, true
	case int:
		return n, true, true
	case int64:
		return int(n), true, true
	default:
		return 0, true, false
	}
}

func numberArg(args map[string]any, key string) (int, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}

func mapArg(args map[string]any, key string) map[string]any {
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	m, _ := v.(map[string]any)
	return m
}

func stringMapArg(args map[string]any, key string) map[string]string {
	m := mapArg(args, key)
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func stringSliceArg(args map[string]any, key string) []string {
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func isScalarQueryValue(v any) bool {
	switch v.(type) {
	case string, bool, float64, int, int64:
		return true
	}
	return false
}

// validateRequestArgs enforces the argument shapes the JSON schemas advertise
// (and the TypeScript zod schemas used to reject), so malformed values are
// refused instead of being stringified as "<nil>" or "map[...]" or silently
// dropped.
func validateRequestArgs(args map[string]any, withPathParams bool) error {
	if v, ok := args["query"]; ok && v != nil {
		m, isMap := v.(map[string]any)
		if !isMap {
			return errors.New("query must be an object.")
		}
		for name, val := range m {
			if isScalarQueryValue(val) {
				continue
			}
			arr, isArr := val.([]any)
			if !isArr {
				return fmt.Errorf("query.%s must be a string, number, boolean or an array of them.", name)
			}
			for _, item := range arr {
				if !isScalarQueryValue(item) {
					return fmt.Errorf("query.%s must be a string, number, boolean or an array of them.", name)
				}
			}
		}
	}
	if v, ok := args["headers"]; ok && v != nil {
		m, isMap := v.(map[string]any)
		if !isMap {
			return errors.New("headers must be an object.")
		}
		for name, val := range m {
			if _, isStr := val.(string); !isStr {
				return fmt.Errorf("headers.%s must be a string.", name)
			}
		}
	}
	if v, ok := args["fields"]; ok && v != nil {
		arr, isArr := v.([]any)
		if !isArr {
			return errors.New("fields must be an array of strings.")
		}
		for _, item := range arr {
			if _, isStr := item.(string); !isStr {
				return errors.New("fields must be an array of strings.")
			}
		}
	}
	if v, ok := args["maxLength"]; ok && v != nil {
		if _, isNum := numberArg(args, "maxLength"); !isNum {
			return errors.New("maxLength must be a number.")
		}
	}
	if withPathParams {
		if v, ok := args["pathParams"]; ok && v != nil {
			m, isMap := v.(map[string]any)
			if !isMap {
				return errors.New("pathParams must be an object.")
			}
			for name, val := range m {
				switch val.(type) {
				case string, float64, int, int64:
				default:
					return fmt.Errorf("pathParams.%s must be a string or number.", name)
				}
			}
		}
	}
	return nil
}
