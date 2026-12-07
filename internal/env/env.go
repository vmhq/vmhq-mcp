// Package env provides side-effect-free helpers for parsing common environment
// variable shapes.
package env

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

// Reader abstracts environment lookups so callers and tests can inject custom
// env maps without mutating process state.
type Reader func(name string, fallback ...string) string

// DefaultReader reads from os.Getenv with an optional fallback when empty/unset.
func DefaultReader(name string, fallback ...string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	if len(fallback) > 0 {
		return fallback[0]
	}
	return ""
}

// ReadPositiveNumber parses a positive finite float64 from an env var.
func ReadPositiveNumber(name string, fallback float64, unitLabel string) (float64, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}

	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 {
		if unitLabel != "" {
			return 0, fmt.Errorf("%s must be a positive number of %s.", name, unitLabel)
		}
		return 0, fmt.Errorf("%s must be a positive number.", name)
	}
	return value, nil
}

// ReadPositiveInt parses a positive integer from an env var.
func ReadPositiveInt(name string, fallback int, unitLabel string) (int, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}

	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 {
		if unitLabel != "" {
			return 0, fmt.Errorf("%s must be a positive number of %s.", name, unitLabel)
		}
		return 0, fmt.Errorf("%s must be a positive number.", name)
	}
	return int(value), nil
}

// ReadNonNegativeInt parses a non-negative number (0 allowed) from an env var.
func ReadNonNegativeInt(name string, fallback int) (int, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}

	value, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0, fmt.Errorf("%s must be a non-negative number.", name)
	}
	return int(math.Trunc(value)), nil
}

// ReadBoolean parses true/1/yes/on and false/0/no/off (case-insensitive).
// Empty/unset returns defaultValue; invalid values return an error.
func ReadBoolean(name string, defaultValue bool, reader Reader) (bool, error) {
	if reader == nil {
		reader = DefaultReader
	}
	trimmed := strings.TrimSpace(reader(name))
	if trimmed == "" {
		return defaultValue, nil
	}

	switch strings.ToLower(trimmed) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean (true/false/1/0). Got: %s", name, trimmed)
	}
}

// ReadCSV splits a comma-separated env var, trimming entries and skipping empty ones.
func ReadCSV(name string, lowercase bool) []string {
	raw := os.Getenv(name)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, entry := range parts {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if lowercase {
			trimmed = strings.ToLower(trimmed)
		}
		out = append(out, trimmed)
	}
	return out
}
