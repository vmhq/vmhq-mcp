package env

import (
	"slices"
	"testing"
)

func TestReadBoolean(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{" TRUE ", true}, {"1", true}, {"Yes", true}, {"on", true},
		{"False", false}, {"0", false}, {" no ", false}, {"OFF", false},
	} {
		t.Setenv("TEST_FLAG", tc.raw)
		got, err := ReadBoolean("TEST_FLAG", !tc.want, nil)
		if err != nil || got != tc.want {
			t.Errorf("%q: got %v, %v", tc.raw, got, err)
		}
	}
	t.Setenv("TEST_FLAG", "")
	if got, err := ReadBoolean("TEST_FLAG", true, nil); err != nil || !got {
		t.Fatal("empty flag lost its default")
	}
	if _, err := ReadBoolean("TEST_FLAG", true, func(string, ...string) string { return "unknown" }); err == nil {
		t.Fatal("invalid flag accepted")
	}
}

func TestReadNumbers(t *testing.T) {
	const key = "TEST_LIMIT"
	for _, raw := range []string{"-1", "NaN", "Inf", "bad"} {
		t.Setenv(key, raw)
		if _, err := ReadPositiveNumber(key, 1, "seconds"); err == nil {
			t.Errorf("accepted %q as positive number", raw)
		}
		if _, err := ReadPositiveInt(key, 1, ""); err == nil {
			t.Errorf("accepted %q as positive integer", raw)
		}
		if _, err := ReadNonNegativeInt(key, 1); err == nil {
			t.Errorf("accepted %q as non-negative integer", raw)
		}
	}
	t.Setenv(key, "0")
	if got, err := ReadNonNegativeInt(key, 1); err != nil || got != 0 {
		t.Fatal("zero should disable the limit")
	}
	if _, err := ReadPositiveInt(key, 1, "seconds"); err == nil {
		t.Fatal("zero should fail for a positive limit")
	}
	t.Setenv(key, "")
	if got, err := ReadPositiveInt(key, 60, "seconds"); err != nil || got != 60 {
		t.Fatal("missing fallback")
	}
	t.Setenv(key, "1.5")
	if got, err := ReadPositiveNumber(key, 1, "seconds"); err != nil || got != 1.5 {
		t.Fatal("lost fractional seconds")
	}
}

func TestReadCSV(t *testing.T) {
	t.Setenv("TEST_HOSTS", " Example.COM, , node.local,")
	if got := ReadCSV("TEST_HOSTS", true); !slices.Equal(got, []string{"example.com", "node.local"}) {
		t.Fatalf("unexpected hosts: %v", got)
	}
}
