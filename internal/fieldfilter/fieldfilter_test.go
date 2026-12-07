package fieldfilter

import (
	"reflect"
	"testing"
)

func TestFieldFilter(t *testing.T) {
	parsed := Parse([]string{"id", "feed.title", "a.b", "__proto__.polluted", "constructor.name", "prototype.x"})
	if len(parsed) != 3 {
		t.Fatalf("expected 3 safe fields, got %d", len(parsed))
	}

	// Literal dotted key wins over nested path.
	input := map[string]any{
		"id":    1.0,
		"extra": "drop",
		"a.b":   "literal",
		"a":     map[string]any{"b": "nested"},
		"feed":  map[string]any{"title": "News", "url": "https://example.com"},
	}
	got := Filter(input, parsed)
	want := map[string]any{
		"id":   1.0,
		"a.b":  "literal",
		"feed": map[string]any{"title": "News"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}

	// Miniflux { total, entries } wrapper is preserved while filtering entries.
	wrapped := map[string]any{
		"total": 99.0,
		"entries": []any{
			map[string]any{"id": 10.0, "title": "A", "content": "huge"},
			map[string]any{"id": 11.0, "title": "B", "content": "huge"},
		},
	}
	gotWrapped := Filter(wrapped, Parse([]string{"id", "title"}))
	wantWrapped := map[string]any{
		"total": 99.0,
		"entries": []any{
			map[string]any{"id": 10.0, "title": "A"},
			map[string]any{"id": 11.0, "title": "B"},
		},
	}
	if !reflect.DeepEqual(gotWrapped, wantWrapped) {
		t.Fatalf("got %#v, want %#v", gotWrapped, wantWrapped)
	}
}
