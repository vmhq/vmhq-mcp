package openapi

import (
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/services"
)

func TestGenerateSpecEnabledServices(t *testing.T) {
	spec := GenerateSpec([]services.ServiceDefinition{{ID: services.ServiceMiniflux, Title: "Miniflux"}}, "https://mcp.example/")
	if spec.Servers[0]["url"] != "https://mcp.example" || len(spec.Tags) != 1 {
		t.Fatal("unexpected servers or tags")
	}
	for path := range spec.Paths {
		if !strings.HasPrefix(path, "/miniflux/") {
			t.Errorf("disabled service in spec: %s", path)
		}
	}
	get := spec.Paths["/miniflux/v1/entries/{entryID}"]["get"]
	if get.OperationID != "miniflux_get_entry" || len(get.Parameters) != 1 || get.Parameters[0].Name != "entryID" || !get.Parameters[0].Required || get.Parameters[0].In != "path" {
		t.Errorf("entry parameter missing: %+v", get)
	}
	entries := spec.Paths["/miniflux/v1/entries"]
	if entries["put"].RequestBody == nil || len(entries["get"].Parameters) == 0 {
		t.Fatal("missing request body or query parameters")
	}
	if empty := GenerateSpec(nil, ""); len(empty.Paths) != 0 || empty.Servers[0]["url"] != "/" {
		t.Fatal("unexpected empty catalog")
	}
}

func TestSwaggerEscapesURL(t *testing.T) {
	html := RenderSwaggerUI("https://mcp.example/</script><script>test</script>")
	if strings.Contains(html, "<script>test") || !strings.Contains(html, `\u003c/script`) {
		t.Fatal("expected escaped URL in inline script")
	}
}
