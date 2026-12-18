// Package openapi generates an OpenAPI 3.0.3 document for enabled services
// and renders the SRI-pinned Swagger UI page.
package openapi

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/services"
)

// SwaggerUICSP is the Content-Security-Policy header served on /docs.
const SwaggerUICSP = "default-src 'none'; " +
	"script-src 'self' https://unpkg.com 'unsafe-inline'; " +
	"style-src 'self' https://unpkg.com 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self' data:; " +
	"connect-src 'self'; " +
	"base-uri 'none'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'"

type parameter struct {
	Name     string         `json:"name"`
	In       string         `json:"in"`
	Required bool           `json:"required"`
	Schema   map[string]any `json:"schema"`
}

type operation struct {
	OperationID string         `json:"operationId"`
	Summary     string         `json:"summary"`
	Tags        []string       `json:"tags"`
	Parameters  []parameter    `json:"parameters"`
	Responses   map[string]any `json:"responses"`
	Description string         `json:"description,omitempty"`
	RequestBody map[string]any `json:"requestBody,omitempty"`
}

type tagItem struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Spec represents the generated OpenAPI 3.0.3 specification.
type Spec struct {
	OpenAPI string                          `json:"openapi"`
	Info    map[string]string               `json:"info"`
	Servers []map[string]string             `json:"servers"`
	Tags    []tagItem                       `json:"tags"`
	Paths   map[string]map[string]operation `json:"paths"`
}

var pathParamRe = regexp.MustCompile(`\{([^}]+)\}`)

// GenerateSpec builds the OpenAPI 3.0.3 specification for the configured services.
func GenerateSpec(svcs []services.ServiceDefinition, publicURL string) Spec {
	paths := make(map[string]map[string]operation)
	tags := make([]tagItem, 0, len(svcs))

	for _, svc := range svcs {
		cat, ok := services.CatalogFor(svc.ID)
		if !ok {
			continue
		}

		tags = append(tags, tagItem{
			Name:        svc.Title,
			Description: fmt.Sprintf("%s - %s", cat.Title, cat.DocsURL),
		})

		for _, ep := range cat.Endpoints {
			openAPIPath := fmt.Sprintf("/%s%s", svc.ID, ep.Path)
			if _, exists := paths[openAPIPath]; !exists {
				paths[openAPIPath] = make(map[string]operation)
			}

			params := make([]parameter, 0)
			for _, m := range pathParamRe.FindAllStringSubmatch(ep.Path, -1) {
				params = append(params, parameter{
					Name:     m[1],
					In:       "path",
					Required: true,
					Schema:   map[string]any{"type": "string"},
				})
			}
			for _, qp := range ep.Query {
				params = append(params, parameter{
					Name:     qp,
					In:       "query",
					Required: false,
					Schema:   map[string]any{"type": "string"},
				})
			}

			op := operation{
				OperationID: fmt.Sprintf("%s_%s", svc.ID, ep.OperationID),
				Summary:     ep.Summary,
				Tags:        []string{svc.Title},
				Parameters:  params,
				Responses: map[string]any{
					"200": map[string]any{
						"description": "Successful response",
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"type": "object"},
							},
						},
					},
				},
				Description: ep.Notes,
			}

			if ep.Body != "" && (ep.Method == services.MethodPOST || ep.Method == services.MethodPUT || ep.Method == services.MethodPATCH) {
				op.RequestBody = map[string]any{
					"content": map[string]any{
						"application/json": map[string]any{
							"schema": map[string]any{
								"type":        "object",
								"description": ep.Body,
							},
						},
					},
				}
			}

			paths[openAPIPath][strings.ToLower(string(ep.Method))] = op
		}
	}

	serverURL := "/"
	if publicURL != "" {
		serverURL = strings.TrimRight(publicURL, "/")
	}

	return Spec{
		OpenAPI: "3.0.3",
		Info: map[string]string{
			"title":       "vmhq-mcp API Catalog",
			"version":     "0.1.0",
			"description": "Auto-generated OpenAPI specification for the configured MCP services.",
		},
		Servers: []map[string]string{{"url": serverURL}},
		Tags:    tags,
		Paths:   paths,
	}
}

// RenderSwaggerUI renders the SRI-pinned Swagger UI HTML page pointing at openAPIURL.
func RenderSwaggerUI(openAPIURL string) string {
	urlJSON, _ := json.Marshal(openAPIURL)
	// Escape "<" so an adversarial URL can never terminate the inline <script>.
	safeURL := strings.ReplaceAll(string(urlJSON), "<", `\u003c`)
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Swagger UI - vmhq-mcp</title>
  <link
    rel="stylesheet"
    href="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui.css"
    integrity="sha384-+yyzNgM3K92sROwsXxYCxaiLWxWJ0G+v/9A+qIZ2rgefKgkdcmJI+L601cqPD/Ut"
    crossorigin="anonymous"
  />
  <style>
    body { margin: 0; padding: 0; }
    .swagger-ui .topbar { display: none; }
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script
    src="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui-bundle.js"
    integrity="sha384-qn5tagrAjZi8cSmvZ+k3zk4+eDEEUcP9myuR2J6V+/H6rne++v6ChO7EeHAEzqxQ"
    crossorigin="anonymous"
  ></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({
        url: %s,
        dom_id: '#swagger-ui',
        deepLinking: true,
        presets: [
          SwaggerUIBundle.presets.apis,
          SwaggerUIBundle.SwaggerUIStandalonePreset
        ],
      });
    };
  </script>
</body>
</html>`, safeURL)
}
