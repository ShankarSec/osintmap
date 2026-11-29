package apiv2

import "strings"

// OpenAPISpec builds the versioned API contract from the endpoint catalogue so
// documentation cannot drift from routing.
func OpenAPISpec() map[string]any {
	params := []any{
		param("page", "query", "integer", "Page number (1-based)"),
		param("per_page", "query", "integer", "Rows per page (1-200, default 25)"),
		param("sort", "query", "string", "Sort field"),
		param("order", "query", "string", "asc or desc"),
		param("q", "query", "string", "Free-text search across all fields"),
		param("from", "query", "string", "Start of time range (RFC 3339)"),
		param("to", "query", "string", "End of time range (RFC 3339)"),
		param("min_risk", "query", "number", "Minimum risk score"),
		param("max_risk", "query", "number", "Maximum risk score"),
		param("case_id", "query", "string", "Restrict to a case"),
		param("campaign_id", "query", "string", "Restrict to a campaign"),
	}
	paths := map[string]any{}
	for _, e := range Endpoints {
		summary := "Read the " + e + " collection"
		if e == "health" {
			summary = "API health status"
		}
		paths["/api/v2/"+e] = map[string]any{
			"get": map[string]any{
				"summary":    summary,
				"tags":       []string{e},
				"parameters": params,
				"responses": map[string]any{
					"200": map[string]any{
						"description": "Versioned envelope with data and pagination metadata",
						"content": map[string]any{"application/json": map[string]any{
							"schema": map[string]any{"$ref": "#/components/schemas/Response"},
						}},
					},
					"400": map[string]any{"description": "Invalid query", "content": errorContent()},
					"404": map[string]any{"description": "Unknown endpoint", "content": errorContent()},
					"405": map[string]any{"description": "Method not allowed (v2 is read-only)", "content": errorContent()},
					"500": map[string]any{"description": "Collection failed", "content": errorContent()},
					"503": map[string]any{"description": "Provider not configured", "content": errorContent()},
				},
			},
		}
	}
	paths["/api/v2/openapi.json"] = map[string]any{
		"get": map[string]any{"summary": "This OpenAPI document", "responses": map[string]any{
			"200": map[string]any{"description": "OpenAPI 3.0 document"},
		}},
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title": "OSINTMAP API", "version": APIVersion,
			"description": "Read-only, versioned API over an offline investigation workspace. All indicators are defanged.",
		},
		"servers": []any{map[string]any{"url": "http://127.0.0.1:8787"}},
		"paths":   paths,
		"components": map[string]any{
			"schemas":         Schemas(),
			"securitySchemes": map[string]any{},
			"parameters": map[string]any{
				"filterField": map[string]any{
					"name": "filter.<field>", "in": "query", "required": false,
					"description": "Exact case-insensitive filter on any row field, e.g. filter.verdict=Suspicious",
					"schema":      map[string]any{"type": "string"},
				},
			},
		},
		"tags": endpointTags(),
	}
}

func param(name, in, typ, desc string) map[string]any {
	return map[string]any{
		"name": name, "in": in, "required": false,
		"description": desc,
		"schema":      map[string]any{"type": typ},
	}
}

func errorContent() map[string]any {
	return map[string]any{"application/json": map[string]any{
		"schema": map[string]any{"$ref": "#/components/schemas/Error"},
	}}
}

func endpointTags() []any {
	out := make([]any, 0, len(Endpoints))
	for _, e := range Endpoints {
		out = append(out, map[string]any{"name": e})
	}
	return out
}

// Schemas returns the JSON Schema components for the v2 contract.
func Schemas() map[string]any {
	return map[string]any{
		"Record": map[string]any{
			"type": "object", "additionalProperties": true,
			"description": "A versioned project row. Indicator strings are defanged.",
		},
		"Response": map[string]any{
			"type":     "object",
			"required": []string{"success", "data", "meta"},
			"properties": map[string]any{
				"success": map[string]any{"type": "boolean"},
				"data":    map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Record"}},
				"meta":    map[string]any{"$ref": "#/components/schemas/Meta"},
			},
		},
		"Meta": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"version":  map[string]any{"type": "string"},
				"page":     map[string]any{"type": "integer"},
				"per_page": map[string]any{"type": "integer"},
				"total":    map[string]any{"type": "integer"},
				"pages":    map[string]any{"type": "integer"},
				"filtered": map[string]any{"type": "boolean"},
			},
		},
		"Error": map[string]any{
			"type":     "object",
			"required": []string{"success", "error_code", "message"},
			"properties": map[string]any{
				"success":    map[string]any{"type": "boolean", "enum": []bool{false}},
				"error_code": map[string]any{"type": "string"},
				"message":    map[string]any{"type": "string"},
			},
		},
		"Query": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"page":     map[string]any{"type": "integer", "default": 1},
				"per_page": map[string]any{"type": "integer", "default": 25, "maximum": 200},
				"sort":     map[string]any{"type": "string", "default": "id"},
				"order":    map[string]any{"type": "string", "enum": []string{"asc", "desc"}},
				"q":        map[string]any{"type": "string"},
			},
		},
	}
}

// The docs page uses same-origin external CSS and JS: the dashboard's strict
// CSP has script-src 'self' and style-src 'self' with no inline allowance, so
// inline <style>/<script> would be blocked and the page would render empty.
const docsCSS = "body{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf7;margin:2rem}" +
	"code{background:#16213a;padding:.2rem .4rem;border-radius:4px}li{margin:.4rem 0}"

// DocsJS is generated with the endpoint catalogue included so the browser
// never needs an inline script. It builds DOM nodes with textContent only.
func DocsJS() string {
	return "(function(){var l=document.getElementById('eps');['" + strings.Join(Endpoints, "','") +
		"'].forEach(function(e){var li=document.createElement('li');var a=document.createElement('a');" +
		"a.href='/api/v2/'+e;a.textContent='/api/v2/'+e;li.appendChild(a);l.appendChild(li);});})();"
}

// SwaggerHTML is a self-contained documentation page: no CDN, no innerHTML.
// Its CSS and JS are served from same-origin paths to satisfy the strict CSP.
func SwaggerHTML() string {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	b.WriteString("<title>OSINTMAP API v2</title><link rel=\"stylesheet\" href=\"/api/v2/docs.css\"></head><body>")
	b.WriteString("<h1>OSINTMAP API v2</h1><p>Read-only versioned API. <a href='/api/v2/openapi.json'>OpenAPI document</a>.</p><ul id='eps'></ul>")
	b.WriteString("<script src=\"/api/v2/docs.js\"></script></body></html>")
	return b.String()
}
