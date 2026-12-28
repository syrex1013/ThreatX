package traffic

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// SchemaRecord is the minimal captured exchange shape needed for OpenAPI
// inference.
type SchemaRecord struct {
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	RequestHeaders  map[string][]string `json:"request_headers,omitempty"`
	RequestBody     string              `json:"request_body,omitempty"`
	ResponseStatus  int                 `json:"response_status,omitempty"`
	ResponseHeaders map[string][]string `json:"response_headers,omitempty"`
	ResponseBody    string              `json:"response_body,omitempty"`
}

var (
	uuidPathRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexPathRe  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	digitsRe   = regexp.MustCompile(`^\d+$`)
)

func normalizeSchemaPath(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		switch {
		case seg == "":
			continue
		case digitsRe.MatchString(seg):
			segs[i] = "{id}"
		case uuidPathRe.MatchString(seg):
			segs[i] = "{uuid}"
		case hexPathRe.MatchString(seg):
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// InferOpenAPI builds an OpenAPI 3.0.3 document (as a JSON-serializable map)
// from recorded traffic: paths, method, query/path/header parameters, request
// body and response status/content schemas.
func InferOpenAPI(records []SchemaRecord) map[string]any {
	paths := map[string]any{}
	servers := map[string]bool{}
	for _, rec := range records {
		if strings.TrimSpace(rec.URL) == "" {
			continue
		}
		u, err := parseURL(rec.URL)
		if err != nil {
			continue
		}
		if u.Scheme != "" && u.Host != "" {
			servers[u.Scheme+"://"+u.Host] = true
		}
		path := normalizeSchemaPath(u.Path)
		method := strings.ToLower(firstNonEmptyStr(rec.Method, "get"))
		pm, _ := paths[path].(map[string]any)
		if pm == nil {
			pm = map[string]any{}
			paths[path] = pm
		}
		op, _ := pm[method].(map[string]any)
		if op == nil {
			op = map[string]any{
				"summary":    method + " " + path,
				"parameters": []any{},
				"responses":  map[string]any{},
			}
			pm[method] = op
		}
		// Parameters from path + query + custom request headers.
		paramMap := map[string]map[string]any{}
		if existing, ok := op["parameters"].([]any); ok {
			for _, p := range existing {
				if pmap, ok := p.(map[string]any); ok {
					key := fmt.Sprint(pmap["in"]) + ":" + fmt.Sprint(pmap["name"])
					paramMap[key] = pmap
				}
			}
		}
		addParam := func(in, name, typ string) {
			if name == "" || strings.HasPrefix(name, ":") {
				return
			}
			key := in + ":" + name
			if paramMap[key] == nil {
				paramMap[key] = map[string]any{"name": name, "in": in, "required": in == "path", "schema": map[string]any{"type": typ}}
			}
		}
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				addParam("path", strings.Trim(seg, "{}"), "string")
			}
		}
		if u.RawQuery != "" {
			for _, part := range strings.Split(u.RawQuery, "&") {
				k, v, _ := strings.Cut(part, "=")
				if k == "" {
					continue
				}
				typ := "string"
				if digitsRe.MatchString(v) {
					typ = "integer"
				} else if v == "true" || v == "false" {
					typ = "boolean"
				}
				addParam("query", k, typ)
			}
		}
		for h := range rec.RequestHeaders {
			lh := strings.ToLower(h)
			if ignoredSchemaHeaders[lh] || lh == "authorization" || lh == "cookie" {
				continue
			}
			addParam("header", h, "string")
		}
		var params []any
		keys := make([]string, 0, len(paramMap))
		for k := range paramMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			params = append(params, paramMap[k])
		}
		op["parameters"] = params
		if strings.TrimSpace(rec.RequestBody) != "" {
			ct := firstHeaderValue(rec.RequestHeaders, "Content-Type")
			if ct == "" {
				ct = "application/json"
			}
			if strings.Contains(strings.ToLower(ct), "application/json") {
				if body, err := parseJSONBody(rec.RequestBody); err == nil {
					op["requestBody"] = map[string]any{"content": map[string]any{ct: map[string]any{"schema": inferJSONSchema(body)}}}
				} else {
					op["requestBody"] = map[string]any{"content": map[string]any{ct: map[string]any{"schema": map[string]any{"type": "string"}}}}
				}
			} else {
				op["requestBody"] = map[string]any{"content": map[string]any{ct: map[string]any{"schema": map[string]any{"type": "string"}}}}
			}
		}
		status := rec.ResponseStatus
		if status <= 0 {
			status = 200
		}
		statusKey := fmt.Sprintf("%d", status)
		responses, _ := op["responses"].(map[string]any)
		resp := map[string]any{"description": "Observed response"}
		ct := firstHeaderValue(rec.ResponseHeaders, "Content-Type")
		if strings.TrimSpace(rec.ResponseBody) != "" {
			schema := map[string]any{"type": "string"}
			if ct == "" || strings.Contains(strings.ToLower(ct), "json") {
				if body, err := parseJSONBody(rec.ResponseBody); err == nil {
					schema = inferJSONSchema(body)
					if ct == "" {
						ct = "application/json"
					}
				}
			}
			resp["content"] = map[string]any{ct: map[string]any{"schema": schema}}
		}
		if existing, ok := responses[statusKey].(map[string]any); ok {
			// Merge content schema if both observed; keep existing.
			if _, ok := existing["content"]; !ok {
				if rc, ok := resp["content"]; ok {
					existing["content"] = rc
				}
			}
			responses[statusKey] = existing
		} else {
			responses[statusKey] = resp
		}
		op["responses"] = responses
	}
	serverList := make([]string, 0, len(servers))
	for s := range servers {
		serverList = append(serverList, s)
	}
	sort.Strings(serverList)
	doc := map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]any{"title": "Inferred ThreatX surface schema", "version": "1.0.0"},
		"paths":   paths,
	}
	if len(serverList) > 0 {
		var sis []any
		for _, s := range serverList {
			sis = append(sis, map[string]any{"url": s})
		}
		doc["servers"] = sis
	}
	return doc
}

var ignoredSchemaHeaders = map[string]bool{
	"host": true, "connection": true, "content-length": true, "accept-encoding": true,
	"user-agent": true, "accept": true, "accept-language": true, "cache-control": true, "pragma": true,
	"sec-fetch-site": true, "sec-fetch-mode": true, "sec-fetch-dest": true, "upgrade-insecure-requests": true,
}

func firstHeaderValue(h map[string][]string, name string) string {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

func parseURL(raw string) (*urlLike, error) {
	// Minimal URL parser avoiding net/url's refusal of some malformed inputs is not needed.
	return parseURLStd(raw)
}

type urlLike struct {
	Scheme   string
	Host     string
	Path     string
	RawQuery string
}

func parseJSONBody(body string) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return nil, err
	}
	return v, nil
}

func inferJSONSchema(v any) map[string]any {
	return inferJSONSchemaDepth(v, 0)
}

func inferJSONSchemaDepth(v any, depth int) map[string]any {
	if depth > 4 {
		return map[string]any{"type": "object"}
	}
	switch x := v.(type) {
	case nil:
		return map[string]any{"nullable": true}
	case string:
		return map[string]any{"type": "string"}
	case bool:
		return map[string]any{"type": "boolean"}
	case float64:
		if x == float64(int64(x)) {
			return map[string]any{"type": "integer"}
		}
		return map[string]any{"type": "number"}
	case []any:
		s := map[string]any{"type": "array"}
		if len(x) > 0 {
			s["items"] = inferJSONSchemaDepth(x[0], depth+1)
		}
		return s
	case map[string]any:
		props := map[string]any{}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			props[k] = inferJSONSchemaDepth(x[k], depth+1)
		}
		return map[string]any{"type": "object", "properties": props}
	}
	return map[string]any{"type": "string"}
}

// EndpointRef identifies one method+path.
type EndpointRef struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// ParamRef identifies one parameter on an endpoint.
type ParamRef struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	In     string `json:"in"`
	Name   string `json:"name"`
}

// SchemaDiff reports differences between inferred traffic schema and a
// published OpenAPI spec.
type SchemaDiff struct {
	UndocumentedEndpoints []EndpointRef `json:"undocumented_endpoints,omitempty"`
	UnobservedEndpoints   []EndpointRef `json:"unobserved_endpoints,omitempty"`
	UndocumentedParams    []ParamRef    `json:"undocumented_params,omitempty"`
	UnobservedParams      []ParamRef    `json:"unobserved_params,omitempty"`
	ShadowedEndpoints     []EndpointRef `json:"shadowed_endpoints,omitempty"`
	StatusChanges         []string      `json:"status_changes,omitempty"`
}

func extractSpecOps(doc map[string]any) map[string]map[string]map[string]any {
	out := map[string]map[string]map[string]any{}
	paths, _ := doc["paths"].(map[string]any)
	for p, pv := range paths {
		pm, ok := pv.(map[string]any)
		if !ok {
			continue
		}
		out[normalizeSchemaPath(p)] = map[string]map[string]any{}
		for m, ov := range pm {
			ml := strings.ToLower(m)
			switch ml {
			case "get", "post", "put", "patch", "delete", "head", "options":
				if om, ok := ov.(map[string]any); ok {
					out[normalizeSchemaPath(p)][ml] = om
				}
			}
		}
	}
	return out
}

func extractOpParams(op map[string]any) []ParamRef {
	var out []ParamRef
	if ps, ok := op["parameters"].([]any); ok {
		for _, p := range ps {
			if pm, ok := p.(map[string]any); ok {
				in, _ := pm["in"].(string)
				name, _ := pm["name"].(string)
				out = append(out, ParamRef{In: strings.ToLower(in), Name: name})
			}
		}
	}
	// Path template params are implicit in OpenAPI.
	return out
}

// DiffSchemas compares inferred traffic schema against a published OpenAPI
// document (generic map). Undocumented params on a known endpoint also mark
// the endpoint as shadowed.
func DiffSchemas(inferred, published map[string]any) SchemaDiff {
	var d SchemaDiff
	inferOps := extractSpecOps(inferred)
	pubOps := extractSpecOps(published)
	keysOf := func(m map[string]map[string]map[string]any) []string {
		var ks []string
		for p := range m {
			ks = append(ks, p)
		}
		sort.Strings(ks)
		return ks
	}
	shadow := map[string]EndpointRef{}
	for _, p := range keysOf(inferOps) {
		for _, method := range sortedMethods(inferOps[p]) {
			op := inferOps[p][method]
			pop, exists := pubOps[p][method]
			if !exists {
				d.UndocumentedEndpoints = append(d.UndocumentedEndpoints, EndpointRef{Method: method, Path: p})
				continue
			}
			observed := map[string]ParamRef{}
			for _, pr := range extractOpParams(op) {
				pr.Method, pr.Path = method, p
				observed[pr.In+":"+pr.Name] = pr
			}
			documented := map[string]bool{}
			for _, pr := range extractOpParams(pop) {
				documented[pr.In+":"+pr.Name] = true
				if _, ok := observed[pr.In+":"+pr.Name]; !ok {
					pr.Method, pr.Path = method, p
					d.UnobservedParams = append(d.UnobservedParams, pr)
				}
			}
			for _, k := range sortedParamKeys(observed) {
				if !documented[k] {
					pr := observed[k]
					d.UndocumentedParams = append(d.UndocumentedParams, pr)
					shadow[method+" "+p] = EndpointRef{Method: method, Path: p}
				}
			}
			// Response status codes observed but not documented.
			obsResp, _ := op["responses"].(map[string]any)
			pubResp, _ := pop["responses"].(map[string]any)
			for code := range obsResp {
				if _, ok := pubResp[code]; !ok && code != "default" {
					d.StatusChanges = append(d.StatusChanges, fmt.Sprintf("%s %s: undocumented response status %s", strings.ToUpper(method), p, code))
				}
			}
		}
	}
	for _, p := range keysOf(pubOps) {
		for _, method := range sortedMethods(pubOps[p]) {
			if _, ok := inferOps[p][method]; !ok {
				d.UnobservedEndpoints = append(d.UnobservedEndpoints, EndpointRef{Method: method, Path: p})
			}
		}
	}
	for _, ref := range shadow {
		d.ShadowedEndpoints = append(d.ShadowedEndpoints, ref)
	}
	sortEndpointRefs(d.UndocumentedEndpoints)
	sortEndpointRefs(d.UnobservedEndpoints)
	sortEndpointRefs(d.ShadowedEndpoints)
	sort.Slice(d.UndocumentedParams, func(i, j int) bool {
		return paramKey(d.UndocumentedParams[i]) < paramKey(d.UndocumentedParams[j])
	})
	sort.Slice(d.UnobservedParams, func(i, j int) bool {
		return paramKey(d.UnobservedParams[i]) < paramKey(d.UnobservedParams[j])
	})
	sort.Strings(d.StatusChanges)
	return d
}

func sortedMethods(m map[string]map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedParamKeys(m map[string]ParamRef) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortEndpointRefs(xs []EndpointRef) {
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].Path == xs[j].Path {
			return xs[i].Method < xs[j].Method
		}
		return xs[i].Path < xs[j].Path
	})
}

func paramKey(p ParamRef) string {
	return p.Path + " " + p.Method + " " + p.In + ":" + p.Name
}

// TestSpec is a generated test case for undocumented surface/parameters.
type TestSpec struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Reason  string            `json:"reason"`
}

// GenerateTests produces probe requests for undocumented endpoints and
// undocumented ("shadowed") parameters.
func GenerateTests(diff SchemaDiff) []TestSpec {
	var out []TestSpec
	for _, ep := range diff.UndocumentedEndpoints {
		out = append(out, TestSpec{Method: strings.ToUpper(ep.Method), Path: ep.Path, Reason: "undocumented endpoint observed in traffic"})
	}
	for _, pr := range diff.UndocumentedParams {
		t := TestSpec{Method: strings.ToUpper(pr.Method), Path: pr.Path, Reason: fmt.Sprintf("undocumented %s parameter %q", pr.In, pr.Name)}
		switch pr.In {
		case "query":
			t.Query = map[string]string{pr.Name: "threatx_probe"}
		case "header":
			t.Headers = map[string]string{pr.Name: "threatx_probe"}
		}
		out = append(out, t)
	}
	return out
}

func firstNonEmptyStr(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseURLStd(raw string) (*urlLike, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid URL")
	}
	return &urlLike{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawQuery: u.RawQuery}, nil
}
