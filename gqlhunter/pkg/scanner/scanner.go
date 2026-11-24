package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bugbounty-tools/gqlhunter/pkg/client"
	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

const (
	SafeAliasOverloadCount = 110
	SafeFieldDupCount      = 500
	SafeDirectiveDupCount  = 60
	SafeBatchSize          = 12
	SafeAliasPressure      = 50
	SafeFragmentPressure   = 50
	SafeDepth              = 6
)

var wafBlockHints = []string{
	"access denied", "forbidden", "not allowed", "blocked", "captcha",
	"cloudflare", "akamai", "imperva", "web application firewall",
}

var mitigationHints = []string{
	"maximum query", "complexity", "cost", "depth", "throttle",
	"rate limit", "too many", "not supported",
}

var severityOrderPrefix = map[string]string{
	"HIGH":   "1-HIGH",
	"MEDIUM": "2-MEDIUM",
	"LOW":    "3-LOW",
}

var nonAlphaNumRegex = regexp.MustCompile(`[^a-zA-Z0-9\-_\.]`)
var suggestQuoteRegex = regexp.MustCompile(`Did you mean "(.*?)"`)

// Scanner runs the full davidfortytwo/graphql-scanner suite + upgraded checks
type Scanner struct {
	Client      *client.GQLClient
	Opts        *types.Options
	EvidenceDir string
}

// NewScanner initializes a Scanner instance
func NewScanner(c *client.GQLClient, opts *types.Options) *Scanner {
	evDir := "evidence"
	if opts != nil && opts.EvidenceDir != "" {
		evDir = opts.EvidenceDir
	}
	return &Scanner{
		Client:      c,
		Opts:        opts,
		EvidenceDir: evDir,
	}
}

// RunFullSuite executes all 20 GraphQL security checks with live verification & evidence persistence
func (s *Scanner) RunFullSuite(ep types.DiscoveredEndpoint, introspected bool, bypassMethod string, suggestedFields []string) []types.VulnFinding {
	var findings []types.VulnFinding
	target := ep.EndpointURL
	noColor := s.Opts != nil && s.Opts.NoColor

	fmt.Printf("\n%s\n", colorize(noColor, "\033[36m\033[1m", fmt.Sprintf("[*] Starting GraphQL Security & Misconfiguration Checks against: %s", target)))
	fmt.Printf("%s\n", colorize(noColor, "\033[36m", "    Full test suite (safe defaults) + Verification & Smart FP Triage: ENABLED"))

	// 1. Core visibility / Schema controls
	introOK := s.checkIntrospection(target, &findings)
	if introOK || introspected {
		s.checkCircularIntrospection(target, &findings)
	}
	s.checkIntrospectionBypass(target, &findings)
	s.checkSuggestiveErrors(target, suggestedFields, &findings)
	s.checkDeprecatedFields(target, &findings)

	// 2. Transport & perimeter controls
	s.checkGETSupport(target, &findings)
	s.checkPostURLEncoded(target, &findings)
	s.checkCORS(target, &findings)
	s.checkStacktraceLeak(target, &findings)

	// 3. Resource pressure (safe defaults)
	s.checkAliasPressure(target, SafeAliasPressure, &findings)
	s.checkFragmentExplosion(target, SafeFragmentPressure, &findings)
	s.checkDeeplyNested(target, SafeDepth, &findings)
	s.checkBatchingIsolation(target, SafeBatchSize, &findings)

	// 4. Feature flags / Dev surfaces
	s.checkDeferStream(target, &findings)
	s.checkDevUIExposure(target, ep.IDEType, &findings)

	// 5. Schema / Data breadth probes
	s.checkResourceRequest(target, "User", &findings)
	s.checkDirectiveLimit(target, &findings)

	// 6. Overload checks (aligned with graphql-cop & davidfortytwo/graphql-scanner)
	s.checkAliasOverloadingHigh(target, SafeAliasOverloadCount, &findings)
	s.checkFieldDuplication(target, SafeFieldDupCount, &findings)
	s.checkDirectiveOverloading(target, SafeDirectiveDupCount, &findings)

	// Print Summary
	var high, med, low, info int
	for _, f := range findings {
		switch f.Severity {
		case "HIGH":
			high++
		case "MEDIUM":
			med++
		case "LOW":
			low++
		case "INFO":
			info++
		}
	}
	fmt.Printf("\n%s\n", colorize(noColor, "\033[35m\033[1m", "=== Vulnerability Scan Summary ==="))
	fmt.Printf("%s\n", colorize(noColor, "\033[35m\033[1m", fmt.Sprintf("HIGH: %d   MEDIUM: %d   LOW: %d   INFO: %d", high, med, low, info)))
	fmt.Printf("%s\n", colorize(noColor, "\033[36m", fmt.Sprintf("Verified LOW/MEDIUM/HIGH findings written to ./%s/ (with redacted credentials).", s.EvidenceDir)))

	return findings
}

// --- Individual Checks (Upgraded from davidfortytwo/graphql-scanner) ---

func (s *Scanner) checkIntrospection(url string, findings *[]types.VulnFinding) bool {
	name := "Introspection enabled"
	payload := map[string]interface{}{"query": "{ __schema { types { name } } }"}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err != nil || resp == nil {
		s.printResult(true, "Introspection appears disabled or unreachable")
		return false
	}

	if (resp.StatusCode == 401 || resp.StatusCode == 403) && !strings.Contains(resp.Body, "__schema") {
		fmt.Printf("%s\n", colorize(s.noCol(), "\033[33m", fmt.Sprintf("[!] Introspection request blocked by edge/auth (HTTP %d)", resp.StatusCode)))
		s.reportFinding(findings, "GQL-001", name, "INFO", resp.StatusCode, resp.Duration.Seconds(),
			"Introspection query blocked by authentication or edge firewall.",
			map[string]interface{}{"blocked": true, "http_status": resp.StatusCode}, resp.Body, "", "", "", nil, nil,
			"Ensure introspection remains disabled in production for unauthenticated and standard users.")
		return false
	}

	var parsed map[string]interface{}
	if json.Unmarshal(resp.RawBytes, &parsed) == nil {
		if dataMap, ok := parsed["data"].(map[string]interface{}); ok && dataMap["__schema"] != nil {
			s.printResult(false, fmt.Sprintf("%s at %s", name, url))
			sampleTypes := extractSampleTypeNames(dataMap["__schema"])
			frag := "Types (sample): " + strings.Join(sampleTypes, ", ")
			verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
			redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)

			s.reportFinding(findings, "GQL-001", name, "LOW", resp.StatusCode, resp.Duration.Seconds(),
				"GraphQL introspection is enabled, exposing the entire API schema, queries, mutations, and types.",
				map[string]interface{}{"schema_sample": sampleTypes},
				prettyJSON(resp.RawBytes), frag, verifyCurl, redactedCurl,
				func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
				[]string{"__schema"},
				"Disable GraphQL introspection in production environments.")
			return true
		}
	}

	s.printResult(true, "Introspection appears disabled or not exposed")
	return false
}

func (s *Scanner) checkCircularIntrospection(url string, findings *[]types.VulnFinding) {
	name := "Circular introspection"
	query := `{ __type(name: "Query") { name fields { name type { name kind ofType { name kind ofType { name kind ofType { name kind } } } } } } }`
	payload := map[string]interface{}{"query": query}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && strings.Contains(resp.Body, `"__type"`) && strings.Contains(resp.Body, `"fields"`) {
		s.printResult(false, fmt.Sprintf("%s vulnerability found at %s", name, url))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-002", name, "HIGH", resp.StatusCode, resp.Duration.Seconds(),
			"Recursive/circular introspection on __type and nested ofType references is allowed without depth restriction.",
			map[string]interface{}{"http_status": resp.StatusCode, "latency_s": resp.Duration.Seconds()},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 600), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"__type"},
			"Disable introspection in production and enforce query depth limits (max depth 5-7).")
	} else {
		s.printResult(true, fmt.Sprintf("No %s vulnerability found", name))
	}
}

func (s *Scanner) checkIntrospectionBypass(url string, findings *[]types.VulnFinding) {
	name := "Introspection blocklist bypass probes"
	variants := []map[string]interface{}{
		{"query": "query X { s: __schema { queryType { name } } }"},
		{"query": "fragment F on __Schema { types { name } } query { __schema { ...F } }"},
		{"query": "query($x:Boolean!){ __schema @include(if:$x){ types { name } } }", "variables": map[string]interface{}{"x": true}},
		{"query": "query{\n\t__schema\n\t{\n\t\tqueryType{name}\n\t}\n}"},
	}

	var hitPayload map[string]interface{}
	var hitResp *client.ResponseData
	var combined []map[string]interface{}

	for _, payload := range variants {
		resp, err := s.Client.PostPayloadJSON(url, payload, nil)
		status := 0
		dataPresent := false
		if err == nil && resp != nil {
			status = resp.StatusCode
			if strings.Contains(resp.Body, `"queryType"`) || (strings.Contains(resp.Body, `"types"`) && strings.Contains(resp.Body, `"data"`)) {
				dataPresent = true
				hitPayload = payload
				hitResp = resp
			}
		}
		combined = append(combined, map[string]interface{}{
			"payload":      payload,
			"http_status":  status,
			"data_present": dataPresent,
		})
		if hitPayload != nil {
			break
		}
	}

	if hitPayload != nil && hitResp != nil {
		s.printResult(false, fmt.Sprintf("%s: succeeded", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, hitPayload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, hitPayload, true)
		s.reportFinding(findings, "GQL-003", name, "MEDIUM", hitResp.StatusCode, hitResp.Duration.Seconds(),
			"Introspection blocklist was bypassed using aliases, fragments, directives, or whitespace evasion.",
			map[string]interface{}{"results": combined, "winning_payload": hitPayload},
			prettyJSON(hitResp.RawBytes), "Bypass worked with probe payload.", verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, hitPayload, nil) },
			[]string{"data"},
			"Disable introspection at the GraphQL execution engine level rather than relying on regex/WAF string filters.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: not effective", name))
	}
}

func (s *Scanner) checkSuggestiveErrors(url string, preHarvested []string, findings *[]types.VulnFinding) {
	name := "Schema leakage via suggestive errors"
	randField := fmt.Sprintf("user_%d", time.Now().Unix()%10000)
	// Probe with near-miss field names ("usr", "me_", "id_") to trigger "Did you mean..."
	payload := map[string]interface{}{"query": fmt.Sprintf("{ usr me_ id_ %s }", randField)}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)

	var suggestions []string
	seenSug := make(map[string]bool)
	for _, s := range preHarvested {
		if s != "" && !seenSug[s] {
			seenSug[s] = true
			suggestions = append(suggestions, s)
		}
	}
	if err == nil && resp != nil {
		matches := suggestQuoteRegex.FindAllStringSubmatch(resp.Body, -1)
		for _, m := range matches {
			if len(m) >= 2 && m[1] != "" && !seenSug[m[1]] {
				seenSug[m[1]] = true
				suggestions = append(suggestions, m[1])
			}
		}
	}

	if len(suggestions) > 0 && resp != nil {
		limit := len(suggestions)
		if limit > 8 {
			limit = 8
		}
		s.printResult(false, fmt.Sprintf("%s: got suggestions -> %s", name, strings.Join(suggestions[:limit], ", ")))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-004", name, "LOW", resp.StatusCode, resp.Duration.Seconds(),
			"GraphQL server returns 'Did you mean ...' field suggestions on invalid queries, allowing schema reconstruction (Clairvoyance).",
			map[string]interface{}{"suggestions": suggestions},
			prettyJSON(resp.RawBytes), strings.Join(suggestions, ", "), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"Did you mean", "Cannot query field", "errors"},
			"Disable field suggestions in production error messages.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: no suggestive hints", name))
	}
}

func (s *Scanner) checkDeprecatedFields(url string, findings *[]types.VulnFinding) {
	name := "Deprecated field enumeration"
	payload := map[string]interface{}{
		"query": `{ __type(name:"Query"){ fields(includeDeprecated:true){ name isDeprecated deprecationReason } } }`,
	}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && (strings.Contains(resp.Body, `"isDeprecated":true`) || strings.Contains(resp.Body, `"isDeprecated": true`)) {
		s.printResult(false, fmt.Sprintf("%s: deprecated fields exposed", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-005", name, "LOW", resp.StatusCode, resp.Duration.Seconds(),
			"Deprecated GraphQL fields are exposed and queryable, which often lack updated authorization checks.",
			map[string]interface{}{"http_status": resp.StatusCode},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 500), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"isDeprecated"},
			"Remove unused deprecated fields from the schema and disable introspection in production.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: none visible (or introspection blocked)", name))
	}
}

func (s *Scanner) checkGETSupport(url string, findings *[]types.VulnFinding) {
	name := "GET method enabled for GraphQL"
	query := "{ __typename }"
	resp, err := s.Client.GetQuery(url, query)
	if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		strings.Contains(resp.Body, `"data"`) && strings.Contains(resp.Body, `"__typename"`) {
		s.printResult(false, fmt.Sprintf("%s: %s", name, resp.FinalURL))
		verifyCurl := s.Client.BuildVerifyCurlGet(url, query, false)
		redactedCurl := s.Client.BuildVerifyCurlGet(url, query, true)
		s.reportFinding(findings, "GQL-006", name, "MEDIUM", resp.StatusCode, resp.Duration.Seconds(),
			"GraphQL endpoint executes queries via HTTP GET requests, enabling Cross-Site Request Forgery (CSRF) and query logging in URL caches.",
			map[string]interface{}{"url": resp.FinalURL, "status": resp.StatusCode},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 400), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.GetQuery(url, query) },
			[]string{"__typename"},
			"Restrict GraphQL execution to POST requests with Content-Type: application/json.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: not supported", name))
	}
}

func (s *Scanner) checkPostURLEncoded(url string, findings *[]types.VulnFinding) {
	name := "POST url-encoded query acceptance (possible CSRF)"
	query := "{ __typename }"
	resp, err := s.Client.PostFormURLEncoded(url, query)
	if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		strings.Contains(resp.Body, `"data"`) && strings.Contains(resp.Body, `"__typename"`) {
		s.printResult(false, fmt.Sprintf("%s: accepted with HTTP %d", name, resp.StatusCode))
		verifyCurl := s.Client.BuildVerifyCurlURLEncoded(url, query, false)
		redactedCurl := s.Client.BuildVerifyCurlURLEncoded(url, query, true)
		s.reportFinding(findings, "GQL-007", name, "MEDIUM", resp.StatusCode, resp.Duration.Seconds(),
			"GraphQL endpoint accepts POST requests with Content-Type: application/x-www-form-urlencoded, making it vulnerable to simple HTML form CSRF attacks.",
			map[string]interface{}{"status": resp.StatusCode},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 400), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostFormURLEncoded(url, query) },
			[]string{"__typename"},
			"Enforce strict Content-Type: application/json validation and require CSRF tokens or custom headers.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: not accepted", name))
	}
}

func (s *Scanner) checkCORS(url string, findings *[]types.VulnFinding) {
	name := "CORS configuration"
	hdrs := map[string]string{
		"Origin":                        "https://evil.example.com",
		"Access-Control-Request-Method": "POST",
	}
	resp, err := s.Client.DoRaw("OPTIONS", url, nil, hdrs)
	if err != nil || resp == nil {
		s.printResult(true, fmt.Sprintf("%s: OPTIONS probe skipped/closed", name))
		return
	}
	acao := resp.Headers.Get("Access-Control-Allow-Origin")
	acac := strings.ToLower(resp.Headers.Get("Access-Control-Allow-Credentials"))

	if (acao == "*" && acac == "true") || (acao == "https://evil.example.com" && acac == "true") {
		s.printResult(false, fmt.Sprintf("%s: Permissive (%s, credentials=%s)", name, acao, acac))
		verifyCurl := s.Client.BuildVerifyCurlOptions(url, false)
		redactedCurl := s.Client.BuildVerifyCurlOptions(url, true)
		s.reportFinding(findings, "GQL-008", name, "MEDIUM", resp.StatusCode, resp.Duration.Seconds(),
			"Permissive CORS policy reflects untrusted Origin or wildcard with Access-Control-Allow-Credentials: true.",
			map[string]interface{}{"Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": acac},
			fmt.Sprintf("ACAO: %s\nACAC: %s", acao, acac),
			fmt.Sprintf("ACAO=%s, ACAC=%s", acao, acac), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.DoRaw("OPTIONS", url, nil, hdrs) },
			nil,
			"Restrict Access-Control-Allow-Origin to trusted origins only.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: No obvious risks (ACAO=%q, ACAC=%q)", name, acao, acac))
	}
}

func (s *Scanner) checkStacktraceLeak(url string, findings *[]types.VulnFinding) {
	name := "Stack trace / exception leakage"
	payload := map[string]interface{}{
		"query":     "query($n:Int!){ __typename argThatDoesNotExist(n:$n) }",
		"variables": map[string]interface{}{"n": "notAnInt"},
	}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && hasStackTrace(resp.Body) {
		s.printResult(false, fmt.Sprintf("%s: detailed traces exposed", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-009", name, "MEDIUM", resp.StatusCode, resp.Duration.Seconds(),
			"Server leaks backend stack traces, exception objects, or file paths inside GraphQL error extensions.",
			map[string]interface{}{"status": resp.StatusCode},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 600), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"stacktrace", "Traceback", "Exception", "originalError"},
			"Disable debug mode and mask internal exception stack traces in production.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: no stack traces visible", name))
	}
}

func (s *Scanner) checkAliasPressure(url string, aliasCount int, findings *[]types.VulnFinding) {
	name := "Alias pressure (complexity without depth)"
	var aliases []string
	for i := 0; i < aliasCount; i++ {
		aliases = append(aliases, fmt.Sprintf("t%d: __typename", i))
	}
	payload := map[string]interface{}{"query": "{ " + strings.Join(aliases, " ") + " }"}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil {
		tt := resp.Duration.Seconds()
		if resp.StatusCode < 500 && tt > 2.0 && strings.Contains(resp.Body, "t0") {
			s.printResult(false, fmt.Sprintf("%s: slow response (%.2fs) with %d aliases", name, tt, aliasCount))
			verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
			redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
			s.reportFinding(findings, "GQL-010", name, "LOW", resp.StatusCode, tt,
				fmt.Sprintf("Server processed %d aliases with elevated latency (%.2fs).", aliasCount, tt),
				map[string]interface{}{"aliases": aliasCount, "latency_s": tt, "status": resp.StatusCode},
				prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs with %d aliases", tt, aliasCount), verifyCurl, redactedCurl,
				func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
				[]string{"t0"},
				"Enforce query complexity and max-alias limits.")
			return
		}
		s.printResult(true, fmt.Sprintf("%s: handled %d aliases in %.2fs", name, aliasCount, tt))
		return
	}
	s.printResult(true, fmt.Sprintf("%s: blocked or timed out", name))
}

func (s *Scanner) checkFragmentExplosion(url string, fragCount int, findings *[]types.VulnFinding) {
	name := "Fragment explosion pressure"
	var frags, spreads []string
	for i := 0; i < fragCount; i++ {
		frags = append(frags, fmt.Sprintf("fragment F%d on Query { __typename }", i))
		spreads = append(spreads, fmt.Sprintf("...F%d", i))
	}
	payload := map[string]interface{}{
		"query": fmt.Sprintf("%s\nquery Q{ %s }", strings.Join(frags, "\n"), strings.Join(spreads, " ")),
	}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil {
		tt := resp.Duration.Seconds()
		if resp.StatusCode < 500 && tt > 2.0 && strings.Contains(resp.Body, "__typename") {
			s.printResult(false, fmt.Sprintf("%s: slow response (%.2fs) with %d fragments", name, tt, fragCount))
			verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
			redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
			s.reportFinding(findings, "GQL-011", name, "LOW", resp.StatusCode, tt,
				fmt.Sprintf("Server evaluated %d fragment spreads with elevated latency (%.2fs).", fragCount, tt),
				map[string]interface{}{"fragments": fragCount, "latency_s": tt},
				prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs with %d fragments", tt, fragCount), verifyCurl, redactedCurl,
				func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
				[]string{"__typename"},
				"Limit maximum fragment spreads and query complexity.")
			return
		}
		s.printResult(true, fmt.Sprintf("%s: handled %d fragments in %.2fs", name, fragCount, tt))
		return
	}
	s.printResult(true, fmt.Sprintf("%s: blocked or rejected", name))
}

func (s *Scanner) checkDeeplyNested(url string, depth int, findings *[]types.VulnFinding) {
	name := "Deep query handling (depth limit)"
	inner := "name kind"
	for i := 0; i < depth; i++ {
		inner = "name kind ofType { " + inner + " }"
	}
	nestedQuery := "{ __schema { types { fields { type { " + inner + " } } } } }"
	payload := map[string]interface{}{"query": nestedQuery}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil {
		tt := resp.Duration.Seconds()
		if resp.StatusCode < 500 && tt > 2.5 {
			s.printResult(false, fmt.Sprintf("%s: slow at depth %d (%.2fs)", name, depth, tt))
			verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
			redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
			s.reportFinding(findings, "GQL-012", name, "LOW", resp.StatusCode, tt,
				fmt.Sprintf("Slow response (%.2fs) at nesting depth %d.", tt, depth),
				map[string]interface{}{"depth": depth, "latency_s": tt},
				prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs at depth %d", tt, depth), verifyCurl, redactedCurl,
				func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
				[]string{"ofType", "types"},
				"Configure a strict query depth limit on the GraphQL server.")
			return
		}
		s.printResult(true, fmt.Sprintf("%s: depth %d OK (%.2fs)", name, depth, tt))
		return
	}
	s.printResult(true, fmt.Sprintf("%s: depth check passed", name))
}

func (s *Scanner) checkBatchingIsolation(url string, batchSize int, findings *[]types.VulnFinding) {
	name := "Batching behavior & isolation"
	var batch []map[string]interface{}
	for i := 0; i < batchSize; i++ {
		if i%2 == 0 {
			batch = append(batch, map[string]interface{}{"query": "{ __typename }"})
		} else {
			batch = append(batch, map[string]interface{}{"query": "{ doesNotExist }"})
		}
	}

	resp, err := s.Client.PostPayloadJSON(url, batch, nil)
	if err != nil || resp == nil {
		s.printResult(true, fmt.Sprintf("%s: batch not accepted", name))
		return
	}

	lowBody := strings.ToLower(resp.Body)
	if strings.Contains(lowBody, "batch") && strings.Contains(lowBody, "not supported") {
		s.printResult(true, fmt.Sprintf("%s: server explicitly does NOT support batching", name))
		return
	}

	var arr []map[string]interface{}
	if json.Unmarshal(resp.RawBytes, &arr) == nil && len(arr) == batchSize {
		var okCount, errCount int
		for _, item := range arr {
			if item["data"] != nil {
				okCount++
			}
			if item["errors"] != nil {
				errCount++
			}
		}
		if okCount == 0 {
			s.printResult(true, fmt.Sprintf("%s: array shape but no successful items (filtered)", name))
			return
		}
		s.printResult(false, fmt.Sprintf("%s: batch accepted (OK=%d, ERR=%d)", name, okCount, errCount))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, batch, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, batch, true)
		sev := "HIGH"
		if batchSize < 10 {
			sev = "LOW"
		}
		s.reportFinding(findings, "GQL-013", name, sev, resp.StatusCode, resp.Duration.Seconds(),
			fmt.Sprintf("GraphQL server executes JSON array batches (%d operations in a single HTTP request), enabling rate-limit bypass, credential stuffing, and amplification DoS.", batchSize),
			map[string]interface{}{"ok": okCount, "errors": errCount, "batch_size": batchSize},
			prettyJSON(resp.RawBytes), fmt.Sprintf("Batch accepted: %d succeeded, %d errored", okCount, errCount), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, batch, nil) },
			[]string{"__typename"},
			"Disable GraphQL array batching or enforce strict per-request operation limits (e.g., max 2-5 batched operations).")
	} else {
		s.printResult(true, fmt.Sprintf("%s: batch not accepted or filtered", name))
	}
}

func (s *Scanner) checkDeferStream(url string, findings *[]types.VulnFinding) {
	name := "Support for @defer/@stream directives"
	payloadDefer := map[string]interface{}{"query": "query { __typename @defer }"}
	respD, errD := s.Client.PostPayloadJSON(url, payloadDefer, nil)
	if errD == nil && respD != nil && strings.Contains(respD.Body, `"data"`) && !strings.Contains(respD.Body, `"errors"`) {
		s.printResult(false, fmt.Sprintf("%s: appears supported", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payloadDefer, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payloadDefer, true)
		s.reportFinding(findings, "GQL-014", name, "LOW", respD.StatusCode, respD.Duration.Seconds(),
			"Incremental delivery directives (@defer / @stream) are enabled.",
			map[string]interface{}{"status": respD.StatusCode},
			prettyJSON(respD.RawBytes), truncate(respD.Body, 400), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payloadDefer, nil) },
			[]string{"__typename"},
			"Disable @defer and @stream directives unless actively required.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: not supported or blocked", name))
	}
}

func (s *Scanner) checkDevUIExposure(url, preDetectedIDE string, findings *[]types.VulnFinding) {
	name := "Developer UI exposure (GraphiQL/Playground/Altair/Sandbox)"
	base := strings.TrimRight(url, "/")
	candidates := []string{
		base,
		base + "/graphiql",
		base + "/playground",
		base + "/altair",
	}
	var hits []map[string]interface{}
	for _, u := range candidates {
		resp, err := s.Client.DoRaw("GET", u, nil, map[string]string{"Accept": "text/html,application/xhtml+xml"})
		if err == nil && resp != nil && resp.StatusCode < 400 {
			if strings.Contains(resp.Body, "GraphiQL") || strings.Contains(resp.Body, "Playground") ||
				strings.Contains(resp.Body, "Altair") || strings.Contains(resp.Body, "Apollo Sandbox") {
				hits = append(hits, map[string]interface{}{
					"url":     u,
					"status":  resp.StatusCode,
					"snippet": truncate(resp.Body, 400),
				})
			}
		}
	}

	if len(hits) > 0 {
		firstURL := hits[0]["url"].(string)
		s.printResult(false, fmt.Sprintf("%s: %s", name, firstURL))
		verifyCurl := s.Client.BuildVerifyCurlGet(firstURL, "", false)
		redactedCurl := s.Client.BuildVerifyCurlGet(firstURL, "", true)
		s.reportFinding(findings, "GQL-015", name, "LOW", 200, 0.1,
			"Interactive GraphQL Developer UI (GraphiQL / Playground / Altair / Sandbox) is publicly accessible.",
			map[string]interface{}{"hits": hits},
			prettyJSONObj(hits), fmt.Sprintf("Exposed UI at %s", firstURL), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.DoRaw("GET", firstURL, nil, nil) },
			[]string{"GraphiQL", "Playground", "Altair", "Apollo"},
			"Disable GraphiQL/Playground/Sandbox in production or restrict access behind authentication.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: not obviously exposed", name))
	}
}

func (s *Scanner) checkResourceRequest(url, typeName string, findings *[]types.VulnFinding) {
	name := fmt.Sprintf("Excessive resource request for type %s", typeName)
	payload := map[string]interface{}{
		"query": fmt.Sprintf(`{ __type(name:%q){ name fields { name type { name kind ofType { name kind } } } } }`, typeName),
	}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && strings.Contains(resp.Body, `"__type":{"name":"`+typeName) {
		s.printResult(false, fmt.Sprintf("%s: type disclosed", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-016", name, "HIGH", resp.StatusCode, resp.Duration.Seconds(),
			fmt.Sprintf("Direct __type introspection disclosed sensitive object type %q and all its underlying fields.", typeName),
			map[string]interface{}{"type_name": typeName},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 500), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{typeName, "__type"},
			"Disable __type introspection in production.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: type not disclosed (or blocked)", name))
	}
}

func (s *Scanner) checkDirectiveLimit(url string, findings *[]types.VulnFinding) {
	name := "Directive enumeration"
	payload := map[string]interface{}{
		"query": `{ __schema { directives { name locations args { name type { kind name ofType { kind name } } } } } }`,
	}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && strings.Contains(resp.Body, `"directives":[`) && strings.Contains(resp.Body, `"locations"`) {
		s.printResult(false, fmt.Sprintf("%s: directives visible", name))
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-017", name, "LOW", resp.StatusCode, resp.Duration.Seconds(),
			"Server allows enumeration of all supported GraphQL directives and their argument signatures.",
			map[string]interface{}{"status": resp.StatusCode},
			prettyJSON(resp.RawBytes), truncate(resp.Body, 500), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"directives"},
			"Disable schema & directive introspection in production.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: directives not visible (blocked)", name))
	}
}

func (s *Scanner) checkAliasOverloadingHigh(url string, aliasCount int, findings *[]types.VulnFinding) {
	name := fmt.Sprintf("Alias Overloading (%d+ aliases)", aliasCount)
	var aliases []string
	for i := 0; i < aliasCount; i++ {
		aliases = append(aliases, fmt.Sprintf("a%d: __typename", i))
	}
	payload := map[string]interface{}{"query": "{ " + strings.Join(aliases, " ") + " }"}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && resp.StatusCode < 500 && strings.Contains(resp.Body, `"a100"`) {
		tt := resp.Duration.Seconds()
		s.printResult(false, fmt.Sprintf("%s: status=%d, latency=%.2fs", name, resp.StatusCode, tt))
		sev := "MEDIUM"
		if tt >= 3.5 {
			sev = "HIGH"
		}
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-018", name, sev, resp.StatusCode, tt,
			fmt.Sprintf("GraphQL server executed %d+ field aliases in a single request without query cost/alias limiting.", aliasCount),
			map[string]interface{}{"aliases": aliasCount, "latency_s": tt, "status": resp.StatusCode},
			prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs with %d aliases", tt, aliasCount), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"a100", "__typename"},
			"Configure an alias limit (e.g., max 15-25 aliases per query) to prevent query amplification DoS.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: resisted or blocked", name))
	}
}

func (s *Scanner) checkFieldDuplication(url string, repeatCount int, findings *[]types.VulnFinding) {
	name := fmt.Sprintf("Field Duplication (%dx same field)", repeatCount)
	var fields []string
	for i := 0; i < repeatCount; i++ {
		fields = append(fields, "__typename")
	}
	payload := map[string]interface{}{"query": "{ " + strings.Join(fields, " ") + " }"}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && resp.StatusCode < 500 && strings.Contains(resp.Body, `"__typename"`) && !strings.Contains(resp.Body, `"errors"`) {
		tt := resp.Duration.Seconds()
		s.printResult(false, fmt.Sprintf("%s: status=%d, latency=%.2fs", name, resp.StatusCode, tt))
		sev := "HIGH"
		if repeatCount < 500 && tt < 3.0 {
			sev = "MEDIUM"
		}
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-019", name, sev, resp.StatusCode, tt,
			fmt.Sprintf("GraphQL server accepted %d duplicate field selections in a single query without parser deduplication limits.", repeatCount),
			map[string]interface{}{"repeated": repeatCount, "latency_s": tt, "status": resp.StatusCode},
			prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs with %d repeated fields", tt, repeatCount), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"__typename"},
			"Enforce maximum query token/field count limits in the GraphQL validation phase.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: duplication blocked or limited", name))
	}
}

func (s *Scanner) checkDirectiveOverloading(url string, dupCount int, findings *[]types.VulnFinding) {
	name := fmt.Sprintf("Directive Overloading (duplicate directives x%d)", dupCount)
	var dirs []string
	for i := 0; i < dupCount; i++ {
		dirs = append(dirs, "@include(if:true)")
	}
	payload := map[string]interface{}{"query": fmt.Sprintf("query { __typename %s }", strings.Join(dirs, " "))}
	resp, err := s.Client.PostPayloadJSON(url, payload, nil)
	if err == nil && resp != nil && resp.StatusCode < 500 && strings.Contains(resp.Body, `"__typename"`) && !strings.Contains(resp.Body, `"errors"`) {
		tt := resp.Duration.Seconds()
		s.printResult(false, fmt.Sprintf("%s: status=%d, latency=%.2fs", name, resp.StatusCode, tt))
		sev := "HIGH"
		if dupCount < 50 && tt < 3.0 {
			sev = "MEDIUM"
		}
		verifyCurl := s.Client.BuildVerifyCurlPost(url, payload, false)
		redactedCurl := s.Client.BuildVerifyCurlPost(url, payload, true)
		s.reportFinding(findings, "GQL-020", name, sev, resp.StatusCode, tt,
			fmt.Sprintf("GraphQL server accepted %d chained duplicate @include(if:true) directives on a single field.", dupCount),
			map[string]interface{}{"duplicates": dupCount, "latency_s": tt, "status": resp.StatusCode},
			prettyJSON(resp.RawBytes), fmt.Sprintf("Latency: %.2fs with %d duplicate directives", tt, dupCount), verifyCurl, redactedCurl,
			func() (*client.ResponseData, error) { return s.Client.PostPayloadJSON(url, payload, nil) },
			[]string{"__typename"},
			"Enforce unique directives per location and cap total directives per operation.")
	} else {
		s.printResult(true, fmt.Sprintf("%s: directive duplication blocked or limited", name))
	}
}

// --- Smart Verification, Triage & Evidence Persistence (Upgraded from davidfortytwo/graphql-scanner) ---

func (s *Scanner) reportFinding(
	findings *[]types.VulnFinding,
	id, name, severity string,
	status int,
	latencySec float64,
	description string,
	evidenceObj map[string]interface{},
	rawText, fragment, verifyCurl, redactedCurl string,
	verifyFn func() (*client.ResponseData, error),
	positiveMarkers []string,
	remediation string,
) {
	isPersistable := severity == "HIGH" || severity == "MEDIUM" || severity == "LOW"

	// Pre-verify LOW/MEDIUM/HIGH findings and run WAF/mitigation triage
	if isPersistable && verifyFn != nil {
		vResp, err := verifyFn()
		if err != nil || vResp == nil || !triageVerifyOutput(vResp.Body, positiveMarkers) {
			fmt.Printf("%s\n", colorize(s.noCol(), "\033[33m", fmt.Sprintf("  [~] Verification/triage rejected '%s' (mitigated or WAF-blocked => non-finding).", name)))
			return
		}
	}

	idx := len(*findings) + 1
	finding := types.VulnFinding{
		ID:           id,
		Name:         name,
		Severity:     severity,
		Verified:     isPersistable,
		Status:       status,
		LatencySec:   latencySec,
		Description:  description,
		Fragment:     fragment,
		EvidenceObj:  evidenceObj,
		RawResponse:  truncate(rawText, 4000),
		VerifyCurl:   verifyCurl,
		RedactedCurl: redactedCurl,
		Remediation:  remediation,
	}

	if isPersistable {
		jPath, tPath := s.writeEvidenceFiles(finding, idx)
		finding.EvidenceJSON = jPath
		finding.EvidenceTXT = tPath
		if jPath != "" {
			fmt.Printf("    %s %s\n", colorize(s.noCol(), "\033[36m", "Evidence JSON:"), jPath)
			fmt.Printf("    %s %s\n", colorize(s.noCol(), "\033[36m", "Evidence TXT: "), tPath)
		}
	}

	*findings = append(*findings, finding)
}

func triageVerifyOutput(body string, positiveMarkers []string) bool {
	if body == "" {
		return len(positiveMarkers) == 0
	}
	low := strings.ToLower(body)
	for _, waf := range wafBlockHints {
		if strings.Contains(low, waf) {
			return false
		}
	}
	for _, mit := range mitigationHints {
		if strings.Contains(low, mit) {
			return false
		}
	}
	if len(positiveMarkers) > 0 {
		for _, m := range positiveMarkers {
			if m != "" && strings.Contains(body, m) {
				return true
			}
		}
		return false
	}
	return true
}

func (s *Scanner) writeEvidenceFiles(f types.VulnFinding, idx int) (string, string) {
	if err := os.MkdirAll(s.EvidenceDir, 0755); err != nil {
		return "", ""
	}
	prefix := severityOrderPrefix[f.Severity]
	if prefix == "" {
		prefix = "9-" + f.Severity
	}
	slug := strings.Trim(nonAlphaNumRegex.ReplaceAllString(strings.ToLower(f.Name), "-"), "-")
	if slug == "" {
		slug = "finding"
	}
	baseName := fmt.Sprintf("%s-%s-%d", prefix, slug, idx)
	jsonPath := filepath.Join(s.EvidenceDir, baseName+".json")
	txtPath := filepath.Join(s.EvidenceDir, baseName+".txt")

	payload := map[string]interface{}{
		"name":        f.Name,
		"severity":    f.Severity,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"meta":        map[string]interface{}{"http_status": f.Status, "latency_s": f.LatencySec},
		"fragment":    f.Fragment,
		"evidence":    f.EvidenceObj,
		"raw":         f.RawResponse,
		"verify_curl": f.RedactedCurl,
	}

	if jBytes, err := json.MarshalIndent(payload, "", "  "); err == nil {
		_ = os.WriteFile(jsonPath, jBytes, 0644)
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("Finding: %s", f.Name))
	lines = append(lines, fmt.Sprintf("Severity: %s", f.Severity))
	lines = append(lines, fmt.Sprintf("Timestamp: %s", time.Now().UTC().Format(time.RFC3339)))
	lines = append(lines, "\n======== Meta ========")
	lines = append(lines, fmt.Sprintf("HTTP Status: %d\nLatency: %.3fs", f.Status, f.LatencySec))
	if f.Fragment != "" {
		lines = append(lines, "\n======== Fragment ========")
		lines = append(lines, f.Fragment)
	}
	if f.RawResponse != "" {
		lines = append(lines, "\n======== Raw ========")
		lines = append(lines, f.RawResponse)
	}
	if f.RedactedCurl != "" {
		lines = append(lines, "\n======== verify_curl (bash) — copy/paste ========")
		lines = append(lines, f.RedactedCurl)
	}
	_ = os.WriteFile(txtPath, []byte(strings.Join(lines, "\n")+"\n"), 0644)

	return jsonPath, txtPath
}

func (s *Scanner) printResult(ok bool, msg string) {
	if ok {
		fmt.Printf("%s\n", colorize(s.noCol(), "\033[32m", "[+] "+msg))
	} else {
		fmt.Printf("%s\n", colorize(s.noCol(), "\033[31m\033[1m", "[!] "+msg))
	}
}

func (s *Scanner) noCol() bool {
	return s.Opts != nil && s.Opts.NoColor
}

func colorize(noColor bool, code, s string) string {
	if noColor {
		return s
	}
	return code + s + "\033[0m"
}

func hasStackTrace(body string) bool {
	indicators := []string{
		`"stacktrace":[`,
		`"stacktrace": [`,
		`"exception":{`,
		`Traceback (most recent call last)`,
		`at Object.<anonymous>`,
		`"originalError"`,
	}
	for _, ind := range indicators {
		if strings.Contains(body, ind) {
			return true
		}
	}
	return false
}

func extractSampleTypeNames(schemaObj interface{}) []string {
	var out []string
	m, ok := schemaObj.(map[string]interface{})
	if !ok {
		return out
	}
	tList, ok := m["types"].([]interface{})
	if !ok {
		return out
	}
	for i, item := range tList {
		if i >= 25 {
			break
		}
		if tm, ok := item.(map[string]interface{}); ok {
			if n, ok := tm["name"].(string); ok && n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func prettyJSON(raw []byte) string {
	var obj interface{}
	if json.Unmarshal(raw, &obj) == nil {
		if out, err := json.MarshalIndent(obj, "", "  "); err == nil {
			return string(out)
		}
	}
	return string(raw)
}

func prettyJSONObj(obj interface{}) string {
	if out, err := json.MarshalIndent(obj, "", "  "); err == nil {
		return string(out)
	}
	return fmt.Sprintf("%v", obj)
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max] + "...[truncated]"
	}
	return s
}
