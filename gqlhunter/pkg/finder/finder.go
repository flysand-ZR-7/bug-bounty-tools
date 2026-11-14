package finder

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/bugbounty-tools/gqlhunter/pkg/client"
	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

// Finder orchestrates GraphQL endpoint discovery across targets
type Finder struct {
	Client  *client.GQLClient
	Opts    *types.Options
	Paths   []string
	Visited sync.Map
}

// NewFinder creates a Finder with default + custom wordlists
func NewFinder(c *client.GQLClient, opts *types.Options) (*Finder, error) {
	var paths []string
	if !opts.CustomPathsOnly {
		paths = append(paths, DefaultGraphQLPaths...)
	}

	if opts.WordlistFile != "" {
		custom, err := loadLines(opts.WordlistFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read wordlist %q: %w", opts.WordlistFile, err)
		}
		for _, p := range custom {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			paths = append(paths, p)
		}
	}

	return &Finder{
		Client: c,
		Opts:   opts,
		Paths:  dedupeStrings(paths),
	}, nil
}

type probeJob struct {
	BaseTarget     string
	CandidateURL   string
	DiscoveredFrom string
}

// DiscoverAll takes a list of input URLs, probes each for GraphQL endpoints, and returns confirmed endpoints
func (f *Finder) DiscoverAll(targets []string, progressFn func(found types.DiscoveredEndpoint)) []types.DiscoveredEndpoint {
	jobsChan := make(chan probeJob, 1000)
	var results []types.DiscoveredEndpoint
	var resultsMu sync.Mutex
	var wg sync.WaitGroup

	threads := f.Opts.Threads
	if threads < 1 {
		threads = 15
	}

	// Start worker pool
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobsChan {
				if ep, ok := f.probeCandidate(job.BaseTarget, job.CandidateURL, job.DiscoveredFrom); ok {
					resultsMu.Lock()
					ep.Index = len(results) + 1
					results = append(results, ep)
					resultsMu.Unlock()
					if progressFn != nil {
						progressFn(ep)
					}
				}
			}
		}()
	}

	// Enqueue direct URLs, wordlist paths, and JS-scraped endpoints
	for _, rawTarget := range targets {
		normalized := normalizeTargetURL(rawTarget)
		if normalized == "" {
			continue
		}

		parsed, err := url.Parse(normalized)
		if err != nil {
			continue
		}
		baseOrigin := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

		// 1. Always probe the exact URL provided by the user first
		f.enqueueJob(jobsChan, probeJob{
			BaseTarget:     normalized,
			CandidateURL:   normalized,
			DiscoveredFrom: "direct-url",
		})

		if f.Opts.DirectEndpoint {
			continue
		}

		// 2. Enqueue all wordlist paths relative to the base origin
		for _, p := range f.Paths {
			candidate := baseOrigin + p
			f.enqueueJob(jobsChan, probeJob{
				BaseTarget:     baseOrigin,
				CandidateURL:   candidate,
				DiscoveredFrom: "wordlist",
			})
		}

		// 3. Scrape HTML/JS on the target to discover non-standard GraphQL endpoints
		if f.Opts.ScrapeJS {
			jsEndpoints := f.scrapeJSForEndpoints(normalized, baseOrigin)
			for _, jsEP := range jsEndpoints {
				f.enqueueJob(jobsChan, probeJob{
					BaseTarget:     baseOrigin,
					CandidateURL:   jsEP,
					DiscoveredFrom: "js-scrape",
				})
			}
		}
	}

	close(jobsChan)
	wg.Wait()
	return results
}

func (f *Finder) enqueueJob(ch chan<- probeJob, job probeJob) {
	key := strings.TrimRight(job.CandidateURL, "/")
	if _, loaded := f.Visited.LoadOrStore(key, true); !loaded {
		ch <- job
	}
}

// probeCandidate runs multi-stage GraphQL confirmation probes against a single candidate URL
func (f *Finder) probeCandidate(baseTarget, candidateURL, source string) (types.DiscoveredEndpoint, bool) {
	var allowedMethods []string
	var detectionMethod string
	var statusCode int
	var latencyMs int64
	var sampleBody string
	var engineHint string
	var ideType string
	respHeaders := make(map[string]string)

	// Stage 1: POST JSON {"query":"query{__typename}"}
	resp, err := f.Client.PostJSON(candidateURL, "query{__typename}", nil, nil)
	if err == nil && resp != nil {
		if isConfirmedGraphQLResponse(resp.Body) {
			allowedMethods = append(allowedMethods, "POST (application/json)")
			detectionMethod = "POST JSON {__typename}"
			statusCode = resp.StatusCode
			latencyMs = resp.Duration.Milliseconds()
			sampleBody = truncateSample(resp.Body, 180)
			engineHint = detectEngine(resp.Body, resp.Headers)
			copyInterestingHeaders(resp.Headers, respHeaders)
		}
	}

	// Stage 2: POST JSON Error-fingerprint probe (catches servers where __typename is restricted or root query differs)
	if detectionMethod == "" {
		respErr, err2 := f.Client.PostJSON(candidateURL, "query{__gqlhunter_probe_field}", nil, nil)
		if err2 == nil && respErr != nil {
			if isConfirmedGraphQLResponse(respErr.Body) {
				allowedMethods = append(allowedMethods, "POST (application/json)")
				detectionMethod = "POST JSON Error-Fingerprint"
				statusCode = respErr.StatusCode
				latencyMs = respErr.Duration.Milliseconds()
				sampleBody = truncateSample(respErr.Body, 180)
				engineHint = detectEngine(respErr.Body, respErr.Headers)
				copyInterestingHeaders(respErr.Headers, respHeaders)
			}
		}
	}

	// Stage 3: GET ?query={__typename} AND HTML IDE detection
	respGet, errGet := f.Client.GetQuery(candidateURL, "{__typename}")
	if errGet == nil && respGet != nil {
		if isConfirmedGraphQLResponse(respGet.Body) {
			allowedMethods = append(allowedMethods, "GET (?query=)")
			if detectionMethod == "" {
				detectionMethod = "GET ?query={__typename}"
				statusCode = respGet.StatusCode
				latencyMs = respGet.Duration.Milliseconds()
				sampleBody = truncateSample(respGet.Body, 180)
				copyInterestingHeaders(respGet.Headers, respHeaders)
			}
			if engineHint == "" {
				engineHint = detectEngine(respGet.Body, respGet.Headers)
			}
		}

		// Check if GET returns a GraphiQL / Playground / Sandbox IDE
		if detectedIDE := detectIDE(respGet.Body); detectedIDE != "" {
			ideType = detectedIDE
			allowedMethods = append(allowedMethods, "GET (Browser IDE)")
			if detectionMethod == "" {
				detectionMethod = "Exposed GraphQL IDE (" + detectedIDE + ")"
				statusCode = respGet.StatusCode
				latencyMs = respGet.Duration.Milliseconds()
				sampleBody = "Interactive IDE HTML (" + detectedIDE + ")"
				copyInterestingHeaders(respGet.Headers, respHeaders)
			}
		}
	}

	// Stage 4: POST application/graphql
	respRaw, errRaw := f.Client.PostRawGraphQL(candidateURL, "{__typename}")
	if errRaw == nil && respRaw != nil && isConfirmedGraphQLResponse(respRaw.Body) {
		allowedMethods = append(allowedMethods, "POST (application/graphql)")
		if detectionMethod == "" {
			detectionMethod = "POST application/graphql"
			statusCode = respRaw.StatusCode
			latencyMs = respRaw.Duration.Milliseconds()
			sampleBody = truncateSample(respRaw.Body, 180)
			copyInterestingHeaders(respRaw.Headers, respHeaders)
		}
	}

	if detectionMethod == "" {
		return types.DiscoveredEndpoint{}, false
	}

	return types.DiscoveredEndpoint{
		BaseTarget:      baseTarget,
		EndpointURL:     candidateURL,
		StatusCode:      statusCode,
		LatencyMs:       latencyMs,
		AllowedMethods:  dedupeStrings(allowedMethods),
		DetectionMethod: detectionMethod,
		EngineHint:      engineHint,
		IDEType:         ideType,
		DiscoveredFrom:  source,
		ResponseSample:  sampleBody,
		Headers:         respHeaders,
	}, true
}

// isConfirmedGraphQLResponse checks for definitive GraphQL JSON signatures while avoiding false-positive HTML/generic JSON pages
func isConfirmedGraphQLResponse(body string) bool {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}

	strongIndicators := []string{
		`"__typename"`,
		`"__schema"`,
		`"Cannot query field"`,
		`"Must provide query string"`,
		`"GraphQL.ExecutionError"`,
		`"GRAPHQL_PARSE_FAILED"`,
		`"GRAPHQL_VALIDATION_FAILED"`,
		`"Syntax Error: Expected"`,
		`"Syntax Error GraphQL"`,
		`"Validation error of type FieldUndefined"`,
		`"Field '__gqlhunter_probe_field' doesn't exist"`,
		`"field \"__gqlhunter_probe_field\" not found"`,
		`"Unknown field \"__gqlhunter_probe_field\""`,
		`"query_root"`,
		`"PersistedQueryNotFound"`,
		`"extensions":{"code":"`,
	}

	for _, ind := range strongIndicators {
		if strings.Contains(trimmed, ind) {
			return true
		}
	}

	// Check combination of "data" and/or "errors" with "locations" or "message"
	hasDataOrErrors := strings.Contains(trimmed, `"data":`) || strings.Contains(trimmed, `"errors":`)
	hasGraphQLStructure := strings.Contains(trimmed, `"locations":[`) ||
		strings.Contains(trimmed, `"Query"`) ||
		strings.Contains(trimmed, `"query_root"`) ||
		(strings.Contains(trimmed, `"errors":[{`) && strings.Contains(trimmed, `"message":`))

	return hasDataOrErrors && hasGraphQLStructure
}

func detectIDE(body string) string {
	for ideName, markers := range IDESignatures {
		for _, m := range markers {
			if strings.Contains(body, m) {
				return ideName
			}
		}
	}
	return ""
}

func detectEngine(body string, hdrs map[string][]string) string {
	combined := body
	for k, v := range hdrs {
		combined += " " + k + ": " + strings.Join(v, ",")
	}
	for engine, sigs := range EngineSignatures {
		for _, sig := range sigs {
			if strings.Contains(strings.ToLower(combined), strings.ToLower(sig)) {
				return engine
			}
		}
	}
	return "Generic GraphQL"
}

func (f *Finder) scrapeJSForEndpoints(pageURL, baseOrigin string) []string {
	var discovered []string
	resp, err := f.Client.DoRaw("GET", pageURL, nil, nil)
	if err != nil || resp == nil {
		return nil
	}

	// Scan inline scripts in the HTML itself
	discovered = append(discovered, extractGQLFromText(resp.Body, baseOrigin)...)

	// Extract up to 15 linked JS files and scan them
	matches := ScriptSrcRegex.FindAllStringSubmatch(resp.Body, 15)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		scriptURL := resolveRefURL(baseOrigin, pageURL, m[1])
		if scriptURL == "" {
			continue
		}
		jsResp, err := f.Client.DoRaw("GET", scriptURL, nil, nil)
		if err == nil && jsResp != nil && jsResp.StatusCode == 200 {
			discovered = append(discovered, extractGQLFromText(jsResp.Body, baseOrigin)...)
		}
	}

	return dedupeStrings(discovered)
}

func extractGQLFromText(content, baseOrigin string) []string {
	var out []string
	for _, rx := range JSEndpointRegexes {
		matches := rx.FindAllStringSubmatch(content, 30)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			candidate := strings.TrimSpace(m[1])
			lower := strings.ToLower(candidate)
			if !strings.Contains(lower, "graphql") && !strings.Contains(lower, "gql") && !strings.Contains(lower, "query") {
				continue
			}
			if strings.HasPrefix(candidate, "http://") || strings.HasPrefix(candidate, "https://") {
				out = append(out, candidate)
			} else if strings.HasPrefix(candidate, "/") && !strings.HasPrefix(candidate, "//") {
				out = append(out, baseOrigin+candidate)
			}
		}
	}
	return out
}

func resolveRefURL(baseOrigin, pageURL, ref string) string {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}
	if strings.HasPrefix(ref, "//") {
		if strings.HasPrefix(baseOrigin, "https:") {
			return "https:" + ref
		}
		return "http:" + ref
	}
	if strings.HasPrefix(ref, "/") {
		return baseOrigin + ref
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(rel).String()
}

func normalizeTargetURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

func copyInterestingHeaders(src map[string][]string, dst map[string]string) {
	interesting := []string{"server", "x-powered-by", "content-type", "access-control-allow-origin", "x-hasura-role", "x-request-id"}
	for k, vals := range src {
		kl := strings.ToLower(k)
		for _, want := range interesting {
			if kl == want && len(vals) > 0 {
				dst[k] = vals[0]
			}
		}
	}
}

func truncateSample(s string, max int) string {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "\n", " "), "\r", "")
	if len(clean) > max {
		return clean[:max] + "..."
	}
	return clean
}

func loadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, sc.Err()
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
