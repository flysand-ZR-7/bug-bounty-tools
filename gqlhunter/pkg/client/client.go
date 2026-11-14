package client

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

// GQLClient wraps http.Client with custom headers, rate-limiting, and curl builder helpers
type GQLClient struct {
	HTTPClient    *http.Client
	CustomHeaders map[string]string
	Cookies       string
	UserAgent     string
	Insecure      bool
	RateLimiter   <-chan time.Time
	mu            sync.Mutex
}

// ResponseData holds a simplified HTTP response with timing for inspection
type ResponseData struct {
	StatusCode int
	Body       string
	RawBytes   []byte
	Headers    http.Header
	Duration   time.Duration
	FinalURL   string
}

var sensitiveHeaderNames = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"www-authenticate":     true,
	"proxy-authenticate":   true,
	"cookie":               true,
	"set-cookie":           true,
	"authentication":       true,
	"password":             true,
	"x-api-key":            true,
	"api-key":              true,
	"apikey":               true,
	"x-auth-token":         true,
	"x-access-token":       true,
	"x-amz-security-token": true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	"private-token":        true,
	"x-session-id":         true,
	"session-id":           true,
}

var sensitiveHeaderSubstrings = []string{
	"authorization", "api-key", "api_key", "apikey", "token", "secret", "password", "cookie", "session",
}

// IsSensitiveHeader checks if a header name carries credentials that should be redacted in evidence files
func IsSensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if sensitiveHeaderNames[n] {
		return true
	}
	for _, sub := range sensitiveHeaderSubstrings {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

// NewClient initializes a configured GQLClient from Options
func NewClient(opts *types.Options) (*GQLClient, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !opts.VerifySSL,
		},
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     30 * time.Second,
	}

	if opts.ProxyURL != "" {
		parsedProxy, err := url.Parse(opts.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", opts.ProxyURL, err)
		}
		tr.Proxy = http.ProxyURL(parsedProxy)
	}

	headers := make(map[string]string)
	for _, h := range opts.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	if opts.BearerToken != "" {
		headers["Authorization"] = "Bearer " + strings.TrimSpace(opts.BearerToken)
	}

	ua := opts.UserAgent
	if ua == "" {
		ua = "gqlhunter/2.0 (+https://github.com/bugbounty-tools/gqlhunter)"
	}

	var limiter <-chan time.Time
	if opts.RateLimit > 0 {
		interval := time.Second / time.Duration(opts.RateLimit)
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		ticker := time.NewTicker(interval)
		limiter = ticker.C
	}

	return &GQLClient{
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   time.Duration(opts.Timeout) * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		CustomHeaders: headers,
		Cookies:       opts.Cookies,
		UserAgent:     ua,
		Insecure:      !opts.VerifySSL,
		RateLimiter:   limiter,
	}, nil
}

func (c *GQLClient) waitRateLimit() {
	if c.RateLimiter != nil {
		<-c.RateLimiter
	}
}

func (c *GQLClient) applyHeaders(req *http.Request, extraHeaders map[string]string) {
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/graphql-response+json, application/json;q=0.9, text/html;q=0.8, */*;q=0.7")
	if c.Cookies != "" {
		req.Header.Set("Cookie", c.Cookies)
	}
	for k, v := range c.CustomHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
}

// DoRaw executes an arbitrary HTTP request and reads up to 15MB of body
func (c *GQLClient) DoRaw(method, targetURL string, body []byte, extraHeaders map[string]string) (*ResponseData, error) {
	c.waitRateLimit()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req, extraHeaders)

	start := time.Now()
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 15*1024*1024)
	rawBytes, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}

	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	return &ResponseData{
		StatusCode: resp.StatusCode,
		Body:       string(rawBytes),
		RawBytes:   rawBytes,
		Headers:    resp.Header,
		Duration:   time.Since(start),
		FinalURL:   finalURL,
	}, nil
}

// PostJSON sends a standard GraphQL JSON POST request: {"query": "...", "variables": {...}}
func (c *GQLClient) PostJSON(targetURL, query string, variables map[string]interface{}, extraHeaders map[string]string) (*ResponseData, error) {
	payload := map[string]interface{}{
		"query": query,
	}
	if len(variables) > 0 {
		payload["variables"] = variables
	}
	return c.PostPayloadJSON(targetURL, payload, extraHeaders)
}

// PostPayloadJSON sends an arbitrary JSON payload (map or slice for batching) via POST
func (c *GQLClient) PostPayloadJSON(targetURL string, payload interface{}, extraHeaders map[string]string) (*ResponseData, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	hdrs := map[string]string{
		"Content-Type": "application/json",
	}
	for k, v := range extraHeaders {
		hdrs[k] = v
	}
	return c.DoRaw(http.MethodPost, targetURL, data, hdrs)
}

// PostRawGraphQL sends a POST request with Content-Type: application/graphql and raw query body
func (c *GQLClient) PostRawGraphQL(targetURL, query string) (*ResponseData, error) {
	hdrs := map[string]string{
		"Content-Type": "application/graphql",
	}
	return c.DoRaw(http.MethodPost, targetURL, []byte(query), hdrs)
}

// PostFormURLEncoded sends a POST request with Content-Type: application/x-www-form-urlencoded
func (c *GQLClient) PostFormURLEncoded(targetURL, query string) (*ResponseData, error) {
	form := url.Values{}
	form.Set("query", query)
	hdrs := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}
	return c.DoRaw(http.MethodPost, targetURL, []byte(form.Encode()), hdrs)
}

// GetQuery sends a GET request with ?query=...
func (c *GQLClient) GetQuery(targetURL, query string) (*ResponseData, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("query", query)
	u.RawQuery = q.Encode()
	return c.DoRaw(http.MethodGet, u.String(), nil, nil)
}

// shQuote safely quotes a string for POSIX shells
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// BuildVerifyCurlPost builds a reproducible heredoc-based curl POST command (matching davidfortytwo/graphql-scanner)
func (c *GQLClient) BuildVerifyCurlPost(targetURL string, payload interface{}, redact bool) string {
	var lines []string
	lines = append(lines, fmt.Sprintf("curl -sS -X POST %s \\", shQuote(targetURL)))
	if c.Insecure {
		lines = append(lines, "  -k \\")
	}
	lines = append(lines, "  -H 'Content-Type: application/json' \\")
	lines = append(lines, "  -H 'Accept: application/graphql-response+json, application/json' \\")
	for _, hLine := range c.formatHeaderFlags(redact) {
		lines = append(lines, "  "+hLine+" \\")
	}
	lines = append(lines, "  --data-binary @- <<'JSON'")
	pretty, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		lines = append(lines, fmt.Sprintf("%v", payload))
	} else {
		lines = append(lines, string(pretty))
	}
	lines = append(lines, "JSON")
	return strings.Join(lines, "\n")
}

// BuildVerifyCurlGet builds a reproducible curl GET command
func (c *GQLClient) BuildVerifyCurlGet(targetURL, query string, redact bool) string {
	u, err := url.Parse(targetURL)
	fullURL := targetURL
	if err == nil && query != "" {
		q := u.Query()
		q.Set("query", query)
		u.RawQuery = q.Encode()
		fullURL = u.String()
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("curl -sS -X GET %s", shQuote(fullURL)))
	if c.Insecure {
		parts = append(parts, "-k")
	}
	parts = append(parts, "-H 'Accept: application/graphql-response+json, application/json'")
	parts = append(parts, c.formatHeaderFlags(redact)...)
	return strings.Join(parts, " \\\n  ")
}

// BuildVerifyCurlURLEncoded builds a reproducible curl POST x-www-form-urlencoded command
func (c *GQLClient) BuildVerifyCurlURLEncoded(targetURL, query string, redact bool) string {
	vals := url.Values{}
	vals.Set("query", query)
	var parts []string
	parts = append(parts, fmt.Sprintf("curl -sS -X POST %s", shQuote(targetURL)))
	if c.Insecure {
		parts = append(parts, "-k")
	}
	parts = append(parts, "-H 'Content-Type: application/x-www-form-urlencoded'")
	parts = append(parts, "-H 'Accept: application/graphql-response+json, application/json'")
	parts = append(parts, c.formatHeaderFlags(redact)...)
	parts = append(parts, fmt.Sprintf("--data %s", shQuote(vals.Encode())))
	return strings.Join(parts, " \\\n  ")
}

// BuildVerifyCurlOptions builds a reproducible curl OPTIONS command for CORS verification
func (c *GQLClient) BuildVerifyCurlOptions(targetURL string, redact bool) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("curl -i -sS -X OPTIONS %s", shQuote(targetURL)))
	if c.Insecure {
		parts = append(parts, "-k")
	}
	parts = append(parts, "-H 'Origin: https://evil.example.com'")
	parts = append(parts, "-H 'Access-Control-Request-Method: POST'")
	parts = append(parts, "-H 'Access-Control-Request-Headers: content-type'")
	parts = append(parts, c.formatHeaderFlags(redact)...)
	return strings.Join(parts, " \\\n  ")
}

func (c *GQLClient) formatHeaderFlags(redact bool) []string {
	var flags []string
	for k, v := range c.CustomHeaders {
		val := v
		if redact && IsSensitiveHeader(k) {
			val = "<redacted>"
		}
		flags = append(flags, fmt.Sprintf("-H %s", shQuote(k+": "+val)))
	}
	if c.Cookies != "" {
		val := c.Cookies
		if redact {
			val = "<redacted>"
		}
		flags = append(flags, fmt.Sprintf("-H %s", shQuote("Cookie: "+val)))
	}
	return flags
}

// FormatCurl builds a compact single/multi-line curl command for auto-generated queries
func (c *GQLClient) FormatCurl(targetURL, method, contentType, body string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("curl -sS -X %s %s", method, shQuote(targetURL)))
	if c.Insecure {
		parts = append(parts, "-k")
	}
	if contentType != "" {
		parts = append(parts, fmt.Sprintf("-H %s", shQuote("Content-Type: "+contentType)))
	}
	parts = append(parts, c.formatHeaderFlags(false)...)
	if body != "" {
		parts = append(parts, fmt.Sprintf("--data-raw %s", shQuote(body)))
	}
	return strings.Join(parts, " \\\n  ")
}
