package prober

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Options configures curlprobe v2.0 behavior
type Options struct {
	InputFile       string
	SingleURL       string
	MatchCodes      string
	FilterCodes     string
	OutputFile      string
	OutputDir       string
	OutputMarkdown  string
	Threads         int
	Timeout         int
	Retries         int
	MaxRedirects    int
	FollowRedirects bool
	HTTPFallback    bool
	InsecureTLS     bool
	Method          string
	ProxyURL        string
	Headers         []string
	UserAgent       string
	ShowTitle       bool
	ShowCL          bool
	ShowCT          bool
	ShowServer      bool
	ShowRT          bool
	JSONOutput      bool
	Silent          bool
	NoColor         bool
}

// RedirectHop records a single step in a 301/302/307/308 redirect chain
type RedirectHop struct {
	StatusCode int    `json:"status_code"`
	URL        string `json:"url"`
	Location   string `json:"location,omitempty"`
}

// ProbeResult holds the full recon result for a single target URL
type ProbeResult struct {
	InputTarget      string        `json:"input_target"`
	ProbedURL        string        `json:"url"`
	InitialCode      int           `json:"initial_code"`
	FinalCode        int           `json:"status_code"`
	StatusChain      []int         `json:"status_chain"`
	RedirectLocation string        `json:"redirect_url,omitempty"`
	EffectiveURL     string        `json:"effective_url,omitempty"`
	RedirectHops     []RedirectHop `json:"redirect_hops,omitempty"`
	CrossHostRedir   bool          `json:"cross_host_redirect,omitempty"`
	Title            string        `json:"title,omitempty"`
	ContentLength    int64         `json:"content_length"`
	ContentType      string        `json:"content_type,omitempty"`
	ServerTech       string        `json:"server_tech,omitempty"`
	ResponseTimeMs   int64         `json:"response_time_ms"`
}

var titleRegex = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var whitespaceRegex = regexp.MustCompile(`\s+`)

// Prober manages HTTP probing workers
type Prober struct {
	Opts          *Options
	BaseTransport *http.Transport
	CustomHeaders map[string]string
}

// NewProber creates a configured Prober
func NewProber(opts *Options) (*Prober, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.InsecureTLS,
		},
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     30 * time.Second,
	}

	if opts.ProxyURL != "" {
		u, err := url.Parse(opts.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", opts.ProxyURL, err)
		}
		tr.Proxy = http.ProxyURL(u)
	}

	hdrs := make(map[string]string)
	for _, h := range opts.Headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			hdrs[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	if opts.UserAgent == "" {
		opts.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 curlprobe/2.0"
	}
	if opts.Method == "" {
		opts.Method = "GET"
	}
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 5
	}

	return &Prober{
		Opts:          opts,
		BaseTransport: tr,
		CustomHeaders: hdrs,
	}, nil
}

// ProbeTarget probes a single target URL (with retries and optional https -> http fallback)
func (p *Prober) ProbeTarget(rawTarget string) (*ProbeResult, bool) {
	rawTarget = strings.TrimSpace(rawTarget)
	if rawTarget == "" || strings.HasPrefix(rawTarget, "#") {
		return nil, false
	}

	var candidates []string
	if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") {
		candidates = append(candidates, rawTarget)
	} else {
		candidates = append(candidates, "https://"+rawTarget)
		if p.Opts.HTTPFallback {
			candidates = append(candidates, "http://"+rawTarget)
		}
	}

	var res *ProbeResult
	for _, cand := range candidates {
		for attempt := 0; attempt <= p.Opts.Retries; attempt++ {
			r, err := p.executeSingleProbe(rawTarget, cand)
			if err == nil && r != nil {
				res = r
				break
			}
		}
		if res != nil {
			break
		}
	}

	if res == nil {
		return nil, false
	}

	// Apply Filter Codes (-fc) and Match Codes (-mc)
	if !p.passesFilters(res) {
		return nil, false
	}

	return res, true
}

func (p *Prober) executeSingleProbe(rawTarget, targetURL string) (*ProbeResult, error) {
	var hops []RedirectHop
	var statusChain []int
	var firstLocation string

	client := &http.Client{
		Transport: p.BaseTransport,
		Timeout:   time.Duration(p.Opts.Timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.Response != nil {
				sc := req.Response.StatusCode
				loc := req.Response.Header.Get("Location")
				prevURL := targetURL
				if len(via) > 0 {
					prevURL = via[len(via)-1].URL.String()
				}
				resolvedLoc := resolveLocation(prevURL, loc)
				statusChain = append(statusChain, sc)
				hops = append(hops, RedirectHop{
					StatusCode: sc,
					URL:        prevURL,
					Location:   resolvedLoc,
				})
				if firstLocation == "" && resolvedLoc != "" {
					firstLocation = resolvedLoc
				}
			}
			// If FollowRedirects (-fr) is false, stop immediately at the 301/302 response!
			if !p.Opts.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= p.Opts.MaxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequest(p.Opts.Method, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", p.Opts.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7")
	for k, v := range p.CustomHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	elapsedMs := time.Since(start).Milliseconds()

	// Limit body read to 512KB (plenty for <title> and content size)
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	bodyStr := string(bodyBytes)

	statusChain = append(statusChain, resp.StatusCode)
	initialCode := statusChain[0]
	finalCode := resp.StatusCode

	locHeader := resp.Header.Get("Location")
	if firstLocation == "" && locHeader != "" {
		firstLocation = resolveLocation(targetURL, locHeader)
	} else if firstLocation != "" {
		firstLocation = resolveLocation(targetURL, firstLocation)
	}

	effectiveURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		effectiveURL = resp.Request.URL.String()
	}

	cl := resp.ContentLength
	if cl < 0 {
		cl = int64(len(bodyBytes))
	}

	ct := resp.Header.Get("Content-Type")
	if idx := strings.Index(ct, ";"); idx != -1 {
		ct = strings.TrimSpace(ct[:idx])
	}

	title := ""
	if p.Opts.ShowTitle {
		if m := titleRegex.FindStringSubmatch(bodyStr); len(m) >= 2 {
			title = strings.TrimSpace(whitespaceRegex.ReplaceAllString(m[1], " "))
			if len(title) > 100 {
				title = title[:100] + "..."
			}
		}
	}

	serverTech := extractServerTech(resp.Header)
	crossHost := isCrossHostRedirect(targetURL, firstLocation, effectiveURL)

	return &ProbeResult{
		InputTarget:      rawTarget,
		ProbedURL:        targetURL,
		InitialCode:      initialCode,
		FinalCode:        finalCode,
		StatusChain:      statusChain,
		RedirectLocation: firstLocation,
		EffectiveURL:     effectiveURL,
		RedirectHops:     hops,
		CrossHostRedir:   crossHost,
		Title:            title,
		ContentLength:    cl,
		ContentType:      ct,
		ServerTech:       serverTech,
		ResponseTimeMs:   elapsedMs,
	}, nil
}

// passesFilters checks -fc (FilterCodes) and -mc (MatchCodes) against both InitialCode (301/302) and FinalCode
func (p *Prober) passesFilters(res *ProbeResult) bool {
	if p.Opts.FilterCodes != "" {
		for _, tok := range strings.Split(p.Opts.FilterCodes, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			// Filter if final code matches (or initial code when not following redirects)
			if codeMatchesToken(res.FinalCode, tok) || (!p.Opts.FollowRedirects && codeMatchesToken(res.InitialCode, tok)) {
				return false
			}
		}
	}

	if p.Opts.MatchCodes != "" {
		matched := false
		for _, tok := range strings.Split(p.Opts.MatchCodes, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			for _, c := range res.StatusChain {
				if codeMatchesToken(c, tok) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}

	return true
}

func codeMatchesToken(code int, token string) bool {
	token = strings.ToLower(strings.TrimSpace(token))
	codeStr := strconv.Itoa(code)
	if len(token) == 3 && strings.HasSuffix(token, "xx") && len(codeStr) == 3 {
		return codeStr[0] == token[0]
	}
	return codeStr == token
}

func resolveLocation(baseURL, loc string) string {
	if strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") {
		return loc
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return loc
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return u.ResolveReference(ref).String()
}

func isCrossHostRedirect(origURL, locURL, effURL string) bool {
	u1, err1 := url.Parse(origURL)
	target := locURL
	if target == "" {
		target = effURL
	}
	u2, err2 := url.Parse(target)
	if err1 != nil || err2 != nil || u1.Host == "" || u2.Host == "" {
		return false
	}
	h1 := strings.TrimPrefix(strings.ToLower(u1.Hostname()), "www.")
	h2 := strings.TrimPrefix(strings.ToLower(u2.Hostname()), "www.")
	return h1 != h2
}

func extractServerTech(h http.Header) string {
	var parts []string
	if srv := h.Get("Server"); srv != "" {
		parts = append(parts, srv)
	}
	if xpb := h.Get("X-Powered-By"); xpb != "" {
		parts = append(parts, xpb)
	}
	if h.Get("CF-Ray") != "" && !strings.Contains(strings.ToLower(strings.Join(parts, " ")), "cloudflare") {
		parts = append(parts, "Cloudflare")
	}
	return strings.Join(parts, " / ")
}
