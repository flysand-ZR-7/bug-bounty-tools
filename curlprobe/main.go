package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/bugbounty-tools/curlprobe/pkg/prober"
)

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(val string) error {
	*h = append(*h, val)
	return nil
}

const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cDim     = "\033[2m"
	cRed     = "\033[0;31m"
	cGreen   = "\033[0;32m"
	cYellow  = "\033[1;33m"
	cCyan    = "\033[0;36m"
	cMagenta = "\033[0;35m"
)

const bannerText = `
  ___ _   _ _ __ _ _ __  _ __ ___ | |__   ___ 
 / __| | | | '__| | '_ \| '__/ _ \| '_ \ / _ \
| (__| |_| | |  | | |_) | | | (_) | |_) |  __/
 \___|\__,_|_|  |_| .__/|_|  \___/|_.__/ \___|
                   |_|    v2.0.0 (200/301/302/404 Recon Edition)
`

func main() {
	var opts prober.Options
	var headers headerFlags
	var showAll bool
	var noFallback bool
	var showVersion bool

	flag.StringVar(&opts.InputFile, "l", "", "Input file with URLs/hosts (one per line)")
	flag.StringVar(&opts.SingleURL, "u", "", "Single target URL or domain")
	flag.StringVar(&opts.MatchCodes, "mc", "", "Show only these status codes (e.g. -mc 200,301,302,403,404 or 2xx,3xx)")
	flag.StringVar(&opts.FilterCodes, "fc", "", "Hide these status codes (e.g. -fc 404,400)")
	flag.BoolVar(&opts.FollowRedirects, "fr", false, "Follow redirects AND show full status chain (e.g. [301 -> 200])")
	flag.IntVar(&opts.MaxRedirects, "max-redirs", 5, "Max redirects to follow when -fr is enabled")
	flag.StringVar(&opts.OutputFile, "o", "", "Save matched results to file")
	flag.StringVar(&opts.OutputDir, "o-dir", "", "Split results by status code into directory (200.txt, 301.txt, 302.txt, 404.txt)")
	flag.StringVar(&opts.OutputMarkdown, "md", "", "Save structured Markdown recon table to file")
	flag.BoolVar(&opts.ShowTitle, "title", false, "Extract and show HTML <title>")
	flag.BoolVar(&opts.ShowCL, "cl", false, "Show Content-Length / response size")
	flag.BoolVar(&opts.ShowCT, "ct", false, "Show Content-Type header")
	flag.BoolVar(&opts.ShowServer, "server", false, "Show Server / X-Powered-By / CDN tech")
	flag.BoolVar(&opts.ShowRT, "rt", false, "Show response time in ms")
	flag.BoolVar(&showAll, "all", false, "Enable all recon enrichments (-title -cl -ct -server -rt)")
	flag.StringVar(&opts.Method, "X", "GET", "HTTP request method (GET, HEAD, POST, OPTIONS)")
	flag.Var(&headers, "H", "Custom HTTP header 'Name: Value' (repeatable)")
	flag.StringVar(&opts.ProxyURL, "proxy", "", "HTTP/SOCKS5 proxy URL (e.g. http://127.0.0.1:8080)")
	flag.BoolVar(&opts.InsecureTLS, "k", true, "Skip SSL/TLS certificate verification (default: true)")
	flag.BoolVar(&noFallback, "no-fallback", false, "Disable automatic http:// fallback when https:// fails")
	flag.IntVar(&opts.Threads, "t", 20, "Parallel worker threads")
	flag.IntVar(&opts.Timeout, "timeout", 10, "Seconds per request")
	flag.IntVar(&opts.Retries, "retries", 1, "Retries on connection failure")
	flag.BoolVar(&opts.JSONOutput, "json", false, "Output results in JSON Lines (JSONL) format")
	flag.BoolVar(&opts.Silent, "silent", false, "No banner or summary, matched URLs only")
	flag.BoolVar(&opts.NoColor, "no-color", false, "Disable colored output")
	flag.BoolVar(&showVersion, "v", false, "Print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println("curlprobe v2.0.0")
		os.Exit(0)
	}

	if showAll {
		opts.ShowTitle = true
		opts.ShowCL = true
		opts.ShowCT = true
		opts.ShowServer = true
		opts.ShowRT = true
	}
	opts.HTTPFallback = !noFallback
	opts.Headers = headers

	targets := collectTargets(&opts)
	if len(targets) == 0 {
		printBanner(opts.NoColor)
		fmt.Println("Usage:")
		fmt.Println("  curlprobe -l targets.txt -mc 200,301,302,404 -title")
		fmt.Println("  curlprobe -l targets.txt -mc 200,301,302 -fr -all -o-dir ./by_status")
		fmt.Println("  curlprobe -u https://example.com -all")
		fmt.Println("\nRun 'curlprobe -h' for all options.")
		os.Exit(0)
	}

	if !opts.Silent {
		printBanner(opts.NoColor)
		fmt.Printf("%s[*] Targets: %d | Threads: %d | Timeout: %ds | Retries: %d | Follow-Redirects: %v%s\n\n",
			col(opts.NoColor, cDim), len(targets), opts.Threads, opts.Timeout, opts.Retries, opts.FollowRedirects, col(opts.NoColor, cReset))
	}

	var outFile *os.File
	if opts.OutputFile != "" {
		f, err := os.Create(opts.OutputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Cannot create output file %q: %v\n", opts.OutputFile, err)
			os.Exit(1)
		}
		defer f.Close()
		outFile = f
	}

	if opts.OutputDir != "" {
		if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Cannot create output directory %q: %v\n", opts.OutputDir, err)
			os.Exit(1)
		}
	}

	engine, err := prober.NewProber(&opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Prober init error: %v\n", err)
		os.Exit(1)
	}

	jobs := make(chan string, len(targets))
	var wg sync.WaitGroup
	var outMu sync.Mutex
	statusCounts := make(map[int]int)
	var allResults []*prober.ProbeResult

	threads := opts.Threads
	if threads < 1 {
		threads = 10
	}

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				res, ok := engine.ProbeTarget(target)
				if !ok || res == nil {
					continue
				}

				colorLine, plainLine := formatResultLine(res, &opts)

				outMu.Lock()
				statusCounts[res.InitialCode]++
				allResults = append(allResults, res)

				if opts.JSONOutput {
					jb, _ := json.Marshal(res)
					fmt.Println(string(jb))
					if outFile != nil {
						_, _ = outFile.WriteString(string(jb) + "\n")
					}
				} else {
					fmt.Println(colorLine)
					if outFile != nil {
						_, _ = outFile.WriteString(plainLine + "\n")
					}
				}

				if opts.OutputDir != "" {
					saveByStatus(opts.OutputDir, res, plainLine)
				}
				outMu.Unlock()
			}
		}()
	}

	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()

	if opts.OutputMarkdown != "" {
		_ = writeMarkdownTable(opts.OutputMarkdown, allResults)
	}

	if !opts.Silent {
		printSummary(len(targets), len(allResults), statusCounts, opts.OutputDir, opts.NoColor)
	}
}

func formatResultLine(res *prober.ProbeResult, opts *prober.Options) (string, string) {
	noCol := opts.NoColor

	// Build status badge: [200], [301], [302], or [301 -> 200] when -fr is active
	var chainStrs []string
	for _, sc := range res.StatusChain {
		chainStrs = append(chainStrs, strconv.Itoa(sc))
	}
	badgeText := "[" + strings.Join(chainStrs, " -> ") + "]"
	badgeColor := colorForStatus(res.InitialCode, noCol) + badgeText + col(noCol, cReset)

	// Build redirect destination for 301 / 302 / 303 / 307 / 308
	redirColor := ""
	redirPlain := ""
	if res.InitialCode >= 300 && res.InitialCode < 400 {
		dest := res.RedirectLocation
		if opts.FollowRedirects && res.EffectiveURL != "" && res.EffectiveURL != res.ProbedURL {
			dest = res.EffectiveURL
		}
		if dest != "" {
			crossTag := ""
			if res.CrossHostRedir {
				crossTag = " [EXTERNAL-REDIRECT]"
			}
			redirColor = fmt.Sprintf(" %s-> %s%s%s", col(noCol, cCyan), dest, crossTag, col(noCol, cReset))
			redirPlain = fmt.Sprintf(" -> %s%s", dest, crossTag)
		}
	}

	var extraColor, extraPlain []string

	if opts.ShowTitle && res.Title != "" {
		extraColor = append(extraColor, fmt.Sprintf("%s[%s]%s", col(noCol, cBold), res.Title, col(noCol, cReset)))
		extraPlain = append(extraPlain, fmt.Sprintf("[%s]", res.Title))
	}
	if opts.ShowCL {
		extraColor = append(extraColor, fmt.Sprintf("%s[%dB]%s", col(noCol, cDim), res.ContentLength, col(noCol, cReset)))
		extraPlain = append(extraPlain, fmt.Sprintf("[%dB]", res.ContentLength))
	}
	if opts.ShowCT && res.ContentType != "" {
		extraColor = append(extraColor, fmt.Sprintf("%s[%s]%s", col(noCol, cDim), res.ContentType, col(noCol, cReset)))
		extraPlain = append(extraPlain, fmt.Sprintf("[%s]", res.ContentType))
	}
	if opts.ShowServer && res.ServerTech != "" {
		extraColor = append(extraColor, fmt.Sprintf("%s[%s]%s", col(noCol, cMagenta), res.ServerTech, col(noCol, cReset)))
		extraPlain = append(extraPlain, fmt.Sprintf("[%s]", res.ServerTech))
	}
	if opts.ShowRT {
		extraColor = append(extraColor, fmt.Sprintf("%s[%dms]%s", col(noCol, cDim), res.ResponseTimeMs, col(noCol, cReset)))
		extraPlain = append(extraPlain, fmt.Sprintf("[%dms]", res.ResponseTimeMs))
	}

	cSuffix := ""
	pSuffix := ""
	if len(extraColor) > 0 {
		cSuffix = " " + strings.Join(extraColor, " ")
		pSuffix = " " + strings.Join(extraPlain, " ")
	}

	return fmt.Sprintf("%s %s%s%s", badgeColor, res.ProbedURL, redirColor, cSuffix),
		fmt.Sprintf("%s %s%s%s", badgeText, res.ProbedURL, redirPlain, pSuffix)
}

func saveByStatus(dir string, res *prober.ProbeResult, plainLine string) {
	p1 := filepath.Join(dir, fmt.Sprintf("%d.txt", res.InitialCode))
	appendLine(p1, plainLine)
	if res.FinalCode != res.InitialCode {
		p2 := filepath.Join(dir, fmt.Sprintf("%d.txt", res.FinalCode))
		appendLine(p2, plainLine)
	}
}

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

func writeMarkdownTable(path string, results []*prober.ProbeResult) error {
	var sb strings.Builder
	sb.WriteString("# curlprobe v2.0 Recon Results\n\n")
	sb.WriteString("| Status Chain | URL | Redirect Target (`301`/`302`) | Title | Size | Server / Tech | Latency |\n")
	sb.WriteString("|---|---|---|---|---|---|---|\n")
	for _, r := range results {
		var chain []string
		for _, c := range r.StatusChain {
			chain = append(chain, strconv.Itoa(c))
		}
		redir := r.RedirectLocation
		if redir == "" {
			redir = "-"
		}
		cleanTitle := strings.ReplaceAll(r.Title, "|", "\\|")
		cleanServer := strings.ReplaceAll(r.ServerTech, "|", "\\|")
		sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | %s | %dB | %s | %dms |\n",
			strings.Join(chain, " -> "), r.ProbedURL, redir, cleanTitle, r.ContentLength, cleanServer, r.ResponseTimeMs))
	}
	return os.WriteFile(path, []byte(sb.String()), 0644)
}

func printSummary(totalProbed, matched int, counts map[int]int, outDir string, noColor bool) {
	var codes []int
	for c := range counts {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	var parts []string
	for _, c := range codes {
		parts = append(parts, fmt.Sprintf("%d:%d", c, counts[c]))
	}
	breakdown := "none"
	if len(parts) > 0 {
		breakdown = strings.Join(parts, " | ")
	}
	fmt.Printf("\n%s[*] Done. Total probed: %d | Matched: %d (%s)%s\n",
		col(noColor, cDim), totalProbed, matched, breakdown, col(noColor, cReset))
	if outDir != "" {
		fmt.Printf("%s[✓] Per-status files saved in: %s/ (e.g. 200.txt, 301.txt, 302.txt, 404.txt)%s\n",
			col(noColor, cCyan), outDir, col(noColor, cReset))
	}
}

func colorForStatus(code int, noColor bool) string {
	if noColor {
		return ""
	}
	switch code / 100 {
	case 2:
		return cGreen
	case 3:
		return cCyan
	case 4:
		return cYellow
	case 5:
		return cRed
	default:
		return cMagenta
	}
}

func col(noColor bool, code string) string {
	if noColor {
		return ""
	}
	return code
}

func printBanner(noColor bool) {
	fmt.Printf("%s%s%s%s\n", col(noColor, cBold), col(noColor, cCyan), bannerText, col(noColor, cReset))
}

func collectTargets(opts *prober.Options) []string {
	var out []string
	if opts.SingleURL != "" {
		out = append(out, strings.TrimSpace(opts.SingleURL))
	}
	if opts.InputFile != "" {
		f, err := os.Open(opts.InputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] File not found: %s\n", opts.InputFile)
			os.Exit(1)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
	}
	if len(out) == 0 && isPipedStdin() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				out = append(out, line)
			}
		}
	}
	return out
}

func isPipedStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}
