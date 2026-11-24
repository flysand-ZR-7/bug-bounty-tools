package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bugbounty-tools/gqlhunter/pkg/client"
	"github.com/bugbounty-tools/gqlhunter/pkg/finder"
	"github.com/bugbounty-tools/gqlhunter/pkg/generator"
	"github.com/bugbounty-tools/gqlhunter/pkg/introspection"
	"github.com/bugbounty-tools/gqlhunter/pkg/report"
	"github.com/bugbounty-tools/gqlhunter/pkg/scanner"
	"github.com/bugbounty-tools/gqlhunter/pkg/types"
)

type headerSlice []string

func (h *headerSlice) String() string { return strings.Join(*h, ", ") }
func (h *headerSlice) Set(val string) error {
	*h = append(*h, val)
	return nil
}

const banner = `
   ______ ____    __    __  __            __           
  / ____// __ \  / /   / / / /__  ______ / /____  _____
 / / __ / / / / / /   / /_/ / / / / __ \/ __/ _ \/ ___/
/ /_/ // /_/ / / /___/ __  / /_/ / / / / /_/  __/ /    
\____/ \___\_\/_____/_/ /_/\__,_/_/ /_/\__/\___/_/     v2.0
  GraphQL Endpoint Finder • Introspection Viewer • Vulnerability Scanner
`

func main() {
	var opts types.Options
	var headers headerSlice
	var directTarget string
	var insecureTLS bool
	var noJSScrape bool

	flag.StringVar(&opts.SingleURL, "u", "", "Single URL or domain to probe for GraphQL endpoints (e.g. https://example.com)")
	flag.StringVar(&opts.URLListFile, "l", "", "File (.txt) containing list of URLs/domains to probe")
	flag.StringVar(&directTarget, "t", "", "Direct GraphQL endpoint URL (compatible with graphql-scanner -t)")
	flag.StringVar(&opts.WordlistFile, "w", "", "Custom wordlist of GraphQL endpoint paths to append")
	flag.BoolVar(&opts.CustomPathsOnly, "custom-only", false, "Use only custom wordlist (-w) instead of built-in 65+ GraphQL paths")
	flag.IntVar(&opts.Threads, "c", 20, "Concurrency / worker threads for endpoint discovery")
	flag.IntVar(&opts.Timeout, "timeout", 12, "HTTP request timeout in seconds")
	flag.IntVar(&opts.RateLimit, "rl", 0, "Max HTTP requests per second (0 = unlimited)")
	flag.StringVar(&opts.ProxyURL, "proxy", "", "HTTP/SOCKS5 proxy URL (e.g. http://127.0.0.1:8080 for Burp Suite)")
	flag.Var(&headers, "H", "Custom HTTP Header 'Name: Value' (repeatable, e.g. -H 'Authorization: Bearer xxx')")
	flag.StringVar(&opts.Cookies, "cookie", "", "Cookie string to send with requests")
	flag.StringVar(&opts.BearerToken, "bearer", "", "Bearer token for Authorization header")
	flag.StringVar(&opts.UserAgent, "ua", "", "Custom User-Agent header")
	flag.BoolVar(&insecureTLS, "insecure", false, "Disable TLS certificate verification")
	flag.BoolVar(&noJSScrape, "no-js", false, "Disable passive JavaScript bundle scraping during endpoint discovery")
	flag.BoolVar(&opts.AutoRun, "auto", false, "Non-interactive mode: automatically run introspection & security checks on all found endpoints")
	flag.BoolVar(&opts.MinimalSchema, "minimal", false, "Use minimal introspection query instead of full schema query")
	flag.BoolVar(&opts.SkipVulnScan, "skip-scan", false, "Skip the 20 security/vulnerability checks")
	flag.BoolVar(&opts.SkipQueryGen, "skip-gen", false, "Skip auto-generating sample queries/mutations")
	flag.StringVar(&opts.EvidenceDir, "evidence-dir", "evidence", "Directory to save verified finding evidence JSON/TXT files")
	flag.StringVar(&opts.SchemaDumpDir, "schema-dir", "schemas", "Directory to save raw introspection schema JSON files")
	flag.StringVar(&opts.OutputJSON, "o", "", "Save full combined report to JSON file (e.g. report.json)")
	flag.StringVar(&opts.OutputMarkdown, "md", "", "Save full combined report to Markdown file (e.g. report.md)")
	flag.BoolVar(&opts.JSONStdout, "json", false, "Print final findings as JSON to stdout at the end")
	flag.BoolVar(&opts.Silent, "silent", false, "Suppress banner")
	flag.BoolVar(&opts.NoColor, "no-color", false, "Disable colored terminal output")
	flag.Parse()

	opts.Headers = headers
	opts.VerifySSL = !insecureTLS
	opts.ScrapeJS = !noJSScrape

	if !opts.Silent {
		if opts.NoColor {
			fmt.Print(banner)
		} else {
			fmt.Printf("\033[36m\033[1m%s\033[0m\n", banner)
		}
	}

	// Collect target URLs from -u, -t, -l, or piped stdin
	var targets []string
	if directTarget != "" {
		opts.DirectEndpoint = true
		targets = append(targets, directTarget)
	}
	if opts.SingleURL != "" {
		targets = append(targets, opts.SingleURL)
	}
	if opts.URLListFile != "" {
		fileTargets, err := loadTargetsFromFile(opts.URLListFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to read URL list file %q: %v\n", opts.URLListFile, err)
			os.Exit(1)
		}
		targets = append(targets, fileTargets...)
	}
	if len(targets) == 0 && isStdinPiped() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
	}

	if len(targets) == 0 {
		fmt.Println("Usage Examples:")
		fmt.Println("  1. Find GraphQL endpoints on a single URL & interactively run Introspection + Scanner:")
		fmt.Println("     gqlhunter -u https://example.com")
		fmt.Println("\n  2. Find GraphQL endpoints from a .txt list of URLs:")
		fmt.Println("     gqlhunter -l urls.txt -c 30 -o report.json -md report.md")
		fmt.Println("\n  3. Scan a known GraphQL endpoint directly with Bearer token:")
		fmt.Println("     gqlhunter -t https://example.com/graphql --bearer <TOKEN> --insecure")
		fmt.Println("\nRun 'gqlhunter -h' for all options.")
		os.Exit(0)
	}

	gqlClient, err := client.NewClient(&opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] HTTP Client initialization error: %v\n", err)
		os.Exit(1)
	}

	epFinder, err := finder.NewFinder(gqlClient, &opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Finder initialization error: %v\n", err)
		os.Exit(1)
	}

	// =========================================================================
	// STEP 1: CURL / PROBE TARGET URLs TO FIND ALL GRAPHQL ENDPOINTS
	// =========================================================================
	if opts.DirectEndpoint {
		fmt.Printf("[*] Probing direct target endpoint: %s\n", targets[0])
	} else {
		fmt.Printf("[*] Step 1: Probing %d target URL(s) across %d GraphQL paths (Threads: %d, JS-Scrape: %v)...\n\n",
			len(targets), len(epFinder.Paths), opts.Threads, opts.ScrapeJS)
	}

	discovered := epFinder.DiscoverAll(targets, func(ep types.DiscoveredEndpoint) {
		ideInfo := ""
		if ep.IDEType != "" {
			ideInfo = fmt.Sprintf(" | IDE: %s", ep.IDEType)
		}
		if opts.NoColor {
			fmt.Printf("  [FOUND #%d] %-48s [HTTP %d | %dms | %s | Engine: %s%s]\n",
				ep.Index, ep.EndpointURL, ep.StatusCode, ep.LatencyMs, ep.DetectionMethod, ep.EngineHint, ideInfo)
		} else {
			fmt.Printf("  \033[32m\033[1m[FOUND #%d]\033[0m %-48s [HTTP %d | %dms | %s | Engine: %s%s]\n",
				ep.Index, ep.EndpointURL, ep.StatusCode, ep.LatencyMs, ep.DetectionMethod, ep.EngineHint, ideInfo)
		}
	})

	// If the user explicitly passed -t (direct endpoint) and it didn't match standard fingerprint (e.g. requires specific query), still allow scanning it
	if len(discovered) == 0 && opts.DirectEndpoint {
		fmt.Printf("  [!] Endpoint did not return standard unauthenticated {__typename} signature; proceeding with direct target %s\n", targets[0])
		discovered = append(discovered, types.DiscoveredEndpoint{
			Index:           1,
			BaseTarget:      targets[0],
			EndpointURL:     targets[0],
			StatusCode:      200,
			AllowedMethods:  []string{"POST"},
			DetectionMethod: "Direct Target (-t)",
			EngineHint:      "Unknown",
			DiscoveredFrom:  "direct-url",
		})
	}

	if len(discovered) == 0 {
		fmt.Printf("\n[!] No live GraphQL endpoints were detected across the provided URL(s).\n")
		os.Exit(0)
	}

	printDiscoveredTable(discovered, opts.NoColor)

	// =========================================================================
	// STEP 2: ASK USER INTERACTIVELY BEFORE RUNNING INTROSPECTION & SCANNER
	// =========================================================================
	selectedEndpoints := discovered
	runIntrospection := true
	runSecurityScan := !opts.SkipVulnScan
	runQueryGen := !opts.SkipQueryGen
	interactiveMode := !opts.AutoRun && !isStdinPiped()

	reader := bufio.NewReader(os.Stdin)
	if interactiveMode {
		fmt.Printf("\n\033[33m\033[1m[?] Found %d GraphQL endpoint(s). What would you like to run next?\033[0m\n", len(discovered))
		fmt.Println("  [1] Run Introspection & Schema Viewer + 20 Security Checks + Auto-Query Generator on ALL (Recommended)")
		fmt.Println("  [2] Run Introspection & Interactive Schema Viewer ONLY (fetch schema, view Queries/Mutations/Types)")
		fmt.Println("  [3] Run 20 Security & Misconfiguration Checks ONLY (graphql-scanner suite + ./evidence/)")
		fmt.Println("  [4] Select specific endpoint #(s) to inspect (e.g., 1,2)")
		fmt.Println("  [q] Quit now (do not run introspection)")
		fmt.Print("\nSelect action [1/2/3/4/q] (default: 1): ")

		choiceLine, _ := reader.ReadString('\n')
		choice := strings.TrimSpace(strings.ToLower(choiceLine))

		switch choice {
		case "q", "quit", "exit", "n", "no":
			fmt.Println("[*] Exiting without running introspection commands.")
			os.Exit(0)
		case "2":
			runIntrospection = true
			runSecurityScan = false
		case "3":
			runIntrospection = false
			runSecurityScan = true
			runQueryGen = false
		case "4":
			fmt.Printf("Enter endpoint number(s) separated by comma (1-%d): ", len(discovered))
			idxLine, _ := reader.ReadString('\n')
			selectedEndpoints = filterEndpointsByIndices(discovered, idxLine)
			if len(selectedEndpoints) == 0 {
				selectedEndpoints = discovered
			}
		default:
			// Option 1 (default): run everything
		}
	}

	// =========================================================================
	// STEP 3: RUN INTROSPECTION VIEWER, SECURITY SCANNER & QUERY GENERATOR
	// =========================================================================
	vulnScanner := scanner.NewScanner(gqlClient, &opts)
	var allReports []types.EndpointReport

	for _, ep := range selectedEndpoints {
		epReport := types.EndpointReport{
			Endpoint:  ep,
			ScannedAt: time.Now().UTC(),
		}

		if runIntrospection {
			fmt.Printf("\n\033[36m\033[1m[*] Running Introspection & Bypass Probes against: %s ...\033[0m\n", ep.EndpointURL)
			rawSchema, summary, methodUsed, suggested, savedPath := introspection.RunIntrospection(gqlClient, ep.EndpointURL, &opts)
			epReport.IntrospectionActive = rawSchema != nil
			epReport.BypassMethodUsed = methodUsed
			epReport.SchemaFileSaved = savedPath
			epReport.RawSchema = rawSchema
			epReport.SchemaSummary = summary
			epReport.SuggestedFields = suggested

			// Render the Rich Introspection Schema Viewer in the terminal
			introspection.RenderSchemaViewer(ep.EndpointURL, summary, methodUsed, savedPath, suggested, opts.NoColor)

			// If in interactive mode and schema was retrieved, let the user explore specific Types if they want
			if interactiveMode && summary != nil {
				introspection.RunInteractiveTypeExplorer(reader, summary, opts.NoColor)
			}

			// Generate sample Queries & Mutations with curl and Burp templates
			if runQueryGen {
				genOps := generator.GenerateSampleOperations(gqlClient, ep.EndpointURL, summary, suggested)
				epReport.GeneratedOps = genOps
				generator.PrintGeneratedOperations(genOps, opts.NoColor)
			}
		}

		if runSecurityScan {
			findings := vulnScanner.RunFullSuite(ep, epReport.IntrospectionActive, epReport.BypassMethodUsed, epReport.SuggestedFields)
			epReport.Findings = findings
		}

		allReports = append(allReports, epReport)
	}

	// =========================================================================
	// STEP 4: EXPORT REPORTS (JSON / MARKDOWN / STDOUT)
	// =========================================================================
	if opts.OutputJSON != "" {
		if err := report.SaveJSONReport(opts.OutputJSON, allReports); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error saving JSON report: %v\n", err)
		} else {
			fmt.Printf("\n\033[32m[✓] Full JSON report saved to: %s\033[0m\n", opts.OutputJSON)
		}
	}

	if opts.OutputMarkdown != "" {
		if err := report.SaveMarkdownReport(opts.OutputMarkdown, allReports); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error saving Markdown report: %v\n", err)
		} else {
			fmt.Printf("\033[32m[✓] Full Markdown report saved to: %s\033[0m\n", opts.OutputMarkdown)
		}
	}

	if opts.JSONStdout {
		outBytes, _ := json.MarshalIndent(allReports, "", "  ")
		fmt.Println(string(outBytes))
	}
}

func printDiscoveredTable(endpoints []types.DiscoveredEndpoint, noColor bool) {
	cCyanBold := "\033[36m\033[1m"
	cBold := "\033[1m"
	cReset := "\033[0m"
	if noColor {
		cCyanBold = ""
		cBold = ""
		cReset = ""
	}
	fmt.Printf("\n%s┌──────────────────────────────────────────────────────────────────────────────────────────┐%s\n", cCyanBold, cReset)
	fmt.Printf("%s│ DISCOVERED GRAPHQL ENDPOINTS (%-2d confirmed)                                              │%s\n", cCyanBold, len(endpoints), cReset)
	fmt.Printf("%s└──────────────────────────────────────────────────────────────────────────────────────────┘%s\n", cCyanBold, cReset)
	for _, ep := range endpoints {
		ide := ""
		if ep.IDEType != "" {
			ide = fmt.Sprintf(" [IDE: %s]", ep.IDEType)
		}
		fmt.Printf("  [%d] %s%-50s%s | HTTP %d | %dms | %s | %s%s\n",
			ep.Index, cBold, ep.EndpointURL, cReset, ep.StatusCode, ep.LatencyMs, ep.EngineHint, strings.Join(ep.AllowedMethods, ", "), ide)
	}
}

func filterEndpointsByIndices(all []types.DiscoveredEndpoint, input string) []types.DiscoveredEndpoint {
	var selected []types.DiscoveredEndpoint
	seen := make(map[int]bool)
	for _, part := range strings.Split(input, ",") {
		idx, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && idx >= 1 && idx <= len(all) && !seen[idx] {
			seen[idx] = true
			selected = append(selected, all[idx-1])
		}
	}
	return selected
}

func loadTargetsFromFile(path string) ([]string, error) {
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

func isStdinPiped() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}
