# Bug Bounty Tools Collection (Go, Java/Burp, Rust & Bash)

A suite of high-performance, standalone security & bug bounty tools. Each tool lives in its own standalone directory.

---

## Tools by Category

| Category | Tool Folder | Status | Description |
|---|---|---|---|
| **Burp Suite Pro Extensions** | [`./burp-nosqli-cms-scanner`](./burp-nosqli-cms-scanner) | ✅ Ready | **ZR7 Unified SQLi, NoSQLi & Modern CMS Differential Proof Scanner v3.0** — Pre-compiled Linux/Cross-Platform `.jar` + `.py` + `.bcheck` Burp Extension with `sqlmap`-style Dynamic Content Calibration, Relational SQLi (Error + Boolean + 3-Step Time Blind), NoSQLi Differential Proof Engine, Deep JSON/Header Auditing, CMS Active Checks, and 1-Click `sqlmap`/`curl` PoC Export |
| **API & GraphQL Security** | [`./gqlhunter`](./gqlhunter) | ✅ Ready | **GQLHunter v2.0** — GraphQL Endpoint Finder, Interactive Introspection Schema Viewer, Auto-Query Generator & 20-Check Vulnerability Scanner |
| **Reconnaissance & Live Probing** | [`./curlprobe`](./curlprobe) | ✅ Ready | **curlprobe v2.0** — Fast HTTP Status (`200`, `301`, `302`, `403`, `404`), Redirect Chain (`-fr`), Title, Server/WAF & Per-Status File Splitting Prober (Go + Bash) |
| **Passive URL & Param Discovery** | [`./ParamFinder`](./ParamFinder) | ✅ Ready | **ParamFinder v3.0** — Zero-dependency Linux/Cross-Platform `ParamFinder.jar` with `-all` (zero blacklist — every URL & extension), `-ext`/`-include`/`-exclude` filters, **12 parallel deep-paginated platforms** (CommonCrawl 6-index parallel `matchType=domain`, Wayback `showResumeKey`, OTX unlimited, Arquivo.pt, URLScan `search_after`, Live JS Endpoint Spider, Sitemaps/Robots, HackerTarget, crt.sh, CertSpotter, SubdomainCenter, VirusTotal), and strict zero-duplicate canonicalization |
| **AI Agent Browser & SPA Recon** | [`./obscura`](./obscura) | ✅ Ready | **Obscura + Bug Bounty Recon Suite** — Headless Rust/V8 Browser with MCP Server (`obscura mcp`), CDP (`obscura serve`), Parallel JS Scraping (`obscura scrape`), and SPA Endpoint/DOM Extractor |

---

## Standalone Companion Repositories

| Category | Repository | Status | Description |
|---|---|---|---|
| **JS/HTML Endpoint Extraction & URL Binding** | [`urlbinder`](https://github.com/flysand-ZR-7/urlbinder) | ✅ Ready | **urlbinder v2.5.0** — Zero-dependency Go recon CLI with real JS lexing, smart URL/CDN binding (`-origin`, `-base`), recursive crawling, `.map` source map & `robots.txt`/`sitemap.xml` harvesting, strict keyword/host scope (`--inscope`), SHA-256 response deduplication, and discovery tree logs |
| **Secret & Credential Scanning** | [`stealthsecret`](https://github.com/flysand-ZR-7/stealthsecret) | ✅ Ready | **stealthsecret** — Single static-binary, zero-dependency Go secret scanner powered by RE2 + Aho-Corasick prefiltering (1,766 rules), 0–100 confidence scoring, Base64 decoding, full Git history/staged/GitHub/URL/Burp XML scanning, redaction, baselines, and SARIF 2.1.0 output |
