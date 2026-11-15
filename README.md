# Bug Bounty Tools Collection (Go, Java/Burp, Rust & Bash)

A suite of high-performance, standalone security & bug bounty tools. Each tool lives in its own standalone directory.

---

## Tools by Category

| Category | Tool Folder | Status | Description |
|---|---|---|---|
| **Burp Suite Pro Extensions** | [`./burp-nosqli-cms-scanner`](./burp-nosqli-cms-scanner) | ✅ Ready | **ZR7 NoSQLi & Modern CMS Differential Proof Scanner v2.0** — Pre-compiled `.jar` + `.py` + `.bcheck` Burp Extension with `Do active scan` integration, `YES - 100% VERIFIED` differential proof engine, Raw/Single/Double-Encoded payloads, and Strapi/Directus/PayloadCMS/WP/Drupal/MongoDB/CouchDB/Elastic checks |
| **API & GraphQL Security** | [`./gqlhunter`](./gqlhunter) | ✅ Ready | **GQLHunter v2.0** — GraphQL Endpoint Finder, Interactive Introspection Schema Viewer, Auto-Query Generator & 20-Check Vulnerability Scanner |
| **Reconnaissance & Live Probing** | [`./curlprobe`](./curlprobe) | ✅ Ready | **curlprobe v2.0** — Fast HTTP Status (`200`, `301`, `302`, `403`, `404`), Redirect Chain (`-fr`), Title, Server/WAF & Per-Status File Splitting Prober (Go + Bash) |
| **AI Agent Browser & SPA Recon** | [`./obscura`](./obscura) | ✅ Ready | **Obscura + Bug Bounty Recon Suite** — Headless Rust/V8 Browser with MCP Server (`obscura mcp`), CDP (`obscura serve`), Parallel JS Scraping (`obscura scrape`), and SPA Endpoint/DOM Extractor |
