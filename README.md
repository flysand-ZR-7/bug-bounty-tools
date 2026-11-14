# Bug Bounty Tools Collection (Go, Rust & Bash)

A suite of high-performance, standalone CLI security & bug bounty tools. Each tool lives in its own standalone directory.

---

## Tools by Category

| Category | Tool Folder | Status | Description |
|---|---|---|---|
| **API & GraphQL Security** | [`./gqlhunter`](./gqlhunter) | ✅ Ready | **GQLHunter v2.0** — GraphQL Endpoint Finder, Interactive Introspection Schema Viewer, Auto-Query Generator & 20-Check Vulnerability Scanner |
| **Reconnaissance & Live Probing** | [`./curlprobe`](./curlprobe) | ✅ Ready | **curlprobe v2.0** — Fast HTTP Status (`200`, `301`, `302`, `403`, `404`), Redirect Chain (`-fr`), Title, Server/WAF & Per-Status File Splitting Prober (Go + Bash) |
| **AI Agent Browser & SPA Recon** | [`./obscura`](./obscura) | ✅ Ready | **Obscura + Bug Bounty Recon Suite** — Headless Rust/V8 Browser with MCP Server (`obscura mcp`), CDP (`obscura serve`), Parallel JS Scraping (`obscura scrape`), and SPA Endpoint/DOM Extractor |
| **Vulnerability & Misconfig Checks** | *Planned* | 🔜 Next | CORS, open redirect, security header, and exposed config scanner |
