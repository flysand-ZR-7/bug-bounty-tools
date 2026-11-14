# Obscura for Bug Bounty & AI Agent Recon

This guide documents how to use **Obscura** alongside **curlprobe** and **gqlhunter** for automated bug bounty reconnaissance, SPA endpoint discovery, and AI-agent testing.

---

## 1. Connecting Obscura MCP to AI Agents (Antigravity / Claude / Cursor)

Start Obscura's built-in MCP server (with optional stealth mode and Burp/Caido proxy):

```json
{
  "mcpServers": {
    "obscura": {
      "command": "obscura",
      "args": ["mcp", "--stealth", "--proxy", "http://127.0.0.1:8080"]
    }
  }
}
```

### Key MCP Tools for Bug Bounty Automation
- `browser_navigate` — Navigate to target SPA (`waitUntil: "networkidle0"`)
- `browser_network_requests` — Extract every dynamic `fetch()` / `XHR` / GraphQL request fired by the page
- `browser_evaluate` — Run custom JS to inspect `localStorage`, `sessionStorage`, `window.__NEXT_DATA__`, and DOM sinks
- `browser_console_messages` — Capture client-side stack traces, CORS errors, and leaked debug tokens
- `browser_fill` / `browser_click` — Automate login flows, multi-step forms, and IDOR state changes
- `browser_screenshot` — Capture visual evidence for reports

---

## 2. Chaining `curlprobe` → `obscura` → `gqlhunter`

### Step 1: Probe Live `200`, `301`, `302` Hosts with `curlprobe`
```bash
./curlprobe/curlprobe.sh -l subdomains.txt -mc 200,301,302 -fr -o-dir ./live_by_status
```

### Step 2: Dump All Sub-Resource & Dynamic API Assets with `obscura`
```bash
obscura fetch https://target.com --wait-until networkidle0 --dump assets > assets.ndjson
```

### Step 3: Mass SPA Recon (`localStorage`, Global Configs, Scripts & Links)
```bash
obscura scrape $(cat ./live_by_status/200.txt | awk '{print $2}') \
  --concurrency 15 \
  --eval "JSON.stringify({url: location.href, title: document.title, scripts: [...document.scripts].map(s=>s.src).filter(Boolean), localStorageKeys: Object.keys(localStorage), nextData: Boolean(window.__NEXT_DATA__)})" \
  --format json > spa_recon.json
```

### Step 4: Feed Discovered GraphQL / API Routes to `gqlhunter`
```bash
./gqlhunter/gqlhunter -l graphql_targets.txt --auto -o gql_report.json -md gql_report.md
```
