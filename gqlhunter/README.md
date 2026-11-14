# GQLHunter v2.0

**High-Concurrency GraphQL Endpoint Finder, Interactive Introspection Schema Viewer, Auto-Query Generator & Vulnerability Scanner in Go.**

Built with **zero external dependencies** (pure Go standard library) so it compiles into a single fast static binary on Windows, Linux, and macOS.

---

## Key Capabilities

1. **Multi-Threaded GraphQL Endpoint Discovery (`pkg/finder`)**
   - Accepts a **single URL** (`-u https://example.com`), a **text file of URLs** (`-l targets.txt`), **stdin pipes** (`cat urls.txt | gqlhunter`), or a **direct GraphQL endpoint** (`-t https://example.com/graphql`).
   - Probes **65+ battle-tested GraphQL paths** (`/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`, `/hasura/v1/graphql`, `/wp-graphql`, `/graphiql`, `/playground`, `/altair`, etc.) + supports custom wordlists (`-w`).
   - **Passive JavaScript Bundle Scraping**: Automatically fetches HTML & `<script src="...">` bundles on target domains to extract hidden GraphQL endpoints.
   - **Multi-Stage Confirmation & Engine Fingerprinting**: Probes with `POST application/json`, error-based GraphQL fingerprinting, `GET ?query=`, and `POST application/graphql` while identifying backend engines (Apollo, Hasura, HotChocolate, Graphene, WPGraphQL, Yoga, AWS AppSync, etc.) and exposed IDEs.

2. **Interactive Post-Discovery Prompt (`main.go`)**
   - Displays all discovered GraphQL endpoints in a live summary table and **prompts you interactively** before launching introspection or vulnerability checks (or runs non-interactively with `--auto`).

3. **Introspection Engine, 8 Bypass Payloads & Interactive Schema Viewer (`pkg/introspection`)**
   - Runs full or minimal introspection (`getschema.py` parity + upgrades) and saves raw schemas to `./schemas/<host>-schema.json`.
   - **8 Automatic Introspection Blocklist Bypass Payloads**:
     - Alias bypass (`s: __schema`)
     - Fragment spread bypass (`fragment F on __Schema`)
     - Directive variable bypass (`__schema @include(if:$x)`)
     - Newline/Tab WAF regex evasion (`__schema\n\t{`)
     - Comma whitespace evasion
     - `GET ?query=` transport bypass
     - `POST application/graphql` Content-Type bypass
     - `POST application/x-www-form-urlencoded` bypass
   - **Clairvoyance-Style Field Suggestion Harvester**: Extracts valid field names from `"Did you mean ..."` errors when introspection is completely disabled.
   - **Rich Terminal Schema Viewer & Interactive Type Explorer**: Displays Root Queries, Mutations, Subscriptions, Object Types, Inputs, Enums, Deprecated fields, and highlights **Sensitive Fields & Operations** (`password`, `token`, `secret`, `admin`, `role`, `apiKey`, `ssn`, `webhook`, `delete`, `reset`).

4. **20 GraphQL Security & Misconfiguration Checks (`pkg/scanner` — upgraded from `davidfortytwo/graphql-scanner`)**
   - **Verification-First & Smart False-Positive Triage**: Every `HIGH` / `MEDIUM` / `LOW` finding is re-verified and filtered against WAF blocks and explicit complexity/depth mitigations.
   - **Severity-Prefixed Evidence Files (`./evidence/`)**: Writes `./evidence/1-HIGH-...json` and `.txt` with heredoc `verify_curl` reproducers and automatic credential redaction (`<redacted>`).
   - **Full Check Suite**:
     1. `GQL-001`: Introspection enabled (`__schema`)
     2. `GQL-002`: Circular introspection (`__type` recursive `ofType`)
     3. `GQL-003`: Introspection blocklist bypass probes (aliases / fragments / variables / whitespace)
     4. `GQL-004`: Schema leakage via suggestive errors (`Did you mean ...`)
     5. `GQL-005`: Deprecated field enumeration (`includeDeprecated: true`)
     6. `GQL-006`: GET method enabled for GraphQL (CSRF / cache exposure)
     7. `GQL-007`: POST `application/x-www-form-urlencoded` acceptance (CSRF surface)
     8. `GQL-008`: Permissive CORS configuration (`Access-Control-Allow-Origin` + `Credentials`)
     9. `GQL-009`: Stack trace / backend exception leakage
     10. `GQL-010`: Alias pressure (50x shallow aliases latency check)
     11. `GQL-011`: Fragment explosion pressure (50x fragments)
     12. `GQL-012`: Deep query handling (depth limit check)
     13. `GQL-013`: Batching behavior & isolation (12x JSON array batching)
     14. `GQL-014`: Support for `@defer` / `@stream` directives
     15. `GQL-015`: Developer UI exposure (GraphiQL / Playground / Altair / Apollo Sandbox)
     16. `GQL-016`: Excessive resource request for sensitive types (`User`)
     17. `GQL-017`: Directive enumeration (`__schema.directives`)
     18. `GQL-018`: Alias Overloading (110+ aliases DoS check)
     19. `GQL-019`: Field Duplication (500x repeated field DoS check)
     20. `GQL-020`: Directive Overloading (60x duplicate `@include` directives)

5. **Auto-Query & Mutation PoC Generator (`pkg/generator`)**
   - Automatically constructs ready-to-send GraphQL Queries & Mutations with typed dummy arguments, `curl` commands, and raw HTTP requests for **Burp Suite Repeater**.

---

## Installation & Build

```bash
cd gqlhunter
go build -o gqlhunter.exe .
```

---

## Usage Examples

### 1. Single URL — Discover GraphQL Endpoints, then interactively run Introspection & Security Scan
```bash
./gqlhunter -u https://countries.trevorblades.com
```

### 2. URL List (`.txt`) — Multi-threaded Discovery + Markdown & JSON Reporting
```bash
./gqlhunter -l examples/targets.txt -c 25 -o report.json -md report.md
```

### 3. Direct Endpoint Mode (`graphql-scanner` compatible `-t` flag) with Auth Headers
```bash
./gqlhunter -t https://api.target.com/graphql \
  -H "Authorization: Bearer eyJhbGci..." \
  -H "X-Api-Key: secret123" \
  --insecure
```

### 4. Unix Pipe / Automation Mode (`--auto`)
```bash
cat subdomains.txt | ./gqlhunter --auto -o results.json
```

---

## CLI Flags

| Flag | Description | Default |
|---|---|---|
| `-u <url>` | Single URL or domain to probe for GraphQL endpoints | |
| `-l <file.txt>` | Text file containing list of URLs/domains to probe | |
| `-t <endpoint>` | Direct GraphQL endpoint URL (skips wordlist discovery) | |
| `-w <wordlist>` | Custom wordlist of GraphQL paths to append | |
| `-c <int>` | Concurrent worker threads for endpoint discovery | `20` |
| `--timeout <sec>` | Per-request HTTP timeout in seconds | `12` |
| `-rl <int>` | Rate limit (max requests per second, `0` = unlimited) | `0` |
| `-H "Name: Val"` | Custom HTTP header (repeatable) | |
| `--bearer <tok>` | Bearer token for `Authorization` header | |
| `--cookie <str>` | Cookie header string | |
| `--proxy <url>` | HTTP/SOCKS5 proxy (e.g., `http://127.0.0.1:8080`) | |
| `--insecure` | Disable TLS certificate verification | `false` |
| `--auto` | Non-interactive mode: auto-run introspection & scan on all found endpoints | `false` |
| `--minimal` | Use minimal introspection query instead of full schema query | `false` |
| `--evidence-dir` | Directory to write verified `1-HIGH-...` evidence JSON/TXT files | `evidence` |
| `--schema-dir` | Directory to save raw introspection schema JSON files | `schemas` |
| `-o <file.json>` | Save full combined report to JSON | |
| `-md <file.md>` | Save full combined report to Markdown | |
| `--json` | Print final report JSON to stdout | `false` |
