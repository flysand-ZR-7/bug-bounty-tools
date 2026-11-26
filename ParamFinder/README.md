# ParamFinder v2.0 (Upgraded `-all` & Multi-Source Edition)

Upgraded from [MouathA/ParamFinder](https://github.com/MouathA/ParamFinder) by **flysand-ZR-7 (DeZsec)** — zero external dependencies, pre-compiled Linux/macOS/Windows executable `ParamFinder.jar` (Java 8+).

## What's New in v2.0
1. **`-all` / `--all` Flag (Zero Blacklist — Every URL & Endpoint)**:
   - Disables the built-in static file blacklist (`.jpg`, `.jpeg`, `.png`, `.gif`, `.pdf`, `.svg`, `.json`, `.css`, `.js`, `.webp`, `.woff`, `.woff2`, `.eot`, `.ttf`, `.otf`, `.mp4`, `.txt`) so **every single URL and endpoint** is included in your output.
2. **Precision Extension Filtering (`-ext`, `-include`, `-exclude`)**:
   - `-ext .js,.json,.pdf,.txt,.env` — Return **only** specific file extensions.
   - `-include .js,.json,.pdf` — Keep the default blacklist *except* allow these extensions.
   - `-exclude .png,.jpg,.css,.woff2` — Define your own custom blacklist.
   - Fixed the original substring bug (`url.contains(".js")` previously dropped valid endpoints like `sub.js.example.com/admin?id=1`); filtering now checks the actual URL path extension case-insensitively.
3. **Multi-Source Passive URL Engine (`wayback`, `otx`, `urlscan`, `commoncrawl`)**:
   - Queries **Wayback Machine CDX** (`matchType=domain` — fixed the broken `&page=/%22` typo in the original tool), **AlienVault OTX**, **URLScan.io**, and **Common Crawl**.
   - Gracefully skips any temporarily offline/rate-limited source (and never writes HTML error pages into your output file!).
4. **Pipeline-Ready & Multi-Domain Support**:
   - Supports `-l domains.txt` for bulk domain lists, omits `-o` to stream clean deduplicated URLs to `stdout` (`-silent`) for piping directly into `curlprobe`, `httpx`, `nuclei`, or `gqlhunter`.

---

## Usage

```bash
java -jar ParamFinder.jar -d <domain> [options]
```

### Key Options
| Flag | Description |
|---|---|
| `-d, --domain <domain>` | Target domain to scan (includes subdomains by default) |
| `-l, --list <file>` | File containing list of target domains (one per line) |
| `-o, --output <file>` | Save deduplicated URLs to file (omit to print to stdout) |
| `-all, --all` | **Return EVERY type of URL & endpoint** (disables blacklist completely) |
| `-p, --params` | Extract URLs with query parameters (`?key=val`) only (combinable with `-all`) |
| `-ext, --only-ext <list>` | Return ONLY URLs ending with these extensions (e.g. `-ext .js,.json,.pdf,.txt`) |
| `-include <list>` | Keep default blacklist EXCEPT un-blacklist these extensions |
| `-exclude <list>` | Use custom extension blacklist instead of default |
| `-sources <list>` | Sources to query: `wayback,otx,urlscan,commoncrawl` or `all` (default: `all`) |
| `-no-subs` | Only collect URLs for the exact host (exclude subdomains) |
| `-timeout <sec>` | HTTP connect/read timeout in seconds (default: `30`) |
| `-max-pages <n>` | Max pagination pages for OTX (default: `20`, `0` = unlimited) |
| `-silent` | Suppress banner and logs (clean URLs only) |
| `-no-color` | Disable ANSI terminal colors |

---

## Examples

### 1. Get EVERY Type of Endpoint & File (No Blacklist!)
```bash
java -jar ParamFinder.jar -d example.com -all -o output.txt
```

### 2. Get ALL Parameterized URLs Across ALL Extensions (Even `.js?v=...`, `.json?id=...`, `.pdf?...`)
```bash
java -jar ParamFinder.jar -d example.com -all -p -o all_params.txt
```

### 3. Extract ONLY Specific Juicy Extensions (`.js`, `.json`, `.pdf`, `.txt`, `.xml`)
```bash
java -jar ParamFinder.jar -d example.com -ext .js,.json,.pdf,.txt,.xml -o juicy_endpoints.txt
```

### 4. Keep Default Blacklist EXCEPT Allow `.js`, `.json`, and `.pdf`
```bash
java -jar ParamFinder.jar -d example.com -include .js,.json,.pdf -o filtered.txt
```

### 5. Pipe Directly into `curlprobe` to Check Live Status Codes (`200`, `301`, `302`, `404`)
```bash
java -jar ParamFinder.jar -d example.com -all -silent | ../curlprobe/curlprobe.sh -mc 200,301,302,404 -title
```

---

## Rebuilding on Linux (Optional — Pre-Compiled `ParamFinder.jar` Included)
```bash
chmod +x build.sh
./build.sh
```
