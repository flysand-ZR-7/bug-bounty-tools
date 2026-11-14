# curlprobe v2.0.0

**Fast HTTP Status, Redirect (`301`/`302`) & Recon Prober for Bug Bounty Hunting** — available as both an upgraded Bash script ([`curlprobe.sh`](./curlprobe.sh)) and a high-concurrency Go binary ([`main.go`](./main.go)).

---

## What Was Fixed & Upgraded in v2.0.0

1. **Fixed `301` & `302` Detection (Why v1.0.0 missed redirects)**
   - In v1.0.0, `curl -L` was hardcoded, which forced `curl` to silently follow `301`/`302` redirects and only report the final destination's status code (`200` or `404`), completely hiding `301` and `302` responses and where they redirected.
   - **In v2.0.0 (Default Mode)**: Captures the exact `200`, `301`, `302`, `303`, `307`, `308`, `403`, `404`, `500` status code AND extracts the `Location:` redirect target URL (`[301] https://target.com -> https://www.target.com/login`).
   - **In v2.0.0 (`-fr` Follow-Redirects Mode)**: Follows the redirect chain up to `-max-redirs` hops, displays the **full status chain** (`[301 -> 302 -> 200]`), matches `-mc 301,302` against **any hop in the chain**, and flags cross-domain redirects (`[EXTERNAL-REDIRECT]`).

2. **Automatic Per-Status File Splitting (`-o-dir <folder>`)**
   - Automatically separates results into `200.txt`, `301.txt`, `302.txt`, `403.txt`, `404.txt`, etc. inside the target directory so you can immediately feed `200.txt` or `301.txt` into your next recon stage.

3. **Recon Enrichment Flags (`-all`)**
   - `-title` — Extracts HTML `<title>`
   - `-cl` — Shows response `Content-Length` in bytes (`[1256B]`)
   - `-ct` — Shows `Content-Type` (`[application/json]`, `[text/html]`)
   - `-server` — Fingerprints `Server`, `X-Powered-By`, and CDN (`[nginx / Cloudflare]`)
   - `-rt` — Shows response latency in milliseconds (`[115ms]`)
   - `-all` — Enables all of the above in one flag

4. **Status Classes & Wildcards in `-mc` / `-fc`**
   - Supports both exact codes (`-mc 200,301,302,404`) and status classes (`-mc 2xx,3xx` or `-fc 4xx,5xx`).

5. **Automatic `https://` → `http://` Fallback & Stdin Piping**
   - If a bare domain (`sub.example.com`) fails on `https://`, automatically retries on `http://`.
   - Supports Unix pipes (`subfinder -d target.com | curlprobe -mc 200,301,302,404 -title`).

---

## Usage Examples

### 1. Find Valid `200`, `301`, `302`, and `404` URLs with Redirect Targets & Page Titles
```bash
# Using the Bash script:
./curlprobe.sh -l targets.txt -mc 200,301,302,404 -title

# Or using the compiled Go binary:
./curlprobe -l targets.txt -mc 200,301,302,404 -title
```
**Sample Output:**
```text
[200] https://example.com [Example Domain]
[301] http://github.com -> https://github.com/
[302] https://target.com/admin -> https://sso.target.com/login [EXTERNAL-REDIRECT]
[404] https://target.com/old-api [404 Not Found]
```

### 2. Follow `301`/`302` Redirect Chains (`-fr`) and Split Output into `200.txt`, `301.txt`, `302.txt`, `404.txt`
```bash
./curlprobe -l targets.txt -mc 200,301,302,404 -fr -all -o-dir ./recon_out
```
**Sample Output:**
```text
[301 -> 200] http://github.com -> https://github.com/ [GitHub: Let's build from here] [248190B] [text/html] [GitHub.com] [184ms]
```

### 3. Only Show Redirects (`301`, `302`, or `3xx`)
```bash
./curlprobe -l targets.txt -mc 301,302
# or all 3xx redirects:
./curlprobe -l targets.txt -mc 3xx
```

---

## Building the Go Binary

```bash
cd curlprobe
go build -o curlprobe.exe .
```
