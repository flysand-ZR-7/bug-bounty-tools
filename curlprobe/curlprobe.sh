#!/usr/bin/env bash
# ==============================================================================
# curlprobe v2.0.0 — Fast Bug Bounty HTTP Status & Redirect Recon Prober
# Upgraded support for 200, 301, 302, 307, 308, 401, 403, 404, 500 + Redirect Chains
# ==============================================================================

VERSION="2.0.0"
TOOL_NAME="curlprobe"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

usage() {
cat << HELP
${BOLD}${CYAN}
  ___ _   _ _ __ _ _ __  _ __ ___ | |__   ___ 
 / __| | | | '__| | '_ \| '__/ _ \| '_ \ / _ \\
| (__| |_| | |  | | |_) | | | (_) | |_) |  __/
 \___|\__,_|_|  |_| .__/|_|  \___/|_.__/ \___|
                   |_|    v${VERSION} (Upgraded 200/301/302/404 Recon Edition)
${RESET}
${BOLD}USAGE:${RESET}
  $TOOL_NAME -l <file> [options]
  $TOOL_NAME -u <url>  [options]
  cat subdomains.txt | $TOOL_NAME [options]

${BOLD}INPUT:${RESET}
  -l <file>          Input file with URLs/hosts (one per line)
  -u <url>           Single target URL or domain

${BOLD}MATCHING & FILTERING:${RESET}
  -mc <codes>        Show only these status codes (e.g. -mc 200,301,302,403,404 or 2xx,3xx)
  -fc <codes>        Hide these status codes      (e.g. -fc 404,400,502)

${BOLD}REDIRECTS (301 / 302 / 307 / 308):${RESET}
  -fr                Follow redirects AND show full status chain (e.g. [301->200] url -> final_url)
                     (Without -fr, captures exact 301/302 status and shows Location header target)
  -max-redirs <n>    Max redirects to follow when -fr is enabled (default: 5)

${BOLD}RECON ENRICHMENT:${RESET}
  -title             Extract and display HTML <title>
  -cl                Show Content-Length / response size in bytes
  -ct                Show Content-Type header
  -server            Show Server / X-Powered-By / CDN fingerprint
  -rt                Show response time in ms
  -all               Enable all recon enrichments (-title -cl -ct -server -rt)

${BOLD}REQUEST CUSTOMIZATION:${RESET}
  -X <method>        HTTP method (default: GET)
  -H <header>        Custom header "Name: Value" (repeatable)
  -proxy <url>       HTTP/SOCKS5 proxy (e.g. http://127.0.0.1:8080)
  -k, -insecure      Allow insecure SSL/TLS connections (default: true for recon)
  -no-fallback       Disable automatic http:// fallback when https:// fails

${BOLD}OUTPUT:${RESET}
  -o <file>          Save matched results to file
  -o-dir <dir>       Split results automatically by status code (e.g. 200.txt, 301.txt, 302.txt, 404.txt)
  -json              Output results in JSON Lines (JSONL) format
  -silent            No banner or summary, matched URLs only
  -no-color          Disable colored output

${BOLD}PERFORMANCE:${RESET}
  -t <n>             Parallel worker threads (default: 15)
  -timeout <n>       Seconds per request     (default: 10)
  -retries <n>       Retries on failure      (default: 1)

${BOLD}EXAMPLES:${RESET}
  # Find valid 200, 301, 302, and 404 endpoints with redirect targets & titles:
  $TOOL_NAME -l targets.txt -mc 200,301,302,404 -title

  # Follow 301/302 redirect chains to see where they land & save per-status files:
  $TOOL_NAME -l targets.txt -mc 200,301,302 -fr -title -o-dir ./output_by_code

  # Full recon metadata on a single target:
  $TOOL_NAME -u https://example.com -all
HELP
exit 0
}

banner() {
  echo -e "${BOLD}${CYAN}"
  echo "  ___ _   _ _ __ _ _ __  _ __ ___ | |__   ___ "
  echo " / __| | | | '__| | '_ \| '__/ _ \| '_ \ / _ \\"
  echo "| (__| |_| | |  | | |_) | | | (_) | |_) |  __/"
  echo " \___|\__,_|_|  |_| .__/|_|  \___/|_.__/ \___|"
  echo "                   |_|    v${VERSION}"
  echo -e "${RESET}"
}

# ── Defaults ──────────────────────────────────────────────────────────────────
INPUT_FILE=""
SINGLE_URL=""
MATCH_CODES=""
FILTER_CODES=""
OUTPUT_FILE=""
OUTPUT_DIR=""
THREADS=15
TIMEOUT=10
RETRIES=1
MAX_REDIRS=5
FOLLOW_REDIRECTS=false
SILENT=false
NO_COLOR=false
SHOW_TITLE=false
SHOW_CL=false
SHOW_CT=false
SHOW_SERVER=false
SHOW_RT=false
JSON_OUTPUT=false
HTTP_FALLBACK=true
METHOD="GET"
PROXY_URL=""
CUSTOM_HEADERS=()

if [[ $# -eq 0 && -t 0 ]]; then
  usage
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)        usage ;;
    -v|--version)     echo "$TOOL_NAME v$VERSION"; exit 0 ;;
    -l)               INPUT_FILE="$2";   shift 2 ;;
    -u)               SINGLE_URL="$2";   shift 2 ;;
    -mc)              MATCH_CODES="$2";  shift 2 ;;
    -fc)              FILTER_CODES="$2"; shift 2 ;;
    -o)               OUTPUT_FILE="$2";  shift 2 ;;
    -o-dir)           OUTPUT_DIR="$2";   shift 2 ;;
    -t)               THREADS="$2";      shift 2 ;;
    -timeout)         TIMEOUT="$2";      shift 2 ;;
    -retries)         RETRIES="$2";      shift 2 ;;
    -max-redirs)      MAX_REDIRS="$2";   shift 2 ;;
    -fr|--follow-redirects) FOLLOW_REDIRECTS=true; shift ;;
    -X|-method)       METHOD="$2";       shift 2 ;;
    -H)               CUSTOM_HEADERS+=("$2"); shift 2 ;;
    -proxy)           PROXY_URL="$2";    shift 2 ;;
    -k|-insecure)     shift ;;
    -no-fallback)     HTTP_FALLBACK=false; shift ;;
    -silent)          SILENT=true;       shift ;;
    -no-color)        NO_COLOR=true;     shift ;;
    -title)           SHOW_TITLE=true;   shift ;;
    -cl)              SHOW_CL=true;      shift ;;
    -ct)              SHOW_CT=true;      shift ;;
    -server)          SHOW_SERVER=true;  shift ;;
    -rt)              SHOW_RT=true;      shift ;;
    -all)             SHOW_TITLE=true; SHOW_CL=true; SHOW_CT=true; SHOW_SERVER=true; SHOW_RT=true; shift ;;
    -json)            JSON_OUTPUT=true;  shift ;;
    *)                echo -e "${RED}[!] Unknown flag: $1${RESET}"; usage ;;
  esac
done

if [[ "$NO_COLOR" == true ]]; then
  RED=""; GREEN=""; YELLOW=""; BLUE=""; MAGENTA=""; CYAN=""; BOLD=""; DIM=""; RESET=""
fi

# ── Build target list from -u, -l, or stdin ───────────────────────────────────
TARGETS=()
if [[ -n "$SINGLE_URL" ]]; then
  TARGETS+=("$SINGLE_URL")
fi

if [[ -n "$INPUT_FILE" ]]; then
  if [[ ! -f "$INPUT_FILE" ]]; then
    echo -e "${RED}[!] File not found: $INPUT_FILE${RESET}" >&2; exit 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    TARGETS+=("$line")
  done < "$INPUT_FILE"
fi

if [[ ${#TARGETS[@]} -eq 0 && ! -t 0 ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    TARGETS+=("$line")
  done
fi

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  echo -e "${RED}[!] Provide -l <file>, -u <url>, or pipe targets via stdin${RESET}" >&2
  exit 1
fi

total=${#TARGETS[@]}

[[ "$SILENT" == false ]] && banner
[[ "$SILENT" == false ]] && echo -e "${DIM}[*] Targets: $total | Threads: $THREADS | Timeout: ${TIMEOUT}s | Follow-Redirects: $FOLLOW_REDIRECTS${RESET}\n"
[[ -n "$OUTPUT_FILE" ]] && > "$OUTPUT_FILE"
[[ -n "$OUTPUT_DIR" ]] && mkdir -p "$OUTPUT_DIR"

STATS_TMP=$(mktemp /tmp/curlprobe_stats_XXXXXX)

# Serialize custom headers for worker (newline-separated, no unsafe eval needed)
CUSTOM_HEADERS_NL=""
for h in "${CUSTOM_HEADERS[@]}"; do
  CUSTOM_HEADERS_NL+="${h}"$'\n'
done

# ── Worker Script ─────────────────────────────────────────────────────────────
WORKER=$(mktemp /tmp/curlprobe_worker_XXXXXX.sh)
cat > "$WORKER" << 'WORKER_EOF'
#!/usr/bin/env bash
raw_url="$1"
TIMEOUT="$2"
RETRIES="$3"
MATCH_CODES="$4"
FILTER_CODES="$5"
OUTPUT_FILE="$6"
OUTPUT_DIR="$7"
SHOW_TITLE="$8"
SHOW_CL="$9"
SHOW_CT="${10}"
SHOW_SERVER="${11}"
SHOW_RT="${12}"
FOLLOW_REDIRECTS="${13}"
MAX_REDIRS="${14}"
HTTP_FALLBACK="${15}"
METHOD="${16}"
PROXY_URL="${17}"
JSON_OUTPUT="${18}"
NO_COLOR="${19}"
STATS_TMP="${20}"
CUSTOM_HEADERS_NL="${21}"

if [[ "$NO_COLOR" == "true" ]]; then
  RED=""; GREEN=""; YELLOW=""; BLUE=""; MAGENTA=""; CYAN=""; BOLD=""; DIM=""; RESET=""
else
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
  MAGENTA='\033[0;35m'; CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'
fi

[[ -z "$raw_url" || "$raw_url" =~ ^# ]] && exit 0

if [[ "$raw_url" == http://* || "$raw_url" == https://* ]]; then
  CANDIDATE_URLS=("$raw_url")
else
  CANDIDATE_URLS=("https://$raw_url")
  [[ "$HTTP_FALLBACK" == "true" ]] && CANDIDATE_URLS+=("http://$raw_url")
fi

HDR_TMP=$(mktemp /tmp/curlprobe_hdr_XXXXXX)
BODY_TMP=$(mktemp /tmp/curlprobe_body_XXXXXX)
trap 'rm -f "$HDR_TMP" "$BODY_TMP"' EXIT

probe_once() {
  local target_url="$1"
  local follow_flag=()
  [[ "$FOLLOW_REDIRECTS" == "true" ]] && follow_flag=(-L --max-redirs "$MAX_REDIRS")
  local proxy_flag=()
  [[ -n "$PROXY_URL" ]] && proxy_flag=(-x "$PROXY_URL")
  local header_flags=()
  if [[ -n "$CUSTOM_HEADERS_NL" ]]; then
    while IFS= read -r hline; do
      [[ -n "$hline" ]] && header_flags+=(-H "$hline")
    done <<< "$CUSTOM_HEADERS_NL"
  fi

  # Execute curl directly without eval to prevent shell expansion on special characters in URLs
  curl -s -k \
    -X "$METHOD" \
    "${follow_flag[@]}" \
    "${proxy_flag[@]}" \
    "${header_flags[@]}" \
    -D "$HDR_TMP" \
    -o "$BODY_TMP" \
    -w "%{http_code}|%{redirect_url}|%{url_effective}|%{size_download}|%{content_type}|%{time_total}" \
    --max-time "$TIMEOUT" \
    --connect-timeout "$TIMEOUT" \
    -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) curlprobe/2.0" \
    "$target_url" 2>/dev/null
}

meta=""
used_url=""
for cand in "${CANDIDATE_URLS[@]}"; do
  attempt=0
  while [[ $attempt -le $RETRIES ]]; do
    > "$HDR_TMP"
    > "$BODY_TMP"
    meta=$(probe_once "$cand")
    code="${meta%%|*}"
    if [[ -n "$code" && "$code" != "000" ]]; then
      used_url="$cand"
      break 2
    fi
    ((attempt++))
  done
done

IFS='|' read -r final_code redirect_url effective_url size_dl content_type time_total <<< "$meta"
if [[ -z "$final_code" || "$final_code" == "000" ]]; then
  exit 0
fi

# Extract all HTTP status codes seen in the response header stream (excluding proxy CONNECT 200 headers)
mapfile -t CHAIN_CODES < <(grep -iE '^HTTP/[0-9.]+ [0-9]{3}' "$HDR_TMP" 2>/dev/null | grep -vi 'Connection established' | awk '{print $2}' | tr -d '\r')
if [[ ${#CHAIN_CODES[@]} -eq 0 ]]; then
  CHAIN_CODES=("$final_code")
fi
initial_code="${CHAIN_CODES[0]}"

# Extract first Location header if any 3xx occurred
first_location=$(grep -iE '^location:' "$HDR_TMP" 2>/dev/null | head -1 | sed -E 's/^[Ll]ocation:[[:space:]]*//; s/\r$//')
[[ -z "$redirect_url" && -n "$first_location" ]] && redirect_url="$first_location"

# Helper: check if any code in CHAIN_CODES or final_code matches a comma list (supports exact like 301,302 or class like 3xx)
code_matches_list() {
  local list="$1"
  IFS=',' read -ra TOKENS <<< "$list"
  for tok in "${TOKENS[@]}"; do
    tok="${tok// /}"
    [[ -z "$tok" ]] && continue
    for c in "${CHAIN_CODES[@]}"; do
      if [[ "$tok" =~ ^[1-5][xX]{2}$ ]]; then
        [[ "${c:0:1}" == "${tok:0:1}" ]] && return 0
      elif [[ "$c" == "$tok" ]]; then
        return 0
      fi
    done
  done
  return 1
}

# Filter check (-fc): if final_code matches filter code, skip
if [[ -n "$FILTER_CODES" ]]; then
  IFS=',' read -ra FARR <<< "$FILTER_CODES"
  for fc in "${FARR[@]}"; do
    fc="${fc// /}"
    if [[ "$fc" =~ ^[1-5][xX]{2}$ ]]; then
      [[ "${final_code:0:1}" == "${fc:0:1}" ]] && exit 0
    elif [[ "$final_code" == "$fc" || ( "$FOLLOW_REDIRECTS" == "false" && "$initial_code" == "$fc" ) ]]; then
      exit 0
    fi
  done
fi

# Match check (-mc): matches if initial_code (e.g. 301/302) OR final_code matches!
if [[ -n "$MATCH_CODES" ]]; then
  if ! code_matches_list "$MATCH_CODES"; then
    exit 0
  fi
fi

# Primary code for categorization
primary_code="$initial_code"
[[ "$FOLLOW_REDIRECTS" == "true" && ${#CHAIN_CODES[@]} -eq 1 ]] && primary_code="$final_code"
echo "$primary_code" >> "$STATS_TMP"

# Build status display badge (e.g. [301] or [301 -> 200])
color_for_code() {
  local c="$1"
  case "${c:0:1}" in
    2) echo -ne "$GREEN"   ;;
    3) echo -ne "$CYAN"    ;;
    4) echo -ne "$YELLOW"  ;;
    5) echo -ne "$RED"     ;;
    *) echo -ne "$MAGENTA" ;;
  esac
}

if [[ ${#CHAIN_CODES[@]} -gt 1 ]]; then
  chain_str=$(IFS='->'; echo "${CHAIN_CODES[*]}" | sed 's/-/ -> /g')
  cc=$(color_for_code "$initial_code")
  status_badge="${cc}[${chain_str}]${RESET}"
  plain_badge="[${chain_str}]"
else
  cc=$(color_for_code "$primary_code")
  status_badge="${cc}[${primary_code}]${RESET}"
  plain_badge="[${primary_code}]"
fi

# Redirect target display for 301 / 302 / 303 / 307 / 308
redir_str=""
plain_redir=""
if [[ "${initial_code:0:1}" == "3" ]]; then
  if [[ "$FOLLOW_REDIRECTS" == "true" && -n "$effective_url" && "$effective_url" != "$used_url" ]]; then
    redir_str=" ${CYAN}-> ${effective_url}${RESET}"
    plain_redir=" -> ${effective_url}"
  elif [[ -n "$redirect_url" ]]; then
    redir_str=" ${CYAN}-> ${redirect_url}${RESET}"
    plain_redir=" -> ${redirect_url}"
  fi
fi

# Optional enrichments
extras_color=""
extras_plain=""

if [[ "$SHOW_TITLE" == "true" ]]; then
  title=$(tr '\n\r' ' ' < "$BODY_TMP" 2>/dev/null | sed -nE 's/.*<[Tt][Ii][Tt][Ll][Ee][^>]*>([^<]+)<\/[Tt][Ii][Tt][Ll][Ee]>.*/\1/p' | head -1 | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  if [[ -n "$title" ]]; then
    extras_color+=" ${BOLD}[${title}]${RESET}"
    extras_plain+=" [${title}]"
  fi
fi

if [[ "$SHOW_CL" == "true" && -n "$size_dl" ]]; then
  extras_color+=" ${DIM}[${size_dl}B]${RESET}"
  extras_plain+=" [${size_dl}B]"
fi

if [[ "$SHOW_CT" == "true" && -n "$content_type" ]]; then
  clean_ct="${content_type%%;*}"
  extras_color+=" ${DIM}[${clean_ct}]${RESET}"
  extras_plain+=" [${clean_ct}]"
fi

if [[ "$SHOW_SERVER" == "true" ]]; then
  srv=$(grep -iE '^(server|x-powered-by):' "$HDR_TMP" 2>/dev/null | tail -2 | sed -E 's/^[^:]+:[[:space:]]*//; s/\r$//' | paste -sd '/' -)
  if [[ -n "$srv" ]]; then
    extras_color+=" ${MAGENTA}[${srv}]${RESET}"
    extras_plain+=" [${srv}]"
  fi
fi

if [[ "$SHOW_RT" == "true" && -n "$time_total" ]]; then
  ms=$(awk -v t="$time_total" 'BEGIN { printf "%.0fms", t * 1000 }')
  extras_color+=" ${DIM}[${ms}]${RESET}"
  extras_plain+=" [${ms}]"
fi

if [[ "$JSON_OUTPUT" == "true" ]]; then
  json_line=$(printf '{"url":"%s","status_code":%s,"initial_code":%s,"redirect_url":"%s","effective_url":"%s","content_length":%s,"content_type":"%s","time_s":%s}' \
    "$used_url" "${final_code:-0}" "${initial_code:-0}" "${redirect_url//\"/\\\"}" "${effective_url//\"/\\\"}" "${size_dl:-0}" "${content_type//\"/\\\"}" "${time_total:-0}")
  echo "$json_line"
  [[ -n "$OUTPUT_FILE" ]] && echo "$json_line" >> "$OUTPUT_FILE"
else
  echo -e "${status_badge} ${used_url}${redir_str}${extras_color}"
  [[ -n "$OUTPUT_FILE" ]] && echo "${plain_badge} ${used_url}${plain_redir}${extras_plain}" >> "$OUTPUT_FILE"
fi

# Save to per-status-code file if -o-dir is set (e.g., 200.txt, 301.txt, 302.txt, 404.txt)
if [[ -n "$OUTPUT_DIR" ]]; then
  echo "${plain_badge} ${used_url}${plain_redir}${extras_plain}" >> "${OUTPUT_DIR}/${initial_code}.txt"
  if [[ "$FOLLOW_REDIRECTS" == "true" && "$final_code" != "$initial_code" ]]; then
    echo "${plain_badge} ${used_url}${plain_redir}${extras_plain}" >> "${OUTPUT_DIR}/${final_code}.txt"
  fi
fi
WORKER_EOF
chmod +x "$WORKER"

trap 'rm -f "$WORKER" "$STATS_TMP"' EXIT INT TERM

# ── Dispatch Concurrent Workers ───────────────────────────────────────────────
running=0
for url in "${TARGETS[@]}"; do
  bash "$WORKER" \
    "$url" \
    "$TIMEOUT" \
    "$RETRIES" \
    "$MATCH_CODES" \
    "$FILTER_CODES" \
    "$OUTPUT_FILE" \
    "$OUTPUT_DIR" \
    "$SHOW_TITLE" \
    "$SHOW_CL" \
    "$SHOW_CT" \
    "$SHOW_SERVER" \
    "$SHOW_RT" \
    "$FOLLOW_REDIRECTS" \
    "$MAX_REDIRS" \
    "$HTTP_FALLBACK" \
    "$METHOD" \
    "$PROXY_URL" \
    "$JSON_OUTPUT" \
    "$NO_COLOR" \
    "$STATS_TMP" \
    "$CUSTOM_HEADERS_NL" &

  ((running++))
  if (( running >= THREADS )); then
    if wait -n 2>/dev/null; then
      ((running--))
    else
      wait
      running=0
    fi
  fi
done

wait

if [[ "$SILENT" == false ]]; then
  matched_count=$(wc -l < "$STATS_TMP" 2>/dev/null | tr -d ' ')
  summary_breakdown=$(sort "$STATS_TMP" 2>/dev/null | uniq -c | awk '{printf "%s:%s ", $2, $1}')
  echo -e "\n${DIM}[*] Done. Total probed: ${total} | Matched: ${matched_count:-0} (${summary_breakdown:-none})${RESET}"
  [[ -n "$OUTPUT_DIR" ]] && echo -e "${CYAN}[✓] Per-status-code files saved in: ${OUTPUT_DIR}/ (e.g. 200.txt, 301.txt, 302.txt, 404.txt)${RESET}"
fi
