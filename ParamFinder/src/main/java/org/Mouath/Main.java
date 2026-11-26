package org.Mouath;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {

    private static final String VERSION = "2.0.0";
    private static final String USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 ParamFinder/" + VERSION;

    private static final Set<String> DEFAULT_BLACKLIST = Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
            ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".svg", ".json",
            ".css", ".js", ".webp", ".woff", ".woff2", ".eot", ".ttf",
            ".otf", ".mp4", ".txt"
    )));

    private static final Pattern PARAM_URL_PATTERN = Pattern.compile("(https?://\\S+\\?\\S+)");
    private static final Pattern JSON_URL_PATTERN = Pattern.compile("\"url\"\\s*:\\s*\"(https?://(?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern CDX_API_PATTERN = Pattern.compile("\"cdx-api\"\\s*:\\s*\"(https?://[^\"]+)\"");
    private static final Pattern HAS_NEXT_TRUE_PATTERN = Pattern.compile("\"has_next\"\\s*:\\s*true");

    private static class Config {
        String domain = null;
        String domainListFile = null;
        String outputFile = null;
        boolean includeAll = false;
        boolean extractParamsOnly = false;
        boolean noSubs = false;
        boolean silent = false;
        boolean noColor = false;
        int timeoutSec = 30;
        int maxPages = 20;
        Set<String> onlyExtensions = new LinkedHashSet<String>();
        Set<String> includeExtensions = new LinkedHashSet<String>();
        Set<String> excludeExtensions = new LinkedHashSet<String>();
        List<String> sources = new ArrayList<String>(Arrays.asList("wayback", "otx", "urlscan", "commoncrawl"));
    }

    public static void main(String[] args) {
        Config cfg;
        try {
            cfg = parseArgs(args);
        } catch (IllegalArgumentException e) {
            printBanner(false);
            System.err.println(ConsoleColors.RED_BOLD + "[-] Error: " + e.getMessage() + ConsoleColors.RESET);
            System.err.println("Run 'java -jar ParamFinder.jar -h' for usage instructions.");
            System.exit(1);
            return;
        }

        if (cfg == null) {
            // --help was printed
            System.exit(0);
            return;
        }

        if (!cfg.silent) {
            printBanner(cfg.noColor);
        }

        List<String> domains = new ArrayList<String>();
        if (cfg.domain != null && !cfg.domain.trim().isEmpty()) {
            domains.add(normalizeDomain(cfg.domain));
        }
        if (cfg.domainListFile != null && !cfg.domainListFile.trim().isEmpty()) {
            try {
                domains.addAll(loadDomainsFromFile(cfg.domainListFile));
            } catch (IOException e) {
                err(cfg, "[!] Failed to read domain list file: " + e.getMessage());
                System.exit(1);
                return;
            }
        }

        if (domains.isEmpty()) {
            err(cfg, "[-] Please provide a target domain (-d example.com) or domain list (-l domains.txt).");
            System.err.println("Run 'java -jar ParamFinder.jar -h' for usage instructions.");
            System.exit(1);
            return;
        }

        Set<String> effectiveBlacklist = buildEffectiveBlacklist(cfg);
        if (!cfg.silent) {
            String modeDesc;
            if (!cfg.onlyExtensions.isEmpty()) {
                modeDesc = "ONLY extensions " + cfg.onlyExtensions;
            } else if (cfg.includeAll) {
                modeDesc = "ALL URLs & Extensions (Blacklist DISABLED)";
            } else if (!cfg.excludeExtensions.isEmpty()) {
                modeDesc = "Custom Exclude List " + effectiveBlacklist;
            } else if (!cfg.includeExtensions.isEmpty()) {
                modeDesc = "Default Blacklist minus " + cfg.includeExtensions;
            } else {
                modeDesc = "Default ParamFinder Blacklist (17 static extensions skipped; pass -all for every URL)";
            }
            info(cfg, "[+] Targets: " + domains.size() + " | Mode: " + modeDesc + (cfg.extractParamsOnly ? " [Params Only]" : ""));
            info(cfg, "[+] Sources: " + String.join(", ", cfg.sources) + " | Subdomains: " + (!cfg.noSubs));
        }

        Set<String> collected = new LinkedHashSet<String>();
        for (String targetDomain : domains) {
            if (!cfg.silent) {
                info(cfg, "[*] Scanning: " + targetDomain + (cfg.noSubs ? " (host only)" : " (domain + subdomains)"));
            }
            collectForDomain(targetDomain, cfg, effectiveBlacklist, collected);
        }

        try {
            if (cfg.outputFile != null && !cfg.outputFile.trim().isEmpty()) {
                writeOutputFile(cfg.outputFile, collected);
                if (!cfg.silent) {
                    info(cfg, "[*] Saved " + collected.size() + " unique URL(s) to " + cfg.outputFile);
                }
            } else {
                BufferedWriter stdout = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8));
                for (String u : collected) {
                    stdout.write(u);
                    stdout.newLine();
                }
                stdout.flush();
                if (!cfg.silent) {
                    System.err.println(color(cfg, ConsoleColors.GREEN_BOLD) + "[*] Total unique URL(s) found: " + collected.size() + color(cfg, ConsoleColors.RESET));
                }
            }
        } catch (IOException e) {
            err(cfg, "[!] Output write error: " + e.getMessage());
            System.exit(1);
            return;
        }

        if (!cfg.silent && cfg.outputFile != null) {
            info(cfg, "[*] Task completed successfully.");
        }
    }

    private static Config parseArgs(String[] args) {
        if (args == null || args.length == 0) {
            printUsage();
            return null;
        }

        Config cfg = new Config();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printUsage();
                return null;
            } else if ("-v".equals(arg) || "--version".equals(arg)) {
                System.out.println("ParamFinder v" + VERSION + " (Upgraded Multi-Source & -all Edition)");
                return null;
            } else if ("-d".equals(arg) || "--domain".equals(arg)) {
                cfg.domain = requireNext(args, ++i, arg);
            } else if ("-l".equals(arg) || "--list".equals(arg)) {
                cfg.domainListFile = requireNext(args, ++i, arg);
            } else if ("-o".equals(arg) || "--output".equals(arg)) {
                cfg.outputFile = requireNext(args, ++i, arg);
            } else if ("-all".equals(arg) || "--all".equals(arg) || "-a".equals(arg)) {
                cfg.includeAll = true;
            } else if ("-p".equals(arg) || "--params".equals(arg)) {
                cfg.extractParamsOnly = true;
            } else if ("-ext".equals(arg) || "--ext".equals(arg) || "--only-ext".equals(arg) || "-only-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.onlyExtensions);
            } else if ("-include".equals(arg) || "--include".equals(arg) || "-include-ext".equals(arg) || "--include-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.includeExtensions);
            } else if ("-exclude".equals(arg) || "--exclude".equals(arg) || "-exclude-ext".equals(arg) || "--exclude-ext".equals(arg)) {
                parseExtList(requireNext(args, ++i, arg), cfg.excludeExtensions);
            } else if ("-sources".equals(arg) || "--sources".equals(arg) || "-s".equals(arg)) {
                String val = requireNext(args, ++i, arg).toLowerCase(Locale.ROOT);
                cfg.sources.clear();
                if ("all".equals(val)) {
                    cfg.sources.addAll(Arrays.asList("wayback", "otx", "urlscan", "commoncrawl"));
                } else {
                    for (String part : val.split(",")) {
                        String trimmed = part.trim();
                        if (!trimmed.isEmpty()) {
                            cfg.sources.add(trimmed);
                        }
                    }
                }
            } else if ("-no-subs".equals(arg) || "--no-subs".equals(arg)) {
                cfg.noSubs = true;
            } else if ("-timeout".equals(arg) || "--timeout".equals(arg)) {
                cfg.timeoutSec = parsePositiveInt(requireNext(args, ++i, arg), arg, 30);
            } else if ("-max-pages".equals(arg) || "--max-pages".equals(arg)) {
                cfg.maxPages = parseNonNegativeInt(requireNext(args, ++i, arg), arg, 20);
            } else if ("-silent".equals(arg) || "--silent".equals(arg)) {
                cfg.silent = true;
            } else if ("-no-color".equals(arg) || "--no-color".equals(arg)) {
                cfg.noColor = true;
            } else {
                throw new IllegalArgumentException("Unrecognized option: " + arg);
            }
        }

        if (cfg.sources.isEmpty()) {
            cfg.sources.addAll(Arrays.asList("wayback", "otx", "urlscan", "commoncrawl"));
        }
        return cfg;
    }

    private static String requireNext(String[] args, int idx, String flag) {
        if (idx >= args.length || args[idx] == null) {
            throw new IllegalArgumentException("Missing value for option: " + flag);
        }
        return args[idx];
    }

    private static int parsePositiveInt(String val, String flag, int fallback) {
        try {
            int parsed = Integer.parseInt(val.trim());
            if (parsed <= 0) {
                throw new IllegalArgumentException(flag + " must be > 0");
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + val);
        }
    }

    private static int parseNonNegativeInt(String val, String flag, int fallback) {
        try {
            int parsed = Integer.parseInt(val.trim());
            if (parsed < 0) {
                throw new IllegalArgumentException(flag + " must be >= 0");
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer for " + flag + ": " + val);
        }
    }

    private static void parseExtList(String csv, Set<String> target) {
        for (String raw : csv.split(",")) {
            String ext = raw.trim().toLowerCase(Locale.ROOT);
            if (ext.isEmpty()) {
                continue;
            }
            if (!ext.startsWith(".")) {
                ext = "." + ext;
            }
            target.add(ext);
        }
    }

    private static Set<String> buildEffectiveBlacklist(Config cfg) {
        if (cfg.includeAll || !cfg.onlyExtensions.isEmpty()) {
            return Collections.emptySet();
        }
        if (!cfg.excludeExtensions.isEmpty()) {
            Set<String> custom = new LinkedHashSet<String>(cfg.excludeExtensions);
            custom.removeAll(cfg.includeExtensions);
            return custom;
        }
        Set<String> bl = new LinkedHashSet<String>(DEFAULT_BLACKLIST);
        bl.removeAll(cfg.includeExtensions);
        return bl;
    }

    private static void collectForDomain(final String domain, final Config cfg, final Set<String> blacklist, final Set<String> collected) {
        final Set<String> syncCollected = Collections.synchronizedSet(collected);
        int poolSize = Math.max(1, cfg.sources.size());
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);
        final CountDownLatch latch = new CountDownLatch(cfg.sources.size());

        for (final String source : cfg.sources) {
            executor.submit(new Runnable() {
                @Override
                public void run() {
                    Set<String> localSet = new LinkedHashSet<String>();
                    try {
                        if ("wayback".equals(source)) {
                            fetchWayback(domain, cfg, blacklist, localSet);
                        } else if ("otx".equals(source)) {
                            fetchOTX(domain, cfg, blacklist, localSet);
                        } else if ("urlscan".equals(source)) {
                            fetchURLScan(domain, cfg, blacklist, localSet);
                        } else if ("commoncrawl".equals(source) || "cc".equals(source)) {
                            fetchCommonCrawl(domain, cfg, blacklist, localSet);
                        } else {
                            if (!cfg.silent) {
                                synchronized (System.err) {
                                    warn(cfg, "  [!] Unknown source skipped: " + source);
                                }
                            }
                            return;
                        }
                        int newlyAdded = 0;
                        synchronized (syncCollected) {
                            for (String u : localSet) {
                                if (syncCollected.add(u)) {
                                    newlyAdded++;
                                }
                            }
                        }
                        if (!cfg.silent) {
                            synchronized (System.out) {
                                info(cfg, "  [+] [" + source + "] fetched " + localSet.size() + " URL(s) (+" + newlyAdded + " new unique)");
                            }
                        }
                    } catch (Exception e) {
                        if (!cfg.silent) {
                            synchronized (System.err) {
                                warn(cfg, "  [!] [" + source + "] unavailable/skipped: " + e.getMessage());
                            }
                        }
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }

        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            executor.shutdownNow();
        }
    }

    private static void fetchWayback(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String matchType = cfg.noSubs ? "host" : "domain";
        String endpoint = "https://web.archive.org/cdx/search/cdx?url="
                + URLEncoder.encode(domain, "UTF-8")
                + "&matchType=" + matchType
                + "&output=txt&collapse=urlkey&fl=original";

        HttpURLConnection conn = openConnectionWithRetry(endpoint, cfg.timeoutSec, 1);
        try {
            int status = conn.getResponseCode();
            String contentType = conn.getContentType();
            if (status != 200) {
                throw new IOException("HTTP " + status);
            }
            if (contentType != null && contentType.toLowerCase(Locale.ROOT).contains("text/html")) {
                throw new IOException("Wayback Machine returned HTML (temporarily offline or rate-limited)");
            }

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    processCandidateURL(line.trim(), domain, cfg, blacklist, collected);
                }
            }
        } finally {
            conn.disconnect();
        }
    }

    private static void fetchOTX(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        int page = 1;
        while (cfg.maxPages == 0 || page <= cfg.maxPages) {
            String endpoint = "https://otx.alienvault.com/api/v1/indicators/domain/"
                    + URLEncoder.encode(domain, "UTF-8")
                    + "/url_list?limit=500&page=" + page;
            String body = httpGetString(endpoint, cfg.timeoutSec);
            if (body == null || body.isEmpty()) {
                break;
            }

            int matchedOnPage = 0;
            Matcher m = JSON_URL_PATTERN.matcher(body);
            while (m.find()) {
                String candidate = unescapeJsonString(m.group(1));
                processCandidateURL(candidate, domain, cfg, blacklist, collected);
                matchedOnPage++;
            }

            if (matchedOnPage == 0 || !HAS_NEXT_TRUE_PATTERN.matcher(body).find()) {
                break;
            }
            page++;
        }
    }

    private static void fetchURLScan(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String query = (cfg.noSubs ? "page.domain:" : "domain:") + domain;
        String endpoint = "https://urlscan.io/api/v1/search/?q="
                + URLEncoder.encode(query, "UTF-8")
                + "&size=1000";
        String body = httpGetString(endpoint, cfg.timeoutSec);
        if (body == null || body.isEmpty()) {
            return;
        }

        Matcher m = JSON_URL_PATTERN.matcher(body);
        while (m.find()) {
            String candidate = unescapeJsonString(m.group(1));
            processCandidateURL(candidate, domain, cfg, blacklist, collected);
        }
    }

    private static void fetchCommonCrawl(String domain, Config cfg, Set<String> blacklist, Set<String> collected) throws IOException {
        String collInfo = httpGetString("https://index.commoncrawl.org/collinfo.json", Math.min(cfg.timeoutSec, 15));
        if (collInfo == null || collInfo.isEmpty()) {
            throw new IOException("Empty collinfo.json");
        }
        Matcher apiMatcher = CDX_API_PATTERN.matcher(collInfo);
        if (!apiMatcher.find()) {
            throw new IOException("Could not resolve latest CommonCrawl CDX API");
        }
        String cdxApi = apiMatcher.group(1);
        String urlPattern = cfg.noSubs ? (domain + "/*") : ("*." + domain + "/*");
        String endpoint = cdxApi + "?url=" + URLEncoder.encode(urlPattern, "UTF-8") + "&output=json&fl=url";

        HttpURLConnection conn = openConnectionWithRetry(endpoint, cfg.timeoutSec, 1);
        try {
            int status = conn.getResponseCode();
            if (status == 404) {
                return;
            }
            if (status != 200) {
                throw new IOException("HTTP " + status);
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Matcher m = JSON_URL_PATTERN.matcher(line);
                    if (m.find()) {
                        String candidate = unescapeJsonString(m.group(1));
                        processCandidateURL(candidate, domain, cfg, blacklist, collected);
                    }
                }
            }
        } finally {
            conn.disconnect();
        }
    }

    private static HttpURLConnection openConnectionWithRetry(String urlStr, int timeoutSec, int retries) throws IOException {
        IOException lastEx = null;
        for (int attempt = 0; attempt <= retries; attempt++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(urlStr);
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(true);
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(timeoutSec * 1000);
                conn.setReadTimeout(timeoutSec * 1000);
                conn.setRequestProperty("User-Agent", USER_AGENT);
                conn.setRequestProperty("Accept", "application/json, text/plain, */*");

                int code = conn.getResponseCode();
                String ct = conn.getContentType();
                if (code == 503 && ct != null && ct.toLowerCase(Locale.ROOT).contains("text/html")) {
                    conn.disconnect();
                    throw new IOException("HTTP 503 (service temporarily offline)");
                }
                if (code == 429 || code == 503 || code == 502 || code == 504) {
                    conn.disconnect();
                    lastEx = new IOException("HTTP " + code);
                    if (attempt < retries) {
                        try {
                            Thread.sleep(1000L * (attempt + 1));
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                        continue;
                    }
                    throw lastEx;
                }
                return conn;
            } catch (IOException e) {
                if (conn != null) {
                    conn.disconnect();
                }
                lastEx = e;
                if (attempt < retries) {
                    try {
                        Thread.sleep(800L * (attempt + 1));
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
        throw lastEx != null ? lastEx : new IOException("Connection failed");
    }

    private static String httpGetString(String urlStr, int timeoutSec) throws IOException {
        HttpURLConnection conn = openConnectionWithRetry(urlStr, timeoutSec, 1);
        try {
            int status = conn.getResponseCode();
            if (status != 200) {
                throw new IOException("HTTP " + status);
            }
            InputStream is = conn.getInputStream();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                char[] buf = new char[8192];
                int n;
                while ((n = reader.read(buf)) != -1) {
                    sb.append(buf, 0, n);
                }
            }
            return sb.toString();
        } finally {
            conn.disconnect();
        }
    }

    private static void processCandidateURL(String rawUrl, String targetDomain, Config cfg, Set<String> blacklist, Set<String> collected) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return;
        }
        String lower = rawUrl.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return;
        }
        if (rawUrl.contains("<") || rawUrl.contains(">") || rawUrl.contains(" ")) {
            return;
        }
        if (!hostMatchesTarget(rawUrl, targetDomain, cfg.noSubs)) {
            return;
        }
        if (!passesExtensionFilter(rawUrl, cfg, blacklist)) {
            return;
        }

        if (cfg.extractParamsOnly) {
            Matcher matcher = PARAM_URL_PATTERN.matcher(rawUrl);
            while (matcher.find()) {
                collected.add(matcher.group());
            }
        } else {
            collected.add(rawUrl);
        }
    }

    private static boolean hostMatchesTarget(String rawUrl, String targetDomain, boolean noSubs) {
        String host = extractHost(rawUrl);
        if (host == null || host.isEmpty()) {
            return false;
        }
        String h = host.toLowerCase(Locale.ROOT);
        String d = targetDomain.toLowerCase(Locale.ROOT);
        if (noSubs) {
            return h.equals(d) || h.equals("www." + d);
        }
        return h.equals(d) || h.endsWith("." + d);
    }

    private static String extractHost(String rawUrl) {
        try {
            URI uri = new URI(rawUrl);
            if (uri.getHost() != null) {
                return uri.getHost();
            }
        } catch (Exception ignored) {
        }
        // Fallback manual parse for URLs with unescaped query characters
        int schemeIdx = rawUrl.indexOf("://");
        if (schemeIdx < 0) {
            return null;
        }
        int start = schemeIdx + 3;
        int end = rawUrl.length();
        for (int i = start; i < rawUrl.length(); i++) {
            char c = rawUrl.charAt(i);
            if (c == '/' || c == '?' || c == '#' || c == ':') {
                end = i;
                break;
            }
        }
        String host = rawUrl.substring(start, end);
        int at = host.lastIndexOf('@');
        if (at >= 0) {
            host = host.substring(at + 1);
        }
        return host;
    }

    private static String extractPathLower(String rawUrl) {
        int schemeIdx = rawUrl.indexOf("://");
        int pathStart = schemeIdx >= 0 ? rawUrl.indexOf('/', schemeIdx + 3) : rawUrl.indexOf('/');
        if (pathStart < 0) {
            return "";
        }
        int end = rawUrl.length();
        int q = rawUrl.indexOf('?', pathStart);
        if (q >= 0 && q < end) {
            end = q;
        }
        int h = rawUrl.indexOf('#', pathStart);
        if (h >= 0 && h < end) {
            end = h;
        }
        return rawUrl.substring(pathStart, end).toLowerCase(Locale.ROOT);
    }

    private static boolean passesExtensionFilter(String rawUrl, Config cfg, Set<String> blacklist) {
        if (cfg.includeAll && cfg.onlyExtensions.isEmpty()) {
            return true;
        }
        String pathLower = extractPathLower(rawUrl);

        if (!cfg.onlyExtensions.isEmpty()) {
            for (String ext : cfg.onlyExtensions) {
                if (pathLower.endsWith(ext)) {
                    return true;
                }
            }
            return false;
        }

        for (String ext : blacklist) {
            if (pathLower.endsWith(ext)) {
                return false;
            }
        }
        return true;
    }

    private static String unescapeJsonString(String s) {
        if (s == null || s.indexOf('\\') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case '/': out.append('/'); break;
                    case '\\': out.append('\\'); break;
                    case '"': out.append('"'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u':
                        if (i + 4 < s.length()) {
                            try {
                                int codePoint = Integer.parseInt(s.substring(i + 1, i + 5), 16);
                                out.append((char) codePoint);
                                i += 4;
                            } catch (NumberFormatException ignored) {
                                out.append("\\u");
                            }
                        } else {
                            out.append("\\u");
                        }
                        break;
                    default:
                        out.append(next);
                        break;
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static String normalizeDomain(String raw) {
        String d = raw.trim().toLowerCase(Locale.ROOT);
        if (d.startsWith("http://")) {
            d = d.substring(7);
        } else if (d.startsWith("https://")) {
            d = d.substring(8);
        }
        int slash = d.indexOf('/');
        if (slash >= 0) {
            d = d.substring(0, slash);
        }
        if (d.startsWith("*.")) {
            d = d.substring(2);
        }
        return d;
    }

    private static List<String> loadDomainsFromFile(String filePath) throws IOException {
        List<String> list = new ArrayList<String>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(new FileInputStream(filePath), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    list.add(normalizeDomain(trimmed));
                }
            }
        }
        return list;
    }

    private static void writeOutputFile(String outputFilePath, Set<String> urls) throws IOException {
        File outFile = new File(outputFilePath);
        File parent = outFile.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            for (String u : urls) {
                writer.write(u);
                writer.newLine();
            }
        }
    }

    private static void printBanner(boolean noColor) {
        String c = noColor ? "" : ConsoleColors.GREEN_BOLD;
        String r = noColor ? "" : ConsoleColors.RESET;
        System.out.println(c + "\n  ____                                       _____   _               _\n"
                + " |  _ \\    __ _   _ __    __ _   _ __ ___   |  ___| (_)  _ __     __| |   ___   _ __\n"
                + " | |_) |  / _` | | '__|  / _` | | '_ ` _ \\  | |_    | | | '_ \\   / _` |  / _ \\ | '__|\n"
                + " |  __/  | (_| | | |    | (_| | | | | | | | |  _|   | | | | | | | (_| | |  __/ | |\n"
                + " |_|      \\__,_| |_|     \\__,_| |_| |_| |_| |_|     |_| |_| |_|  \\__,_|  \\___| |_|\n"
                + "                                                      v" + VERSION + " (Upgraded -all & Multi-Source Edition)\n"
                + "\t\t\t\t\t\tOriginal: MouathA | Upgraded: flysand-ZR-7 (DeZsec)" + r + "\n");
    }

    private static void printUsage() {
        printBanner(false);
        System.out.println("Usage:");
        System.out.println("  java -jar ParamFinder.jar -d <domain> [options]\n");
        System.out.println("Target & Output:");
        System.out.println("  -d, --domain <domain>       Target domain to scan (includes subdomains by default)");
        System.out.println("  -l, --list <file>           File containing list of target domains (one per line)");
        System.out.println("  -o, --output <file>         Save deduplicated URLs to file (omit to stream to stdout)");
        System.out.println("  -no-subs                    Only collect URLs for the exact domain (exclude subdomains)\n");
        System.out.println("URL & Extension Filtering:");
        System.out.println("  -all, --all                 DISABLE blacklist — return EVERY URL & endpoint (.js, .json, .pdf, .txt, images, fonts, APIs, all)");
        System.out.println("  -p, --params                Extract URLs with query parameters (?key=val) only (combinable with -all)");
        System.out.println("  -ext, --only-ext <list>     Return ONLY URLs ending with these extensions (e.g. -ext .js,.json,.pdf,.txt,.env)");
        System.out.println("  -include <list>             Keep default blacklist EXCEPT allow these extensions (e.g. -include .js,.json,.pdf)");
        System.out.println("  -exclude <list>             Use a custom extension blacklist instead of default (e.g. -exclude .png,.jpg,.css)\n");
        System.out.println("Sources & Performance:");
        System.out.println("  -sources <list>             Comma-separated sources: wayback,otx,urlscan,commoncrawl or 'all' (default: all)");
        System.out.println("  -timeout <sec>              HTTP connect/read timeout in seconds (default: 30)");
        System.out.println("  -max-pages <n>              Max pagination pages for OTX (default: 20, 0 = unlimited)");
        System.out.println("  -silent                     Suppress banner and progress logs");
        System.out.println("  -no-color                   Disable ANSI color output");
        System.out.println("  -h, --help                  Show this help menu\n");
        System.out.println("Examples:");
        System.out.println("  # Get EVERY type of URL/endpoint (including .js, .json, .pdf, .txt, images, fonts, APIs):");
        System.out.println("  java -jar ParamFinder.jar -d example.com -all -o output.txt\n");
        System.out.println("  # Get ALL parameterized URLs across every extension (even .js?v=1 or .pdf?id=2):");
        System.out.println("  java -jar ParamFinder.jar -d example.com -all -p -o all_params.txt\n");
        System.out.println("  # Get ONLY JavaScript, JSON, PDF, and TXT endpoints:");
        System.out.println("  java -jar ParamFinder.jar -d example.com -ext .js,.json,.pdf,.txt -o juicy_files.txt\n");
        System.out.println("  # Pipe directly into curlprobe:");
        System.out.println("  java -jar ParamFinder.jar -d example.com -all -silent | ./curlprobe/curlprobe.sh -mc 200,301,302");
    }

    private static String color(Config cfg, String code) {
        return cfg.noColor ? "" : code;
    }

    private static void info(Config cfg, String msg) {
        System.out.println(color(cfg, ConsoleColors.GREEN_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static void warn(Config cfg, String msg) {
        System.err.println(color(cfg, ConsoleColors.YELLOW_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static void err(Config cfg, String msg) {
        System.err.println(color(cfg, ConsoleColors.RED_BOLD) + msg + color(cfg, ConsoleColors.RESET));
    }

    private static class ConsoleColors {
        public static final String RESET = "\u001B[0m";
        public static final String RED_BOLD = "\u001B[1;31m";
        public static final String GREEN_BOLD = "\u001B[1;32m";
        public static final String YELLOW_BOLD = "\u001B[1;33m";
    }
}
