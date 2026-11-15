# ZR7 Unified SQLi, NoSQLi & Modern CMS Differential Proof Scanner v3.0 (Burp Suite)

A zero-dependency **Java (`.jar`)** and **Python (`.py`)** Burp Suite extension engineered by **flysand-ZR-7 (DeZsec)** that combines **`sqlmap`-grade Relational SQLi detection** with **NoSQLi & Modern Headless CMS Differential Proof verification**.

---

## What's New in v3.0 (`sqlmap`-Inspired Upgrades)

1. **`sqlmap`-Style Dynamic Content Calibration (`calibrateBaseline`)**:
   - Sends **2 untouched baseline requests** before testing any parameter to measure natural page drift (CSRF tokens, dynamic timestamps, trace IDs) and average baseline latency (ms).
   - Automatically adjusts the Jaccard + Length similarity threshold so noisy pages do not trigger false positives.
2. **Full Relational SQL Injection Engine (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)**:
   - **Error-Based SQLi**: Detects 35+ database/ORM syntax exceptions (`You have an error in your SQL syntax`, `PSQLException`, `ORA-01756`, `SQLiteException`, `SequelizeDatabaseError`, `wpdb`, Drupal `DatabaseExceptionWrapper`, etc.).
   - **Boolean-Based Differential SQLi**: Compares True vs. False logical pairs (`' AND '1'='1` vs `' AND '1'='2`, `" AND "1"="1`, `') AND ('1'='1`, `AND 1=1` vs `AND 1=2`) in **Raw**, **Single URL-Encoded**, and **Double URL-Encoded** forms.
   - **3-Step Statistical Time-Based Blind SQLi (`5s Slow -> 0s Fast -> 5s Slow`)**: Verifies `SLEEP(5)`, `PG_SLEEP(5)`, and `WAITFOR DELAY '0:0:5'` using a 3-step sequence to eliminate network lag false positives.
3. **3-Step Time-Based Blind NoSQLi Engine**:
   - Verifies server-side JavaScript injection (`$where` synchronous date loop) using the same `5s Slow -> 0s Fast -> 5s Slow` statistical proof.
4. **Deep JSON & GraphQL Variables Injection**:
   - Mutates JSON fields with both **NoSQL Operator Objects** (`{"$eq": val}` vs `{"$ne": val}`) AND **Relational SQLi / NoSQLi Boolean Strings** (`val' AND '1'='1` vs `val' AND '1'='2`).
5. **HTTP Header Injection Auditing**:
   - Automatically audits `X-Forwarded-For`, `User-Agent`, and `Referer` headers for Error-Based and Boolean-Based SQLi/NoSQLi.
6. **Modern & Classic CMS Active Checks (Enabled by Default, Toggleable)**:
   - Passively fingerprints and actively checks **Strapi v3/v4/v5**, **Directus**, **Payload CMS**, **WordPress REST API**, **Drupal JSON:API**, **Joomla 4/5 Web Services API**, **Ghost CMS**, and **Apache CouchDB**.
7. **1-Click `Copy sqlmap Cmd` & `Copy curl PoC` Buttons**:
   - Select any verified finding in the **`ZR7 SQLi/NoSQLi v3.0`** tab and click **`Copy sqlmap Cmd`** or **`Copy curl PoC`** to immediately copy a ready-to-run command to your clipboard.

---

## Installation in Burp Suite (Linux / macOS / Windows)

### Option A: Zero-Dependency Native Java `.jar` (Recommended — Fastest, No Jython Required)
1. Open **Burp Suite** -> **Extensions** -> **Installed** -> click **Add**.
2. Set **Extension type** to **Java**.
3. Select [`dist/zr7-nosqli-cms-scanner.jar`](file:///e:/BUG%20BOUNTY%20TOOLS-ON%20GITHUB/burp-nosqli-cms-scanner/dist/zr7-nosqli-cms-scanner.jar).
4. Click **Next**. You will see **`ZR7 SQLi/NoSQLi v3.0`** appear in the top Burp Suite menu bar.

### Option B: Python / Jython Extension
1. Open **Burp Suite** -> **Extensions** -> **Installed** -> click **Add**.
2. Set **Extension type** to **Python** (requires Jython Standalone JAR configured under *Extensions -> Extensions settings*).
3. Select [`zr7_nosqli_cms_scanner.py`](file:///e:/BUG%20BOUNTY%20TOOLS-ON%20GITHUB/burp-nosqli-cms-scanner/zr7_nosqli_cms_scanner.py).

---

## How to Scan Specific Requests One-by-One

1. In **Proxy -> HTTP history**, **Target -> Site map**, or **Repeater**, select one or more requests.
2. Right-click and choose either:
   - **`ZR7 Scanner: Active Scan Selected Request(s) (SQLi + NoSQLi + CMS)`** *(runs ONLY our extension on the exact request(s) you selected)*, OR
   - **`Do active scan`** *(runs Burp's active scanner including our extension)*.
3. Open the **`ZR7 SQLi/NoSQLi v3.0`** tab to inspect:
   - Side-by-side **Baseline vs. TRUE Condition vs. FALSE Condition** similarity & latency tables.
   - Full **Attack Request** and **Attack Response** viewers.
   - **1-Click `Copy sqlmap Cmd`** and **`Copy curl PoC`** buttons.
