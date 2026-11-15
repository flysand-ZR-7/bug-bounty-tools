# ZR7 NoSQLi & Modern CMS Differential Proof Scanner v2.0 (Burp Suite Pro Extension)

A high-accuracy **Active & Passive Burp Suite Pro Extension** designed to replace legacy 2021 NoSQL scanners with a **Mathematical Differential Proof Engine (`YES - 100% VULNERABLE`)** covering **MongoDB, CouchDB, Elasticsearch, Redis, DynamoDB, PostgREST/Supabase**, and **Modern & Classic CMS platforms** (**Strapi, Directus, PayloadCMS, WordPress/WPGraphQL, Drupal JSON:API, Ghost**).

---

## Step-by-Step Installation in Burp Suite Pro

You can load either the pre-compiled **Java `.jar`** (recommended, zero setup) or the **Python/Jython `.py`** file:

### Option A: Install Pre-Compiled Java `.jar` (Recommended)
1. In Burp Suite Pro, go to **Extensions** → **Installed** → click **Add** (or **BApp Store** → **Manual install...**).
2. Set **Extension type** to **Java**.
3. Select the compiled JAR file:
   ```text
   e:\BUG BOUNTY TOOLS-ON GITHUB\burp-nosqli-cms-scanner\dist\zr7-nosqli-cms-scanner.jar
   ```
4. Click **Next**. You will see a new top-level tab in Burp called **`ZR7 NoSQLi & CMS`**.

### Option B: Install Python / Jython `.py`
1. Go to **Extensions** → **Installed** → click **Add**.
2. Set **Extension type** to **Python** and select:
   ```text
   e:\BUG BOUNTY TOOLS-ON GITHUB\burp-nosqli-cms-scanner\zr7_nosqli_cms_scanner.py
   ```

---

## How to Use (Exact Workflow)

1. Browse your target or select any request(s) one by one in **Target → Site map**, **Proxy → HTTP history**, or **Repeater**.
2. Right-click the request and click:
   - **`Do active scan`** *(runs via Burp's native Active Scanner)*, **OR**
   - **`Extensions` → `ZR7 Scanner: Active Scan Request(s) for NoSQLi & CMS`** *(scans only your selected request immediately without waiting for unrelated Burp checks)*.
3. View the verified results in **two places**:
   - **Burp Dashboard → Issues (`Most serious vulnerabilities found (live)`)**: Every finding is reported with `[ZR7] YES VULNERABLE: ...`, Severity (`High` / `Medium` / `Low` / `Information`), Confidence (`Certain` / `Firm`), and attached Baseline/True/False HTTP messages.
   - **`ZR7 NoSQLi & CMS` Tab**: Live interactive table showing the exact **Verdict (`YES - 100% VERIFIED`)**, **Engine/CMS**, **Parameter**, **Encoding Layer Used (`Raw` / `Single URL-Encoded` / `Double URL-Encoded` / `JSON Object`)**, and a 4-tab Request/Response comparison viewer:
     - `1. Vulnerable / True-Proof Request`
     - `2. Vulnerable / True-Proof Response`
     - `3. Differential False-Proof Request`
     - `4. Differential False-Proof Response`

---

## What It Audits & How It Proves `YES, 100% VULNERABLE`

| Stage | Target / Vector | How It Proves Vulnerability (Zero False Positives) |
|---|---|---|
| **Stage 1: URL & Form Bracket Operators** | `param[$eq]=val` vs `param[$ne]=val` | Tests **Raw (`[$eq]`)**, **Single URL-Encoded (`%5B%24eq%5D`)**, and **Double URL-Encoded (`%255B%2524eq%255D` WAF Bypass)** plus `$regex` mirror pairs (`^val$` vs `^\b$`). Confirms `Baseline == True($eq) != False($ne)` with a 2nd verification pass. |
| **Stage 2: JSON Body Object Injection** | `{"key": {"$eq": val}}` vs `{"key": {"$ne": val}}` | Replaces JSON string/number fields with nested operator objects and tests valid (`$exists`) vs invalid (`$zr7invalid`) operators. |
| **Stage 3: String / `$where` / JS Boolean Pairs** | `val' && '1'=='1` vs `val' && '1'=='2` | Tests single-quote, double-quote, escaped-quote (`\'` vs `'`), and null-byte (`%00`) differential pairs in Raw, Single-Encoded, and Double-Encoded forms. |
| **Stage 4: Multi-DB Error Fingerprinting** | 40+ Database & ORM Signatures | Detects newly triggered database exceptions across **MongoDB, Mongoose, CouchDB, Elasticsearch, Redis, DynamoDB, Prisma, Knex, Sequelize**. |
| **Stage 5: Modern & Classic CMS Checks** | **Strapi, Directus, PayloadCMS, WordPress/WPGraphQL, Drupal JSON:API, Ghost** | Passive technology fingerprinting + active relational filter operator injection (`[_eq]` vs `[_neq]`, `[equals]` vs `[not_equals]`, `filters[...][$eq]`) + unauthenticated user/config endpoint exposure (`/api/users`, `/users`, `/server/info`, `/api/access`, `/wp-json/wp/v2/users`, `/jsonapi/user/user`, `/_all_dbs`). |
