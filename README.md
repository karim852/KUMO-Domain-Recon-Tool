<p align="center">
  <img src="docs/banner.jpg" alt="KUMO 蜘蛛 — Domain OSINT & Reconnaissance" width="100%">
</p>

<p align="center">
<img src="https://img.shields.io/badge/Python-3.8+-3b82f6?style=flat-square&logo=python&logoColor=white">
<img src="https://img.shields.io/badge/Modules-33-22c55e?style=flat-square">
<img src="https://img.shields.io/badge/Vuln_checks-657_+_2Shell-ef4444?style=flat-square">
<img src="https://img.shields.io/badge/Themes-4-a855f7?style=flat-square">
<img src="https://img.shields.io/badge/API_Key-Not_required-22c55e?style=flat-square">
<img src="https://img.shields.io/badge/Interface-CLI_+_Web-0ea5e9?style=flat-square">
<img src="https://img.shields.io/badge/License-MIT-6b7280?style=flat-square">
<a href="https://ko-fi.com/k0r1m"><img src="https://img.shields.io/badge/Ko--fi-Support-FF5E5B?style=flat-square&logo=kofi&logoColor=white"></a>
<a href="https://youtu.be/dM-KbBU93ZM"><img src="https://img.shields.io/badge/Demo-Watch_on_YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white"></a>
</p>

---

Give Kumo a domain and it maps everything reachable about it in one pass:
**DNS and email security**, **certificates and subdomains** from CT logs,
**open ports**, **technology fingerprints**, **leaked credentials** and
infostealer infections, **cloud buckets**, **subdomain takeovers**, the
**2Shell family**, and **657 vulnerability checks** (NemesIIS included) against known
exposures. Thirty-three modules run in parallel, each one streaming its own card
the moment it lands — in the terminal or in the browser. Every finding that
carries a CVE is enriched with **CISA KEV** and **FIRST EPSS**.

No API key is required for any of it.

```bash
pip install -r requirements.txt

python3 kumo.py                    # home screen — pick modules by number
python3 kumo.py --web              # web dashboard → http://127.0.0.1:8888
python3 kumo.py example.com        # straight to a full scan (subdomain sweep off)
python3 kumo.py example.com --sweep   # full scan + every live subdomain
```

<p align="center">
  <img src="dashboard.png" alt="Kumo web dashboard" width="100%">
  
  <img src="kumo-dashboard.gif" alt="Kumo web dashboard" width="100%">
  <br><sub>The dashboard mid-scan: cards stream in as each module finishes,
  glowing by severity, with the vulnerability scanner leading on findings.</sub>
</p>

---

## 📑 Table of contents

- [Installation](#-installation)
- [Running your first scan](#-running-your-first-scan)
- [The terminal](#-the-terminal)
- [The dashboard](#-the-dashboard)
- [Themes](#-themes)
- [Vulnerability scanner](#-vulnerability-scanner)
- [Modules](#-modules)
- [Optional API keys](#-optional-api-keys)
- [CLI reference](#-cli-reference)
- [Tests](#-tests)
- [Credits](#-credits)
- [Ecosystem](#-ecosystem)

---

## 📦 Installation

### Requirements

| | |
|---|---|
| OS | Linux, macOS or Windows |
| Python | 3.8+ |
| Rights | none — Kumo never needs root |
| API keys | none required |

### Install

```bash
git clone https://github.com/karim852/KUMO-Domain-Recon-Tool
cd KUMO-Domain-Recon-Tool
pip install -r requirements.txt
```

Optional extras, each used by a single module and skipped cleanly when absent:

```bash
pip install brotli zstandard playwright
```

> **Nothing to configure.** There is no config file, no key file and no
> database. Kumo reads what it needs from public sources at run time.

---

## 🚀 Running your first scan

### Step 1 — Open the home screen

```bash
python3 kumo.py
```

With no target, Kumo opens its home screen: every module numbered and grouped,
with the web interface on top.

<p align="center">
  <img src="docs/cli-home.jpg" alt="Kumo CLI home screen" width="100%">
</p>

### Step 2 — Choose what to run

| Input | Runs |
|---|---|
| `1 4 12` | just those modules |
| `a` | all 29 |
| `f` | fast scan — skips the slow modules |
| `w` | the web dashboard |
| `q` | quit |

Then enter the domain when prompted. Or skip the menu entirely:

```bash
python3 kumo.py example.com -m dns ssl
```

### Step 3 — Watch the spider work

Modules run in parallel, so results do not arrive in order. A spider crawls the
strand while they run, spinning silk behind it as each one lands, with the
modules still in flight trailing the counter.

<p align="center">
  <img src="docs/cli-scan.jpg" alt="Kumo scanning" width="100%">
</p>

### Step 4 — Export

```bash
python3 kumo.py example.com -o report.json
```

---

## 🖥️ The terminal

The terminal is not a fallback — every module renders in full, with its own
layout, tables and severity colouring.

| | |
|---|---|
| Home screen | all modules numbered, grouped, sized to the terminal |
| Selection | by number, or `a` / `f` / `w` |
| Themes | four palettes in 24-bit colour, `--theme` or `KUMO_THEME` |

---

## 🌐 The dashboard

```bash
python3 kumo.py --web             # → http://127.0.0.1:8888
python3 kumo.py --web -p 9000     # custom port
```

Each module gets a card that appears immediately, shows a rotating edge while it is still running, then fills and
takes on the colour of what it found — red for critical, amber for warnings,
green for clean.

| | |
|---|---|
| Streaming | cards arrive as modules finish, no waiting for the slowest |
| Severity glow | card colour is derived from the badges it renders |
| Module pills | click to enable or disable before scanning |
| Summary | critical and high counts from every module, the same finding counted once |
| HTTP options | User-Agent, custom headers, proxy (Burp, ZAP, socks5h) and request rate, remembered in the browser |
| Export | JSON, or a standalone HTML report |
| Themes | four, switchable live, remembered across reloads |

The dashboard listens on `127.0.0.1` by default. Use `--host 0.0.0.0` only on a
network you trust: anyone who can reach it can start scans from your machine.

---

## 🎨 Themes

Four palettes, in both the dashboard and the terminal. Click a dot in the
header, or press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>T</kbd> to cycle. The
choice is saved and survives a reload.

<p align="center">
  <img src="docs/themes.jpg" alt="Kumo themes" width="100%">
</p>

| Theme | Character |
|---|---|
| **Void** *(default)* | deepest navy, cyan bloom, flat surfaces |
| **Void Glass** | lit card edges, under-glow, larger radius |
| **Web 蜘蛛** | violet accent, strongest glow |
| **Carbon** | neutral surfaces, restrained glow — best for client screenshots |

In the terminal:

```bash
python3 kumo.py --theme carbon example.com
export KUMO_THEME=web
```

Adding a fifth theme is one palette block plus one dot — every renderer reads
its colours through the same token set.

---

## 🔓 Vulnerability scanner

**657 checks**, no external tool and no template directory to sync. The engine
mirrors nuclei's matcher model — `status`, `word`, `regex`, `size` and a small
`dsl`, combined with `matchers_condition`.

Every check is a rule in one engine: the playbook, the 145-path exposure list,
the CVE templates and the recent-CVE fingerprints used to be four separate
layers with their own fetch code and their own guards. They now share one set
of false-positive guards (catch-all pages, soft 404s, the site's own branded
page, path echoes, "the homepage again"), and the count is the real number of
rules. Four checks stay as code because they need several dependent
requests: the Next.js middleware bypass, Spring4Shell, and the December 2026 IIS
pair: **NemesIIS** (CVE-2026-142748, pre-auth RCE in classic ASP.NET on IIS, CISA
KEV on 2026-12-09; reads the exact ASP.NET build from the default error page of a
missing `.aspx`) and **iis2bleed** (CVE-2026-145705, HTTP.sys, reported as verify).

<p align="center">
  <img src="docs/vuln-card.jpg" alt="Kumo vulnerability scanner card" width="82%">
</p>

---

## 🧩 Modules

**33 modules**, every one running in parallel. Click a module to see what it returns on a real scan.

Run them by number from the home screen, or by name: `python3 kumo.py corp.demo -m dns ssl nuclei`

### Network & Infrastructure

<details>
<summary><b>📡 DNS — Records + email security</b> &nbsp;·&nbsp; <code>dns</code></summary>

Full DNS enumeration with a security grade on email protection. Detects missing DMARC, weak SPF policies, absent DKIM, and open zone transfers.

<p align="center"><img src="docs/mod-dns.jpg" alt="dns module" width="90%"></p>

</details>

<details>
<summary><b>📍 Geolocation — IP + ASN</b> &nbsp;·&nbsp; <code>geo</code></summary>

Resolves the domain to IPv4/IPv6, geolocates each IP, and pulls ASN, ISP, and organization data.

<p align="center"><img src="docs/mod-geo.jpg" alt="geo module" width="90%"></p>

</details>

<details>
<summary><b>🌐 WHOIS / RDAP — Registration data</b> &nbsp;·&nbsp; <code>whois</code></summary>

Full registrar record including creation date, expiry, registrant info, and nameservers. Detects domains expiring soon and privacy-protected registrations.

<p align="center"><img src="docs/mod-whois.jpg" alt="whois module" width="90%"></p>

</details>

<details>
<summary><b>🔒 SSL/TLS — Certificate analysis</b> &nbsp;·&nbsp; <code>ssl</code></summary>

Inspects the full certificate chain — issuer, expiry, Subject Alternative Names, cipher suite, and protocol version. Flags expired, self-signed, or misconfigured certificates.

<p align="center"><img src="docs/mod-ssl.jpg" alt="ssl module" width="90%"></p>

</details>

<details>
<summary><b>🚪 Port Scan — 70+ ports + banners</b> &nbsp;·&nbsp; <code>ports</code></summary>

Scans 70+ common ports and grabs service banners for each open one. **False-positive hardened**: the host is first probed on random unused ports — if it answers those too (tarpit, transparent proxy, or firewall that accepts everything), only ports with real application-layer evidence (a service banner, a TLS handshake, or a valid HTTP reply) are reported. Every open port is also re-verified before being listed. Enriched with data from Shodan and Censys when available.

<p align="center"><img src="docs/mod-ports.jpg" alt="ports module" width="90%"></p>

</details>

<details>
<summary><b>🗺️ Subdomain Discovery — 4 passive sources + CT logs</b> &nbsp;·&nbsp; <code>subdomains</code></summary>

Queries four certificate log indexes (**crt.sh**, **Cert Spotter**, **Shodan's CT mirror** and **crt.name**), then **HackerTarget**, **RapidDNS**, **AlienVault OTX** and **Shodan InternetDB**, resolves every result, filters wildcard DNS, checks what each live name serves, and flags anything that looks sensitive.

**Subdomains of subdomains.** Kumo then opens the busiest zones (`dev.`, `staging.`, `eu.`, any label with deep names under it, and any zone with a wildcard certificate such as `*.dev.example.com`) and looks inside each one: certificate logs for that zone alone when a CT index timed out or cut its answer short on the apex, and a short wordlist with the zone's own wildcard check. Zones found inside are opened in turn, two levels deep by default. `--deep-zones N` sets how many zones (8 by default, 0 turns it off).

<p align="center"><img src="docs/mod-subdomains.jpg" alt="subdomains module" width="90%"></p>

</details>

<details>
<summary><b>🔨 Subdomain Brute Force</b> &nbsp;·&nbsp; <code>brute</code></summary>

Tests thousands of common subdomain names via DNS with wildcard detection — eliminates false positives automatically. Finds subdomains that passive sources miss entirely.

<p align="center"><img src="docs/mod-brute.jpg" alt="brute module" width="90%"></p>

</details>

<details>
<summary><b>🎯 Favicon Hash — tech fingerprint</b> &nbsp;·&nbsp; <code>favicon</code></summary>

Fetches the favicon (HTML-declared first, then common paths in parallel — bounded so it never hangs), computes the **MMH3 hash** used by Shodan/Censys, and maps known hashes to technologies. Handy for fingerprinting the stack and pivoting to other hosts running the same favicon.

<p align="center"><img src="docs/mod-favicon.jpg" alt="favicon module" width="90%"></p>

</details>

---

### Web Application Analysis

<details>
<summary><b>🖼️ Screenshot — Website overview</b> &nbsp;·&nbsp; <code>screenshot</code></summary>

Takes a live screenshot of the target and runs it against the **ransomware.live** feed. Pulls the page title, meta description, favicon, CMS fingerprint, and checks whether the domain appears in any ransomware gang's leak posts.

<p align="center"><img src="docs/mod-screenshot.jpg" alt="screenshot module" width="90%"></p>

</details>

<details>
<summary><b>🕵️ WhatWeb — Technology fingerprinting</b> &nbsp;·&nbsp; <code>whatweb</code></summary>

Identifies the full tech stack — CMS, frameworks, JavaScript libraries, analytics, CDN, server, and more. Runs 80+ signature checks without sending a single intrusive request.

<p align="center"><img src="docs/mod-whatweb.jpg" alt="whatweb module" width="90%"></p>

</details>

<details>
<summary><b>🤖 Robots / Security — Crawl rules + disclosure</b> &nbsp;·&nbsp; <code>robots</code></summary>

Parses `robots.txt` for disallowed and allowed paths, highlights sensitive ones, and checks for a `security.txt` vulnerability disclosure contact. Also discovers sitemaps.

<p align="center"><img src="docs/mod-robots.jpg" alt="robots module" width="90%"></p>

</details>

<details>
<summary><b>📚 Wayback Machine — Archive mining</b> &nbsp;·&nbsp; <code>wayback</code></summary>

Queries the Wayback Machine for archived snapshots of the target — mining old endpoints, forgotten login pages, exposed config files, and paths that no longer exist on the live site but reveal the attack surface history.

<p align="center"><img src="docs/mod-wayback.jpg" alt="wayback module" width="90%"></p>

</details>

<details>
<summary><b>🧠 Content Intelligence — JS/HTML extraction</b> &nbsp;·&nbsp; <code>content_intel</code></summary>

Scrapes the homepage HTML, inline scripts, and every first-party JS file, then extracts the **valuable** signal — not just secrets. Endpoints, internal/external URLs, API routes, **database connection URIs**, cloud storage (S3 / GCS / Azure / Firebase), emails, internal hosts, JWTs, private keys, source maps, and risky code comments. Static assets (`.css`, `.js`, images, fonts) and documentation domains (MDN, W3C) are filtered out; external URLs are collapsed to unique third-party hosts.

<p align="center"><img src="docs/mod-content_intel.jpg" alt="content_intel module" width="90%"></p>

</details>

<details>
<summary><b>🔎 HTTP Inspector — request/response headers</b> &nbsp;·&nbsp; <code>http_inspect</code></summary>

Your browser's DevTools *Network* tab, headless. Shows exactly what Kumo sent and exactly what came back — the full request headers, every response header verbatim, the complete redirect chain, cookie security flags, allowed HTTP methods, CORS behaviour, and any non-standard or leaky headers worth a second look.

<p align="center"><img src="docs/mod-http_inspect.jpg" alt="http_inspect module" width="90%"></p>

</details>

<details>
<summary><b>🔌 API Endpoint Fuzzer</b> &nbsp;·&nbsp; <code>api_fuzzer</code></summary>

Smart API discovery. Probes a random baseline first to detect catch-all servers, confirms a base API path actually exists before fuzzing, then discovers live endpoints and checks for **GraphQL introspection**. Every hit shows its HTTP status and response **byte size**.

<p align="center"><img src="docs/mod-api_fuzzer.jpg" alt="api_fuzzer module" width="90%"></p>

</details>

<details>
<summary><b>🔑 JS Secret Scanner</b> &nbsp;·&nbsp; <code>js_secrets</code></summary>

Pulls and scans first-party JavaScript for hardcoded secrets — API keys, tokens, cloud credentials, and private keys — with clear-text output and the exact source line for each hit.

<p align="center"><img src="docs/mod-js_secrets.jpg" alt="js_secrets module" width="90%"></p>

</details>

<details>
<summary><b>🔓 Sensitive Endpoint Discovery — 80+ known paths</b> &nbsp;·&nbsp; <code>endpoints</code></summary>

Probes 80+ paths that are commonly left exposed: admin panels, backup files, config files, debug interfaces, API docs, source control, and infrastructure files. Every hit is severity-graded. A `403 Forbidden` response still confirms the path exists and is automatically downgraded one severity level.

<p align="center"><img src="docs/mod-endpoints.jpg" alt="endpoints module" width="90%"></p>

</details>

---

### Security & Threat Intelligence

<details>
<summary><b>🛡️ HTTP Headers — Security grade</b> &nbsp;·&nbsp; <code>headers</code></summary>

Checks every security-relevant response header and grades the configuration. Flags missing headers that leave the site open to XSS, clickjacking, MIME sniffing, and information disclosure.

<p align="center"><img src="docs/mod-headers.jpg" alt="headers module" width="90%"></p>

</details>

<details>
<summary><b>🧱 WAF Detection</b> &nbsp;·&nbsp; <code>wafw00f</code></summary>

Fingerprints the WAF or CDN sitting in front of the target using 40+ signatures — headers, cookies, server banners, and active probe responses. If nothing is detected, it says so clearly.

<p align="center"><img src="docs/mod-wafw00f.jpg" alt="wafw00f module" width="90%"></p>

</details>

<details>
<summary><b>🔓 Vulnerability Scanner — 657 built-in checks</b> &nbsp;·&nbsp; <code>nuclei</code></summary>

<p align="center"><img src="docs/mod-nuclei.jpg" alt="nuclei module" width="90%"></p>

Checks include: **Log4Shell · Spring4Shell · Drupalgeddon2 · Confluence OGNL · Oracle WebLogic · 15 WordPress plugin CVEs · CORS misconfiguration · Host header injection · Clickjacking** and many more.

**Recent CVE detection (2024–2026)** — a dedicated set of *detection-only* templates fingerprints exposure/version for the newest, actively-exploited CVEs (no exploitation, just correlation):

```
  RECENT CVE  cPanel / WHM Login Panel Exposed     CVE-2026-41940
  RECENT CVE  Next.js Middleware Auth Bypass       CVE-2025-29927
  RECENT CVE  SharePoint "ToolShell" RCE           CVE-2025-53770
  RECENT CVE  SAP NetWeaver Visual Composer        CVE-2025-31324
  RECENT CVE  Ivanti EPMM / Connect Secure         CVE-2025-4427
  RECENT CVE  CrushFTP Auth Bypass                 CVE-2025-31161
  ... 15 more (Fortinet · Palo Alto · Oracle EBS · Craft CMS · Vite · Langflow · Wazuh)
```

Rules that share a request share one response, so the 657 rules cost about 600
requests. For critical and high exposures answered with a 403, the
scanner tries a small budget of URL-only bypasses (path tricks, trailing
characters, rewrite headers) and only reports one that returns the real content.

</details>

<details>
<summary><b>🐚 2Shell Family (2025-2026) — 20 entries</b> &nbsp;·&nbsp; <code>2shell</code></summary>

One module for the "2Shell" wave that React2Shell started in December 2025.
NemesIIS and iis2bleed are not 2Shell names, so they run in the vulnerability
scanner. Each entry is tested the strongest way the outside allows, and
the card says which way:

| How | Entries |
|---|---|
| **Probe** (one benign request, nothing executed) | React2Shell |
| **Version** (read from the server's own header, meta tag or public API) | PHP2Shell, NGINX2Shell (+ OpenResty, HTTP/2 aware), vBulletin2Shell, WP2Shell, XSS2Shell, Upload2Shell, Comment2Shell, Click2Shell, Plex2Shell, Able2Shell, 4EverAble2Shell (+ Legacy API check), 4HTTP2Shell (+ guest access check), Ruby2Shell (WEBrick, Mastodon), ToolShell |
| **Fingerprint** (product seen, version hidden: reported as *verify*) | Node2Shell / HTTP2Shell, Java2Shell, KindaRails2Shell |
| **Not remote** (listed so the coverage is honest) | PLC2Shell, USB2Shell |

The card shows a coverage table for all 20 entries: vulnerable, verify, patched,
not seen, or local only. Version findings say when a distribution backport can
keep the old number. These checks moved out of the vulnerability scanner so the
same flaw is never counted twice; the subdomain sweep still runs them.

</details>

<details>
<summary><b>🏴 Subdomain Takeover</b> &nbsp;·&nbsp; <code>takeover</code></summary>

Checks every discovered name for dangling CNAMEs and unclaimed services against
the [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
fingerprints (refresh with `--update-takeover`), plus NS delegations to domains
that are no longer registered. A service is only reported when its own
"unclaimed" page answers, not on a CNAME match alone.

</details>

<details>
<summary><b>🕸️ Live Subdomain Sweep</b> &nbsp;·&nbsp; <code>surface</code></summary>

Runs the critical and high rules, the 2Shell checks and the CMS scan on the most
interesting live subdomains (admin, dev, staging, api, vpn first). `--surface-max`
or `KUMO_SURFACE_MAX` sets how many, 12 by default.

**Off by default.** It is the longest and loudest module, because it scans other
hosts than the one you typed. Turn it on with `--sweep`, `-m surface`, `s` on the
interactive home screen, or its **subdomain sweep** pill in the dashboard.

</details>

<details>
<summary><b>🎯 Origin IP Finder</b> &nbsp;·&nbsp; <code>origin</code></summary>

Behind Cloudflare, Fastly, Akamai and friends, collects candidate origin
addresses from DNS history, mail and service subdomains and certificates, then
asks each one for the site directly. An address is only *confirmed* when it
serves the same site without the CDN's own headers.

</details>

<details>
<summary><b>🔭 Shodan — InternetDB + CVE enrichment</b> &nbsp;·&nbsp; <code>shodan</code></summary>

Queries Shodan InternetDB (free, no key) for open ports, CPEs, hostnames, and CVEs. Every CVE is enriched with CVSS score, severity, KEV flag, and description via Shodan's free CVEDB API.

<p align="center"><img src="docs/mod-shodan.jpg" alt="shodan module" width="90%"></p>

</details>

<details>
<summary><b>🔬 Censys — Hosts + certificates</b> &nbsp;·&nbsp; <code>censys</code></summary>

Pulls host data and certificate intelligence from Censys. Enriched with optional API key for full results.

<p align="center"><img src="docs/mod-censys.jpg" alt="censys module" width="90%"></p>

</details>

<details>
<summary><b>💀 Breach & Credential Intelligence — 5 sources</b> &nbsp;·&nbsp; <code>breachintel</code></summary>

Aggregates from **5 free sources** and runs an automatic per-email stealer check against Hudson Rock's database — showing which employee machines were infected, what malware ran, what passwords were stolen, and which services were compromised.

<p align="center"><img src="docs/mod-breachintel.jpg" alt="breachintel module" width="90%"></p>

</details>

<details>
<summary><b>📧 Email Harvester</b> &nbsp;·&nbsp; <code>email_harvest</code></summary>

Discovers `@domain` employee email addresses across multiple open sources, then merges in every confirmed email found during the breach intelligence scan.

<p align="center"><img src="docs/mod-email_harvest.jpg" alt="email_harvest module" width="90%"></p>

Sources: **Hunter.io** · **crt.sh** certificate logs · web page scraping (contact / about / team) · **DNS SOA** record · **WHOIS** contact · **Wayback Machine** archive · common business prefixes.

</details>

<details>
<summary><b>☁️ Cloud Storage Buckets</b> &nbsp;·&nbsp; <code>cloud_buckets</code></summary>

Enumerates likely **AWS S3 / GCP / Azure** bucket names derived from the domain and checks for public exposure. Only a confirmed **HTTP 200 (publicly readable)** is reported — unreliable 403 responses are never flagged as findings.

<p align="center"><img src="docs/mod-cloud_buckets.jpg" alt="cloud_buckets module" width="90%"></p>

</details>

<details>
<summary><b>🔍 Google Dorks — 61 queries</b> &nbsp;·&nbsp; <code>dorks</code></summary>

Generates 61 targeted Google dork queries pre-built for the domain — one click opens them in Google. Covers exposed files, login pages, sensitive directories, subdomains, cached pages, code repositories, and more.

<p align="center"><img src="docs/mod-dorks.jpg" alt="dorks panel" width="46%"></p>

</details>

<details>
<summary><b>🔗 OSINT Platform Links — 26 sources</b> &nbsp;·&nbsp; <code>osint</code></summary>

Pre-generates 26 investigation links for the target across the most useful OSINT platforms — one click and you're there.

<p align="center"><img src="docs/mod-osint.jpg" alt="osint panel" width="46%"></p>

</details>

<details>
<summary><b>🧱 CMS Deep Scan — WordPress / Joomla / Drupal / PrestaShop / Magento</b> &nbsp;·&nbsp; <code>cms</code></summary>

Identifies the CMS first, then runs only that platform's checks, so a Drupal site is never probed for WordPress paths.

Detection uses 18 weighted signals — asset paths, generator meta, headers — never a product name in the page text. A blog that writes *about* WordPress is not reported as running it.

Once identified, it reads the version (tagged as inference, since a backported patch doesn't change the advertised number) and probes that CMS's own sensitive paths: **34 in total** — config backups, reachable installers, debug logs, exposed database files. On WordPress it also enumerates users via the REST API, plus plugins and themes with versions from their readmes.

On WordPress the version is also checked against the 2026 core releases (WP2Shell, XSS2Shell, Upload2Shell, Comment2Shell, Click2Shell), and with a free `WORDFENCE_API_KEY` every plugin and theme version is matched against the Wordfence Intelligence feed.

Fingerprinting covers **20 platforms** including Magento, Shopify, Ghost, Typo3 and PrestaShop. Deep checks exist for five of them, so anything else is reported as identified with no deep checks available, rather than returning an empty card that would read as a clean result.

</details>

<details>
<summary><b>🎛️ Hosting Control Panels — 17 panels</b> &nbsp;·&nbsp; <code>panels</code></summary>

Finds cPanel, WHM, Plesk, DirectAdmin, Webmin, Virtualmin, CyberPanel, aaPanel, Hestia, VestaCP, CentOS Web Panel, ISPConfig, Froxlor, Cockpit, Ajenti and more, across **20 ports**.

Each panel is identified by its login interface — page markup, session cookies, form actions — never by its name, so a web hosting company's own marketing site reports none of the panels it sells.

Cloudflare proxies ports 2082-2096 and 8443, so an open port there is the edge and not your server. Those are excluded behind a CDN and the output says why; non-proxied panel ports are still checked. A panel port that answers without a panel interface is reported as an unexplained open port instead.

</details>

---

---
## ⚙️ Optional API keys

Everything above works with no key at all. These only unlock richer data:

| Variable | Unlocks |
|---|---|
| `SHODAN_API_KEY` | full Shodan host data — banners, services, history |
| `CENSYS_PAT` + `CENSYS_ORG_ID` | Censys Platform API (v3) host and certificate data |
| `CENSYS_API_ID` + `CENSYS_API_SECRET` | legacy Censys Search API, used only if no PAT is set |
| `WORDFENCE_API_KEY` | WordPress plugin and theme vulnerabilities (Wordfence Intelligence v3, free key) |
| `HIBP_API_KEY` | per-email HaveIBeenPwned lookup |
| `CHIASMODON_API_KEY` | Chiasmodon pro tier — more results |
| `RANSOMWARE_LIVE_API_KEY` | Ransomware.live pro feed |

```bash
export SHODAN_API_KEY="your_key_here"
# read at run time — never written to disk
```

Tuning, all optional:

| Variable | Effect |
|---|---|
| `KUMO_WORKERS` | modules run in parallel (12) |
| `KUMO_SURFACE_MAX` | subdomains in the live sweep (12) |
| `KUMO_PROBE_MAX` | subdomains probed over HTTP (80) |
| `KUMO_BYPASS_MAX` | 403 bypass attempts per scan (15) |
| `KUMO_DEEP_ZONES` / `KUMO_DEEP_LEVELS` | subdomain zones opened (8) / how deep (2) |
| `KUMO_CT_SOURCES` | extra CT indexes: `certspotter,shodan-ctl,crt.name` (default all, `none` turns them off) |
| `CERTSPOTTER_API_KEY` / `KUMO_CERTSPOTTER_PAGES` | optional Cert Spotter key (higher limit) / pages read per query (3) |
| `KUMO_PANEL_WAIT` | seconds the panel scan waits for the port scan to share its result (300) |
| `KUMO_WAYBACK_LIMIT` / `KUMO_WAYBACK_RECHECK` | archived URLs read (5000) / re-checked live (40) |
| `KUMO_NO_ENRICH` | turn off the CISA KEV and EPSS lookups |

---

## 📟 CLI reference

```
python3 kumo.py                               home screen — pick modules by number
python3 kumo.py example.com                   full scan (32 modules, sweep off)
python3 kumo.py example.com --sweep           full scan + live subdomain sweep
python3 kumo.py example.com --fast            skip the slow modules
python3 kumo.py example.com -m dns ssl ports  specific modules only
python3 kumo.py example.com -o report.json    export to JSON
python3 kumo.py --web                         web dashboard (port 8888)
python3 kumo.py --web -p 9000                 custom port
python3 kumo.py --list-modules                every module, grouped
python3 kumo.py --theme carbon example.com    void · glass · web · carbon
python3 kumo.py example.com --no-spider       disable the crawl animation
python3 kumo.py example.com --no-color        pipe-friendly output
python3 kumo.py example.com -A firefox         preset User-Agent
python3 kumo.py example.com -A "MyAgent/1.0"   custom User-Agent
python3 kumo.py example.com -A random          rotate browser User-Agents
python3 kumo.py example.com -H "Cookie: sid=1" -H "X-Bug-Bounty: me"
python3 kumo.py example.com --headers-file h.txt
python3 kumo.py --list-agents                  User-Agent presets
python3 kumo.py -l scope.txt --exclude oos.txt  many targets, out-of-scope hosts skipped
python3 kumo.py example.com --diff             what changed since the last scan
python3 kumo.py example.com --proxy http://127.0.0.1:8080 --rate 10
python3 kumo.py example.com -o findings.csv    .json · .jsonl · .csv · .md
python3 kumo.py example.com -m 2shell          the 2Shell family only
python3 kumo.py --update-takeover              refresh takeover fingerprints
```

Every scan is saved under `~/.kumo/scans/<domain>/` (skip with `--no-history`),
which is what `--diff` compares against.

| Flag | Default |
|---|---|
| `--theme` | `void`, or `$KUMO_THEME` |
| `-p` / `--port` | `8888` |
| `--host` | `127.0.0.1` |
| `--workers` | `12` |
| `--sweep` | off (the live subdomain sweep only runs when asked for) |
| `--proxy` / `--rate` / `--timeout` | none (applied to the target and its subdomains only) |
| `-A` / `--user-agent` | Chrome 125 on Windows |
| `-H` / `--header` | none, repeatable |

Custom headers and the User-Agent apply to every request sent to the target
and its subdomains, including the WhatWeb and wafw00f binaries and the
screenshot browser. Third-party APIs (crt.sh, Shodan, Censys, etc.) never
receive them. Headers a module sets for a specific probe (an `Origin` for
CORS, a `Host` for header injection) take precedence over custom ones.

In the dashboard, the **⚙ HTTP** button next to SCAN opens the same options.
They are remembered in the browser between sessions.

Fast mode skips: `wayback` · `brute` · `subdomains` · `screenshot` ·
`email_harvest` · `nuclei` · `cloud_buckets` · `takeover` · `surface`

---

## 🧪 How it is tested

Every detection in Kumo is checked against **negative controls** as well as
positive ones, because the hard part of a recon tool is not finding things, it
is not inventing them.

| Control | Must report |
|---|---|
| A blog that writes *about* WordPress, Joomla and Drupal | nothing |
| A hosting company whose homepage sells cPanel, WHM and Plesk | no panels |
| A hardened site whose soft-404 answers every probe with HTTP 200 | nothing |
| A correctly installed WordPress (real 6.7.10) | nothing above low |
| A storefront on a platform with no deep checks | the platform, not a blank card |

Each of the 657 rules is run against a vulnerable fixture **and** against
eleven of those decoys, and fails if it either misses its target or fires on
something harmless. Version rules are additionally checked against the
*patched* release, which is the case that actually matters. Dashboard cards are
executed in Node against real data, an error and an empty object, because
`node --check` parses syntax but cannot catch an undefined variable.

Kumo is also run against **real software** on local labs, at vulnerable and
patched versions: WordPress 6.9.3 (with the leftovers admins really leave: a
`wp-config.php.bak`, a debug log, a plugin readme) against a clean WordPress
7.2, a PHP box with a real `.env`, `.git`, SQL dump and `.htpasswd`, a Vite dev
server, a Flask app in debug mode, Next.js 15.2.2 against 15.5.7, and a static
blog that only *talks* about those products. The first run found four false
positives and one blind spot that fixtures had missed (a site answering unknown
paths with a tiny page hid every small leaked file). All are fixed and the labs
are now part of the suite.

Most of these controls exist because a real false positive got through once.
The suite and its lab fixtures are maintained privately rather than shipped
here.

---

## 🙏 Credits

Kumo collects and correlates — the data belongs to the sources below, and they
deserve the star far more than this repo does:

| Source | Used for |
|---|---|
| [crt.sh](https://crt.sh) | certificate transparency logs, subdomain discovery |
| [Cert Spotter](https://sslmate.com/ct_search_api/) | certificate transparency, subdomain discovery (free hourly budget, key optional) |
| [Shodan CT log](https://ctl.shodan.io) | Shodan's certificate transparency mirror, hostnames per domain |
| [crt.name](https://crt.name) | free subdomain index from CT logs (100 searches per IP per day) |
| [Shodan InternetDB](https://internetdb.shodan.io) | open ports, CVEs, host tags — free, keyless |
| [Hudson Rock](https://hudsonrock.com) | infostealer infection intelligence |
| [ProjectDiscovery](https://github.com/projectdiscovery/nuclei-templates) | the templates behind most vulnerability rules |
| [Wayback Machine](https://web.archive.org) | archived URLs and historical surface |
| [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | subdomain takeover fingerprints (CC BY 4.0, shipped in `data/`) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/) | exploited-in-the-wild flags and exploit probability on every CVE |
| [Searchlight Cyber](https://slcyber.io) | the safe React2Shell check |
| [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) | WordPress plugin and theme vulnerabilities |
| [React Bits](https://reactbits.dev) | the idea behind the card spotlight hover, rewritten in plain CSS/JS |

Respect each source's own terms of use and rate limits.

---

## 🌐 Ecosystem

| | Tool | Domain |
|---|---|---|
| ☁️ | **Kumo** 蜘蛛 | domain OSINT & reconnaissance |
| 🕸 | [**Kumo Recon** — browser extension](https://github.com/karim852/kumo-recon-browser-extension) | recon any site you are on, one click, no install |
| 🌑 | [**Kage** 影](https://github.com/karim852/Kage-DFIR-toolkit) | is your machine actually clean? Windows host triage |
| 📷 | [**KAMSTRIKE**](https://github.com/karim852/KAMSTRIKE) | IP camera, CCTV, NVR and DVR scanning and testing |
| 🛡 | [**HardenAudit Windows**](https://github.com/karim852/HardenAudit-Windows) | Windows hardening audit with a report |
| 🐧 | [**HardenAudit Linux**](https://github.com/karim852/HardenAudit-Linux) | Linux hardening audit with a report |

---

> ⚠️ **For authorized security testing only.**
> Only scan domains you own or have explicit written permission to test.
> Free to use, modify and share for educational and personal purposes — please
> credit the work. Commercial use requires explicit permission from the author.

<p align="center"><sub>Built for those who move fast. 蜘蛛</sub></p>
