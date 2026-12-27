# Kumo — themed build

## v3.1.1: JS analysis findings in the dashboard

**Fixed**
- Keys, tokens and risky comments found by the JS analysis showed a popup without a title, and all of them counted as one finding in the totals. Each kind now has its title and its own count. The cards, the JSON and the command line were already right.

## v3.1: vulnerability checks that need proof, breach intel, Stop and Continue

Fewer false positives, a scan that survives the page, and a full scan for every subdomain.

**Highlights**
- **Vulnerability checks need proof.** On 17 test sites built to fool scanners: 28 findings above info, 1571 in v3.0. 652 checks, 141 exposure paths, Spring `/management` and `/actuator/prometheus` included.
- **JS analysis rewritten.** Lazy chunks, source maps, 120+ key formats, decoded JWTs, API routes.
- **Subdomain sweep.** A full scan per live subdomain, each in its own tab.
- **Scans survive the page.** Close it, open it again, the scan is still there.
- **Stop, Continue, Reset.** STOP keeps the results and turns into CONTINUE. RESET clears everything for the next target.
- **Bug bounty targets.** The newest scopes of HackerOne, Bugcrowd, Intigriti and YesWeHack, in the dashboard and with `--bounty`.
- **Breach intel in four steps.** Hudson Rock, ProjectDiscovery, ProxyNova COMB, then every company email checked on Hudson Rock, ProjectDiscovery and XposedOrNot, with a HIBP link.
- **Screenshots that work** with the browser you already have.
- **WhatWeb module** reads the JS and CSS files: Angular, React, Vue and library versions.

**Fixed**
- `--exclude` was ignored on redirects and crt.sh names. A mistyped file name after it is now an error.
- Custom headers leaked to other sites on redirects.
- Path checks found nothing when the domain redirects to `www`.
- Subdomain takeover had no fingerprints on a fresh clone.
- A second scan started right after the first could hang.
- Restarting the same domain after STOP woke up the stopped scan, and both ran together.
- STOP or reset pressed in the first instant could leave a scan running unseen.
- Shodan: every CVE is kept and shown (v3.0 kept 15 per IP).
- Windows: output to a file crashed, Ctrl+C did nothing until the end, and the classic console showed colour codes.

### Everything that changed

Every item was reproduced on the old code first, then checked again after the fix.

**Scope and privacy**
- `--exclude` was ignored for names that came from crt.sh and on redirects: the
  excluded host was listed and contacted. It is now enforced on every HTTP
  request, before anything is sent.
- Custom headers (`-H`) followed a redirect to other sites. They now go to the
  target and its subdomains only, in the screenshot browser too.
- `Cookie` and `Authorization` were lost when example.com redirected to
  www.example.com, so a logged-in scan ran as anonymous. They are kept now.
- 403-bypass requests and the local screenshot skipped `--proxy`. Fixed.
  The CLI now says which modules also open direct connections.
- Redirects count against `--rate`.

**Findings that were missed**
- Subdomain takeover had no fingerprints on a fresh clone: they were read from a
  `data/` file that is not in the repo. 48 services are built in now
  (can-i-take-over-xyz, CC BY 4.0). S3 names with a region are recognised too.
- WAF detection never noticed that its probe was blocked, and the headers and
  whatweb modules called a site "cannot connect" when it answered 403, 404 or
  500, or had a self-signed certificate.
- Scripts loaded with a relative path (`js/app.js` on `/fr/`) were fetched from
  the wrong place, so secrets in them were missed.
- Favicon fingerprints were made-up hashes that never matched. They are real now.

**Wrong results**
- Ransomware check said "no mentions" when the feed did not answer.
- "DNSSEC not enabled" on every subdomain of a signed domain.
- "GraphQL introspection enabled" with introspection off.
- DMARC `pct=0` was graded like full enforcement.
- Breaches of x.com were attributed to netflix.com (substring match).
- `--diff` called findings fixed and ports closed when the module simply had not
  run, called subdomains gone when their source was down, and could compare with
  the wrong saved scan.

**Module by module**
- **All path checks**: when example.com redirects to www.example.com, the
  endpoints, vulnerability, API and 2Shell checks got a 301 for everything and
  found nothing. They now test the host that really serves the site.
- **breachintel**: Chiasmodon is replaced by ProjectDiscovery's public leak
  statistics (no key): employee, customer and device counts from malware logs,
  timeline, login pages, masked samples. The dashboard hid every other source
  when Hudson Rock had no data. A www. target is looked up as the company
  domain. An outage is no longer shown as "no data". `HIBP_API_KEY` now checks
  the harvested addresses.
- **whois**: works on subdomains, readable status codes, .tn and .uk formats.
- **ports**: an unresolvable host is an error, not "no open ports". Web services
  on ports like 3000 or 9200 give a banner.
- **ssl**: the CLI shows the certificate problems.
- **dns**: long TXT records are joined.
- **shodan**: all CVEs are kept (was 15), critical ones are listed without a key,
  KEV and EPSS apply, and services are no longer lost with an API key.
- **censys**: paid API results are finally displayed. One crt.sh query less.
- **origin**: MX, SPF and origin names are looked up on the main domain.
- **wafw00f**: no more "Nginx WAF" on every nginx site, or a WAF because a page
  mentions one. Hosting and CDN edges are labelled as such. All payloads are
  tried, and dropped connections count. The real tool works on http-only sites
  and no longer breaks the CLI card.
- **whatweb**: the real tool's output is parsed properly and shown in the
  dashboard. Fewer false Tailwind, Bootstrap and Segment hits.
- **robots**: an HTML page is not a security.txt. `/sitemap.xml` is checked.
- **endpoints**: 401 logins (Tomcat Manager) and admin pages that redirect to a
  login are reported.
- **cms**: WordPress in a subfolder is scanned. An image hosted on another
  WordPress is not a detection.
- **api_fuzzer**: specs are found on sites that answer 200 to everything. A 401 is
  not a high finding.
- **http_inspect**: cookies set on redirects, CORS tested on the final page.
- **screenshot**: title on http-only and self-signed sites, UTF-8 titles, the
  ransomware feed's new domain field. URLhaus needs `URLHAUS_AUTH_KEY` now, and
  the closed Clearbit logo service is gone.
- **email_harvest**: finds addresses at the end of a sentence, HTML-encoded, or
  hidden by Cloudflare. A new scan harvests again instead of reusing the old list.
- **cloud_buckets**: a www. target tests acme-*, not www-*. Only a real listing
  counts, and guessed names say so.
- **js_secrets, content_intel**: real passwords like `P@ssw0rd1` and new GitHub
  tokens are found. Firebase error codes, form labels, `icon@2x.png` and
  `window.local` are not reported.
- **wayback**: says when archive.org did not answer.
- **CLI cards** for screenshot, favicon, buckets and emails (were cut JSON).

**CLI, reports, dashboard**
- Ctrl+C keeps the results so far, saves the report and exits at once.
- Exports now hold API fuzzer results, leaked values from content intel, and
  missing or weak SPF and DMARC.
- CSV cells can no longer run as formulas in Excel. Saved scans are readable by
  your user only.
- Dashboard: a module's time budget starts when it starts, not while it waits in
  line. Closing the tab does not lose the scan (see below).
- A header value or User-Agent that HTTP cannot carry is refused up front.
- When the KEV feed is down, it is asked once instead of once per module.


**False positives in the vulnerability checks**

Every check was read, tested on 17 trap sites and on 52 local targets (33
vulnerable, 19 clean), with the old and the new engine side by side.

| Findings, critical / high / medium / low / info | v3.0 | now |
|---|---|---|
| 19 clean targets | 14 / 39 / 78 / 20 / 18 | 0 / 7 / 41 / 13 / 18 |
| 33 vulnerable targets | 51 / 87 / 160 / 44 / 36 | 46 / 105 / 88 / 83 / 76 |
| 17 trap sites, above info | 1571 | 28 |

The 7 highs left on clean targets are real (a `.git` folder, a debug console, CORS
with credentials). Of the 28 on trap sites, 14 are "no X-Frame-Options", 12 come from
a server that answers every path with a folder listing, 2 are wrong.

- **287 rules were weaker than the nuclei template they came from**: "and" had
  become "or", header checks and exclusions were lost. 357 rules are rebuilt from
  the templates, and `gen_rules.py` now copies every matcher.
- **A 200 answer is not a finding.** Each of the 141 exposure paths and the
  endpoints module now need the content of the file or page.
- **Installed is not vulnerable.** WordPress plugins, Jenkins, Grafana,
  Confluence, Roundcube, Langflow, Tomcat, Ivanti and PHP on Windows are compared
  with the patched version. Unknown or patched means an info line. "Log4Shell"
  on every Java server is gone.
- **Web shells** are recognised by their own page, not by a word in an article.
- **Spring4Shell** was reported when `/shell.jsp` answered 200. It now compares how
  the server treats a real and a made-up class loader property. Nothing is written.
- **Distribution packages** (Ubuntu, Red Hat family): PHP and nginx numbers don't
  change when they are patched, so those findings are info there.
- **API severities** come from the answer. `/api/users` was "high" for its name.
  Now passwords or tokens in the answer are high, several e-mail addresses medium.
- A redirect to `https://$host` is no longer "Host header injection". CORS is high
  only with credentials. A blocked path is listed only if its neighbours aren't
  blocked too. One file gives one finding in the scanner, not three.
- Removed: 10 ported rules that one request can't prove, 29 exposure paths that
  are public on purpose, can't be proven or are covered elsewhere (`robots.txt`,
  `sitemap.xml`, `/debug`, `/wp-login.php`), and a few duplicates. 657 rules
  became 635, then 652 with the Spring `/management` paths.

**Screenshots that work**
- Without Playwright the card only held a thum.io link. Kumo now uses the browser
  you already have (Chrome, Edge, Chromium, Brave, Firefox), then three online
  services. On 52 labs: 49 pictures, 0 before. If all fail, the card says why.

**Scans that survive the page**
- The scan runs on the server. Close or reload the page and open it again: the same
  scan is there with its results, still running or finished. A lost connection is
  picked up where it stopped.
- Modules no longer go on in the background after STOP or RESET.
- A second scan started right after the first could hang forever: the scan stream
  asked the browser to reuse its connection. Present since v3.0.
- A finding shows as a popup, bottom right. Click it to open its card.

**Subdomain sweep: a full scan per subdomain**
- It was critical and high rules only. In the dashboard, with the sweep module on, a
  navbar above the cards has a tab per live subdomain with its own cards. It can be
  collapsed. In the CLI, `--sweep` prints a block per subdomain.

**CLI**
- New progress line: a spider that lives its life and a bar that goes to 100% and never
  back. It always fits the terminal, so it no longer wraps and floods the screen.
- `--bounty [platform]` and `b` on the home screen: newest bug bounty targets, pick
  one to scan with its out of scope hosts excluded. `--version`.
- A mistyped file name after `--exclude` is an error. It was read as a host name and
  the scan ran without its exclusions.

**Stop, Continue and Reset**
- STOP holds the whole scan, subdomains included, and turns into CONTINUE, which goes
  on from the same point. Results, report and JSON are there meanwhile.
- RESET drops the scan and gives an empty page, ready for another domain.

**Stopping and restarting, fixed**
- Restarting the same domain after STOP woke up the stopped scan, and both hit the
  target together. A stopped scan now stays stopped, whatever starts after it.
- After a restart, a module could use the port scan of the stopped scan, and an old
  rate limit could hold the new scan back.
- STOP or reset pressed before the server had answered left a scan running unseen.
- Enter with another domain while a scan runs did nothing. It now says what to press.
- A module over its time limit kept sending requests after the scan had ended.

**Breach intel in four steps**
- Hudson Rock, ProjectDiscovery, ProxyNova COMB, then every company email one by one.
  Same colours and badges as v3.0, without the parts that repeated each other.
- ProxyNova failing used to read "No COMB entries found". It is now asked twice, and the
  card says why it failed.
- Each email is looked up on ProjectDiscovery: leaks, last date, sites, masked passwords.
- Each email is checked for known breaches on XposedOrNot (no key). It used to say
  "clean" for an address that was only missing from the infostealer data.
- `HIBP_API_KEY` checks every address (it was 10). Without a key, one click opens it.
- The same login page with and without its last slash is counted once.

**Shodan**
- The dashboard showed 12 CVEs per IP and hid the others without saying so. They are
  all there now, the known exploited ones first.

**Windows**
- Output sent to a file or a pipe (`> out.txt`) crashed before the scan started.
- Ctrl+C did nothing until every module had finished. It stops at once.
- The classic console showed colour codes as text. Kumo now turns them on, and goes
  without colours where that is not possible.
- `-l`, `--exclude` and `--headers-file` read the UTF-16 files PowerShell writes.

**Sensitive paths**
- `/management/prometheus`, `/actuator/prometheus` and 15 more Spring Boot and
  JHipster paths under `/management`, each with proof from its content.

**Technology, favicon, certificates**
- `whatweb` reads the page's scripts and stylesheets, the server's error page, title,
  cookies, meta tags and headers. On 29 labs: 98 technologies, 61 in v3.0. An
  `XSRF-TOKEN` cookie alone is no longer Laravel (Angular and Spring use it too).
- `whatweb`: 42 products recognised by their own page (Jenkins, Grafana, Jupyter,
  GLPI, Keycloak, MediaWiki...), plus Angular, SvelteKit, Drupal 7 and newer. A link
  to another site's `.php` is no longer proof of PHP.
- `favicon`: 714 known icons (nuclei-templates, MIT). Works on http-only sites.
- `ssl`: every problem of a certificate is listed, not only the first one. Weak RSA
  keys and SHA-1 signatures are new.

**Bug Bounty panel in the dashboard**
- The 10 newest targets on HackerOne, Bugcrowd, Intigriti and YesWeHack, all
  together or per platform, one host per program first. One click starts a scan,
  and the program's out of scope hosts below the target are not contacted.
- What is new comes from comparing bounty-targets-data with its older versions, and
  the time from bbscope.com. A program that was hidden and came back is not new.

**JavaScript analysis (`js_secrets`, `content_intel`) rewritten**
- One collector for both modules, the API module and the bucket check. New: lazy
  webpack chunks (their names are built at run time), relative imports, service
  workers, source maps that the bundle no longer mentions, and whole files (only
  the first 800 KB were read).
- Keys written as JSON (`{"apiKey":"..."}`) were never found. They are now.
- 123 key types instead of 60. On the key formats that gitleaks lists: 175 of 221
  recognised, 68 before.
- JWTs are decoded. Two different JWTs with the same header counted as one.
- `content_intel` finds 50 of Juice Shop's 70 API routes, 0 before, and no longer
  reports version numbers as IP addresses, library authors as e-mail addresses or
  code like `e.internal` as a host.
- Keys that are public by design (Google Maps, Sentry, Supabase anon) are listed
  but not counted as secrets.

**Found now, missed before**
- Identical copies (`.env`, `.env.backup`) were all dropped as "the same page".
  The same went for SQL dumps, SQLite files and folder listings.
- Routes in a published API spec are read (GET only, names that sound like a
  change are skipped).
- Listings of `/ftp/`, `/backup/`, `/logs/`, `/support/logs/`, `/uploads/`, `/files/`.
- Real WSO shells, whose page doesn't contain the words the old rule looked for.
- A server that ignores HTTPS cost a full timeout per request. It is noticed once
  now: 287 seconds became 20 on such a host.
- Control panels work on a target with a port.


## v3.0, part 2: one rule engine, a shared cache, deeper subdomains, real labs

**One rule engine (#25).** The exposure list (145 paths), the CVE templates and
the recent-CVE fingerprints are rules now, next to the playbook: 657 rules, one
runner, one set of false-positive guards. Only the Next.js middleware bypass and
Spring4Shell stay as code. The migration was checked by scanning the same labs
with the old and the new engine: nothing the old layers found is lost, and 12
real findings the old code dropped now appear (Struts OGNL, Confluence OGNL,
TRACE, Host header injection and others were silently removed whenever any
playbook rule fired on the same path; plugin readmes were never confirmed).

**Shared HTTP cache (#24).** During a scan, GET answers from the target are
shared by every module, and identical requests in flight wait for the first
one. About 100 fewer requests per scan on a small site, and the homepage is
fetched a handful of times instead of once per module.

**Panels reuse the port scan (#19).** The control panel module takes the open
ports from the port scan of the same run and only connects to the panel ports
it did not cover.

**Subdomains of subdomains.** The busiest zones (dev., staging., zones with deep
names or a wildcard certificate) are opened with zone-only certificate logs and
a short wordlist, two levels deep. `--deep-zones N`, 8 by default.

**More certificate logs than crt.sh.** Cert Spotter, Shodan's CT mirror and
crt.name are asked in parallel next to crt.sh, once per scan. Their wildcard
certificates feed the zone picker, a zone is asked again only on an index whose
apex answer was cut short, and the subdomain card shows how many names each
source was the only one to know. `KUMO_CT_SOURCES` picks them,
`CERTSPOTTER_API_KEY` raises the Cert Spotter limit.

**Subdomain sweep off by default.** The live subdomain sweep (`surface`) scans
other hosts than the one you typed, so a plain scan no longer runs it. Turn it on
with `--sweep`, `-m surface`, `s` on the interactive home screen, or its pill in
the dashboard. `--list-modules` marks it as off by default.

**More tools.** KAMSTRIKE, HardenAudit Windows and HardenAudit Linux now sit next
to Kage and the Kumo Recon extension, in the dashboard side panel, on the CLI
home screen and in the README.

**NemesIIS moved to the vulnerability scanner.** The `2shell` module is now just
the 2Shell family (20 entries). NemesIIS (CVE-2026-142748, reads the exact ASP.NET
build from the default error page) and iis2bleed (CVE-2026-145705) are code
checks in the vulnerability scanner, next to the Next.js middleware bypass and
Spring4Shell.

**Bug hunt: inputs, concurrency, dashboard.**
- Targets with a hyphen or a digit in a middle label (`www.my-shop.com`,
  `api.b2b.example.com`, `www.xn--...`) were refused as invalid. Fixed. URLs with
  `?query`, `#frag`, `user@`, a trailing dot or unicode names are now cleaned
  instead of refused.
- The scan API answered 500 to a non-object body, a non-string proxy or scan id,
  and accepted a `nan`, `inf` or negative rate, an empty module list and unknown
  modules. All are now a clear 400. Proxies with a login (`http://user:pass@host`)
  and IPv6 proxies are accepted in the API and the dashboard. The CLI refuses a
  bad `--rate` or `--timeout`.
- Proxy, rate and timeout were shared by every scan running at once: two
  dashboard tabs shared one proxy, and one tab's proxy stayed on for the other.
  Each target now keeps its own options and its own pacing.
- A second scan of the same domain wiped the first one's ports hand-off, so the
  first scan's panel module waited 5 minutes for nothing. It also wiped the first
  scan's shared results. Both fixed.
- Extra CT sources: a rate-limit message from crt.name became fake names
  (`rate.example.com`). A string `dns_names` from Cert Spotter became one name per
  letter. An answer without a page id was taken as complete. An uppercase target
  produced garbage names. All fixed. A bad number in any `KUMO_*` setting no
  longer crashes the module; it falls back to the default.
- Dashboard: an invalid domain or zero modules showed a green "Scan complete,
  0/33" box offering a report. It now shows an error and stays idle, and a scan
  the server refuses goes back to idle. The subdomain card now lists every source
  with its count and how many names only it found. The side panel no longer says
  "Generating dorks…" forever when dorks were not picked. Text in cards no
  longer breaks mid-word. On phones the page no longer scrolls sideways: SCAN,
  FAST, HTTP, the theme picker and the export buttons all fit on screen.

**Real labs.** WordPress 6.9.3 and 7.2, a misconfigured PHP box, Vite, Flask in
debug mode, Next.js 15.2.2 and 15.5.7 and a decoy blog, all real software run
locally. Fixed from that run: a site answering unknown paths with a tiny page
hid every small leaked file (`.env`, `.git/config`, `backup.sql`); false AEM,
ClickHouse and "WordPress 2" findings; the target's own address counted as an
"internal URL"; and a new Werkzeug debugger console check.


## v3.0: the 2Shell module, dashboard polish, and the roadmap

### 2Shell family (module 33, `2shell`)

One module for the "2Shell" wave that React2Shell started in December 2025:
20 entries, from ToolShell and React2Shell (2025) to the 2026 names. NemesIIS
(CVE-2026-142748) and iis2bleed run in the vulnerability scanner instead. Each entry is tested the
strongest way the outside allows and the card says which:

- **probe**: React2Shell, one benign RSC request. Checked against a real
  Next.js 15.2.2 (vulnerable) and 15.5.7 (patched).
- **version**: PHP2Shell, NGINX2Shell (+ OpenResty, HTTP/2 aware), vBulletin2Shell, the
  five WordPress core entries, Plex2Shell (`/identity` on 32400), Able2Shell and
  4EverAble2Shell (N-central build + Legacy API WSDL), 4HTTP2Shell (Cacti
  version + guest access), Ruby2Shell (WEBrick, Mastodon API), ToolShell
  (SharePoint build header).
- **fingerprint**, reported as *verify*, never as vulnerable: Node2Shell,
  Java2Shell, KindaRails2Shell.
- **not remote**: PLC2Shell, USB2Shell, listed so the coverage table is honest.

The 2Shell rules left the vulnerability scanner (now 418 checks) so nothing is
counted twice. The subdomain sweep still runs them. The CMS module uses the
same WordPress logic, and the dashboard merges the shared findings into one row.

### Dashboard

Same layout as before: header, module pills, streaming cards, right panel.
Small upgrades only. Buttons lift on hover and press on click, SCAN gets a
light sweep, STOP pops in, the HTTP panel slides down, cards fade up one after
another and get a soft spotlight that follows the pointer, pills bounce when a
module finishes, summary chips pop in. All of it turns off with
prefers-reduced-motion. The HTTP panel gains proxy and rate fields. The summary
bar and the completion modal now count critical and high findings from every
module (the same finding reported twice is counted once), not just four.
Renderers were re-audited with poisoned data across all 33 modules; a handful
of unescaped values (header grade, badge statuses, severities) are now escaped.

### Roadmap items shipped

PR #4 (custom User-Agent and headers) merged in, with CRLF rejected. CISA KEV +
EPSS on every CVE. Takeover module with can-i-take-over-xyz fingerprints.
Origin IP finder. Live subdomain sweep. Censys Platform API v3. Wordfence
Intelligence v3. Magento deep checks. Control panels through the CDN with KEV
versions. DNSSEC, SPF lookup count, AXFR. TLS 1.0 / 1.1 probing. Weak-header
grading. Wayback categories with live re-check. Source maps and Firebase RTDB in
JS secrets. Bucket names taken from the site itself. 403 bypasses with a budget.
Parallel modules, proxy / rate / timeout scoped to the target, multi-target
lists, scope exclusions, history and `--diff`, CSV / JSONL / Markdown reports.
The web UI now listens on 127.0.0.1 by default.


## Fingerprints stop reading prose as evidence

The whatweb module already knew far more platforms than the new CMS module —
20 against 3, with versions. Before wiring them together, both fingerprint
tables got audited against a page that only *writes about* every product in
them. The result was bad: **9 of 99 signatures fired in `_whatweb_python`, and
9 of 19 in `scan_tech`.**

The cause was structural. Both matched a single `body + headers` blob, so a
product name printed in page text was indistinguishable from the real thing.
`Joomla` matched `Joomla!` — the product's own branding, which every article
about it uses. `october/` matched any URL containing a month name. `Express.js`
matched a blog *quoting* `X-Powered-By: Express` in a debugging tip.

Signatures now carry a scope: `("h", …)` matches headers and cookies only,
`("b", …)` the body, a plain string either. An edge provider or WAF proves
itself with the headers it adds, a runtime with its header or session cookie,
never with its name in the page. Both tables are now at **0 prose matches**.

Three of the nine were invisible to the first test and only surfaced after
`blog.cmstest` was rewritten to spell brands the way their own marketing does
and to quote headers the way a technical article does. The decoy had been
easier than the real web.

CMS and storefront signatures moved to module level so the whatweb module and
the CMS deep scan agree on what a platform is, sharing one homepage fetch.
`scan_cms` now records whether the fingerprint table independently corroborates
its own detection, and separates storefront add-ons from rival platforms.

**Identified is not the same as scanned.** Deep checks cover three platforms;
the table knows twenty. A Magento storefront used to return an empty CMS card,
which reads as "nothing here". It now names the platform and says there are no
deep checks for it yet.

Also fixed a flaw in the test harness itself: the renderer suite derived
renderer ids by stripping only `_plain`, so the `cms_none` and `panels_none`
fixtures were calling an id that does not exist, falling through to the default
branch, and passing having rendered nothing. It now asserts what each card
actually says.

## Module 29 — hosting control panels

A control panel is not a CMS. A CMS runs the website; a control panel runs the
server — mail accounts, databases, FTP users, DNS, backups. One reachable from
the internet is the broadest administrative surface a host has, which is why
it is worth reporting even as just a login page.

**17 panels**, by their own ports and paths: cPanel, WHM, cPanel Webmail,
Plesk, DirectAdmin, Webmin, Usermin, Virtualmin, CyberPanel, aaPanel, Hestia,
VestaCP, CentOS Web Panel, ISPConfig, Froxlor, Cockpit, Ajenti.

Two guards, because this module is unusually prone to false positives:

**A hosting company's own website sells these products.** Its pages say
"cPanel Login", "WHM Login", "Login to Webmin" and "Plesk Obsidian" in plain
prose. Detection matches a panel's *login interface* — its title, its session
cookie, its form markup — never the product name in text. The panel lab
includes a hosting provider's marketing site as a decoy, and it reports none.

**Cloudflare proxies 2082, 2083, 2086, 2087, 2095, 2096 and 8443** for every
domain it fronts. On a CDN-fronted target those ports are excluded entirely and
the output says why: an open 2083 there is the edge, not the customer's cPanel.
Non-proxied panel ports are still checked.

A port that answers without a recognisable panel is reported as an open port,
not a panel: something is listening, nothing proves what.

A new panel suite covers 21 cases. The module is in the false-positive
harness, which stays clean across all 9 trap hosts.


## Module 28 — CMS deep scan

Identifies **WordPress, Joomla or Drupal**, then runs only that CMS's checks:
its version, its own sensitive paths, and what it publishes about itself.

| | |
|---|---|
| version | generator meta, `/feed/`, `joomla.xml`, `CHANGELOG.txt` |
| WordPress | 14 paths, users via the REST API, plugins and themes with versions |
| Joomla | 10 paths including `configuration.php` backups and a live installer |
| Drupal | 10 paths including `settings.php` backups and `/core/install.php` |

Plugins and themes are read from the asset paths the homepage already serves,
with versions from each one's `readme.txt` — not from brute-forcing a wordlist.
The site names the plugins it actually loads.

**Detection ignores the product name in page text.** A blog comparing CMS
platforms mentions all three and runs none, so only structural signals count:
generator meta tags, `/wp-content/` and `/wp-includes/` paths, `com_`
components, `/sites/default/`, `X-Generator` and `X-Pingback`. Below a
confidence threshold the module reports no CMS and probes nothing — a Drupal
site is never probed for WordPress paths.

A new CMS lab serves all three CMSes plus two decoys: a blog that writes
about WordPress, Joomla and Drupal without running any, and an ordinary site.
The CMS suite covers 31 cases, and the CMS module is now part of the
false-positive harness, which stays clean across all 9 trap hosts.


## Fix: the ports card never stopped loading

On a real scan the ports pill showed **done** while the ports card sat on its
loading skeleton forever. Two defects behind it.

The CDN work introduced `if(d.cdn&&d.cdn_note)` in the ports renderer, where
the payload is `data`, not `d`. That threw a `ReferenceError` as soon as a host
had any open port, so on every real scan. **`node --check` passed it** — it is
valid JavaScript that only fails when it runs.

Worse, the failure was invisible. The pill is set before the card is filled, and
`fillCard` threw before reaching the call that clears the `running` class, so
the skeleton stayed up while the scan reported itself complete. `fillCard` now
catches, shows the error in the card, and always leaves the running state, so a
render bug can no longer present as a hang.

A new renderer suite executes every renderer in Node against real engine
output, an error dict and an empty object. Put the typo back and `node --check`
still passes while this test fails.


## Subdomains: Shodan InternetDB added as a fifth source (free, no key)

Kumo already called `internetdb.shodan.io/{ip}` in the Shodan module and parsed
its `hostnames` field, then dropped it. Those hostnames are often subdomains of
the target, and the subdomain module never saw them. It now does, so crt.sh,
HackerTarget, RapidDNS, AlienVault and InternetDB all feed one list. Still no
API key required.

**The reason this needed care:** InternetDB answers per IP, and its hostname
list belongs to the *address*, not to your target. On shared hosting or behind
a CDN, one address serves many customers, so that list routinely contains other
people's domains. Adding it unfiltered would have put strangers' hostnames in
your subdomain list and presented them as findings.

Every name is checked against the target domain before it is kept, and each
one now records which source produced it. The per-source counts show in both
UIs, so a questionable entry can be traced instead of guessed at.

the subdomain-source suite feeds in a realistic shared-IP response — the
target's own names mixed with `shop.othercompany.com`, `cdn.cloudflare.net`,
`acme-corp.com.evil.net`, `evil-acme-corp.com` and `notacme-corp.com` — and
asserts only the target's own subdomains survive.


## Per-email stealer check now checks every address

The breachintel card's "Per-Email Stealer Check" was checking far fewer
addresses than it appeared to, and on many domains none at all.

Four problems, all now fixed:

1. **The first per-email block was dead code.** It built its address list in a
   loop whose body was a bare `pass`, so the list was always empty and the
   block never ran.
2. **The harvester's addresses never reached it.** `harvested_emails` was
   hardcoded to `[]` with a comment saying another module would fill it;
   nothing ever did. So the check only saw Chiasmodon and ProxyNova results,
   never the company's published staff addresses — the ones most worth
   checking. If those two APIs returned nothing, **zero** lookups ran.
3. **A silent cap of 20**, applied alphabetically. On a domain with 60
   addresses, 40 went unchecked with nothing in the output saying so.
4. **A rate-limited lookup counted as clean.** Any non-200 response made the
   address disappear from the results, and a 429 is exactly what a free API
   returns when you check a lot of addresses.

`_collect_domain_emails` is now a shared, cached harvester that both
email_harvest and breachintel call, so the check sees every address found.
There is no cap unless you set `KUMO_MAX_EMAIL_CHECKS`, and the card shows
collected / checked / clean / not-determined / skipped with a per-source
breakdown. `compromised` is tri-state, so "could not check" is displayed and
counted separately from "clean" and never looks green.

**Employees only.** The check looks up addresses at the company's own domains
and nothing else. Client addresses — the target's customers, at gmail.com or
their own employer's domain — are never queried: they are other people, out of
scope, and looking them up would be a privacy problem. `client_logins` is
counted in the summary and never fed to the lookup.

That boundary is now parsed rather than suffix-matched, which fixed two edges:
scanning a subdomain used to collect **zero** addresses (nothing ends with
`@www.acme-corp.com`), and the harvester's regex could extract a fabricated
`someone@acme-corp.com` out of `someone@acme-corp.com.evil.com`. Lookalike
domains, subdomains and malformed addresses are all rejected.

New the stealer-coverage suite proves all 60 of 60 collected addresses get
checked, that no client address is ever looked up, that nothing is dropped
silently, and that a failed lookup is never reported as clean.


## Email security module rewritten

`scan_dns` read SPF, DMARC and DKIM with substring searches. On tag-value
records that inverts findings. The worst case: **`p=none` is a substring of
`sp=none`**, so a domain publishing `v=DMARC1; p=reject; sp=none` — the
strictest policy there is — was reported as *"none (not enforcing)"*.

**The one reported from the field:** DMARC was resolved with a single query to
`_dmarc.<target>`. RFC 7489 §6.6.3 requires falling back to the organisational
domain, which is how a policy at `example.com` governs `www.example.com`. Kumo
never made that second query, so **every subdomain scan reported DMARC as
missing** on domains that have it enabled. Fixed: the lookup now walks up to
the organisational domain, stopping before a public suffix, and reports where
the policy was found. An inherited policy correctly uses `sp=` when present, so
a subdomain of a `p=reject; sp=none` domain is reported as unprotected rather
than inheriting the parent's `reject`.

Seven false positives fixed:

| was | now |
|---|---|
| subdomain scans read DMARC as missing | falls back to the organisational domain (RFC 7489 §6.6.3) |
| `p=reject; sp=none` read as "not enforcing" | records parsed into tags; `sp=none` reported separately |
| any TXT at `_dmarc` read as a policy | must begin with `v=DMARC1` (RFC 7489) |
| two SPF or DMARC records read as working | flagged invalid — receivers reject both (RFC 7208/7489) |
| revoked DKIM key (`p=`) read as healthy | key material required; revocation reported (RFC 6376) |
| failed DNS lookup read as "record missing" | lookups report ok/nxdomain/error; a failure is *not determined* |
| long TXT records read with quotes embedded | chunks joined the way a resolver does (RFC 7208 §3.3) |

**DKIM selectors: 9 → 89.** A selector cannot be enumerated, so "DKIM not
found" only ever meant "none of the names we tried existed" — and nine names
missed most hosted providers, reporting a weakness that wasn't there. The list
now covers the published defaults of Google Workspace, Microsoft 365, Zoho,
SendGrid, Mailchimp, Postmark, Mailgun, SparkPost, Fastmail, Proton Mail,
HubSpot, Klaviyo, Amazon SES, Mimecast, Proofpoint, Barracuda and more.

Even then, a custom selector can't be found, so the result reads "no key at 89
known selectors" rather than "DKIM absent", and DKIM is excluded from the
grade's penalty side: present earns credit, absent costs nothing.

Also added: **MTA-STS, TLS-RPT and BIMI** detection, a `pct<100` warning (a
sampled DMARC policy is commonly mistaken for full enforcement), and an email
security **grade** the web UI already had a slot for.

New the email-security suite: every record shape, plus `scan_dns` end to end through a
stubbed resolver — including the case where absence must *not* be claimed.


## php2shell (CVE-2026-109618 / 109619) and a version matcher

Two unauthenticated RCE bugs in the **PHP runtime**, both CVSS 9.2, fixed
2026-10-21 in 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12. They sit in the runtime rather
than in application code, so every PHP serving web requests is affected and
sound application code does not protect a vulnerable install.

Kumo detects an unpatched runtime from the version the server advertises. It
does **not** attempt the chain: the public PoC templates POST a crafted
multipart body and write session files on the target, and two of them need an
operator-supplied LFI path and session save path. That is exploitation, not
reconnaissance.

**Coverage includes the old branches.** PHP's advisories list only 8.2-8.5,
because that is what it still supports, but NVD records no lower bound, PHP
backported to 7.4/8.0/8.1, and AlmaLinux patched 7.2/7.3/7.4. So every branch
with no fix of its own is treated as affected: 8.1, 8.0, all of 7.x, all of 5.x.
the version suite checks 31 versions from 5.0.0 to 8.5.20 over real HTTP,
through both the `X-Powered-By` and `Server` header forms.

Two rules, because they are two different facts with different remedies:

| rule | severity | says | remedy |
|---|---|---|---|
| `php2shell-unpatched-php` | high | runtime predates the fix | patch |
| `php-eol-runtime` | medium | branch gets no security releases | migrate |

A host on 8.2.34 gets the first only. A host on 7.4 gets both.

This needed a new **`version` matcher type**, since a word matcher cannot do
arithmetic on a version. It is strict by design: the version must be read from
the response (no version advertised means no finding, never a guess), a release
at or above its branch's fix never matches, and end-of-life branches are opt-in.
Reusable for any version-boundary CVE.

**Read the confidence field.** Findings now carry `confidence`. `confirmed`
means the response held the evidence; `version-inference` means only a version
number was compared. That matters here: Ubuntu and RHEL backport the patch
*without* changing the version, so a fixed Ubuntu 24.04 php8.3 still reports
8.3.6 and will be flagged. On those distributions check the package version
(`dpkg -l`, `rpm -q`), not the PHP version. Debian ships the new upstream
release, so there the number does change.

Negative controls: `phpfixed.fptest` runs the patched release and
`phphidden.fptest` hides its version. Both must stay silent — a version rule
that fires on a patched host trains operators to ignore it.

## One more dead-rule bug

**Every rule with `path: "/"` was suppressed on every real site.** The
site-brand check is derived *from* the homepage and then matched against the
homepage, so it always fired. That silently killed `jenkins-panel` and the
router default-login rule. The lab hid it because the brand of `127.0.0.1`
parses to `127`. The brand check is now skipped for the root path.


## Rule playbook: 365 → 418 checks

53 new rules, every one decoy-screened before it was allowed in and verified
firing against a lab fixture:

* **27 web shell / backdoor presence signatures** (C99, R57, WSO, b374k,
  FilesMan, IndoXploit, ALFA TEaM, p0wny, Mini Shell, Marijuana, Priv8,
  AntSword proxy, JSP and ASPX shells, plus shells disguised as `404.php`,
  `wp-config.php` and a plugin file). Detection only: each matches the shell's
  own interface text. Kumo reports that a shell is present; it never talks to
  one. A hit here is an incident, not a finding to schedule.
* **26 unauthenticated-exposure and installer rules** mined fresh from
  projectdiscovery/nuclei-templates through the repaired pipeline.

Mining now also covers `http/vulnerabilities/backdoor`. Templates that prove a
backdoor by POSTing a command to it are excluded by design — the miner keeps
GET-detection templates only.

Full inventory: [`docs/RULES.md`](docs/RULES.md).

## Three more precision fixes

* **Fourteen rules could never fire.** The anti-echo scrub was stripping the
  very words those rules matched on, `docker-api` and `graphql-introspection`
  among them. the rule suite never caught it because it evaluated rules
  *without* the scrub the scanner applies. It now runs them exactly as the
  scanner does and carries a dead-rule check.
* **Binary bodies were mis-decoded**, so the `.DS_Store` rule never matched its
  own `Bud1` magic bytes.
* **Cloudflare edge ports** were reported as the target's open ports. They are
  open on every proxied domain. Kumo now names the CDN, labels those ports, and
  keeps them out of alerts.


## Precision pass — false positives

Kumo now ships with a **false-positive lab** (the false-positive lab) alongside the
vulnerable lab, and a harness (the false-positive suite) that scans seven shapes of
ordinary web host where the correct answer is always "nothing found": an SPA
catch-all, a soft-404 site, a WAF that 403s everything, a CMS search page that
echoes the requested path, a JSON API gateway, a redirect-everything host, and
a correctly hardened site.

Five of those seven produced phantom findings. They now produce none.

| | before | after |
|---|---|---|
| Ported rules firing on benign responses | 13 | **0** |
| Trap hosts with phantom findings | 5 of 7 | **0 of 7** |
| Planted exposures still detected | 20 | **20** |
| Playbook hits on the vulnerable lab | 50 | **50** |

The root cause was in the porting pipeline: `mine_templates.py` merged every
`words:` block of a nuclei template into one flat list and `gen_rules.py` joined
it with `condition: or`, so a template written to require several indicators
fired on any one of them. A **critical** Langflow rule fired on any JSON
containing `"timestamp":`. A separate bug meant query-only probes such as
`/?query=SHOW%20DATABASES` were compared against a random-path 404 baseline
rather than the homepage they actually return, so a **high**-severity ClickHouse
finding appeared on hosts running no ClickHouse at all.

Both are fixed at the source, and an evidence floor in `_eval_rule` retro-fits
the 335 rules already shipped. the rule suite now covers the whole playbook —
**all 365 rules against 11 decoy responses** — not just the 30 hand-written
ones. The false-positive log is kept with the test suite, not published here.

Detection is unchanged: every planted exposure is still found.


Default theme is now **Void** everywhere (terminal and web).

## Run

```bash
pip install flask requests dnspython urllib3

python3 kumo.py                  # home screen — module menu, pick by number
python3 kumo.py --web            # web dashboard on :8888
python3 kumo.py example.com      # straight to a full scan
```

## Terminal

Running `kumo.py` with no target opens a home screen: the banner, the
**web interface** panel, then all 27 modules numbered and grouped into three
columns.

At the prompt:

| Input | Does |
|---|---|
| `1 4 12` | run those modules |
| `a` | all modules |
| `f` | fast scan (skips the slow ones) |
| `w` | launch the web interface |
| `q` | quit |

The menu is generated from `ALL_MODULES`. Any module you register that is not
placed in `CATEGORY_LAYOUT` still appears, under "Other Modules" — a new module
can never silently go missing from the list.

### Spider crawl

While modules run, a spider crawls a strand of silk, spinning it behind as
each module lands:

```
  ⠹  ═══════════/\(oo)\/···············  12/27  ·  10.8s  nuclei, subdomains +3
```

It animates on its own thread and clears its row before any module prints, so
scan output is never chewed up. It turns itself off when stdout is not a
terminal, and `--no-spider` disables it.

### Themes in the terminal

```bash
python3 kumo.py --theme web example.com
export KUMO_THEME=carbon
```

`void` (default), `glass`, `web`, `carbon` — the same four palettes as the web
UI, in 24-bit colour. `--no-color` strips everything for piping.

## Web

Four theme dots sit top-right in the header. Void is the default; the choice is
saved and survives reload. `Ctrl+Shift+T` cycles them.

## Adding a fifth theme

1. **Web** — copy a `[data-v="..."]` block in the `<style>` of `web.py`, change
   the palette, add a dot to `.theme-pick`, add the name to `THEMES` in the
   script at the bottom.
2. **Terminal** — add an entry to `THEMES` in `kumo.py`. Nothing else; every
   renderer reads its colours through the `C` class.


## Vuln scan — new unauthenticated access rules

The rule set went from **335 to 358** effective checks. 23 new
*unauthenticated / anonymous access* rules were ported from nuclei templates
added during 2025 and 2026.

WordPress `readme.txt` version probes were excluded deliberately: they are
version disclosure rather than access, and they fire on nearly every WordPress
site.

### Added

| Severity | Added | ID | Check | Probe path |
|---|---|---|---|---|
| `critical` | 2025-09-24 | `CVE-2024-40711` | Veeam Backup & Replication - Unauthenticated | `/api/v1/serverinfo` |
| `critical` | 2026-03-25 | `CVE-2026-21445` | Langflow - Broken Access Control | `/api/v1/monitor/messages` |
| `critical` | 2026-05-11 | `CVE-2026-42281` | MagicMirror <= 2.35.0 - Server-Side Request Forgery | `/cors?url=http://127.0.0.1:8080/version` |
| `critical` | 2026-05-18 | `CVE-2025-49001` | DataEase < 2.10.10 - JWT Authentication Bypass | `/de2api/user/info` |
| `critical` | 2026-08-08 | `CVE-2026-67208` | Juggle <= 1.6.0 - Unauthenticated Exposed H2 Database Console | `/h2-console/` |
| `critical` | 2026-08-10 | `CVE-2026-59774` | Gitea 1.22.1-1.27.0 - Unauthenticated Arbitrary File Read | `/api/v1/repos/search?limit=1` |
| `critical` | 2026-09-10 | `CVE-2026-18072` | Advanced Responsive Video Embedder 10.8.7/10.8.8 - Hardcoded B | `/?_wplogin=35fe7057ffed92ff7bc5a0b90f302a77fb5843ad6c972294d68da0b0553b3900` |
| `high` | 2025-07-08 | `CVE-2023-49230` | Peplink Balance Two before 8.4.0 - Unauthenticated Config Uplo | `/cgi-bin/MANGA/index.cgi` |
| `high` | 2025-11-19 | `CVE-2025-55523` | Agent-Zero 0.8.0 - 0.9.4 - Arbitrary File Download | `/download_work_dir_file?path=/etc/passwd` |
| `high` | 2026-02-09 | `CVE-2025-1232` | Site Reviews < 7.2.5 - Unauthenticated Stored XSS | `/wp-json/wp/v2/pages?per_page=100` |
| `high` | 2026-03-31 | `CVE-2026-4020` | Gravity SMTP WordPress Plugin - Sensitive Information Exposure | `/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings` |
| `high` | 2026-09-16 | `http-etcd-unauthenticated-raft` | etcd RAFT Unauthenticated API | `/members` |
| `medium` | 2025-02-11 | `CVE-2024-45591` | XWiki Platform - Unauthorized Document History Access | `/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome/history` |
| `medium` | 2025-03-11 | `CVE-2024-54764` | ipTIME A2004 - Unauthorized Access | `/login/hostinfo2.cgi` |
| `medium` | 2025-03-26 | `CVE-2024-30570` | Netgear R6850 - Information Disclosure | `/debuginfo.htm` |
| `medium` | 2025-04-05 | `CVE-2024-13126` | WordPress Download Manager < 3.3.07 - Unauthenticated Data Exp | `/wp-content/uploads/download-manager-files/` |
| `medium` | 2026-04-07 | `CVE-2026-29066` | TinaCMS - Path Traversal | `/etc/passwd` |
| `medium` | 2026-04-23 | `CVE-2025-58226` | WordPress 3D FlipBook Plugin <= 1.16.17 - Sensitive Informatio | `/wp-admin/admin-ajax.php?action=fb3d_send_posts` |
| `medium` | 2026-08-08 | `CVE-2026-27796` | Homarr < 1.54.0 - Information Disclosure | `/api/trpc/integration.all` |
| `medium` | 2026-08-09 | `CVE-2026-6826` | Concrete CMS <9.5.1 - Unauthenticated File Usage Disclosure | `/ccm/system/dialogs/file/usage/1` |
| `medium` | 2026-08-15 | `CVE-2026-8236` | Concrete CMS <9.5.1 - Unauthenticated File-Usage Internal Meta | `/index.php/ccm/system/dialogs/file/usage/1` |
| `medium` | 2026-08-15 | `CVE-2026-0717` | LottieFiles for Gutenberg <= 3.0.0 - Unauthenticated Settings  | `/wp-json/lottiefiles/v1/settings/` |
| `medium` | 2026-09-11 | `CVE-2026-13153` | Essential Blocks < 6.4.0 - Information Disclosure | `/wp-json/essential-blocks/v1/products?per_page=20` |

### Re-running the import

```bash
git clone --filter=blob:none https://github.com/projectdiscovery/nuclei-templates
python3 mine_unauth.py --nuclei ./nuclei-templates --since 2025-01-01
python3 validate_rules.py
```

`mine_unauth.py` is the same pipeline as `mine_templates.py` -> `gen_rules.py`,
narrowed to one family and one time window. It skips anything already covered
by an existing rule id or probe path, keeps only GET-only single-path templates
with real word evidence, and drops the WordPress readme probes. The first run
walks the template history to date each file and caches the result in
`.nuclei-added-dates.json` (gitignored).

Every rule still pairs a status matcher with an evidence matcher under
`matchers_condition: and`, and passes `validate_rules.py`'s decoy suite — one
candidate (`hashicorp-consul-unauth`) was rejected for firing on the
marketing-homepage decoy.
