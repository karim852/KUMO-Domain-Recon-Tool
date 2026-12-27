#!/usr/bin/env python3
"""
Kumo — Web Interface
Embedded web server with a hacker-aesthetic dashboard.
"""

import json
import math
import os
import threading
import uuid
import time
from datetime import datetime

try:
    from flask import Flask, render_template_string, request, jsonify, Response
except ImportError:
    print("[!] Flask required for web mode: pip install flask")
    exit(1)

import re
from engine import (clean_domain, ALL_MODULES, FAST_SKIP, DEFAULT_OFF, default_modules, run_scan, UA_PRESETS,
                    parse_headers, set_http_profile, clear_http_profile,
                    set_network_options, clear_network_options, enrich_result,
                    scan_ports, _intel_ports, _once_reset,
                    http_cache_begin, http_cache_end, shared_expect, shared_put, shared_reset,
                    build_report, write_report, flatten_findings, bounty_targets, scope_exclude, scope_release, _env_int,
                    shared_drop, ScanControl, set_scan, wait_result, HOST_MODULES, VERSION)

app = Flask(__name__)

# ═══════════════════════════════════════════════════════════════
# SCAN SESSION REGISTRY — enables the STOP button to cancel a scan
# ═══════════════════════════════════════════════════════════════
# Maps scan_id -> threading.Event(). When the event is set, the
# streaming generator stops waiting on stragglers and shuts down.
SCAN_STOP_EVENTS = {}
_SCAN_LOCK = threading.Lock()

# ── Per-module timeouts (seconds) — v2.0: generous, judged individually ──
# Every module runs against its OWN clock, so a slow scanner (nuclei) can take
# its time without other modules killing it, and fast modules are never held
# hostage waiting on a slow one.
# Per-module budgets, in seconds. Tripled from the original figures: modules
# were being cut off on slow targets and on links with high latency, and a
# module killed mid-flight reports nothing rather than reporting less.
#
# ABS_CAP is tripled with them on purpose. It is applied as
# min(MODULE_TIMEOUTS[k], ABS_CAP), so leaving it at the old ceiling would have
# silently thrown away most of this: nuclei at 1800 would still have died at
# 720, and so would everything above it.
MODULE_TIMEOUTS = {
    # fast / cheap
    'dns': 180, 'geo': 135, 'whois': 225, 'robots': 135, 'ssl': 180,
    'headers': 180, 'favicon': 270, 'dorks': 90, 'osint': 90,
    # medium (single API / moderate crawling)
    'shodan': 270, 'censys': 270, 'whatweb': 450, 'wafw00f': 450,
    'ports': 720, 'endpoints': 720, 'wayback': 630,
    'email_harvest': 630, 'screenshot': 450, 'http_inspect': 270,
    # heavy (many parallel requests / brute / enumeration)
    'js_secrets': 900, 'api_fuzzer': 900, 'content_intel': 900,
    'cloud_buckets': 900,
    'subdomains': 1080, 'brute': 1080, 'breachintel': 1080,
    # CMS deep scan probes one platform's own paths; panels is mostly waiting
    # on ports that may not answer at all
    'cms': 540, 'panels': 540,
    # takeover and the surface sweep share the subdomain inventory, so they
    # wait for it first; origin is a few dozen requests
    'takeover': 1500, 'surface': 1800, 'origin': 900,
    # 2Shell family: a handful of version reads and side-port probes
    '2shell': 600,
    # vulnerability scanner: rule playbook + path checks
    'nuclei': 1800,
}
DEFAULT_TIMEOUT = 540    # anything unlisted
ABS_CAP = 2160           # hard safety ceiling per module (36 min)


def _register_scan(scan_id):
    ev = threading.Event()
    with _SCAN_LOCK:
        SCAN_STOP_EVENTS[scan_id] = ev
    return ev


def _stop_scan(scan_id):
    with _SCAN_LOCK:
        ev = SCAN_STOP_EVENTS.get(scan_id)
    if ev:
        ev.set()
        return True
    return False


def _unregister_scan(scan_id):
    with _SCAN_LOCK:
        SCAN_STOP_EVENTS.pop(scan_id, None)

# ═══════════════════════════════════════════════════════════════
# HTML TEMPLATE — Full hacker terminal aesthetic
# ═══════════════════════════════════════════════════════════════

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Kumo — OSINT Recon · Kumo v__VERSION__</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;700&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
/* ════════════════════════════════════════════════════════════
   KUMO THEME SYSTEM — 4 variants, switchable at runtime.
   Palette lives in [data-v] blocks on <html>; everything
   structural stays on :root. The -dim tokens are derived with
   color-mix so they track whichever palette is active.
   ════════════════════════════════════════════════════════════ */
:root{
  color-scheme: dark;

  /* ── VOID (default) — deepest navy, cyan bloom, flat surfaces ── */
  --bg:#03050b;--bg2:#070c16;--bg3:#0c1322;--bg4:#121b2e;
  --border:#18213a;--border2:#25314f;--border3:#33436b;
  --text:#d4dce8;--text2:#7788a3;--text3:#465064;
  --green:#3ddc84;--green2:#2aab68;
  --red:#ff5f57;--yellow:#e3b341;--cyan:#5cb0ff;--purple:#bc8cff;
  --orange:#ffa657;--pink:#ff7b72;
  --glow-rgb:92,176,255;
  --card-r:12px;--glow-o:.42;--glow-blur:26px;

  /* surface treatment — flat */
  --card-bg:var(--bg2);--card-edge:var(--border);
  --head-bg:linear-gradient(180deg,var(--bg4),var(--bg3));
  --head-line:var(--border);--panel-bg:var(--bg2);
  --btn-r:var(--input-r);--prog-h:2px;

  /* structural — shared by every variant */
  --input-r:8px;
  --font-mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace;
  --font-sans:'Inter',system-ui,-apple-system,sans-serif;

  /* derived — follow the active palette automatically */
  --green-dim:color-mix(in srgb,var(--green) 10%,transparent);
  --red-dim:color-mix(in srgb,var(--red) 10%,transparent);
  --yellow-dim:color-mix(in srgb,var(--yellow) 10%,transparent);
  --cyan-dim:color-mix(in srgb,var(--cyan) 10%,transparent);
  --purple-dim:color-mix(in srgb,var(--purple) 10%,transparent);
}

/* ── VOID GLASS — lit top-left corner, light seam, under-glow ── */
[data-v="glass"]{
  --bg:#04080d;--bg2:#08101a;--bg3:#0d1724;--bg4:#132033;
  --border:#172536;--border2:#22364d;--border3:#2f4a68;
  --text:#dbe6f0;--text2:#8398ad;--text3:#4d5f72;
  --green:#3ddc84;--green2:#2aab68;
  --red:#ff5f57;--yellow:#e3b341;--cyan:#4fb3ff;--purple:#bc8cff;
  --glow-rgb:64,168,255;
  --card-r:16px;--glow-o:.45;--glow-blur:28px;
  --card-bg:
    radial-gradient(55% 3px at 50% 100%, rgba(var(--glow-rgb),.95), transparent) no-repeat bottom / 100% 3px,
    linear-gradient(160deg,rgba(130,180,230,.075),rgba(130,180,230,.015) 42%,rgba(0,0,0,.25)),
    var(--bg2);
  --card-edge:rgba(120,170,220,.13);
  --head-bg:transparent;
  --head-line:rgba(120,170,220,.08);
  --panel-bg:linear-gradient(165deg,rgba(120,170,220,.05),rgba(0,0,0,0) 40%),var(--bg2);
  --btn-r:999px;--prog-h:3px;
}

/* ── WEB 蜘蛛 — violet, strongest glow ── */
[data-v="web"]{
  --bg:#05030e;--bg2:#0a0719;--bg3:#110c27;--bg4:#181035;
  --border:#261b47;--border2:#372763;--border3:#4d3886;
  --text:#e0d8f0;--text2:#9384b5;--text3:#57496f;
  --green:#4dffa6;--green2:#2fd888;
  --red:#ff6b81;--yellow:#ffcf5c;--cyan:#b98cff;--purple:#d9b3ff;
  --glow-rgb:199,146,255;
  --card-r:12px;--glow-o:.5;--glow-blur:30px;
  --card-bg:var(--bg2);--card-edge:var(--border);
  --head-bg:linear-gradient(180deg,var(--bg4),var(--bg3));
  --head-line:var(--border);--panel-bg:var(--bg2);
  --btn-r:var(--input-r);--prog-h:2px;
}

/* ── CARBON — neutral, restrained; best for client screenshots ── */
[data-v="carbon"]{
  --bg:#050607;--bg2:#0a0c0f;--bg3:#101418;--bg4:#171c22;
  --border:#1e242b;--border2:#2b333c;--border3:#3b4550;
  --text:#d6dade;--text2:#828c96;--text3:#4d565f;
  --green:#3ddc84;--green2:#2aab68;
  --red:#f85149;--yellow:#e3b341;--cyan:#58a6ff;--purple:#bc8cff;
  --glow-rgb:88,166,255;
  --card-r:12px;--glow-o:.26;--glow-blur:18px;
  --card-bg:var(--bg2);--card-edge:var(--border);
  --head-bg:linear-gradient(180deg,var(--bg4),var(--bg3));
  --head-line:var(--border);--panel-bg:var(--bg2);
  --btn-r:var(--input-r);--prog-h:2px;
}
*{margin:0;padding:0;box-sizing:border-box}
html{scroll-behavior:smooth}
body{background:
    radial-gradient(900px 480px at 18% -4%, rgba(var(--glow-rgb),.13), transparent 70%),
    radial-gradient(700px 420px at 92% 104%, rgba(var(--glow-rgb),.09), transparent 70%),
    var(--bg);
  background-attachment:fixed;
  color:var(--text);font-family:var(--font-sans);font-size:14px;min-height:100vh;overflow-x:hidden}
::selection{background:var(--cyan-dim);color:var(--cyan)}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:var(--border2);border-radius:3px}

/* ── HEADER ── */
.hdr{background:var(--bg2);border-bottom:1px solid var(--border);padding:10px 24px;height:auto;min-height:56px;display:flex;align-items:center;gap:12px;position:sticky;top:0;z-index:200}
.logo-skull{font-size:20px}
.logo-txt{font-family:'JetBrains Mono',monospace;font-size:15px;font-weight:700;letter-spacing:2px;color:#fff}
.kumo-logo{font-family:var(--font-mono);font-size:7.5px;line-height:1.35;color:rgb(var(--glow-rgb));margin:0;padding:0;white-space:pre;font-weight:700;flex-shrink:0;text-shadow:0 0 18px rgba(var(--glow-rgb),.45)}
.logo-ver{font-family:'JetBrains Mono',monospace;font-size:9px;letter-spacing:1px;background:var(--green-dim);border:1px solid rgba(61,220,132,.25);color:var(--green);padding:2px 7px;border-radius:4px}
.hdr-right{margin-left:auto;font-size:11px;color:var(--text3);font-family:'JetBrains Mono',monospace}
.hdr-right span{color:var(--cyan)}

/* ── SEARCH BAR ── */
.search-bar{background:var(--bg2);border-bottom:1px solid var(--border);padding:16px 24px;display:flex;gap:10px;align-items:center}
.search-hint{font-family:'JetBrains Mono',monospace;font-size:13px;color:var(--green);font-weight:700;flex-shrink:0}
.search-wrap{flex:1;display:flex;align-items:center;background:var(--bg3);border:1px solid var(--border2);border-radius:var(--input-r);padding:0 14px;transition:border-color .2s,box-shadow .2s}
.search-wrap:focus-within{border-color:rgb(var(--glow-rgb));box-shadow:0 0 0 3px rgba(var(--glow-rgb),.13),0 0 22px -8px rgba(var(--glow-rgb),.6)}
#domInput{flex:1;background:transparent;border:none;outline:none;color:var(--text);font-family:'JetBrains Mono',monospace;font-size:13px;padding:12px 0;caret-color:var(--cyan)}
#domInput::placeholder{color:var(--text3)}
.btn{height:46px;padding:0 20px;border-radius:var(--input-r);font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:700;letter-spacing:1.5px;cursor:pointer;border:1px solid;transition:all .15s;display:flex;align-items:center;gap:6px;white-space:nowrap}
.btn-scan{background:var(--cyan);border-color:var(--cyan);color:#080b14}
.btn-scan:hover{background:#79c0ff;border-color:#79c0ff}
.btn-scan:disabled{opacity:.4;cursor:not-allowed}
.btn-scan.busy{animation:pulse 1.2s infinite}
.btn-fast{background:transparent;border-color:var(--border2);color:var(--yellow)}
.btn-fast:hover{border-color:var(--yellow);background:var(--yellow-dim)}

/* ── MODULE PILLS ── */
.pill-bar{background:var(--bg2);border-bottom:1px solid var(--border);padding:8px 24px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.pill-lbl{font-size:9px;color:var(--text3);font-family:'JetBrains Mono',monospace;letter-spacing:1px;margin-right:4px}
.pill{padding:2px 9px;border-radius:20px;font-size:9px;font-family:'JetBrains Mono',monospace;border:1px solid var(--border);background:var(--bg3);color:var(--text3);cursor:pointer;transition:all .12s;user-select:none;letter-spacing:.5px}
.pill.on{border-color:var(--cyan);color:var(--cyan);background:var(--cyan-dim)}
.pill.done{border-color:var(--green);color:var(--green);background:var(--green-dim)}
.pill.done::after{content:" ✓";font-size:8px}
.pill.running{border-color:var(--yellow);color:var(--yellow);background:var(--yellow-dim);animation:pulse .8s infinite}

/* ── PROGRESS ── */
.prog{height:var(--prog-h);background:var(--border);display:none}
.prog.on{display:block}
.prog-fill{height:100%;background:linear-gradient(90deg,color-mix(in srgb,rgb(var(--glow-rgb)) 55%,#000),rgb(var(--glow-rgb)) 70%,var(--green));
  box-shadow:0 0 14px rgba(var(--glow-rgb),.9);transition:width .35s;width:0}

/* ── STATUS ── */
.status{padding:7px 24px;background:var(--bg);border-bottom:1px solid var(--border);display:none;align-items:center;gap:12px}
.status.on{display:flex}
.s-dot{width:6px;height:6px;border-radius:50%;background:var(--yellow);animation:pulse .8s infinite;flex-shrink:0}
.s-dot.done{background:var(--green);animation:none}
.s-txt{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--text2)}
.s-txt b{color:var(--text)}
.s-counts{margin-left:auto;display:flex;gap:12px;font-size:10px;font-family:'JetBrains Mono',monospace;color:var(--text3)}
.s-counts span{color:var(--cyan)}

/* ── MAIN LAYOUT — left scan grid + right sticky panel ── */
.main-layout{display:flex;align-items:flex-start;min-height:calc(100vh - 170px)}

/* LEFT: scan result cards */
.scan-grid{
  flex:1;padding:20px 16px 20px 24px;
  columns:2;column-gap:14px;
  min-width:0;
}
@media(max-width:1400px){.scan-grid{columns:2}}
@media(max-width:900px){.scan-grid{columns:1;padding:16px}}

/* RIGHT: fixed dorks + osint panel */
.right-panel{
  width:400px;flex-shrink:0;
  position:sticky;top:56px;
  height:calc(100vh - 56px);
  overflow-y:auto;
  border-left:1px solid var(--border);
  background:var(--bg2);
  padding:16px;
  display:flex;flex-direction:column;gap:12px;
}
@media(max-width:900px){.right-panel{display:none}}

.right-section-title{
  font-family:'JetBrains Mono',monospace;font-size:10px;font-weight:700;
  letter-spacing:1.5px;color:var(--text3);text-transform:uppercase;
  padding-bottom:8px;border-bottom:1px solid var(--border);margin-bottom:8px;
  display:flex;align-items:center;gap:8px
}

/* ── CARDS ── */
.card{position:relative;break-inside:avoid;margin-bottom:14px;background:var(--card-bg);
  border:1px solid var(--card-edge);border-radius:var(--card-r);overflow:hidden;
  animation:slideUp .22s ease both;
  transition:border-color .2s,box-shadow .25s,transform .25s;
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,.035),
    0 14px 34px -22px #000,
    0 0 var(--glow-blur) -14px rgba(var(--glow-rgb),var(--glow-o))}
/* lit seam along the top edge */
.card::before{content:"";position:absolute;top:0;left:0;right:0;height:1px;z-index:2;
  background:linear-gradient(90deg,transparent 4%,rgba(var(--glow-rgb),.85) 50%,transparent 96%);
  pointer-events:none}
.card:hover{border-color:rgba(var(--glow-rgb),.45);transform:translateY(-1px);
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,.05),
    0 18px 40px -22px #000,
    0 0 0 1px rgba(var(--glow-rgb),.22),
    0 0 calc(var(--glow-blur) + 12px) -9px rgba(var(--glow-rgb),calc(var(--glow-o) + .2))}
/* severity-tinted glow — set by getSeverityClass() */
.card.sev-crit{--glow-rgb:255,95,87}
.card.sev-warn{--glow-rgb:227,179,65}
.card.sev-ok{--glow-rgb:61,220,132}
/* rotating edge while the module is still streaming */
.card.running::after{content:"";position:absolute;inset:-1px;border-radius:inherit;padding:1px;z-index:3;
  background:conic-gradient(from 0deg,transparent 0 62%,rgba(var(--glow-rgb),.9) 78%,transparent 92%);
  -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);
  -webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);
  mask-composite:exclude;animation:spinEdge 2.6s linear infinite;pointer-events:none}
@keyframes spinEdge{to{transform:rotate(1turn)}}
@keyframes slideUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
.c-head{display:flex;align-items:center;gap:8px;padding:11px 14px;cursor:pointer;user-select:none;
  border-bottom:1px solid var(--head-line);background:var(--head-bg);transition:background .15s}
.c-head:hover{background:color-mix(in srgb,rgb(var(--glow-rgb)) 7%,var(--head-bg))}
.c-icon{font-size:15px;flex-shrink:0;width:20px;text-align:center}
.c-title{font-size:10px;font-weight:700;letter-spacing:.8px;color:var(--text);text-transform:uppercase;flex:1;font-family:'JetBrains Mono',monospace}
.c-badges{display:flex;gap:4px;align-items:center;flex-wrap:wrap}
.c-chev{color:var(--text3);font-size:9px;transition:transform .2s;flex-shrink:0}
.c-chev.open{transform:rotate(90deg)}
.c-body{padding:13px 14px;display:none}
.c-body.open{display:block}

/* badges */
.badge{font-size:9px;font-family:'JetBrains Mono',monospace;letter-spacing:.5px;padding:2px 6px;border-radius:4px;font-weight:700;white-space:nowrap}
.b-pass{background:var(--green-dim);color:var(--green);border:1px solid rgba(61,220,132,.25)}
.b-fail{background:var(--red-dim);color:var(--red);border:1px solid rgba(248,81,73,.25)}
.b-warn{background:var(--yellow-dim);color:var(--yellow);border:1px solid rgba(227,179,65,.25)}
.b-info{background:var(--cyan-dim);color:var(--cyan);border:1px solid rgba(88,166,255,.25)}
.b-purple{background:var(--purple-dim);color:var(--purple);border:1px solid rgba(188,140,255,.25)}

/* skeleton */
.sk{background:linear-gradient(90deg,var(--bg3) 25%,var(--bg4) 50%,var(--bg3) 75%);background-size:200% 100%;animation:shimmer 1.4s infinite;border-radius:4px;height:11px;margin:4px 0}
@keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}
.sk-title{width:55%;height:10px}.sk-line{width:100%}.sk-short{width:38%}

/* kv */
.kv{display:flex;gap:8px;padding:4px 0;align-items:baseline;border-bottom:1px solid rgba(33,41,61,.5)}
.kv:last-child{border-bottom:none}
.kv-k{color:var(--text2);font-size:11px;width:140px;flex-shrink:0;font-family:'JetBrains Mono',monospace}
.kv-v{color:var(--text);font-size:12px;overflow-wrap:anywhere;min-width:0;flex:1}

/* table */
.tbl{width:100%;border-collapse:collapse;font-size:11px;margin-top:6px}
.tbl th{text-align:left;color:var(--text3);font-size:9px;letter-spacing:1px;padding:4px 7px;border-bottom:1px solid var(--border);font-family:'JetBrains Mono',monospace;font-weight:600;text-transform:uppercase}
.tbl td{padding:4px 7px;border-bottom:1px solid rgba(33,41,61,.4);vertical-align:middle}
.tbl tr:last-child td{border-bottom:none}
.tbl tr:hover td{background:rgba(88,166,255,.02)}

/* tag */
.tag{display:inline-block;background:var(--bg3);border:1px solid var(--border2);border-radius:4px;padding:2px 7px;margin:2px;font-size:10px;color:var(--purple);font-family:'JetBrains Mono',monospace}

/* section header */
.sec{font-size:9px;letter-spacing:1.5px;color:var(--text3);text-transform:uppercase;font-family:'JetBrains Mono',monospace;padding:9px 0 4px;border-bottom:1px solid var(--border);margin:7px 0 5px;font-weight:700}

/* dork */
[hidden]{display:none!important}
.hostnav{padding:9px 24px 10px;background:var(--panel-bg,var(--bg2));border-bottom:1px solid var(--border);position:sticky;top:var(--hdr-h,0px);z-index:30}
.hn-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;font:10px 'JetBrains Mono',monospace;color:var(--text3)}
.hn-head b{color:var(--text)}
.hn-title{letter-spacing:1.5px;font-weight:700;color:var(--text2)}
.hn-head input{margin-left:auto;width:170px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);font:11px 'JetBrains Mono',monospace;padding:4px 8px}
.hn-head input:focus{outline:none;border-color:var(--cyan)}
.hn-btn{background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text2);font:10px 'JetBrains Mono',monospace;padding:4px 9px;cursor:pointer}
.hn-btn:hover{color:var(--cyan);border-color:var(--cyan)}
.hn-row{display:flex;align-items:center;gap:6px}
.hn-tabs{display:flex;gap:6px;overflow-x:auto;flex:1;scrollbar-width:thin;padding-bottom:3px;scroll-behavior:smooth}
.hn-tab{flex-shrink:0;display:flex;align-items:center;gap:7px;background:var(--bg);border:1px solid var(--border);border-radius:7px;color:var(--text2);font:600 11px 'JetBrains Mono',monospace;padding:6px 10px;cursor:pointer}
.hn-tab:hover{color:var(--text);border-color:var(--text3)}
.hn-tab.on{color:var(--cyan);border-color:var(--cyan);background:var(--cyan-dim)}
.hn-tab .dom{color:var(--text3);font-weight:400}
.hostnav.folded{padding-bottom:9px}
.hostnav.folded .hn-row,.hostnav.folded .hn-head input,.hostnav.folded #hnAll{display:none}
.hostnav.folded .hn-head{margin-bottom:0}
.hn-dot.stopped{opacity:1;background:var(--orange,var(--yellow))}
.toast.t-find{cursor:pointer;border:1px solid var(--border2);text-align:left;font-family:inherit}
.toast.t-find:hover,.toast.t-find:focus-visible{border-color:var(--cyan)}
.toast.t-find .t-body b{text-transform:uppercase;font-size:10px;letter-spacing:.8px}
.toast.t-find .t-body span{font-size:11.5px;color:var(--text);overflow-wrap:anywhere}
.toast.t-find .t-body i{display:block;font-style:normal;font-size:10px;color:var(--text3);margin-top:2px}
.toast.s-critical,.toast.s-high{border-left-color:var(--red)}.toast.s-critical b,.toast.s-high b{color:var(--red)}
.toast.s-medium{border-left-color:var(--yellow)}.toast.s-medium b{color:var(--yellow)}
.card.flash{animation:cardFlash 1.6s ease}
@keyframes cardFlash{0%,60%{box-shadow:0 0 0 2px var(--cyan)}100%{box-shadow:none}}
.hn-dot{width:7px;height:7px;border-radius:50%;background:var(--text3);flex-shrink:0;opacity:.5}
.hn-dot.queued{opacity:1;background:transparent;border:1px solid var(--yellow)}
.hn-dot.running{opacity:1;background:var(--yellow);animation:hnPulse 1s ease-in-out infinite}
.hn-dot.done{opacity:1;background:var(--green)}
.hn-dot.error{opacity:1;background:var(--red)}
@keyframes hnPulse{50%{opacity:.25}}
@media (prefers-reduced-motion:reduce){.hn-dot.running{animation:none}.hn-tabs{scroll-behavior:auto}}
.host-info{grid-column:1/-1;column-span:all;background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin-bottom:12px;display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;font-size:11px;color:var(--text2)}
.host-info h2{margin:0;font:700 14px 'JetBrains Mono',monospace;color:var(--text);overflow-wrap:anywhere}
.bi-more{margin-top:10px;border:1px solid var(--border);border-radius:7px;padding:7px 10px}
.bi-more summary{cursor:pointer;font-size:11px;color:var(--text2)}
.bi-more summary:hover{color:var(--cyan)}
.tbl-scroll{max-height:420px;overflow:auto}
.bb-tabs{display:flex;gap:4px;margin-bottom:8px}
.bb-tab{flex:1;font:700 9.5px 'JetBrains Mono',monospace;color:var(--text3);background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:4px 0;cursor:pointer}
.bb-tab:hover{color:var(--text)}
.bb-tab.on{color:var(--cyan);border-color:var(--cyan);background:var(--cyan-dim)}
.bb-row{display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--border)}
.bb-row:last-child{border-bottom:none}
.bb-go{flex:1;min-width:0;text-align:left;background:none;border:none;padding:0;cursor:pointer;color:var(--text);font:600 11px 'JetBrains Mono',monospace;overflow-wrap:anywhere}
.bb-go:hover,.bb-go:focus-visible{color:var(--cyan);text-decoration:underline}
.bb-sub{font-size:10px;color:var(--text3);margin-top:2px}
.bb-sub a{color:var(--text2)}
.bb-tag{flex-shrink:0;width:34px;text-align:center;font:700 9px 'JetBrains Mono',monospace;border:1px solid currentColor;border-radius:4px;padding:2px 0}
.bb-age{flex-shrink:0;font:10px 'JetBrains Mono',monospace;color:var(--text3)}
.bb-re{margin-left:auto;background:none;border:none;color:var(--text3);cursor:pointer;font-size:13px;line-height:1;padding:0 2px}
.bb-re:hover{color:var(--cyan)}
.dork-item{padding:5px 0;border-bottom:1px solid rgba(33,41,61,.5)}
.dork-item:last-child{border-bottom:none}
.dork-lbl{color:var(--yellow);font-size:10px;font-family:'JetBrains Mono',monospace;margin-bottom:3px}

.dork-q{color:var(--text);font-size:10px;word-break:break-all;cursor:pointer;padding:3px 6px;background:var(--bg);border-radius:4px;border:1px solid var(--border);transition:all .12s;font-family:'JetBrains Mono',monospace;line-height:1.5}
.dork-q:hover{border-color:var(--cyan);color:var(--cyan);background:var(--cyan-dim)}

/* url */
.url-row{display:flex;align-items:baseline;gap:8px;padding:3px 0;border-bottom:1px solid rgba(33,41,61,.4)}
.url-row:last-child{border-bottom:none}
.url-lbl{color:var(--yellow);font-size:10px;width:140px;flex-shrink:0;font-family:'JetBrains Mono',monospace}
.url-row a{color:var(--cyan);font-size:10px;text-decoration:none;word-break:break-all}
.url-row a:hover{text-decoration:underline;color:var(--green)}

/* alert */
.alert{border-radius:5px;padding:8px 10px;margin-bottom:6px;font-size:11px;line-height:1.6}
.a-red{background:var(--red-dim);border:1px solid rgba(248,81,73,.25);color:var(--red)}
.a-yellow{background:var(--yellow-dim);border:1px solid rgba(227,179,65,.25);color:var(--yellow)}
.a-green{background:var(--green-dim);border:1px solid rgba(61,220,132,.25);color:var(--green)}
.a-info{background:var(--cyan-dim);border:1px solid rgba(88,166,255,.2);color:var(--cyan)}

/* stat grid */
.stat-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(80px,1fr));gap:6px;margin-bottom:10px}
.stat-box{background:var(--bg3);border:1px solid var(--border);border-radius:7px;padding:9px;text-align:center}
.stat-n{font-size:20px;font-weight:700;font-family:'JetBrains Mono',monospace}
.stat-l{font-size:8px;color:var(--text3);margin-top:2px;letter-spacing:.5px;text-transform:uppercase}

/* screenshot */
.screenshot-img{width:100%;border-radius:6px;border:1px solid var(--border);display:block;margin-top:8px}
.screenshot-placeholder{background:var(--bg3);border:1px solid var(--border);border-radius:6px;height:200px;display:flex;align-items:center;justify-content:center;color:var(--text3);font-size:12px;margin-top:8px;flex-direction:column;gap:8px}

/* welcome */
.welcome{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:60px 24px;text-align:center;gap:12px}
.welcome-icon{font-size:48px;opacity:.15}
.welcome-sub{font-size:12px;color:var(--text3);line-height:1.8;max-width:420px}
.welcome-sub code{color:var(--cyan);background:var(--bg3);padding:1px 4px;border-radius:3px;font-family:'JetBrains Mono',monospace}

/* misc */
@keyframes pulse{0%,100%{opacity:.4}50%{opacity:1}}
.mono{font-family:'JetBrains Mono',monospace}
.c-green{color:var(--green)}.c-red{color:var(--red)}.c-yellow{color:var(--yellow)}.c-orange{color:var(--orange)}
.c-cyan{color:var(--cyan)}.c-purple{color:var(--purple)}.c-dim{color:var(--text2)}.c-dimmer{color:var(--text3)}
.pw{font-family:'JetBrains Mono',monospace;color:var(--red);font-weight:700}
.stolen{font-size:10px;color:var(--text3);padding:2px 0 2px 12px;font-family:'JetBrains Mono',monospace}
.stolen::before{content:"→ ";color:var(--border3)}
.grade-a{color:var(--green)}.grade-b{color:#79c0ff}.grade-c{color:var(--yellow)}.grade-d{color:var(--orange)}.grade-f{color:var(--red)}

/* email stealer card */
.email-stealer{background:var(--red-dim);border:1px solid rgba(248,81,73,.2);border-radius:6px;padding:8px 10px;margin-bottom:6px}
.email-stealer-header{display:flex;align-items:center;gap:8px;margin-bottom:4px}
.email-stealer .email-addr{color:var(--red);font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:700}
.email-stealer-details{font-size:10px;color:var(--text2);line-height:1.7}

/* ══ UI v2 UPGRADES ══ */

/* stop button */
.btn-stop{background:var(--red);border-color:var(--red);color:#fff;display:none}
.btn-stop:hover{background:#ff6b64;border-color:#ff6b64}
.btn-stop.on{display:flex}
.btn-stop .stop-ico{width:9px;height:9px;background:#fff;border-radius:2px;display:inline-block}
.scanning .btn-scan,.scanning .btn-fast{display:none}
.paused .btn-stop,.paused .btn-stop:hover{background:var(--green);border-color:var(--green);color:#080b14}
.btn-reset{display:none;background:transparent;border-color:var(--border2);color:var(--text2)}
.btn-reset:hover{border-color:var(--cyan);color:var(--cyan);background:var(--cyan-dim)}
.has-scan:not(.scanning) .btn-reset,.paused .btn-reset{display:flex}
.btn-stop:disabled{opacity:.55;cursor:wait}
.paused .scan-grid .card,.paused .card.running::after,.paused .pill.running,.paused .pill.running::before,.paused .s-dot,.paused .hn-dot,.paused .prog-fill{animation-play-state:paused!important}

.btn-http{background:transparent;border-color:var(--border2);color:var(--text2)}
.btn-http:hover,.btn-http.on{border-color:var(--cyan);color:var(--cyan);background:var(--cyan-dim)}
.btn-http.set{border-color:var(--cyan);color:var(--cyan)}
.scanning .btn-http{display:none}
.http-panel{background:var(--bg2);border-bottom:1px solid var(--border);padding:12px 24px;display:none;gap:16px;flex-wrap:wrap;align-items:flex-start}
.http-panel.on{display:flex}
.http-field{display:flex;flex-direction:column;gap:6px;flex:1;min-width:260px}
.http-field label{font-size:9px;color:var(--text3);font-family:'JetBrains Mono',monospace;letter-spacing:1px}
.http-field select,.http-field input,.http-field textarea{background:var(--bg3);border:1px solid var(--border2);border-radius:var(--input-r);color:var(--text);font-family:'JetBrains Mono',monospace;font-size:12px;padding:8px 10px;outline:none}
.http-field select:focus,.http-field input:focus,.http-field textarea:focus{border-color:rgb(var(--glow-rgb))}
.http-field textarea{min-height:64px;resize:vertical}
.http-field input[hidden]{display:none}
.http-note{font-size:10px;color:var(--text3);font-family:'JetBrains Mono',monospace}
.http-note.err{color:var(--red)}

/* live elapsed timer chip in header */
.hdr-timer{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--text2);display:none;align-items:center;gap:6px}
.hdr-timer.on{display:inline-flex}
.hdr-timer .t-dot{width:5px;height:5px;border-radius:50%;background:var(--yellow);animation:pulse .8s infinite}
.hdr-timer.done .t-dot{background:var(--green);animation:none}
.hdr-timer b{color:var(--cyan)}

/* pill toolbar controls */
.pill-ctrls{margin-left:auto;display:flex;gap:5px;align-items:center}
.pill-ctrl{font-family:'JetBrains Mono',monospace;font-size:9px;letter-spacing:.5px;color:var(--text3);background:transparent;border:1px solid var(--border);border-radius:6px;padding:3px 9px;cursor:pointer;transition:all .12s;text-transform:uppercase}
.pill-ctrl:hover{border-color:var(--border3);color:var(--text2)}
.pill-ctrl.danger:hover{border-color:var(--red);color:var(--red)}
.pill-count{font-family:'JetBrains Mono',monospace;font-size:9px;color:var(--text3);letter-spacing:.5px}
.pill-count b{color:var(--cyan)}
.pill.err{border-color:var(--red);color:var(--red);background:var(--red-dim)}
.pill.err::after{content:" ✗";font-size:8px}

/* status bar: elapsed + running/done/error segmented counts */
.s-elapsed{font-family:'JetBrains Mono',monospace;font-size:10px;color:var(--text3);margin-left:2px}
.s-elapsed b{color:var(--cyan)}
.s-counts .sc{display:inline-flex;align-items:center;gap:4px;padding:1px 7px;border-radius:20px;border:1px solid var(--border)}
.s-counts .sc-run{color:var(--yellow);border-color:rgba(227,179,65,.3)}
.s-counts .sc-done{color:var(--green);border-color:rgba(61,220,132,.3)}
.s-counts .sc-err{color:var(--red);border-color:rgba(248,81,73,.3)}
.s-cancel{margin-left:8px;font-family:'JetBrains Mono',monospace;font-size:10px;color:var(--red);cursor:pointer;border:1px solid rgba(248,81,73,.3);border-radius:6px;padding:2px 9px;transition:all .12s;display:none}
.s-cancel.on{display:inline-block}
.s-cancel:hover{background:var(--red-dim)}
.paused .s-cancel,.paused .s-cancel:hover{color:var(--green);border-color:rgba(61,220,132,.35);background:transparent}
.s-export{margin-left:6px;font-family:'JetBrains Mono',monospace;font-size:10px;color:var(--cyan);cursor:pointer;border:1px solid rgba(88,166,255,.3);border-radius:6px;padding:2px 9px;transition:all .12s;display:none}
.s-export.on{display:inline-block}
.s-export:hover{background:var(--cyan-dim)}

/* running pill spinner */
.pill.running::before{content:"";display:inline-block;width:6px;height:6px;margin-right:4px;border:1.4px solid var(--yellow);border-top-color:transparent;border-radius:50%;animation:spin .7s linear infinite;vertical-align:middle}
@keyframes spin{to{transform:rotate(360deg)}}

/* toast notifications */
.toast-wrap{position:fixed;bottom:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:8px;pointer-events:none}
.toast{pointer-events:auto;min-width:240px;max-width:360px;background:var(--bg3);border:1px solid var(--border2);border-left:3px solid var(--cyan);border-radius:8px;padding:11px 14px;font-size:12px;color:var(--text);box-shadow:0 8px 28px rgba(0,0,0,.45);animation:toastIn .25s ease both;display:flex;align-items:flex-start;gap:9px;font-family:'JetBrains Mono',monospace}
.toast.out{animation:toastOut .25s ease both}
.toast.t-ok{border-left-color:var(--green)}
.toast.t-warn{border-left-color:var(--yellow)}
.toast.t-err{border-left-color:var(--red)}
.toast .t-ico{font-size:14px;line-height:1;flex-shrink:0}
.toast .t-body b{display:block;font-size:12px;margin-bottom:2px;letter-spacing:.3px}
.toast .t-body span{font-size:10px;color:var(--text2);line-height:1.4}
@keyframes toastIn{from{opacity:0;transform:translateX(24px)}to{opacity:1;transform:translateX(0)}}
@keyframes toastOut{to{opacity:0;transform:translateX(24px)}}

/* completion summary strip */
.summary{display:none;gap:8px;flex-wrap:wrap;padding:10px 24px;background:var(--bg2);border-bottom:1px solid var(--border)}
.summary.on{display:flex}
.sum-chip{display:flex;align-items:center;gap:6px;font-family:'JetBrains Mono',monospace;font-size:10px;color:var(--text2);background:var(--bg3);border:1px solid var(--border);border-radius:7px;padding:5px 10px}
.sum-chip b{font-size:13px;color:var(--text)}
.sum-chip.crit{border-color:rgba(248,81,73,.3)}.sum-chip.crit b{color:var(--red)}
.sum-chip.warn{border-color:rgba(227,179,65,.3)}.sum-chip.warn b{color:var(--yellow)}
.sum-chip.ok{border-color:rgba(61,220,132,.3)}.sum-chip.ok b{color:var(--green)}
.sum-chip .sc-ico{font-size:13px}

/* focus/scan glow on the search wrap while running */
.scanning .search-wrap{border-color:var(--border2);opacity:.7}
#domInput:disabled{cursor:not-allowed}

/* completion modal */
.cmp-overlay{position:fixed;inset:0;background:rgba(3,6,15,.72);backdrop-filter:blur(4px);z-index:10000;display:none;align-items:center;justify-content:center;padding:20px}
.cmp-overlay.on{display:flex;animation:cmpFade .2s ease both}
@keyframes cmpFade{from{opacity:0}to{opacity:1}}
.cmp-modal{position:relative;width:100%;max-width:440px;background:linear-gradient(180deg,var(--bg2),var(--bg3));border:1px solid var(--border2);border-radius:16px;padding:28px 26px 22px;box-shadow:0 24px 70px rgba(0,0,0,.6);text-align:center;animation:cmpPop .25s cubic-bezier(.2,.9,.3,1.2) both}
@keyframes cmpPop{from{opacity:0;transform:translateY(14px) scale(.96)}to{opacity:1;transform:translateY(0) scale(1)}}
.cmp-x{position:absolute;top:12px;right:14px;background:none;border:none;color:var(--text3);font-size:22px;line-height:1;cursor:pointer;padding:2px 6px;border-radius:6px}
.cmp-x:hover{color:var(--text);background:var(--bg)}
.cmp-check{width:56px;height:56px;margin:2px auto 12px;border-radius:50%;background:rgba(61,220,132,.14);border:1.5px solid var(--green);color:var(--green);font-size:30px;display:flex;align-items:center;justify-content:center;animation:cmpCheck .4s ease both}
@keyframes cmpCheck{from{transform:scale(0);opacity:0}to{transform:scale(1);opacity:1}}
.cmp-title{font-size:19px;font-weight:700;color:var(--text);letter-spacing:.3px}
.cmp-sub{font-size:12px;color:var(--text2);margin-top:5px;font-family:'JetBrains Mono',monospace}
.cmp-sub b{color:var(--cyan)}
.cmp-stats{display:flex;justify-content:center;gap:7px;flex-wrap:wrap;margin:16px 0 18px}
.cmp-stat{display:flex;flex-direction:column;align-items:center;min-width:56px;padding:8px 10px;background:var(--bg);border:1px solid var(--border);border-radius:9px}
.cmp-stat .n{font-family:'JetBrains Mono',monospace;font-size:18px;font-weight:700}
.cmp-stat .l{font-size:8.5px;letter-spacing:.6px;color:var(--text3);text-transform:uppercase;margin-top:2px}
.cmp-actions{display:flex;flex-direction:column;gap:8px}
.cmp-btn{width:100%;padding:11px;border-radius:9px;font-size:13px;font-weight:600;cursor:pointer;border:1px solid var(--border2);transition:all .13s;font-family:inherit}
.cmp-primary{background:linear-gradient(180deg,var(--cyan),#3d7dd8);border-color:var(--cyan);color:#04121f;box-shadow:0 4px 14px rgba(88,166,255,.3)}
.cmp-primary:hover{filter:brightness(1.08);transform:translateY(-1px)}
.cmp-ghost{background:var(--bg3);color:var(--text2)}
.cmp-ghost:hover{background:var(--bg);color:var(--text);border-color:var(--border3)}

/* ════════════════════════════════════════════════════════════
   THEME LAYER — glow accents, stat tiles, variant picker
   ════════════════════════════════════════════════════════════ */

/* panels + bars pick up the glass treatment */
.search-bar,.pill-bar,.status,.summary{background:var(--panel-bg)}
.btn-scan{border-radius:var(--btn-r);
  box-shadow:0 0 22px -8px rgba(var(--glow-rgb),.75),inset 0 1px 0 rgba(255,255,255,.14)}
.btn-fast,.btn-stop,.btn-reset{border-radius:var(--btn-r)}

/* pills + badges get a matching ring */
.pill.done{box-shadow:0 0 12px -4px color-mix(in srgb,var(--green) 65%,transparent)}
.pill.running{box-shadow:0 0 16px -4px color-mix(in srgb,var(--yellow) 75%,transparent)}
.pill.on{box-shadow:0 0 14px -5px rgba(var(--glow-rgb),.8)}
.b-fail{text-shadow:0 0 9px color-mix(in srgb,var(--red) 55%,transparent)}
.b-pass{text-shadow:0 0 9px color-mix(in srgb,var(--green) 55%,transparent)}
.b-warn{text-shadow:0 0 9px color-mix(in srgb,var(--yellow) 55%,transparent)}
.b-info{text-shadow:0 0 9px color-mix(in srgb,var(--cyan) 55%,transparent)}

/* stat tiles — compact counters at the top of a card body */
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(78px,1fr));gap:7px;margin-bottom:10px}
.tile{position:relative;overflow:hidden;border-radius:10px;padding:7px 9px;
  background:var(--tile-bg,var(--bg3));border:1px solid var(--card-edge)}
.tile::before{content:"";position:absolute;top:0;left:12%;right:12%;height:1px;
  background:linear-gradient(90deg,transparent,rgba(var(--glow-rgb),.7),transparent)}
.tile-k{font-family:var(--font-mono);font-size:8.5px;letter-spacing:1px;color:var(--text3);text-transform:uppercase}
.tile-v{font-family:var(--font-mono);font-size:17px;font-weight:700;margin-top:1px;font-variant-numeric:tabular-nums;color:var(--text)}
.tile-v.crit{color:var(--red);text-shadow:0 0 14px color-mix(in srgb,var(--red) 55%,transparent)}
.tile-v.high{color:var(--orange);text-shadow:0 0 14px color-mix(in srgb,var(--orange) 55%,transparent)}
.tile-v.ok{color:var(--green);text-shadow:0 0 14px color-mix(in srgb,var(--green) 55%,transparent)}
.tile-v.mute{color:var(--text2)}
:root .tile{--tile-bg:var(--bg3)}
[data-v="glass"] .tile{--tile-bg:linear-gradient(170deg,rgba(130,180,230,.06),rgba(0,0,0,.15))}

/* ── variant picker ── */
.theme-pick{display:flex;align-items:center;gap:5px;margin-left:10px}
.theme-lbl{font-family:var(--font-mono);font-size:8.5px;letter-spacing:1px;color:var(--text3);
  text-transform:uppercase;margin-right:2px}
.theme-dot{width:19px;height:19px;border-radius:50%;cursor:pointer;padding:0;
  border:1px solid var(--border2);transition:all .16s;position:relative}
.theme-dot:hover{transform:scale(1.14);border-color:var(--border3)}
.theme-dot[aria-pressed="true"]{border-color:#fff;
  box-shadow:0 0 0 2px var(--bg),0 0 0 3px rgba(var(--glow-rgb),.9),0 0 14px rgba(var(--glow-rgb),.7)}
.theme-dot:focus-visible{outline:2px solid rgb(var(--glow-rgb));outline-offset:3px}
.td-glass{background:radial-gradient(circle at 32% 28%,#2f6fa8,#04080d 78%)}
.td-void{background:radial-gradient(circle at 32% 28%,#5cb0ff,#03050b 78%)}
.td-web{background:radial-gradient(circle at 32% 28%,#c792ff,#05030e 78%)}
.td-carbon{background:radial-gradient(circle at 32% 28%,#8291a0,#050607 78%)}

@media (max-width:720px){.theme-lbl{display:none}}
/* phones: nothing may push the page wider than the screen */
@media (max-width:640px){
  html,body{overflow-x:hidden}
  .hdr{flex-wrap:wrap;padding:10px 14px;gap:8px}
  .hdr>div:first-child{gap:10px !important;min-width:0;flex:1 1 100% !important}
  .hdr-timer,.hdr-right{margin-left:0 !important}
  .hdr-right{flex:1 1 100%;min-width:0;overflow-wrap:anywhere}
  .hdr>div:first-child>div{min-width:0;padding-left:10px}
  .hdr>div:first-child>div>div:last-child{flex-wrap:wrap}
  .kumo-logo{font-size:5px !important;line-height:1.25 !important}
  .theme-pick{margin-left:0}
  .search-bar{flex-wrap:wrap;padding:12px 14px;gap:8px}
  .search-hint{display:none}
  .search-wrap{flex:1 1 100%;min-width:0}
  .search-bar .btn{flex:1 1 0;justify-content:center;padding:0 10px;height:42px;min-width:0}
  .status{flex-wrap:wrap;padding:8px 14px;row-gap:6px}
  .status .s-txt{flex:1 1 calc(100% - 30px);min-width:0;overflow-wrap:anywhere}
  .http-panel{padding:12px 14px}
  .http-panel>*{min-width:0;flex:1 1 100%}
}
@media (prefers-reduced-motion:reduce){
  .card,.card.running::after,.theme-dot{animation:none!important;transition:none!important}
  .card:hover{transform:none}
}

/* ── v3 polish: buttons, pills, cards, small motion. Layout unchanged. ── */
.b-kev{background:color-mix(in srgb,var(--red) 16%,transparent);color:var(--red);border:1px solid color-mix(in srgb,var(--red) 45%,transparent)}
.b-epss{background:var(--purple-dim);color:var(--purple);border:1px solid color-mix(in srgb,var(--purple) 35%,transparent)}
.b-dim{background:var(--bg3);color:var(--text3);border:1px solid var(--border)}
.chips-row{display:flex;flex-wrap:wrap;gap:4px;margin:4px 0}
.http-field.small{flex:0 1 220px;min-width:180px}

/* buttons: lift on hover, press on click, a light sweep on SCAN, clear focus ring */
.btn{position:relative;overflow:hidden;transition:transform .15s cubic-bezier(.2,.8,.2,1),background .15s,border-color .15s,color .15s,box-shadow .2s}
.btn:not(:disabled):hover{transform:translateY(-1px)}
.btn:not(:disabled):active{transform:translateY(0) scale(.97);transition-duration:.05s}
.btn:focus-visible,.pill:focus-visible,.pill-ctrl:focus-visible,.s-export:focus-visible{outline:2px solid rgb(var(--glow-rgb));outline-offset:2px}
.btn-scan:not(:disabled):hover{box-shadow:0 6px 22px -6px rgba(var(--glow-rgb),.75)}
.btn-scan::after{content:"";position:absolute;top:0;bottom:0;left:-60%;width:40%;pointer-events:none;
  background:linear-gradient(100deg,transparent,rgba(255,255,255,.45),transparent);transform:skewX(-20deg);opacity:0}
.btn-scan:not(:disabled):hover::after{animation:btnSweep .8s ease forwards}
@keyframes btnSweep{0%{left:-60%;opacity:1}100%{left:130%;opacity:0}}
.btn-fast:not(:disabled):hover{box-shadow:0 6px 20px -8px var(--yellow)}
.btn-stop.on{animation:stopIn .25s cubic-bezier(.2,.9,.3,1.3) both}
@keyframes stopIn{from{opacity:0;transform:scale(.85)}to{opacity:1;transform:none}}
.btn-stop .stop-ico{animation:stopBlink 1.2s ease-in-out infinite}
@keyframes stopBlink{50%{opacity:.45}}
.http-panel.on{animation:panelDown .22s cubic-bezier(.2,.8,.2,1) both}
@keyframes panelDown{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}

/* module pills */
.pill{transition:transform .12s,background .12s,border-color .12s,color .12s,box-shadow .2s}
.pill:hover{transform:translateY(-1px)}
.pill:active{transform:scale(.94)}
.pill.done{animation:pillDone .45s cubic-bezier(.2,.9,.3,1.4)}
@keyframes pillDone{0%{transform:scale(.9)}60%{transform:scale(1.08)}100%{transform:none}}
.pill-ctrl{transition:transform .12s,color .12s,border-color .12s}
.pill-ctrl:active{transform:scale(.94)}

/* cards: staggered fade-up, pointer spotlight on hover */
.card{animation:cardIn .45s cubic-bezier(.2,.8,.2,1) both;animation-delay:calc(var(--i,0) * 35ms)}
@keyframes cardIn{from{opacity:0;transform:translateY(12px) scale(.985)}to{opacity:1;transform:none}}
.spot-layer{position:absolute;inset:0;pointer-events:none;border-radius:inherit;opacity:0;transition:opacity .3s;z-index:1;
  background:radial-gradient(420px circle at var(--mx,50%) var(--my,50%),rgba(var(--glow-rgb),.08),transparent 42%)}
.spot-layer::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;
  background:radial-gradient(260px circle at var(--mx,50%) var(--my,50%),rgba(var(--glow-rgb),.55),transparent 45%);
  -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;
  mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);mask-composite:exclude}
.card:hover .spot-layer{opacity:1}
.card .c-head,.card .c-body{position:relative;z-index:2}
.c-body.open{animation:bodyOpen .25s ease both}
@keyframes bodyOpen{from{opacity:0}to{opacity:1}}

/* summary chips pop in one after another */
.sum-chip{animation:chipIn .35s cubic-bezier(.2,.9,.3,1.3) both}
.sum-chip:nth-child(2){animation-delay:.04s}.sum-chip:nth-child(3){animation-delay:.08s}.sum-chip:nth-child(4){animation-delay:.12s}
.sum-chip:nth-child(5){animation-delay:.16s}.sum-chip:nth-child(6){animation-delay:.2s}.sum-chip:nth-child(n+7){animation-delay:.24s}
@keyframes chipIn{from{opacity:0;transform:translateY(6px) scale(.95)}to{opacity:1;transform:none}}
.cmp-btn{transition:transform .12s,filter .15s}
.cmp-btn:hover{transform:translateY(-1px);filter:brightness(1.08)}
.cmp-btn:active{transform:scale(.97)}

@media (prefers-reduced-motion:reduce){
  .btn,.pill,.card,.sum-chip,.http-panel.on,.btn-stop.on,.c-body.open{animation:none!important;transition:none!important}
  .btn-scan::after,.btn-stop .stop-ico{animation:none!important}
}
</style>
<script>
/* Apply the saved theme before first paint so there is no flash. */
(function(){
  var v = 'void';
  try { v = localStorage.getItem('kumo-theme') || 'void'; } catch(e) {}
  if (['void','glass','web','carbon'].indexOf(v) === -1) v = 'void';
  document.documentElement.setAttribute('data-v', v);
})();
</script>
</head>
<body>

<div class="hdr" style="align-items:center">
  <div style="display:flex;align-items:center;gap:18px;flex:1">
    <pre class="kumo-logo">██╗  ██╗██╗   ██╗███╗   ███╗ ██████╗
██║ ██╔╝██║   ██║████╗ ████║██╔═══██╗
█████╔╝ ██║   ██║██╔████╔██║██║   ██║
██╔═██╗ ██║   ██║██║╚██╔╝██║██║   ██║
██║  ██╗╚██████╔╝██║ ╚═╝ ██║╚██████╔╝
╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝ ╚═════╝</pre>
    <div style="display:flex;flex-direction:column;gap:4px;border-left:1px solid var(--border);padding-left:18px">
      <div style="font-size:11px;color:var(--text2);font-family:var(--font-mono)">蜘蛛 · web recon · osint · breach intel</div>
      <div style="display:flex;gap:6px">
        <span class="logo-ver">v__VERSION__</span>
        <span class="logo-ver" id="hdrModCount" style="background:transparent;border-color:var(--border)">modules</span>
        <span class="logo-ver" style="background:transparent;border-color:var(--border)">no key needed</span>
      </div>
    </div>
  </div>
  <div class="theme-pick" role="group" aria-label="Dashboard theme">
    <span class="theme-lbl">theme</span>
    <button class="theme-dot td-void"   data-theme="void"   title="Void"       aria-label="Void theme"        aria-pressed="true"></button>
    <button class="theme-dot td-glass"  data-theme="glass"  title="Void Glass" aria-label="Void Glass theme"  aria-pressed="false"></button>
    <button class="theme-dot td-web"    data-theme="web"    title="Web 蜘蛛"    aria-label="Web theme"         aria-pressed="false"></button>
    <button class="theme-dot td-carbon" data-theme="carbon" title="Carbon"     aria-label="Carbon theme"      aria-pressed="false"></button>
  </div>
  <div class="hdr-timer" id="hdrTimer"><span class="t-dot"></span><span>elapsed</span> <b id="hdrTimerVal">0.0s</b></div>
  <span class="hdr-right" id="hdrStat"></span>
</div>

<div class="search-bar">
  <span class="search-hint">❯</span>
  <div class="search-wrap">
    <input id="domInput" type="text" placeholder="Enter target domain — e.g. example.com" autocomplete="off" spellcheck="false">
  </div>
  <button class="btn btn-reset" id="resetBtn" onclick="resetScan()" title="Clear everything, ready for another domain">↺ RESET</button>
  <button class="btn btn-scan" id="scanBtn" onclick="startScan(false)"><span id="scanBtnTxt">SCAN</span></button>
  <button class="btn btn-fast" id="fastBtn" onclick="startScan(true)">⚡ FAST</button>
  <button class="btn btn-http" id="httpBtn" onclick="toggleHttpPanel()" aria-expanded="false" aria-controls="httpPanel">⚙ HTTP</button>
  <button class="btn btn-stop" id="stopBtn" onclick="stopOrContinue()"><span class="stop-ico"></span> STOP</button>
</div>

<div class="http-panel" id="httpPanel">
  <div class="http-field">
    <label for="uaSelect">USER-AGENT</label>
    <select id="uaSelect" onchange="onHttpChange()"></select>
    <input id="uaCustom" type="text" placeholder="Custom User-Agent string" autocomplete="off" spellcheck="false" oninput="onHttpChange()" hidden>
    <span class="http-note" id="uaPreview"></span>
  </div>
  <div class="http-field">
    <label for="hdrInput">CUSTOM HEADERS</label>
    <textarea id="hdrInput" placeholder="Cookie: session=abc123&#10;Authorization: Bearer eyJ...&#10;X-Bug-Bounty: researcher" spellcheck="false" oninput="onHttpChange()"></textarea>
    <span class="http-note" id="hdrNote">One "Name: value" per line. Sent only to the target and its subdomains.</span>
  </div>
  <div class="http-field small">
    <label for="proxyInput">PROXY</label>
    <input id="proxyInput" type="text" placeholder="http://127.0.0.1:8080" autocomplete="off" spellcheck="false" oninput="onHttpChange()">
    <span class="http-note" id="proxyNote">Burp, ZAP or socks5h://. Target traffic only.</span>
  </div>
  <div class="http-field small">
    <label for="rateInput">RATE (REQ/S)</label>
    <input id="rateInput" type="number" min="0" step="0.5" placeholder="unlimited" oninput="onHttpChange()">
    <span class="http-note">Per host, in-scope requests only.</span>
  </div>
</div>

<div class="pill-bar" id="pillBar">
  <span class="pill-lbl">MODULES</span>
  <span class="pill-ctrls">
    <span class="pill-count"><b id="activeCount">0</b>/<span id="totalModCount">0</span> active</span>
    <button class="pill-ctrl" id="ctrlAll" onclick="selectAllPills(true)">all</button>
    <button class="pill-ctrl" id="ctrlNone" onclick="selectAllPills(false)">none</button>
    <button class="pill-ctrl danger" id="ctrlReset" onclick="resetScan()">reset</button>
  </span>
</div>
<div class="prog" id="prog"><div class="prog-fill" id="progFill"></div></div>
<div class="status" id="statusBar">
  <div class="s-dot" id="sDot"></div>
  <span class="s-txt" id="sTxt">Ready</span>
  <span class="s-elapsed" id="sElapsed"></span>
  <div class="s-counts" id="sCounts"></div>
  <span class="s-cancel" id="sCancel" onclick="stopOrContinue()">■ stop</span>
  <span class="s-export" id="sReport" onclick="generateReport()" style="color:var(--green);border-color:rgba(61,220,132,.35)">📄 report</span>
  <span class="s-export" id="sExport" onclick="exportResults()">↓ json</span>
</div>

<div class="summary" id="summaryBar"></div>

<div class="hostnav" id="hostNav" hidden>
  <div class="hn-head">
    <span class="hn-title">🕸️ SUBDOMAINS</span><span id="hnCount"></span><span id="hnProg" aria-live="polite"></span>
    <input id="hnFilter" type="search" placeholder="filter…" aria-label="Filter subdomains" oninput="renderHostNav()">
    <button class="hn-btn" id="hnAll" type="button" onclick="sweepRest()"></button>
    <button class="hn-btn" id="hnFold" type="button" onclick="foldNav()" aria-controls="hnTabs"></button>
  </div>
  <div class="hn-row">
    <button class="hn-btn" type="button" aria-label="Previous subdomain" onclick="stepHost(-1)">◀</button>
    <div class="hn-tabs" id="hnTabs" role="tablist" aria-label="Subdomains"></div>
    <button class="hn-btn" type="button" aria-label="Next subdomain" onclick="stepHost(1)">▶</button>
  </div>
</div>

<div class="toast-wrap" id="toastWrap" role="status" aria-live="polite"></div>

<div class="cmp-overlay" id="cmpOverlay" onclick="if(event.target===this)closeCompletionModal()">
  <div class="cmp-modal" role="dialog" aria-modal="true">
    <button class="cmp-x" onclick="closeCompletionModal()" aria-label="Close">×</button>
    <div class="cmp-check">✓</div>
    <div class="cmp-title">Scan complete</div>
    <div class="cmp-sub" id="cmpSub"></div>
    <div class="cmp-stats" id="cmpStats"></div>
    <div class="cmp-actions">
      <button class="cmp-btn cmp-primary" onclick="generateReport(); closeCompletionModal();">📄 Generate report</button>
      <button class="cmp-btn cmp-ghost" onclick="exportResults();">↓ Export JSON</button>
      <button class="cmp-btn cmp-ghost" onclick="closeCompletionModal()">Dismiss</button>
    </div>
  </div>
</div>

<div class="main-layout" id="mainLayout">

  <!-- LEFT: scan cards in logical order -->
  <div class="scan-grid" id="scanGrid">
    <div class="welcome" id="welcome">
      <div class="welcome-icon">☠️</div>
      <div class="welcome-sub">Enter a domain to start reconnaissance.<br>Cards stream in as each module completes.<br>Try <code>example.com</code> or <code>target.org</code></div>
    </div>
  </div>

  <!-- RIGHT: sticky dorks + osint panel -->
  <div class="right-panel" id="rightPanel">

    <div style="padding-bottom:12px;margin-bottom:4px;border-bottom:1px solid var(--border)">
      <div class="right-section-title">🧰 <span>More tools</span></div>
      <a href="https://github.com/karim852/kumo-recon-browser-extension" target="_blank" rel="noopener"
         style="display:block;text-decoration:none;border:1px solid var(--border2);border-left:3px solid var(--accent, var(--cyan));border-radius:6px;padding:9px 10px;margin-bottom:7px">
        <div style="font-weight:700;font-size:11.5px;color:var(--text)">🕸 Kumo Recon <span style="color:var(--text3);font-weight:400">· browser extension</span></div>
        <div style="font-size:10.5px;color:var(--text2);margin-top:3px">Recon any site you are on. One click, no install, nothing touches the target.</div>
      </a>
      <a href="https://github.com/karim852/Kage-DFIR-toolkit" target="_blank" rel="noopener"
         style="display:block;text-decoration:none;border:1px solid rgba(227,179,65,.35);border-left:3px solid var(--yellow);border-radius:6px;padding:9px 10px;background:rgba(227,179,65,.05)">
        <div style="font-weight:700;font-size:11.5px;color:var(--yellow)">🌑 Kage 影 <span style="color:var(--text3);font-weight:400">· DFIR toolkit</span></div>
        <div style="font-size:10.5px;color:var(--text2);margin-top:3px">Is your machine actually clean? Triage a Windows host and find out.</div>
      </a>
      <a href="https://github.com/karim852/KAMSTRIKE" target="_blank" rel="noopener"
         style="display:block;text-decoration:none;border:1px solid rgba(248,81,73,.35);border-left:3px solid var(--red);border-radius:6px;padding:9px 10px;margin-top:7px;background:rgba(248,81,73,.05)">
        <div style="font-weight:700;font-size:11.5px;color:var(--red)">📷 KAMSTRIKE <span style="color:var(--text3);font-weight:400">· IP camera / CCTV framework</span></div>
        <div style="font-size:10.5px;color:var(--text2);margin-top:3px">Scan and test IP cameras, NVRs and DVRs you are allowed to audit.</div>
      </a>
      <a href="https://github.com/karim852/HardenAudit-Windows" target="_blank" rel="noopener"
         style="display:block;text-decoration:none;border:1px solid rgba(88,166,255,.35);border-left:3px solid var(--cyan);border-radius:6px;padding:9px 10px;margin-top:7px;background:rgba(88,166,255,.05)">
        <div style="font-weight:700;font-size:11.5px;color:var(--cyan)">🛡 HardenAudit <span style="color:var(--text3);font-weight:400">· Windows</span></div>
        <div style="font-size:10.5px;color:var(--text2);margin-top:3px">Check a Windows host against hardening baselines and get a report.</div>
      </a>
      <a href="https://github.com/karim852/HardenAudit-Linux" target="_blank" rel="noopener"
         style="display:block;text-decoration:none;border:1px solid rgba(61,220,132,.35);border-left:3px solid var(--green);border-radius:6px;padding:9px 10px;margin-top:7px;background:rgba(61,220,132,.05)">
        <div style="font-weight:700;font-size:11.5px;color:var(--green)">🐧 HardenAudit <span style="color:var(--text3);font-weight:400">· Linux</span></div>
        <div style="font-size:10.5px;color:var(--text2);margin-top:3px">The same hardening audit for Linux servers.</div>
      </a>
    </div>

    <div style="padding-bottom:12px;margin-bottom:4px;border-bottom:1px solid var(--border)">
      <div class="right-section-title">🎯 <span>Bug Bounty</span> <span class="badge b-info">newest targets</span>
        <button class="bb-re" type="button" onclick="loadBounty(true)" title="Refresh" aria-label="Refresh the bug bounty list">↻</button></div>
      <div class="bb-tabs" id="bbTabs"></div>
      <div id="bbPanel"><div style="color:var(--text3);font-size:11px;text-align:center;padding:14px 0">Loading the newest targets…</div></div>
    </div>

    <div>
      <div class="right-section-title">🔍 <span>Google Dorks</span> <span class="badge b-info" style="margin-left:auto">61 queries</span></div>
      <div style="color:var(--text3);font-size:10px;margin-bottom:10px;font-family:'JetBrains Mono',monospace">Click any query to search ·</div>
      <div id="dorksPanel"><div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">Run a scan to generate dorks</div></div>
    </div>
    <div style="border-top:1px solid var(--border);padding-top:12px;margin-top:4px">
      <div class="right-section-title">🔗 <span>OSINT Platform Links</span> <span class="badge b-purple" style="margin-left:auto">26 tools</span></div>
      <div id="osintPanel"><div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">Run a scan to generate links</div></div>
    </div>

  </div>

</div>

<script>
const MODULES = __MODULES_JSON__;
const DEFAULT_OFF = new Set(__DEFAULT_OFF_JSON__);   // off until picked: the live subdomain sweep
const PILL_LABELS = {
  'js_secrets':    'js secrets',
  'content_intel': 'content intel',
  'http_inspect':  'http inspector',
  'api_fuzzer':    'api fuzzer',
  'favicon':       'favicon',
  'cloud_buckets': 'cloud buckets',
  'nuclei':        'vuln scanner',
  'email_harvest': 'email harvest',
  'breachintel':   'breach intel',
  'wafw00f':       'waf',
  'subdomains':    'subdomains',
  'cms':           'cms deep scan',
  'panels':        'control panels',
  'takeover':      'takeover',
  'surface':       'subdomain sweep',
  'origin':        'origin ip',
  '2shell':        '2shell',
};

// ── Logical scan order ──
const SCAN_ORDER = [
  'screenshot',
  'dns','geo','whois',
  'ssl','headers','wafw00f','ports',
  'whatweb','robots','endpoints','cms','panels',
  'nuclei','2shell','shodan','censys',
  'subdomains','brute','takeover','surface','origin','wayback',
  'breachintel','email_harvest',
  'js_secrets','content_intel','http_inspect','api_fuzzer',
  'favicon','cloud_buckets',
  'dorks','osint'
];

const ICONS = {
  screenshot:'🏢',email_harvest:'📧',dns:'📡',whois:'🌐',ssl:'🔒',subdomains:'🗺️',
  headers:'🛡️',ports:'🚪',whatweb:'🕵️',wafw00f:'🧱',
  nuclei:'🔓',shodan:'🔭',censys:'🔬',breachintel:'💀',endpoints:'🔓',
  geo:'📍',robots:'🤖',wayback:'📚',brute:'🔨',dorks:'🔍',osint:'🔗',
  cms:'🧩',panels:'🎛️',takeover:'🏴',surface:'🕸️',origin:'🎯','2shell':'🐚'
};
const SLOW = new Set(['wayback','brute','subdomains','screenshot','email_harvest','nuclei','cloud_buckets','takeover','surface']);

let activeModules = new Set(Object.keys(MODULES).filter(m => !DEFAULT_OFF.has(m)));
let scanning = false, completedCount = 0, totalCount = 0, errorCount = 0;
let currentDomain = '';
let paused = false;          // stopped, and CONTINUE can go on
let starting = null;       // the request that starts a scan, while it is on its way
let runId = null;          // the scan on screen, running or finished, as the server knows it
let scanTimer = null;      // interval handle for the live elapsed clock
let scanStartTs = 0;
let runningSet = new Set(); // modules still in-flight

const pillBar   = document.getElementById('pillBar');
const pillCtrls = pillBar.querySelector('.pill-ctrls');
const scanGrid  = document.getElementById('scanGrid');
const prog      = document.getElementById('prog');
const progFill  = document.getElementById('progFill');
const statusBar = document.getElementById('statusBar');
const sDot      = document.getElementById('sDot');
const sTxt      = document.getElementById('sTxt');
const sCounts   = document.getElementById('sCounts');
const sElapsed  = document.getElementById('sElapsed');
const sCancel   = document.getElementById('sCancel');
const sExport   = document.getElementById('sExport');
const sReport   = document.getElementById('sReport');
const hdrTimer  = document.getElementById('hdrTimer');
const hdrTimerVal = document.getElementById('hdrTimerVal');
const summaryBar= document.getElementById('summaryBar');

// Build module pills in scan order (inserted BEFORE the control cluster)
[...SCAN_ORDER, ...Object.keys(MODULES).filter(m=>!SCAN_ORDER.includes(m))].forEach(id => {
  if (!MODULES[id]) return;
  const p = document.createElement('div');
  p.className = activeModules.has(id) ? 'pill on' : 'pill'; p.textContent = PILL_LABELS[id]||id; p.dataset.id = id;
  p.title = MODULES[id] + (DEFAULT_OFF.has(id) ? ' (off by default: click to scan the live subdomains too, each in its own tab)' : '');
  p.onclick = () => {
    if (scanning) return;
    activeModules.has(id) ? (activeModules.delete(id), p.classList.remove('on')) : (activeModules.add(id), p.classList.add('on'));
    updateActiveCount();
  };
  pillBar.insertBefore(p, pillCtrls);
});
document.getElementById('totalModCount').textContent = Object.keys(MODULES).length;
document.getElementById('hdrModCount').textContent = Object.keys(MODULES).length + ' modules';
updateActiveCount();

function updateActiveCount(){
  document.getElementById('activeCount').textContent = activeModules.size;
}

function selectAllPills(on){
  if (scanning) return;
  pillBar.querySelectorAll('.pill').forEach(p=>{
    const id=p.dataset.id;
    if(on){ activeModules.add(id); p.classList.add('on'); }
    else { activeModules.delete(id); p.classList.remove('on'); }
  });
  updateActiveCount();
}

function getPill(id){ return pillBar.querySelector(`[data-id="${id}"]`); }
function setPill(id, cls){ const p=getPill(id); if(p){p.classList.remove('on','running','done');p.classList.add(cls);} }
function escH(s){ return s?String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'):''; }
function fmtBytes(n){ if(n===''||n===undefined||n===null) return '—'; n=Number(n); if(isNaN(n)) return '—'; if(n<1024) return n+' B'; if(n<1048576) return (n/1024).toFixed(1)+' KB'; return (n/1048576).toFixed(2)+' MB'; }
function kv(k,v){ return `<div class="kv"><span class="kv-k">${k}</span><span class="kv-v">${v}</span></div>`; }

const SEV_RANK={critical:0,high:1,medium:2,low:3,info:4};
function intelChips(f){
  let h='';
  if(f.kev) h+=` <span class="badge b-kev" title="CISA Known Exploited Vulnerabilities">KEV${f.kev_ransomware?' · ransomware':''}</span>`;
  if(typeof f.epss==='number') h+=` <span class="badge b-epss" title="FIRST EPSS: probability of exploitation in 30 days">EPSS ${(f.epss*100).toFixed(1)}%</span>`;
  return h;
}
function findingRows(list){
  const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--green)',info:'var(--cyan)'};
  let h='<table class="tbl"><tbody>';
  (list||[]).slice().sort((a,b)=>(SEV_RANK[a.severity]??5)-(SEV_RANK[b.severity]??5)).forEach(f=>{
    h+=`<tr><td style="color:${sc[f.severity]||'var(--text)'};font-weight:700;font-size:9px;width:64px">${escH((f.severity||'').toUpperCase())}</td><td style="font-size:11px">${escH(f.name||'')}${f.cve?` <a href="https://nvd.nist.gov/vuln/detail/${escH(f.cve)}" target="_blank" rel="noopener" class="badge b-fail" style="font-size:8px">${escH(f.cve)}</a>`:''}${intelChips(f)}${f.detail?`<div style="font-size:9.5px;color:var(--text2);margin-top:2px">${escH(f.detail)}</div>`:''}</td></tr>`;});
  return h+'</tbody></table>';
}
/* Sections added under existing cards for data the backend now returns. */
function v3Extras(id, data){
  if(!data||data.error) return '';
  let h='';
  if(id==='dns'){
    const spf=(data.email_security||{}).spf||{};
    if(spf.lookups!==undefined||data.dnssec){h+='<div class="sec">Records health</div>';
      if(spf.lookups!==undefined) h+=kv('SPF lookups',`<span class="${spf.lookups>10?'c-red':'c-green'}">${spf.lookups} / 10</span>`);
      if(data.dnssec) h+=kv('DNSSEC',`<span class="${data.dnssec.state==='signed'?'c-green':'c-yellow'}">${escH(data.dnssec.state)}</span>`);
      (data.zone_transfer||[]).forEach(z=>h+=kv('AXFR '+escH(z.ns),z.allowed?`<span class="c-red">ALLOWED · ${z.records} records</span>`:'<span class="c-green">refused</span>'));}
    if((data.findings||[]).length) h+=findingRows(data.findings);
  }
  if(id==='js_secrets'){
    (data.firebase||[]).forEach(f=>h+=`<div class="alert ${f.state==='open'?'a-red':'a-green'}" style="margin-top:6px;font-size:11px">Firebase <b>${escH(f.host)}</b>: ${escH(f.state)}${f.keys&&f.keys.length?` · keys: ${escH(f.keys.slice(0,8).join(', '))}`:''}</div>`);
    if((data.source_maps||[]).length){h+='<div class="sec">Source maps</div>';data.source_maps.forEach(m=>h+=`<div class="mono" style="font-size:10px;padding:2px 0"><a href="${escH(m.url)}" target="_blank" rel="noopener" class="c-cyan">${escH(m.url.split('/').pop())}</a> <span class="c-dim">${m.files} files${m.has_source?' · original source included':''}</span></div>`);}
    if(data.note) h+=`<div class="c-dim" style="font-size:10px;margin-top:6px">${escH(data.note)}</div>`;
  }
  if(id==='cms'&&data.latest_version){h+=kv('Latest release',`<span class="mono">${escH(data.latest_version)}</span>`);}
  if(id==='panels'&&(data.service_hosts||[]).length){h+='<div class="sec">cPanel service hosts</div>';data.service_hosts.forEach(s=>h+=kv(escH(s.host),`<span class="mono">${escH(s.ip)}</span> ${s.origin_exposed?'<span class="badge b-warn">bypasses CDN</span>':s.behind_cdn?'<span class="badge b-info">behind CDN</span>':''}`));}
  if(id==='cloud_buckets'&&(data.referenced||[]).length){h+='<div class="sec">Buckets the site uses</div><div class="chips-row">'+data.referenced.slice(0,20).map(r=>`<span class="tag">${escH(r.provider)} · ${escH(r.bucket)}</span>`).join('')+'</div>';}
  if(id==='subdomains'&&(data.deep_zones||[]).length){h+='<div class="sec">Zones opened (subdomains of subdomains)</div><table class="tbl"><thead><tr><th>Zone</th><th>Why</th><th>Found</th><th>New</th></tr></thead><tbody>'+data.deep_zones.map(z=>`<tr><td class="mono" style="font-size:10.5px">${escH(z.zone)}${z.level>1?' <span class="badge b-dim">level '+escH(z.level)+'</span>':''}${z.wildcard?' <span class="badge b-warn">wildcard</span>':''}</td><td style="font-size:10px;color:var(--text3)">${escH((z.reasons||[]).join(', '))}</td><td>${escH(z.found)}</td><td>${z.new?'<b class="c-green">+'+escH(z.new)+'</b>':'0'}</td></tr>`).join('')+'</tbody></table>';}
  if(id==='subdomains'&&data.wildcard_detected){h=`<div class="alert a-yellow" style="font-size:11px;margin-bottom:6px">Wildcard DNS: names resolving to ${escH((data.wildcard_ips||[]).slice(0,4).join(', '))} are flagged and left out of the counts.</div>`+h;}
  return h;
}

function getBadges(id, data) {
  if (data.error) return `<span class="badge b-fail">ERROR</span>`;
  const b = [];
  if (id==='headers'&&data.grade){const gc={A:'b-pass',B:'b-info',C:'b-warn',D:'b-warn',F:'b-fail'}[data.grade]||'b-fail';b.push(`<span class="badge ${gc}">${escH(data.grade)} · ${Math.round(data.score||0)}%</span>`);}
  if (id==='ports'&&data.open?.length) b.push(`<span class="badge b-info">${data.open.length} open</span>`);
  if (id==='takeover'||id==='surface'||id==='origin'||id==='2shell'){
    const c=data.severity_counts||{};const n=(data.findings||[]).length;
    if(c.critical) b.push(`<span class="badge b-fail">${c.critical} critical</span>`);
    else if(c.high) b.push(`<span class="badge b-fail">${c.high} high</span>`);
    else if(c.medium) b.push(`<span class="badge b-warn">${c.medium} medium</span>`);
    else if(n) b.push(`<span class="badge b-info">${n}</span>`);
    else b.push('<span class="badge b-pass">clear</span>');
  }
  if (data.cve_intel){
    const kev=Object.values(data.cve_intel).filter(x=>x.kev).length;
    if(kev) b.push(`<span class="badge b-kev" title="On the CISA Known Exploited Vulnerabilities catalog">${kev} KEV</span>`);
  }
  if (id==='panels'){
    const n=(data.panels||[]).length;
    if(n) b.push(`<span class="badge b-fail">${n} panel${n>1?'s':''}</span>`);
    else b.push('<span class="badge b-info">none</span>');
  }
  if (id==='cms'){
    if(data.cms){
      b.push(`<span class="badge b-purple">${escH(data.cms_name||data.cms)}${data.version?' '+escH(data.version):''}</span>`);
      const c=data.severity_counts||{};
      if(c.critical) b.push(`<span class="badge b-fail">${c.critical} critical</span>`);
      else if(c.high) b.push(`<span class="badge b-warn">${c.high} high</span>`);
    } else if((data.not_deep_scanned||[]).length){
      // identified, but not deep-scanned -- "no CMS" would be a wrong summary
      b.push(`<span class="badge b-purple">${escH(data.not_deep_scanned[0])}</span>`);
      b.push('<span class="badge b-warn">no deep checks</span>');
    } else b.push('<span class="badge b-info">no CMS</span>');
  }
  if (id==='subdomains'){b.push(`<span class="badge b-info">${data.total||0} found</span>`);if(data.alive_count)b.push(`<span class="badge b-pass">${data.alive_count} alive</span>`);if(data.ct_total)b.push(`<span class="badge b-purple">${data.ct_total} CT</span>`);if(data.deep_new)b.push(`<span class="badge b-pass">+${data.deep_new} deep</span>`);}
  if (id==='brute'&&data.found?.length) b.push(`<span class="badge b-info">${data.found.length} found</span>`);
  if (id==='ssl'&&data.days_left!==undefined) b.push(`<span class="badge ${data.days_left<30?'b-fail':data.days_left<90?'b-warn':'b-pass'}">${data.days_left<0?'EXPIRED':data.days_left+'d left'}</span>`);
  if (id==='shodan'){const s=data.summary||{};if(s.total_cves)b.push(`<span class="badge b-fail">${s.total_cves} CVEs</span>`);if(s.total_ports)b.push(`<span class="badge b-info">${s.total_ports} ports</span>`);}
  if (id==='wafw00f'){const hi=(data.detected||[]).filter(d=>d.kind!=='edge'&&(d.confidence==='high'||d.confidence==='medium'));b.push(hi.length?`<span class="badge b-warn">${escH(hi[0].waf)}</span>`:data.waf_found===false?`<span class="badge b-info">NO WAF</span>`:`<span class="badge b-info">${(data.detected||[]).length} hits</span>`);}
  if (id==='nuclei'){const c=data.severity_counts||{};if(c.critical)b.push(`<span class="badge b-fail">${c.critical} CRIT</span>`);if(c.high)b.push(`<span class="badge b-warn">${c.high} HIGH</span>`);if(!c.critical&&!c.high&&data.total===0)b.push(`<span class="badge b-pass">CLEAN</span>`);}
  if (id==='endpoints'){const c=data.severity_counts||{};if(c.critical)b.push(`<span class="badge b-fail">${c.critical} CRIT</span>`);if(c.high)b.push(`<span class="badge b-warn">${c.high} HIGH</span>`);if(data.total_found===0)b.push(`<span class="badge b-pass">NONE FOUND</span>`);}
  if (id==='whatweb'&&data.total_detected) b.push(`<span class="badge b-purple">${data.total_detected} techs</span>`);
  if (id==='censys'){const s=data.summary||{};b.push(`<span class="badge b-info">${s.ips_found||0} IPs</span>`);if(s.certs_found)b.push(`<span class="badge b-info">${s.certs_found} certs</span>`);}
  if (id==='geo'&&data.country) b.push(`<span class="badge b-info">${data.country_code||data.country}</span>`);
  if (id==='breachintel'){const S=data.sources||{},hr=S.hudsonrock||{},n=(data.emails||[]).filter(e=>(e.hudsonrock||{}).compromised===true||(e.breaches||{}).names?.length||(e.projectdiscovery||{}).total||e.comb_password).length;
    if(hr.total_employees) b.push(`<span class="badge b-fail">${hr.total_employees} employees infected</span>`);
    if(n) b.push(`<span class="badge b-warn">${n} email${n>1?'s':''} leaked</span>`);
    if(!hr.total_employees&&!n) b.push(/^error/.test(hr.status||'')?'<span class="badge b-warn">not checked</span>':(S.projectdiscovery||{}).employees?`<span class="badge b-warn">${S.projectdiscovery.employees} leaked</span>`:'<span class="badge b-pass">nothing found</span>');}
  if (id==='dns'&&data.email_security){const es=data.email_security;const dm=es.dmarc||{};
    // "not determined" is not the same as "absent": a failed lookup, or a
    // policy inherited from the organisational domain, must not read as NO DMARC.
    b.push(dm.found?`<span class="badge b-pass">DMARC ${dm.inherited?'INHERITED':'OK'}</span>`
          :dm.lookup_failed?`<span class="badge b-info">DMARC ?</span>`
          :`<span class="badge b-warn">NO DMARC</span>`);}
  if (id==='screenshot'&&data.data) b.push(`<span class="badge b-pass">CAPTURED</span>`);
  return b.join('');
}

function renderSkeleton(){return`<div class="sk sk-title"></div><div class="sk sk-line" style="margin-top:8px"></div><div class="sk sk-short"></div>`;}

/* Leaked login pages: the same page with and without its last slash is one line, and tokens in the path are cut. */
function leakUrls(list, n, col){
  const sum=new Map();
  (list||[]).forEach(u=>{const k=String(u.url||u).split('?')[0].replace(/\/+$/,'').split('/').map((p,i)=>i>2&&p.length>40?p.slice(0,12)+'…':p).join('/');
    sum.set(k,(sum.get(k)||0)+(Number(u.occurrence||u.count)||1));});
  const rows=[...sum].sort((a,b)=>b[1]-a[1]);
  if(!rows.length) return '';
  return '<table class="tbl"><thead><tr><th>URL</th><th>Hits</th></tr></thead><tbody>'+rows.slice(0,n).map(([u,c])=>`<tr><td class="mono ${col}" style="font-size:10px;word-break:break-all">${escH(u)}</td><td class="c-dim" style="font-size:10px">${c}</td></tr>`).join('')
    +(rows.length>n?`<tr><td colspan="2" class="c-dim" style="font-size:10px">+${rows.length-n} more in the JSON</td></tr>`:'')+'</tbody></table>';
}
const biTiles=l=>'<div class="stat-row" style="margin-bottom:8px">'+l.map(([v,c,t])=>`<div class="stat-box"><div class="stat-n ${c}">${Number(v||0).toLocaleString('en-US')}</div><div class="stat-l">${t}</div></div>`).join('')+'</div>';
/* Every company address found: Hudson Rock, ProjectDiscovery, then known breaches. "not found" is about that source only. */
function breachEmails(data){
  const list=data.emails||[], bad=list.filter(e=>(e.hudsonrock||{}).compromised===true);
  let h=`<div class="sec" style="color:var(--${bad.length?'red':'cyan'})">4 · ☠ Emails — ${list.length} found, ${bad.length} infected</div>`;
  if(!list.length) return h+'<div class="c-dim" style="font-size:11px">No company address found on the site, in open sources or in COMB</div>';
  bad.forEach(e=>{const st=e.hudsonrock;
    h+=`<div class="alert a-red" style="margin-bottom:5px;padding:6px 10px;display:block">
      <div style="font-weight:700;font-size:11px;font-family:monospace;overflow-wrap:anywhere">${escH(e.email)} <span class="badge b-fail" style="margin-left:6px">☠ INFECTED</span></div>
      <div style="font-size:10px;color:var(--text2);margin-top:5px;line-height:1.9;overflow-wrap:anywhere">
        ${st.date_compromised?`📅 <b style="color:var(--yellow)">${escH(st.date_compromised)}</b>&nbsp; `:''}${st.computer_name?`💻 <b>${escH(st.computer_name)}</b>&nbsp; `:''}${st.operating_system?`🖥 ${escH(st.operating_system)}`:''}
        ${st.malware_path?`<br>🦠 <span style="font-family:monospace;font-size:9px;color:var(--orange)">${escH(st.malware_path)}</span>`:''}
        ${(st.antiviruses||[]).length?`<br>🛡 AV: <span style="color:var(--text3)">${st.antiviruses.map(escH).join(' · ')}</span>`:''}
        ${(st.top_passwords||[]).length?`<br>🔑 Passwords: ${st.top_passwords.map(p=>`<span style="color:var(--yellow);font-family:monospace">${escH(p)}</span>`).join(' · ')}`:''}
        ${st.total_corporate_services||st.total_user_services?`<br>🏢 <b>${escH(String(st.total_corporate_services||0))}</b> corp stolen · 👤 <b>${escH(String(st.total_user_services||0))}</b> personal`:''}</div></div>`;});
  const link=(u,t,title)=>/^https:\/\//.test(u||'')?`<a href="${escH(u)}" target="_blank" rel="noopener noreferrer" class="c-cyan" title="${title}">${t}</a>`:'';
  const tag=(c,t)=>`<span class="badge ${c}">${escH(t)}</span>`, none=tag('b-pass','not found');
  const names=l=>`<div class="c-yellow" style="font-size:10px;margin-top:3px">${escH(l.slice(0,6).join(', '))}${l.length>6?` +${l.length-6}`:''}</div>`;
  const hrCell=e=>{const r=e.hudsonrock||{};
    return (r.compromised===true?tag('b-fail','INFECTED'):r.compromised===false?none:tag('b-warn',String(r.status||'unknown').replace('_',' ')))+' '+link((e.links||{}).hudsonrock,'↗','Open the Hudson Rock answer');};
  const pdCell=e=>{const p=e.projectdiscovery||{};
    return (p.status!=='ok'?tag('b-warn',p.status||'not checked'):p.total?tag('b-fail',`${p.total} leak${p.total>1?'s':''}`):none)+' '+link((e.links||{}).projectdiscovery,'↗','Open the ProjectDiscovery answer')
      +(p.total&&p.last_leak?`<div class="c-red" style="font-size:10px;margin-top:3px">${escH(p.last_leak)}</div>`:'');};
  const pdMore=e=>{const p=e.projectdiscovery||{}; if(!p.total||!(p.sites?.length||p.passwords?.length)) return '';
    return `<tr><td colspan="5" style="font-size:10px;line-height:1.8;padding-top:0;overflow-wrap:anywhere">${p.sites?.length?`🌐 <span class="c-yellow">${escH(p.sites.join(' · '))}</span>`:''}${p.passwords?.length?` &nbsp;🔑 <span class="pw">${escH(p.passwords.join(' · '))}</span>`:''}</td></tr>`;};
  const brCell=e=>{const b=e.breaches||{},l=b.names||[],comb=e.comb_password?' '+tag('b-fail','COMB'):'';
    return l.length?tag('b-fail',`${l.length} breach${l.length>1?'es':''}`)+comb+names(l):comb&&b.status==='ok'?comb:(b.status==='ok'?none:tag('b-warn',b.status||'not checked'))+comb;};
  const hibpCell=e=>{const r=e.hibp||{},u=(e.links||{}).hibp;
    if(r.status==='ok') return (r.breaches?.length?tag('b-fail',r.breaches.length):none)+' '+link(u,'↗','Open on Have I Been Pwned');
    return (r.status&&r.status!=='needs a key'?tag('b-warn',r.status)+' ':'')+link(u,'check&nbsp;↗','Open this address on Have I Been Pwned in your browser');};
  const weight=e=>((e.hudsonrock||{}).compromised===true?1000:0)+((e.breaches||{}).names?.length||0)*2+((e.projectdiscovery||{}).total?20:0)+(e.comb_password?1:0);
  h+='<div class="tbl-scroll"><table class="tbl"><thead><tr><th>Email</th><th>Hudson Rock</th><th>Project Discovery</th><th>Breaches</th><th>HIBP</th></tr></thead><tbody>'
    +list.slice().sort((a,b)=>weight(b)-weight(a)||a.email.localeCompare(b.email))
      .map(e=>`<tr><td class="mono c-cyan" style="font-size:10.5px;word-break:break-all">${escH(e.email)}</td><td style="font-size:10px;white-space:nowrap">${hrCell(e)}</td><td style="font-size:10px">${pdCell(e)}</td><td style="font-size:10px">${brCell(e)}</td><td style="font-size:10px">${hibpCell(e)}</td></tr>${pdMore(e)}`).join('')
    +'</tbody></table></div>';
  const src=[...new Set(list.flatMap(e=>(e.breaches||{}).sources||[]))];
  return h+`<div class="c-dim" style="font-size:10px;margin-top:4px">Breaches: ${escH(src.join(' and ')||'no answer')}. HIBP can know more${list.some(e=>(e.hibp||{}).status==='needs a key')?': click check, or set HIBP_API_KEY to fill it in':''}.</div>`;
}

function renderContent(id, data) {
  if (data.error) return `<div class="alert a-red">⚠ ${escH(data.error)}</div>`;
  switch(id){
  case 'screenshot':{
    let h='';
    // Logo + title row
    if(data.logo_url||data.favicon_url){
      h+=`<div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">
        <img src="${escH(data.logo_url||data.favicon_url)}"
             onerror="this.src='${escH(data.favicon_url||'')}';this.onerror=null"
             style="width:48px;height:48px;border-radius:8px;object-fit:contain;background:var(--bg3);border:1px solid var(--border)">
        <div>
          <div style="font-weight:700;font-size:13px;color:var(--text)">${escH(data.title||data.url||'')}</div>
          ${data.description?`<div style="font-size:11px;color:var(--text2);margin-top:3px;line-height:1.5">${escH(data.description)}</div>`:''}
        </div>
      </div>`;
    } else if(data.title){
      h+=kv('Title', `<b>${escH(data.title)}</b>`);
    }
    if(data.description&&!data.logo_url&&!data.favicon_url) h+=kv('Description',`<span class="c-dim">${escH(data.description)}</span>`);
    h+=kv('URL',`<a href="${escH(data.url)}" target="_blank" class="c-cyan">${escH(data.url)}</a>`);
    if(data.cms) h+=kv('CMS',`<span class="badge b-purple">${escH(data.cms)}</span>`);

    // Screenshot
    if(data.data){
      h+=`<img class="screenshot-img" src="data:${escH(data.mime||'image/png')};base64,${data.data}" alt="Screenshot" style="margin-top:10px">`;
      h+=`<div class="c-dim" style="font-size:10px;margin-top:4px">Taken with ${escH(data.method||'')}${data.screenshot_note?' · '+escH(data.screenshot_note):''}</div>`;
    } else {
      h+=`<div class="alert a-yellow">${escH(data.screenshot_error||'No screenshot')}</div>`;
      (data.attempts||[]).forEach(a=>{h+=`<div class="c-dim mono" style="font-size:10px;padding:1px 4px">${escH(a)}</div>`;});
    }

    // Ransomware feed
    const rw=data.ransomware||[];
    const rwStatus=data.ransomware_status||'';
    h+='<div class="sec" style="color:var(--red)">☠ Ransomware Feed (ransomware.live)</div>';
    if(rw.length){
      rw.forEach(r=>{
        h+=`<div class="alert a-red" style="margin-bottom:6px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span style="font-weight:700;font-size:12px">${escH(r.group||'')}</span>
            ${r.country?`<span class="badge b-info" style="font-size:9px">${escH(r.country)}</span>`:''}
            <span class="c-dim" style="font-size:10px">${escH(r.date||'')}</span>
          </div>
          ${r.victim?`<div style="font-size:11px;margin-top:3px">Victim: <b>${escH(r.victim)}</b></div>`:''}
          ${r.description?`<div style="font-size:11px;margin-top:3px;color:var(--text2)">${escH(r.description)}</div>`:''}
          ${r.url?`<a href="${escH(r.url)}" target="_blank" style="font-size:10px;color:var(--yellow);margin-top:3px;display:block">View leak post ↗</a>`:''}
        </div>`;
      });
    } else {
      h+=rwStatus==='unknown'
        ?'<div class="alert a-yellow">ransomware.live did not answer, so this was not checked</div>'
        :'<div class="alert a-green">✓ No mentions found on ransomware.live</div>';
    }

    // URLhaus threat feed
    const uh=data.threat_feeds?.urlhaus||null;
    if(uh){
      h+='<div class="sec" style="color:var(--orange)">⚠ URLhaus Threat Feed</div>';
      h+=kv('Status', `<span class="c-red">${escH(uh.status||'')}</span>`);
      if(uh.urls_count) h+=kv('Malicious URLs', `<span class="c-red">${uh.urls_count}</span>`);
    }

    return h;
  }
  case 'dns':{
    let h='';
    if(data.ips?.v4?.length) h+=kv('A (IPv4)',`<span class="c-cyan mono">${data.ips.v4.join(', ')}</span>`);
    if(data.ips?.v6?.length) h+=kv('AAAA (IPv6)',`<span class="mono c-dim" style="font-size:10px">${data.ips.v6[0]}</span>`);
    if(data.records) Object.entries(data.records).forEach(([t,vals])=>{h+=kv(t,`<span class="c-dim mono" style="font-size:10px">${escH(vals.map(v=>v.length>70?v.slice(0,67)+'…':v).join(' · '))}</span>`);});
    const es=data.email_security||{};
    h+='<div class="sec">Email Security</div>';
    if(es.grade) h+=kv('Grade',`<span class="c-cyan mono">${escH(es.grade)}</span>`);
    const spf=es.spf||{};
    h+=kv('SPF',spf.found?(spf.valid?`<span class="c-green">✓ ${escH(spf.policy)}</span>`
                                    :`<span class="c-red">✗ ${escH(spf.policy)}</span>`)
                 : spf.lookup_failed?`<span class="c-yellow">⚠ Lookup failed — not determined</span>`
                                    :`<span class="c-red">✗ Not found</span>`);
    const dm=es.dmarc||{};
    h+=kv('DMARC',dm.found?(dm.valid?`<span class="c-green">✓ ${escH(dm.policy)}</span>`
                                    :`<span class="c-red">✗ ${escH(dm.policy)}</span>`)
                 : dm.lookup_failed?`<span class="c-yellow">⚠ Lookup failed — not determined</span>`
                                   :`<span class="c-red">✗ Missing — spoofing risk</span>`);
    const dk=es.dkim||{};
    // Selectors cannot be enumerated, so a miss is "not found at known
    // selectors", never proof the domain does not sign its mail.
    h+=kv('DKIM',dk.found?`<span class="c-green">✓ selector=${escH((dk.selectors_found||[dk.selector]).slice(0,4).join(', '))}</span>`
                         :`<span class="c-yellow">⚠ No key at ${dk.selectors_tried||0} known selectors</span>`);
    ['mta_sts','tls_rpt','bimi'].forEach(k=>{
      const d=es[k]||{};
      if(d.found) h+=kv(k==='mta_sts'?'MTA-STS':k==='tls_rpt'?'TLS-RPT':'BIMI',`<span class="c-green">✓ present</span>`);
    });
    ['spf','dmarc','dkim'].forEach(k=>{
      ((es[k]||{}).notes||[]).forEach(n=>{
        h+=`<div class="alert a-yellow" style="font-size:10px;padding:4px 7px;margin:3px 0">${k.toUpperCase()}: ${escH(n)}</div>`;
      });
    });
    return h;
  }
  case 'geo':{
    let h='';
    const flag=data.flag||'';
    h+=kv('IP',`<span class="c-cyan mono">${escH(data.ip)}</span>`);
    if(data.hostname) h+=kv('Hostname',`<span class="c-dim">${escH(data.hostname)}</span>`);
    h+=kv('Location',`${flag} ${escH(data.city||'')} ${escH(data.country||'')} ${data.country_code?'<span class="badge b-info" style="font-size:9px">'+data.country_code+'</span>':''}`);
    if(data.region) h+=kv('Region',escH(data.region));
    if(data.lat&&data.lon) h+=kv('Coordinates',`${data.lat}, ${data.lon}`);
    h+=kv('Timezone',escH(data.timezone||''));
    h+=kv('ISP',escH(data.isp||''));
    h+=kv('ASN',`<span class="mono c-dim">${escH(data.asn||'')}</span>`);
    h+=kv('Type',data.is_hosting?'<span class="c-yellow">Hosting / Datacenter</span>':'ISP / Business');
    return h;
  }
  case 'whois':{
    let h='';
    h+=kv('Domain',`<span class="c-cyan">${escH(data.domain)}</span>`);
    if(data.registration) h+=kv('Registered',escH(data.registration));
    if(data.expiration){const days=data.days_until_expiry;const col=days<30?'c-red':days<90?'c-yellow':'c-green';h+=kv('Expires',`<span class="${col}">${escH(data.expiration)} ${days===undefined||days===null?'':'('+days+'d)'}</span>`);}
    if(data.last_changed) h+=kv('Updated',escH(data.last_changed));
    if(data.status?.length) h+=kv('Status',`<span class="c-dim mono" style="font-size:10px">${escH(data.status.join(' · '))}</span>`);
    if(data.nameservers?.length) h+=kv('Nameservers',`<span class="c-dim">${escH(data.nameservers.slice(0,4).join(', '))}</span>`);
    if(data.entities?.length) data.entities.forEach(e=>h+=kv(e.role,escH(e.name)));
    return h;
  }
  case 'ssl':{
    let h='';
    h+=kv('Common Name',`<span class="c-cyan">${escH(data.common_name)}</span>`);
    h+=kv('Issuer',escH(data.issuer));
    h+=kv('Valid Until',escH(data.valid_until));
    if(data.days_left!==null){const d=data.days_left,col=d<0?'c-red':d<30?'c-red':d<90?'c-yellow':'c-green';h+=kv('Validity',`<span class="${col}">${d<0?`EXPIRED ${Math.abs(d)}d ago`:d+'d remaining'}</span>`);}
    h+=kv('Protocol',`<span class="${data.protocol==='TLSv1.3'?'c-green':'c-yellow'}">${escH(data.protocol)}</span>`);
    h+=kv('Cipher',`<span class="mono c-dim" style="font-size:10px">${escH(data.cipher)} (${data.cipher_bits}-bit)</span>`);
    if(data.protocols&&Object.keys(data.protocols).length){
      h+='<div class="sec">Protocols offered one by one</div><div class="chips-row">';
      Object.entries(data.protocols).forEach(([v,st])=>{const bad=st==='accepted'&&(v==='TLSv1'||v==='TLSv1.1');h+=`<span class="badge ${bad?'b-fail':st==='accepted'?'b-pass':st==='untested'?'b-info':'b-dim'}">${escH(v.replace('TLSv','TLS '))} · ${escH(st)}</span>`;});
      h+='</div>';
    }
    if(data.issues?.length){h+='<div class="sec" style="color:var(--yellow)">Issues</div>';data.issues.forEach(i=>h+=`<div class="alert ${i.severity==='high'?'a-red':'a-yellow'}" style="margin-bottom:4px;font-size:11px">${escH(i.issue)}</div>`);}
    if(data.sans?.length){h+='<div class="sec">Subject Alt Names</div>';h+=data.sans.slice(0,12).map(s=>`<span class="tag">${escH(s)}</span>`).join('')+(data.sans.length>12?`<span class="tag">+${data.sans.length-12} more</span>`:'');}
    return h;
  }
  case 'headers':{
    const gc={A:'grade-a',B:'grade-b',C:'grade-c',D:'grade-d',F:'grade-f'}[data.grade]||'grade-f';
    let h=`<div style="margin-bottom:10px"><span class="mono ${gc}" style="font-size:18px;font-weight:700">${escH(data.grade)}</span> <span class="c-dim" style="font-size:11px">· ${Math.round(data.score||0)}% · HTTP ${escH(data.status_code)} · ${escH(data.server||'')}</span></div>`;
    h+='<table class="tbl"><thead><tr><th>Header</th><th>Value</th><th></th></tr></thead><tbody>';
    (data.headers||[]).forEach(hdr=>{
      const st=hdr.status||(hdr.present?'pass':'missing');
      const bc={pass:'b-pass',weak:'b-warn',missing:'b-fail',info:'b-info'}[st]||'b-info';
      const note=hdr.issue?`<div class="c-yellow" style="font-size:9.5px;margin-top:2px">${escH(hdr.issue)}</div>`:'';
      h+=`<tr><td class="mono" style="font-size:10px;color:${hdr.present?'var(--text)':'var(--text3)'}">${escH(hdr.header)}${hdr.scored===false?' <span class="c-dimmer" style="font-size:9px">(not scored)</span>':''}</td><td style="font-size:10px;color:var(--text2)">${hdr.present?escH((hdr.value||'').slice(0,60)):escH(hdr.description)}${note}</td><td><span class="badge ${bc}">${escH(String(st).toUpperCase())}</span></td></tr>`;});
    h+='</tbody></table>';
    if(data.disclosure?.length){h+='<div class="sec" style="color:var(--yellow)">Info Disclosure</div>';data.disclosure.forEach(d=>h+=kv(escH(d.header),`<span class="c-yellow">${escH(d.value)}</span>`));}
    return h;
  }
  case 'wafw00f':{
    let h='';
    if(data.normal_status) h+=kv('HTTP Status',data.normal_status);
    if(data.probe_status!==undefined) h+=kv('Probe',`<span class="${data.probe_blocked?'c-red':'c-green'}">${data.probe_status===null?'connection dropped':data.probe_status} ${data.probe_blocked?'← BLOCKED':'← passed'}</span>`);
    const det=data.detected||[];
    if(!det.length) return h+`<div class="alert a-green" style="margin-top:8px">✓ Probably no WAF/CDN detected<div style="font-size:10px;margin-top:4px;opacity:.75">Based on header, cookie and active probe analysis.</div></div>`;
    h+=`<div class="sec">Detected (${det.length})</div>`;
    det.forEach(d=>{h+=`<div style="border:1px solid var(--border2);border-radius:6px;padding:9px;margin-bottom:7px"><div style="display:flex;align-items:center;gap:8px;margin-bottom:4px"><span class="mono" style="color:var(--text);font-weight:700">${escH(d.waf)}</span><span class="badge ${{high:'b-fail',medium:'b-warn',low:'b-info'}[d.confidence]||'b-info'}">${escH(String(d.confidence||'').toUpperCase())}</span><span class="c-dimmer" style="font-size:10px">score ${escH(d.score)}</span></div><div class="c-dimmer" style="font-size:10px">${(d.evidence||[]).map(e=>escH(e)).join(' · ')}</div></div>`;});
    return h;
  }
  case 'ports':{
    const open=data.open||[];
    if(!open.length) return '<div class="c-dim">No open ports detected</div>';
    const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--green)'};
    let h=`<div class="c-dim" style="margin-bottom:8px;font-size:11px">${open.length} open / ${data.total_scanned} scanned</div>`;
    h+='<table class="tbl"><thead><tr><th>Port</th><th>Service</th><th>Risk</th></tr></thead><tbody>';
    open.forEach(p=>{
      const src=p.source==='shodan_censys'?'<span class="badge b-purple" style="font-size:8px">SHODAN/CENSYS</span>':'';
      const ver=p.version?`<span class="c-yellow" style="font-size:9px;margin-left:4px">${escH(p.version)}</span>`:'';
      const banner=p.banner?`<div style="font-size:9px;color:var(--text3);font-family:monospace;margin-top:2px;padding:2px 4px;background:var(--bg);border-radius:3px">${escH(p.banner.slice(0,120))}</div>`:'';
      h+=`<tr>
        <td class="mono c-cyan">${p.port} ${src}</td>
        <td>${escH(p.service)}${ver}${banner}</td>
        <td style="color:${sc[p.risk]||'var(--text)'};font-weight:700;font-size:10px">${escH(String(p.risk||'').toUpperCase())}</td>
      </tr>`;
    });
    h+='</tbody></table>';
    if(data.cdn&&data.cdn_note){h+=`<div class="alert a-yellow" style="font-size:11px;padding:6px 8px;margin:6px 0">${escH(data.cdn_note)}</div>`;}
    // CDN edge ports are open on every proxied domain and are not the origin's
    // surface, so they never raise an alert.
    const crit=open.filter(p=>(p.risk==='critical'||p.risk==='high')&&!p.edge);
    if(crit.length){h+='<div class="sec" style="color:var(--red)">Critical Alerts</div>';crit.forEach(p=>h+=`<div class="alert a-red" style="font-size:11px;padding:5px 8px;margin:3px 0">Port ${p.port} (${escH(p.service)}) — ${p.risk}</div>`);}
    return h;
  }

  case 'whatweb':{
    let h='';
    if(data.url) h+=kv('URL',`<span class="c-cyan" style="font-size:10px">${escH(data.url)}</span>`);
    if(data.total_detected) h+=kv('Signatures Hit',`<span class="c-cyan">${data.total_detected}</span>`);
    const det=data.detected||{};
    // the real whatweb tool gives a flat list, the Python fingerprinter groups
    if(Array.isArray(det)) h+=det.map(i=>`<span class="tag">${escH(i)}</span>`).join('');
    else if(typeof det==='object') Object.entries(det).forEach(([cat,items])=>{h+=`<div class="sec">${escH(cat)}</div>`;if(cat==='Page') items.forEach(i=>{const k=String(i).indexOf(': ');h+=k>0?kv(escH(i.slice(0,k)),`<span style="font-size:11px;word-break:break-word">${escH(i.slice(k+2))}</span>`):`<span class="tag">${escH(i)}</span>`;});
      else items.forEach(i=>h+=`<span class="tag">${escH(i)}</span>`);});
    return h||'<div class="c-dim">No technologies detected</div>';
  }
  case 'robots':{
    let h='';
    if(data.robots){h+=`<div class="alert a-green" style="margin-bottom:8px">✓ robots.txt (${data.robots.count} rules)</div>`;const s=data.robots.disallowed?.filter(d=>d.sensitive)||[];if(s.length){h+='<div class="sec" style="color:var(--yellow)">⚠ Sensitive Disallowed Paths</div>';s.forEach(d=>h+=`<div class="c-yellow" style="font-size:11px;padding:2px 0">⚠ ${escH(d.path)}</div>`);}const allowed=data.robots.allowed||[];if(allowed.length){h+='<div class="sec">✓ Allowed Paths</div>';allowed.slice(0,15).forEach(a=>h+=`<div style="font-size:11px;padding:2px 0;color:${a.interesting?'var(--yellow)':'var(--text2)'}">${a.interesting?'⚠ ':''} ${escH(a.path)}</div>`);}const n=data.robots.disallowed?.filter(d=>!d.sensitive)||[];if(n.length){h+='<div class="sec">Other Disallowed</div>';n.slice(0,12).forEach(d=>h+=`<div class="c-dim" style="font-size:11px;padding:1px 0">${escH(d.path)}</div>`);}}
    else h+=`<div class="c-dim">No robots.txt found</div>`;
    if(data.security_txt) h+=`<div class="alert a-green" style="margin-top:8px">✓ security.txt at ${escH(data.security_txt.path)}</div>`;
    else h+=`<div class="alert a-yellow" style="margin-top:8px">⚠ No security.txt — no vulnerability disclosure contact</div>`;
    if(data.sitemaps?.length){h+='<div class="sec">Sitemaps</div>';data.sitemaps.forEach(s=>h+=`<div class="c-cyan" style="font-size:11px;padding:2px 0">${escH(s)}</div>`);}
    return h;
  }
  case 'endpoints':{
    let h='';
    const c=data.severity_counts||{};
    const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--text2)',info:'var(--cyan)'};
    const tv={critical:'crit',high:'high',medium:'',low:'mute',info:'mute'};
    const tiles=['critical','high','medium','low','info'].filter(s=>c[s]).map(s=>
      `<div class="tile"><div class="tile-k">${s}</div><div class="tile-v ${tv[s]||''}">${c[s]}</div></div>`).join('');
    if(tiles) h+=`<div class="tiles">${tiles}</div>`;
    else if(((data.total ?? data.total_found ?? 0)|0)===0) h+=`<div class="tiles"><div class="tile"><div class="tile-k">findings</div><div class="tile-v ok">0</div></div></div>`;
    h+=`<div class="c-dim" style="margin-bottom:8px;font-size:11px">${data.total_found||0} found / ${data.total_probed||0} probed</div>`;
    const findings=data.findings||[];
    if(!findings.length) return h+'<div class="alert a-green">✓ No sensitive endpoints found</div>';
    h+='<table class="tbl"><thead><tr><th>Severity</th><th>Endpoint</th><th>Status</th><th>Size</th></tr></thead><tbody>';
    findings.forEach(f=>{h+=`<tr><td style="color:${sc[f.severity]||'var(--text)'};font-weight:700;font-size:9px">${escH((f.severity||'').toUpperCase())}</td><td><div style="font-size:11px">${escH(f.name)}</div><div class="mono c-dim" style="font-size:9px">${escH(f.path)}</div></td><td>${(f.status===301||f.status===302)?`<span class="c-dim" style="font-size:10px">[${f.status}]</span>`:`<a href="${escH(f.url)}" target="_blank" class="c-cyan" style="font-size:10px">[${f.status}]</a>`}</td><td class="mono c-dim" style="font-size:9px;white-space:nowrap">${fmtBytes(f.size)}</td></tr>`;});
    h+='</tbody></table>';
    return h;
  }
  case 'nuclei':{
    let h='';
    // Built-in vulnerability scanner — no external tools needed
    const c=data.severity_counts||{};
    const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--green)',info:'var(--cyan)'};
    const tv={critical:'crit',high:'high',medium:'',low:'mute',info:'mute'};
    const tiles=['critical','high','medium','low','info'].filter(s=>c[s]).map(s=>
      `<div class="tile"><div class="tile-k">${s}</div><div class="tile-v ${tv[s]||''}">${c[s]}</div></div>`).join('');
    if(tiles) h+=`<div class="tiles">${tiles}</div>`;
    else if(((data.total ?? data.total_found ?? 0)|0)===0) h+=`<div class="tiles"><div class="tile"><div class="tile-k">findings</div><div class="tile-v ok">0</div></div></div>`;
    const findings=data.findings||[];
    if(!findings.length) return h+'<div class="alert a-green">✓ No findings</div>';
    h+='<table class="tbl"><thead><tr><th>Sev</th><th>Finding</th><th>URL</th><th>Size</th></tr></thead><tbody>';
    findings.forEach(f=>{
      const cveLink=(f.cve?`<a href="https://nvd.nist.gov/vuln/detail/${escH(f.cve)}" target="_blank" class="badge b-fail" style="font-size:8px;margin-left:4px">${escH(f.cve)}</a>`:'')+intelChips(f);
      const srcBadge=f.source==='exploit_template'?'<span class="badge b-warn" style="font-size:8px">EXPLOIT</span>':f.source==='version_detection'?'<span class="badge b-purple" style="font-size:8px">VERSION</span>':f.source==='recent_cve'?'<span class="badge b-fail" style="font-size:8px">RECENT CVE</span>':f.source==='wp_plugin_cve'?'<span class="badge b-info" style="font-size:8px">WP PLUGIN</span>':'';
      h+=`<tr>
        <td style="color:${sc[f.severity]||'var(--text)'};font-weight:700;font-size:9px">${escH((f.severity||'').toUpperCase())}</td>
        <td style="font-size:11px">
          ${escH(f.name||f.path||'')} ${cveLink} ${srcBadge}
          ${f.description?`<div style="font-size:9px;color:var(--text2);margin-top:2px">${escH(f.description)}</div>`:''}
        </td>
        <td class="mono" style="font-size:9px;color:var(--cyan)">
          ${(f.status===301||f.status===302)
            ? `<span class="c-dim">${escH((f.url||'').slice(0,40))}</span> <span style="font-size:9px">[${escH(f.status)}]</span>`
            : `<a href="${escH(f.url||f.matched_at||'#')}" target="_blank" style="color:var(--cyan)">${escH((f.url||'').slice(0,40))}</a> ${f.status?`[${escH(f.status)}]`:''}`}
        </td>
        <td class="mono c-dim" style="font-size:9px;white-space:nowrap">${fmtBytes(f.size)}</td>
      </tr>`;
    });;
    h+='</tbody></table>';
    return h;
  }
  case 'shodan':{
    let h='';
    h+=kv('Source',data.api_key_used?'<span class="c-green">Full API</span>':'InternetDB (free, no key)');
    const s=data.summary||{};
    h+=kv('Ports',`<span class="c-cyan">${s.total_ports||0}</span>`);
    h+=kv('CVEs',`<span class="${(s.total_cves||0)>0?'c-red':'c-green'}">${s.total_cves||0}</span>`);
    if(data.note) h+=`<div class="alert a-yellow" style="font-size:11px;margin:6px 0">${escH(data.note)}</div>`;
    if(s.critical_cves?.length){h+='<div class="sec" style="color:var(--red)">Critical CVEs</div>';s.critical_cves.forEach(c=>h+=`<div class="alert a-red" style="font-size:10px;padding:5px 8px;margin:3px 0">⚠ ${escH(c.cve)} · CVSS ${c.cvss} · ${escH(c.ip)}</div>`);}
    Object.entries(data.ips||{}).forEach(([ip,ipd])=>{
      h+=`<div class="sec">IP: ${escH(ip)} <a href="https://www.shodan.io/host/${escH(ip)}" target="_blank" class="c-cyan" style="font-size:9px;margin-left:8px">View on Shodan ↗</a></div>`;
      if(ipd.ports?.length) h+=kv('Ports',`<span class="mono c-cyan" style="font-size:10px">${ipd.ports.join(', ')}</span>`);
      if(ipd.os) h+=kv('OS',escH(ipd.os));
      if(ipd.tags?.length) h+=kv('Tags',`<span class="c-dim">${ipd.tags.join(', ')}</span>`);
      const cves=ipd.cves||[];
      if(cves.length){h+=`<div class="sec">CVEs (${cves.length})</div><table class="tbl"><thead><tr><th>CVE</th><th>CVSS</th><th>Description</th></tr></thead><tbody>`;const list=typeof cves[0]==='object'?cves:cves.map(id=>({id,cvss:null,summary:''}));list.forEach((cv,n)=>{
  if(n===12)h+=`</tbody></table><details class="bi-more"><summary>${list.length-12} more CVEs</summary><table class="tbl"><tbody>`;
  const cvss=cv.cvss||'';
  const col=parseFloat(cvss)>=9?'var(--red)':parseFloat(cvss)>=7?'var(--orange)':parseFloat(cvss)>=4?'var(--yellow)':'var(--text2)';
  const sev=cv.severity?`<span style='color:${col};font-size:9px;font-weight:700;margin-left:4px'>${escH(String(cv.severity).toUpperCase())}</span>`:'';
  const kev=cv.kev?'<span class="badge b-fail" style="font-size:8px;margin-left:3px">KEV</span>':'';
  const epss=cv.epss?`<span style='color:var(--text3);font-size:8px;margin-left:4px'>EPSS:${cv.epss}</span>`:'';
  h+=`<tr>
    <td class="mono" style="font-size:10px"><a href="https://nvd.nist.gov/vuln/detail/${escH(cv.id||cv)}" target="_blank" style="color:var(--cyan)">${escH(cv.id||cv)}</a>${sev}${kev}</td>
    <td style="color:${col};font-size:10px;font-weight:700">${cvss}${epss}</td>
    <td style="font-size:10px;color:var(--text2)">${escH(cv.summary||'')}</td>
  </tr>`;
});h+='</tbody></table>'+(list.length>12?'</details>':'');}
    });
    return h;
  }
  case 'censys':{
    let h='';
    h+=kv('API',data.api_used?'<span class="c-green">Full API</span>':'Free (links + certs)');
    h+=kv('IPs',`<span class="c-cyan">${(data.ips||[]).join(', ')||'none'}</span>`);
    const links=data.links||{};
    if(Object.keys(links).length){h+='<div class="sec">Search Links</div>';[['Platform',links.search_platform],['Certs',links.certificates]].forEach(([l,u])=>{if(u)h+=`<div class="url-row"><span class="url-lbl">${l}</span><a href="${escH(u)}" target="_blank">${escH(u.length>45?u.slice(0,42)+'…':u)}</a></div>`;});(links.hosts_by_ip||[]).forEach(u=>h+=`<div class="url-row"><span class="url-lbl">Host</span><a href="${escH(u)}" target="_blank">${escH(u)}</a></div>`);}
    if(data.api_error) h+=`<div class="alert a-red" style="font-size:11px">${escH(data.api_error)}</div>`;
    Object.entries(data.ip_data||{}).forEach(([ip,d])=>{
      const sv=d.services||[];
      if(!sv.length&&!(d.ports||[]).length) return;
      h+=`<div class="sec">${escH(ip)}${d.os?' · '+escH(d.os):''}${d.asn_name?' · '+escH(d.asn_name):''}</div>`;
      if(sv.length) h+='<table class="tbl"><thead><tr><th>Port</th><th>Service</th><th>Product</th></tr></thead><tbody>'+sv.slice(0,25).map(x=>`<tr><td class="mono c-cyan">${escH(x.port)}</td><td>${escH(x.service_name||'')}</td><td class="c-dim">${escH(x.product||'')}</td></tr>`).join('')+'</tbody></table>';
      else h+=kv('Ports',`<span class="mono c-cyan" style="font-size:10px">${escH(d.ports.join(', '))}</span>`);
    });
    const certs=data.certificates||[];
    if(certs.length){h+=`<div class="sec">Certs (${certs.length})</div><table class="tbl"><thead><tr><th>CN</th><th>Issuer</th><th>Expires</th></tr></thead><tbody>`;certs.slice(0,8).forEach(c=>{let iss=c.issuer||'';if(iss.includes(','))iss=iss.split(',')[0].replace(/[OCN]=/g,'');h+=`<tr><td class="mono c-cyan" style="font-size:10px">${escH(c.common_name||'')}</td><td class="c-dim" style="font-size:10px">${escH(iss.slice(0,20))}</td><td class="mono c-dim" style="font-size:10px">${escH(c.not_after||'')}</td></tr>`;});h+='</tbody></table>';}
    return h||'<div class="c-dim">No data — check links above</div>';
  }

  case 'subdomains':{
    let h='';
    if(data.sources_used?.length){
      const cnt=data.source_counts||{}, uniq=data.source_unique||{};
      h+=kv('Sources',`<span style="font-size:10.5px">${data.sources_used.map(src=>`<span class="tag" title="${escH(src)}: ${cnt[src]||0} names, ${uniq[src]||0} found by no other source">${escH(src)} <b>${cnt[src]||0}</b>${uniq[src]?` <span class="c-green">+${uniq[src]} only here</span>`:''}</span>`).join(' ')}</span>`);
    }
    if(data.sources_failed?.length) h+=kv('Failed',`<span class="c-yellow">${escH(data.sources_failed.join(', '))}</span>`);
    h+=kv('Total Found',`<span class="c-cyan">${data.total||0}</span>`);
    h+=kv('Alive',`<span class="c-green">${data.alive_count||0}</span>`);
    if(data.sensitive?.length){h+='<div class="sec" style="color:var(--red)">⚠ Sensitive Subdomains</div>';data.sensitive.slice(0,10).forEach(s=>h+=`<div class="alert a-red" style="padding:4px 8px;margin:3px 0;font-size:11px">⚠ ${escH(s.subdomain)} <span class="c-dim">${escH(s.ip)}</span></div>`);}
    if(data.ct_sensitive?.length){h+='<div class="sec" style="color:var(--yellow)">⚠ Sensitive from CT Logs</div>';data.ct_sensitive.slice(0,10).forEach(s=>h+=`<div class="c-yellow" style="font-size:11px;padding:2px 0">⚠ ${escH(s)}</div>`);}
    if(data.ct_total) h+=kv('CT Log Total', `<span class="c-purple">${data.ct_total} unique subdomains in Certificate Transparency logs</span>`);
    const alive=(data.resolved||[]).filter(r=>r.alive);
    if(alive.length){h+='<div class="sec">Live Subdomains</div><table class="tbl"><thead><tr><th>Subdomain</th><th>IP</th><th></th></tr></thead><tbody>';alive.slice(0,30).forEach(r=>{h+=`<tr><td class="mono c-cyan" style="font-size:10px">${escH(r.subdomain)}</td><td class="mono c-dim" style="font-size:10px">${escH(r.ip)}</td><td>${r.sensitive?'<span class="badge b-warn">sensitive</span>':''}</td></tr>`;});if(alive.length>30)h+=`<tr><td colspan="3" class="c-dim" style="font-size:10px">… +${alive.length-30} more</td></tr>`;h+='</tbody></table>';}
    return h||'<div class="c-dim">No subdomains found</div>';
  }
  case 'brute':{
    const found=data.found||[];
    let h='';
    if(data.wildcard_detected){
      h+=`<div class="alert a-yellow" style="margin-bottom:8px">⚠ Wildcard DNS detected (${escH(data.wildcard_ip||'')}) — results filtered to exclude wildcard matches</div>`;
    }
    h+=`<div class="c-dim" style="margin-bottom:8px;font-size:11px">${found.length} real subdomains / ${data.total_checked} checked</div>`;
    if(!found.length) return h+'<div class="c-dim">No subdomains found</div>';
    h+='<table class="tbl"><thead><tr><th>Subdomain</th><th>IP</th></tr></thead><tbody>';
    found.forEach(r=>h+=`<tr><td class="mono c-cyan" style="font-size:10px">${escH(r.subdomain)}</td><td class="mono c-dim" style="font-size:10px">${escH(r.ip||'')}</td></tr>`);
    h+='</tbody></table>';
    return h;
  }
  case 'wayback':{
    let h='';
    if(data.snapshot) h+=kv('Latest',`<span class="c-green">${escH(data.snapshot.timestamp)}</span>`);
    if(data.note) h+=`<div class="alert a-yellow" style="font-size:11px;margin-bottom:6px">${escH(data.note)}</div>`;
    h+=kv('Range',escH(data.range||'N/A'));
    h+=kv('URLs',`<span class="c-cyan">${data.total||0}</span>`);
    if(data.live?.length){h+='<div class="sec" style="color:var(--red)">Still live today</div>';data.live.forEach(x=>h+=`<div class="alert a-red" style="margin-bottom:5px;font-size:11px"><span class="badge ${x.severity==='critical'?'b-fail':'b-warn'}">${escH((x.severity||'').toUpperCase())}</span> <a href="${escH(x.url)}" target="_blank" rel="noopener" style="color:inherit;word-break:break-all">${escH(x.url)}</a><div class="c-dim" style="font-size:9.5px;margin-top:2px">archived ${escH(x.archived||'?')} · 200 · ${fmtBytes(x.size)}</div></div>`);}
    const cc=data.category_counts||{};
    if(Object.keys(cc).length){h+='<div class="sec">By risk</div><div class="chips-row">'+Object.entries(cc).map(([k,v])=>`<span class="tag">${escH(k)} <b>${v}</b></span>`).join('')+'</div>';}
    if(data.interesting?.length){h+='<div class="sec" style="color:var(--yellow)">Interesting Archived Paths</div>';data.interesting.slice(0,25).forEach(u=>h+=`<div class="c-yellow" style="font-size:11px;padding:2px 0;word-break:break-all">⚠ ${escH(u)}</div>`);}
    return h;
  }
  case 'breachintel':{
    const S=data.sources||{}, hr=S.hudsonrock||{}, pdl=S.projectdiscovery||{}, pn=S.proxynova_comb||{}, hibp=S.hibp||{};
    const head=(n,t)=>`<div class="sec" style="color:var(--cyan)">${n} · ${t}</div>`;
    const noAnswer=(who,st)=>`<div class="alert a-yellow" style="font-size:10px">⚠ ${who} could not be checked, so this is unknown, not clean: ${escH(st||'not run')}</div>`;
    // 1. Hudson Rock
    let h=head(1,'🕵 Hudson Rock Cavalier');
    if(hr.status!=='ok'&&hr.status!=='no_data') h+=noAnswer('Hudson Rock',hr.status);
    else if(!(hr.total_employees||hr.total_clients||hr.third_parties)) h+='<div class="c-green" style="font-size:11px">✓ No infected machine known for this domain</div>';
    else{
      h+=biTiles([[hr.total_employees,'c-red','Employees'],[hr.total_clients,'c-yellow','Clients'],[hr.third_parties,'c-orange','3rd Parties'],[hr.total_records,'c-dim','Records']]);
      if(hr.last_employee_compromised) h+=kv('Last Employee Hit',`<span class="c-red">${escH(hr.last_employee_compromised)}</span>`);
      if(hr.last_user_compromised) h+=kv('Last Client Hit',`<span class="c-yellow">${escH(hr.last_user_compromised)}</span>`);
      const sf=Object.entries(hr.stealer_families||{}).sort((a,b)=>b[1]-a[1]);
      if(sf.length) h+='<div class="sec">Malware Families</div><div style="display:flex;gap:6px;flex-wrap:wrap">'+sf.map(([n,c])=>`<span class="badge b-fail" style="font-size:10px">${escH(n)}: ${escH(c)}</span>`).join('')+'</div>';
      const emp=leakUrls(hr.employee_urls,10,'c-cyan'); if(emp) h+='<div class="sec">Stolen Employee URLs</div>'+emp;
      const cli=leakUrls(hr.client_urls,6,'c-yellow'); if(cli) h+='<div class="sec">Stolen Client URLs</div>'+cli;
      const ep=hr.employee_passwords||{};
      if(ep.total) h+='<div class="sec">Employee Password Strength</div><div style="display:flex;gap:6px;flex-wrap:wrap">'+[['b-fail','Too Weak',ep.too_weak],['b-warn','Weak',ep.weak],['b-info','Medium',ep.medium],['b-pass','Strong',ep.strong]].map(([c,t,n])=>`<span class="badge ${c}">${t}: ${escH(String(n||0))}</span>`).join('')+'</div>';
      const av=hr.antiviruses||{};
      if(av.list?.length) h+='<div class="sec">Antivirus on Victim Machines</div>'+kv('Machines',`${escH(String(av.total||0))} <span class="c-dim">· ${escH(String(av.found_pct||0))}% had one</span>`)+'<div style="margin-top:5px">'+av.list.slice(0,6).map(a=>`<span class="tag">${escH(a.name)} (${escH(a.count)})</span>`).join('')+'</div>';
      const tpd=hr.third_party_domains||[];
      if(tpd.length) h+='<div class="sec">Third-Party Domains (also compromised)</div><div style="display:flex;gap:4px;flex-wrap:wrap">'+tpd.slice(0,12).map(d=>`<span class="tag" style="font-size:9px">${escH(d.domain||d)} (${escH(d.occurrence||'')})</span>`).join('')+'</div>';
    }
    // 2. ProjectDiscovery
    h+=head(2,'🗄 ProjectDiscovery Leaks');
    if(pdl.status!=='ok') h+=noAnswer('ProjectDiscovery',pdl.status);
    else if(!(pdl.employees||pdl.customers||pdl.combolists)) h+='<div class="c-green" style="font-size:11px">✓ Nothing for this domain in their malware logs</div>';
    else{
      h+=biTiles([[pdl.employees,'c-red','Employees'],[pdl.customers,'c-yellow','Customers'],[pdl.devices,'c-orange','Devices'],[pdl.combolists,'c-cyan','Combolists']]);
      if(pdl.last_employee_leak) h+=kv('Last Employee Leak',`<span class="c-red">${escH(pdl.last_employee_leak)}</span>`);
      const rows=pdl.employee_samples||[], page=u=>{const m=String(u||'').match(/^https?:\/\/([^\/]+)(\/[^\/?]{0,24})?/); return m?m[1]+(m[2]&&m[2]!=='/'?m[2]:''):'';};
      if(rows.length) h+='<div class="tbl-scroll"><table class="tbl"><thead><tr><th>Email (masked)</th><th>Password</th><th>Date</th><th>Stolen on</th></tr></thead><tbody>'
        +rows.map(x=>`<tr><td class="mono c-cyan" style="font-size:10px;word-break:break-all">${escH(x.username)}</td><td class="pw" style="font-size:10px">${escH(x.password)}</td><td class="c-dim" style="font-size:10px;white-space:nowrap">${escH(x.date)}</td><td class="c-yellow" style="font-size:10px;word-break:break-all" title="${escH(x.url)}">${escH(page(x.url))}</td></tr>`).join('')+'</tbody></table></div>';
    }
    // 3. ProxyNova
    h+=head(3,'💥 ProxyNova COMB (3.2B credentials)');
    const parsed=pn.parsed||[];
    if(pn.status!=='ok') h+=noAnswer('ProxyNova',pn.status);
    else if(!parsed.length) h+='<div class="c-green" style="font-size:11px">✓ No password of this domain in COMB</div>';
    else{
      h+=biTiles([[parsed.length,'c-red','Passwords'],[pn.unique_count,'c-yellow','Emails'],[pn.weak_password_count,'c-orange','Weak'],[pn.total_count,'c-dim','Records']]);
      const row=e=>`<tr><td class="mono c-cyan" style="font-size:10px;word-break:break-all">${escH(e.email||'')}</td><td class="pw" style="font-size:10px">${escH(e.password||'—')}</td><td class="c-dim" style="font-size:10px">${escH(e.pw_len||'—')}</td></tr>`, th='<table class="tbl"><thead><tr><th>Email</th><th>Password (partial)</th><th>Len</th></tr></thead><tbody>';
      h+=th+parsed.slice(0,20).map(row).join('')+'</tbody></table>';
      if(parsed.length>20) h+=`<details class="bi-more"><summary>${parsed.length-20} more</summary>${th}${parsed.slice(20).map(row).join('')}</tbody></table></details>`;
    }
    // 4. The addresses, one by one
    h+=breachEmails(data);
    const dbr=hibp.domain_breaches||[];
    if(dbr.length) h+='<div class="sec" style="color:var(--red)">📧 The company itself was breached (HIBP)</div><table class="tbl"><thead><tr><th>Breach</th><th>Date</th><th>Accounts</th></tr></thead><tbody>'+dbr.map(b=>`<tr><td class="c-red" style="font-weight:700;font-size:11px">${escH(b.title||b.name)}</td><td class="c-dim" style="font-size:10px">${escH(b.breach_date||'')}</td><td class="c-yellow mono" style="font-size:10px">${Number(b.pwn_count||0).toLocaleString('en-US')}</td></tr>`).join('')+'</tbody></table>';
    const links=Object.entries(data.osint_links||{}).filter(([,u])=>/^https:\/\//.test(u));
    if(links.length) h+='<div class="sec">🔗 Investigation Links</div>'+links.map(([l,u])=>`<div class="url-row"><span class="url-lbl">${escH(l)}</span><a href="${escH(u)}" target="_blank" rel="noopener noreferrer">${escH(u.length>50?u.slice(0,47)+'…':u)}</a></div>`).join('');
    return h;
  }
  case 'email_harvest':{
    let h='';
    // Merge all email sources — ONLY @domain emails, never external addresses
    const allEmails=new Set();
    const scanDomain=(data.domain||currentDomain||'').toLowerCase();
    // scanning www.acme.com, the staff addresses are at @acme.com
    const mailDoms=data.mail_domains?.length?data.mail_domains:[scanDomain];
    const isDomainEmail=e=>e&&mailDoms.some(d=>e.endsWith('@'+d));
    // From email_harvest itself (already scoped to @domain)
    (data.emails||[]).forEach(em=>{const s=typeof em==='string'?em:(em.email||'');if(isDomainEmail(s.toLowerCase()))allEmails.add(s.toLowerCase());});
    // From breachintel of THIS scan only — filter strictly to @domain
    const bi=window._scanResults&&window._scanResults['breachintel'];
    if(bi){
      ((bi.sources||{}).proxynova_comb||{}).unique_emails?.forEach(e=>{const s=(e||'').toLowerCase();if(isDomainEmail(s))allEmails.add(s);});
    }
    const emailList=[...allEmails].sort();
    h+=`<div class="stat-row" style="margin-bottom:10px"><div class="stat-box"><div class="stat-n c-cyan">${emailList.length}</div><div class="stat-l">Emails Found</div></div></div>`;
    if(data.sources_used?.length) h+=kv('Scraped from',`<span class="c-dim" style="font-size:10px">${escH(data.sources_used.join(' · '))}</span>`);
    if(data.source_counts&&Object.keys(data.source_counts).length){
      h+=kv('Per source',`<span class="c-dim" style="font-size:10px">${escH(Object.entries(data.source_counts).sort().map(([k,v])=>k+'='+v+((data.source_unique||{})[k]?' ('+data.source_unique[k]+' only here)':'')).join(' · '))}</span>`);
    }
    if(!emailList.length) return h+'<div class="c-dim" style="margin-top:10px">No emails found</div>';
    h+='<div class="sec">📧 Discovered Emails</div>';
    h+='<div style="display:flex;flex-direction:column;gap:2px">';
    emailList.forEach(em=>{
      h+=`<div style="font-family:monospace;font-size:11px;padding:4px 6px;color:var(--cyan);border-bottom:1px solid var(--border)">📧 ${escH(em)}</div>`;
    });
    h+='</div>';
    return h;
  }
  case 'favicon':{
    let h='';
    if(data.error&&!data.favicon_found) return h+`<div class="alert a-yellow">${escH(data.error)}</div>`;
    if(!data.favicon_found) return h+'<div class="c-dim">No favicon found</div>';
    h+=`<div class="stat-row" style="margin-bottom:10px">
      <div class="stat-box"><div class="stat-n c-cyan" style="font-size:16px">🎯</div><div class="stat-l">Found</div></div>
      <div class="stat-box"><div class="stat-n c-dim" style="font-size:11px">${data.size_bytes||0}B</div><div class="stat-l">Size</div></div>
      ${data.technology?`<div class="stat-box"><div class="stat-n c-yellow" style="font-size:11px">${escH(data.technology)}</div><div class="stat-l">Tech</div></div>`:''}
    </div>`;
    if(data.favicon_url) h+=kv('URL',`<a href="${escH(data.favicon_url)}" target="_blank" class="c-cyan" style="font-size:10px">${escH(data.favicon_url)}</a>`);
    if(data.hash_shodan!==null&&data.hash_shodan!==undefined) h+=kv('Shodan hash',`<span class="mono c-yellow">${data.hash_shodan}</span>`);
    if(data.hash_md5) h+=kv('MD5 hash',`<span class="mono c-dim" style="font-size:10px">${data.hash_md5}</span>`);
    const links=data.search_links||{};
    if(Object.keys(links).length){
      h+='<div class="sec" style="margin-top:10px">🔍 Cross-Infrastructure Search</div>';
      h+='<div style="display:flex;flex-direction:column;gap:5px;margin-top:6px">';
      Object.entries(links).forEach(([name,url])=>{
        h+=`<a href="${escH(url)}" target="_blank" style="display:flex;align-items:center;gap:8px;padding:5px 8px;background:var(--bg3);border:1px solid var(--border);border-radius:5px;text-decoration:none">
          <span style="color:var(--text2);font-size:10px;min-width:70px">${escH(name)}</span>
          <span style="color:var(--cyan);font-size:10px">Search servers with this favicon →</span>
        </a>`;
      });
      h+='</div>';
    }
    return h;
  }

  case 'cloud_buckets':{
    let h='';
    const exposed=data.exposed||[];
    const critical=exposed.filter(b=>b.severity==='critical');
    const medium=exposed.filter(b=>b.severity==='medium');
    h+=`<div class="stat-row" style="margin-bottom:10px">
      <div class="stat-box"><div class="stat-n ${critical.length?'c-red':'c-green'}">${critical.length}</div><div class="stat-l">Public</div></div>
      <div class="stat-box"><div class="stat-n ${medium.length?'c-yellow':'c-dim'}">${medium.length}</div><div class="stat-l">Exists (private)</div></div>
      <div class="stat-box"><div class="stat-n c-dim" style="font-size:11px">${data.checked||0}</div><div class="stat-l">Probed</div></div>
    </div>`;
    if(!exposed.length) return h+'<div class="alert a-green">✓ No exposed cloud buckets found</div>';
    if(critical.length){
      h+='<div class="sec" style="color:var(--red)">☠ Publicly Accessible Buckets</div>';
      critical.forEach(b=>{
        h+=`<div class="alert a-red" style="margin-bottom:6px;padding:8px 12px">
          <div style="font-weight:700;font-size:11px;font-family:monospace">${escH(b.bucket)}</div>
          <div style="font-size:10px;color:var(--text2);margin-top:4px">
            <span class="badge" style="background:rgba(248,81,73,.15);border:1px solid var(--red);font-size:9px;margin-right:6px">${escH(b.provider)}</span>
            ${escH(b.status)}
          </div>
          ${b.note?`<div style="font-size:10px;color:var(--yellow);margin-top:3px">${escH(b.note)}</div>`:''}
          ${b.files_exposed?`<div style="font-size:10px;color:var(--orange);margin-top:3px">📂 ${b.files_exposed} objects visible</div>`:''}
          ${(b.sample_files||[]).length?`<div style="font-size:9px;font-family:monospace;color:var(--text3);margin-top:3px">${b.sample_files.map(f=>escH(f)).join(' · ')}</div>`:''}
          <a href="${escH(b.url)}" target="_blank" style="display:block;margin-top:5px;font-size:9px;color:var(--cyan);font-family:monospace">${escH(b.url)}</a>
        </div>`;
      });
    }
    if(medium.length){
      h+='<div class="sec" style="margin-top:8px">Bucket Names Confirmed (access denied)</div>';
      h+='<table class="tbl"><thead><tr><th>Bucket</th><th>Provider</th><th></th></tr></thead><tbody>';
      medium.forEach(b=>{
        h+=`<tr>
          <td class="mono" style="font-size:10px">${escH(b.bucket)}</td>
          <td style="font-size:10px;color:var(--text2)">${escH(b.provider)}</td>
          <td><a href="${escH(b.url)}" target="_blank" style="font-size:9px;color:var(--cyan)">→</a></td>
        </tr>`;
      });
      h+='</tbody></table>';
    }
    return h;
  }

  case 'js_secrets':{
    let h='';
    const secrets=data.secrets||[];
    const files=data.js_files||[];

    // Summary stats
    const bysev={critical:0,high:0,medium:0,low:0};
    secrets.forEach(s=>{if(bysev[s.severity]!==undefined)bysev[s.severity]++;});
    h+=`<div class="stat-row" style="margin-bottom:12px">
      <div class="stat-box"><div class="stat-n ${data.total?'c-red':'c-green'}" style="font-size:28px">${data.total||0}</div><div class="stat-l">Total Secrets</div></div>
      ${bysev.critical?`<div class="stat-box"><div class="stat-n c-red">${bysev.critical}</div><div class="stat-l">Critical</div></div>`:''}
      ${bysev.high?`<div class="stat-box"><div class="stat-n c-orange">${bysev.high}</div><div class="stat-l">High</div></div>`:''}
      ${bysev.medium?`<div class="stat-box"><div class="stat-n c-yellow">${bysev.medium}</div><div class="stat-l">Medium</div></div>`:''}
      <div class="stat-box"><div class="stat-n c-dim">${files.length}</div><div class="stat-l">JS Files</div></div>
    </div>`;

    if(data.error) return h+`<div class="alert a-yellow">${escH(data.error)}</div>`;
    if(!secrets.length) return h+'<div class="alert a-green">✓ No secrets found in JS files</div>';

    const sc={'critical':'var(--red)','high':'var(--orange)','medium':'var(--yellow)','low':'var(--text2)'};

    h+=data.total?'<div class="sec" style="color:var(--red)">⚠ Secrets Detected (clear text)</div>':'<div class="alert a-green">✓ No secrets. The keys below are public by design</div>';

    secrets.forEach(s=>{
      h+=`<div style="margin-bottom:10px;padding:10px 12px;background:var(--bg3);border:1px solid var(--border);border-left:3px solid ${sc[s.severity]||'var(--border)'};border-radius:5px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
          <span style="font-size:9px;font-weight:700;color:${sc[s.severity]}">${escH((s.severity||'').toUpperCase())}</span>
          <span style="font-size:11px;color:var(--text);font-weight:600">${escH(s.type)}</span>
          <span class="mono" style="font-size:9px;color:var(--text2);margin-left:auto">${escH(s.file)}${(s.also_in||[]).length?` +${s.also_in.length} more`:''}</span>
        </div>
        <div style="font-family:monospace;font-size:12px;color:var(--cyan);background:var(--bg);padding:6px 8px;border-radius:4px;word-break:break-all;margin-bottom:${s.line?'5':'0'}px">${escH(s.value)}</div>
        ${s.line?`<div style="font-family:monospace;font-size:9px;color:var(--text3);padding:4px 8px;background:rgba(0,0,0,.3);border-radius:3px;word-break:break-all;white-space:pre-wrap">${escH(s.line.slice(0,220))}</div>`:''}
      </div>`;
    });

    if(files.length){
      h+='<div class="sec" style="margin-top:10px">JS Files Scanned</div>';
      h+='<div style="display:flex;flex-direction:column;gap:2px">';
      files.slice(0,15).forEach(f=>{
        h+=`<div class="mono c-dim" style="font-size:9px;padding:2px 4px">${escH(f.split('?')[0].slice(-70))}</div>`;
      });
      h+='</div>';
    }
    return h;
  }

  case 'http_inspect':{
    if(data.error) return `<div class="alert a-yellow">${escH(data.error)}</div>`;
    const req=data.request||{}, res=data.response||{}, s=data.summary||{};
    let h='';
    h+=`<div class="stat-row" style="margin-bottom:10px">
      <div class="stat-box"><div class="stat-n ${res.status>=200&&res.status<300?'c-green':'c-yellow'}" style="font-size:24px">${res.status||'—'}</div><div class="stat-l">Status</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${fmtBytes(res.size)}</div><div class="stat-l">Size</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${res.elapsed_ms||0}ms</div><div class="stat-l">Time</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${s.resp_headers||0}</div><div class="stat-l">Headers</div></div>
    </div>`;

    const hdrTable=(list,dir)=>{
      if(!list||!list.length) return '';
      return '<div style="display:flex;flex-direction:column;gap:2px;font-family:monospace;font-size:10px">'+
        list.map(x=>`<div style="display:flex;gap:6px;background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:3px 7px">
          <span style="color:${dir==='out'?'var(--purple)':'var(--cyan)'};flex-shrink:0">${dir==='out'?'▶':'◀'}</span>
          <span style="color:var(--yellow);flex-shrink:0">${escH(x.name)}:</span>
          <span style="color:var(--text);overflow-wrap:anywhere">${escH(x.value)}</span>
        </div>`).join('')+'</div>';
    };

    // Redirect chain
    const chain=data.redirect_chain||[];
    if(chain.length>1){
      h+=`<div class="sec" style="color:var(--orange)">↪ Redirect Chain (${chain.length-1} hop${chain.length>2?'s':''})</div>`;
      h+='<div style="display:flex;flex-direction:column;gap:3px;margin-bottom:8px">';
      chain.forEach((hop,i)=>{
        const sc=hop.status>=300&&hop.status<400?'var(--yellow)':(hop.status<300?'var(--green)':'var(--red)');
        h+=`<div style="font-family:monospace;font-size:10px;background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:4px 8px">
          <span class="c-dim">${i+1}.</span> <span style="color:${sc};font-weight:700">[${hop.status}]</span>
          <span style="color:var(--text);overflow-wrap:anywhere">${escH(hop.url)}</span>
          ${hop.location?`<div class="c-dim" style="font-size:9px;margin-top:2px">→ ${escH(hop.location)}</div>`:''}
        </div>`;
      });
      h+='</div>';
    }

    h+=`<div class="sec" style="color:var(--purple)">▶ Request Headers Sent <span class="c-dim" style="font-weight:400">(${(req.headers||[]).length})</span></div>`;
    if(req.http_line) h+=`<div class="mono" style="font-size:10px;color:var(--green);background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:4px 8px;margin-bottom:4px">${escH(req.http_line)}</div>`;
    h+=hdrTable(req.headers,'out');

    h+=`<div class="sec" style="color:var(--cyan);margin-top:10px">◀ Response Headers Received <span class="c-dim" style="font-weight:400">(${(res.headers||[]).length})</span></div>`;
    h+=hdrTable(res.headers,'in');

    // Notable headers
    const nh=data.notable_headers||[];
    if(nh.length){
      const sc={high:'var(--red)',medium:'var(--orange)',low:'var(--yellow)',info:'var(--text2)'};
      h+=`<div class="sec" style="color:var(--orange);margin-top:10px">⚠ Notable Headers (${nh.length})</div>`;
      h+='<div style="display:flex;flex-direction:column;gap:3px">';
      nh.forEach(n=>{h+=`<div style="font-family:monospace;font-size:10px;background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:4px 8px">
        <span class="badge" style="font-size:8px;background:var(--bg);border:1px solid var(--border);color:${sc[n.severity]||'var(--text2)'}">${escH(n.note)}</span>
        <div style="margin-top:3px"><span style="color:var(--yellow)">${escH(n.name)}:</span> <span style="color:var(--text);overflow-wrap:anywhere">${escH(n.value)}</span></div>
      </div>`;});
      h+='</div>';
    }

    // Cookies
    const ck=data.cookies||[];
    if(ck.length){
      h+=`<div class="sec" style="margin-top:10px">🍪 Cookies (${ck.length})</div>`;
      h+='<table class="tbl"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Issues</th></tr></thead><tbody>';
      ck.forEach(c=>{h+=`<tr>
        <td class="mono" style="font-size:10px;color:var(--cyan)">${escH(c.name)}</td>
        <td>${c.secure?'<span class="c-green">✓</span>':'<span class="c-red">✗</span>'}</td>
        <td>${c.httponly?'<span class="c-green">✓</span>':'<span class="c-red">✗</span>'}</td>
        <td class="mono c-dim" style="font-size:9px">${escH(c.samesite||'—')}</td>
        <td class="c-dim" style="font-size:9px">${escH((c.issues||[]).join(', ')||'—')}</td>
      </tr>`;});
      h+='</tbody></table>';
    }

    // Methods + CORS
    const m=data.methods||{}, cors=data.cors||{};
    if((m.allowed&&m.allowed.length)||cors.allow_origin){
      h+='<div class="sec" style="margin-top:10px">🔧 Methods & CORS</div>';
      if(m.allowed&&m.allowed.length){
        h+=`<div style="font-size:10px;margin-bottom:4px"><span class="c-dim">Allowed:</span> `+
           m.allowed.map(x=>`<span class="badge" style="font-size:8px;background:var(--bg3);border:1px solid var(--border);color:${(m.risky||[]).includes(x)?'var(--red)':'var(--text2)'}">${escH(x)}</span>`).join(' ')+`</div>`;
      }
      if(cors.allow_origin){
        h+=`<div style="font-size:10px"><span class="c-dim">Access-Control-Allow-Origin:</span> <span class="mono c-cyan">${escH(cors.allow_origin)}</span>${cors.note?` <span style="color:var(--orange)">— ${escH(cors.note)}</span>`:''}</div>`;
      }
    }

    if(res.body_preview){
      h+='<div class="sec" style="margin-top:10px">📄 Body Preview</div>';
      h+=`<pre style="font-family:monospace;font-size:9px;color:var(--text2);background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:7px;max-height:180px;overflow:auto;white-space:pre-wrap;word-break:break-all">${escH(res.body_preview)}</pre>`;
    }
    return h;
  }

  case 'content_intel':{
    let h='';
    if(data.error) return `<div class="alert a-yellow">${escH(data.error)}</div>`;
    const cat=data.categories||{};
    const cnt=data.counts||{};
    const ss=data.sources_scanned||{};
    h+=`<div class="stat-row" style="margin-bottom:12px">
      <div class="stat-box"><div class="stat-n ${data.total?'c-cyan':'c-dim'}" style="font-size:28px">${data.total||0}</div><div class="stat-l">Items Extracted</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${ss.js_files||0}</div><div class="stat-l">JS Files</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${ss.inline_scripts||0}</div><div class="stat-l">Inline</div></div>
    </div>`;
    if(!data.total) return h+'<div class="alert a-green">✓ Nothing interesting extracted from HTML/JS</div>';

    // group config: key -> [label, color, icon, isSensitive]
    const groups=[
      ['databases','Database URIs','var(--red)','🗄️'],
      ['cloud_storage','Cloud Storage','var(--orange)','☁️'],
      ['api_endpoints','API Endpoints','var(--purple)','🔌'],
      ['sensitive','Sensitive Info','var(--red)','🔐'],
      ['urls_external','External Sources','var(--yellow)','🌐'],
      ['urls_internal','Internal URLs','var(--cyan)','🔗'],
      ['endpoints','Endpoints / Paths','var(--cyan)','📍'],
      ['internal_hosts','Internal Hosts','var(--orange)','🏠'],
      ['ip_addresses','IP Addresses','var(--text2)','🔢'],
      ['emails','Emails','var(--text2)','✉️'],
    ];
    const sevc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--text2)'};
    groups.forEach(([key,label,color,ico])=>{
      const items=cat[key]||[];
      if(!items.length) return;
      h+=`<div class="sec" style="color:${color};margin-top:10px">${ico} ${label} <span class="c-dim" style="font-weight:400">(${items.length}${cnt[key]>=400?'+':''})</span></div>`;
      h+='<div style="display:flex;flex-direction:column;gap:3px">';
      items.slice(0,40).forEach(it=>{
        const kindBadge=it.kind?`<span class="badge" style="font-size:8px;background:var(--bg3);border:1px solid var(--border);color:${sevc[it.severity]||'var(--text2)'}">${escH(it.kind)}</span>`:'';
        const src=it.source?`<span class="mono c-dim" style="font-size:8px;margin-left:auto;white-space:nowrap;flex-shrink:0">${escH(it.source)}</span>`:'';
        const topRow=(kindBadge||src)?`<div style="display:flex;align-items:center;gap:6px;margin-bottom:3px">${kindBadge}${src}</div>`:'';
        h+=`<div style="font-family:monospace;font-size:10px;background:var(--bg3);border:1px solid var(--border);border-radius:4px;padding:5px 8px">
          ${topRow}<div style="color:var(--text);overflow-wrap:anywhere;white-space:pre-wrap;line-height:1.45">${escH(it.value)}</div>
        </div>`;
      });
      if(items.length>40) h+=`<div class="c-dim" style="font-size:9px;padding:2px 4px">+ ${items.length-40} more…</div>`;
      h+='</div>';
    });
    return h;
  }

  case 'takeover':{
    const res=data.results||[];
    let h=`<div class="c-dim" style="font-size:11px;margin-bottom:8px">${data.checked||0} names checked against ${data.fingerprints||0} service fingerprints (can-i-take-over-xyz + Kumo CNAME map)</div>`;
    if(!res.length) return h+'<div class="alert a-green">✓ No dangling CNAMEs or unclaimed services</div>';
    const vc={vulnerable:'b-fail',unregistered:'b-fail',dangling:'b-warn','edge case':'b-info'};
    h+='<table class="tbl"><thead><tr><th>Verdict</th><th>Name</th><th>CNAME</th><th>Evidence</th></tr></thead><tbody>';
    res.forEach(r=>{h+=`<tr><td><span class="badge ${vc[r.verdict]||'b-info'}">${escH((r.verdict||'').toUpperCase())}</span></td><td class="mono" style="font-size:10.5px">${escH(r.subdomain)}${r.service?`<div class="c-dim" style="font-size:9.5px">${escH(r.service)}</div>`:''}</td><td class="mono c-dim" style="font-size:10px;word-break:break-all">${escH(r.cname||'')}</td><td style="font-size:10.5px;color:var(--text2)">${escH(r.evidence||'')}</td></tr>`;});
    return h+'</tbody></table>';
  }
  case 'surface':{
    let h=`<div class="c-dim" style="font-size:11px;margin-bottom:8px">${escH(data.note||'')}</div>`;
    const hosts=data.hosts||[];
    if(!hosts.length) return h;
    h+='<table class="tbl"><thead><tr><th>Host</th><th>HTTP</th><th>Title</th><th>Findings</th></tr></thead><tbody>';
    hosts.forEach(x=>{const ht=x.http||{};const n=(x.findings||[]).length;const worst=(x.findings||[]).map(f=>f.severity).sort((a,b)=>SEV_RANK[a]-SEV_RANK[b])[0];
      h+=`<tr><td class="mono" style="font-size:10.5px"><a href="${escH(ht.url||('https://'+x.host))}" target="_blank" rel="noopener" class="c-cyan">${escH(x.host)}</a>${x.cms?`<div class="c-dim" style="font-size:9.5px">${escH(x.cms)}</div>`:''}</td><td class="mono" style="font-size:10px">${escH(ht.status||'')}</td><td style="font-size:10.5px;color:var(--text2)">${escH((ht.title||'').slice(0,60))}</td><td>${n?`<span class="badge ${worst==='critical'||worst==='high'?'b-fail':'b-warn'}">${n}</span>`:'<span class="c-dimmer">0</span>'}</td></tr>`;});
    h+='</tbody></table>';
    if((data.findings||[]).length){h+='<div class="sec">Findings on subdomains</div>'+findingRows(data.findings);}
    return h;
  }
  case 'origin':{
    if(data.note) return `<div class="alert a-green">${escH(data.note)}</div>`;
    let h=kv('Behind',`<span class="c-cyan">${escH(data.cdn||'')}</span>`)+kv('Front IP',`<span class="mono">${escH(data.front_ip||'')}</span>`);
    const c=data.candidates||[];
    if(!c.length) return h+'<div class="c-dim" style="margin-top:8px">No candidate addresses outside the CDN were found.</div>';
    const vc={confirmed:'b-fail',likely:'b-warn',edge:'b-info',no:'b-dim'};
    h+='<table class="tbl" style="margin-top:8px"><thead><tr><th>IP</th><th>Verdict</th><th>Seen in</th><th>Detail</th></tr></thead><tbody>';
    c.forEach(x=>{h+=`<tr><td class="mono" style="font-size:10.5px">${escH(x.ip)}</td><td><span class="badge ${vc[x.verdict]||'b-dim'}">${escH(x.verdict.toUpperCase())}</span></td><td style="font-size:10px;color:var(--text2)">${escH((x.sources||[]).slice(0,3).join(', '))}</td><td style="font-size:10px;color:var(--text3)">${escH(x.detail||'')}</td></tr>`;});
    return h+'</tbody></table>';
  }
  case '2shell':{
    const cv=data.coverage||[];
    const rank={vulnerable:0,verify:1,not_vulnerable:2,not_detected:3,not_remote:4};
    const lab={vulnerable:['VULNERABLE','b-fail'],verify:['VERIFY','b-warn'],not_vulnerable:['PATCHED','b-pass'],not_detected:['NOT SEEN','b-dim'],not_remote:['LOCAL ONLY','b-dim']};
    let h=`<div class="c-dim" style="font-size:11px;margin-bottom:6px">${escH(data.note||'')}</div>`;
    if((data.stack||[]).length) h+=kv('Stack seen','<div class="chips-row">'+data.stack.map(s=>`<span class="tag">${escH(s)}</span>`).join('')+'</div>');
    if((data.findings||[]).length) h+='<div class="sec">Findings</div>'+findingRows(data.findings);
    h+='<div class="sec">Coverage</div><table class="tbl"><thead><tr><th>Status</th><th>Name</th><th>Product</th><th>Check</th><th>Detail</th></tr></thead><tbody>';
    cv.slice().sort((a,b)=>(rank[a.status]??5)-(rank[b.status]??5)).forEach(c=>{const [t,cl]=lab[c.status]||[c.status,'b-dim'];
      h+=`<tr><td><span class="badge ${cl}">${escH(t)}</span></td><td style="font-weight:700;font-size:11px">${escH(c.name)}${c.kev?' <span class="badge b-kev" title="CISA KEV since '+escH(c.kev)+'">KEV</span>':''}<div class="c-dim mono" style="font-size:9px">${escH((c.cves||[]).slice(0,2).join(' · '))}${(c.cves||[]).length>2?' +'+((c.cves.length-2)):''}</div></td><td style="font-size:10.5px;color:var(--text2)">${escH(c.product)}</td><td class="c-dim" style="font-size:10px">${escH(c.check)}</td><td style="font-size:10px;color:var(--text3)">${escH(c.detail||'')}</td></tr>`;});
    return h+'</tbody></table>';
  }
  case 'panels':{
    const ps=data.panels||[];
    let h='';
    if(data.cdn&&data.cdn_note) h+=`<div class="alert a-yellow" style="font-size:10px;padding:5px 8px;margin-bottom:6px">${escH(data.cdn_note)}</div>`;
    if(!ps.length){
      h+='<div class="c-dim">No control panel identified</div>';
      if(data.unexplained_ports?.length) h+=`<div class="c-dim" style="font-size:10px;margin-top:5px">Open on panel ports with nothing identifying them: ${escH(data.unexplained_ports.join(', '))}</div>`;
      return h;
    }
    const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--green)'};
    // Status and size, as the endpoints and CMS modules show them. On a panel
    // the status is the most informative part: 401 or 403 is a login that is
    // there and refusing, 200 is one that answered.
    h+='<table class="tbl"><thead><tr><th>Panel</th><th>Where</th><th>Status</th><th>Size</th><th>Severity</th></tr></thead><tbody>';
    ps.forEach(p=>{
      const where=p.port?('port '+p.port):escH(p.path||'/');
      const st = (p.status===undefined||p.status===null)
        ? '<span class="c-dim" style="font-size:10px">—</span>'
        : (p.url
            ? `<a href="${escH(p.url)}" target="_blank" class="c-cyan" style="font-size:10px">[${escH(p.status)}]</a>`
            : `<span class="c-cyan" style="font-size:10px">[${escH(p.status)}]</span>`);
      h+=`<tr><td style="font-weight:700;font-size:11px">${escH(p.panel)}${p.version?` <span class="c-yellow mono" style="font-size:10px">${escH(p.version)}</span>`:''}</td>`
       + `<td class="mono c-cyan" style="font-size:10px">${where}</td>`
       + `<td style="white-space:nowrap">${st}</td>`
       + `<td class="mono c-dim" style="font-size:9px;white-space:nowrap">${p.size===undefined||p.size===null?'—':fmtBytes(p.size)}</td>`
       + `<td style="color:${sc[p.severity]||'var(--text)'};font-weight:700;font-size:10px">${escH((p.severity||'').toUpperCase())}</td></tr>`;
      if(p.signals?.length) h+=`<tr><td colspan="5" class="c-dim" style="font-size:9px;padding-top:0">matched: ${escH(p.signals.join(' · '))}</td></tr>`;
    });
    h+='</tbody></table>';
    (data.findings||[]).forEach(f=>{
      h+=`<div class="alert a-red" style="font-size:10px;padding:6px 8px;margin:4px 0"><b>${escH(f.name)}</b><div style="margin-top:3px;color:var(--text2)">${escH(f.detail)}</div></div>`;
    });
    if(data.unexplained_ports?.length) h+=`<div class="c-dim" style="font-size:10px;margin-top:6px">Also open with nothing identifying them: ${escH(data.unexplained_ports.join(', '))}</div>`;
    return h;
  }

  case 'cms':{
    if(!data.cms){
      // A platform may be identified without Kumo having deep checks for it.
      // Saying "no CMS" there would be wrong: there is one, it just isn't
      // one of the three that get probed.
      const nd = data.not_deep_scanned||[];
      if(nd.length){
        return kv('Platform',nd.map(p=>`<span class="badge b-purple">${escH(p)}</span>`).join(' '))
          + `<div class="c-yellow" style="font-size:11px;margin-top:8px">`
          + `No deep checks for ${nd.length>1?'these platforms':'this platform'} yet`
          + `</div>`
          + `<div class="c-dim" style="font-size:10px;margin-top:4px">`
          + `Deep checks cover WordPress, Joomla, Drupal, PrestaShop and Magento.</div>`;
      }
      return '<div class="c-dim">No CMS identified'
        + (data.note? ' — ' + escH(data.note) : '')
        + '</div>';
    }
    let h='';
    const conf = data.confidence==='high'?'b-pass':'b-info';
    h+=kv('CMS',`<span class="c-cyan" style="font-weight:700">${escH(data.cms_name||data.cms)}</span>`
      + ` <span class="badge ${conf}" style="margin-left:6px">${escH(data.confidence)} confidence</span>`);
    if(data.version) h+=kv('Version',`<span class="c-yellow mono">${escH(data.version)}</span>`
      + ` <span class="c-dim" style="font-size:10px">from ${escH(data.version_source||'')}</span>`);
    if(data.signals?.length) h+=kv('Detected by',`<span class="c-dim" style="font-size:10px">${escH(data.signals.join(' · '))}</span>`);
    if(data.addons?.length) h+=kv('Also running',
      data.addons.map(a=>`<span class="badge b-info">${escH(a)}</span>`).join(' '));
    if(data.platform_conflict) h+=kv('Note',
      `<span class="c-yellow" style="font-size:11px">${escH(data.platform_conflict)}</span>`);

    const f=data.findings||[];
    if(f.length){
      const sc={critical:'var(--red)',high:'var(--orange)',medium:'var(--yellow)',low:'var(--green)',info:'var(--text3)'};
      h+='<div class="sec">Findings</div>';
      // Status and size alongside the path, as the endpoints module does. They
      // are what lets a finding be judged instead of taken on trust: a 401 is
      // the thing being there and asking for credentials, which is also why
      // its severity was reduced, and a few hundred bytes where a credentials
      // file was expected is usually an error page.
      h+='<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Path</th><th>Status</th><th>Size</th></tr></thead><tbody>';
      f.forEach(x=>{
        const inf = x.confidence==='version-inference'
          ? ' <span class="badge b-info" style="font-size:8px">inferred</span>' : '';
        const st = (x.status===undefined||x.status===null)
          ? '<span class="c-dim" style="font-size:10px">—</span>'
          : (x.url
              ? `<a href="${escH(x.url)}" target="_blank" class="c-cyan" style="font-size:10px">[${escH(x.status)}]</a>`
              : `<span class="c-cyan" style="font-size:10px">[${escH(x.status)}]</span>`);
        h+=`<tr><td style="color:${sc[x.severity]||'var(--text)'};font-weight:700;font-size:10px">${escH((x.severity||'').toUpperCase())}</td>`
         + `<td style="font-size:11px">${escH(x.name||'')}${inf}</td>`
         + `<td class="mono c-cyan" style="font-size:10px">${escH(x.path||'')}</td>`
         + `<td style="white-space:nowrap">${st}</td>`
         + `<td class="mono c-dim" style="font-size:9px;white-space:nowrap">${x.size===undefined||x.size===null?'—':fmtBytes(x.size)}</td></tr>`;
      });
      h+='</tbody></table>';
    }

    const u=data.users||[];
    if(u.length){
      h+='<div class="sec" style="color:var(--yellow)">Users exposed</div>';
      h+='<div style="display:flex;gap:4px;flex-wrap:wrap">';
      u.forEach(x=>h+=`<span class="tag">${escH(x.slug||'')}${x.name?` <span class="c-dim">(${escH(x.name)})</span>`:''}</span>`);
      h+='</div>';
    }
    [['plugins','Plugins'],['themes','Themes']].forEach(([k,label])=>{
      const items=data[k]||[];
      if(!items.length) return;
      h+=`<div class="sec">${label} (${items.length})</div>`;
      h+='<div style="display:flex;gap:4px;flex-wrap:wrap">';
      items.forEach(x=>h+=`<span class="tag">${escH(x.name)}${x.version?` <span class="c-yellow">${escH(x.version)}</span>`:''}</span>`);
      h+='</div>';
    });
    h+=`<div class="c-dim" style="font-size:10px;margin-top:8px">${data.paths_probed||0} ${escH(data.cms)} path(s) probed</div>`;
    return h;
  }

  case 'api_fuzzer':{
    let h='';
    const eps=data.endpoints||[];
    const gql=data.graphql;
    h+=`<div class="stat-row" style="margin-bottom:10px">
      <div class="stat-box"><div class="stat-n ${data.total?'c-red':'c-green'}">${data.total||0}</div><div class="stat-l">Endpoints Found</div></div>
      <div class="stat-box"><div class="stat-n c-dim">${data.base_found||'—'}</div><div class="stat-l">API Base</div></div>
    </div>`;
    if(data.error) return h+`<div class="alert a-yellow">${escH(data.error)}</div>`;
    if(gql){
      const gc=gql.severity==='high'?'var(--orange)':'var(--yellow)';
      h+=`<div class="alert" style="border:1px solid var(--border);margin-bottom:8px;padding:7px 10px">
        <div style="font-weight:700;font-size:11px;color:${gc}">⚡ GraphQL — ${escH(gql.path)} <span class="mono c-dim" style="font-size:9px;font-weight:400">${fmtBytes(gql.size)}</span></div>
        <div style="font-size:10px;color:var(--text2);margin-top:3px">${escH(gql.detail)}</div>
      </div>`;
    }
    const sc={'critical':'var(--red)','high':'var(--orange)','medium':'var(--yellow)','low':'var(--text2)','info':'var(--text3)'};
    const specs=data.specs||[], disc=data.discovered||[], bases=data.bases_found||[];

    if(bases.length>1){
      h+=`<div style="font-size:10px;margin-bottom:6px"><span class="c-dim">API bases responding:</span> `+
         bases.map(b=>`<span class="badge" style="font-size:8px;background:var(--bg3);border:1px solid var(--border);color:var(--cyan)">${escH(b.path)}</span>`).join(' ')+`</div>`;
    }

    if(specs.length){
      h+=`<div class="sec" style="color:var(--purple)">📘 API Specs & Docs (${specs.length})</div>`;
      h+='<table class="tbl"><thead><tr><th>SEV</th><th>Path</th><th>What</th><th>Status</th><th>Size</th></tr></thead><tbody>';
      specs.forEach(s=>{h+=`<tr>
        <td style="color:${sc[s.severity]||'var(--text)'};font-weight:700;font-size:9px">${escH((s.severity||'').toUpperCase())}</td>
        <td class="mono" style="font-size:10px;color:var(--cyan)">${escH(s.path)}</td>
        <td style="font-size:10px">${escH(s.name)}</td>
        <td><span class="badge" style="background:var(--bg3);border:1px solid var(--border);font-size:9px">[${s.status}]</span></td>
        <td class="mono c-dim" style="font-size:9px;white-space:nowrap">${fmtBytes(s.size)}</td>
      </tr>`;});
      h+='</tbody></table>';
    }

    if(disc.length){
      h+=`<div class="sec" style="color:var(--green)">🔗 Routes Discovered in JavaScript (${disc.length})</div>`;
      h+='<table class="tbl"><thead><tr><th>SEV</th><th>Endpoint</th><th>Status</th><th>Size</th></tr></thead><tbody>';
      disc.forEach(d=>{h+=`<tr>
        <td style="color:${sc[d.severity]||'var(--text)'};font-weight:700;font-size:9px">${escH((d.severity||'').toUpperCase())}</td>
        <td class="mono" style="font-size:10px;color:var(--cyan);overflow-wrap:anywhere">${escH(d.path)}</td>
        <td><span class="badge" style="background:var(--bg3);border:1px solid var(--border);font-size:9px">[${d.status}]</span></td>
        <td class="mono c-dim" style="font-size:9px;white-space:nowrap">${fmtBytes(d.size)}</td>
      </tr>`;});
      h+='</tbody></table>';
    }

    if(!eps.length&&!gql&&!specs.length&&!disc.length) return h+'<div class="alert a-green">✓ No API endpoints found</div>';
    if(eps.length){
      h+='<div class="sec">API Endpoints</div>';
      h+='<table class="tbl"><thead><tr><th>SEV</th><th>Endpoint</th><th>Name</th><th>Status</th><th>Size</th></tr></thead><tbody>';
      eps.forEach(e=>{
        h+=`<tr>
          <td style="color:${sc[e.severity]||'var(--text)'};font-weight:700;font-size:9px">${escH((e.severity||'').toUpperCase())}</td>
          <td class="mono" style="font-size:10px;color:var(--cyan)">${escH(e.path)}</td>
          <td style="font-size:10px">${escH(e.name)}</td>
          <td><span class="badge" style="background:var(--bg3);border:1px solid var(--border);font-size:9px">[${e.status}]</span></td>
          <td class="mono c-dim" style="font-size:9px;white-space:nowrap">${fmtBytes(e.size)}</td>
        </tr>`;
      });
      h+='</tbody></table>';
    }
    return h;
  }

  default:
    return `<pre style="font-size:10px;white-space:pre-wrap;color:var(--text2)">${escH(JSON.stringify(data,null,2).slice(0,500))}</pre>`;
  }
}

// ── Bug bounty panel (right sidebar): newest public targets, one click to scan ──
const BB = {hackerone:['H1','HackerOne','var(--text2)'], bugcrowd:['BC','Bugcrowd','var(--yellow)'],
            intigriti:['INT','Intigriti','var(--purple)'], yeswehack:['YWH','YesWeHack','var(--red)']};
let bbData = null, bbTab = 'latest', bbTarget = null;

async function loadBounty(refresh) {
  const panel = document.getElementById('bbPanel');
  const msg = t => `<div style="color:var(--text3);font-size:11px;text-align:center;padding:14px 0">${escH(t)}</div>`;
  if (refresh) panel.innerHTML = msg('Loading the newest targets…');
  try {
    const r = await fetch('/api/bounty' + (refresh ? '?refresh=1' : ''));
    const d = await r.json();
    if (d.error || !d.latest) { bbData = null; panel.innerHTML = msg(d.error || 'No list available'); return; }
    bbData = d;
  } catch (e) { panel.innerHTML = msg('The bug bounty list could not be loaded'); return; }
  renderBounty();
}

function renderBounty() {
  if (!bbData) return;
  const rows = (bbTab === 'latest' ? bbData.latest : bbData.platforms[bbTab]) || [];
  document.getElementById('bbTabs').innerHTML = [['latest','All','All platforms'], ...Object.entries(BB).map(([k,v]) => [k, v[0], v[1]])]
    .map(([k,t,full]) => `<button type="button" class="bb-tab${k===bbTab?' on':''}" title="${full}" aria-pressed="${k===bbTab}" onclick="bbTab='${k}';renderBounty()">${t}</button>`).join('');
  const age = r => { const h = (Date.now() / 1000 - r.added) / 3600;
    return !r.exact ? (r.days <= 1.1 ? '< 1d' : '< ' + Math.ceil(r.days) + 'd') : h < 1 ? 'just now' : h < 48 ? Math.round(h) + 'h ago' : Math.round(h / 24) + 'd ago'; };
  const list = rows.map((r, i) => {
    const p = BB[r.platform] || ['?', r.platform, 'var(--text2)'];
    const name = r.url && /^https:\/\//.test(r.url) ? `<a href="${escH(r.url)}" target="_blank" rel="noopener" title="Read the program's rules">${escH(r.program)} ↗</a>` : escH(r.program);
    return `<div class="bb-row"><span class="bb-tag" style="color:${p[2]}" title="${escH(p[1])}">${escH(p[0])}</span>
      <div style="flex:1;min-width:0"><button type="button" class="bb-go" title="Scan ${escH(r.domain)} now" onclick="scanBounty(${i})">${r.wildcard?'<span style="color:var(--text3)">*.</span>':''}${escH(r.domain)}</button>
      <div class="bb-sub">${name}${r.more ? ` · +${r.more} more new` : ''}</div></div>
      <span class="bb-age" title="${r.exact ? 'Added ' + escH(new Date(r.added * 1000).toLocaleString()) : 'Added some time in the last ' + Math.ceil(r.days) + ' day(s)'}">${age(r)}</span></div>`;
  }).join('');
  const notes = ['Click a domain to scan it. Some programs forbid scanners: read the rules first.'];
  if (rows.length < 10) notes.push(`Nothing else was added in ${bbData.window_days} days.`);
  if (bbData.stale) notes.push('GitHub did not answer, this is the last saved list.');
  document.getElementById('bbPanel').innerHTML = list + `<div class="bb-sub" style="margin-top:7px">${notes.map(escH).join(' ')}</div>`;
}

function scanBounty(i) {
  const r = ((bbTab === 'latest' ? bbData.latest : bbData.platforms[bbTab]) || [])[i];
  if (!r) return;
  if (scanning) { toast('warn', paused ? 'The last scan is only stopped' : 'A scan is running', `Press ${paused ? 'RESET' : 'STOP, then RESET'} first, then pick ${r.domain}`); return; }
  bbTarget = r;
  document.getElementById('domInput').value = r.domain;
  startScan(false);
  window.scrollTo({top: 0, behavior: 'smooth'});
}

// ── Dorks panel renderer (right sidebar) ──
function renderDorksPanel(data, domain) {
  if (!data || typeof data !== 'object') return;
  const panel = document.getElementById('dorksPanel');
  panel.innerHTML = '';
  let count = 0;
  Object.entries(data).forEach(([cat, items]) => {
    const catDiv = document.createElement('div');
    catDiv.innerHTML = `<div class="sec">${escH(cat)}</div>`;
    items.forEach(([label, query]) => {
      count++;
      const idx = count;
      const item = document.createElement('div');
      item.className = 'dork-item';
      item.innerHTML = `
        <div class="dork-lbl">[${String(idx).padStart(2,'0')}] ${escH(label)}</div>
        <div class="dork-q" onclick="window.open('https://www.google.com/search?q='+encodeURIComponent(this.textContent),'_blank')" title="Click to open in Google">${escH(query)}</div>`;
      catDiv.appendChild(item);
    });
    panel.appendChild(catDiv);
  });
}

// ── OSINT panel renderer (right sidebar) ──
function renderOsintPanel(data) {
  if (!data || typeof data !== 'object') return;
  const panel = document.getElementById('osintPanel');
  panel.innerHTML = '';
  Object.entries(data).forEach(([cat, items]) => {
    const catDiv = document.createElement('div');
    catDiv.innerHTML = `<div class="sec">${escH(cat)}</div>`;
    items.forEach(([label, url]) => {
      catDiv.innerHTML += `<div class="url-row"><span class="url-lbl">${escH(label)}</span><a href="${escH(url)}" target="_blank">${escH(url.length>50?url.slice(0,47)+'…':url)}</a></div>`;
    });
    panel.appendChild(catDiv);
  });
}

// ── Dork result count fetcher (client-side, opens Google) ──

// ── Screenshot fallback chain ──
function tryFallbackScreenshot(img, cardId, fallbacks, siteUrl) {
  if (!fallbacks || fallbacks.length === 0) {
    // All fallbacks exhausted — show error div
    img.style.display = 'none';
    const errDiv = document.getElementById(cardId+'-err');
    if (errDiv) errDiv.style.display = 'flex';
    return;
  }
  const next = fallbacks[0];
  const rest = fallbacks.slice(1);
  img.onerror = () => tryFallbackScreenshot(img, cardId, rest, siteUrl);
  img.src = next;
}

// ── Card creation ──
// pre: '' for the main target, 'h3-' for a subdomain's own set of cards
function createCard(id, desc, pre = '', grid = scanGrid) {
  const card = document.createElement('div');
  card.className = 'card running';
  card.id = 'card-'+pre+id;
  card.style.setProperty('--i', Math.min(grid.querySelectorAll('.card').length, 12));
  card.innerHTML = `<div class="spot-layer"></div>
    <div class="c-head" onclick="toggleCard('${pre}${id}')">
      <span class="c-icon">${ICONS[id]||'📋'}</span>
      <span class="c-title">${escH(desc)}</span>
      <div class="c-badges" id="badges-${pre}${id}"></div>
      <span class="c-chev open" id="chev-${pre}${id}">▶</span>
    </div>
    <div class="c-body open" id="body-${pre}${id}">${renderSkeleton()}</div>`;
  return card;
}

function toggleCard(id) {
  document.getElementById('body-'+id)?.classList.toggle('open');
  document.getElementById('chev-'+id)?.classList.toggle('open');
}

function fillCard(id, data, pre = '') {
  const body = document.getElementById('body-'+pre+id);
  const badges = document.getElementById('badges-'+pre+id);
  // A throwing renderer used to leave the card showing its loading skeleton
  // forever: the pill was already marked done, innerHTML was never assigned,
  // and applyCardSeverity (which clears 'running') never ran. The scan looked
  // finished while one card span permanently. A render failure is now visible
  // in the card itself, and the card always leaves the running state.
  try {
    if (body) body.innerHTML = renderContent(id, data) + v3Extras(id, data);
    if (badges) badges.innerHTML = getBadges(id, data);
  } catch (e) {
    console.error('render failed for module', id, e);
    if (body) body.innerHTML = '<div class="alert a-red" style="font-size:11px;padding:6px 8px">'
      + 'Could not render this module\'s result: ' + escH(String(e && e.message || e))
      + '<div class="c-dim" style="margin-top:4px;font-size:10px">The scan data was received; '
      + 'this is a display error. See the browser console.</div></div>';
    if (badges) badges.innerHTML = '<span class="badge b-warn">render error</span>';
  }
  applyCardSeverity(pre+id, badges);
}

/* Derive a card's glow colour from the badges it just rendered, so every
   module gets severity glow without any per-module wiring. */
function applyCardSeverity(id, badges) {
  const card = document.getElementById('card-'+id);
  if (!card) return;
  card.classList.remove('running','sev-crit','sev-warn','sev-ok');
  const b = badges ? badges.innerHTML : '';
  if (/b-fail/.test(b))       card.classList.add('sev-crit');
  else if (/b-warn/.test(b))  card.classList.add('sev-warn');
  else if (/b-pass/.test(b))  card.classList.add('sev-ok');
}

// ── HTTP options ──
const UA_PRESETS = __UA_PRESETS_JSON__;
const HTTP_HDR_NOTE = 'One "Name: value" per line. Sent only to the target and its subdomains.';

function initHttpPanel(){
  const sel = document.getElementById('uaSelect');
  const opts = [['', 'Default (Chrome)'], ...Object.keys(UA_PRESETS).map(k => [k, k]), ['random', 'random (rotate per request)'], ['custom', 'custom…']];
  sel.innerHTML = opts.map(([v, t]) => `<option value="${escH(v)}">${escH(t)}</option>`).join('');
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem('kumo-http') || '{}') || {}; } catch(e) {}
  if (saved.ua && [...sel.options].some(o => o.value === saved.ua)) sel.value = saved.ua;
  document.getElementById('uaCustom').value = saved.uaCustom || '';
  document.getElementById('hdrInput').value = saved.headers || '';
  document.getElementById('proxyInput').value = saved.proxy || '';
  document.getElementById('rateInput').value = saved.rate || '';
  onHttpChange(true);
}

function toggleHttpPanel(){
  const panel = document.getElementById('httpPanel');
  const btn = document.getElementById('httpBtn');
  const on = panel.classList.toggle('on');
  btn.classList.toggle('on', on);
  btn.setAttribute('aria-expanded', on ? 'true' : 'false');
}

function parseHeaderLines(text){
  const headers = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const i = line.indexOf(':');
    if (i < 1) throw new Error(`Invalid header: ${line}`);
    const name = line.slice(0, i).trim();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) throw new Error(`Invalid header name: ${name}`);
    headers[name] = line.slice(i + 1).trim();
  }
  return headers;
}

const PROXY_RE = /^(https?|socks5h?):\/\/([^\s:@\/]+(:[^\s@\/]*)?@)?([\w.\-]+|\[[0-9a-fA-F:.]+\])(:\d{1,5})?\/?$/;
function getHttpOptions(){
  const sel = document.getElementById('uaSelect').value;
  const ua = sel === 'custom' ? document.getElementById('uaCustom').value.trim() : sel;
  const proxy = document.getElementById('proxyInput').value.trim();
  if (proxy && !PROXY_RE.test(proxy)) throw new Error('Proxy must look like http://host:port or socks5h://host:port');
  const rateTxt = document.getElementById('rateInput').value.trim();
  const rate = rateTxt === '' ? null : Number(rateTxt);
  if (rate !== null && (!isFinite(rate) || rate < 0)) throw new Error('Rate must be a positive number');
  return {user_agent: ua || null, headers: parseHeaderLines(document.getElementById('hdrInput').value),
          proxy: proxy || null, rate: rate || null};
}

function onHttpChange(skipSave){
  const sel = document.getElementById('uaSelect').value;
  const custom = document.getElementById('uaCustom');
  custom.hidden = sel !== 'custom';
  const preview = document.getElementById('uaPreview');
  preview.textContent = sel === 'custom' ? '' : sel === 'random' ? 'A different browser User-Agent is picked for every request.' : (UA_PRESETS[sel || 'chrome'] || '');
  const note = document.getElementById('hdrNote');
  let count = 0;
  try {
    count = Object.keys(parseHeaderLines(document.getElementById('hdrInput').value)).length;
    note.textContent = HTTP_HDR_NOTE; note.classList.remove('err');
  } catch(e) {
    note.textContent = e.message; note.classList.add('err');
  }
  const proxyEl = document.getElementById('proxyInput'), proxyNote = document.getElementById('proxyNote');
  const pv = proxyEl.value.trim();
  const proxyOk = !pv || PROXY_RE.test(pv);
  proxyNote.textContent = proxyOk ? 'Burp, ZAP or socks5h://. Target traffic only.' : 'Use http://host:port, https:// or socks5h://';
  proxyNote.classList.toggle('err', !proxyOk);
  const rv = document.getElementById('rateInput').value.trim();
  const active = (sel && !(sel === 'custom' && !custom.value.trim())) || count > 0 || !!pv || !!rv;
  document.getElementById('httpBtn').classList.toggle('set', active);
  if (skipSave === true) return;
  try {
    localStorage.setItem('kumo-http', JSON.stringify({ua: sel, uaCustom: custom.value, headers: document.getElementById('hdrInput').value,
                                                     proxy: pv, rate: rv}));
  } catch(e) {}
}

// ── Scan ──
function newScanId(){ return (crypto.randomUUID?crypto.randomUUID():Date.now()+'-'+Math.random().toString(16).slice(2)); }

// Same rules as clean_domain() on the server, so the UI never starts a scan the API will refuse.
function cleanDomain(raw) {
  let d = String(raw || '').trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.\-]*:\/\//, '').split(/[\/?#\\]/)[0];
  d = d.slice(d.lastIndexOf('@') + 1).split(':')[0].trim().replace(/\.+$/, '');
  if (!d) return null;
  if (/[^\x00-\x7f]/.test(d)) { try { d = new URL('http://' + d).hostname; } catch(e) { return null; } }
  if (d.length > 253) return null;
  return /^(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(d) ? d : null;
}

async function startScan(fast) {
  const rawDomain = document.getElementById('domInput').value.trim();
  if (!rawDomain) return;
  const domain = cleanDomain(rawDomain);
  if (scanning) {
    if (domain && domain !== currentDomain) toast('warn', `${currentDomain} is ${paused ? 'only stopped' : 'still being scanned'}`, `Press ${paused ? 'RESET' : 'STOP, then RESET'} first, then scan ${domain}`);
    else if (domain && paused) toast('info', 'This scan is stopped', 'Press CONTINUE to go on');
    return;
  }
  if (!domain) {
    toast('err', 'Invalid domain', 'Use a hostname like example.com (a URL is fine too)');
    document.getElementById('domInput').focus();
    return;
  }
  if (domain !== rawDomain) document.getElementById('domInput').value = domain;
  const pickedMods = [...activeModules].filter(m => MODULES[m] && (!fast || !SLOW.has(m)));
  if (!pickedMods.length) {
    toast('err', 'No modules selected', fast ? 'Every selected module is a slow one: pick more or run a full scan' : 'Turn on at least one module');
    return;
  }
  let httpOpts;
  try { httpOpts = getHttpOptions(); }
  catch(e) {
    const panel = document.getElementById('httpPanel');
    if (!panel.classList.contains('on')) toggleHttpPanel();
    onHttpChange(true);
    toast('err', 'Check the HTTP options', e.message);
    return;
  }
  // A bug bounty target comes with the hosts its program forbids: never contact them
  const outOfScope = bbTarget && bbTarget.domain === domain ? (bbTarget.exclude || []) : [];
  if (outOfScope.length) toast('info', 'Out of scope hosts are skipped', outOfScope.slice(0, 4).join(', ') + (outOfScope.length > 4 ? ` and ${outOfScope.length - 4} more` : ''));

  const mods = [...SCAN_ORDER.filter(m => activeModules.has(m)), ...Object.keys(MODULES).filter(m => activeModules.has(m) && !SCAN_ORDER.includes(m))];
  const toRun = fast ? mods.filter(m => !SLOW.has(m)) : mods;
  const sweep = toRun.includes('surface');          // it needs the list of names
  if (sweep && !toRun.includes('subdomains') && MODULES.subdomains) toRun.splice(toRun.indexOf('surface'), 0, 'subdomains');
  const before = runId, id = newScanId();
  enterScan(id, domain, toRun, sweep, outOfScope, 0);
  let arrived;
  const onItsWay = starting = new Promise(ok => arrived = ok);     // STOP and RESET wait for it
  try {
    const resp = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({domain, modules: toRun, fast, sweep, background: true, scan_id: id, user_agent: httpOpts.user_agent,
                            headers: httpOpts.headers, proxy: httpOpts.proxy, rate: httpOpts.rate, exclude: outOfScope})
    });
    if (!resp.ok) {
      let msg = 'HTTP ' + resp.status;
      try { msg = (await resp.json()).error || msg; } catch(e) {}
      throw new Error(msg);
    }
  } catch(e) {
    if (runId !== id) return;
    resetScanUI();                     // refused or unreachable: nothing ran
    toast('err','Scan did not start', e.message === 'Failed to fetch' ? 'Kumo server is not reachable' : e.message);
    return;
  } finally {
    if (starting === onItsWay) starting = null;
    arrived();
  }
  if (before) forgetRun(before);
  if (runId !== id) { forgetRun(id); return; }       // RESET was pressed before the server answered
  followRun(id, 0);
}

// The buttons change when a scan starts, stops or ends: the second click of a
// double click must not press the new one
let barChanged = -1e4;
['mousedown', 'click'].forEach(type => document.querySelector('.search-bar').addEventListener(type, e => {
  if (e.detail && performance.now() - barChanged < 350 && e.target.closest('button')) { e.stopPropagation(); e.preventDefault(); }
}, true));

function forgetRun(id) { fetch(`/api/runs/${encodeURIComponent(id)}/forget`, {method: 'POST', keepalive: true}).catch(() => {}); }

// What the status line says while a scan is on
function showStatus() {
  if (!scanning) return;
  const count = `${completedCount}/${totalCount} done`, d = `<b>${escH(currentDomain)}</b>`;
  sTxt.innerHTML = paused ? `${d} is stopped, ${count}. CONTINUE goes on from here, RESET starts over`
    : scanOpts.mainDone && scanOpts.sweepOn ? `${d}: main target done, still sweeping its subdomains`
    : completedCount ? `Scanning ${d} — ${count}${runningSet.size ? ` · ${runningSet.size} running` : ''}`
    : `Scanning ${d} — ${totalCount} modules in parallel`;
}

// ── STOP / CONTINUE, one button: the server holds the scan and says so, the page follows ──
function setPaused(on, elapsed) {
  if (paused !== on) barChanged = performance.now();
  paused = on;
  document.body.classList.toggle('paused', on);
  const btn = document.getElementById('stopBtn');
  btn.innerHTML = on ? '▶ CONTINUE' : '<span class="stop-ico"></span> STOP';
  btn.title = on ? 'Go on where the scan was stopped' : 'Hold the scan and keep its results. CONTINUE goes on later';
  btn.disabled = false;
  sCancel.textContent = on ? '▶ continue' : '■ stop';
  if (!scanning) return;
  startTimer(elapsed);
  if (on) stopTimer();
  // what was found so far can be read, saved and reported while it is stopped
  sExport.classList.toggle('on', on && completedCount > 0); sReport.classList.toggle('on', on && completedCount > 0);
  if (on && completedCount) buildSummary(); else { summaryBar.classList.remove('on'); summaryBar.innerHTML = ''; }
  showStatus();
  hosts.forEach(h => { if (h.grid) renderHostInfo(h); });
}

async function stopOrContinue() {
  const id = runId, btn = document.getElementById('stopBtn'), action = paused ? 'resume' : 'pause';
  if (!scanning || !id || btn.disabled) return;
  btn.disabled = true;
  if (action === 'pause') {
    btn.innerHTML = '<span class="stop-ico"></span> STOPPING…';
    sTxt.innerHTML = `Stopping <b>${escH(currentDomain)}</b>…`;
  }
  if (starting) await starting;
  if (runId !== id || !scanning) return;
  try {
    const r = await fetch(`/api/runs/${encodeURIComponent(id)}/${action}`, {method: 'POST'});
    if (runId !== id) return;
    if (r.status === 404) return lostRun('The Kumo server was restarted: this scan is over, its results stay here');
    if (!r.ok && r.status !== 409) throw new Error('HTTP ' + r.status);      // 409: it has just ended
    const run = await r.json();
    if (runId !== id || !scanning) return;
    if (r.ok) {
      setPaused(run.paused, run.elapsed);
      if (run.paused) toast('warn', 'Scan stopped', completedCount ? 'Everything found so far is kept. CONTINUE goes on from here' : 'CONTINUE goes on from here');
    }
  } catch(e) {
    if (runId !== id || !scanning) return;
    setPaused(paused, parseFloat(hdrTimerVal.textContent) || 0);
    toast('err', action === 'pause' ? 'Could not stop' : 'Could not continue', e.message === 'Failed to fetch' ? 'Kumo server is not reachable' : e.message);
  }
}

// ── Put the page in scanning mode for a run: a new one, or one found again after a reload ──
function enterScan(id, domain, toRun, sweep, exclude, elapsed) {
  unfollow();
  scanning = true; currentDomain = domain; runId = id; seenEvents = 0;
  window._scanResults = {};
  completedCount = 0; errorCount = 0;
  runningSet.clear(); toasted.clear();
  stopHosts();
  scanOpts = {sweepOn: sweep, exclude, mods: HOST_MODULES.filter(m => toRun.includes(m)), swept: !sweep, mainDone: false};
  try { sessionStorage.setItem('kumo-run', id); } catch(e) {}

  document.body.classList.add('scanning', 'has-scan'); barChanged = performance.now();
  document.getElementById('stopBtn').classList.add('on');
  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = true; scanBtn.classList.add('busy');
  document.getElementById('scanBtnTxt').textContent = 'SCANNING…';
  document.getElementById('domInput').blur();

  scanGrid.innerHTML = '';
  summaryBar.classList.remove('on'); summaryBar.innerHTML = '';
  document.getElementById('cmpOverlay').classList.remove('on');
  document.getElementById('hdrStat').innerHTML = '';
  const sideMsg = t => `<div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">${t}</div>`;
  document.getElementById('dorksPanel').innerHTML = sideMsg(toRun.includes('dorks') ? 'Generating dorks…' : 'Dorks module not in this scan');
  document.getElementById('osintPanel').innerHTML = sideMsg(toRun.includes('osint') ? 'Generating links…' : 'OSINT module not in this scan');
  totalCount = toRun.length;
  toRun.forEach(m => runningSet.add(m));

  prog.classList.add('on'); progFill.style.width = '0%';
  statusBar.classList.add('on'); sDot.className = 's-dot';
  sCancel.classList.add('on'); sExport.classList.remove('on'); sReport.classList.remove('on');
  setPaused(false, elapsed);
  updateCounts();

  pillBar.querySelectorAll('.pill').forEach(p => { p.classList.remove('done','running','err','on'); if(activeModules.has(p.dataset.id)) p.classList.add('on'); });
  // Pre-create cards in logical order (skip dorks/osint — they go in right panel)
  toRun.filter(m => m !== 'dorks' && m !== 'osint').forEach(m => scanGrid.appendChild(createCard(m, MODULES[m] || m)));
  toRun.forEach(m => setPill(m, 'running'));
}

// ── Follow a run's events. The scan lives on the server: after a dropped connection this asks for the rest ──
let following = null;
function unfollow() { following?.ctl.abort(); following = null; }      // closes its connection too

async function followRun(id, from, replayTo = 0) {
  unfollow();
  const me = following = {id, ctl: new AbortController()};
  let next = from, fails = 0;
  while (following === me && runId === id) {
    try {
      const resp = await fetch(`/api/runs/${encodeURIComponent(id)}/events?from=${next}`, {signal: me.ctl.signal});
      if (resp.status === 404) { lostRun('The Kumo server was restarted: this scan is over, its results stay here'); return; }
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      if (fails >= 2) showStatus();                   // it had said "connection lost"
      const reader = resp.body.getReader(), dec = new TextDecoder();
      let buf = '';
      while (true) {
        const {done, value} = await reader.read();
        if (following !== me || runId !== id) { reader.cancel().catch(() => {}); return; }
        if (done) break;
        fails = 0;
        buf += dec.decode(value, {stream: true});
        const lines = buf.split('\n'); buf = lines.pop();
        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          let msg; try { msg = JSON.parse(line.slice(6)); } catch(e) { continue; }
          if (msg.type === 'idle') { following = null; return; }
          try { onRunEvent(msg, next < replayTo); } catch(e) { console.error('event failed', msg.type, e); }
          next++; seenEvents = next;
        }
      }
    } catch(e) {
      if (following !== me || runId !== id) return;
    }
    if (++fails === 2 && scanning) sTxt.innerHTML = `Connection to Kumo lost, trying again…`;
    if (fails > 40) { lostRun('Kumo server is not reachable'); return; }
    await new Promise(ok => setTimeout(ok, Math.min(400 * fails, 3000)));
  }
}

function lostRun(why) {
  unfollow(); runId = null;
  try { sessionStorage.removeItem('kumo-run'); } catch(e) {}
  hosts.forEach(h => { if (h.state === 'running' || h.state === 'queued') endHost(h, 'stopped'); });
  if (scanning) finalizeComplete(currentDomain, hdrTimerVal.textContent, false, true);
  toast('warn', 'Scan interrupted', why);
}

function onRunEvent(msg, replay) {
  if (msg.host !== undefined) return onHostEvent(msg, replay);
  const domain = currentDomain;
  if (msg.type === 'done') {
    if (!runningSet.delete(msg.module)) return;
    completedCount++;
    const isErr = !!(msg.data && msg.data.error);
    if (isErr) errorCount++;
    setPill(msg.module, isErr ? 'err' : 'done');
    window._scanResults[msg.module] = msg.data;
    if (msg.module === 'dorks') renderDorksPanel(msg.data, domain);
    else if (msg.module === 'osint') renderOsintPanel(msg.data);
    else fillCard(msg.module, msg.data);
    if (msg.module === 'email_harvest' && window._scanResults['breachintel']) fillCard('breachintel', window._scanResults['breachintel']);
    if (!replay) findingToast(msg.module, msg.data, '');
    progFill.style.width = (completedCount/totalCount*100)+'%';
    showStatus();
    if (paused) { buildSummary(); sExport.classList.add('on'); sReport.classList.add('on'); }      // it was on its way when STOP came
    updateCounts();
    if (msg.module === 'subdomains') buildHostNav(msg.data);
  } else if (msg.type === 'complete') {
    scanOpts.mainDone = true;
    showStatus();
    renderHostNav();
  } else if (msg.type === 'paused' || msg.type === 'resumed') {
    if (!replay && scanning) setPaused(msg.type === 'paused', msg.elapsed);
  } else if (msg.type === 'all_done') {
    if (scanOpts.sweepOn && msg.state !== 'stopped') finishSweep();
    finalizeComplete(domain, msg.duration, msg.timed_out, msg.state === 'stopped', replay);
    renderHostNav();
  } else if (msg.type === 'error') toast('err', 'Scan failed', msg.error);
}

// ── After a reload or a closed tab: find the scan again ──
async function restoreRun() {
  let list = [];
  try { list = await (await fetch('/api/runs')).json(); } catch(e) { return; }
  if (!Array.isArray(list) || scanning || runId) return;
  let mine = null; try { mine = sessionStorage.getItem('kumo-run'); } catch(e) {}
  const run = list.find(r => r.id === mine) || list.find(r => r.state === 'running') || list[0];
  if (!run) return;
  const picked = run.modules.filter(m => MODULES[m] && (!run.fast || !SLOW.has(m)));
  const toRun = [...SCAN_ORDER.filter(m => picked.includes(m)), ...picked.filter(m => !SCAN_ORDER.includes(m))];
  document.getElementById('domInput').value = run.domain;
  activeModules = new Set(toRun);              // the choice made for that scan, for the next one too
  updateActiveCount();
  enterScan(run.id, run.domain, toRun, run.sweep, run.exclude || [], run.elapsed);
  if (run.paused) setPaused(true, run.elapsed);
  toast('info', run.paused ? 'Stopped scan: CONTINUE goes on' : run.state === 'running' ? 'Scan still running' : 'Last scan restored', run.domain);
  followRun(run.id, 0, run.events);
}

// ── Subdomain navbar: every live subdomain is a tab with its own cards ──
// Only with the "subdomain sweep" module on. The server scans the most interesting
// ones by itself, two at a time. Any other tab is scanned on click.
const HOST_MODULES = __HOST_MODULES__.filter(m => MODULES[m]);
const SWEEP_MAX = __SWEEP_MAX__;
let hosts = new Map(), activeHost = '', hostSeq = 0;
let scanOpts = {exclude: [], mods: HOST_MODULES, sweepOn: false, swept: true, mainDone: false};

function buildHostNav(data) {
  if (!scanOpts.sweepOn) return;
  const banned = scanOpts.exclude, order = new Map((data?.live_hosts || []).map((n, i) => [n, i]));
  const rows = (data?.resolved || []).filter(r => r.alive && r.subdomain && r.subdomain !== currentDomain
    && !banned.some(x => r.subdomain === x || r.subdomain.endsWith('.' + x)));
  rows.sort((a, b) => (order.get(a.subdomain) ?? 1e6) - (order.get(b.subdomain) ?? 1e6) || a.subdomain.localeCompare(b.subdomain));
  rows.forEach(row => { if (!hosts.has(row.subdomain)) hosts.set(row.subdomain,
    {host: row.subdomain, row, key: 'h' + (++hostSeq) + '-', state: 'idle', mods: [], results: {}, done: 0, grid: null}); });
  renderHostNav();
}

const hostWeb = h => !!h.row.http?.status;
function hostFindings(h) { return collectFindings(h.results).filter(f => f.severity in {critical:1, high:1, medium:1}); }

function renderHostNav() {
  const nav = document.getElementById('hostNav');
  nav.hidden = !hosts.size;
  const hdr = document.querySelector('.hdr');      // it stays on top while scrolling
  document.documentElement.style.setProperty('--hdr-h', (/sticky|fixed/.test(getComputedStyle(hdr).position) ? hdr.offsetHeight : 0) + 'px');
  if (!hosts.size) return;
  const q = document.getElementById('hnFilter').value.trim().toLowerCase();
  const all = [...hosts.values()], shown = all.filter(h => !q || h.host.includes(q) || h.host === activeHost);
  const tab = (host, label, state, extra, tip) => `<button type="button" role="tab" class="hn-tab${host === activeHost ? ' on' : ''}" data-host="${escH(host)}" aria-selected="${host === activeHost}" title="${escH(tip)}"><span class="hn-dot ${state}"></span>${label}${extra}</button>`;
  const html = [tab('', escH(currentDomain), scanning && !scanOpts.mainDone ? 'running' : 'done', '', 'The main target')];
  shown.forEach(h => {
    const f = h.state === 'done' || h.done ? hostFindings(h) : [], bad = f.some(x => x.severity !== 'medium');
    const short = h.host.endsWith('.' + currentDomain) ? escH(h.host.slice(0, -currentDomain.length - 1)) + `<span class="dom">.${escH(currentDomain)}</span>` : escH(h.host);
    const extra = (f.length ? `<span class="badge ${bad ? 'b-fail' : 'b-warn'}">${f.length}</span>` : '')
                + (hostWeb(h) ? `<span class="dom">${escH(h.row.http.status)}</span>` : '<span class="dom">no web</span>');
    const tips = {idle: 'Click to scan it', queued: 'Waiting for its turn', running: `Scanning, ${h.done}/${h.mods.length} modules`, done: 'Scanned', stopped: 'Stopped before the end, click to scan it again', error: 'Scan failed, click to retry'};
    html.push(tab(h.host, short, h.state, extra, `${h.host}: ${tips[h.state]}`));
  });
  const box = document.getElementById('hnTabs'), left = box.scrollLeft;
  box.innerHTML = html.join('');
  box.scrollLeft = left;
  const n = s => all.filter(h => h.state === s).length, busy = n('running') + n('queued');
  document.getElementById('hnCount').innerHTML = `<b>${all.length}</b> alive · <b>${n('done')}</b> scanned`;
  document.getElementById('hnProg').textContent = busy ? `sweeping, ${n('running')} running · ${n('queued')} waiting` : '';
  const rest = all.filter(h => h.state === 'idle' && hostWeb(h)).length, btn = document.getElementById('hnAll');
  btn.hidden = !rest; btn.textContent = `scan the other ${rest}`;
  const folded = nav.classList.contains('folded'), fold = document.getElementById('hnFold');
  fold.textContent = folded ? '▾ expand' : '▴ collapse'; fold.setAttribute('aria-expanded', String(!folded));
  if (folded) document.getElementById('hnCount').innerHTML += ` · showing <b>${escH(activeHost || currentDomain)}</b>`;
}

function foldNav(folded) {
  const nav = document.getElementById('hostNav');
  nav.classList.toggle('folded', folded);
  try { localStorage.setItem('kumo-nav-folded', nav.classList.contains('folded') ? '1' : ''); } catch(e) {}
  renderHostNav();
}
try { if (localStorage.getItem('kumo-nav-folded')) document.getElementById('hostNav').classList.add('folded'); } catch(e) {}

document.getElementById('hnTabs').addEventListener('click', e => { const t = e.target.closest('.hn-tab'); if (t) showHost(t.dataset.host); });
document.getElementById('hnTabs').addEventListener('keydown', e => {
  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
  e.preventDefault(); stepHost(e.key === 'ArrowRight' ? 1 : -1);
  document.querySelector('.hn-tab.on')?.focus();
});

function stepHost(d) {
  const tabs = [...document.querySelectorAll('#hnTabs .hn-tab')], i = tabs.findIndex(t => t.dataset.host === activeHost);
  if (tabs.length) showHost(tabs[(i + d + tabs.length) % tabs.length].dataset.host, false);
}

// Show one target's cards. scan: an unscanned subdomain starts now (not when stepping with the arrows)
function showHost(host, scan = true) {
  const h = hosts.get(host);
  activeHost = h ? host : '';
  if (h) {
    if (!h.grid) makeHostGrid(h);
    if (scan && ['idle', 'error', 'queued'].includes(h.state)) queueHost(host, true);
  }
  scanGrid.hidden = !!activeHost;
  hosts.forEach(x => { if (x.grid) x.grid.hidden = x.host !== activeHost; });
  if (h) renderHostInfo(h);
  renderHostNav();
  document.querySelector('.hn-tab.on')?.scrollIntoView({block: 'nearest', inline: 'nearest'});
}

function makeHostGrid(h) {
  h.grid = document.createElement('div');
  h.grid.className = 'scan-grid';
  h.grid.hidden = h.host !== activeHost;
  h.grid.innerHTML = `<div class="host-info" id="info-${h.key}"></div>`;
  scanGrid.after(h.grid);
}

function renderHostInfo(h) {
  const box = document.getElementById('info-' + h.key);
  if (!box) return;
  const w = h.row.http || {}, f = hostFindings(h), c = s => f.filter(x => x.severity === s).length;
  const state = {idle: 'not scanned', queued: 'waiting for its turn', running: `${paused ? 'stopped' : 'scanning'} · ${h.done}/${h.mods.length}`, done: 'scanned', stopped: 'stopped before the end', error: 'scan failed'}[h.state];
  const bit = (k, v) => v ? `<span><span class="c-dim">${k}</span> ${v}</span>` : '';
  box.innerHTML = `<h2>${escH(h.host)}</h2><a class="c-cyan" href="${escH(/^https?:/.test(w.url || '') ? w.url : 'https://' + h.host)}" target="_blank" rel="noopener">open ↗</a>`
    + bit('state', escH(state)) + bit('http', escH(w.status)) + bit('title', escH((w.title || '').slice(0, 70))) + bit('server', escH(w.server))
    + bit('ip', escH((h.row.ips || []).slice(0, 3).join(', '))) + bit('runs', escH((w.platforms || []).join(', ')))
    + (c('critical') ? `<span class="badge b-fail">${c('critical')} critical</span>` : '') + (c('high') ? `<span class="badge b-fail">${c('high')} high</span>` : '')
    + (c('medium') ? `<span class="badge b-warn">${c('medium')} medium</span>` : '')
    + (['idle','done','error','stopped'].includes(h.state) ? `<button type="button" class="hn-btn" onclick="queueHost('${escH(h.host)}', true)">${h.state === 'idle' ? 'scan' : 'scan again'}</button>` : '');
}

async function queueHost(host, front) {
  const h = hosts.get(host);
  if (!h || h.state === 'running') return;
  if (!runId) { toast('warn', 'This scan is over', 'Start a new scan to check ' + host); return; }
  try {
    const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/host`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host, front: !!front})});
    if (!r.ok) throw new Error(r.status === 404 ? 'This scan is no longer on the server' : (await r.json()).error || 'HTTP ' + r.status);
  } catch(e) { toast('err', 'Could not scan ' + host, e.message === 'Failed to fetch' ? 'Kumo server is not reachable' : e.message); return; }
  if (!following && runId) followRun(runId, eventCount());
}

function sweepRest() { [...hosts.values()].filter(h => h.state === 'idle' && hostWeb(h)).forEach(h => queueHost(h.host)); }

let seenEvents = 0;
const eventCount = () => seenEvents;

function hostCards(h) {
  h.mods = scanOpts.mods.length ? scanOpts.mods : HOST_MODULES;
  h.grid.querySelectorAll('.card').forEach(c => c.remove());
  h.mods.forEach(m => h.grid.appendChild(createCard(m, MODULES[m], h.key, h.grid)));
}

function endHost(h, state) {
  h.state = state;
  h.grid?.querySelectorAll('.card.running').forEach(c => endCard(c, state === 'stopped' ? 'Stopped before this module finished' : 'No answer from this module'));
  renderHostInfo(h);
}

function onHostEvent(msg, replay) {
  const h = hosts.get(msg.host);
  if (!h) return;
  if (!h.grid) makeHostGrid(h);
  if (msg.type === 'done') {
    h.results[msg.module] = msg.data; h.done++;
    fillCard(msg.module, msg.data, h.key);
    if (!replay) findingToast(msg.module, msg.data, h.host);
  } else if (msg.state === 'queued' || msg.state === 'running') {
    if (msg.state === 'running' || !h.done) { h.results = {}; h.done = 0; hostCards(h); }
    h.state = msg.state;
  } else { endHost(h, msg.state); updateSurface(); }
  renderHostInfo(h); renderHostNav();
}

// The sweep's own card: one line per scanned subdomain, and their findings together
function updateSurface() {
  const done = [...hosts.values()].filter(h => h.state === 'done'), web = [...hosts.values()].filter(hostWeb).length;
  const rows = done.map(h => ({host: h.host, http: h.row.http, findings: hostFindings(h), cms: h.results.cms?.cms ? `${h.results.cms.cms_name || h.results.cms.cms} ${h.results.cms.version || ''}`.trim() : null}));
  const findings = rows.flatMap(r => r.findings.map(f => ({...f, host: r.host, name: `[${r.host}] ${f.name}`}))), counts = {};
  findings.forEach(f => counts[f.severity] = (counts[f.severity] || 0) + 1);
  const d = {live_total: web, swept: done.length, cap: SWEEP_MAX, hosts: rows, findings, severity_counts: counts, total_found: findings.length,
    note: web ? `Scanned ${done.length} of ${web} live subdomains, most interesting first. Open one in the navbar to see all its cards.` : 'No live subdomains to sweep.'};
  if (!window._scanResults || (!done.length && !scanOpts.sweepOn)) return;
  window._scanResults.surface = d;
  if (scanOpts.sweepOn) { fillCard('surface', d); if (!scanOpts.swept) document.getElementById('card-surface')?.classList.add('running'); }
  if (!scanning) buildSummary();
}

function finishSweep() {
  scanOpts.swept = true;
  updateSurface();
  if (runningSet.delete('surface')) { completedCount++; setPill('surface', 'done'); }
  progFill.style.width = (completedCount / totalCount * 100) + '%';
  updateCounts();
}

function stopHosts() {            // forget the tabs of the last scan
  hosts.forEach(h => h.grid?.remove());
  hosts = new Map(); activeHost = '';
  scanGrid.hidden = false;
  document.getElementById('hostNav').hidden = true;
  document.getElementById('hnTabs').innerHTML = '';
  document.getElementById('hnFilter').value = '';
}

// ── RESET: stop if running, then wipe back to a clean slate ──
function resetScan() {
  if (runId) forgetRun(runId);
  resetScanUI();
  bbTarget = null;
  const box = document.getElementById('domInput');
  box.value = ''; box.focus();
  window.scrollTo({top: 0});
  toast('ok','Reset','Ready for a new scan');
}

function endCard(card, text) {
  card.classList.remove('running');
  const b = card.querySelector('.c-body');
  if (b) b.innerHTML = `<div class="c-dim" style="font-size:11px">${escH(text)}</div>`;
}

// ── Back to the empty page ──
function resetScanUI() {
  scanning = false;
  document.body.classList.remove('scanning', 'has-scan'); barChanged = performance.now();
  setPaused(false);
  document.getElementById('cmpOverlay').classList.remove('on');
  document.getElementById('stopBtn').classList.remove('on');
  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = false; scanBtn.classList.remove('busy');
  document.getElementById('scanBtnTxt').textContent = 'SCAN';
  stopTimer();
  runningSet.clear(); toasted.clear();
  unfollow(); runId = null; seenEvents = 0;
  completedCount = totalCount = errorCount = 0;
  try { sessionStorage.removeItem('kumo-run'); } catch(e) {}

  prog.classList.remove('on'); progFill.style.width = '0%';
  statusBar.classList.remove('on'); sDot.className = 's-dot';
  sCancel.classList.remove('on'); sExport.classList.remove('on'); sReport.classList.remove('on');
  sElapsed.textContent = ''; sCounts.innerHTML = '';
  summaryBar.classList.remove('on'); summaryBar.innerHTML = '';
  hdrTimer.classList.remove('on','done');
  document.getElementById('hdrStat').innerHTML = '';

  scanGrid.innerHTML = `<div class="welcome" id="welcome"><div class="welcome-icon">☠️</div><div class="welcome-sub">Enter a domain to start reconnaissance.<br>Cards stream in as each module completes.<br>Try <code>example.com</code> or <code>target.org</code></div></div>`;
  document.getElementById('dorksPanel').innerHTML = '<div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">Run a scan to generate dorks</div>';
  document.getElementById('osintPanel').innerHTML = '<div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">Run a scan to generate links</div>';
  window._scanResults = {};
  stopHosts();

  pillBar.querySelectorAll('.pill').forEach(p => { p.classList.remove('running','done','err','on'); if(activeModules.has(p.dataset.id)) p.classList.add('on'); });
}

// ── The scan is over, by itself or by STOP: results stay on screen ──
function finalizeComplete(domain, duration, timedOut, stopped = false, quiet = false) {
  if (!scanning) return;
  scanning = false;
  document.body.classList.remove('scanning'); barChanged = performance.now();
  setPaused(false);
  document.getElementById('stopBtn').classList.remove('on');
  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = false; scanBtn.classList.remove('busy');
  document.getElementById('scanBtnTxt').textContent = 'SCAN';
  sCancel.classList.remove('on');
  stopTimer();
  hdrTimerVal.textContent = duration; sElapsed.innerHTML = `· <b>${escH(duration)}</b>`;
  if (stopped) {
    scanOpts.swept = true;
    if (hosts.size) updateSurface();
    scanGrid.querySelectorAll('.card.running').forEach(c => { if (c.id !== 'card-surface' || !hosts.size) endCard(c, 'Stopped before this module finished'); else c.classList.remove('running'); });
    pillBar.querySelectorAll('.pill.running').forEach(p => { p.classList.remove('running'); p.classList.add('on'); });
    ['dorksPanel', 'osintPanel'].forEach(p => { const el = document.getElementById(p); if (/Generating/.test(el.textContent)) el.innerHTML = '<div style="color:var(--text3);font-size:11px;text-align:center;padding:20px 0">Stopped before this module finished</div>'; });
    runningSet.clear();
  }

  progFill.style.width = stopped ? (completedCount/totalCount*100)+'%' : '100%';
  sDot.className = 's-dot done';
  hdrTimer.classList.add('done');

  // Defensive: resolve any pill still visually "running".
  pillBar.querySelectorAll('.pill.running').forEach(p => { p.classList.remove('running'); p.classList.add('done'); });

  updateCounts();
  sTxt.innerHTML = stopped ? `<b>${escH(domain)}</b>: stopped after ${escH(duration)}, ${completedCount} of ${totalCount} modules finished. Their results are kept`
    : `<b>${escH(domain)}</b> — scan ${timedOut?'finished (some modules timed out)':'complete'} in ${duration}`;
  document.getElementById('hdrStat').innerHTML = `<span>${escH(domain)}</span> · ${completedCount}/${totalCount} · ${duration}`;
  sExport.classList.add('on');
  sReport.classList.add('on');
  buildSummary();
  if (stopped) { if (!quiet) toast('warn', 'Scan stopped', completedCount ? 'Everything found so far is kept' : 'No module had finished yet'); }
  else if (!quiet) showCompletionModal(domain, duration, timedOut);
}

// ── Completion modal ("scan finished — generate a report?") ──
function showCompletionModal(domain, duration, timedOut) {
  const R = window._scanResults || {};
  // severity tally across findings-bearing modules
  const t = {critical:0, high:0, medium:0, low:0};
  collectFindings(R).forEach(f => { if (f.severity in t) t[f.severity]++; });
  const totalFindings = t.critical+t.high+t.medium+t.low;

  document.getElementById('cmpSub').innerHTML =
    `<b>${escH(domain)}</b> · ${completedCount}/${totalCount} modules · ${duration}` +
    (timedOut ? ' · some timed out' : '');

  const stat = (n, l, c) => `<div class="cmp-stat"><div class="n" style="color:${c}">${n}</div><div class="l">${l}</div></div>`;
  document.getElementById('cmpStats').innerHTML =
    stat(totalFindings, 'findings', 'var(--text)') +
    (t.critical ? stat(t.critical, 'critical', 'var(--red)') : '') +
    (t.high ? stat(t.high, 'high', 'var(--orange)') : '') +
    (errorCount ? stat(errorCount, 'errors', 'var(--yellow)') : '');

  document.getElementById('cmpOverlay').classList.add('on');
}

function closeCompletionModal() {
  document.getElementById('cmpOverlay').classList.remove('on');
}

// ── Live elapsed clock ──
function startTimer(elapsed = 0) {
  stopTimer();
  scanStartTs = Date.now() - elapsed * 1000;
  hdrTimer.classList.remove('done'); hdrTimer.classList.add('on');
  const tick = () => {
    const s = ((Date.now()-scanStartTs)/1000).toFixed(1)+'s';
    hdrTimerVal.textContent = s;
    sElapsed.innerHTML = `· <b>${s}</b>`;
  };
  tick();
  scanTimer = setInterval(tick, 100);
}
function stopTimer() { if (scanTimer) { clearInterval(scanTimer); scanTimer = null; } }

// ── Completion summary chips ──
function buildSummary() {
  const r = window._scanResults || {};
  const chips = [];
  const add = (cls, ico, val, lbl) => chips.push(`<div class="sum-chip ${cls}"><span class="sc-ico">${ico}</span><b>${escH(val)}</b> ${lbl}</div>`);
  add('', '📦', `${completedCount}/${totalCount}`, 'modules');
  let crit = 0, high = 0;
  collectFindings(r).forEach(f => { if (f.severity === 'critical') crit++; else if (f.severity === 'high') high++; });
  const cves = r.shodan?.summary?.total_cves || 0;
  if (crit) add('crit', '☠', crit, 'critical');
  if (high) add('warn', '▲', high, 'high');
  if (cves) add('crit', '🐛', cves, 'CVEs');
  const ports = r.ports?.open?.length || 0; if (ports) add('warn', '🚪', ports, 'open ports');
  const subs = r.subdomains?.total || 0; if (subs) add('', '🗺️', subs, 'subdomains');
  const bs = r.breachintel?.summary || {}; const leaks = (bs.total_infostealer_hits||0)+(bs.total_employees_leaked||0);
  if (leaks) add('crit', '💀', leaks, 'leaked creds');
  const grade = r.headers?.grade; if (grade) add((grade==='A'||grade==='B')?'ok':'warn', '🛡️', grade, 'headers');
  if (errorCount) add('warn', '⚠', errorCount, errorCount===1?'error':'errors');
  summaryBar.innerHTML = chips.join('');
  summaryBar.classList.add('on');
}

// ── Export results as JSON ──
function exportResults() {
  const data = window._scanResults || {};
  if (!Object.keys(data).length) { toast('warn','Nothing to export','Run a scan first'); return; }
  const payload = { domain: currentDomain, generated: new Date().toISOString(), modules: data };
  if (hosts.size) payload.subdomains = Object.fromEntries([...hosts.values()].filter(h => Object.keys(h.results).length).map(h => [h.host, h.results]));
  const blob = new Blob([JSON.stringify(payload, null, 2)], {type:'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `kumo_${(currentDomain||'scan').replace(/[^a-z0-9.\-]/gi,'_')}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast('ok','Exported', a.download);
}

// ── Generate a standalone HTML security report ──
function generateReport() {
  const R = window._scanResults || {};
  if (!Object.keys(R).length) { toast('warn','Nothing to report','Run a scan first'); return; }

  const esc = escH;
  const sevRank = {critical:0, high:1, medium:2, low:3, info:4};
  const sevColor = {critical:'#e5484d', high:'#f76808', medium:'#e3b341', low:'#8b949e', info:'#3b82f6'};
  const SKIP_KEYS = new Set(['html','raw','body','screenshot','logo_url','favicon','content','snapshot',
    'parsed','api_data','ip_data','json','sources_failed','q','per_page','page','normal_status','probe_status']);
  const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
  const pretty = k => esc(String(k).replace(/_/g,' ').replace(/\b\w/g, c => c.toUpperCase()));
  const pick = (o, ...keys) => { for (const k of keys){ if (o && o[k]!=null && o[k]!=='') return o[k]; } return null; };

  function fmtVal(v){
    if (v==null || v==='') return '<span class="muted">—</span>';
    if (typeof v==='boolean') return v ? '<span class="ok">✓ yes</span>' : '<span class="muted">✗ no</span>';
    if (typeof v==='number') return String(v);
    if (typeof v==='string'){ const s = v.length>400 ? v.slice(0,400)+'…' : v; return esc(s); }
    return esc(JSON.stringify(v).slice(0,200));
  }

  function tableFromArray(arr){
    if (!arr.length) return '';
    const objRows = arr.filter(isObj);
    if (!objRows.length){
      const shown = arr.slice(0,300);
      return '<div class="chips">' + shown.map(x=>`<span class="chip">${esc(String(x))}</span>`).join('') + '</div>' +
             (arr.length>300 ? `<div class="muted">+ ${arr.length-300} more</div>` : '');
    }
    const keys = [];
    objRows.slice(0,80).forEach(o => Object.keys(o).forEach(k => { if(!keys.includes(k) && !SKIP_KEYS.has(k)) keys.push(k); }));
    const cols = keys.slice(0,7);
    const rows = arr.slice(0,80);
    let h = '<table><thead><tr>' + cols.map(k=>`<th>${pretty(k)}</th>`).join('') + '</tr></thead><tbody>';
    rows.forEach(o=>{
      h += '<tr>' + cols.map(k=>{
        let v = isObj(o) ? o[k] : '';
        if (isObj(v) || Array.isArray(v)) v = JSON.stringify(v).slice(0,90);
        return `<td>${fmtVal(v)}</td>`;
      }).join('') + '</tr>';
    });
    h += '</tbody></table>';
    if (arr.length>80) h += `<div class="muted">+ ${arr.length-80} more rows</div>`;
    return h;
  }

  function kvFromObject(obj, depth){
    depth = depth || 0;
    const scalars = [], complex = [];
    Object.keys(obj).forEach(k=>{
      if (SKIP_KEYS.has(k)) return;
      const v = obj[k];
      if (v==null || v==='') return;
      if (Array.isArray(v)){ if (v.length) complex.push([k,v]); }
      else if (isObj(v)){ if (Object.keys(v).length) complex.push([k,v]); }
      else scalars.push([k,v]);
    });
    let h = '';
    if (scalars.length){
      h += '<div class="kv-grid">' + scalars.map(([k,v]) =>
        `<div class="kv"><div class="kv-k">${pretty(k)}</div><div class="kv-v">${fmtVal(v)}</div></div>`).join('') + '</div>';
    }
    if (depth < 2) complex.forEach(([k,v])=>{
      h += `<h4>${pretty(k)} <span class="muted">(${Array.isArray(v)?v.length:'obj'})</span></h4>`;
      h += Array.isArray(v) ? tableFromArray(v) : kvFromObject(v, depth+1);
    });
    return h || '<div class="muted">No data</div>';
  }

  function renderAny(data){
    if (data==null) return '<div class="muted">No data</div>';
    if (Array.isArray(data)) return tableFromArray(data);
    if (isObj(data)) return kvFromObject(data, 0);
    return `<div>${fmtVal(data)}</div>`;
  }

  // ── collect findings (vuln + endpoints + api) ──
  const rows = [];
  const push = (mod, f) => rows.push({
    mod, severity: (f.severity||'info').toLowerCase(),
    name: f.name || f.path || '—', url: f.url || f.matched_at || '',
    status: (f.status===''||f.status==null) ? '' : f.status, size: f.size,
    cve: f.cve || (/(CVE-\d{4}-\d+)/.exec(f.description||'')||[])[1] || '',
    desc: f.description || ''
  });
  (R.nuclei?.findings||[]).forEach(f => push('Vuln Scan', f));
  (R.endpoints?.findings||[]).forEach(f => push('Endpoints', f));
  (R.api_fuzzer?.endpoints||[]).forEach(f => push('API Fuzzer', f));
  if (R.api_fuzzer?.graphql) push('API Fuzzer', {severity:R.api_fuzzer.graphql.severity, name:'GraphQL — '+R.api_fuzzer.graphql.path, url:'', status:R.api_fuzzer.graphql.status, size:R.api_fuzzer.graphql.size, description:R.api_fuzzer.graphql.detail});
  rows.sort((a,b)=> (sevRank[a.severity]??9)-(sevRank[b.severity]??9));

  const tally = {critical:0,high:0,medium:0,low:0,info:0};
  rows.forEach(r => { tally[r.severity] = (tally[r.severity]||0)+1; });
  // include js_secrets + content_intel sensitive in tally
  (R.js_secrets?.secrets||[]).forEach(s=>{ const k=(s.severity||'info').toLowerCase(); if(k in tally) tally[k]++; });

  const findingRows = rows.map(r => {
    const sc = sevColor[r.severity]||'#8b949e';
    const cve = r.cve ? `<a href="https://nvd.nist.gov/vuln/detail/${esc(r.cve)}" style="color:#ff6b64;font-weight:600">${esc(r.cve)}</a>` : '';
    const urlCell = r.url ? `<a href="${esc(r.url)}" style="color:#58a6ff;word-break:break-all">${esc(r.url)}</a>` : '<span class="muted">—</span>';
    return `<tr>
      <td><span class="sev" style="background:${sc}1a;color:${sc};border:1px solid ${sc}55">${esc(r.severity.toUpperCase())}</span></td>
      <td class="nowrap muted small">${esc(r.mod)}</td>
      <td><div class="strong">${esc(r.name)} ${cve}</div>${r.desc?`<div class="muted small mt2">${esc(r.desc)}</div>`:''}</td>
      <td class="mono small">${urlCell}</td>
      <td class="center mono small">${r.status!==''?esc(String(r.status)):'—'}</td>
      <td class="right mono small nowrap">${fmtBytes(r.size)}</td>
    </tr>`;
  }).join('');

  // ── target overview (curated, defensive) ──
  const geo=R.geo||{}, who=R.whois||{}, ssl=R.ssl||{}, hdr=R.headers||{}, waf=R.wafw00f||{}, ww=R.whatweb||{}, dns=R.dns||{};
  const ov = [];
  const addOv = (label,val)=>{ if(val!=null && val!=='' ) ov.push([label, val]); };
  addOv('IP address', pick(geo,'ip'));
  const loc = [pick(geo,'city'), pick(geo,'region'), pick(geo,'country')].filter(Boolean).join(', ');
  addOv('Location', loc);
  addOv('ASN / Org', [pick(geo,'asn'), pick(geo,'org','asn_name','isp')].filter(Boolean).join(' · '));
  addOv('Registrar', pick(who,'registrar'));
  addOv('Registered', pick(who,'registration'));
  addOv('Expires', pick(who,'expiration'));
  addOv('SSL issuer', pick(ssl,'issuer','issuer_cn'));
  const sslexp = pick(ssl,'valid_until','not_after'); const ssldays = pick(ssl,'days_left');
  addOv('SSL expiry', sslexp ? (sslexp + (ssldays!=null?` (${ssldays}d)`:'')) : null);
  addOv('SSL grade', pick(ssl,'grade'));
  addOv('Headers grade', pick(hdr,'grade'));
  addOv('Server', pick(hdr,'server'));
  addOv('WAF', (pick(waf,'waf_found')||pick(waf,'detected')) ? (pick(waf,'waf')||'detected') : null);
  addOv('Tech / CMS', pick(ww,'cms') || (Array.isArray(pick(ww,'technology'))? ww.technology.slice(0,4).join(', ') : pick(ww,'technology')));
  const es = dns.email_security||{}; addOv('Email security', pick(es,'grade') ? `Grade ${es.grade}` : null);
  const overviewGrid = ov.length ? ('<div class="kv-grid">' + ov.map(([k,v])=>`<div class="kv"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(String(v))}</div></div>`).join('') + '</div>') : '';

  // ── content intelligence section ──
  let ciSection = '';
  const CI = R.content_intel;
  if (CI && CI.categories && CI.total){
    const cc = CI.categories, cn = CI.counts||{};
    const chip = (label,color,n) => n ? `<span class="pill" style="background:${color}1a;color:${color};border:1px solid ${color}55">${esc(label)}: <b>${n}</b></span>` : '';
    const listBlock = (title, items, opts) => {
      opts = opts||{}; const lim = opts.limit||40;
      if (!items || !items.length) return '';
      const body = items.slice(0,lim).map(it=>{
        const k = opts.kind ? `<td class="nowrap muted small">${esc(it.kind||'')}</td>` : '';
        return `<tr>${k}<td class="mono small break">${esc(it.value)}</td><td class="muted mono tiny nowrap">${esc(it.source||'')}</td></tr>`;
      }).join('');
      const kh = opts.kind ? '<th>Type</th>' : '';
      return `<h4>${esc(title)} <span class="muted">(${items.length})</span></h4><table><thead><tr>${kh}<th>Value</th><th>Source</th></tr></thead><tbody>${body}</tbody></table>` +
             (items.length>lim ? `<div class="muted">+ ${items.length-lim} more</div>` : '');
    };
    ciSection = section('content-intel','Content Intelligence — JS/HTML Extraction',
      '<div class="pills">' + chip('Endpoints','#58a6ff',cn.endpoints)+chip('Internal URLs','#33b3c9',cn.urls_internal)+
        chip('External hosts','#e3b341',cn.urls_external)+chip('API endpoints','#8b5cf6',cn.api_endpoints)+
        chip('Databases','#e5484d',cn.databases)+chip('Cloud storage','#f76808',cn.cloud_storage)+
        chip('Sensitive','#e5484d',cn.sensitive)+chip('Emails','#6b7280',cn.emails)+
        chip('IPs','#6b7280',cn.ip_addresses)+chip('Internal hosts','#f76808',cn.internal_hosts) + '</div>' +
      listBlock('Database URIs', cc.databases, {kind:true}) +
      listBlock('Cloud Storage', cc.cloud_storage, {kind:true}) +
      listBlock('API Endpoints', cc.api_endpoints, {limit:30}) +
      listBlock('Sensitive Information', cc.sensitive, {kind:true}) +
      listBlock('External / Third-party Hosts', cc.urls_external, {limit:40}) +
      listBlock('Endpoints & Paths', cc.endpoints, {limit:30}));
  }

  // ── per-module adaptive detail ──
  const MODORDER = ['dns','geo','whois','ssl','headers','http_inspect','wafw00f','ports','whatweb','robots','security_txt',
    'shodan','censys','subdomains','brute','wayback','email_harvest','breachintel','favicon','cloud_buckets',
    'js_secrets','screenshot','dorks','osint'];
  const CURATED = new Set(['nuclei','endpoints','api_fuzzer','content_intel']);
  const modName = id => (typeof MODULES!=='undefined' && MODULES[id]) || id.replace(/_/g,' ');
  const modIcon = {dns:'📡',geo:'📍',whois:'🌐',ssl:'🔒',headers:'🛡️',wafw00f:'🧱',ports:'🚪',whatweb:'🕵️',
    robots:'🤖',shodan:'🔭',censys:'🔬',subdomains:'🗺️',brute:'🔨',wayback:'📚',email_harvest:'📧',
    breachintel:'💀',favicon:'🎯',cloud_buckets:'☁️',js_secrets:'🔑',screenshot:'🖼️',dorks:'🔍',osint:'🔗',
    http_inspect:'🔎'};
  const seen = new Set();
  const order = MODORDER.filter(id => R[id] !== undefined);
  Object.keys(R).forEach(id => { if(!order.includes(id) && !CURATED.has(id)) order.push(id); });
  let moduleSections = '';
  order.forEach(id => {
    if (CURATED.has(id) || seen.has(id)) return; seen.add(id);
    const d = R[id];
    if (d==null) return;
    let inner;
    if (isObj(d) && d.error) inner = `<div class="warnbox">⚠ ${esc(d.error)}</div>`;
    else inner = renderAny(d);
    moduleSections += section('mod-'+id, (modIcon[id]?modIcon[id]+' ':'') + modName(id), inner);
  });

  // ── severity bar (SVG) ──
  const totFind = rows.length;
  const barTotal = (tally.critical+tally.high+tally.medium+tally.low+tally.info)||1;
  let x=0; const segs = ['critical','high','medium','low','info'].map(s=>{
    const w = (tally[s]/barTotal)*100; const seg = w>0 ? `<rect x="${x}%" y="0" width="${w}%" height="18" fill="${sevColor[s]}"><title>${s}: ${tally[s]}</title></rect>` : ''; x+=w; return seg;
  }).join('');
  const sevBar = `<svg viewBox="0 0 100 18" preserveAspectRatio="none" width="100%" height="18" style="border-radius:6px;overflow:hidden">${segs}</svg>`;

  const cards = ['critical','high','medium','low','info'].map(s =>
    `<div class="card"><div class="num" style="color:${sevColor[s]}">${tally[s]||0}</div><div class="lbl">${s.toUpperCase()}</div></div>`).join('');

  // ── recon highlight chips ──
  const stat = [];
  const spush=(l,v,c)=>{ if(v) stat.push(`<span class="pill" style="background:${c}14;color:${c};border:1px solid ${c}44">${esc(l)}: <b>${v}</b></span>`); };
  spush('Open ports', (R.ports?.open||[]).length, '#f76808');
  spush('Subdomains', R.subdomains?.total || (R.subdomains?.subdomains||[]).length, '#58a6ff');
  spush('CVEs', R.shodan?.summary?.total_cves, '#e5484d');
  const bs=R.breachintel?.summary||{}; spush('Leaked creds', (bs.total_infostealer_hits||0)+(bs.total_employees_leaked||0), '#e5484d');
  spush('JS secrets', R.js_secrets?.total, '#f76808');
  spush('Intel items', R.content_intel?.total, '#8b5cf6');
  spush('Emails', (R.email_harvest?.emails||[]).length, '#6b7280');

  // ── nav / toc ──
  const navItems = [['exec','Summary'],['overview','Overview'],['findings','Findings']];
  if (ciSection) navItems.push(['content-intel','Content Intel']);
  order.forEach(id=>{ if(!CURATED.has(id) && R[id]!=null) navItems.push(['mod-'+id, modName(id)]); });
  const nav = '<nav class="toc">' + navItems.map(([id,label])=>`<a href="#${id}">${esc(label)}</a>`).join('') + '</nav>';

  function section(id,title,inner){
    return `<section id="${id}"><h2>${title}</h2>${inner}</section>`;
  }

  const now = new Date();
  const domain = currentDomain || 'target';
  const dur = (document.getElementById('hdrStat').textContent||'').trim();

  const CSS = `*{box-sizing:border-box}body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#c9d1d9;background:#0a0e16;line-height:1.55}
  .wrap{max-width:1080px;margin:0 auto;background:#0d1117;box-shadow:0 0 0 1px #1c2330,0 18px 60px rgba(0,0,0,.6)}
  .hero{background:linear-gradient(135deg,#0d1117 0%,#141b2e 55%,#1b2545 100%);color:#fff;padding:38px 44px;position:relative;overflow:hidden;border-bottom:1px solid #1c2330}
  .hero:after{content:"蜘蛛";position:absolute;right:24px;top:2px;font-size:130px;color:rgba(76,141,255,.10);font-weight:700;line-height:1}
  .hero h1{margin:0;font-size:34px;letter-spacing:8px;color:#4c8dff;font-family:ui-monospace,Menlo,monospace;text-shadow:0 0 24px rgba(76,141,255,.4)}
  .hero .sub{color:#8b949e;font-size:12px;margin-top:6px;font-family:ui-monospace,monospace;letter-spacing:1px}
  .hero .tgt{font-size:22px;margin-top:18px;font-weight:700;color:#f0f6fc}
  .hero .meta{color:#8b98ad;font-size:12px;margin-top:4px}
  .warn{background:rgba(227,179,65,.08);color:#e3b341;padding:9px 44px;font-size:12px;border-bottom:1px solid rgba(227,179,65,.2)}
  .toc{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:2px;background:#080b12;padding:8px 44px;border-bottom:1px solid #1c2330}
  .toc a{color:#8b98ad;font-size:11px;text-decoration:none;padding:4px 10px;border-radius:6px;white-space:nowrap}
  .toc a:hover{background:rgba(88,166,255,.12);color:#58a6ff}
  section{padding:22px 44px;border-bottom:1px solid #161c26}
  h2{font-size:15px;text-transform:uppercase;letter-spacing:1px;color:#e6edf3;border-bottom:2px solid #1c2330;padding-bottom:8px;margin:0 0 16px;scroll-margin-top:48px}
  h4{font-size:13px;margin:16px 0 6px;color:#adbac7}
  .cards{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
  .card{flex:1;min-width:84px;border:1px solid #1c2330;border-radius:10px;padding:14px;text-align:center;background:#11161f}
  .card .num{font-size:30px;font-weight:800;font-family:ui-monospace,monospace}.card .lbl{font-size:10px;color:#8b949e;letter-spacing:1px;margin-top:4px}
  .pills{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 14px}
  .pill{display:inline-block;font-size:11px;border-radius:20px;padding:3px 10px}
  table{width:100%;border-collapse:collapse;font-size:12.5px;margin:4px 0}
  th{text-align:left;background:#11161f;color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:.5px;padding:8px 10px;border-bottom:1px solid #1c2330}
  td{padding:8px 10px;border-bottom:1px solid #161c26;vertical-align:top;color:#c9d1d9}
  tr:hover td{background:#0f141d}
  .kv-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:8px}
  .kv{border:1px solid #1c2330;border-radius:8px;padding:8px 11px;background:#11161f}
  .kv-k{font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:#7d8794}
  .kv-v{font-size:13px;color:#e6edf3;word-break:break-word;margin-top:1px}
  .sev{display:inline-block;font-size:10px;font-weight:700;padding:2px 8px;border-radius:20px;letter-spacing:.5px}
  .chips{display:flex;flex-wrap:wrap;gap:5px}.chip{font-size:11px;background:#161c26;border:1px solid #232b38;border-radius:6px;padding:2px 8px;font-family:ui-monospace,monospace;color:#adbac7}
  .mono{font-family:ui-monospace,Menlo,monospace}.small{font-size:11px}.tiny{font-size:10px}.muted{color:#7d8794}.strong{font-weight:600;color:#e6edf3}
  .center{text-align:center}.right{text-align:right}.nowrap{white-space:nowrap}.break{word-break:break-all}.mt2{margin-top:2px}.ok{color:#3fb950}
  a{color:#58a6ff}
  .warnbox{color:#e3b341;background:rgba(227,179,65,.08);border:1px solid rgba(227,179,65,.25);border-radius:8px;padding:9px 12px;font-size:12px}
  .empty{color:#3fb950;background:rgba(63,185,80,.08);border:1px solid rgba(63,185,80,.25);border-radius:8px;padding:12px;text-align:center;font-weight:600}
  footer{padding:20px 44px;color:#6e7781;font-size:11px}
  @media print{body,.wrap{background:#0d1117}.toc{display:none}section{page-break-inside:avoid}}`;

  const html =
'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
'<title>Kumo Report — ' + esc(domain) + '</title><style>' + CSS + '</style></head><body><div class="wrap">' +
'<div class="hero"><h1>KUMO</h1><div class="sub">蜘蛛 · web recon · osint · breach intel · v__VERSION__</div>' +
'<div class="tgt">' + esc(domain) + '</div><div class="meta">Report generated ' + esc(now.toLocaleString()) + (dur?(' · ' + esc(dur)):'') + '</div></div>' +
'<div class="warn">⚠ For authorized security testing only. Findings are indicators that require manual verification — false positives are possible.</div>' +
nav +
section('exec','Executive Summary',
  '<div class="cards">' + cards +
  '<div class="card"><div class="num" style="color:#f0f6fc">' + Object.keys(R).length + '</div><div class="lbl">MODULES</div></div>' +
  '<div class="card"><div class="num" style="color:#f0f6fc">' + totFind + '</div><div class="lbl">FINDINGS</div></div></div>' +
  (totFind ? ('<div style="margin:6px 0 12px">' + sevBar + '</div>') : '') +
  (stat.length ? ('<div class="pills">' + stat.join('') + '</div>') : '')) +
(overviewGrid ? section('overview','Target Overview', overviewGrid) : '') +
section('findings','Vulnerabilities, Endpoints &amp; API Findings',
  (rows.length ? ('<table><thead><tr><th>Severity</th><th>Module</th><th>Finding</th><th>URL</th><th>Status</th><th>Size</th></tr></thead><tbody>' + findingRows + '</tbody></table>')
   : '<div class="empty">✓ No vulnerabilities or exposed endpoints detected</div>')) +
ciSection +
moduleSections +
'<footer>Generated by <b>Kumo v__VERSION__</b> — Domain OSINT &amp; Reconnaissance Framework · ' + esc(now.toISOString()) + '<br>This report is provided as-is for authorized security assessment. Verify all findings manually before acting on them.</footer>' +
'</div></body></html>';

  const blob = new Blob([html], {type:'text/html'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'kumo_report_' + domain.replace(/[^a-z0-9.\-]/gi,'_') + '_' + now.toISOString().slice(0,10) + '.html';
  a.click();
  URL.revokeObjectURL(url);
  toast('ok','Report generated', a.download);
}

// ── Toasts ──
function toast(kind, title, body) {
  const ico = {ok:'✓', warn:'▲', err:'✕', info:'ℹ'}[kind] || 'ℹ';
  const cls = {ok:'t-ok', warn:'t-warn', err:'t-err', info:''}[kind] || '';
  const el = document.createElement('div');
  el.className = 'toast ' + cls;
  el.innerHTML = `<span class="t-ico">${ico}</span><div class="t-body"><b>${escH(title)}</b>${body?`<span>${escH(body)}</span>`:''}</div>`;
  document.getElementById('toastWrap').appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 260); }, 3600);
}

/* A finding, bottom right, while a scan runs: one popup per module result. Click it to open its card. */
const toasted = new Set();
function findingToast(mod, data, host) {
  let list = mod === 'surface' ? [] : collectFindings({[mod]: data}).filter(f => SEV_RANK[f.severity] <= 2);
  if (mod === 'breachintel') list = ((data || {}).summary?.critical_findings || []).map(c => ({severity: 'high', name: c.detail || c.type || ''}));
  // two modules can report the same file: say it once
  list = list.filter(f => { const k = host + '|' + String(f.name).toLowerCase().replace(/\b(exposed|file|detect(?:ed)?|found)\b|[^a-z0-9.\/]/g, ''); return toasted.has(k) ? false : toasted.add(k); });
  if (!list.length) return;
  list.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  const top = list[0], wrap = document.getElementById('toastWrap'), el = document.createElement('button');
  el.type = 'button';
  el.className = `toast t-find s-${top.severity}`;
  el.innerHTML = `<span class="t-ico">${ICONS[mod] || '🔎'}</span><div class="t-body"><b>${escH(top.severity)}</b><span>${escH(top.name.slice(0, 140))}</span><i>${escH(host || currentDomain)} · ${escH(PILL_LABELS[mod] || mod)}${list.length > 1 ? ` · +${list.length - 1} more` : ''}</i></div>`;
  const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 260); };
  let timer = setTimeout(close, 7000);
  el.onmouseenter = () => clearTimeout(timer);
  el.onmouseleave = () => { timer = setTimeout(close, 2500); };
  el.onclick = () => { close(); openCard(mod, host); };
  wrap.appendChild(el);
  const all = wrap.querySelectorAll('.t-find:not(.out)');
  if (all.length > 4) { all[0].classList.add('out'); setTimeout(() => all[0].remove(), 260); }
}

function openCard(mod, host) {
  if (host !== activeHost) showHost(host, false);
  const pre = host ? hosts.get(host)?.key : '', card = document.getElementById('card-' + pre + mod);
  if (!card) return;
  document.getElementById('body-' + pre + mod)?.classList.add('open');
  document.getElementById('chev-' + pre + mod)?.classList.add('open');
  const room = document.querySelector('.hdr').offsetHeight + document.getElementById('hostNav').offsetHeight + 14;
  window.scrollTo({top: card.getBoundingClientRect().top + window.scrollY - room, behavior: 'smooth'});
  card.classList.remove('flash'); void card.offsetWidth; card.classList.add('flash');
}

function updateCounts(){
  const done = completedCount, run = runningSet.size, err = errorCount;
  sCounts.innerHTML =
    `<span class="sc sc-run">◐ ${run} running</span>` +
    `<span class="sc sc-done">✓ ${done}/${totalCount}</span>` +
    (err>0 ? `<span class="sc sc-err">✕ ${err}</span>` : '');
}

document.getElementById('domInput').addEventListener('keydown', e => { if(e.key==='Enter') startScan(false); });
initHttpPanel();
restoreRun();
loadBounty(false);
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  if (document.getElementById('cmpOverlay').classList.contains('on')) { closeCompletionModal(); return; }
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '')) return;      // Esc there is for the field
  if (scanning && !paused) stopOrContinue();
});

// ── Theme picker ──
const THEMES = ['void','glass','web','carbon'];
const THEME_NAMES = {void:'Void', glass:'Void Glass', web:'Web 蜘蛛', carbon:'Carbon'};

function setTheme(v, announce) {
  if (THEMES.indexOf(v) === -1) v = 'void';
  document.documentElement.setAttribute('data-v', v);
  try { localStorage.setItem('kumo-theme', v); } catch(e) {}
  document.querySelectorAll('.theme-dot').forEach(d =>
    d.setAttribute('aria-pressed', String(d.dataset.theme === v)));
  if (announce && typeof toast === 'function') toast('ok', THEME_NAMES[v], 'Theme saved');
}

document.querySelectorAll('.theme-dot').forEach(d => {
  d.addEventListener('click', () => setTheme(d.dataset.theme, true));
});

// Sync the picker with whatever the pre-paint script restored.
(function(){
  let v = 'void';
  try { v = localStorage.getItem('kumo-theme') || 'void'; } catch(e) {}
  setTheme(v, false);
})();

// Cycle themes with Ctrl+Shift+T
document.addEventListener('keydown', e => {
  if (!(e.ctrlKey && e.shiftKey && (e.key === 'T' || e.key === 't'))) return;
  e.preventDefault();
  const cur = document.documentElement.getAttribute('data-v') || 'void';
  setTheme(THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length], true);
});

/* ── findings across every module (deduped), used by the summary and the completion modal ── */
const FINDING_SOURCES = {
  '2shell': d => d.findings, nuclei: d => d.findings, endpoints: d => d.findings,
  api_fuzzer: d => d.endpoints, js_secrets: d => d.secrets,
  content_intel: d => (d.categories || {}).sensitive, cms: d => d.findings,
  panels: d => d.findings || d.panels, takeover: d => d.findings, surface: d => d.findings,
  origin: d => d.findings, wayback: d => d.findings, dns: d => d.findings,
  cloud_buckets: d => d.findings || d.exposed,
};
function collectFindings(R) {
  const out = [], seen = new Set();
  for (const [mod, get] of Object.entries(FINDING_SOURCES)) {
    const d = (R || {})[mod];
    if (!d || d.error) continue;
    let arr = null;
    try { arr = get(d); } catch (e) {}
    if (!Array.isArray(arr)) continue;
    arr.forEach(f => {
      if (!f || typeof f !== 'object') return;
      const sev = String(f.severity || '').toLowerCase();
      if (!['critical','high','medium','low','info'].includes(sev)) return;
      // JS analysis findings are named by their kind: without it they had no title and counted as one
      const name = String(f.name || f.title || f.type || f.path || f.url || f.kind || '');
      const key = ((f.cve || '') + '|' + name).toLowerCase().replace(/\s+/g, ' ').trim();
      if (seen.has(key)) return;        // the CMS and 2shell modules both see WordPress
      seen.add(key);
      out.push({module: mod, severity: sev, name, cve: f.cve || '', kev: !!f.kev});
    });
  }
  return out;
}

/* spotlight: follow the pointer on cards */
document.addEventListener('pointermove', e => {
  const el = e.target && e.target.closest && e.target.closest('.card');
  if (!el) return;
  const r = el.getBoundingClientRect();
  el.style.setProperty('--mx', (e.clientX - r.left) + 'px');
  el.style.setProperty('--my', (e.clientY - r.top) + 'px');
}, {passive: true});
</script>
</body>
</html>

"""




# ═══════════════════════════════════════════════════════════════
# API ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route('/')
def index():
    modules_json = json.dumps({k: desc for k, (desc, _) in ALL_MODULES.items()})
    # Use simple string replacement instead of Jinja2 to avoid
    # conflicts with CSS/JS {{ }} and {% %} syntax
    html = HTML_TEMPLATE.replace('__MODULES_JSON__', modules_json).replace('__DEFAULT_OFF_JSON__', json.dumps(sorted(DEFAULT_OFF))).replace('__SWEEP_MAX__', str(_env_int('KUMO_SURFACE_MAX', 12, 0))).replace('__VERSION__', VERSION).replace('__HOST_MODULES__', json.dumps(HOST_MODULES))
    html = html.replace('__UA_PRESETS_JSON__', json.dumps(UA_PRESETS).replace('</', '<\\/'))
    return html


PROXY_URL_RE = re.compile(r'^(https?|socks5h?)://([^\s:@/]+(:[^\s@/]*)?@)?([\w.\-]+|\[[0-9a-fA-F:.]+\])(:\d{1,5})?/?$')


def _scan_events(domain, opts, control, scan_id=""):
    """Run one scan. Yields its events as server-sent event lines."""
    stop_event = control.stop_event
    modules, fast, exclude = opts["modules"], opts["fast"], opts["exclude"]
    user_agent, custom_headers = opts["user_agent"], opts["headers"]
    proxy, rate = opts["proxy"], opts["rate"]

    import concurrent.futures
    futures = []

    def generate():
        set_scan(control)             # everything below, and every module, belongs to this scan
        _once_reset(domain)
        shared_reset(domain)
        profile_token = set_http_profile(domain, user_agent=user_agent, headers=custom_headers)
        net_token = set_network_options(domain, proxy=proxy, rate=rate)
        cache_token = http_cache_begin(domain)
        scope_token = scope_exclude(domain, exclude)
        try:
            yield from _stream()
        finally:
            # Also reached when a script that streams the scan hangs up. Modules that
            # are still busy (stopped, or timed out) end at their next request.
            stop_event.set()
            _unregister_scan(scan_id)
            set_scan(None)

            def _release():
                concurrent.futures.wait(futures)
                shared_drop(control)
                http_cache_end(cache_token)
                clear_http_profile(domain, profile_token)
                clear_network_options(net_token)
                scope_release(scope_token)
            threading.Thread(target=_release, daemon=True).start()

    def _stream():
        import queue as queue_mod

        start = control.clock()       # it stands still during a pause, and so do the time limits
        to_run = {k: v for k, v in ALL_MODULES.items() if k in modules}
        if fast:
            to_run = {k: v for k, v in to_run.items() if k not in FAST_SKIP}
        if "ports" in to_run and "panels" in to_run:
            shared_expect("ports", domain)      # the panel scan reuses it

        total = len(to_run)
        # Track which modules are still outstanding so we NEVER declare the
        # scan complete while something is still running.
        pending_keys = set(to_run.keys())

        # Queue for streaming results back as they complete
        result_queue = queue_mod.Queue()

        intel = {}
        started = {}      # key -> when a worker really picked the module up

        def run_module(key, desc, func):
            set_scan(control)
            started[key] = control.clock()
            # Bail early if the user already hit stop before this thread started.
            if stop_event.is_set():
                if key == "ports":
                    shared_put("ports", domain, None)
                return
            try:
                if key == "ports":
                    # Shodan and Censys ports feed the port scan when they run too
                    extra = set()
                    for k2, fut in intel.items():
                        try:
                            extra |= _intel_ports(wait_result(fut, 300), k2)
                        except Exception:
                            pass
                    result = scan_ports(domain, extra_ports=extra or None)
                else:
                    result = func(domain)
            except Exception as e:
                result = {"error": str(e)}
            if key == "ports":
                shared_put("ports", domain, result)
            try:
                result = enrich_result(result)
            except Exception:
                pass
            if not stop_event.is_set():
                result_queue.put((key, desc, result))
            return result

        # Fire all modules in parallel (Shodan and Censys first, the port scan waits for them)
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=min(total, 12) if total else 1)
        for key in [k for k in to_run if k in ("shodan", "censys")]:
            desc, func = to_run[key]
            intel[key] = executor.submit(run_module, key, desc, func)
            futures.append(intel[key])
        for key, (desc, func) in to_run.items():
            if key in intel:
                continue
            futures.append(executor.submit(run_module, key, desc, func))

        # Signal start for all modules immediately
        for key, (desc, _) in to_run.items():
            yield f"data: {json.dumps({'type':'start','module':key,'description':desc})}\n\n"

        # ── Per-module deadlines ──
        # Modules run in parallel and are each timed on their own clock, so a
        # slow module (nuclei) is never killed by a deadline sized for another
        # module, and fast modules are never held hostage by a slow one.
        # The clock starts when a worker picks the module up. 12 run at once, so
        # the others wait in line, and that wait used to eat their budget.
        base = control.clock()

        def deadline(k):
            budget = min(MODULE_TIMEOUTS.get(k, DEFAULT_TIMEOUT), ABS_CAP)
            return (started[k] if k in started else base + ABS_CAP) + budget

        stopped = False
        timed_out_count = 0

        # Stream results as each module finishes. We poll in short slices so we
        # can (a) react to STOP within ~1s, (b) send SSE heartbeats to keep the
        # stream warm, and (c) time out only the specific module that overran.
        while pending_keys:
            if stop_event.is_set():
                stopped = True
                break

            now = control.clock()
            # Time out any module that blew past its individual budget.
            expired = [k for k in pending_keys if now >= deadline(k)]
            for k in expired:
                pending_keys.discard(k)
                timed_out_count += 1
                desc = to_run[k][0]
                budget = int(min(MODULE_TIMEOUTS.get(k, DEFAULT_TIMEOUT), ABS_CAP))
                err = {"error": f"Module timed out after {budget}s"}
                yield f"data: {json.dumps({'type':'done','module':k,'description':desc,'data':err})}\n\n"
            if not pending_keys:
                break

            # Wait only until the next upcoming deadline (max 1s for stop/heartbeat).
            next_dl = min(deadline(k) for k in pending_keys)
            wait = max(0.1, min(1.0, next_dl - now))
            try:
                key, desc, result = result_queue.get(timeout=wait)
            except queue_mod.Empty:
                yield ": keepalive\n\n"
                continue
            if key in pending_keys:
                pending_keys.discard(key)
                yield f"data: {json.dumps({'type':'done','module':key,'description':desc,'data':result}, default=str)}\n\n"

        executor.shutdown(wait=False)
        _unregister_scan(scan_id)

        elapsed = f"{control.clock()-start:.1f}s"
        if stopped:
            yield f"data: {json.dumps({'type':'stopped','duration':elapsed,'remaining':sorted(pending_keys)})}\n\n"
        else:
            yield f"data: {json.dumps({'type':'complete','duration':elapsed,'timed_out':timed_out_count>0,'timed_out_count':timed_out_count})}\n\n"

    return generate()


@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Send a JSON object"}), 400
    domain = clean_domain(data.get('domain', ''))
    if not domain:
        return jsonify({"error": "Invalid domain"}), 400

    modules = data.get('modules', default_modules())
    if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
        return jsonify({"error": "modules must be a list of module names"}), 400
    modules = [m for m in modules if m in ALL_MODULES]
    if not modules:
        return jsonify({"error": "No known module selected"}), 400
    fast = data.get('fast', False)
    fast = fast if isinstance(fast, bool) else str(fast).strip().lower() in ("1", "true", "yes", "on")
    user_agent = data.get('user_agent') or None
    try:
        custom_headers = parse_headers(data.get('headers'))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if user_agent is not None:
        try:
            if not isinstance(user_agent, str) or '\x00' in user_agent:
                raise ValueError("Invalid User-Agent")
            parse_headers({"User-Agent": user_agent})     # same rules as any header value
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
    if fast and all(m in FAST_SKIP for m in modules):
        return jsonify({"error": "Fast mode skips every module you picked. Turn FAST off."}), 400

    proxy = data.get('proxy') or ''
    if not isinstance(proxy, str):
        return jsonify({"error": "Invalid proxy URL"}), 400
    proxy = proxy.strip() or None
    if proxy and not PROXY_URL_RE.match(proxy):
        return jsonify({"error": "Invalid proxy URL"}), 400
    try:
        rate = float(data.get('rate')) if data.get('rate') not in (None, '') else None
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid rate"}), 400
    if rate is not None and not (math.isfinite(rate) and rate > 0):
        return jsonify({"error": "Rate must be a number above 0"}), 400

    exclude = data.get('exclude') or []
    if not isinstance(exclude, list) or len(exclude) > 5000 or not all(isinstance(x, str) for x in exclude):
        return jsonify({"error": "exclude must be a list of host names"}), 400

    scan_id = data.get('scan_id') or ''
    if not isinstance(scan_id, str) or len(scan_id) > 100:
        return jsonify({"error": "Invalid scan id"}), 400
    sweep = bool(data.get('sweep')) and not fast
    if sweep and 'subdomains' not in modules and 'subdomains' in ALL_MODULES:
        modules.append('subdomains')
    opts = {"modules": modules, "fast": fast, "user_agent": user_agent, "headers": custom_headers,
            "proxy": proxy, "rate": rate, "exclude": exclude}
    if data.get('background'):
        run = Run(scan_id or uuid.uuid4().hex, domain, opts, sweep)
        if not run.register():
            return jsonify({"error": "This scan id is already in use"}), 409
        run.start()
        return jsonify({"scan_id": run.id})
    # Kept for scripts that read the scan as one stream: it ends when they hang up
    stop_event = _register_scan(scan_id) if scan_id else threading.Event()
    return _sse(_scan_events(domain, opts, ScanControl(stop_event), scan_id))


# ═══════════════════════════════════════════════════════════════
# BACKGROUND SCANS
# ═══════════════════════════════════════════════════════════════
# A scan started by the dashboard belongs to the server. The page only follows its
# events, so closing or reloading it loses nothing: it asks for them again from 0.
RUNS = {}                 # id -> Run, oldest first
RUNS_KEEP = 4             # finished ones kept in memory
HOST_PARALLEL = 2         # subdomains scanned at the same time



class Run:
    """One scan of a main target, plus the scans of its subdomains."""

    def __init__(self, id_, domain, opts, sweep=False):
        self.id, self.domain, self.opts, self.sweep = id_, domain, opts, sweep
        self.events, self.cond = [], threading.Condition()
        self.control = ScanControl()              # its clock stands still during a pause
        self.started, self.duration, self.state = self.control.clock(), None, "running"
        self.queue, self.active = [], {}          # subdomains waiting / host -> its control
        self.main_done, self.swept, self.timed_out = False, not sweep, False
        self.sweep_left, self.stopped = set(), False

    def register(self):
        with _SCAN_LOCK:
            if self.id in RUNS or self.id in SCAN_STOP_EVENTS:
                return False
            RUNS[self.id] = self
            SCAN_STOP_EVENTS[self.id] = self.control.stop_event
            old = [k for k, v in RUNS.items() if v.idle() and k != self.id]
            for k in old[:max(0, len(old) - RUNS_KEEP + 1)]:
                RUNS.pop(k)
        return True

    def idle(self):
        return self.state != "running" and not self.queue and not self.active

    def add(self, event):
        with self.cond:
            self.events.append(event if isinstance(event, str) else json.dumps(event, default=str))
            self.cond.notify_all()

    def start(self):
        threading.Thread(target=self._main, daemon=True).start()

    def _main(self):
        try:
            opts = dict(self.opts, modules=[m for m in self.opts["modules"] if m != "surface"])
            for ev in _scan_events(self.domain, opts, self.control, self.id):
                if not ev.startswith("data: "):
                    continue
                ev = ev[6:].strip()
                self.add(ev)
                msg = json.loads(ev)
                if msg["type"] == "done" and msg["module"] == "subdomains" and self.sweep:
                    self._start_sweep(msg.get("data") or {})
                self.timed_out = self.timed_out or bool(msg.get("timed_out"))
        except Exception as e:
            self.add({"type": "error", "error": str(e)[:200]})
        with self.cond:
            self.main_done = True
            if not self.swept and not self.sweep_left:       # the subdomains module gave nothing
                self.swept = True
        self._maybe_finish()

    def _start_sweep(self, data):
        live = [h for h in data.get("live_hosts") or [] if h != self.domain and self.allowed(h)]
        picked = live[:_env_int('KUMO_SURFACE_MAX', 12, 0)]
        with self.cond:
            if self.stopped:                      # STOP came in at this very moment
                self.swept = True
                return
            self.sweep_left = set(picked)
            self.swept = not picked
            self.add({"type": "sweep", "hosts": picked})
            for h in picked:
                self.queue.append(h)
                self.add({"type": "host", "host": h, "state": "queued"})
        self._pump()

    def allowed(self, host):
        return host.endswith("." + self.domain) and not any(
            host == x or host.endswith("." + x) for x in (clean_domain(e) for e in self.opts["exclude"]) if x)

    def scan_host(self, host, front=False):
        """Queue a subdomain. front: it goes next. Returns False if it is already running."""
        with self.cond:
            if host in self.active:
                return False
            known = host in self.queue
            if known:
                self.queue.remove(host)
            self.queue.insert(0 if front else len(self.queue), host)
        if not known:
            self.add({"type": "host", "host": host, "state": "queued"})
        self._pump()
        return True

    def _pump(self):
        with self.cond:
            while self.queue and len(self.active) < HOST_PARALLEL and not self.control.paused:
                host = self.queue.pop(0)
                control = self.active[host] = ScanControl(parent=self.control)
                threading.Thread(target=self._host, args=(host, control), daemon=True).start()

    def _host(self, host, control):
        mods = [m for m in HOST_MODULES if m in self.opts["modules"] and m in ALL_MODULES] or list(HOST_MODULES)
        self.add({"type": "host", "host": host, "state": "running", "modules": mods})
        state = "error"
        try:
            for ev in _scan_events(host, dict(self.opts, modules=mods, fast=False), control, ""):
                if ev.startswith("data: "):
                    msg = json.loads(ev[6:])
                    if msg["type"] == "done":
                        self.add({"type": "done", "host": host, "module": msg["module"], "data": msg["data"]})
                    elif msg["type"] in ("complete", "stopped"):
                        state = "done" if msg["type"] == "complete" else "stopped"
        except Exception:
            pass
        self.add({"type": "host", "host": host, "state": state})
        with self.cond:
            self.active.pop(host, None)
            self.sweep_left.discard(host)
            if not self.sweep_left:
                self.swept = True
        self._pump()
        self._maybe_finish()

    def _maybe_finish(self):
        with self.cond:
            if self.state != "running" or not self.main_done or not self.swept:
                return
            self.control.resume()                 # paused while its last request came back
            self.state = "stopped" if self.stopped else "complete"
            self.duration = self.control.clock() - self.started
            self.add({"type": "all_done", "state": self.state, "duration": f"{self.duration:.1f}s", "timed_out": self.timed_out})

    def stop(self):
        with self.cond:
            self.stopped = True
            self.control.stop_event.set()
            for control in self.active.values():
                control.stop_event.set()
            self.control.resume()                 # threads waiting in a pause see the stop
            waiting, self.queue = self.queue, []
            self.sweep_left -= set(waiting)
            if not self.sweep_left and self.sweep:
                self.swept = True
        for h in waiting:
            self.add({"type": "host", "host": h, "state": "stopped"})
        self._maybe_finish()

    def pause(self):
        """Nothing new goes out until resume(). Requests already on their way still end."""
        with self.cond:
            if self.state != "running" or self.stopped:
                return False
            if not self.control.paused:
                self.control.pause()
                self.add({"type": "paused", "elapsed": round(self.control.clock() - self.started, 1)})
        return True

    def resume(self):
        with self.cond:
            if self.state != "running" or self.stopped:
                return False
            if self.control.paused:
                self.control.resume()
                self.add({"type": "resumed", "elapsed": round(self.control.clock() - self.started, 1)})
        self._pump()
        return True

    def follow(self, start):
        """The events from number start, then the new ones as they come."""
        i = start
        while True:
            with self.cond:
                if i >= len(self.events) and not self.idle():
                    self.cond.wait(timeout=10)
                new, idle = self.events[i:], self.idle()
            for ev in new:
                yield f"id: {i}\ndata: {ev}\n\n"
                i += 1
            if not new:
                if idle:
                    yield 'data: {"type": "idle"}\n\n'
                    return
                yield ": keepalive\n\n"

    def info(self):
        return {"id": self.id, "domain": self.domain, "modules": self.opts["modules"], "fast": self.opts["fast"],
                "sweep": self.sweep, "exclude": self.opts["exclude"], "state": self.state, "events": len(self.events),
                "paused": self.state == "running" and self.control.paused,
                "elapsed": round(self.duration if self.duration is not None else self.control.clock() - self.started, 1)}


def _sse(gen):
    # "close": with keep-alive the browser sends its next request on this same
    # connection, the server reads it as leftovers of this one, and it hangs
    return Response(gen, mimetype='text/event-stream',
                    headers={'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache', 'Connection': 'close'})


@app.route('/api/runs')
def api_runs():
    """Scans the page can come back to, newest first."""
    with _SCAN_LOCK:
        return jsonify([r.info() for r in reversed(list(RUNS.values()))])


@app.route('/api/runs/<run_id>/events')
def api_run_events(run_id):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "Unknown scan"}), 404
    try:
        start = max(0, int(request.args.get('from', 0)))
    except ValueError:
        start = 0
    return _sse(run.follow(start))


@app.route('/api/runs/<run_id>/host', methods=['POST'])
def api_run_host(run_id):
    """Scan one more subdomain of a run."""
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "Unknown scan"}), 404
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    host = clean_domain(data.get('host') if isinstance(data.get('host'), str) else '')
    if not host or not run.allowed(host):
        return jsonify({"error": "Not a subdomain in the scope of this scan"}), 400
    return jsonify({"queued": run.scan_host(host, front=bool(data.get('front')))})


@app.route('/api/runs/<run_id>/<action>', methods=['POST'])
def api_run_pause(run_id, action):
    """The STOP button (pause) and CONTINUE (resume)."""
    run = RUNS.get(run_id)
    if not run or action not in ('pause', 'resume'):
        return jsonify({"error": "Unknown scan" if not run else "Unknown action"}), 404
    done = run.pause() if action == 'pause' else run.resume()
    return jsonify({"ok": done, **run.info()}), 200 if done else 409


@app.route('/api/runs/<run_id>/forget', methods=['POST'])
def api_run_forget(run_id):
    """RESET: stop the scan and drop its results."""
    with _SCAN_LOCK:
        run = RUNS.pop(run_id, None)
    if run:
        run.stop()
    return jsonify({"forgotten": bool(run)})


@app.route('/api/stop', methods=['POST'])
def api_stop():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    scan_id = data.get('scan_id', '')
    if not isinstance(scan_id, str):
        return jsonify({"stopped": False}), 400
    run = RUNS.get(scan_id)
    if run:
        run.stop()
    stopped = _stop_scan(scan_id) or bool(run)
    return jsonify({"stopped": stopped})


@app.route('/api/bounty')
def api_bounty():
    return jsonify(bounty_targets(refresh=request.args.get('refresh') == '1'))


@app.route('/api/modules')
def api_modules():
    return jsonify({k: desc for k, (desc, _) in ALL_MODULES.items()})


def start_web(host='127.0.0.1', port=8888):
    """Start the web server (local only unless a wider host is asked for)."""
    print(f"\n  ☠️  Kumo Web UI running at http://127.0.0.1:{port}")
    if host not in ('127.0.0.1', 'localhost', '::1'):
        print(f"     ⚠  Listening on {host}: anyone who can reach this machine can start scans")
        print(f"        from it. There is no login. Use --host 127.0.0.1 to keep it local.")
    print(f"     Press Ctrl+C to stop\n")
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == '__main__':
    start_web()
