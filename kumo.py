#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Kumo v3.0 — Domain OSINT & Reconnaissance Framework
Usage:
    python3 kumo.py example.com              CLI full scan
    python3 kumo.py example.com --fast        CLI fast scan
    python3 kumo.py example.com -m dns ssl    CLI specific modules
    python3 kumo.py --web                     Launch web UI
    python3 kumo.py --web -p 9000             Web UI on custom port
"""

import sys
import os
import json
import argparse
import textwrap
import time
import shutil
import threading
import itertools
from datetime import datetime, timezone

from engine import (clean_domain, ALL_MODULES, FAST_SKIP, DEFAULT_OFF, default_modules, run_scan,
                    UA_PRESETS, resolve_user_agent, parse_headers,
                    build_report, write_report, save_history, load_previous, diff_reports)
import engine as _engine

# ═══════════════════════════════════════════════════════════════
# COLORS
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# THEME — the same four palettes as the web UI, in 24-bit ANSI.
# Terminals that only do 256 colours degrade gracefully; --no-color
# strips everything.
# ═══════════════════════════════════════════════════════════════

def _fg(rgb):
    return f"\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


THEMES = {
    # accent is the identity colour; text/dim carry the body copy
    "void": {
        "label":  "Void",
        "accent": (92, 176, 255),   # cyan bloom
        "accent2":(61, 220, 132),   # green
        "warn":   (227, 179, 65),
        "danger": (255, 95, 87),
        "violet": (188, 140, 255),
        "orange": (255, 166, 87),
        "text":   (212, 220, 232),
        "dim":    (119, 136, 163),
        "dim2":   (70, 80, 100),
    },
    "glass": {
        "label":  "Void Glass",
        "accent": (64, 168, 255),
        "accent2":(61, 220, 132),
        "warn":   (227, 179, 65),
        "danger": (255, 95, 87),
        "violet": (188, 140, 255),
        "orange": (255, 166, 87),
        "text":   (219, 230, 240),
        "dim":    (131, 152, 173),
        "dim2":   (77, 95, 114),
    },
    "web": {
        "label":  "Web 蜘蛛",
        "accent": (199, 146, 255),
        "accent2":(77, 255, 166),
        "warn":   (255, 207, 92),
        "danger": (255, 107, 129),
        "violet": (217, 179, 255),
        "orange": (255, 166, 87),
        "text":   (224, 216, 240),
        "dim":    (147, 132, 181),
        "dim2":   (87, 73, 111),
    },
    "carbon": {
        "label":  "Carbon",
        "accent": (88, 166, 255),
        "accent2":(61, 220, 132),
        "warn":   (227, 179, 65),
        "danger": (248, 81, 73),
        "violet": (188, 140, 255),
        "orange": (255, 166, 87),
        "text":   (214, 218, 222),
        "dim":    (130, 140, 150),
        "dim2":   (77, 86, 95),
    },
}

DEFAULT_THEME = "void"


class C:
    """ANSI palette. Attribute names are kept from the original 16-colour
    set so every renderer in this file stays theme-aware for free."""
    R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"; M="\033[95m"
    CY="\033[96m"; W="\033[97m"; GR="\033[90m"; BD="\033[1m"; DM="\033[2m"
    UL="\033[4m"; RS="\033[0m"; BG_R="\033[41m"
    ACC="\033[96m"          # theme accent
    theme = DEFAULT_THEME
    _enabled = True

    @classmethod
    def apply_theme(cls, name):
        p = THEMES.get(name)
        if not p or not cls._enabled:
            return
        cls.theme = name
        cls.ACC = _fg(p["accent"])
        cls.CY  = _fg(p["accent"])     # primary accent
        cls.B   = _fg(p["accent"])     # banner / headings
        cls.G   = _fg(p["accent2"])
        cls.Y   = _fg(p["warn"])
        cls.R   = _fg(p["danger"])
        cls.M   = _fg(p["violet"])
        cls.W   = _fg(p["text"])
        cls.GR  = _fg(p["dim"])
        cls.DM  = _fg(p["dim2"])

    @classmethod
    def off(cls):
        cls._enabled = False
        for a in list(vars(cls)):
            if a.isupper() and not a.startswith("_"):
                setattr(cls, a, "")


# ═══════════════════════════════════════════════════════════════
# CLI DISPLAY
# ═══════════════════════════════════════════════════════════════

LOGO = [
    "██╗  ██╗██╗   ██╗███╗   ███╗ ██████╗ ",
    "██║ ██╔╝██║   ██║████╗ ████║██╔═══██╗",
    "█████╔╝ ██║   ██║██╔████╔██║██║   ██║",
    "██╔═██╗ ██║   ██║██║╚██╔╝██║██║   ██║",
    "██║  ██╗╚██████╔╝██║ ╚═╝ ██║╚██████╔╝",
    "╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝ ╚═════╝ ",
]

TAGLINE = "Domain OSINT & Reconnaissance Framework"

# Short labels for the menu; the long text in ALL_MODULES stays for --help.
SHORT_NAMES = {
    "screenshot":    "Website Screenshot",
    "dns":           "DNS & Email Security",
    "geo":           "IP Geolocation & ASN",
    "whois":         "WHOIS / RDAP",
    "ssl":           "SSL/TLS Certificate",
    "headers":       "HTTP Security Headers",
    "wafw00f":       "WAF Detection",
    "ports":         "Port Scan & Banners",
    "whatweb":       "Tech Stack Detection",
    "robots":        "Robots & Sitemap",
    "endpoints":     "Sensitive Endpoints",
    "nuclei":        "Vulnerability Scanner",
    "shodan":        "Shodan InternetDB",
    "censys":        "Censys Hosts & Certs",
    "subdomains":    "Subdomain Discovery",
    "brute":         "Subdomain Brute Force",
    "wayback":       "Wayback Archives",
    "email_harvest": "Email Harvester",
    "breachintel":   "Breach Intelligence",
    "dorks":         "Google Dorks",
    "osint":         "OSINT Platform URLs",
    "favicon":       "Favicon Fingerprint",
    "cloud_buckets": "Cloud Bucket Finder",
    "js_secrets":    "JS Secret Scanner",
    "content_intel": "Content Intel",
    "http_inspect":  "HTTP Inspector",
    "api_fuzzer":    "API Endpoint Fuzzer",
    "cms":           "CMS Deep Scan",
    "panels":        "Control Panels",
    "takeover":      "Subdomain Takeover",
    "surface":       "Live Subdomain Sweep",
    "origin":        "Origin IP Finder",
    "2shell":        "2Shell",
}

CATEGORY_LAYOUT = [
    ("Network & Infrastructure",
     ["dns", "geo", "whois", "ssl", "ports", "subdomains", "brute", "takeover",
      "surface", "origin", "favicon"]),
    ("Web Application Analysis",
     ["screenshot", "whatweb", "robots", "wayback", "content_intel",
      "http_inspect", "api_fuzzer", "js_secrets", "endpoints"]),
    ("Security & Threat Intelligence",
     ["headers", "wafw00f", "nuclei", "2shell", "shodan", "censys", "breachintel",
      "email_harvest", "cloud_buckets", "dorks", "osint"]),
]


def build_categories():
    """Group modules for display. Anything registered in ALL_MODULES but not
    placed in CATEGORY_LAYOUT still shows up, so a newly added module can
    never silently vanish from the menu."""
    cats, placed = [], set()
    for title, keys in CATEGORY_LAYOUT:
        live = [k for k in keys if k in ALL_MODULES]
        placed.update(live)
        if live:
            cats.append((title, live))
    leftover = [k for k in ALL_MODULES if k not in placed]
    if leftover:
        cats.append(("Other Modules", leftover))
    return cats


def module_index():
    """Ordered [(number, key, label)] matching what the menu prints."""
    out, n = [], 0
    for _, keys in build_categories():
        for k in keys:
            n += 1
            out.append((n, k, SHORT_NAMES.get(k) or ALL_MODULES[k][0]))
    return out


def _pad(s, width):
    """Pad to a visible width, ignoring ANSI and counting CJK as 2 cells."""
    return s + " " * max(0, width - _dwidth(_strip_ansi(s)))


def _term_width(default=100):
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except Exception:
        return default


def banner(compact=False):
    import platform
    w = min(_term_width(), 96)
    inner = w - 4
    top = f"{C.DM}╭{'─' * (w - 2)}╮{C.RS}"
    bot = f"{C.DM}╰{'─' * (w - 2)}╯{C.RS}"
    edge = f"{C.DM}│{C.RS}"

    def row(content=""):
        return f"  {edge} {_pad(content, inner)} {edge}"

    logo_pad = max(0, (inner - len(LOGO[0])) // 2)
    print(f"\n  {top}")
    print(row())
    for line in LOGO:
        print(row(f"{' ' * logo_pad}{C.ACC}{C.BD}{line}{C.RS}"))
    print(row())
    tag_pad = max(0, (inner - len(TAGLINE)) // 2)
    print(row(f"{' ' * tag_pad}{C.M}{TAGLINE}{C.RS}"))
    print(row())

    theme_label = THEMES.get(C.theme, {}).get("label", C.theme)
    meta = (f"{C.GR}Version:{C.RS} {C.W}3.0{C.RS}   "
            f"{C.GR}Modules:{C.RS} {C.ACC}{C.BD}{len(ALL_MODULES)}{C.RS}   "
            f"{C.GR}Theme:{C.RS} {C.ACC}{theme_label}{C.RS}   "
            f"{C.GR}API key:{C.RS} {C.G}not required{C.RS}   "
            f"{C.M}蜘蛛{C.RS}")
    meta_w = _dwidth(_strip_ansi(meta))
    print(row(f"{' ' * max(0, (inner - meta_w) // 2)}{meta}"))
    print(row())
    print(f"  {bot}")
    if not compact:
        print(f"  {C.DM}{platform.system() or 'Unknown'} · "
              f"authorized security testing only · github.com/karim852/KUMO{C.RS}")
    print()


def web_panel():
    """The web interface, sold hard — it is the most capable surface."""
    w = min(_term_width(), 96)
    inner = w - 4
    print(f"  {C.ACC}┏{'━' * (w - 2)}┓{C.RS}")

    def row(content):
        return (f"  {C.ACC}┃{C.RS} {_pad(content, inner)} {C.ACC}┃{C.RS}")

    print(row(f"{C.ACC}{C.BD}[W]{C.RS}  {C.W}{C.BD}WEB INTERFACE{C.RS}"
              f"   {C.DM}—{C.RS}  {C.GR}live dashboard · streaming cards · "
              f"4 themes · reports{C.RS}"))
    print(row(f"     {C.DM}kumo --web{C.RS}   {C.DM}→{C.RS}  "
              f"{C.ACC}http://127.0.0.1:8888{C.RS}"
              f"   {C.DM}·  runs every module with full rendering{C.RS}"))
    print(f"  {C.ACC}┗{'━' * (w - 2)}┛{C.RS}")
    print()


def module_menu():
    """ARGUS-style numbered module list, grouped and columnised."""
    cats = build_categories()
    width = _term_width()
    ncols = 3 if width >= 108 else (2 if width >= 74 else 1)

    # Build each category as a block of rendered lines.
    blocks, n = [], 0
    for title, keys in cats:
        lines = [f"{C.ACC}{C.BD}{title}{C.RS}",
                 f"{C.DM}{'─' * min(len(title) + 2, 34)}{C.RS}"]
        for k in keys:
            n += 1
            label = SHORT_NAMES.get(k) or ALL_MODULES[k][0]
            lines.append(f"{C.ACC}{n:>2}.{C.RS} {C.W}{label}{C.RS}")
        blocks.append(lines)

    colw = max(4, (width - 6) // ncols)
    for i in range(0, len(blocks), ncols):
        group = blocks[i:i + ncols]
        height = max(len(b) for b in group)
        for r in range(height):
            cells = []
            for b in group:
                cells.append(_pad(b[r] if r < len(b) else "", colw))
            print("  " + "".join(cells).rstrip())
        print()


def home_screen():
    banner()
    web_panel()
    module_menu()
    print(f"  {C.DM}Pick modules by number (e.g. {C.RS}{C.GR}1 4 12{C.DM}), "
          f"{C.RS}{C.GR}a{C.DM} for all, {C.RS}{C.GR}s{C.DM} for all + subdomain sweep, "
          f"{C.RS}{C.GR}f{C.DM} for fast, "
          f"{C.RS}{C.GR}w{C.DM} for the web interface, "
          f"{C.RS}{C.GR}q{C.DM} to quit.{C.RS}\n")
    ecosystem()


def ecosystem():
    """The sibling tools. Each keeps its own colour so it reads as a separate
    thing rather than part of Kumo."""
    print(f"  {C.ACC}🕸 Kumo Recon{C.RS} {C.DM}· browser extension{C.RS}")
    print(f"    {C.DM}Recon any site you are on. One click, no install.{C.RS}")
    print(f"    {C.GR}github.com/karim852/kumo-recon-browser-extension{C.RS}")
    print(f"  {C.Y}🌑 Kage 影{C.RS} {C.DM}· DFIR toolkit{C.RS}")
    print(f"    {C.DM}Is your machine actually clean? Triage a Windows host "
          f"and find out.{C.RS}")
    print(f"    {C.GR}github.com/karim852/Kage-DFIR-toolkit{C.RS}")
    print(f"  {C.R}📷 KAMSTRIKE{C.RS} {C.DM}· IP camera / CCTV offensive framework{C.RS}")
    print(f"    {C.DM}Scan and test IP cameras, NVRs and DVRs you are allowed to audit.{C.RS}")
    print(f"    {C.GR}github.com/karim852/KAMSTRIKE{C.RS}")
    print(f"  {C.B}🛡 HardenAudit Windows{C.RS} {C.DM}· hardening audit{C.RS}")
    print(f"    {C.DM}Check a Windows host against hardening baselines and get a report.{C.RS}")
    print(f"    {C.GR}github.com/karim852/HardenAudit-Windows{C.RS}")
    print(f"  {C.G}🐧 HardenAudit Linux{C.RS} {C.DM}· hardening audit{C.RS}")
    print(f"    {C.DM}The same hardening audit for Linux servers.{C.RS}")
    print(f"    {C.GR}github.com/karim852/HardenAudit-Linux{C.RS}\n")


# ═══════════════════════════════════════════════════════════════
# SPIDER CRAWL — live progress while modules run in parallel
# ═══════════════════════════════════════════════════════════════

# Eight columns wide each, pure ASCII so it never breaks alignment.
SPIDER_FRAMES = ["/\\(oo)/\\", "\\/(oo)\\/", "/\\(oo)\\/", "\\/(oo)/\\"]
SPIDER_W = 8
BRAILLE = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class SpiderCrawl:
    """A spider that spins silk across the strand as modules finish.

    Runs on its own daemon thread. Wrap any printing in `block()` so the
    animated line is cleared first and redrawn after — otherwise module
    output and the spinner fight over the same row.
    """

    def __init__(self, total, stream=None, strand=30, enabled=None):
        self.total = max(1, total)
        self.done = 0
        self.pending = []
        self.stream = stream or sys.stdout
        self.strand = strand
        self.start_ts = time.time()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._drawn = False
        if enabled is None:
            enabled = bool(getattr(self.stream, "isatty", lambda: False)()) \
                      and C._enabled
        self.enabled = enabled
        self._frames = itertools.cycle(range(len(SPIDER_FRAMES)))
        self._frame = 0

    # ── lifecycle ──
    def start(self):
        if not self.enabled:
            return self
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def update(self, done=None, pending=None):
        with self._lock:
            if done is not None:
                self.done = done
            if pending is not None:
                self.pending = pending

    def stop(self, final=None):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=0.5)
        with self._lock:
            self._clear()
            if final:
                self.stream.write(final + "\n")
                self.stream.flush()

    # ── context manager for safe printing ──
    class _Block:
        def __init__(self, outer):
            self.outer = outer

        def __enter__(self):
            self.outer._lock.acquire()
            self.outer._clear()
            return self.outer

        def __exit__(self, *exc):
            try:
                self.outer._paint()
            finally:
                self.outer._lock.release()
            return False

    def block(self):
        return SpiderCrawl._Block(self)

    # ── rendering ──
    def _clear(self):
        if self.enabled and self._drawn:
            self.stream.write("\r\033[2K")
            self.stream.flush()
            self._drawn = False

    def _loop(self):
        while not self._stop.is_set():
            with self._lock:
                self._frame = next(self._frames)
                self._paint()
            self._stop.wait(0.13)

    def _paint(self):
        if not self.enabled or self._stop.is_set():
            return
        self.stream.write("\r\033[2K" + self._line())
        self.stream.flush()
        self._drawn = True

    def _line(self):
        frac = self.done / self.total
        travel = max(0, self.strand - SPIDER_W)
        pos = int(travel * frac)
        spider = SPIDER_FRAMES[self._frame % len(SPIDER_FRAMES)]
        silk = "═" * pos
        ahead = "·" * max(0, travel - pos)
        el = time.time() - self.start_ts
        spin = BRAILLE[int(el * 8) % len(BRAILLE)]

        base = (f"  {C.ACC}{spin}{C.RS}  "
                f"{C.ACC}{silk}{C.RS}{C.W}{C.BD}{spider}{C.RS}{C.DM}{ahead}{C.RS}  "
                f"{C.W}{self.done}{C.DM}/{self.total}{C.RS}  "
                f"{C.DM}·{C.RS}  {C.GR}{el:4.1f}s{C.RS}")

        # Append the in-flight module names only while they still fit on the row.
        limit = max(20, _term_width() - 2)
        used = _dwidth(_strip_ansi(base))
        if self.pending and used < limit - 6:
            shown = ", ".join(self.pending[:2])
            extra = len(self.pending) - 2
            if extra > 0:
                shown += f" +{extra}"
            room = limit - used - 2
            if len(shown) > room:
                shown = shown[:max(0, room - 1)] + "…"
            if shown:
                base += f"  {C.DM}{shown}{C.RS}"
        return base


def prompt_domain():
    try:
        raw = input(f"\n  {C.GR}target domain{C.DM} ❯ {C.RS}").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    d = clean_domain(raw)
    if not d:
        print(f"  {C.R}✗{C.RS} {C.GR}invalid domain: {raw or '(empty)'}{C.RS}")
        return None
    return d


def interactive_select():
    """Show the home screen and read a selection.
    Returns (action, modules) with action in {'web', 'scan', 'quit'}."""
    home_screen()
    idx = {n: k for n, k, _ in module_index()}

    while True:
        try:
            raw = input(f"  {C.ACC}{C.BD}kumo{C.RS}{C.DM} ❯ {C.RS}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return ("quit", None)

        if not raw:
            continue
        if raw in ("q", "quit", "exit"):
            return ("quit", None)
        if raw in ("w", "web"):
            return ("web", None)
        if raw in ("a", "all"):
            return ("scan", default_modules())
        if raw in ("s", "sweep"):
            return ("scan", default_modules() + sorted(DEFAULT_OFF))
        if raw in ("f", "fast"):
            return ("scan", default_modules(fast=True))
        if raw in ("?", "h", "help"):
            home_screen()
            continue

        picked, bad = [], []
        for tok in raw.replace(",", " ").split():
            if tok.isdigit() and int(tok) in idx:
                key = idx[int(tok)]
                if key not in picked:
                    picked.append(key)
            else:
                bad.append(tok)

        if bad:
            print(f"  {C.R}✗{C.RS} {C.GR}not a module number: "
                  f"{C.W}{' '.join(bad)}{C.RS}  {C.DM}(1–{len(idx)}, "
                  f"or a/s/f/w/q){C.RS}")
            continue
        if picked:
            names = ", ".join(SHORT_NAMES.get(k, k) for k in picked)
            print(f"  {C.G}✓{C.RS} {C.GR}selected:{C.RS} {C.W}{names}{C.RS}")
            return ("scan", picked)


def section(title, icon="►"):
    print(f"\n  {C.CY}{C.BD}{icon}  {title.upper()}{C.RS}")
    print(f"  {C.GR}{'─' * 60}{C.RS}")


def _box(title, rows, color=None):
    """Draw a clean framed box with a title and label/value rows."""
    color = color or C.CY
    width = 54
    inner = width - 2            # printable columns between the │ borders
    label_w = 10
    top = f"  {color}╭─ {C.BD}{title}{C.RS}{color} " + "─" * (inner - len(title) - 3) + "╮" + C.RS
    print(top)
    for label, value in rows:
        val = _strip_ansi(str(value))
        # content = 1 leading space + label field + value + pad  == inner
        pad = inner - 1 - label_w - len(val)
        if pad < 1:
            val = val[: inner - 1 - label_w - 1]
            pad = 1
        print(f"  {color}│{C.RS} {C.Y}{label:<{label_w}}{C.RS}{C.W}{val}{C.RS}{' ' * pad}{color}│{C.RS}")
    print(f"  {color}╰" + "─" * inner + f"╯{C.RS}")


def _strip_ansi(s):
    import re as _re
    return _re.sub(r'\033\[[0-9;]*m', '', str(s))


def _dwidth(s):
    """Approximate terminal display width (emoji/CJK count as 2 cells)."""
    w = 0
    for ch in _strip_ansi(s):
        o = ord(ch)
        w += 2 if (o >= 0x1100 and (o >= 0x2600 or 0x1100 <= o <= 0x115F or 0x2E80 <= o <= 0xA4CF
                   or 0xAC00 <= o <= 0xD7A3 or 0xF900 <= o <= 0xFAFF or 0xFE30 <= o <= 0xFE4F
                   or 0xFF00 <= o <= 0xFF60 or 0x1F000 <= o <= 0x1FAFF)) else 1
    return w


def _textbox(title, text, color=None, width=60):
    """Draw a bordered box with a title and wrapped body text (HeroMap-style)."""
    import textwrap as _tw
    color = color or C.CY
    inner = width - 2
    tw = _dwidth(title)
    print(f"  {color}╭─ {C.BD}{title}{C.RS}{color} " + "─" * max(1, inner - tw - 3) + "╮" + C.RS)
    for ln in _tw.wrap(text, inner - 2) or [""]:
        pad = inner - 1 - len(ln)
        print(f"  {color}│{C.RS} {C.W}{ln}{C.RS}{' ' * max(0, pad)}{color}│{C.RS}")
    print(f"  {color}╰" + "─" * inner + f"╯{C.RS}")


def _bar(pct, width=12, color=None):
    color = color or C.G
    filled = int(round(pct / 100 * width))
    return f"{color}{'█' * filled}{C.GR}{'░' * (width - filled)}{C.RS}"


TIPS = [
    "A 403 on /.git/config means the path is blocked, not exposed — Kumo won't flag it.",
    "Run --fast to skip the slow modules (vuln scan, subdomains, brute, cloud buckets).",
    "Content Intel pulls DB connection strings and API routes straight out of JS files.",
    "Favicon MMH3 hashes let you pivot to other hosts running the same stack on Shodan.",
    "Kumo never sends exploit payloads — recent-CVE checks only fingerprint exposure.",
    "Use -o report.json to save the full machine-readable results for later.",
    "The web UI (--web) streams all modules live and builds a shareable HTML report.",
    "Breach intel runs a per-email infostealer check against Hudson Rock automatically.",
    "External URLs in Content Intel are collapsed to unique hosts — your third-party map.",
    "Pass -m to run only what you need, e.g. -m dns ssl headers ports.",
]


def print_tip():
    import random
    _textbox("💡 RECON TIP", random.choice(TIPS), C.Y)


def _human_bytes_cli(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    if n < 1024:
        return f"{int(n)} B"
    if n < 1048576:
        return f"{n/1024:.1f} KB"
    return f"{n/1048576:.2f} MB"


def info(label, value, indent=4):
    print(f"{' '*indent}{C.Y}{label:<24}{C.RS}{C.W}{value}{C.RS}")


def ok(msg, indent=4):
    print(f"{' '*indent}{C.G}[✓]{C.RS} {msg}")


def warn(msg, indent=4):
    print(f"{' '*indent}{C.Y}[!]{C.RS} {msg}")


def fail(msg, indent=4):
    print(f"{' '*indent}{C.R}[✗]{C.RS} {msg}")


def status(msg, indent=4):
    print(f"{' '*indent}{C.B}[*]{C.RS} {msg}")


def dimprint(msg, indent=4):
    print(f"{' '*indent}{C.GR}{msg}{C.RS}")


def table_header(cols, widths):
    row = "    "
    for col, w in zip(cols, widths):
        row += f"{C.CY}{C.BD}{col:<{w}}{C.RS}"
    print(row)
    print(f"    {C.GR}{'─' * sum(widths)}{C.RS}")


def table_row(vals, widths, colors=None):
    row = "    "
    for i, (v, w) in enumerate(zip(vals, widths)):
        c = colors[i] if colors and i < len(colors) else C.W
        row += f"{c}{str(v):<{w}}{C.RS}"
    print(row)


# ═══════════════════════════════════════════════════════════════
# CLI RENDERERS — print scan results to terminal
# ═══════════════════════════════════════════════════════════════

def render_dns(data):
    section("DNS RECORDS", "📡")
    if data.get("ips"):
        for label, key in [("A (IPv4)", "v4"), ("AAAA (IPv6)", "v6")]:
            ips = data["ips"].get(key, [])
            if ips:
                for ip in ips:
                    info(label, ip)
    for rtype, vals in data.get("records", {}).items():
        print(f"\n    {C.M}{rtype}:{C.RS}")
        for v in vals:
            dimprint(v[:85], 6)
    es = data.get("email_security", {})
    grade = es.get("grade")
    print(f"\n    {C.M}Email Security:{C.RS}" + (f"  {C.GR}grade {grade}{C.RS}" if grade else ""))

    spf = es.get("spf", {})
    if spf.get("found"):
        (ok if spf.get("valid") else fail)(f"SPF: {spf.get('policy','')}", 6)
    elif spf.get("lookup_failed"):
        warn("SPF: lookup failed — not determined", 6)
    else:
        fail("SPF: Not found", 6)

    dmarc = es.get("dmarc", {})
    if dmarc.get("found"):
        (ok if dmarc.get("valid") else fail)(f"DMARC: {dmarc.get('policy','')}", 6)
    elif dmarc.get("lookup_failed"):
        # Absence was never established, so this is not reported as missing.
        warn("DMARC: lookup failed — not determined", 6)
    else:
        fail("DMARC: Not found", 6)

    dkim = es.get("dkim", {})
    if dkim.get("found"):
        sels = ", ".join(dkim.get("selectors_found", [])[:4])
        ok(f"DKIM: selector={sels}", 6)
    else:
        # Selectors cannot be enumerated, so this is "not found", never "absent".
        warn(f"DKIM: no key at {dkim.get('selectors_tried', 0)} known selectors "
             f"(a custom selector would not be found)", 6)

    for extra, label in (("mta_sts", "MTA-STS"), ("tls_rpt", "TLS-RPT"), ("bimi", "BIMI")):
        d = es.get(extra, {})
        if d.get("found"):
            ok(f"{label}: present", 6)

    for key in ("spf", "dmarc", "dkim"):
        for note in (es.get(key, {}).get("notes") or []):
            dimprint(f"{key.upper()}: {note}", 8)


def render_whois(data):
    section("WHOIS / RDAP", "🌐")
    if data.get("error"):
        fail(data["error"]); return
    for key in ["domain", "registration", "expiration", "last_changed"]:
        if data.get(key):
            label = key.replace("_", " ").title()
            val = data[key]
            if key == "expiration" and data.get("days_until_expiry") is not None:
                val += f" ({data['days_until_expiry']} days)"
            info(label, val)
    if data.get("status"):
        info("Status", ", ".join(data["status"]))
    if data.get("nameservers"):
        info("Nameservers", ", ".join(data["nameservers"]))
    for e in data.get("entities", []):
        info(e["role"].title(), e["name"])


def render_ssl(data):
    section("SSL/TLS CERTIFICATE", "🔒")
    if data.get("error"):
        fail(data["error"]); return
    for key, label in [("common_name","CN"), ("issuer","Issuer"), ("valid_from","From"), ("valid_until","Until"), ("protocol","Protocol"), ("cipher","Cipher"), ("serial","Serial")]:
        if data.get(key):
            val = str(data[key])
            if key == "cipher" and data.get("cipher_bits"):
                val += f" ({data['cipher_bits']}-bit)"
            info(label, val)
    if data.get("days_left") is not None:
        d = data["days_left"]
        (fail if d < 0 else ok)(f"{'EXPIRED ' + str(abs(d)) + 'd ago' if d<0 else str(d)+' days remaining'}")
    if data.get("sans"):
        info("SANs", f"{len(data['sans'])} entries")
        for s in data["sans"]:
            dimprint(s, 6)


def render_crtsh(data):
    section("CERTIFICATE TRANSPARENCY", "📜")
    if data.get("error"):
        warn(data["error"]); return
    ok(f"{data.get('total',0)} unique subdomains")
    if data.get("sensitive"):
        print(f"\n    {C.M}Sensitive Subdomains:{C.RS}")
        for s in data["sensitive"]:
            warn(s, 6)
    if data.get("resolved"):
        print()
        table_header(["SUBDOMAIN", "IP", "STATUS"], [42, 18, 10])
        for r in data["resolved"]:
            table_row([r["subdomain"], r["ip"], "LIVE" if r["alive"] else "DEAD"], [42, 18, 10],
                      [C.W if r["alive"] else C.GR, C.GR, C.G if r["alive"] else C.R])


def render_headers(data):
    section("HTTP SECURITY HEADERS", "🛡️")
    if data.get("error"):
        fail(data["error"]); return
    info("Status", data.get("status_code"))
    info("Server", data.get("server"))
    info("Grade", f"{data.get('grade')} ({data.get('score',0):.0f}%)")
    print()
    for h in data.get("headers", []):
        st = h.get("status") or ("pass" if h["present"] else "missing")
        sym = {"pass": f"{C.G}✓ PASS{C.RS}", "weak": f"{C.Y}~ WEAK{C.RS}",
               "missing": f"{C.R}✗ MISS{C.RS}", "info": f"{C.DM}· INFO{C.RS}"}.get(st, st)
        print(f"    {sym}  {C.W}{h['header']}{C.RS}")
        if h.get("issue"):
            dimprint(h["issue"][:90], 11)
        elif h["present"]:
            dimprint(str(h["value"])[:70], 11)
        else:
            dimprint(h["description"], 11)
    if data.get("disclosure"):
        print(f"\n    {C.M}Info Disclosure:{C.RS}")
        for d in data["disclosure"]:
            warn(f"{d['header']}: {d['value']}", 6)


def render_ports(data):
    section("PORT SCAN", "🚪")
    open_ports = data.get("open", [])
    if not open_ports:
        warn("No open ports"); return
    print()
    table_header(["PORT", "SERVICE", "RISK"], [10, 30, 12])
    for p in open_ports:
        risk_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.G}.get(p["risk"], C.W)
        name_color = C.D if p.get("edge") else C.CY
        table_row([p["port"], p["service"], p["risk"].upper()], [10, 30, 12],
                  [C.W, name_color, risk_color])
    if data.get("cdn"):
        print()
        warn(data["cdn_note"], 4)
    # Ports belonging to a CDN edge are not the origin's surface, so they are
    # never alerted on — that was the loudest false positive on proxied sites.
    risky = [p for p in open_ports
             if p["risk"] in ("critical", "high") and not p.get("edge")]
    if risky:
        print(f"\n    {C.M}Alerts:{C.RS}")
        for p in risky:
            fail(f"Port {p['port']} ({p['service']}) — risk: {p['risk']}", 6)


def render_tech(data):
    section("TECHNOLOGY DETECTION", "⚙️")
    if data.get("error"):
        fail(data["error"]); return
    for cat, items in data.items():
        if isinstance(items, list):
            print(f"\n    {C.M}{cat}:{C.RS}")
            for item in items:
                info("•", item, 6)


def render_geo(data):
    section("IP GEOLOCATION & ASN", "📍")
    if data.get("error"):
        fail(data["error"]); return
    for key, label in [("ip","IP"),("hostname","Hostname"),("country","Country"),("region","Region"),
                        ("city","City"),("timezone","Timezone"),("isp","ISP"),("org","Organization"),("asn","ASN")]:
        if data.get(key):
            info(label, data[key])
    info("Type", "Hosting/DC" if data.get("is_hosting") else "ISP/Business")


def render_robots(data):
    section("ROBOTS.TXT / SECURITY.TXT", "🤖")
    if data.get("robots"):
        ok(f"robots.txt found ({data['robots']['count']} rules)")
        sensitive = [d for d in data["robots"].get("disallowed", []) if d.get("sensitive")]
        if sensitive:
            print(f"\n    {C.M}Interesting Paths:{C.RS}")
            for d in sensitive:
                warn(d["path"], 6)
    else:
        warn("No robots.txt")
    if data.get("security_txt"):
        ok(f"security.txt found at {data['security_txt']['path']}")
    else:
        warn("No security.txt")


def render_wayback(data):
    section("WAYBACK MACHINE", "📚")
    if data.get("snapshot"):
        info("Snapshot", data["snapshot"]["timestamp"])
    info("Range", data.get("range", "N/A"))
    info("URLs", data.get("total", 0))
    if data.get("interesting"):
        print(f"\n    {C.M}Interesting Paths:{C.RS}")
        for u in data["interesting"]:
            warn(u[:80], 6)


def render_brute(data):
    section("SUBDOMAIN BRUTE FORCE", "🔨")
    found = data.get("found", [])
    if not found:
        warn("No subdomains found"); return
    ok(f"{len(found)} subdomains discovered")
    print()
    table_header(["SUBDOMAIN", "IP"], [44, 18])
    for r in found:
        table_row([r["subdomain"], r["ip"]], [44, 18], [C.CY, C.W])


def render_subdomains(data):
    section("SUBDOMAIN SCANNER (8 SOURCES)", "🌐")
    sources_used = data.get("sources_used", [])
    sources_failed = data.get("sources_failed", [])
    ok(f"Sources used: {', '.join(sources_used) if sources_used else 'none'}")
    if sources_failed:
        warn(f"Sources failed: {', '.join(sources_failed)}")
    counts = data.get("source_counts") or {}
    if counts:
        uniq = data.get("source_unique") or {}
        dimprint("Per source: " + " · ".join(
            f"{k}={v}" + (f" ({uniq[k]} only here)" if uniq.get(k) else "")
            for k, v in sorted(counts.items())), 6)
    ok(f"{data.get('total', 0)} unique subdomains discovered")
    ok(f"{data.get('alive_count', 0)} alive")
    sensitive = data.get("sensitive", [])
    if sensitive:
        print(f"\n    {C.M}Sensitive Subdomains:{C.RS}")
        for s in sensitive:
            fail(f"{s['subdomain']}  ({s['ip']})", 6)
    resolved = data.get("resolved", [])
    alive = [r for r in resolved if r["alive"]]
    if alive:
        print()
        table_header(["SUBDOMAIN", "IP", "FLAG"], [44, 18, 12])
        for r in alive:
            flag = "⚠ SENSITIVE" if r.get("sensitive") else ""
            table_row([r["subdomain"], r["ip"], flag], [44, 18, 12],
                      [C.CY, C.W, C.Y if flag else C.GR])



def render_whatweb(data):
    section("WHATWEB TECH DETECTION", "🕵️")
    if data.get("error"):
        fail(data["error"]); return
    source = data.get("source", "")
    info("Source", "whatweb binary" if source == "whatweb_binary" else "Python fingerprinter")
    if data.get("url"):
        info("URL", data["url"])
    if data.get("status_code"):
        info("Status", data["status_code"])
    if source == "whatweb_binary":
        dimprint(data.get("raw", "")[:500], 4)
        detected = data.get("detected", [])
        if detected:
            print(f"\n    {C.M}Detected:{C.RS}")
            for item in detected[:40]:
                dimprint(f"• {item}", 6)
    else:
        detected = data.get("detected", {})
        total = data.get("total_detected", 0)
        info("Total detected", total)
        for cat, items in detected.items():
            print(f"\n    {C.M}{cat}:{C.RS}")
            for item in items:
                info("•", item, 6)


def render_nuclei(data):
    section("NUCLEI VULNERABILITY SCAN", "☢️")
    if not data.get("nuclei_installed"):
        warn("Nuclei not installed — showing manual exposure checks")
        hint = data.get("install_hint", "")
        if hint:
            dimprint(hint[:100], 6)
            dimprint(hint[100:] if len(hint) > 100 else "", 6)
    if data.get("error"):
        fail(data["error"]); return
    counts = data.get("severity_counts", {})
    if counts:
        parts = []
        for sev, color in [("critical", C.R), ("high", C.Y), ("medium", C.Y), ("low", C.G), ("info", C.B)]:
            if counts.get(sev):
                parts.append(f"{color}{sev.upper()}: {counts[sev]}{C.RS}")
        print(f"\n    {' | '.join(parts)}")
    findings = data.get("findings", [])
    if not findings:
        ok("No findings detected"); return
    print()
    sev_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.G, "info": C.B}
    for f in findings:
        sc = sev_color.get(f.get("severity", ""), C.W)
        name = f.get("name") or f.get("path", "")
        sev = f.get("severity", "").upper()
        url = f.get("url") or f.get("matched_at", "")
        status = f.get("status", "")
        size = f.get("size", "")
        print(f"    {sc}[{sev}]{C.RS} {C.W}{name}{C.RS}")
        if url:
            meta = ""
            if status:
                meta += f"  [{status}]"
            if size != "" and size is not None:
                meta += f"  {_human_bytes(size)}"
            dimprint(f"  → {url}{meta}", 6)
        desc = f.get("description", "")
        if desc:
            dimprint(f"  {desc[:80]}", 6)


def render_shodan(data):
    section("SHODAN INTERNETDB + CVEs", "🔭")
    if data.get("error"):
        fail(data["error"]); return
    api_used = data.get("api_key_used", False)
    info("API Key", "Full API (SHODAN_API_KEY)" if api_used else "InternetDB (free, no key)")
    s = data.get("summary", {})
    info("Total Ports", s.get("total_ports", 0))
    info("Total CVEs", s.get("total_cves", 0))
    crit = s.get("critical_cves", [])
    if crit:
        print(f"\n    {C.R}{C.BD}Critical CVEs (CVSS ≥ 9.0):{C.RS}")
        for c in crit:
            fail(f"{c['cve']}  CVSS {c['cvss']}  on {c['ip']}", 6)
    for ip, ip_data in data.get("ips", {}).items():
        print(f"\n    {C.M}IP: {C.CY}{ip}{C.RS}")
        if ip_data.get("ports"):
            info("Open Ports", ", ".join(str(p) for p in ip_data["ports"]), 6)
        if ip_data.get("cpes"):
            info("CPEs", ", ".join(ip_data["cpes"][:4]), 6)
        if ip_data.get("tags"):
            info("Tags", ", ".join(ip_data["tags"]), 6)
        if ip_data.get("os"):
            info("OS", ip_data["os"], 6)
        if ip_data.get("isp"):
            info("ISP", ip_data["isp"], 6)
        cves = ip_data.get("cves", [])
        if cves:
            print(f"      {C.Y}CVEs ({len(cves)}):{C.RS}")
            if isinstance(cves[0], dict):
                for cv in cves:
                    cvss = cv.get("cvss", "?")
                    col = C.R if float(cvss or 0) >= 7 else C.Y
                    print(f"        {col}{cv['id']}{C.RS}  CVSS {cvss}")
                    if cv.get("summary"):
                        dimprint(cv["summary"][:80], 10)
            else:
                for cv in cves:
                    warn(cv, 6)
        svcs = (ip_data.get("api_data") or {}).get("services", [])
        if svcs:
            print(f"      {C.M}Services:{C.RS}")
            table_header(["PORT", "PRODUCT", "VERSION", "BANNER"], [8, 18, 14, 28])
            for svc in svcs:
                table_row([svc["port"], svc.get("product","")[:16],
                           svc.get("version","")[:12], svc.get("banner","")[:26]],
                          [8, 18, 14, 28], [C.W, C.CY, C.G, C.GR])


def render_censys(data):
    section("CENSYS HOSTS + CERTIFICATES", "🔬")
    if data.get("error"):
        fail(data["error"]); return
    api_used = data.get("api_used", False)
    info("API", "Full API (CENSYS_API_ID/SECRET)" if api_used else "Free (deep links + crt.sh certs)")
    info("IPs Found", len(data.get("ips", [])))
    info("Certs Found", data.get("summary", {}).get("certs_found", 0))

    links = data.get("links", {})
    if links:
        print(f"\n    {C.M}Search Links:{C.RS}")
        for label, url in [
            ("Platform Search",  links.get("search_platform", "")),
            ("Hosts by Domain",  links.get("hosts_by_domain", "")),
            ("Certificates",     links.get("certificates", "")),
        ]:
            print(f"    {C.GR}  {label:<20}{C.RS}{C.UL}{C.CY}{url}{C.RS}")
        for ip_url in links.get("hosts_by_ip", []):
            print(f"    {C.GR}  Host Detail         {C.RS}{C.UL}{C.CY}{ip_url}{C.RS}")

    for ip, ip_data in data.get("ip_data", {}).items():
        print(f"\n    {C.M}IP: {C.CY}{ip}{C.RS}")
        if ip_data.get("source") == "censys_api":
            if ip_data.get("os"):      info("OS",      ip_data["os"], 6)
            if ip_data.get("country"): info("Country", ip_data["country"], 6)
            if ip_data.get("asn_name"):info("ASN",     f"{ip_data.get('asn','')} {ip_data['asn_name']}", 6)
            svcs = ip_data.get("services", [])
            if svcs:
                table_header(["PORT", "PROTOCOL", "SERVICE", "PRODUCT"], [8, 10, 18, 22])
                for svc in svcs:
                    table_row([svc.get("port",""), svc.get("transport_protocol",""),
                               svc.get("service_name","")[:16], svc.get("product","")[:20]],
                              [8, 10, 18, 22], [C.W, C.GR, C.CY, C.G])
        else:
            if ip_data.get("ports"):
                info("Ports", ", ".join(str(p) for p in ip_data["ports"]), 6)
            if ip_data.get("cves"):
                warn(f"{len(ip_data['cves'])} CVEs — see Shodan module or Censys link", 6)

    certs = data.get("certificates", [])
    if certs:
        print(f"\n    {C.M}Certificates ({len(certs)}):{C.RS}")
        table_header(["COMMON NAME", "ISSUER", "NOT AFTER"], [36, 30, 12])
        for c in certs:
            issuer = c.get("issuer","")
            if "," in issuer:
                issuer = issuer.split(",")[0].replace("O=","").replace("CN=","")
            table_row([c.get("common_name","")[:34], issuer[:28], c.get("not_after","")],
                      [36, 30, 12], [C.CY, C.GR, C.W])


def render_wafw00f(data):
    section("WAF DETECTION (WAFW00F)", "🧱")
    if data.get("error"):
        fail(data["error"]); return
    source = data.get("source", "")
    info("Source", "wafw00f binary" if source == "wafw00f_binary" else "Python fingerprinter")
    if data.get("normal_status"):
        info("HTTP Status", data["normal_status"])
    if data.get("probe_status"):
        blocked = data.get("probe_blocked", False)
        probe_col = C.R if blocked else C.G
        print(f"    {C.Y}Probe Status        {C.RS}{probe_col}{data['probe_status']}"
              f"{'  ← BLOCKED' if blocked else '  ← passed through'}{C.RS}")

    if source == "wafw00f_binary":
        dimprint(data.get("raw", "")[:600], 4)

    detected = data.get("detected", [])
    if not detected:
        ok("No WAF detected — site may be unprotected or using unknown WAF")
        return

    waf_found = data.get("waf_found", False)
    if waf_found:
        ok(f"{len(detected)} WAF signature(s) matched")
    print()
    conf_color = {"high": C.R, "medium": C.Y, "low": C.GR}
    for d in detected:
        cc = conf_color.get(d.get("confidence", "low"), C.W)
        print(f"    {cc}[{d['confidence'].upper()}]{C.RS}  {C.W}{C.BD}{d['waf']}{C.RS}  "
              f"{C.GR}(score: {d['score']}){C.RS}")
        for ev in d.get("evidence", []):
            dimprint(f"  → {ev}", 8)


def render_breachintel(data):
    section("BREACH & CREDENTIAL INTELLIGENCE", "💀")
    if data.get("error"):
        fail(data["error"]); return

    keys = data.get("api_keys_used", {})
    info("HIBP Key",       "✓ active" if keys.get("hibp") else "not set (set HIBP_API_KEY for per-email lookups)")
    info("LeakCheck Key",  "✓ active" if keys.get("leakcheck") else "not set (set LEAKCHECK_API_KEY for more results)")
    info("Chiasmodon Key", "✓ active" if keys.get("chiasmodon") else "free tier (set CHIASMODON_API_KEY for more)")

    s = data.get("summary", {})
    print(f"\n    {C.M}Summary:{C.RS}")
    info("Infostealer Hits",    s.get("total_infostealer_hits", 0))
    info("Employees Leaked",    s.get("total_employees_leaked", 0))
    info("Clients Leaked",      s.get("total_clients_leaked", 0))
    info("Emails Found",        s.get("total_emails_found", 0))
    if s.get("breach_names"):
        info("Known Breaches",  ", ".join(s["breach_names"]))

    crits = s.get("critical_findings", [])
    if crits:
        print(f"\n    {C.R}{C.BD}⚠ Critical Findings:{C.RS}")
        for c in crits:
            src_col = {"hudsonrock": C.M, "chiasmodon": C.Y}.get(c.get("source",""), C.R)
            fail(f"[{c.get('source','?').upper()}] {c.get('type','')}", 4)
            dimprint(c.get("detail",""), 8)

    # ── Hudson Rock ──
    hr = data.get("sources", {}).get("hudsonrock", {})
    print(f"\n    {C.CY}{C.BD}Hudson Rock Cavalier (Infostealer DB):{C.RS}")
    info("Status",   hr.get("status", "?"))
    info("Employees Infected", hr.get("total_employees", 0))
    info("Clients Infected",   hr.get("total_clients", 0))

    if hr.get("employees"):
        print(f"\n    {C.M}Infected Employee Machines:{C.RS}")
        table_header(["USERNAME", "COMPUTER", "DATE", "OS", "CREDS"], [24, 20, 12, 16, 6])
        for e in hr["employees"]:
            table_row([
                (e.get("username") or "")[:22],
                (e.get("computer_name") or "")[:18],
                (e.get("date_compromised") or "")[:10],
                (e.get("operating_system") or "")[:14],
                str(e.get("credential_count", 0)),
            ], [24, 20, 12, 16, 6], [C.R, C.Y, C.GR, C.GR, C.R if e.get("credential_count",0)>3 else C.Y])
            for cred in (e.get("credentials") or []):
                url_c = cred.get("url", "") if isinstance(cred, dict) else str(cred)
                user_c = cred.get("username", "") if isinstance(cred, dict) else ""
                dimprint(f"    → {url_c[:60]}" + (f"  user:{user_c[:20]}" if user_c else ""), 8)

    if hr.get("clients"):
        print(f"\n    {C.M}Infected Client Machines:{C.RS}")
        for c in hr["clients"]:
            warn(f"{c.get('username','?')}  [{c.get('date_compromised','?')}]  {c.get('credential_count',0)} creds", 6)

    if hr.get("urls"):
        print(f"\n    {C.M}Stolen URLs ({len(hr['urls'])}):{C.RS}")
        for u in hr["urls"]:
            dimprint(str(u)[:80], 6)

    # ── Chiasmodon ──
    chia = data.get("sources", {}).get("chiasmodon", {})
    print(f"\n    {C.CY}{C.BD}Chiasmodon (Credential DB):{C.RS}")

    emp_logins = chia.get("employee_logins", [])
    if emp_logins:
        ok(f"{len(emp_logins)} employee credential entries", 4)
        print()
        table_header(["URL/HOST", "USER/EMAIL", "PASSWORD"], [32, 28, 18])
        for login in emp_logins:
            url_v  = str(login.get("url") or login.get("host") or "")[:30]
            user_v = str(login.get("user") or login.get("username") or login.get("email") or "")[:26]
            pw_v   = str(login.get("password") or "")
            pw_display = pw_v[:3] + "*" * max(0, len(pw_v) - 3) if pw_v else ""
            table_row([url_v, user_v, pw_display], [32, 28, 18], [C.GR, C.CY, C.R if pw_v else C.GR])
    else:
        warn(f"Employee logins: {chia.get('employee_status', 'no results')}", 4)

    cli_logins = chia.get("client_logins", [])
    if cli_logins:
        ok(f"{len(cli_logins)} client credential entries", 4)
        for login in cli_logins:
            url_v  = str(login.get("url") or login.get("host") or "")[:40]
            user_v = str(login.get("user") or login.get("username") or login.get("email") or "")[:30]
            pw_v   = str(login.get("password") or "")
            pw_display = pw_v[:2] + "*"*max(0, len(pw_v)-2) if pw_v else ""
            dimprint(f"{url_v}  {user_v}  {pw_display}", 6)

    emails = chia.get("emails", [])
    if emails:
        print(f"\n    {C.M}Company Emails ({len(emails)}):{C.RS}")
        for e_item in emails:
            em = e_item if isinstance(e_item, str) else e_item.get("email", str(e_item))
            dimprint(em, 6)

    related = chia.get("related", [])
    if related:
        print(f"\n    {C.M}Related Domains:{C.RS}")
        for r_item in related:
            rel = r_item if isinstance(r_item, str) else r_item.get("domain", str(r_item))
            dimprint(rel, 6)

    # ── ProxyNova COMB ──
    pn = data.get("sources", {}).get("proxynova_comb", {})
    print(f"\n    {C.CY}{C.BD}ProxyNova COMB (3.2 Billion Credentials):{C.RS}")
    info("Status",         pn.get("status", "ok"))
    info("Total Records",  f"{pn.get('total_count', 0):,}")
    info("Unique Emails",  pn.get("unique_count", 0))
    info("Weak Passwords", pn.get("weak_password_count", 0))

    parsed = pn.get("parsed", [])
    if parsed:
        print()
        table_header(["EMAIL", "PASSWORD (PARTIAL)", "LEN"], [40, 22, 5])
        for entry in parsed:
            pw_col = C.R if entry.get("has_password") else C.GR
            table_row(
                [entry.get("email",""), entry.get("password",""), str(entry.get("pw_len",""))],
                [40, 22, 5],
                [C.CY, pw_col, C.GR]
            )

    else:
        warn("No COMB entries found for this domain", 4)

    if pn.get("sample_passwords"):
        print(f"\n    {C.M}Sample Password Patterns:{C.RS}")
        for pw in pn["sample_passwords"]:
            dimprint(f"  {pw}", 6)

    # ── HIBP ──
    hibp = data.get("sources", {}).get("hibp", {})
    print(f"\n    {C.CY}{C.BD}HaveIBeenPwned:{C.RS}")
    domain_breaches = hibp.get("domain_breaches", [])
    if domain_breaches:
        ok(f"{len(domain_breaches)} breach(es) matching this domain", 4)
        for b in domain_breaches:
            print(f"    {C.R}[BREACH]{C.RS} {C.W}{b['title'] or b['name']}{C.RS}  "
                  f"{C.GR}{b['breach_date']}{C.RS}  {C.Y}{b['pwn_count']:,} accounts{C.RS}")
            if b.get("data_classes"):
                dimprint("Data: " + ", ".join(b["data_classes"][:6]), 8)
    else:
        ok(f"No direct domain breaches in HIBP ({hibp.get('total_known_breaches',0)} total breaches indexed)", 4)
    if hibp.get("per_email_breaches"):
        print(f"\n    {C.M}Per-Email Breach Results:{C.RS}")
        for email, breaches in hibp["per_email_breaches"].items():
            warn(f"{email}: {', '.join(breaches)}", 6)

    # ── LeakCheck ──
    lc = data.get("sources", {}).get("leakcheck", {})
    print(f"\n    {C.CY}{C.BD}LeakCheck:{C.RS}")
    lc_results = lc.get("results", [])
    if lc_results:
        ok(f"{lc.get('found_count', len(lc_results))} entries found", 4)
        for item in lc_results:
            sources = ", ".join(item.get("sources", []))
            has_pw  = "  [HAS PASSWORD]" if item.get("has_password") else ""
            print(f"      {C.CY}{item.get('email','')}{C.RS}  {C.GR}{sources}{C.RS}{C.R}{has_pw}{C.RS}")
    else:
        warn(f"LeakCheck: {lc.get('status', 'no results')}", 4)

    # ── OSINT Links ──
    links = data.get("osint_links", {})
    if links:
        print(f"\n    {C.M}Useful Breach Investigation Links:{C.RS}")
        for label, url in links.items():
            print(f"    {C.GR}  {label:<24}{C.RS}{C.UL}{C.CY}{url}{C.RS}")


def render_dorks(data):
    section("GOOGLE DORK QUERIES", "🔍")
    dimprint("Ready to paste into Google.", 4)
    total = 0
    for cat, items in data.items():
        print(f"\n    {C.M}{C.BD}{cat}:{C.RS}")
        for label, dork in items:
            total += 1
            print(f"    {C.GR}[{total:02d}]{C.RS} {C.Y}{label:<28}{C.RS}{C.W}{dork}{C.RS}")
    print(f"\n    {C.G}{C.BD}Total: {total} dorks{C.RS}")


def render_osint(data):
    section("OSINT PLATFORM URLS", "🔗")
    total = 0
    for cat, items in data.items():
        print(f"\n    {C.M}{C.BD}{cat}:{C.RS}")
        for label, url in items:
            total += 1
            print(f"    {C.GR}[{total:02d}]{C.RS} {C.Y}{label:<22}{C.RS}{C.UL}{C.CY}{url}{C.RS}")
    print(f"\n    {C.G}{C.BD}Total: {total} URLs{C.RS}")


def _human_bytes(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    if n < 1024:
        return f"{int(n)} B"
    if n < 1048576:
        return f"{n/1024:.1f} KB"
    return f"{n/1048576:.2f} MB"


def render_endpoints(data):
    section("SENSITIVE ENDPOINTS", "📂")
    if data.get("error"):
        fail(data["error"]); return
    counts = data.get("severity_counts", {})
    if counts:
        parts = []
        for sev, color in [("critical", C.R), ("high", C.Y), ("medium", C.Y), ("low", C.GR), ("info", C.B)]:
            if counts.get(sev):
                parts.append(f"{color}{sev.upper()}: {counts[sev]}{C.RS}")
        print(f"\n    {' | '.join(parts)}")
    dimprint(f"{data.get('total_found', 0)} found / {data.get('total_probed', 0)} probed", 4)
    findings = data.get("findings", [])
    if not findings:
        ok("No sensitive endpoints found"); return
    print()
    sev_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.GR, "info": C.B}
    for f in findings:
        sc = sev_color.get(f.get("severity", ""), C.W)
        print(f"    {sc}[{f.get('severity','').upper()}]{C.RS} {C.W}{f.get('name','')}{C.RS}  "
              f"{C.GR}[{f.get('status','')}]  {_human_bytes(f.get('size',''))}{C.RS}")
        url = f.get("url", "")
        if url:
            dimprint(f"  → {url}", 6)


def render_content_intel(data):
    section("CONTENT INTELLIGENCE (JS/HTML EXTRACTION)", "🧠")
    if data.get("error"):
        fail(data["error"]); return
    ss = data.get("sources_scanned", {})
    dimprint(f"Scanned: 1 HTML · {ss.get('inline_scripts',0)} inline · {ss.get('js_files',0)} JS files", 4)
    total = data.get("total", 0)
    if not total:
        ok("Nothing interesting extracted"); return
    print(f"    {C.CY}{C.BD}{total} items extracted{C.RS}")

    cats = data.get("categories", {})
    counts = data.get("counts", {})
    # (key, label, color, is_kinded)
    groups = [
        ("databases",      "Database URIs",      C.R,  True),
        ("cloud_storage",  "Cloud Storage",      C.Y,  True),
        ("api_endpoints",  "API Endpoints",      C.M,  False),
        ("sensitive",      "Sensitive Info",     C.R,  True),
        ("urls_external",  "External Sources",   C.Y,  False),
        ("urls_internal",  "Internal URLs",      C.CY, False),
        ("endpoints",      "Endpoints / Paths",  C.CY, False),
        ("internal_hosts", "Internal Hosts",     C.Y,  False),
        ("ip_addresses",   "IP Addresses",       C.W,  False),
        ("emails",         "Emails",             C.W,  False),
    ]
    sev_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.GR}
    for key, label, color, kinded in groups:
        items = cats.get(key, [])
        if not items:
            continue
        extra = "+" if counts.get(key, 0) >= 200 else ""
        print(f"\n    {color}{C.BD}{label}{C.RS} {C.GR}({len(items)}{extra}){C.RS}")
        for it in items[:15]:
            if kinded and it.get("kind"):
                kc = sev_color.get(it.get("severity", ""), C.GR)
                print(f"      {kc}[{it['kind']}]{C.RS} {C.W}{it['value']}{C.RS}")
            else:
                print(f"      {C.GR}•{C.RS} {C.W}{it['value']}{C.RS}")
        if len(items) > 15:
            dimprint(f"  + {len(items)-15} more…", 6)


def render_http_inspect(data):
    section("HTTP INSPECTOR (REQUEST / RESPONSE)", "🔎")
    if data.get("error"):
        fail(data["error"]); return
    req = data.get("request", {}) or {}
    res = data.get("response", {}) or {}

    info("Final URL", res.get("final_url", ""))
    info("Status", f"{res.get('status','')} {res.get('reason','')}")
    info("Size / Time", f"{_human_bytes(res.get('size',0))} · {res.get('elapsed_ms',0)} ms")
    if res.get("server"):
        info("Server", res["server"])

    chain = data.get("redirect_chain", [])
    if len(chain) > 1:
        print(f"\n    {C.Y}{C.BD}Redirect chain ({len(chain)-1} hop(s)):{C.RS}")
        for i, hop in enumerate(chain, 1):
            col = C.Y if 300 <= hop.get("status", 0) < 400 else C.G
            print(f"      {C.GR}{i}.{C.RS} {col}[{hop.get('status')}]{C.RS} {C.W}{hop.get('url','')[:70]}{C.RS}")
            if hop.get("location"):
                dimprint(f"→ {hop['location'][:70]}", 9)

    hdrs_out = req.get("headers", [])
    if hdrs_out:
        print(f"\n    {C.M}{C.BD}▶ Request headers sent ({len(hdrs_out)}):{C.RS}")
        if req.get("http_line"):
            print(f"      {C.G}{req['http_line']}{C.RS}")
        for x in hdrs_out:
            print(f"      {C.M}▶{C.RS} {C.Y}{x['name']}:{C.RS} {C.W}{str(x['value'])[:70]}{C.RS}")

    hdrs_in = res.get("headers", [])
    if hdrs_in:
        print(f"\n    {C.CY}{C.BD}◀ Response headers received ({len(hdrs_in)}):{C.RS}")
        for x in hdrs_in:
            print(f"      {C.CY}◀{C.RS} {C.Y}{x['name']}:{C.RS} {C.W}{str(x['value'])[:70]}{C.RS}")

    nh = data.get("notable_headers", [])
    if nh:
        sev_col = {"high": C.R, "medium": C.Y, "low": C.Y, "info": C.GR}
        print(f"\n    {C.Y}{C.BD}⚠ Notable headers ({len(nh)}):{C.RS}")
        for n in nh:
            col = sev_col.get(n.get("severity", "info"), C.GR)
            print(f"      {col}[{n.get('note','')}]{C.RS} {C.Y}{n['name']}:{C.RS} {C.W}{str(n['value'])[:60]}{C.RS}")

    ck = data.get("cookies", [])
    if ck:
        print(f"\n    {C.M}{C.BD}🍪 Cookies ({len(ck)}):{C.RS}")
        table_header(["NAME", "SECURE", "HTTPONLY", "SAMESITE", "ISSUES"], [22, 9, 10, 12, 30])
        for c in ck:
            table_row([c["name"][:20],
                       "yes" if c["secure"] else "NO",
                       "yes" if c["httponly"] else "NO",
                       c.get("samesite") or "-",
                       ", ".join(c.get("issues", []))[:28]],
                      [22, 9, 10, 12, 30],
                      [C.CY, C.G if c["secure"] else C.R,
                       C.G if c["httponly"] else C.R, C.GR, C.Y])

    m = data.get("methods", {}) or {}
    if m.get("allowed"):
        risky = set(m.get("risky", []))
        rendered = " ".join((C.R + x + C.RS) if x in risky else (C.GR + x + C.RS) for x in m["allowed"])
        print(f"\n    {C.Y}Allowed methods:{C.RS} {rendered}")
        if risky:
            warn(f"Risky methods enabled: {', '.join(sorted(risky))}", 6)

    cors = data.get("cors", {}) or {}
    if cors.get("allow_origin"):
        print(f"    {C.Y}CORS Allow-Origin:{C.RS} {C.CY}{cors['allow_origin']}{C.RS}"
              + (f" {C.R}← {cors['note']}{C.RS}" if cors.get("note") else ""))


def render_js_secrets(data):
    section("JS SECRET SCANNER", "🔑")
    if data.get("error") and not data.get("secrets"):
        fail(data["error"]); return
    src = data.get("sources", {}) or {}
    dimprint(f"Scanned: {src.get('html',0)} HTML · {src.get('inline_scripts',0)} inline · "
             f"{src.get('js_files',0)} JS files ({src.get('chunks',0)} chunks)", 4)
    secrets = data.get("secrets", [])
    if not secrets:
        ok("No hardcoded secrets found"); return
    print(f"    {C.R}{C.BD}⚠ {len(secrets)} secret(s) detected — shown in clear text{C.RS}\n")
    sev_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.GR}
    for s in secrets:
        sc = sev_color.get(s.get("severity", ""), C.W)
        print(f"    {sc}[{s.get('severity','').upper():<8}]{C.RS} {C.W}{C.BD}{s.get('type','')}{C.RS}")
        print(f"       {C.CY}{s.get('value','')[:100]}{C.RS}")
        dimprint(f"in {s.get('file','')}", 7)


def render_api_fuzzer(data):
    section("API ENDPOINT FUZZER", "🔌")
    if data.get("error") and not data.get("total"):
        warn(data["error"]); return
    bases = data.get("bases_found", [])
    if bases:
        info("API bases", ", ".join(b["path"] for b in bases))
    sev_color = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.GR, "info": C.B}

    gql = data.get("graphql")
    if gql:
        col = C.Y if gql.get("severity") == "high" else C.GR
        print(f"\n    {col}{C.BD}⚡ GraphQL{C.RS} {C.W}{gql.get('path','')}{C.RS} "
              f"{C.GR}[{gql.get('status','')}] {_human_bytes(gql.get('size',''))}{C.RS}")
        dimprint(gql.get("detail", ""), 6)

    specs = data.get("specs", [])
    if specs:
        print(f"\n    {C.M}{C.BD}📘 API specs & docs ({len(specs)}):{C.RS}")
        for s in specs:
            sc = sev_color.get(s.get("severity", ""), C.W)
            print(f"      {sc}[{s.get('severity','').upper():<8}]{C.RS} {C.CY}{s.get('path',''):<34}{C.RS}"
                  f"{C.W}{s.get('name','')}{C.RS} {C.GR}[{s.get('status','')}] "
                  f"{_human_bytes(s.get('size',''))}{C.RS}")

    disc = data.get("discovered", [])
    if disc:
        print(f"\n    {C.G}{C.BD}🔗 Routes discovered in JavaScript ({len(disc)}):{C.RS}")
        for d in disc:
            sc = sev_color.get(d.get("severity", ""), C.W)
            print(f"      {sc}[{d.get('severity','').upper():<8}]{C.RS} {C.CY}{d.get('path','')[:52]}{C.RS} "
                  f"{C.GR}[{d.get('status','')}] {_human_bytes(d.get('size',''))}{C.RS}")

    eps = data.get("endpoints", [])
    if eps:
        print(f"\n    {C.CY}{C.BD}API endpoints ({len(eps)}):{C.RS}")
        for e in eps:
            sc = sev_color.get(e.get("severity", ""), C.W)
            print(f"      {sc}[{e.get('severity','').upper():<8}]{C.RS} {C.CY}{e.get('path',''):<26}{C.RS}"
                  f"{C.W}{e.get('name','')}{C.RS} {C.GR}[{e.get('status','')}] "
                  f"{_human_bytes(e.get('size',''))}{C.RS}")

    if not (gql or specs or disc or eps):
        ok("No API surface detected")



def _hsz(n):
    """Response size, short. '—' when the module did not record one."""
    if n is None or n == "":
        return "\u2014"
    try:
        n = int(n)
    except Exception:
        return "\u2014"
    if n < 1024:
        return f"{n} B"
    if n < 1048576:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1048576:.2f} MB"


def _hstatus(code):
    """[401] etc. '—' when the module did not record one."""
    return f"[{code}]" if code not in (None, "") else "\u2014"


def render_cms(data):
    section("CMS DEEP SCAN", "🧱")
    if data.get("error"):
        fail(data["error"]); return
    if not data.get("cms"):
        nd = data.get("not_deep_scanned") or []
        if nd:
            # a platform was identified; "no CMS" would be the wrong summary
            info("Platform", ", ".join(nd))
            warn(f"No deep checks for {'these platforms' if len(nd) > 1 else 'this platform'} yet")
            dimprint("deep checks cover WordPress, Joomla, Drupal, PrestaShop and Magento", 6)
        else:
            warn(data.get("note") or "No CMS identified")
        return
    info("CMS", f"{data.get('cms_name') or data['cms']}  ({data.get('confidence')} confidence)")
    if data.get("version"):
        info("Version", f"{data['version']}  (from {data.get('version_source')})")
    if data.get("signals"):
        dimprint("detected by: " + ", ".join(data["signals"]), 6)
    if data.get("addons"):
        info("Also running", ", ".join(data["addons"]))
    if data.get("platform_conflict"):
        warn(data["platform_conflict"])

    findings = data.get("findings") or []
    if findings:
        print(f"\n    {C.M}Findings:{C.RS}")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(findings, key=lambda x: order.get(x.get("severity"), 9)):
            sev = (f.get("severity") or "").upper()
            col = {"CRITICAL": C.R, "HIGH": C.Y, "MEDIUM": C.Y,
                   "LOW": C.G}.get(sev, C.W)
            tag = " [inferred]" if f.get("confidence") == "version-inference" else ""
            print(f"      {col}{sev:<9}{C.RS} {f.get('name','')}{C.DM}{tag}{C.RS}")
            if f.get("path"):
                # what the path answered, so the finding can be judged: a 401
                # is the thing being there and asking for credentials, which
                # is also why its severity was reduced
                meta = f"  {_hstatus(f.get('status'))} {_hsz(f.get('size'))}" \
                    if (f.get("status") is not None or f.get("size") is not None) else ""
                dimprint(str(f["path"])[:62] + meta, 8)

    if data.get("users"):
        print(f"\n    {C.M}Users exposed:{C.RS}")
        dimprint(", ".join(u.get("slug", "") for u in data["users"]), 6)
    for key, label in (("plugins", "Plugins"), ("themes", "Themes")):
        items = data.get(key) or []
        if items:
            print(f"\n    {C.M}{label} ({len(items)}):{C.RS}")
            dimprint(", ".join(
                i["name"] + (f"=={i['version']}" if i.get("version") else "")
                for i in items), 6)
    print()
    dimprint(f"{data.get('paths_probed', 0)} {data['cms']} path(s) probed", 4)



def render_panels(data):
    section("HOSTING CONTROL PANELS", "🎛️")
    if data.get("error"):
        fail(data["error"]); return
    if data.get("cdn_note"):
        warn(data["cdn_note"], 4)
    panels = data.get("panels") or []
    if not panels:
        ok("No control panel identified")
        if data.get("unexplained_ports"):
            dimprint("open on panel ports with nothing identifying them: "
                     + ", ".join(str(p) for p in data["unexplained_ports"]), 6)
        return
    for p in panels:
        where = f"port {p['port']}" if p.get("port") else f"path {p.get('path')}"
        sev = (p.get("severity") or "").upper()
        col = {"CRITICAL": C.R, "HIGH": C.Y, "MEDIUM": C.Y}.get(sev, C.W)
        name = p["panel"] + (f" {p['version']}" if p.get("version") else "")
        meta = (f" {_hstatus(p.get('status'))} {_hsz(p.get('size'))}"
                if (p.get("status") is not None or p.get("size") is not None) else "")
        print(f"      {col}{sev:<9}{C.RS} {name}  {C.DM}({where}){meta}{C.RS}")
        if p.get("signals"):
            dimprint("matched: " + ", ".join(p["signals"]), 8)
    print()
    for f in data.get("findings", []):
        dimprint(f["detail"], 6)
    if data.get("unexplained_ports"):
        dimprint("also open, unidentified: "
                 + ", ".join(str(p) for p in data["unexplained_ports"]), 6)


def _render_findings(findings, limit=30):
    sevc = {"critical": C.R, "high": C.Y, "medium": C.Y, "low": C.G, "info": C.DM}
    for f in (findings or [])[:limit]:
        s = (f.get("severity") or "info").lower()
        tag = f" {C.R}KEV{C.RS}" if f.get("kev") else ""
        print(f"    {sevc.get(s, C.W)}{s.upper():<8}{C.RS} {C.W}{f.get('name', '')}{C.RS}{tag}")
        if f.get("detail"):
            dimprint(str(f["detail"])[:150], 13)
    if len(findings or []) > limit:
        dimprint(f"+{len(findings) - limit} more", 13)


def _extra_subdomains(data):
    zones = data.get("deep_zones") or []
    if zones:
        print(f"\n    {C.W}Zones opened{C.RS} {C.DM}(subdomains of subdomains, +{data.get('deep_new', 0)} new){C.RS}")
        for z in zones:
            tag = f" level {z['level']}" if z.get("level", 1) > 1 else ""
            wc = " wildcard" if z.get("wildcard") else ""
            info(z["zone"], f"{z['found']} found, {z['new']} new  ({', '.join(z.get('reasons', []))}{tag}{wc})", 6)


def _extra_wayback(data):
    if data.get("category_counts"):
        print(f"\n    {C.W}By risk:{C.RS}")
        for k, v in data["category_counts"].items():
            info(k, v, 6)
    if data.get("findings"):
        print()
        _render_findings(data["findings"])


def _extra_ssl(data):
    p = data.get("protocols") or {}
    if p:
        print(f"\n    {C.W}Protocols offered one by one:{C.RS}")
        for ver, st in p.items():
            col = C.R if st == "accepted" and ver in ("TLSv1", "TLSv1.1") else (C.G if st == "accepted" else C.DM)
            print(f"      {col}{st:<9}{C.RS} {ver}")


def _extra_dns(data):
    spf = (data.get("email_security") or {}).get("spf") or {}
    if spf.get("lookups") is not None:
        info("SPF lookups", f"{spf['lookups']} / 10", 4)
    if data.get("dnssec"):
        info("DNSSEC", data["dnssec"].get("state"), 4)
    if data.get("findings"):
        print()
        _render_findings(data["findings"])


def _extra_js(data):
    for m in data.get("source_maps") or []:
        info("source map", f"{m['url'][-60:]} ({m['files']} files{', source included' if m.get('has_source') else ''})", 4)
    for fb in data.get("firebase") or []:
        col = C.R if fb["state"] == "open" else C.GR
        print(f"    {col}Firebase {fb['state']}{C.RS} {C.W}{fb['host']}{C.RS}")
    if data.get("note"):
        dimprint(data["note"], 4)


def _extra_cms(data):
    if data.get("latest_version"):
        info("Latest release", data["latest_version"], 4)


def _with(fn, extra):
    def run(data):
        fn(data)
        if isinstance(data, dict) and not data.get("error"):
            extra(data)
    return run


def render_takeover(data):
    section("SUBDOMAIN TAKEOVER", "🏴")
    if data.get("error"):
        fail(data["error"]); return
    info("Checked", f"{data.get('checked', 0)} names against {data.get('fingerprints', 0)} service fingerprints")
    if not data.get("findings"):
        ok("No dangling CNAMEs or unclaimed services found"); return
    _render_findings(data["findings"])


def render_surface(data):
    section("LIVE SUBDOMAIN SWEEP", "🕸")
    if data.get("error"):
        fail(data["error"]); return
    dimprint(data.get("note", ""), 4)
    for h in data.get("hosts", []):
        ht = h.get("http") or {}
        print(f"    {C.CY}{h['host']}{C.RS} {C.DM}{ht.get('status', '')} {str(ht.get('title', ''))[:50]}{C.RS}"
              + (f" {C.M}{h['cms']}{C.RS}" if h.get("cms") else ""))
    if data.get("findings"):
        print()
        _render_findings(data["findings"])


def render_origin(data):
    section("ORIGIN IP FINDER", "🎯")
    if data.get("error"):
        fail(data["error"]); return
    if data.get("note"):
        dimprint(data["note"], 4); return
    info("Behind", data.get("cdn"))
    info("Candidates", len(data.get("candidates", [])))
    for c in data.get("candidates", [])[:15]:
        col = {"confirmed": C.R, "likely": C.Y, "edge": C.DM}.get(c["verdict"], C.GR)
        print(f"    {col}{c['verdict']:<10}{C.RS} {C.W}{c['ip']:<16}{C.RS} {C.DM}{', '.join(c['sources'][:2])}{C.RS}")
    if data.get("findings"):
        print()
        _render_findings(data["findings"])


_2S_STATUS = {
    "vulnerable": ("VULN", "R"), "verify": ("VERIFY", "Y"), "not_vulnerable": ("OK", "G"),
    "not_detected": ("--", "DM"), "not_remote": ("LOCAL", "DM"),
}


def render_2shell(data):
    section("2SHELL FAMILY (2025-2026)", "🐚")
    if data.get("error"):
        fail(data["error"]); return
    if data.get("stack"):
        info("Stack seen", ", ".join(data["stack"]))
    dimprint(data.get("note", ""), 4)
    print()
    rank = {"vulnerable": 0, "verify": 1, "not_vulnerable": 2, "not_detected": 3, "not_remote": 4}
    for c in sorted(data.get("coverage", []), key=lambda c: rank.get(c["status"], 5)):
        label, col = _2S_STATUS.get(c["status"], (c["status"], "W"))
        col = getattr(C, col, C.W)
        kev = f" {C.R}KEV{C.RS}" if c.get("kev") else ""
        print(f"    {col}{label:<7}{C.RS} {C.W}{c['name']:<24}{C.RS} {C.DM}{c['product'][:34]:<34}{C.RS}{kev}")
        if c["status"] in ("vulnerable", "verify") and c.get("detail"):
            dimprint(str(c["detail"])[:110], 12)
    if data.get("findings"):
        print()
        _render_findings(data["findings"])


RENDERERS = {
    "dns": _with(render_dns, _extra_dns), "whois": render_whois, "ssl": _with(render_ssl, _extra_ssl),
    "crtsh": render_crtsh, "headers": render_headers, "ports": render_ports,
    "tech": render_tech, "geo": render_geo, "robots": render_robots,
    "wayback": _with(render_wayback, _extra_wayback), "brute": render_brute, "dorks": render_dorks,
    "osint": render_osint,
    "subdomains": _with(render_subdomains, _extra_subdomains),
    "whatweb": render_whatweb,
    "nuclei": render_nuclei,
    "endpoints": render_endpoints,
    "content_intel": render_content_intel,
    "http_inspect": render_http_inspect,
    "js_secrets": _with(render_js_secrets, _extra_js),
    "api_fuzzer": render_api_fuzzer,
    "cms": _with(render_cms, _extra_cms),
    "panels": render_panels,
    "takeover": render_takeover,
    "surface": render_surface,
    "origin": render_origin,
    "2shell": render_2shell,
    "shodan": render_shodan,
    "censys": render_censys,
    "wafw00f": render_wafw00f,
    "breachintel": render_breachintel,
}


# ═══════════════════════════════════════════════════════════════
# SUMMARY DASHBOARD
# ═══════════════════════════════════════════════════════════════

def print_summary(results, domain, elapsed, to_run):
    R = results or {}

    # ── aggregate severities across all finding-bearing modules ──
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    def add_sev(items, key="severity"):
        for it in (items or []):
            s = (it.get(key) or "").lower()
            if s in sev:
                sev[s] += 1
    add_sev((R.get("nuclei") or {}).get("findings"))
    add_sev((R.get("endpoints") or {}).get("findings"))
    add_sev((R.get("api_fuzzer") or {}).get("endpoints"))
    add_sev((R.get("content_intel") or {}).get("categories", {}).get("sensitive"))
    add_sev((R.get("js_secrets") or {}).get("secrets"))
    for _k in ("cms", "panels", "takeover", "surface", "origin", "2shell", "wayback", "dns", "cloud_buckets"):
        add_sev((R.get(_k) or {}).get("findings") or (R.get(_k) or {}).get("exposed"))

    total_findings = sum(sev.values())

    print(f"\n  {C.CY}{C.BD}{'═' * 60}{C.RS}")
    print(f"  {C.G}{C.BD}  ✓  SCAN COMPLETE{C.RS}   {C.GR}{domain}{C.RS}")
    print(f"  {C.CY}{C.BD}{'═' * 60}{C.RS}\n")

    # ── module roadmap (numbered, with status bars — HeroMap style) ──
    print(f"  {C.W}{C.BD}Module roadmap{C.RS}")
    ok_count = 0
    for i, k in enumerate(to_run, 1):
        res = R.get(k, {})
        err = isinstance(res, dict) and res.get("error")
        name = ALL_MODULES.get(k, (k,))[0]
        name = name if len(name) <= 28 else name[:27] + "…"
        if err:
            timed = "timed out" in str(err).lower() or "timeout" in str(err).lower()
            col = C.Y if timed else C.R
            icon = "⏱" if timed else "✗"
            label = "timeout" if timed else "no data"
            bar = _bar(100, 10, col)
        else:
            ok_count += 1
            col, icon, label, bar = C.G, "✓", "done", _bar(100, 10, C.G)
        print(f"    {C.GR}[{i:>2}]{C.RS} {C.W}{name:<28}{C.RS} {bar} {col}{icon}{C.RS} {C.GR}{label}{C.RS}")
    overall = (ok_count / len(to_run) * 100) if to_run else 0
    print(f"\n    {C.CY}{C.BD}Overall{C.RS}  {_bar(overall, 24, C.CY)} {C.W}{overall:.0f}%{C.RS} "
          f"{C.GR}({ok_count}/{len(to_run)} ok){C.RS}\n")

    # ── severity bar ──
    sev_colors = {"critical": C.R, "high": C.M, "medium": C.Y, "low": C.GR}
    sev_icons  = {"critical": "☠", "high": "▲", "medium": "◆", "low": "•"}
    if total_findings:
        print(f"  {C.W}{C.BD}Findings by severity{C.RS}")
        maxv = max(sev.values()) or 1
        for s in ("critical", "high", "medium", "low"):
            n = sev[s]
            bar = "█" * int((n / maxv) * 28) if n else ""
            print(f"    {sev_colors[s]}{sev_icons[s]} {s.upper():<9}{C.RS} "
                  f"{sev_colors[s]}{bar}{C.RS} {C.W}{n}{C.RS}")
        print()

    # ── key recon stats ──
    def g(*path, default=0):
        cur = R
        for p in path:
            if isinstance(cur, dict):
                cur = cur.get(p)
            else:
                return default
        return cur if cur is not None else default

    stats = []
    ports = g("ports", "open", default=[])
    if ports: stats.append(("Open ports", len(ports)))
    subs = g("subdomains", "total", default=0) or len(g("subdomains", "subdomains", default=[]) or [])
    if subs: stats.append(("Subdomains", subs))
    cves = g("shodan", "summary", "total_cves", default=0)
    if cves: stats.append(("CVEs (Shodan)", cves))
    bs = g("breachintel", "summary", default={}) or {}
    leaks = (bs.get("total_infostealer_hits", 0) or 0) + (bs.get("total_employees_leaked", 0) or 0)
    if leaks: stats.append(("Leaked creds", leaks))
    secrets = g("js_secrets", "total", default=0)
    if secrets: stats.append(("JS secrets", secrets))
    ci = g("content_intel", "total", default=0)
    if ci: stats.append(("Intel items", ci))
    emails = len(g("email_harvest", "emails", default=[]) or [])
    if emails: stats.append(("Emails", emails))
    grade = g("headers", "grade", default=None)
    if grade: stats.append(("Header grade", grade))

    if stats:
        print(f"  {C.W}{C.BD}Recon highlights{C.RS}")
        for i in range(0, len(stats), 2):
            left = stats[i]
            cell_l = f"{C.Y}{left[0]:<16}{C.RS}{C.CY}{C.BD}{left[1]}{C.RS}"
            if i + 1 < len(stats):
                right = stats[i + 1]
                cell_r = f"{C.Y}{right[0]:<16}{C.RS}{C.CY}{C.BD}{right[1]}{C.RS}"
                print(f"    {cell_l:<44}   {cell_r}")
            else:
                print(f"    {cell_l}")
        print()

    # ── top critical/high findings ──
    top = []
    for f in (R.get("nuclei") or {}).get("findings", []):
        if (f.get("severity") or "").lower() in ("critical", "high"):
            top.append((f.get("severity"), f.get("name") or f.get("path", ""), "vuln"))
    for f in (R.get("endpoints") or {}).get("findings", []):
        if (f.get("severity") or "").lower() in ("critical", "high"):
            top.append((f.get("severity"), f.get("name") or f.get("path", ""), "endpoint"))
    if top:
        print(f"  {C.W}{C.BD}Top findings{C.RS}")
        for s, name, kind in top[:8]:
            sc = sev_colors.get((s or "").lower(), C.W)
            print(f"    {sc}[{(s or '').upper():<8}]{C.RS} {C.W}{name[:48]}{C.RS} {C.GR}({kind}){C.RS}")
        if len(top) > 8:
            dimprint(f"  + {len(top)-8} more", 4)
        print()

    # ── quick commands (HeroMap-style bracketed menu) ──
    print(f"  {C.W}{C.BD}Commands{C.RS}")
    for key, label, cmd in [
        ("o", "Save JSON report", f"kumo.py {domain} -o report.json"),
        ("f", "Fast scan",        f"kumo.py {domain} --fast"),
        ("w", "Launch web UI",    "kumo.py --web"),
        ("m", "List all modules", "kumo.py --list-modules"),
    ]:
        print(f"    {C.M}[{key}]{C.RS} {C.W}{label:<18}{C.RS}{C.GR}{cmd}{C.RS}")
    print()

    _box("SCAN SUMMARY", [
        ("Target", domain),
        ("Modules", f"{len(to_run)} executed"),
        ("Findings", f"{total_findings} ({sev['critical']}C / {sev['high']}H / {sev['medium']}M / {sev['low']}L)"),
        ("Duration", f"{elapsed:.1f}s"),
    ], color=C.G)
    print()


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    mod_list = "\n".join(f"  {k:<14} {desc}" for k, (desc, _) in ALL_MODULES.items())

    parser = argparse.ArgumentParser(
        description="Kumo v3.0 — Domain OSINT & Reconnaissance Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
Examples:
  %(prog)s example.com                       CLI full scan
  %(prog)s example.com --fast                CLI fast scan
  %(prog)s example.com -m dns ssl ports      Specific modules
  %(prog)s example.com -m dorks osint        Dork + OSINT generator
  %(prog)s --web                             Launch web UI on :8888
  %(prog)s --web -p 9000                     Web UI on custom port
  %(prog)s example.com -o report.json        Save JSON report
  %(prog)s example.com --no-color            Pipe-friendly
  %(prog)s example.com -A firefox            Use a preset browser User-Agent
  %(prog)s example.com -A "MyAgent/1.0"      Use a custom User-Agent
  %(prog)s example.com -H "Cookie: sid=abc" -H "X-Bug-Bounty: me"
  %(prog)s -l scope.txt --exclude out-of-scope.txt -o findings.csv
  %(prog)s example.com --diff                Show what changed since the last scan
  %(prog)s example.com --proxy http://127.0.0.1:8080 --rate 10
  %(prog)s example.com -o report.md          Markdown report (.json .jsonl .csv .md)

Modules ({len(ALL_MODULES)}):
{mod_list}""")
    )

    parser.add_argument("domain", nargs="?", help="Target domain (e.g. example.com)")
    parser.add_argument("-m", "--modules", nargs="+", choices=list(ALL_MODULES.keys()),
                        help="Modules to run (default: all)")
    parser.add_argument("-o", "--output",
                        help="Save the report; format from the extension: .json .jsonl .csv .md")
    parser.add_argument("-l", "--list", metavar="FILE",
                        help="File with one target domain per line (# comments allowed)")
    parser.add_argument("--exclude", metavar="FILE_OR_HOSTS",
                        help="Out-of-scope hosts: a file, or a comma list. Their subdomains are skipped too")
    parser.add_argument("--diff", nargs="?", const="last", metavar="REPORT",
                        help="Compare with the last saved scan of the target (or a report file)")
    parser.add_argument("--no-history", action="store_true",
                        help="Do not save this scan under ~/.kumo/scans")
    parser.add_argument("--proxy", metavar="URL",
                        help="Send traffic to the target through this proxy (e.g. Burp)")
    def _pos_float(v):
        try:
            f = float(v)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not a number: {v}")
        if not (f == f and f != float("inf") and f > 0):
            raise argparse.ArgumentTypeError("must be a number above 0")
        return f

    parser.add_argument("--rate", type=_pos_float, metavar="N",
                        help="Max requests per second to the target")
    parser.add_argument("--timeout", type=_pos_float, metavar="SEC",
                        help="Per-request timeout for the target")
    parser.add_argument("--workers", type=int, metavar="N",
                        help="Modules run in parallel (default 12)")
    parser.add_argument("--sweep", action="store_true",
                        help="Also run the live subdomain sweep (off by default: it scans every live subdomain)")
    parser.add_argument("--surface-max", type=int, metavar="N",
                        help="How many live subdomains the surface sweep scans (default 12)")
    parser.add_argument("--deep-zones", type=int, metavar="N",
                        help="Subdomain zones to look inside for deeper names, 0 to turn off (default 8)")
    parser.add_argument("--update-takeover", action="store_true",
                        help="Refresh the subdomain-takeover fingerprints from can-i-take-over-xyz")
    parser.add_argument("--no-color", action="store_true", help="Disable colors")
    parser.add_argument("--fast", action="store_true", help="Skip slow modules")
    parser.add_argument("--web", action="store_true", help="Launch web UI instead of CLI")
    parser.add_argument("-p", "--port", type=int, default=8888, help="Web UI port (default: 8888)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Web UI host (default: 127.0.0.1; use 0.0.0.0 to expose it on your network)")
    parser.add_argument("--list-modules", action="store_true", help="List all modules")
    parser.add_argument("--theme", choices=list(THEMES.keys()),
                        default=os.environ.get("KUMO_THEME", DEFAULT_THEME),
                        help=f"Colour theme (default: {DEFAULT_THEME})")
    parser.add_argument("--no-spider", action="store_true",
                        help="Disable the crawl animation")
    parser.add_argument("-A", "--user-agent", metavar="UA",
                        help="User-Agent preset name, 'random', or a custom string")
    parser.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                        help="Extra HTTP header sent to the target (repeatable)")
    parser.add_argument("--headers-file", metavar="FILE",
                        help="File with one 'Name: value' header per line")
    parser.add_argument("--list-agents", action="store_true",
                        help="List User-Agent presets")

    args = parser.parse_args()

    if args.no_color:
        C.off()
    else:
        C.apply_theme(args.theme if args.theme in THEMES else DEFAULT_THEME)

    # ──── Web mode ────
    if args.web:
        banner()
        try:
            from web import start_web
            start_web(host=args.host, port=args.port)
        except ImportError:
            print(f"{C.R}[✗] Flask required for web mode: pip install flask{C.RS}")
            sys.exit(1)
        return

    if args.update_takeover:
        update_takeover_fingerprints()
        sys.exit(0)
    if args.exclude:
        try:
            _engine.SCOPE_EXCLUDE.update(_parse_exclude(args.exclude))
        except OSError as e:
            print(f"{C.R}[✗] Could not read exclude list: {e}{C.RS}")
            sys.exit(1)
    if args.surface_max:
        os.environ["KUMO_SURFACE_MAX"] = str(args.surface_max)
    if args.deep_zones is not None:
        os.environ["KUMO_DEEP_ZONES"] = str(args.deep_zones)

    if args.list_agents:
        for k, v in UA_PRESETS.items():
            print(f"  {C.ACC}{k:<14}{C.RS}{C.GR}{v}{C.RS}")
        print(f"  {C.ACC}{'random':<14}{C.RS}{C.GR}a different browser preset per request{C.RS}")
        sys.exit(0)

    header_lines = list(args.header)
    if args.headers_file:
        try:
            with open(args.headers_file) as f:
                header_lines = [l for l in f.read().splitlines()
                                if l.strip() and not l.lstrip().startswith("#")] + header_lines
        except OSError as e:
            print(f"{C.R}[✗] Could not read headers file: {e}{C.RS}")
            sys.exit(1)
    try:
        custom_headers = parse_headers(header_lines)
    except ValueError as e:
        print(f"{C.R}[✗] {e}{C.RS}")
        sys.exit(1)
    try:
        user_agent = resolve_user_agent(args.user_agent)
    except ValueError as e:
        print(f"{C.R}[✗] {e}{C.RS}")
        sys.exit(1)

    # ──── List modules ────
    if args.list_modules:
        banner()
        web_panel()
        module_menu()
        print(f"  {C.DM}Run one with{C.RS} {C.GR}kumo <domain> -m <name>{C.RS}"
              f"{C.DM} — names below.{C.RS}\n")
        for k, (desc, _) in ALL_MODULES.items():
            off = f"  {C.Y}(off by default, --sweep){C.RS}" if k in DEFAULT_OFF else ""
            print(f"  {C.ACC}{k:<15}{C.RS}{C.GR}{desc}{C.RS}{off}")
        print()
        sys.exit(0)

    # ──── No target: interactive home screen ────
    if not args.domain and not args.list:
        if not sys.stdin.isatty():
            banner()
            parser.print_help()
            sys.exit(1)

        action, picked = interactive_select()
        if action == "quit":
            print(f"  {C.DM}bye.{C.RS}\n")
            sys.exit(0)
        if action == "web":
            print(f"\n  {C.ACC}⬢{C.RS} {C.W}starting the web interface…{C.RS}")
            try:
                from web import start_web
                start_web(host=args.host, port=args.port)
            except ImportError:
                print(f"{C.R}[✗] Flask required for web mode: pip install flask{C.RS}")
                sys.exit(1)
            return

        domain = prompt_domain()
        if not domain:
            sys.exit(1)
        args.domain = domain
        args.modules = picked

    targets = [args.domain] if args.domain else []
    if args.list:
        try:
            with open(args.list) as f:
                targets += [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
        except OSError as e:
            print(f"{C.R}[✗] Could not read target list: {e}{C.RS}")
            sys.exit(1)
    domains = []
    for t in targets:
        d = clean_domain(t)
        if not d:
            print(f"{C.R}[✗] Invalid domain: {t}{C.RS}")
            continue
        if d not in domains and not _engine._excluded(d):
            domains.append(d)
    if not domains:
        sys.exit(1)

    banner()
    print_tip()
    if len(domains) > 1:
        _box("TARGETS", [(str(i + 1), d) for i, d in enumerate(domains[:20])]
             + ([("…", f"{len(domains) - 20} more")] if len(domains) > 20 else []))
    for i, domain in enumerate(domains):
        out = args.output
        if out and len(domains) > 1:
            stem, ext = os.path.splitext(out)
            out = f"{stem}-{domain}{ext or '.json'}"
        scan_target(domain, args, user_agent, custom_headers, out)


def _parse_exclude(value):
    """--exclude: a file of hosts, or a comma-separated list."""
    hosts = []
    if os.path.isfile(value):
        with open(value) as f:
            hosts = [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    else:
        hosts = [h.strip() for h in value.split(",") if h.strip()]
    return {h.lower().lstrip("*.").rstrip(".") for h in hosts}


def update_takeover_fingerprints():
    """Download the current can-i-take-over-xyz fingerprints into data/."""
    import urllib.request
    url = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "takeover_fingerprints.json")
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        if not isinstance(data, list) or not data or "service" not in data[0]:
            raise ValueError("unexpected format")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w") as f:
            json.dump(data, f, indent=2)
        vuln = sum(1 for e in data if e.get("vulnerable"))
        ok(f"{len(data)} services saved ({vuln} marked vulnerable) to {C.BD}{dest}{C.RS}")
    except Exception as e:
        fail(f"Could not update fingerprints: {e}")
        sys.exit(1)


def print_diff(d):
    section(f"CHANGES SINCE {str(d.get('since', ''))[:19]}", "Δ")
    rows = [("new subdomains", d["new_subdomains"]), ("gone subdomains", d["gone_subdomains"]),
            ("new open ports", d["new_ports"]), ("closed ports", d["closed_ports"])]
    for label, items in rows:
        if items:
            info(label, ", ".join(str(x) for x in items[:15]) + (f" (+{len(items) - 15})" if len(items) > 15 else ""))
    for f in d["new_findings"][:40]:
        print(f"    {C.R}+{C.RS} {C.W}[{f['severity']}]{C.RS} {C.GR}{f['module']}{C.RS} {f['name']}")
    for f in d["fixed_findings"][:20]:
        print(f"    {C.G}-{C.RS} {C.DM}{f['module']} {f['name']}{C.RS}")
    if not any(v for k, v in d.items() if k != "since"):
        dimprint("nothing changed", 4)


def scan_target(domain, args, user_agent, custom_headers, out_path):
    if args.modules:
        to_run = list(args.modules)
    else:
        to_run = default_modules(fast=args.fast)
    if getattr(args, "sweep", False) and "surface" not in to_run:
        to_run.append("surface")

    net = [(k, v) for k, v in (("Proxy", args.proxy), ("Rate", f"{args.rate}/s" if args.rate else None),
                               ("Timeout", f"{args.timeout}s" if args.timeout else None)) if v]
    _box("SCAN CONFIG", [
        ("Target", domain),
        ("Date", datetime.now().strftime('%Y-%m-%d %H:%M:%S')),
        ("Modules", f"{len(to_run)} / {len(ALL_MODULES)}"),
        ("Mode", "fast" if args.fast else ("custom" if args.modules else "full")),
        ("Sweep", "on" if "surface" in to_run else "off (--sweep to scan live subdomains)"),
    ] + ([("UA", "random preset" if user_agent == "random" else user_agent)] if user_agent else [])
      + ([("Headers", ", ".join(custom_headers))] if custom_headers else []) + net)

    start = time.time()
    all_results = {}
    total_mods = len(to_run)
    counter = {"n": 0}
    remaining = list(to_run)

    crawl = SpiderCrawl(total_mods,
                        enabled=(False if args.no_spider else None))
    crawl.update(0, [SHORT_NAMES.get(k, k) for k in remaining])
    crawl.start()

    def callback(key, desc, result):
        all_results[key] = result
        counter["n"] += 1
        if key in remaining:
            remaining.remove(key)
        el = time.time() - start

        # Clear the animated row, print this module's output, then redraw.
        with crawl.block():
            print(f"\n  {C.GR}[{counter['n']:>2}/{total_mods}] · {el:5.1f}s{C.RS}", end="")
            renderer = RENDERERS.get(key)
            if renderer:
                try:
                    renderer(result)
                except Exception as e:
                    fail(f"Render error for {key}: {e}")
            else:
                section(desc.upper(), "📋")
                if isinstance(result, dict) and result.get("error"):
                    fail(result["error"])
                else:
                    dimprint(json.dumps(result, indent=2, default=str)[:500], 4)

        crawl.update(counter["n"], [SHORT_NAMES.get(k, k) for k in remaining])

    try:
        run_scan(domain, modules=to_run, fast=args.fast, callback=callback,
                 user_agent=user_agent, headers=custom_headers,
                 proxy=args.proxy, rate=args.rate, timeout=args.timeout, workers=args.workers)
    finally:
        el = time.time() - start
        crawl.stop(f"\n  {C.G}✓{C.RS} {C.W}web spun{C.RS} {C.DM}·{C.RS} "
                   f"{C.W}{counter['n']}/{total_mods}{C.RS} {C.GR}modules{C.RS} "
                   f"{C.DM}·{C.RS} {C.GR}{el:.1f}s{C.RS}")

    elapsed = time.time() - start

    print_summary(all_results, domain, elapsed, to_run)

    report = build_report(domain, all_results, to_run, elapsed)
    saved = None
    if not args.no_history:
        try:
            saved = save_history(report)
        except Exception:
            saved = None
    if args.diff:
        try:
            prev = load_previous(domain, args.diff, exclude=saved)
            if prev:
                d = diff_reports(prev, report)
                report["diff"] = d
                print_diff(d)
            else:
                dimprint("no earlier scan of this target to compare with", 4)
        except Exception as e:
            fail(f"Could not diff: {e}")

    if out_path:
        try:
            write_report(out_path, report)
            ok(f"Report saved to {C.BD}{out_path}{C.RS}")
        except Exception as e:
            fail(f"Could not save: {e}")


if __name__ == "__main__":
    main()
