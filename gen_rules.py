"""
Convert mined nuclei templates into Kumo VULN_RULES entries.

Selection is deliberately conservative — only templates that give us genuine
evidence to match on, following nuclei's own guidance that a rule must pair
product identification with vulnerability evidence and never rely on a bare
status code.
"""
import json
import os
import re
from collections import defaultdict

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# Words too generic to be evidence on their own (nuclei's own "BAD matcher" list)
GENERIC = {
    "admin", "login", "password", "username", "error", "true", "false", "index",
    "html", "user", "users", "config", "test", "home", "page", "welcome", "search",
    "submit", "form", "name", "title", "email", "sign in", "log in", "dashboard",
    "settings", "status", "version", "data", "id", "type", "value", "server",
    "content", "text", "code", "message", "success", "ok", "yes", "no", "null",
}

# Families we most want covered (CMS, devops, panels, data stores)
PRIORITY = re.compile(
    r'drupal|joomla|magento|typo3|sitecore|umbraco|moodle|prestashop|opencart|'
    r'sharepoint|confluence|jira|bitbucket|zabbix|nagios|jupyter|airflow|consul|'
    r'vault|etcd|minio|harbor|rancher|argocd|keycloak|nextcloud|owncloud|strapi|'
    r'ghost|django|symfony|coldfusion|weblogic|tomcat|struts|spring|graphql|'
    r'swagger|openapi|kubernetes|docker|redis|mongo|elastic|couchdb|solr|rabbitmq|'
    r'kibana|grafana|prometheus|jenkins|gitlab|sonarqube|nexus|artifactory|'
    r'phpmyadmin|adminer|wordpress|laravel|env|backup|dump|credential|token|'
    r'secret|key|config|log|debug|actuator|metrics|storage|s3|firebase|'
    r'traefik|portainer|kong|nacos|apollo|druid|zipkin|eureka|hadoop|zookeeper',
    re.I)

SKIP_PATH = re.compile(r'\{\{|\$|\.\.|%2e|\*|\?.*=.*&.*=', re.I)

# Paths whose last segment is nothing but percent-escapes or punctuation are
# encoding probes, not resources (nuclei's "/%c0"). Ported as a rule they claim
# a finding from whatever the server happens to return for a junk URL.
JUNK_BASENAME = re.compile(r'^(?:(?:%[0-9a-f]{2})+|[^a-z0-9]+)$', re.I)


def _norm(w):
    """Compare words without their JSON quoting, so '"title":' == 'title'."""
    return (w or "").strip().strip('"\'`:,;=<>[](){} \t').lower()


def clean_words(words):
    out = []
    for w in words:
        w = w.strip()
        if not w or len(w) < 4 or len(w) > 80:
            continue
        # Quoting used to smuggle generic tokens past this filter: '"title"'
        # is not in GENERIC, but 'title' is — and that is the same evidence.
        if _norm(w) in GENERIC:
            continue
        if w.startswith(("{{", "$")) or "{{" in w:
            continue
        out.append(w)
    # de-dup, keep order
    seen, uniq = set(), []
    for w in out:
        k = _norm(w)
        if k not in seen:
            seen.add(k)
            uniq.append(w)
    return uniq


def _dsl(x):
    x = x.replace("to_lower(", "lower(").replace("tolower(", "lower(")
    x = re.sub(r"\|\|", " or ", x)
    x = re.sub(r"&&", " and ", x)
    return re.sub(r"!(?!=)", " not ", x).strip()


def convert_matchers(file):
    """
    (matchers_condition, matchers) copied from the template itself, or None.

    Reading only the words lost what made the templates precise: 287 of 367
    ported rules had an "and" turned into "or", a header check or a negative
    matcher dropped. The YAML is parsed properly now and every matcher is kept.
    A template that needs more than one request, or a matcher Kumo doesn't have
    (interactsh, favicon hash), is not ported at all.
    """
    import yaml                      # developer dependency: pip install pyyaml
    import mine_templates
    with open(os.path.join(mine_templates.ROOT, file), encoding="utf-8") as fh:
        http = (yaml.safe_load(fh) or {}).get("http") or []
    if len(http) != 1 or http[0].get("raw") or http[0].get("payloads") or not http[0].get("matchers"):
        return None
    parts = {"response": "all", "raw": "all", "all_headers": "header"}
    out = []
    for m in http[0]["matchers"]:
        kind = m.get("type")
        part = parts.get(m.get("part", "body"), m.get("part", "body"))
        if part not in ("body", "header", "all", "content_type"):
            return None
        extra = {"negative": True} if m.get("negative") else {}
        case = {} if m.get("case-insensitive") or part != "body" else {"case_sensitive": True}
        cond = m.get("condition", "or")
        if kind == "status":
            out.append({"type": "status", "status": list(m["status"]), **extra})
        elif kind in ("word", "regex"):
            key = "words" if kind == "word" else "regex"
            vals = [str(v) for v in m[key]]
            if any("{{" in v for v in vals):
                return None
            out.append({"type": kind, "part": part, key: vals, "condition": cond, **case, **extra})
        elif kind == "dsl":
            exprs = [_dsl(d) for d in m["dsl"]]
            if any(re.search(r"mmh3|md5\(|interactsh|compare_versions|duration|_\d\b", d) for d in exprs):
                return None
            out.append({"type": "dsl", "dsl": exprs, "condition": cond, **extra})
        else:
            return None
    return http[0].get("matchers-condition", "or"), out


def to_rule(t):
    path = t["paths"][0]
    if not path.startswith("/") or SKIP_PATH.search(path) or len(path) > 90:
        return None
    # A URL fragment never reaches the server: requests for "/#/alerts" ask for
    # "/". Such a rule silently matches against the homepage, which is the same
    # failure mode as the query-only probes. Nuclei gets away with it on SPAs
    # whose index carries the evidence; as a Kumo rule it is just mislabelled.
    if "#" in path:
        return None
    base = path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
    if base and JUNK_BASENAME.match(base):
        return None

    # A rule still needs at least one specific word; the matchers themselves are
    # copied from the template by convert_matchers().
    words = clean_words(t["words"])
    if not words:
        return None
    blob = f"{t['id']} {t['tags']} {path} {t['name']}"
    if not PRIORITY.search(blob):
        return None

    sev = t["severity"] if t["severity"] in SEV_RANK else "info"
    # Panels and tech-detections are informational unless the template says worse
    if "exposed-panels" in t["file"] and sev in ("unknown",):
        sev = "info"

    conv = convert_matchers(t["file"])
    if not conv:
        return None
    cond, matchers = conv

    # A raw-file exposure must not be satisfiable by a rendered HTML page.
    if re.search(r'/\.[^/]+$|\.(env|ya?ml|json|ini|conf|cfg|properties|sql|bak|log|pem|key|npmrc|s3cfg|toml)$',
                 path, re.I) and cond == "and":
        matchers.append({"type": "dsl", "dsl": ["not_html"]})

    return {
        "id": t["id"][:60],
        "name": t["name"][:80],
        "severity": sev,
        "path": path,
        "matchers_condition": cond,
        "description": f"{t['name'][:110]} (ported from nuclei template {t['file']})",
        "matchers": matchers,
        "origin": "nuclei",
    }


def main():
    templates = json.load(open("/tmp/templates.json"))
    rules, seen_paths, seen_ids = [], set(), set()

    # highest severity first, then templates with more evidence words
    templates.sort(key=lambda t: (SEV_RANK.get(t["severity"], 9), -len(t["words"])))

    for t in templates:
        r = to_rule(t)
        if not r:
            continue
        if r["path"] in seen_paths or r["id"] in seen_ids:
            continue
        seen_paths.add(r["path"])
        seen_ids.add(r["id"])
        rules.append(r)

    print(f"generated {len(rules)} rules")
    bysev = defaultdict(int)
    for r in rules:
        bysev[r["severity"]] += 1
    print("by severity:", dict(sorted(bysev.items(), key=lambda kv: SEV_RANK[kv[0]])))

    json.dump(rules, open("/tmp/generated_rules.json", "w"), indent=1)
    print("wrote /tmp/generated_rules.json")

    for r in rules[:12]:
        print(f"  [{r['severity']:<8}] {r['path']:<42} {r['name'][:44]}")


if __name__ == "__main__":
    main()
