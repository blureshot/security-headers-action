#!/usr/bin/env python3
"""Check the HTTP security headers of one URL and give it a grade from A to F.

Standard library only. Used by the security-headers-action GitHub Action and
works as a plain command:

    python3 security_headers.py https://example.com --min-grade B
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

__version__ = "1.0.0"

HEADERS = [
    # name, points, short label
    ("strict-transport-security", 25, "HSTS"),
    ("content-security-policy", 25, "CSP"),
    ("x-content-type-options", 15, "X-Content-Type-Options"),
    ("x-frame-options", 15, "X-Frame-Options"),
    ("referrer-policy", 10, "Referrer-Policy"),
    ("permissions-policy", 10, "Permissions-Policy"),
]
NAMES = [h[0] for h in HEADERS]
GRADES = [("A", 90), ("B", 75), ("C", 60), ("D", 45), ("E", 30), ("F", 0)]
HALF_YEAR = 15552000
GOOD_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
OK_REFERRER = {"origin", "origin-when-cross-origin", "no-referrer-when-downgrade"}


def grade_for(score: int) -> str:
    for letter, floor in GRADES:
        if score >= floor:
            return letter
    return "F"  # pragma: no cover


def _directives(csp: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            out.setdefault(bits[0].lower(), [b.lower() for b in bits[1:]])
    return out


def check_hsts(value: Optional[str], https: bool) -> Tuple[float, str, str]:
    if not https:
        return 0, "skip", "URL is not HTTPS, browsers ignore HSTS on plain HTTP"
    if value is None:
        return 0, "missing", "add Strict-Transport-Security: max-age=31536000; includeSubDomains"
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    if not m:
        return 0, "weak", "max-age is missing"
    age = int(m.group(1))
    if age == 0:
        return 0, "weak", "max-age=0 turns HSTS off"
    if age < HALF_YEAR:
        return 0.6, "weak", "max-age is %d days, use at least 180" % (age // 86400)
    return 1, "ok", "max-age %d days%s" % (age // 86400, ", includeSubDomains" if "includesubdomains" in value.lower() else "")


def check_csp(value: Optional[str], report_only: Optional[str]) -> Tuple[float, str, str]:
    if value is None:
        if report_only:
            return 0.3, "weak", "only Content-Security-Policy-Report-Only is set, nothing is enforced"
        return 0, "missing", "add a Content-Security-Policy, start with default-src 'self'"
    d = _directives(value)
    scripts = d.get("script-src", d.get("default-src"))
    problems = []
    if scripts is None:
        problems.append("no script-src or default-src")
    else:
        has_nonce = any(s.startswith("'nonce-") or s.startswith("'sha") or s == "'strict-dynamic'" for s in scripts)
        if "'unsafe-inline'" in scripts and not has_nonce:
            problems.append("scripts allow 'unsafe-inline'")
        if "*" in scripts or "http:" in scripts or "https:" in scripts or "data:" in scripts:
            problems.append("scripts load from any host")
        if "'unsafe-eval'" in scripts:
            problems.append("scripts allow 'unsafe-eval'")
    if problems:
        return 0.5, "weak", "; ".join(problems)
    return 1, "ok", "%d directives" % len(d)


def check_xcto(value: Optional[str]) -> Tuple[float, str, str]:
    if value is None:
        return 0, "missing", "add X-Content-Type-Options: nosniff"
    if value.strip().lower() != "nosniff":
        return 0, "weak", "the only valid value is nosniff"
    return 1, "ok", "nosniff"


def check_xfo(value: Optional[str], csp: Optional[str]) -> Tuple[float, str, str]:
    ancestors = _directives(csp).get("frame-ancestors") if csp else None
    if ancestors is not None:
        return 1, "ok", "covered by CSP frame-ancestors %s" % " ".join(ancestors)
    if value is None:
        return 0, "missing", "add X-Frame-Options: DENY or CSP frame-ancestors 'none'"
    v = value.strip().upper()
    if v in ("DENY", "SAMEORIGIN"):
        return 1, "ok", v
    return 0.3, "weak", "%s is not supported by modern browsers, use DENY or SAMEORIGIN" % value.strip()


def check_referrer(value: Optional[str]) -> Tuple[float, str, str]:
    if value is None:
        return 0, "missing", "add Referrer-Policy: strict-origin-when-cross-origin"
    # several comma separated values are allowed, the last one the browser knows wins
    last = [p.strip().lower() for p in value.split(",") if p.strip()][-1:] or [""]
    if last[0] in GOOD_REFERRER:
        return 1, "ok", last[0]
    if last[0] in OK_REFERRER:
        return 0.5, "weak", "%s sends the origin to other sites" % last[0]
    if last[0] == "unsafe-url":
        return 0, "weak", "unsafe-url sends the full URL, including the query string, to every site"
    return 0, "weak", "unknown value %s" % value.strip()


def check_permissions(value: Optional[str], feature_policy: Optional[str]) -> Tuple[float, str, str]:
    if value is None:
        if feature_policy:
            return 0.5, "weak", "only the old Feature-Policy header is set"
        return 0, "missing", "add Permissions-Policy, e.g. camera=(), microphone=(), geolocation=()"
    if not value.strip():
        return 0, "weak", "empty"
    return 1, "ok", "%d features" % len([p for p in value.split(",") if p.strip()])


def analyze(headers: Dict[str, str], url: str, status: int = 200) -> dict:
    h = {k.lower(): v for k, v in headers.items()}
    https = url.lower().startswith("https://")
    results = {
        "strict-transport-security": check_hsts(h.get("strict-transport-security"), https),
        "content-security-policy": check_csp(h.get("content-security-policy"), h.get("content-security-policy-report-only")),
        "x-content-type-options": check_xcto(h.get("x-content-type-options")),
        "x-frame-options": check_xfo(h.get("x-frame-options"), h.get("content-security-policy")),
        "referrer-policy": check_referrer(h.get("referrer-policy")),
        "permissions-policy": check_permissions(h.get("permissions-policy"), h.get("feature-policy")),
    }
    rows = []
    earned = possible = 0.0
    for name, points, label in HEADERS:
        frac, state, note = results[name]
        if state == "skip":
            continue
        possible += points
        earned += points * frac
        rows.append({"header": name, "label": label, "status": state, "points": round(points * frac, 1),
                     "max": points, "value": h.get(name), "note": note})
    score = int(round(100 * earned / possible)) if possible else 0
    leaks = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = h.get(name)
        if v and re.search(r"\d", v):
            leaks.append("%s: %s" % (name, v))
    return {
        "url": url, "status_code": status, "score": score, "grade": grade_for(score),
        "headers": rows, "missing": [r["header"] for r in rows if r["status"] == "missing"],
        "weak": [r["header"] for r in rows if r["status"] == "weak"],
        "version_leaks": leaks,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # noqa: D401
        return None


def fetch(url: str, timeout: float = 15, follow: bool = True, user_agent: str = "") -> Tuple[str, int, Dict[str, str]]:
    req = urllib.request.Request(url, headers={"User-Agent": user_agent or "security-headers-action/%s" % __version__})
    handlers = [] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    try:
        resp = opener.open(req, timeout=timeout)
        final, status, hdrs = resp.geturl(), resp.status, dict(resp.headers.items())
        resp.close()
    except urllib.error.HTTPError as e:  # 4xx/5xx pages still carry headers worth checking
        final, status, hdrs = e.geturl() or url, e.code, dict(e.headers.items())
    return final, status, hdrs


def markdown(report: dict) -> str:
    icon = {"ok": "pass", "weak": "weak", "missing": "missing"}
    lines = [
        "### Security headers: grade %s (%d/100)" % (report["grade"], report["score"]),
        "",
        "`%s` answered HTTP %s" % (report["url"], report["status_code"]),
        "",
        "| Header | Result | Points | Note |",
        "|---|---|---|---|",
    ]
    for r in report["headers"]:
        lines.append("| %s | %s | %s/%s | %s |" % (r["label"], icon[r["status"]], _num(r["points"]), r["max"], r["note"]))
    if report["version_leaks"]:
        lines += ["", "Version numbers exposed: " + ", ".join("`%s`" % l for l in report["version_leaks"])]
    return "\n".join(lines) + "\n"


def _num(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else str(x)


def _split(text: str) -> List[str]:
    return [p.strip().lower() for p in re.split(r"[\s,]+", text or "") if p.strip()]


def evaluate(report: dict, required: List[str], min_grade: str) -> List[str]:
    """Return the reasons the check should fail (empty list = pass)."""
    fails = []
    by = {r["header"]: r for r in report["headers"]}
    for name in required:
        if name not in NAMES:
            fails.append("unknown header in required-headers: %s" % name)
        elif name in by and by[name]["status"] == "missing":
            fails.append("required header missing: %s" % name)
    if min_grade:
        order = [g for g, _ in GRADES]
        want = min_grade.strip().upper()
        if want not in order:
            fails.append("min-grade must be one of %s" % "".join(order))
        elif order.index(report["grade"]) > order.index(want):
            fails.append("grade %s is below min-grade %s" % (report["grade"], want))
    return fails


def _gh_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        if "\n" in value:
            fh.write("%s<<SHA_EOF\n%s\nSHA_EOF\n" % (name, value))
        else:
            fh.write("%s=%s\n" % (name, value))


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Grade the HTTP security headers of a URL from A to F.")
    ap.add_argument("url", nargs="?", default=os.environ.get("SHA_URL", ""))
    ap.add_argument("--required", default=os.environ.get("SHA_REQUIRED", ""),
                    help="headers that must be present, comma separated")
    ap.add_argument("--min-grade", default=os.environ.get("SHA_MIN_GRADE", ""), help="fail below this grade")
    ap.add_argument("--timeout", type=float, default=float(os.environ.get("SHA_TIMEOUT") or 15))
    ap.add_argument("--no-follow", action="store_true", help="check the first response, do not follow redirects")
    ap.add_argument("--user-agent", default=os.environ.get("SHA_USER_AGENT", ""))
    ap.add_argument("--json", action="store_true", help="print the JSON report")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    if not a.url:
        ap.error("give a URL")
    url = a.url if "://" in a.url else "https://" + a.url
    try:
        final, status, hdrs = fetch(url, a.timeout, not a.no_follow, a.user_agent)
    except Exception as exc:  # network errors, bad TLS, DNS
        print("::error::could not fetch %s: %s" % (url, exc))
        _gh_output("grade", "")
        return 2
    report = analyze(hdrs, final, status)
    fails = evaluate(report, _split(a.required), a.min_grade)
    report["failures"] = fails

    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print(markdown(report))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(markdown(report))
    if os.environ.get("GITHUB_ACTIONS") and not a.json:  # keep --json output parseable
        for r in report["headers"]:
            if r["status"] == "missing":
                print("::warning title=%s missing::%s" % (r["label"], r["note"]))
        for f in fails:
            print("::error::%s" % f)
    _gh_output("grade", report["grade"])
    _gh_output("score", str(report["score"]))
    _gh_output("missing", ",".join(report["missing"]))
    _gh_output("report", json.dumps(report))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
