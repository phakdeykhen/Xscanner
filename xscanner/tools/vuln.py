"""Web vulnerability adapters: nuclei, nikto, wpscan, sqlmap."""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urljoin

from ..models import Finding, cvss_to_severity
from .base import Context, Tool, header_args


def _as_list(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)]


# ------------------------------------------------------------------- nuclei
class Nuclei(Tool):
    name = "nuclei"
    binary = "nuclei"
    description = "Template-based vulnerability scanner (CVEs, misconfigs, exposures)"

    def command(self, subject, ctx: Context):
        o = ctx.options
        cmd = ["nuclei", "-u", subject, "-jsonl", "-o", ctx.file("nuclei.jsonl"), "-silent", "-nc",
               "-rl", o.get("rate_limit", 150)]
        if o.get("severity"):
            cmd += ["-severity", o["severity"]]
        if o.get("protocols"):  # "http": test the web app only, not every port on the host
            cmd += ["-pt", o["protocols"]]
        if o.get("tags"):  # restrict to a weakness class, e.g. sqli,xss,ssrf
            cmd += ["-tags", o["tags"]]
        if o.get("exclude_tags"):  # never run DoS / fuzzing templates by default
            cmd += ["-etags", o["exclude_tags"]]
        cmd += header_args(ctx, "-H")
        return cmd

    def parse(self, subject, ctx: Context):
        path = ctx.file("nuclei.jsonl")
        if not path.exists():
            return []
        return parse_nuclei_jsonl(path.read_text(errors="replace"), subject)


def parse_nuclei_jsonl(text: str, subject: str) -> list[Finding]:
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        rec = json.loads(line)
        info = rec.get("info", {}) or {}
        cls = info.get("classification") or {}
        refs = _as_list(cls.get("cve-id")) + _as_list(info.get("reference"))
        evidence = ", ".join(_as_list(rec.get("extracted-results"))) or rec.get("matcher-name", "")
        findings.append(Finding(
            tool="nuclei", target=subject,
            title=info.get("name") or rec.get("template-id", "nuclei finding"),
            severity=info.get("severity", "info"),
            description=(info.get("description") or "").strip(),
            location=rec.get("matched-at") or rec.get("host", subject),
            evidence=f"[{rec.get('template-id', '')}] {evidence}".strip(),
            references=refs,
        ))
    return findings


# -------------------------------------------------------------------- nikto
class Nikto(Tool):
    name = "nikto"
    binary = "nikto"
    ok_codes = (0, 1)  # nikto exits 1 when it reports items
    description = "Web server misconfiguration and dangerous file checks"

    def command(self, subject, ctx: Context):
        return ["nikto", "-h", subject, "-Format", "json", "-o", ctx.file("nikto.json"),
                "-ask", "no", "-nointeractive"]

    def parse(self, subject, ctx: Context):
        path = ctx.file("nikto.json")
        if not path.exists():
            return []
        return parse_nikto_json(path.read_text(errors="replace"), subject)


_NIKTO_SERIOUS = re.compile(
    r"(sql|xss|injection|remote|travers|backdoor|shell|default (account|password|credential)|"
    r"directory indexing|command execution|file inclusion|password)", re.I)


def parse_nikto_json(text: str, subject: str) -> list[Finding]:
    text = text.strip()
    if not text:
        return []
    # some nikto builds leave trailing commas, or write several host objects in a row
    text = re.sub(r",\s*([\]}])", r"\1", text).rstrip(",")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads("[" + re.sub(r"}\s*,?\s*{", "},{", text) + "]")
    hosts = data if isinstance(data, list) else [data]
    findings = []
    for h in hosts:
        for v in h.get("vulnerabilities", []) or []:
            msg = (v.get("msg") or "").strip()
            refs = _as_list(v.get("references"))
            if v.get("OSVDB") and str(v["OSVDB"]) != "0":
                refs.append(f"OSVDB-{v['OSVDB']}")
            findings.append(Finding(
                tool="nikto", target=subject, title=msg[:160] or f"Nikto item {v.get('id')}",
                severity="medium" if _NIKTO_SERIOUS.search(msg) else "low",
                description=msg, location=urljoin(subject + "/", v.get("url", "") or ""),
                evidence=f"{v.get('method', 'GET')} id={v.get('id', '')}", references=refs,
            ))
    return findings


# ------------------------------------------------------------------- wpscan
class WPScan(Tool):
    name = "wpscan"
    binary = "wpscan"
    ok_codes = (0, 5)  # 5 = vulnerabilities found
    description = "WordPress core/plugin/theme vulnerabilities and user enumeration"

    def command(self, subject, ctx: Context):
        cmd = ["wpscan", "--url", subject, "--format", "json", "-o", ctx.file("wpscan.json"),
               "--no-banner", "--random-user-agent", "--enumerate", ctx.options.get("enumerate", "vp,vt,u")]
        token = ctx.options.get("api_token") or os.environ.get("WPSCAN_API_TOKEN")
        if token:
            ctx.secrets.append(token)
            cmd += ["--api-token", token]
        return cmd

    def parse(self, subject, ctx: Context):
        path = ctx.file("wpscan.json")
        if not path.exists():
            return []
        return parse_wpscan_json(path.read_text(errors="replace"), subject)


def _wp_refs(refs: dict) -> list[str]:
    out = []
    for kind, values in (refs or {}).items():
        for v in _as_list(values):
            out.append(f"CVE-{v}" if kind == "cve" and not v.startswith("CVE") else v)
    return out


def _wp_vulns(vulns, subject, component) -> list[Finding]:
    out = []
    for v in vulns or []:
        score = (v.get("cvss") or {}).get("score")
        out.append(Finding(
            tool="wpscan", target=subject, title=f"{component}: {v.get('title', 'vulnerability')}",
            severity=cvss_to_severity(score) if score else "high",
            location=subject, evidence=f"fixed in {v.get('fixed_in') or 'n/a'}",
            references=_wp_refs(v.get("references")),
        ))
    return out


def parse_wpscan_json(text: str, subject: str) -> list[Finding]:
    if not text.strip():
        return []
    data = json.loads(text)
    if data.get("scan_aborted"):
        return [Finding(tool="wpscan", target=subject, title="WPScan aborted",
                        description=str(data["scan_aborted"]), location=subject)]
    findings = []
    version = data.get("version") or {}
    if version.get("number"):
        status = version.get("status", "")
        findings.append(Finding(
            tool="wpscan", target=subject, title=f"WordPress {version['number']} ({status or 'unknown'})",
            severity="medium" if status in ("insecure", "outdated") else "info", location=subject))
        findings += _wp_vulns(version.get("vulnerabilities"), subject, f"WordPress {version['number']}")
    for item in data.get("interesting_findings") or []:
        findings.append(Finding(
            tool="wpscan", target=subject, title=item.get("to_s", "Interesting finding")[:160],
            severity="info", location=item.get("url", subject),
            evidence="; ".join(_as_list(item.get("interesting_entries"))),
            references=_wp_refs(item.get("references"))))
    components = []
    if data.get("main_theme"):
        components.append(("theme", data["main_theme"].get("slug", "main"), data["main_theme"]))
    for kind in ("plugins", "themes"):
        for slug, obj in (data.get(kind) or {}).items():
            components.append((kind[:-1], slug, obj))
    seen = set()
    for kind, slug, obj in components:
        if (kind, slug) in seen:
            continue
        seen.add((kind, slug))
        if obj.get("outdated"):
            findings.append(Finding(tool="wpscan", target=subject, title=f"Outdated {kind}: {slug}",
                                    severity="low", location=obj.get("location", subject),
                                    evidence=f"latest {obj.get('latest_version')}"))
        findings += _wp_vulns(obj.get("vulnerabilities"), subject, f"{kind} {slug}")
    for user in (data.get("users") or {}):
        findings.append(Finding(tool="wpscan", target=subject, title=f"WordPress user enumerated: {user}",
                                severity="low", location=subject))
    return findings


# ------------------------------------------------------------------- sqlmap
class Sqlmap(Tool):
    name = "sqlmap"
    binary = "sqlmap"
    intrusive = True
    description = "SQL injection detection (intrusive; opt-in)"

    def command(self, subject, ctx: Context):
        o = ctx.options
        cmd = ["sqlmap", "-u", subject, "--batch", "--disable-coloring",
               "--level", o.get("level", 1), "--risk", o.get("risk", 1),
               "--output-dir", ctx.file("data")]
        if o.get("crawl"):
            cmd += ["--crawl", o["crawl"], "--forms"]
        for h in ctx.options.get("headers", []) or []:
            if ":" in str(h):
                cmd += ["-H", str(h).strip()]
        return cmd

    def parse(self, subject, ctx: Context):
        path = ctx.file("output.log")
        if not path.exists():
            return []
        return parse_sqlmap_log(path.read_text(errors="replace"), subject)


def parse_sqlmap_log(text: str, subject: str) -> list[Finding]:
    findings, seen = [], set()
    current_url = subject
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.search(r"testing URL '([^']+)'", line) or re.search(r"^(?:GET|POST) (https?://\S+)", line)
        if m:
            current_url = m.group(1)
        m = re.match(r"\s*Parameter:\s*(.+?)\s*$", line)
        if m:
            param, details = m.group(1), []
            i += 1
            while i < len(lines) and lines[i].strip() != "---" and not re.match(r"\s*Parameter:", lines[i]):
                if lines[i].strip():
                    details.append(lines[i].strip())
                i += 1
            key = (current_url, param)
            if key not in seen:
                seen.add(key)
                types = [d.split(":", 1)[1].strip() for d in details if d.startswith("Type:")]
                findings.append(Finding(
                    tool="sqlmap", target=subject, title=f"SQL injection in parameter {param}",
                    severity="critical", location=current_url,
                    description="Injection types: " + (", ".join(types) or "unknown"),
                    evidence="\n".join(details)[:4000],
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"]))
            continue
        i += 1
    return findings
