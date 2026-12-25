"""Plugin base class. Each scanner adapter builds a command and parses its output."""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, ToolRun
from ..runner import run_command


@dataclass
class Context:
    outdir: Path
    options: dict
    dry_run: bool = False
    secrets: list[str] = field(default_factory=list)

    def file(self, name: str) -> Path:
        return self.outdir / name


def mask(cmd: list[str], secrets: list[str]) -> list[str]:
    """Hide API tokens and passwords in commands written to reports. A secret is
    hidden whether it is a whole argument (a password) or embedded in one (a token
    inside an 'Authorization: Bearer ...' header)."""
    hidden = sorted({s for s in secrets or [] if s and len(s) >= 4}, key=len, reverse=True)
    out = []
    for a in cmd:
        if a in hidden:
            out.append("***")
            continue
        for s in hidden:
            if s in a:
                a = a.replace(s, "***")
        out.append(a)
    return out


class Tool:
    name = ""
    binary = ""
    kind = "web"  # "network": gets a host/IP/CIDR. "web": gets a URL.
    intrusive = False  # actively exploits; needs allow_intrusive / --intrusive
    ok_codes: tuple[int, ...] = (0,)
    description = ""

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def command(self, subject: str, ctx: Context) -> list[str]:
        raise NotImplementedError

    def parse(self, subject: str, ctx: Context) -> list[Finding]:
        return []

    def warnings(self, subject: str, ctx: Context) -> list[str]:
        """Problems worth showing even when the tool exited normally."""
        return []

    def execute(self, subject: str, ctx: Context) -> ToolRun:
        cmd = [str(c) for c in self.command(subject, ctx)]
        cmd += [str(a) for a in ctx.options.get("extra_args", [])]
        run = ToolRun(tool=self.name, target=subject, command=mask(cmd, ctx.secrets), status="dry-run")
        if ctx.dry_run:
            return run
        if not self.available():
            run.status = "missing"
            run.message = f"'{self.binary}' not found in PATH"
            return run
        ctx.outdir.mkdir(parents=True, exist_ok=True)
        rc, status, duration = run_command(cmd, ctx.file("output.log"), ctx.options.get("timeout"))
        run.returncode, run.duration = rc, round(duration, 1)
        if status == "ok":
            run.status = "ok" if rc in self.ok_codes else "error"
            if run.status == "error":
                run.message = f"exit code {rc}; see {ctx.file('output.log')}"
        else:
            run.status = status
        notes = [run.message] if run.message else []
        try:
            run.findings = dedupe(self.parse(subject, ctx))
            notes += self.warnings(subject, ctx)
        except Exception as exc:  # a broken report must not kill the whole scan
            notes.append(f"parse error: {exc}")
        run.message = "; ".join(notes)
        return run


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge repeats of one issue (e.g. nuclei matching several default logins)."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.tool, f.title, f.location, f.severity)
        if key not in merged:
            merged[key] = f
            continue
        m = merged[key]
        if f.evidence and f.evidence not in m.evidence:
            m.evidence = (m.evidence + "\n" + f.evidence).strip()
        m.references += [r for r in f.references if r not in m.references]
    return list(merged.values())


SENSITIVE_PATH = re.compile(
    r"(/\.git|/\.env|/\.svn|/\.hg|\.DS_Store|backup|\.bak$|\.old$|\.sql$|\.zip$|\.tar|\.gz$|"
    r"wp-config|phpinfo|phpmyadmin|\.htpasswd|\.htaccess|server-status|actuator|/\.aws|"
    r"/config\.|/debug|/console|/admin)",
    re.I,
)


def path_finding(tool: str, subject: str, url: str, status: int | str, size=None) -> Finding:
    """Normalize a content-discovery hit (ffuf, gobuster, dirsearch, dirbuster)."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        code = 0
    severity = "info"
    if SENSITIVE_PATH.search(urlparse(url).path or ""):
        severity = "medium" if 200 <= code < 300 else "low"
    path = urlparse(url).path or "/"
    evidence = f"HTTP {code}" + (f", {size} bytes" if size not in (None, "") else "")
    return Finding(tool=tool, target=subject, title=f"Discovered path {path} ({code})",
                   severity=severity, location=url, evidence=evidence)


def header_args(ctx: "Context", flag: str = "-H") -> list[str]:
    """Render auth headers as repeated CLI flags: -H "Authorization: Bearer ...".
    Supported by nuclei, ffuf, gobuster, dirsearch and sqlmap."""
    args = []
    for h in ctx.options.get("headers", []) or []:
        h = str(h).strip()
        if ":" in h:
            args += [flag, h]
    return args


def join_url(base: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")
