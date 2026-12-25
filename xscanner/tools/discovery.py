"""Web content discovery adapters: ffuf, gobuster, dirsearch, DirBuster."""
from __future__ import annotations

import json
import os
import random
import re
import string
import urllib.error
import urllib.request
from urllib.parse import urlparse

from ..models import Finding
from .base import Context, Tool, header_args, join_url, path_finding


# ---------------------------------------------------------- catch-all / soft-404
# A content-discovery hit is only evidence if a path that does NOT exist behaves
# differently. SPAs, soft-404 pages and catch-all routers answer every path with
# the same success response, so every wordlist entry looks "found" and the
# sensitive-looking ones (/.git, /admin, ...) get flagged - dozens of false
# positives. We probe a few random non-existent paths, learn the server's
# "not found" signature, and drop every discovery hit that matches it.

_SIZE_RE = re.compile(r"HTTP\s+(\d+)(?:,\s*(\d+)\s*bytes)?")


def _finding_sig(f: Finding) -> tuple[int | None, int | None]:
    """Recover (status, size) from a path finding's evidence string."""
    m = _SIZE_RE.search(f.evidence or "")
    if not m:
        return None, None
    return int(m.group(1)), (int(m.group(2)) if m.group(2) else None)


def _matches(code: int, size: int | None, signatures: set[tuple[int, int | None]]) -> bool:
    for scode, ssize in signatures:
        if code != scode:
            continue
        if size is None or ssize is None:
            return True
        if abs(size - ssize) <= max(64, int(ssize * 0.05)):  # tolerate tiny per-path variance
            return True
    return False


def baseline_signatures(subject: str, headers=None, probes: int = 3, timeout: int = 6,
                        opener=None) -> set[tuple[int, int]]:
    """Request random non-existent paths and return the (status, body-length)
    signatures the server answers them with. Empty set means the probe could not
    reach the server (so callers should not suppress anything on its account)."""
    opener = opener or urllib.request.urlopen
    hdrs = {}
    for h in headers or []:
        h = str(h)
        if ":" in h:
            k, v = h.split(":", 1)
            hdrs[k.strip()] = v.strip()
    hdrs.setdefault("User-Agent", "xscanner/0.1 (catch-all probe)")
    sigs: set[tuple[int, int]] = set()
    base = subject.rstrip("/")
    for _ in range(probes):
        rand = "xsc-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        req = urllib.request.Request(f"{base}/{rand}/", headers=hdrs, method="GET")
        try:
            with opener(req, timeout=timeout) as resp:
                body = resp.read(1 << 18)
                sigs.add((getattr(resp, "status", None) or resp.getcode(), len(body)))
        except urllib.error.HTTPError as e:              # 404 etc. - the normal, healthy case
            try:
                body = e.read(1 << 18)
            except Exception:
                body = b""
            sigs.add((e.code, len(body)))
        except Exception:                                 # DNS/connection/TLS error - probe failed
            continue
    return sigs


def _statistical_signatures(findings: list[Finding], threshold: int) -> set[tuple[int, int | None]]:
    """Offline fallback when the server cannot be probed: if many hits share one
    2xx (status, size) signature, that uniform response is almost certainly a
    catch-all rather than that-many real resources."""
    groups: dict[tuple[int, int | None], list[int | None]] = {}
    for f in findings:
        code, size = _finding_sig(f)
        if code is None or not 200 <= code < 300:
            continue
        bucket = None if size is None else size // 64
        groups.setdefault((code, bucket), []).append(size)
    sigs: set[tuple[int, int | None]] = set()
    for (code, _bucket), sizes in groups.items():
        if len(sizes) >= threshold:
            sigs.add((code, next((s for s in sizes if s is not None), None)))
    return sigs


def filter_catch_all(findings, signatures):
    """Split findings into (kept, suppressed) against a set of catch-all signatures."""
    if not signatures:
        return list(findings), []
    kept, suppressed = [], []
    for f in findings:
        code, size = _finding_sig(f)
        (suppressed if code is not None and _matches(code, size, signatures) else kept).append(f)
    return kept, suppressed


def _catch_all_summary(tool: str, subject: str, suppressed: list[Finding],
                       signatures: set) -> Finding:
    codes = ", ".join("HTTP " + str(c) for c in sorted({c for c, _ in signatures}))
    examples = ", ".join(dict.fromkeys(urlparse(f.location).path or "/" for f in suppressed[:6]))
    return Finding(
        tool=tool, target=subject, severity="low",
        title=f"Catch-all / soft-404 responses ({codes})",
        description=("The server answers paths that do not exist with the same success "
                     "response as real ones, so content-discovery hits here are not evidence "
                     "that a resource exists. Confirm any path manually before trusting it."),
        location=subject,
        evidence=(f"{len(suppressed)} discovery hit(s) matched the server's response to random "
                  f"non-existent paths and were suppressed as noise. Examples: {examples}"))


def suppress_catch_all(tool: str, findings: list[Finding], subject: str, ctx: Context) -> list[Finding]:
    """Drop content-discovery hits that are indistinguishable from the server's
    'not found' response, and add one low-severity finding recording that."""
    if not findings or not ctx.options.get("catch_all", True):
        return findings
    probe = set()
    if not ctx.dry_run and not os.environ.get("XSCANNER_NO_PROBE"):
        probe = baseline_signatures(subject, ctx.options.get("headers"),
                                    opener=ctx.options.get("_opener"))
    # Trust a live probe when we have one; otherwise guess from the hits themselves.
    signatures = probe or _statistical_signatures(findings, int(ctx.options.get("catch_all_threshold", 8)))
    kept, suppressed = filter_catch_all(findings, signatures)
    if suppressed:
        kept.append(_catch_all_summary(tool, subject, suppressed, signatures))
    return kept


# --------------------------------------------------------------------- ffuf
class Ffuf(Tool):
    name = "ffuf"
    binary = "ffuf"
    description = "Fast web fuzzer for paths and files"

    def command(self, subject, ctx: Context):
        o = ctx.options
        cmd = ["ffuf", "-u", subject.rstrip("/") + "/FUZZ", "-w", o["wordlist"],
               "-mc", o.get("match_codes", "200,204,301,302,307,401,403"),
               "-t", o.get("threads", 10), "-of", "json", "-o", ctx.file("ffuf.json"),
               "-ac",  # auto-calibrate: ffuf's own catch-all / soft-404 filter
               "-noninteractive"]
        if o.get("rate"):
            cmd += ["-rate", o["rate"]]
        cmd += header_args(ctx, "-H")
        return cmd

    def parse(self, subject, ctx: Context):
        path = ctx.file("ffuf.json")
        if not path.exists():
            return []
        return suppress_catch_all(self.name, parse_ffuf_json(path.read_text(errors="replace"), subject),
                                  subject, ctx)


    def warnings(self, subject, ctx: Context):
        log = ctx.file("output.log")
        return ffuf_warnings(log.read_text(errors="replace")) if log.exists() else []


def ffuf_warnings(log: str) -> list[str]:
    """ffuf silently skips paths whose requests failed; surface that."""
    counts = re.findall(r"Errors:\s*(\d+)", log)
    if counts and int(counts[-1]) > 0:
        return [f"{counts[-1]} requests failed (server overloaded or blocking?); results may be "
                f"incomplete - lower [tools.ffuf] threads/rate"]
    return []


def parse_ffuf_json(text: str, subject: str) -> list[Finding]:
    data = json.loads(text) if text.strip() else {}
    return [path_finding("ffuf", subject, r.get("url", ""), r.get("status"), r.get("length"))
            for r in data.get("results", [])]


# ----------------------------------------------------------------- gobuster
class Gobuster(Tool):
    name = "gobuster"
    binary = "gobuster"
    description = "Directory/file brute forcing"

    def command(self, subject, ctx: Context):
        o = ctx.options
        return ["gobuster", "dir", "-u", subject, "-w", o["wordlist"], "-t", o.get("threads", 30),
                "-o", ctx.file("gobuster.txt"), "-q", "--no-color", "--no-error", *header_args(ctx, "-H")]

    def parse(self, subject, ctx: Context):
        path = ctx.file("gobuster.txt")
        if not path.exists():
            return []
        return suppress_catch_all(self.name, parse_gobuster(path.read_text(errors="replace"), subject),
                                  subject, ctx)


_GOBUSTER_LINE = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?")


def parse_gobuster(text: str, subject: str) -> list[Finding]:
    findings = []
    for line in text.splitlines():
        m = _GOBUSTER_LINE.match(line.strip())
        if m:
            findings.append(path_finding("gobuster", subject, join_url(subject, m.group(1)),
                                         m.group(2), m.group(3)))
    return findings


# ---------------------------------------------------------------- dirsearch
class Dirsearch(Tool):
    name = "dirsearch"
    binary = "dirsearch"
    description = "Web path scanner with built-in wordlist"

    def command(self, subject, ctx: Context):
        cmd = ["dirsearch", "-u", subject, "--format", "json", "-o", ctx.file("dirsearch.json"),
               "-q", "--no-color"]
        if ctx.options.get("wordlist"):
            cmd += ["-w", ctx.options["wordlist"]]
        if ctx.options.get("threads"):
            cmd += ["-t", ctx.options["threads"]]
        cmd += header_args(ctx, "-H")
        return cmd

    def parse(self, subject, ctx: Context):
        path = ctx.file("dirsearch.json")
        if not path.exists():
            return []
        return suppress_catch_all(self.name, parse_dirsearch_json(path.read_text(errors="replace"), subject),
                                  subject, ctx)


def parse_dirsearch_json(text: str, subject: str) -> list[Finding]:
    if not text.strip():
        return []
    data = json.loads(text)
    findings = []
    if isinstance(data.get("results"), list):  # dirsearch >= 0.4.3
        for r in data["results"]:
            findings.append(path_finding("dirsearch", subject, r.get("url", ""),
                                         r.get("status"), r.get("content-length")))
    else:  # older: {"http://host/": [{"path": ..., "status": ...}]}
        for base, rows in data.items():
            if not isinstance(rows, list):
                continue
            for r in rows:
                findings.append(path_finding("dirsearch", subject, join_url(base, r.get("path", "")),
                                             r.get("status"), r.get("content-length")))
    return findings


# ---------------------------------------------------------------- dirbuster
class DirBuster(Tool):
    name = "dirbuster"
    binary = "dirbuster"
    description = "OWASP DirBuster in headless mode (legacy; overlaps gobuster/ffuf)"

    def command(self, subject, ctx: Context):
        o = ctx.options
        return ["dirbuster", "-H", "-u", subject, "-l", o["wordlist"], "-t", o.get("threads", 20),
                "-r", ctx.file("dirbuster.txt")]

    def parse(self, subject, ctx: Context):
        path = ctx.file("dirbuster.txt")
        if not path.exists():
            return []
        return parse_dirbuster(path.read_text(errors="replace"), subject)


_DIRBUSTER_HEADER = re.compile(r"(?:Dirs|Files) found with a (\d+) respon", re.I)


def parse_dirbuster(text: str, subject: str) -> list[Finding]:
    findings, status = [], None
    for line in text.splitlines():
        line = line.strip()
        m = _DIRBUSTER_HEADER.search(line)
        if m:
            status = m.group(1)
        elif status and line.startswith("/"):
            findings.append(path_finding("dirbuster", subject, join_url(subject, line), status))
    return findings
