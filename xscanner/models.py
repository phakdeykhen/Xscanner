"""Common data model shared by every scanner plugin."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_ALIASES = {
    "informational": "info",
    "unknown": "info",
    "none": "info",
    "log": "info",
    "moderate": "medium",
    "important": "high",
}


def norm_severity(value) -> str:
    v = str(value or "info").strip().lower()
    v = _ALIASES.get(v, v)
    return v if v in SEV_RANK else "info"


def cvss_to_severity(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "info"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


@dataclass
class Target:
    raw: str
    host: str
    url: str | None = None

    @classmethod
    def parse(cls, raw: str) -> "Target":
        raw = raw.strip()
        if not raw:
            raise ValueError("empty target")
        if "://" in raw:
            p = urlparse(raw)
            if p.scheme not in ("http", "https") or not p.hostname:
                raise ValueError(f"invalid URL target: {raw}")
            return cls(raw=raw, host=p.hostname, url=raw.rstrip("/"))
        host = raw.rstrip("/")
        m = re.fullmatch(r"([^:/\s]+):(\d{1,5})", host)  # host:port (not IPv6) -> web URL
        if m:
            scheme = "https" if m.group(2) in ("443", "8443", "9443") else "http"
            return cls(raw=raw, host=m.group(1), url=f"{scheme}://{host}")
        return cls(raw=raw, host=host)

    @property
    def is_range(self) -> bool:
        if "/" not in self.host:
            return False
        try:
            ipaddress.ip_network(self.host, strict=False)
            return True
        except ValueError:
            return False

    @property
    def slug(self) -> str:
        return slugify(self.raw)


def slugify(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:120] or "target"


@dataclass
class Finding:
    tool: str
    target: str
    title: str
    severity: str = "info"
    description: str = ""
    location: str = ""
    evidence: str = ""
    references: list[str] = field(default_factory=list)
    # Set when the finding is a web service; the engine feeds it to the web tools.
    service_url: str | None = None

    def __post_init__(self):
        self.severity = norm_severity(self.severity)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ToolRun:
    tool: str
    target: str
    command: list[str]
    status: str  # ok | error | timeout | missing | dry-run | skipped
    returncode: int | None = None
    duration: float = 0.0
    message: str = ""
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = len(self.findings)
        return d
