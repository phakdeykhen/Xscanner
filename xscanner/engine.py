"""Scan pipeline: scope check -> network phase -> web phase -> normalized report."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .models import SEV_RANK, Finding, Target, ToolRun, slugify
from .report import write_reports
from .scope import Scope, ScopeError
from .tools import REGISTRY, Context, Tool


@dataclass
class ScanResult:
    outdir: Path
    runs: list[ToolRun] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.runs for f in r.findings]

    def max_severity(self) -> int:
        return max((SEV_RANK[f.severity] for f in self.findings), default=-1)


class Engine:
    def __init__(self, config: dict, dry_run: bool = False, intrusive: bool = False, log=print):
        self.config = config
        self.dry_run = dry_run
        self.intrusive = intrusive or bool(config["general"].get("allow_intrusive"))
        self.log = log
        self.scope = Scope(config["scope"].get("allow", []))
        self._overrides: dict = {}
        self._request_overrides: dict = {}

    def select_tools(self, profile: str | None, tools: list[str] | None) -> list[Tool]:
        if tools:
            names = tools
        else:
            profile = profile or self.config["general"].get("default_profile", "quick")
            if profile not in self.config["profiles"]:
                raise ValueError(f"unknown profile '{profile}'. Choose: {', '.join(self.config['profiles'])}")
            names = self.config["profiles"][profile]
        unknown = [n for n in names if n not in REGISTRY]
        if unknown:
            raise ValueError(f"unknown tool(s): {', '.join(unknown)}. Known: {', '.join(REGISTRY)}")
        selected = []
        for n in dict.fromkeys(names):
            tool = REGISTRY[n]
            if tool.intrusive and not self.intrusive:
                self.log(f"[!] skipping {n}: intrusive tool, pass --intrusive or set allow_intrusive")
                continue
            selected.append(tool)
        return selected

    def _ctx(self, outdir: Path, tool: Tool) -> Context:
        opts = dict(self.config["tools"].get(tool.name, {}))
        opts.update(self._overrides.get(tool.name, {}))      # per-profile tweaks
        opts.update(self._request_overrides.get("*", {}))    # headers for every web tool
        opts.update(self._request_overrides.get(tool.name, {}))
        # Mask auth-header values (tokens) wherever the command is shown or logged.
        secrets = [part.split(":", 1)[1].strip() for part in opts.get("headers", []) if ":" in str(part)]
        return Context(outdir=outdir, options=opts, dry_run=self.dry_run, secrets=secrets)

    def _run(self, job: tuple[Tool, str, Path]) -> ToolRun:
        tool, subject, outdir = job
        self.log(f"[>] {tool.name:<10} {subject}")
        run = tool.execute(subject, self._ctx(outdir, tool))
        extra = f" - {run.message}" if run.message else ""
        self.log(f"[{'+' if run.status in ('ok', 'dry-run') else '-'}] {tool.name:<10} {subject} "
                 f"{run.status} ({run.duration}s, {len(run.findings)} findings){extra}")
        if self.dry_run:
            self.log("      $ " + " ".join(run.command))
        return run

    def _parallel(self, jobs) -> list[ToolRun]:
        workers = max(1, int(self.config["general"].get("max_workers", 4)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(self._run, jobs))

    def scan(self, raw_targets: list[str], profile: str | None = None,
             tools: list[str] | None = None, outdir: str | Path | None = None,
             tool_overrides: dict | None = None) -> ScanResult:
        targets = [Target.parse(t) for t in raw_targets]
        for t in targets:  # validate everything before touching anything
            self.scope.check(t)
        selected = self.select_tools(profile, tools)
        if not selected:
            raise ValueError("no tools selected")
        active = profile if not tools else None
        self._overrides = self.config.get("profile_tools", {}).get(active, {}) if active else {}
        self._request_overrides = tool_overrides or {}

        base = Path(outdir or self.config["general"].get("output_dir", "results")).resolve()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        folder, n = base / stamp, 1
        while folder.exists():
            n += 1
            folder = base / f"{stamp}-{n}"
        result = ScanResult(outdir=folder)
        network = [t for t in selected if t.kind == "network"]
        web = [t for t in selected if t.kind == "web"]
        started = time.time()

        for target in targets:
            tdir = result.outdir / target.slug
            self.log(f"\n=== {target.raw} ===")
            net_runs = []
            if network:
                net_runs = self._parallel([(t, target.host, tdir / t.name) for t in network])
                result.runs += net_runs

            if not web:
                continue
            urls = self._web_urls(target, net_runs)
            if not urls:
                self.log("[i] no web services found; web tools skipped")
                continue
            jobs = []
            for url in urls:
                sub = slugify(urlparse(url).netloc) if len(urls) > 1 else ""
                for t in web:
                    jobs.append((t, url, tdir / t.name / sub if sub else tdir / t.name))
            result.runs += self._parallel(jobs)

        meta = {"targets": raw_targets, "tools": [t.name for t in selected], "profile": profile,
                "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
                "duration": round(time.time() - started, 1), "dry_run": self.dry_run}
        if not self.dry_run:
            write_reports(result.outdir, meta, result.runs)
        return result

    def _web_urls(self, target: Target, net_runs: list[ToolRun]) -> list[str]:
        if target.url:
            return [target.url]
        discovered = [f.service_url for r in net_runs for f in r.findings if f.service_url]
        if discovered:
            urls = []
            for u in dict.fromkeys(u.rstrip("/") for u in discovered):
                try:
                    self.scope.check(Target.parse(u))
                    urls.append(u)
                except (ScopeError, ValueError):
                    self.log(f"[!] {u} discovered but outside scope; not scanned")
            return urls
        discovery_ran = any(r.status == "ok" for r in net_runs)
        if discovery_ran or target.is_range:
            return []
        # No port discovery available: assume a plain web server on the host.
        return [f"http://{target.host}"]


def load_runs(outdir: Path) -> tuple[dict, list[ToolRun]]:
    data = json.loads((outdir / "findings.json").read_text())
    runs = []
    for r in data["runs"]:
        run = ToolRun(**{k: v for k, v in r.items() if k != "findings"})
        run.findings = [Finding(**f) for f in data["findings"] if f["tool"] == run.tool and f["target"] == run.target]
        runs.append(run)
    return data["meta"], runs
