"""Xscanner command line: one entry point for every scanner."""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import __version__
from .config import load_config
from .engine import Engine, load_runs
from .models import SEV_RANK, SEVERITIES
from .report import write_reports
from .scope import ScopeError
from .tools import REGISTRY

SAMPLE_CONFIG = Path(__file__).with_name("xscanner.sample.toml")


def _config_path(arg: str | None) -> str | None:
    if arg:
        return arg
    return "xscanner.toml" if Path("xscanner.toml").exists() else None


def cmd_scan(args) -> int:
    cfg = load_config(_config_path(args.config))
    if args.scope:
        cfg["scope"]["allow"] = list(cfg["scope"].get("allow", [])) + args.scope
    if args.workers:
        cfg["general"]["max_workers"] = args.workers
    targets = list(args.targets)
    if args.targets_file:
        targets += [l.strip() for l in Path(args.targets_file).read_text().splitlines()
                    if l.strip() and not l.startswith("#")]
    if not targets:
        print("error: give at least one target", file=sys.stderr)
        return 2
    tools = [t.strip() for t in args.tools.split(",")] if args.tools else None
    engine = Engine(cfg, dry_run=args.dry_run, intrusive=args.intrusive)
    try:
        result = engine.scan(targets, profile=args.profile, tools=tools, outdir=args.output)
    except (ScopeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        print("\nDry run: nothing was executed.")
        return 0
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in reversed(SEVERITIES)}
    print("\nSummary: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    bad = [r for r in result.runs if r.status not in ("ok",)]
    if bad:
        print(f"Warning: {len(bad)} of {len(result.runs)} tool runs did not complete: "
              + ", ".join(f"{r.tool}={r.status}" for r in bad))
    print(f"Report:  {result.outdir / 'report.html'}")
    print(f"JSON:    {result.outdir / 'findings.json'}")
    if args.ai or cfg.get("ai", {}).get("enabled"):
        _run_ai(cfg, {"targets": targets, "profile": args.profile}, result.runs, result.outdir)
    if args.fail_on and result.max_severity() >= SEV_RANK[args.fail_on]:
        return 1
    return 0


def _run_ai(cfg: dict, meta: dict, runs, outdir: Path) -> None:
    """Hand the findings to the configured model and save its report."""
    from . import ai
    print("\n[>] ai         analyzing findings ...")
    report = ai.analyze(meta, runs, cfg.get("ai", {}))
    path = Path(outdir) / "ai_report.md"
    path.write_text(report)
    print(f"AI report: {path}")


def cmd_ai(args) -> int:
    cfg = load_config(_config_path(args.config))
    outdir = Path(args.results)
    meta, runs = load_runs(outdir)
    _run_ai(cfg, meta, runs, outdir)
    return 0


def cmd_doctor(args) -> int:
    missing = 0
    print(f"{'tool':<11}{'kind':<9}{'status':<10}path")
    for name, tool in REGISTRY.items():
        path = shutil.which(tool.binary)
        missing += path is None
        flag = " (intrusive)" if tool.intrusive else ""
        print(f"{name:<11}{tool.kind:<9}{'ok' if path else 'MISSING':<10}{path or tool.binary + ' not in PATH'}{flag}")
    if missing:
        print(f"\n{missing} tool(s) missing. Use the Docker image (see README) to get all of them.")
    return 0


def cmd_profiles(args) -> int:
    cfg = load_config(_config_path(args.config))
    for name, tools in cfg["profiles"].items():
        print(f"{name:<11}{', '.join(tools)}")
    print("\nTools:")
    for name, tool in REGISTRY.items():
        print(f"  {name:<11}{tool.description}")
    return 0


def cmd_report(args) -> int:
    outdir = Path(args.results)
    meta, runs = load_runs(outdir)
    write_reports(outdir, meta, runs)
    print(f"Report: {outdir / 'report.html'}")
    return 0


def cmd_init(args) -> int:
    dest = Path(args.path)
    if dest.exists() and not args.force:
        print(f"{dest} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    dest.write_text(SAMPLE_CONFIG.read_text())
    print(f"Wrote {dest}. Add your authorized targets to [scope].allow.")
    return 0


def cmd_web(args) -> int:
    from .web import serve
    serve()
    return 0


def cmd_hash_password(args) -> int:
    import getpass

    from .web import hash_password
    pw = getpass.getpass("New password: ")
    if len(pw) < 12:
        print("Use at least 12 characters.", file=sys.stderr)
        return 1
    if pw != getpass.getpass("Repeat: "):
        print("Passwords do not match.", file=sys.stderr)
        return 1
    print(hash_password(pw))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="xscanner", description="Unified security scanning platform")
    p.add_argument("--version", action="version", version=f"xscanner {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan one or more authorized targets")
    s.add_argument("targets", nargs="*", help="host, IP, CIDR or http(s) URL")
    s.add_argument("-f", "--targets-file", help="file with one target per line")
    s.add_argument("-p", "--profile", help="quick, network, web, wordpress, vuln, full (default: quick)")
    s.add_argument("-t", "--tools", help="comma-separated tool list; overrides --profile")
    s.add_argument("-c", "--config", help="config file (default: ./xscanner.toml)")
    s.add_argument("-o", "--output", help="output directory (default: results)")
    s.add_argument("-w", "--workers", type=int, help="tools to run in parallel")
    s.add_argument("--scope", action="append", help="extra authorized scope entry (repeatable)")
    s.add_argument("--intrusive", action="store_true", help="allow intrusive tools such as sqlmap")
    s.add_argument("--ai", action="store_true", help="after the scan, have the AI model triage the findings")
    s.add_argument("--dry-run", action="store_true", help="print the commands without running them")
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if a finding reaches this severity (CI)")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("doctor", help="check which scanners are installed")
    d.set_defaults(func=cmd_doctor)

    pr = sub.add_parser("profiles", help="list scan profiles and tools")
    pr.add_argument("-c", "--config")
    pr.set_defaults(func=cmd_profiles)

    r = sub.add_parser("report", help="rebuild report.html from a results folder")
    r.add_argument("results")
    r.set_defaults(func=cmd_report)

    a = sub.add_parser("ai", help="AI-triage the findings in a results folder (writes ai_report.md)")
    a.add_argument("results")
    a.add_argument("-c", "--config")
    a.set_defaults(func=cmd_ai)

    i = sub.add_parser("init", help="write a starter xscanner.toml")
    i.add_argument("path", nargs="?", default="xscanner.toml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)
    w = sub.add_parser("web", help="run the web interface (settings via XSCANNER_* env vars)")
    w.set_defaults(func=cmd_web)

    h = sub.add_parser("hash-password", help="create XSCANNER_PASSWORD_HASH for the web login")
    h.set_defaults(func=cmd_hash_password)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
