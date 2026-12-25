# Xscanner

One platform, one CLI and one report for 11 security scanners:

| Phase | Tools |
|---|---|
| Network discovery | nmap, masscan |
| Vulnerability scan (infra) | OpenVAS / Greenbone |
| Web vulnerabilities | nuclei, nikto, wpscan, sqlmap (intrusive, opt-in) |
| Content discovery | ffuf, gobuster, dirsearch, DirBuster |

Xscanner does **not** fork or rewrite these tools. They are written in six languages
(C, Go, Python, Perl, Ruby, Java) under different licenses, so Xscanner drives the
official builds and converts every tool's output into one findings format
(`tool, target, title, severity, location, evidence, references`).

## How a scan works

1. **Scope check.** Every target must match `[scope].allow` in `xscanner.toml`,
   or the whole scan is refused before anything runs.
2. **Network phase.** nmap, masscan and OpenVAS run in parallel on the host, IP or CIDR.
3. **Web phase.** The web services found in step 2 (http/https ports) are passed
   automatically to the web tools. A URL target skips straight to this phase.
4. **Report.** `results/<timestamp>/report.html` (filterable by severity and text)
   and `findings.json` (for CI or a dashboard). Raw output of each tool is kept in
   `results/<timestamp>/<target>/<tool>/`.

## Quick start (Docker, recommended: includes every tool)

```bash
cd 19-Xscanner
# 1. put your own systems in [scope].allow
nano xscanner.toml
# 2. build the image (Kali base, several GB, first build takes a while)
docker compose build
# 3. scan
docker compose run --rm xscanner doctor
docker compose run --rm xscanner scan 10.10.0.5 -p quick
docker compose run --rm xscanner scan https://app.example.com -p web
open results/*/report.html
```

## Local install (uses whatever tools are already on PATH)

```bash
pip install -e .
xscanner doctor
xscanner scan 127.0.0.1 --dry-run -p full
```

## Commands

```
xscanner scan TARGET... [-p PROFILE | -t tool1,tool2] [--intrusive] [--dry-run] [--fail-on high]
xscanner scan -f targets.txt -p full --intrusive
xscanner doctor            # which tools are installed
xscanner profiles          # list profiles and tools
xscanner report DIR        # rebuild report.html from findings.json
xscanner init              # write a starter xscanner.toml
```

| Profile | Tools |
|---|---|
| quick (default) | nmap, nuclei, ffuf |
| network | nmap, masscan |
| web | nuclei, nikto, ffuf, dirsearch |
| wordpress | nuclei, wpscan |
| vuln | nmap, openvas, nuclei |
| full | everything except DirBuster; sqlmap only with `--intrusive` |

DirBuster is legacy and overlaps gobuster/ffuf, so it is run only when you
name it: `-t dirbuster`. Profiles are editable in `xscanner.toml`.

`--fail-on high` makes the exit code 1 when anything high or critical is found,
so Xscanner can gate a CI/CD pipeline.

## Tool notes

- **sqlmap** sends injection payloads. It is skipped unless you pass `--intrusive`
  or set `allow_intrusive = true`. Run it against staging, not production.
- **masscan** and nmap SYN scans need raw sockets. The compose file grants
  `NET_RAW` and uses host networking.
- **wpscan** vulnerability data needs a free API token: `export WPSCAN_API_TOKEN=...`.
- **OpenVAS** needs a running Greenbone Community Edition (gvmd). Run it with
  Greenbone's official docker compose, mount the gvmd socket into the Xscanner
  container (see the comment in `docker-compose.yml`), and set `GVM_USERNAME` /
  `GVM_PASSWORD`. Xscanner creates the target and task, waits, and imports the report.
- **Content discovery** (ffuf, gobuster, dirsearch) is filtered for catch-all /
  soft-404 behaviour: before trusting hits, Xscanner requests a few random
  non-existent paths. SPAs and catch-all routers answer every path with the same
  `200`, which would otherwise report every wordlist entry (`/.git`, `/admin`, …)
  as a Medium finding. Matching hits are dropped and replaced by one low-severity
  "Catch-all / soft-404" finding. Disable per tool with `catch_all = false`.
- Every tool accepts `timeout` and `extra_args` under `[tools.<name>]`.

## Adding a tool

Create a class in `xscanner/tools/` that subclasses `Tool`, implement
`command()` (build the CLI call) and `parse()` (turn its output into `Finding`s),
and register it in `xscanner/tools/__init__.py`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Legal

Only scan systems your organization owns or has written permission to test.
The scope list exists to enforce that.
