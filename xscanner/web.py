"""Xscanner web interface (standard library only).

Meant to run behind a reverse proxy (Caddy) under a path prefix, e.g. /xscanner.
Settings come from environment variables:
  XSCANNER_BASE_PATH      URL prefix                      (default /xscanner)
  XSCANNER_BIND / _PORT   listen address                  (default 127.0.0.1:8095)
  XSCANNER_DATA           jobs and results folder         (default ./data)
  XSCANNER_CONFIG         xscanner.toml path              (default ./xscanner.toml)
  XSCANNER_USER           login name                      (default admin)
  XSCANNER_PASSWORD_HASH  from `xscanner hash-password`   (required)
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import queue
import re
import secrets
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from .config import load_config
from .engine import Engine
from .models import SEVERITIES, Target
from .scope import ScopeError
from .tools import REGISTRY

e = html.escape
JOB_ID = re.compile(r"^[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$")

# Per-scan speed. Each preset overrides the rate/concurrency options of the tools
# that drive load; "normal" keeps whatever xscanner.toml configures.
SPEED_PRESETS = {
    "gentle": {"nuclei": {"rate_limit": 10}, "ffuf": {"threads": 2, "rate": 5},
               "gobuster": {"threads": 2}, "dirsearch": {"threads": 2},
               "nmap": {"timing": "2"}, "masscan": {"rate": 100}},
    "normal": {},
    "fast": {"nuclei": {"rate_limit": 150}, "ffuf": {"threads": 40, "rate": 0},
             "gobuster": {"threads": 40}, "dirsearch": {"threads": 20},
             "nmap": {"timing": "4"}, "masscan": {"rate": 2000}},
}
SPEED_LABELS = {"gentle": "Gentle - for live / production sites",
                "normal": "Normal - balanced (default)",
                "fast": "Fast - for staging / test only"}
SESSION_TTL = 8 * 3600
MAX_BODY = 64 * 1024


# ------------------------------------------------------------------ passwords
def hash_password(password: str, iterations: int = 390_000) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------- scope
def valid_scope_entry(value: str) -> str:
    """Return a cleaned scope entry, or raise ValueError. Accepts IP, CIDR,
    hostname and wildcard (*.example.com)."""
    import ipaddress

    v = value.strip().lower()
    if not v or len(v) > 253 or any(c.isspace() for c in v):
        raise ValueError("Enter a single domain, IP or CIDR.")
    if "://" in v or "/" in v.split("/")[0] and not _looks_like_cidr(v):
        v = v.split("://")[-1].split("/")[0]  # tolerate a pasted URL
    try:
        ipaddress.ip_network(v, strict=False)
        return v
    except ValueError:
        pass
    host = v[2:] if v.startswith("*.") else v
    if re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+", host):
        return v
    raise ValueError(f"'{value}' is not a valid domain, IP or CIDR.")


def _looks_like_cidr(v: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_network(v, strict=False)
        return True
    except ValueError:
        return False


class ScopeStore:
    """User-managed allow-list, persisted in the data folder and merged with the
    fixed scope from xscanner.toml. Each entry records who added it and when."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.entries: list[dict] = []
        if path.exists():
            try:
                self.entries = json.loads(path.read_text()).get("entries", [])
            except (json.JSONDecodeError, OSError):
                self.entries = []

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"entries": self.entries}, indent=2))
        tmp.replace(self.path)

    def values(self) -> list[str]:
        return [e["value"] for e in self.entries]

    def add(self, value: str, user: str, note: str = "") -> None:
        clean = valid_scope_entry(value)
        with self.lock:
            if clean in self.values():
                raise ValueError(f"{clean} is already in the list.")
            if len(self.entries) >= 500:
                raise ValueError("Scope list is full (500).")
            self.entries.append({"value": clean, "added_by": user, "note": note.strip()[:200],
                                 "added_at": time.strftime("%Y-%m-%d %H:%M:%S")})
            self.entries.sort(key=lambda e: e["value"])
            self._save()

    def remove(self, value: str) -> None:
        with self.lock:
            self.entries = [e for e in self.entries if e["value"] != value]
            self._save()


# ----------------------------------------------------------------------- jobs
class JobManager:
    """Runs one scan at a time so the host is never overloaded."""

    def __init__(self, data_dir: Path, config_path: str | None):
        self.dir = data_dir / "jobs"
        self.results = data_dir / "results"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.results.mkdir(parents=True, exist_ok=True)
        self.config_path = config_path
        self.scope_store = ScopeStore(data_dir / "scope.json")
        self.headers: dict[str, list[str]] = {}  # job_id -> auth headers, memory only
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.queue: queue.Queue[str] = queue.Queue()
        for f in self.dir.glob("*.json"):
            job = json.loads(f.read_text())
            if job["status"] in ("queued", "running"):
                job["status"], job["error"] = "interrupted", "Xscanner restarted during this scan"
                self._save(job)
            self.jobs[job["id"]] = job
        threading.Thread(target=self._worker, daemon=True).start()

    def config(self) -> dict:
        cfg = load_config(self.config_path)  # re-read so edits apply without a restart
        fixed = cfg["scope"].get("allow", [])
        cfg["scope"]["allow"] = list(dict.fromkeys(list(fixed) + self.scope_store.values()))
        cfg["scope"]["_fixed"] = list(fixed)  # so the UI can show which entries it may not remove
        return cfg

    def _save(self, job: dict) -> None:
        tmp = self.dir / f"{job['id']}.tmp"
        tmp.write_text(json.dumps(job, indent=2))
        tmp.replace(self.dir / f"{job['id']}.json")

    def submit(self, targets: list[str], profile: str | None, tools: list[str] | None,
               intrusive: bool, user: str, headers: list[str] | None = None,
               speed: str = "normal") -> dict:
        cfg = self.config()
        engine = Engine(cfg, dry_run=True, intrusive=intrusive, log=lambda *_: None)
        for t in targets:  # fail fast in the browser instead of later in the log
            engine.scope.check(Target.parse(t))
        engine.select_tools(profile, tools)
        if speed not in SPEED_PRESETS:
            raise ValueError(f"unknown speed '{speed}'")
        job = {"id": time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3), "targets": targets,
               "profile": None if tools else profile, "tools": tools, "intrusive": intrusive,
               "user": user, "status": "queued", "created": time.strftime("%Y-%m-%d %H:%M:%S"),
               "started": None, "finished": None, "log": [], "result_dir": None, "counts": {},
               "error": "", "auth": bool(headers), "speed": speed}
        with self.lock:
            self.jobs[job["id"]] = job
            # Auth tokens are kept in memory only, never written to disk.
            self.headers[job["id"]] = list(headers or [])
            self._save(job)
        self.queue.put(job["id"])
        return job

    def _worker(self) -> None:
        while True:
            job = self.jobs[self.queue.get()]
            job["status"], job["started"] = "running", time.strftime("%Y-%m-%d %H:%M:%S")
            self._save(job)

            def log(line, job=job):
                job["log"].append(str(line))
                if len(job["log"]) % 5 == 0:
                    self._save(job)
            try:
                engine = Engine(self.config(), intrusive=job["intrusive"], log=log)
                headers = self.headers.pop(job["id"], [])
                overrides = {t: dict(o) for t, o in SPEED_PRESETS.get(job.get("speed", "normal"), {}).items()}
                if headers:
                    overrides["*"] = {"headers": headers}
                result = engine.scan(job["targets"], profile=job["profile"], tools=job["tools"],
                                     outdir=self.results / job["id"], tool_overrides=overrides or None)
                job["result_dir"] = str(result.outdir)
                job["counts"] = {s: sum(f.severity == s for f in result.findings) for s in SEVERITIES}
                bad = [f"{r.tool}={r.status}" for r in result.runs if r.status != "ok"]
                job["error"] = ("Some tools did not complete: " + ", ".join(bad)) if bad else ""
                job["status"] = "done"
            except Exception as exc:
                job["status"], job["error"] = "failed", str(exc)
            job["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
            self._save(job)

    def get(self, job_id: str) -> dict | None:
        return self.jobs.get(job_id) if JOB_ID.match(job_id or "") else None

    def listing(self) -> list[dict]:
        return sorted(self.jobs.values(), key=lambda j: j["id"], reverse=True)


# -------------------------------------------------------------------- pages
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2128;--muted:#59636e;--line:#e3e6ea;--accent:#1f6feb}
@media (prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--ink:#e6e9ed;--muted:#9aa4af;--line:#2a3038;--accent:#4c8dff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 24px;border-bottom:1px solid var(--line);background:var(--card)}
header a{color:var(--ink);text-decoration:none;font-weight:600;font-size:16px}
.navlink{font-weight:500 !important;font-size:14px !important;color:var(--muted) !important}
main{max-width:1100px;margin:0 auto;padding:24px}h2{font-size:16px;margin:28px 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}
label{display:block;font-weight:600;margin:12px 0 4px}textarea,input[type=text],input[type=password],select{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);font:inherit}
textarea{min-height:80px;font-family:ui-monospace,Menlo,monospace}
button{background:var(--accent);color:#fff;border:0;border-radius:6px;padding:8px 16px;font:inherit;font-weight:600;cursor:pointer}
button.link{background:none;color:var(--muted);padding:0;font-weight:400}
.tools{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:4px 16px;font-weight:400}
.tools label{font-weight:400;margin:0}.muted{color:var(--muted)}.warn{color:#b42318}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);text-transform:uppercase}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
.st{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:var(--line)}
.st-done{background:#1a7f37;color:#fff}.st-running{background:var(--accent);color:#fff}.st-failed,.st-interrupted{background:#b42318;color:#fff}
.n{display:inline-block;min-width:22px;text-align:center;border-radius:4px;color:#fff;font-size:12px;margin-right:2px}
pre{white-space:pre-wrap;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;font-size:12px;max-height:520px;overflow:auto}
.error{background:#fde8e8;color:#8a1c1c;border-radius:6px;padding:8px 12px;margin-bottom:12px}
.login{max-width:340px;margin:12vh auto}
"""
SEV_COLORS = {"critical": "#b42318", "high": "#d9480f", "medium": "#b08800", "low": "#1f6feb", "info": "#6e7781"}


def page(base: str, title: str, body: str, session: dict | None = None, refresh: int = 0) -> str:
    nav = ""
    if session:
        nav = (f'<div style="display:flex;align-items:center;gap:16px">'
               f'<a href="{base}/" class="navlink">Scans</a><a href="{base}/scope" class="navlink">Scope</a>'
               f'<form method="post" action="{base}/logout"><input type="hidden" name="csrf" '
               f'value="{e(session["csrf"])}"><span class="muted">{e(session["user"])}</span> '
               f'&nbsp;<button class="link">Log out</button></form></div>')
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">{meta}'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} - Xscanner</title>'
            f'<style>{CSS}</style></head><body><header><a href="{base}/">Xscanner</a>{nav}</header>'
            f'<main>{body}</main></body></html>')


def counts_html(counts: dict) -> str:
    return "".join(f'<span class="n" style="background:{SEV_COLORS[s]}" title="{s}">{counts.get(s, 0)}</span>'
                   for s in reversed(SEVERITIES)) if counts else ""


# ------------------------------------------------------------------- server
class App:
    def __init__(self):
        self.base = "/" + os.environ.get("XSCANNER_BASE_PATH", "/xscanner").strip("/")
        if self.base == "/":
            self.base = ""
        self.user = os.environ.get("XSCANNER_USER", "admin")
        self.password_hash = os.environ.get("XSCANNER_PASSWORD_HASH", "")
        if not self.password_hash.startswith("pbkdf2_sha256$"):
            raise SystemExit("XSCANNER_PASSWORD_HASH is not set. Create one with: xscanner hash-password")
        config = os.environ.get("XSCANNER_CONFIG", "xscanner.toml")
        self.jobs = JobManager(Path(os.environ.get("XSCANNER_DATA", "data")).resolve(),
                               config if Path(config).exists() else None)
        self.sessions: dict[str, dict] = {}
        self.failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    # sessions
    def new_session(self) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = time.time()
            for t in [t for t, s in self.sessions.items() if s["expires"] < now]:
                del self.sessions[t]
            self.sessions[token] = {"user": self.user, "csrf": secrets.token_urlsafe(24),
                                    "expires": now + SESSION_TTL}
        return token

    def session(self, token: str | None) -> dict | None:
        s = self.sessions.get(token or "")
        return s if s and s["expires"] > time.time() else None

    def throttled(self, ip: str) -> bool:
        now = time.time()
        recent = [t for t in self.failures.get(ip, []) if now - t < 900]
        self.failures[ip] = recent
        return len(recent) >= 5

    def failed(self, ip: str) -> None:
        self.failures.setdefault(ip, []).append(time.time())


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Xscanner"
        sys_version = ""

        def log_message(self, fmt, *args):  # one compact line, no query strings or secrets
            print(f"{self.client_ip()} {self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}",
                  flush=True)

        # helpers
        def client_ip(self) -> str:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd and self.client_address[0] in ("127.0.0.1", "::1"):
                return fwd.split(",")[0].strip()
            return self.client_address[0]

        def send(self, status: int, body: str | bytes, ctype="text/html; charset=utf-8", headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                             "img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def redirect(self, location: str, headers=None):
            self.send(303, "", headers={"Location": location, **(headers or {})})

        def cookie_token(self) -> str | None:
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return c["xs_session"].value if "xs_session" in c else None

        def form(self) -> dict[str, list[str]]:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("request too large")
            return parse_qs(self.rfile.read(length).decode(errors="replace"), keep_blank_values=True)

        def route(self) -> str | None:
            path = self.path.split("?")[0]
            if app.base and path == app.base:
                return ""
            if not path.startswith(app.base + "/"):
                return None
            return path[len(app.base):]

        # GET
        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            r = self.route()
            if r is None:
                return self.send(404, "Not found", "text/plain")
            if r == "/healthz":
                return self.send(200, "ok", "text/plain")
            if r == "":
                return self.redirect(app.base + "/")
            s = app.session(self.cookie_token())
            if r == "/login":
                return self.send(200, self.login_page())
            if not s:
                return self.redirect(app.base + "/login")
            if r in ("/", "/scans"):  # /scans is where a refused form lands; never show it as a scan
                return self.send(200, self.dashboard(s)) if r == "/" else self.redirect(app.base + "/")
            if r == "/scope":
                return self.send(200, self.scope_page(s))
            m = re.fullmatch(r"/scans/([^/]+)(/report|/findings\.json)?", r)
            job = app.jobs.get(m.group(1)) if m else None
            if not job:
                return self.send(404, page(app.base, "Not found", "<p>Scan not found.</p>", s))
            if m.group(2) and job.get("result_dir"):
                name = "report.html" if m.group(2) == "/report" else "findings.json"
                f = Path(job["result_dir"]) / name
                if f.exists():
                    return self.send(200, f.read_bytes(),
                                     "text/html; charset=utf-8" if name.endswith("html") else "application/json")
                return self.send(404, "Report not available", "text/plain")
            return self.send(200, self.job_page(job, s))

        # POST
        def do_POST(self):
            r = self.route()
            if r is None:
                return self.send(404, "Not found", "text/plain")
            try:
                data = self.form()
            except ValueError:
                return self.send(413, "Too large", "text/plain")
            field = lambda k: (data.get(k) or [""])[0]  # noqa: E731

            if r == "/login":
                ip = self.client_ip()
                if app.throttled(ip):
                    return self.send(429, self.login_page("Too many failed attempts. Try again in 15 minutes."))
                ok_user = hmac.compare_digest(field("username"), app.user)
                if ok_user & verify_password(field("password"), app.password_hash):
                    token = app.new_session()
                    cookie = (f"xs_session={token}; Path={app.base or '/'}; HttpOnly; SameSite=Strict; "
                              f"Max-Age={SESSION_TTL}" + ("; Secure" if os.environ.get("XSCANNER_SECURE_COOKIE") == "1" else ""))
                    return self.redirect(app.base + "/", {"Set-Cookie": cookie})
                app.failed(ip)
                print(f"login failed from {ip}", flush=True)
                return self.send(401, self.login_page("Wrong username or password."))

            s = app.session(self.cookie_token())
            if not s:
                return self.redirect(app.base + "/login")
            if not hmac.compare_digest(field("csrf"), s["csrf"]):
                return self.send(403, "Invalid form token; reload the page.", "text/plain")

            if r == "/logout":
                app.sessions.pop(self.cookie_token(), None)
                return self.redirect(app.base + "/login",
                                     {"Set-Cookie": f"xs_session=; Path={app.base or '/'}; Max-Age=0"})
            if r == "/scans":
                targets = [t.strip() for t in field("targets").splitlines() if t.strip()]
                tools = [t for t in data.get("tools", []) if t in REGISTRY] or None
                headers = [h.strip() for h in field("headers").splitlines() if h.strip()]
                try:
                    if not targets:
                        raise ValueError("Enter at least one target.")
                    if len(targets) > 20:
                        raise ValueError("At most 20 targets per scan.")
                    if len(headers) > 20:
                        raise ValueError("At most 20 header lines.")
                    for h in headers:
                        if ":" not in h:
                            raise ValueError(f"Header '{h}' must be in the form  Name: value")
                    job = app.jobs.submit(targets, field("profile") or None, tools,
                                          field("intrusive") == "1", s["user"], headers,
                                          field("speed") or "normal")
                except (ScopeError, ValueError) as exc:
                    return self.send(400, self.dashboard(s, error=str(exc), targets=field("targets"),
                                                         headers=field("headers")))
                return self.redirect(f"{app.base}/scans/{job['id']}")
            if r == "/scope/add":
                try:
                    if field("confirm") != "1":
                        raise ValueError("Tick the box to confirm you are allowed to scan this target.")
                    app.jobs.scope_store.add(field("value"), s["user"], field("note"))
                except ValueError as exc:
                    return self.send(400, self.scope_page(s, error=str(exc), value=field("value"), note=field("note")))
                return self.redirect(app.base + "/scope")
            if r == "/scope/remove":
                if field("value") not in app.jobs.config()["scope"].get("_fixed", []):
                    app.jobs.scope_store.remove(field("value"))
                return self.redirect(app.base + "/scope")
            return self.send(404, "Not found", "text/plain")

        # views
        def login_page(self, error: str = "") -> str:
            err = f'<div class="error">{e(error)}</div>' if error else ""
            return page(app.base, "Log in", f"""<div class="login card"><h2 style="margin-top:0">Log in</h2>{err}
<form method="post" action="{app.base}/login"><label>Username</label><input type="text" name="username" autocomplete="username" required>
<label>Password</label><input type="password" name="password" autocomplete="current-password" required>
<p><button>Log in</button></p></form></div>""")

        def dashboard(self, s: dict, error: str = "", targets: str = "", headers: str = "") -> str:
            cfg = app.jobs.config()
            default = cfg["general"].get("default_profile", "quick")
            profiles = "".join(
                f'<option value="{e(p)}"{" selected" if p == default else ""}>{e(p)} - {e(", ".join(t))}</option>'
                for p, t in cfg["profiles"].items())
            speeds = "".join(
                f'<option value="{e(k)}"{" selected" if k == "normal" else ""}>{e(SPEED_LABELS[k])}</option>'
                for k in SPEED_PRESETS)
            tools = "".join(
                f'<label><input type="checkbox" name="tools" value="{n}"{"" if t.available() else " disabled"}> {n}'
                f'{" <span class=muted>(not installed)</span>" if not t.available() else ""}'
                f'{" <span class=warn>(intrusive)</span>" if t.intrusive else ""}</label>'
                for n, t in REGISTRY.items())
            allow = cfg["scope"].get("allow", [])
            scope = ", ".join(allow) if allow else "nothing yet"
            rows = "".join(
                f'<tr><td class="mono"><a href="{app.base}/scans/{j["id"]}">{e(j["created"])}</a></td>'
                f'<td class="mono">{e(", ".join(j["targets"]))}</td>'
                f'<td>{e(j["profile"] or ", ".join(j["tools"] or []))}</td>'
                f'<td><span class="st st-{e(j["status"])}">{e(j["status"])}</span></td>'
                f'<td>{counts_html(j["counts"])}</td>'
                f'<td>{f"""<a href="{app.base}/scans/{j["id"]}/report">report</a>""" if j.get("result_dir") else ""}</td></tr>'
                for j in app.jobs.listing())
            err = f'<div class="error">{e(error)}</div>' if error else ""
            # no auto-refresh while an error is shown, or the message would vanish
            refresh = 0 if error else 10 if any(j["status"] in ("queued", "running") for j in app.jobs.jobs.values()) else 0
            body = f"""<div class="card"><h2 style="margin-top:0">New scan</h2>{err}
<form method="post" action="{app.base}/scans"><input type="hidden" name="csrf" value="{e(s['csrf'])}">
<label>Targets <span class="muted">(one per line: host, IP, CIDR, host:port or http(s) URL)</span></label>
<textarea name="targets" required placeholder="https://scanme.servicelogi.com">{e(targets)}</textarea>
<p class="muted">Allowed scope: <span class="mono">{e(scope)}</span> &middot; <a href="{app.base}/scope">add a site</a></p>
<label>Profile</label><select name="profile">{profiles}</select>
<p class="muted">api, owasp, secrets and database look for specific weaknesses; quick/web are general.</p>
<label>Speed</label><select name="speed">{speeds}</select>
<p class="muted">Gentle sends fewer requests per second, so a live app keeps serving users; Fast is for staging.</p>
<label>Or pick tools <span class="muted">(overrides the profile)</span></label><div class="tools">{tools}</div>
<label>Auth headers <span class="muted">(optional, one per line, e.g. for a logged-in API)</span></label>
<textarea name="headers" placeholder="Authorization: Bearer eyJ...&#10;X-API-Key: ...">{e(headers)}</textarea>
<p class="muted">Sent with every web request. Kept in memory only and hidden from the saved report.</p>
<label><input type="checkbox" name="intrusive" value="1"> Allow intrusive tools (sqlmap sends real attack payloads; use on staging only)</label>
<p><button>Start scan</button> <span class="muted">Scans run one at a time.</span></p></form></div>
<h2>Scans</h2><table><thead><tr><th>Started</th><th>Targets</th><th>Profile / tools</th><th>Status</th><th>Findings</th><th></th></tr></thead>
<tbody>{rows or '<tr><td colspan="6" class="muted">No scans yet.</td></tr>'}</tbody></table>"""
            return page(app.base, "Scans", body, s, refresh)

        def scope_page(self, s: dict, error: str = "", value: str = "", note: str = "") -> str:
            cfg = app.jobs.config()
            fixed = set(cfg["scope"].get("_fixed", []))
            entries = app.jobs.scope_store.entries
            frows = "".join(
                f'<tr><td class="mono">{e(v)}</td><td colspan="3" class="muted">from xscanner.toml (fixed)</td>'
                f'<td></td></tr>' for v in sorted(fixed))
            urows = "".join(
                f'<tr><td class="mono">{e(en["value"])}</td><td>{e(en.get("added_by", ""))}</td>'
                f'<td class="mono">{e(en.get("added_at", ""))}</td><td>{e(en.get("note", ""))}</td>'
                f'<td><form method="post" action="{app.base}/scope/remove" onsubmit="return confirm('
                f'\'Remove {e(en["value"])} from the allowed list?\')"><input type="hidden" name="csrf" value="{e(s["csrf"])}">'
                f'<input type="hidden" name="value" value="{e(en["value"])}"><button class="link" style="color:#b42318">remove</button>'
                f'</form></td></tr>' for en in entries)
            rows = frows + urows or '<tr><td colspan="5" class="muted">No targets allowed yet.</td></tr>'
            err = f'<div class="error">{e(error)}</div>' if error else ""
            body = f"""<div class="card"><h2 style="margin-top:0">Allow a target to be scanned</h2>{err}
<p class="muted">Only add sites your company owns or has written permission to test. Every scan comes from this
server's IP address, and scanning a site without permission is against the law in most countries.</p>
<form method="post" action="{app.base}/scope/add"><input type="hidden" name="csrf" value="{e(s['csrf'])}">
<label>Domain, IP or range <span class="muted">(e.g. example.com, *.example.com, 203.0.113.0/24)</span></label>
<input type="text" name="value" value="{e(value)}" required autofocus>
<label>Note <span class="muted">(optional, e.g. "client ACME, authorized 2026-12")</span></label>
<input type="text" name="note" value="{e(note)}">
<label style="margin-top:12px"><input type="checkbox" name="confirm" value="1"> I own this target, or I have written
permission to scan it.</label>
<p><button>Add to allowed list</button></p></form></div>
<h2>Allowed targets</h2>
<table><thead><tr><th>Target</th><th>Added by</th><th>When</th><th>Note</th><th></th></tr></thead>
<tbody>{rows}</tbody></table>"""
            return page(app.base, "Scope", body, s)

        def job_page(self, job: dict, s: dict) -> str:
            running = job["status"] in ("queued", "running")
            links = ""
            if job.get("result_dir"):
                links = (f'<p><a href="{app.base}/scans/{job["id"]}/report"><button>Open report</button></a> '
                         f'&nbsp;<a href="{app.base}/scans/{job["id"]}/findings.json">findings.json</a></p>')
            err = f'<div class="error">{e(job["error"])}</div>' if job.get("error") else ""
            body = f"""<h2 style="margin-top:0">Scan {e(job['id'])}</h2>
<p><span class="st st-{e(job['status'])}">{e(job['status'])}</span> &nbsp;{counts_html(job['counts'])}</p>
<table><tbody><tr><th>Targets</th><td class="mono">{e(", ".join(job['targets']))}</td></tr>
<tr><th>Profile / tools</th><td>{e(job['profile'] or ", ".join(job['tools'] or []))}{" + intrusive" if job['intrusive'] else ""}</td></tr>
<tr><th>Speed</th><td>{e(job.get('speed', 'normal'))}{" &middot; with auth headers" if job.get('auth') else ""}</td></tr>
<tr><th>Queued</th><td>{e(job['created'])} by {e(job['user'])}</td></tr>
<tr><th>Started / finished</th><td>{e(job['started'] or '-')} / {e(job['finished'] or '-')}</td></tr></tbody></table>
<h2>Progress</h2>{err}{links}<pre>{e(chr(10).join(job['log'])) or 'Waiting in queue...'}</pre>
{'<p class="muted">This page refreshes every 5 seconds.</p>' if running else ''}"""
            return page(app.base, f"Scan {job['id']}", body, s, 5 if running else 0)

    return Handler


def serve() -> None:
    app = App()
    host = os.environ.get("XSCANNER_BIND", "127.0.0.1")
    port = int(os.environ.get("XSCANNER_PORT", "8095"))
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"Xscanner web on http://{host}:{port}{app.base}/", flush=True)
    httpd.serve_forever()
