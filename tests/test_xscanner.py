import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse


def urlparse_path(url):
    return urlparse(url).path or "/"

from xscanner.config import load_config
from xscanner.engine import Engine, load_runs
from xscanner.models import Finding, Target, ToolRun
from xscanner.report import write_reports
from xscanner.scope import Scope, ScopeError
from xscanner.tools.discovery import parse_dirbuster, parse_dirsearch_json, parse_ffuf_json, parse_gobuster
from xscanner.tools.network import parse_masscan_json, parse_nmap_xml
from xscanner.tools.openvas import parse_openvas_xml
from xscanner.tools.vuln import parse_nikto_json, parse_nuclei_jsonl, parse_sqlmap_log, parse_wpscan_json

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="app.local" type="user"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/>
<script id="ssl-heartbleed" output="VULNERABLE: Heartbleed CVE-2014-0160"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
<port protocol="tcp" portid="25"><state state="closed"/><service name="smtp"/></port>
</ports></host></nmaprun>"""


class ParserTests(unittest.TestCase):
    def test_nmap(self):
        f = parse_nmap_xml(NMAP_XML, "app.local")
        self.assertEqual([x.title for x in f if x.severity == "info"],
                         ["Open port 22/tcp (ssh)", "Open port 443/tcp (http)", "Open port 8080/tcp (http-proxy)"])
        self.assertEqual({x.service_url for x in f if x.service_url}, {"https://app.local", "http://app.local:8080"})
        vuln = [x for x in f if x.severity == "high"][0]
        self.assertEqual(vuln.references, ["CVE-2014-0160"])

    def test_masscan_trailing_comma(self):
        text = '[\n{"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},\n' \
               '{"ip": "10.0.0.5", "ports": [{"port": 3306, "proto": "tcp", "status": "open"}]},\n]'
        f = parse_masscan_json(text, "10.0.0.5")
        self.assertEqual(len(f), 2)
        self.assertEqual(f[0].service_url, "http://10.0.0.5")
        self.assertIsNone(f[1].service_url)

    def test_nuclei(self):
        line = json.dumps({"template-id": "git-config", "matched-at": "http://x/.git/config",
                           "info": {"name": "Git Config Exposure", "severity": "medium",
                                    "reference": ["https://ref"], "classification": {"cve-id": None}}})
        f = parse_nuclei_jsonl(line + "\n\n", "http://x")
        self.assertEqual((f[0].title, f[0].severity, f[0].location), ("Git Config Exposure", "medium", "http://x/.git/config"))

    def test_ffuf(self):
        data = {"results": [{"url": "http://x/.env", "status": 200, "length": 120},
                            {"url": "http://x/images", "status": 301, "length": 0}]}
        f = parse_ffuf_json(json.dumps(data), "http://x")
        self.assertEqual([x.severity for x in f], ["medium", "info"])

    def test_gobuster(self):
        text = "/admin                (Status: 403) [Size: 199]\n/index.php (Status: 200) [Size: 10]\nnoise\n"
        f = parse_gobuster(text, "http://x")
        self.assertEqual([x.location for x in f], ["http://x/admin", "http://x/index.php"])
        self.assertEqual(f[0].severity, "low")

    def test_dirsearch_both_formats(self):
        new = {"info": {}, "results": [{"url": "http://x/backup.zip", "status": 200, "content-length": 5}]}
        old = {"http://x/": [{"path": "login", "status": 200, "content-length": 5}]}
        self.assertEqual(parse_dirsearch_json(json.dumps(new), "http://x")[0].severity, "medium")
        self.assertEqual(parse_dirsearch_json(json.dumps(old), "http://x")[0].location, "http://x/login")

    def test_dirbuster(self):
        text = "Dirs found with a 200 response:\n\n/\n/icons/\n\nFiles found with a 403 responce:\n\n/.htaccess\n"
        f = parse_dirbuster(text, "http://x")
        self.assertEqual([x.evidence for x in f], ["HTTP 200", "HTTP 200", "HTTP 403"])

    def test_nikto(self):
        data = [{"host": "x", "port": "80", "vulnerabilities": [
            {"id": "1", "OSVDB": "3268", "method": "GET", "url": "/icons/", "msg": "Directory indexing found."},
            {"id": "2", "OSVDB": "0", "method": "GET", "url": "/", "msg": "X-Frame-Options header missing.",},
        ]}]
        f = parse_nikto_json(json.dumps(data) + ",", "http://x")  # tolerate junk
        self.assertEqual([x.severity for x in f], ["medium", "low"])
        self.assertEqual(f[0].location, "http://x/icons/")

    def test_sqlmap(self):
        log = """[INFO] testing URL 'http://x/item.php?id=1'
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind
    Payload: id=1 AND 1=1

    Type: time-based blind
    Payload: id=1 AND SLEEP(5)
---
Parameter: id (GET)
---
"""
        f = parse_sqlmap_log(log, "http://x")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "critical")
        self.assertEqual(f[0].location, "http://x/item.php?id=1")
        self.assertIn("time-based blind", f[0].description)

    def test_wpscan(self):
        data = {"version": {"number": "5.8", "status": "insecure", "vulnerabilities": [
                    {"title": "WP < 5.8.3 SQLi", "fixed_in": "5.8.3", "references": {"cve": ["2022-21661"]},
                     "cvss": {"score": 7.5}}]},
                "interesting_findings": [{"to_s": "XML-RPC enabled", "url": "http://x/xmlrpc.php", "references": {}}],
                "plugins": {"contact-form-7": {"outdated": True, "latest_version": "5.9", "vulnerabilities": []}},
                "users": {"admin": {}}}
        f = parse_wpscan_json(json.dumps(data), "http://x")
        sev = {x.title: x.severity for x in f}
        self.assertEqual(sev["WordPress 5.8 (insecure)"], "medium")
        self.assertEqual(sev["WordPress 5.8: WP < 5.8.3 SQLi"], "high")
        self.assertEqual(sev["WordPress user enumerated: admin"], "low")
        self.assertIn("CVE-2022-21661", [r for x in f for r in x.references])
        self.assertEqual(parse_wpscan_json('{"scan_aborted": "not WordPress"}', "http://x")[0].title, "WPScan aborted")

    def test_openvas(self):
        xml = """<get_reports_response status="200"><report id="r"><report><results>
<result id="a"><name>OpenSSH Vuln</name><host>10.0.0.5</host><port>22/tcp</port><severity>9.8</severity>
<description>bad</description><nvt oid="1.3.6"><solution>Update</solution><refs><ref type="cve" id="CVE-2024-6387"/></refs></nvt></result>
<result id="b"><name>TCP timestamps</name><host>10.0.0.5</host><port>general/tcp</port><severity>2.6</severity>
<nvt oid="1.3.7"/></result></results></report></report></get_reports_response>"""
        f = parse_openvas_xml(xml, "10.0.0.5")
        self.assertEqual([x.severity for x in f], ["critical", "low"])
        self.assertEqual(f[0].references, ["CVE-2024-6387"])


class CatchAllTests(unittest.TestCase):
    """A catch-all / SPA server answers every path with the same 200, which turns
    content discovery into dozens of false positives (the khmerpenpal.com case)."""

    def _hits(self, rows):
        return parse_ffuf_json(json.dumps({"results": rows}), "http://x")

    def test_statistical_fallback_suppresses_uniform_200s(self):
        from xscanner.tools.discovery import _statistical_signatures, filter_catch_all
        # 10 sensitive-looking paths, all answered with an identical 200/512 body.
        rows = [{"url": f"http://x/{p}", "status": 200, "length": 512}
                for p in (".git/HEAD", ".htpasswd", ".env", "admin", "admin.php",
                          "wp-config.php", "backup", "phpinfo.php", "server-status", "console")]
        hits = self._hits(rows)
        self.assertTrue(any(h.severity == "medium" for h in hits))  # naive parse flags them
        sigs = _statistical_signatures(hits, threshold=8)
        kept, suppressed = filter_catch_all(hits, sigs)
        self.assertEqual(len(suppressed), 10)
        self.assertEqual(kept, [])

    def test_real_endpoints_survive_the_probe(self):
        from xscanner.tools.discovery import filter_catch_all
        rows = [{"url": "http://x/missing", "status": 200, "length": 1024},  # == not-found page
                {"url": "http://x/.env", "status": 200, "length": 73},       # distinct body: real
                {"url": "http://x/login", "status": 301, "length": 0}]       # redirect: real
        kept, suppressed = filter_catch_all(self._hits(rows), signatures={(200, 1024)})
        self.assertEqual({urlparse_path(h.location) for h in kept}, {"/.env", "/login"})
        self.assertEqual(len(suppressed), 1)

    def test_live_probe_drives_suppression_and_adds_summary(self):
        from xscanner.tools.base import Context
        from xscanner.tools.discovery import suppress_catch_all
        # Fake server: random non-existent paths return 200 / 400-byte SPA shell.
        class SPA:
            status = 200
            def read(self, _=None): return b"x" * 400
            def __enter__(self): return self
            def __exit__(self, *a): return False
        opener = lambda req, timeout=None: SPA()  # noqa: E731
        rows = [{"url": "http://x/.git/config", "status": 200, "length": 400},  # == shell: noise
                {"url": "http://x/api/users", "status": 200, "length": 9000}]   # distinct: real
        ctx = Context(outdir=Path("/tmp"), options={"_opener": opener})
        kept = suppress_catch_all("ffuf", self._hits(rows), "http://x", ctx)
        paths = {urlparse_path(h.location) for h in kept}
        self.assertIn("/api/users", paths)
        self.assertNotIn("/.git/config", paths)
        self.assertTrue(any(h.title.startswith("Catch-all") and h.severity == "low" for h in kept))

    def test_healthy_server_suppresses_nothing(self):
        import urllib.error
        from xscanner.tools.base import Context
        from xscanner.tools.discovery import suppress_catch_all
        # Random paths get a real 404; nothing should be dropped.
        def opener(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
        hits = self._hits([{"url": "http://x/.env", "status": 200, "length": 73}])
        ctx = Context(outdir=Path("/tmp"), options={"_opener": opener})
        kept = suppress_catch_all("ffuf", hits, "http://x", ctx)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].severity, "medium")


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope(["10.0.0.0/24", "*.example.com", "app.local"])

    def test_allowed(self):
        for t in ["10.0.0.5", "10.0.0.0/25", "https://shop.example.com/x", "app.local"]:
            self.scope.check(Target.parse(t), resolve=False)

    def test_denied(self):
        for t in ["10.0.1.5", "10.0.0.0/16", "evil.com", "https://example.com.evil.com"]:
            with self.assertRaises(ScopeError):
                self.scope.check(Target.parse(t), resolve=False)

    def test_empty_scope_refuses(self):
        with self.assertRaises(ScopeError):
            Scope([]).check(Target.parse("127.0.0.1"))


class EngineTests(unittest.TestCase):
    def cfg(self):
        cfg = load_config(None)
        cfg["scope"]["allow"] = ["127.0.0.1"]
        return cfg

    def test_dry_run_full_profile(self):
        logs = []
        engine = Engine(self.cfg(), dry_run=True, intrusive=True, log=logs.append)
        with tempfile.TemporaryDirectory() as d:
            result = engine.scan(["127.0.0.1"], profile="full", outdir=d)
        self.assertEqual({r.tool for r in result.runs},
                         {"nmap", "masscan", "openvas", "nuclei", "nikto", "ffuf", "gobuster", "dirsearch", "wpscan", "sqlmap"})
        web = [r for r in result.runs if r.tool == "nuclei"][0]
        self.assertEqual(web.target, "http://127.0.0.1")

    def test_sqlmap_needs_intrusive(self):
        engine = Engine(self.cfg(), dry_run=True, log=lambda *_: None)
        self.assertNotIn("sqlmap", [t.name for t in engine.select_tools("full", None)])

    def test_scope_blocks_before_running(self):
        engine = Engine(self.cfg(), dry_run=True, log=lambda *_: None)
        with self.assertRaises(ScopeError):
            engine.scan(["127.0.0.1", "8.8.8.8"], profile="quick")

    def test_web_urls_from_discovery(self):
        engine = Engine(self.cfg(), log=lambda *_: None)
        run = ToolRun("nmap", "127.0.0.1", [], "ok", findings=[
            Finding("nmap", "127.0.0.1", "p", service_url="http://127.0.0.1:8080"),
            Finding("nmap", "127.0.0.1", "p", service_url="http://127.0.0.1:8080/")])
        self.assertEqual(engine._web_urls(Target.parse("127.0.0.1"), [run]), ["http://127.0.0.1:8080"])
        empty = ToolRun("nmap", "127.0.0.1", [], "ok")
        self.assertEqual(engine._web_urls(Target.parse("127.0.0.1"), [empty]), [])

    def _commands(self, profile=None, tools=None, overrides=None):
        """Return {tool_name: command list} from a dry run."""
        cmds = {}
        engine = Engine(self.cfg(), dry_run=True, intrusive=True, log=lambda *_: None)
        orig = engine._run
        engine._run = lambda job: cmds.setdefault(job[0].name, orig(job).command) or orig(job)
        with tempfile.TemporaryDirectory() as d:
            engine.scan(["http://127.0.0.1"], profile=profile, tools=tools, outdir=d, tool_overrides=overrides)
        return cmds

    def test_owasp_profile_sets_nuclei_tags(self):
        cmd = self._commands(profile="owasp")["nuclei"]
        self.assertIn("-tags", cmd)
        self.assertIn("sqli,xss,ssrf", " ".join(cmd))

    def test_database_profile_overrides(self):
        cmds = self._commands(profile="database")
        self.assertIn("3306,5432", " ".join(cmds["nmap"]))
        self.assertNotIn("-pt", cmds["nuclei"])  # protocols override "" lets network checks run

    def test_picking_tools_skips_profile_overrides(self):
        # choosing tools by hand (no profile) must not pull in owasp's tag restriction
        cmd = self._commands(tools=["nuclei"])["nuclei"]
        self.assertNotIn("-tags", cmd)

    def test_auth_headers_passed_and_masked(self):
        token = "Bearer eyJsupersecret.TOKEN.value"
        cmds = self._commands(tools=["nuclei", "ffuf", "sqlmap"],
                              overrides={"*": {"headers": [f"Authorization: {token}"]}})
        for name in ("nuclei", "ffuf", "sqlmap"):
            joined = " ".join(cmds[name])
            self.assertIn("-H", cmds[name])
            self.assertIn("Authorization:", joined)
            self.assertNotIn("supersecret", joined)  # the token value is masked in the shown command

    def test_speed_gentle_lowers_rates(self):
        gentle = {"nuclei": {"rate_limit": 10}, "ffuf": {"threads": 2, "rate": 5}, "nmap": {"timing": "2"}}
        cmds = self._commands(tools=["nuclei", "ffuf", "nmap"], overrides=gentle)
        self.assertIn("10", cmds["nuclei"][cmds["nuclei"].index("-rl") + 1:])
        self.assertEqual(cmds["ffuf"][cmds["ffuf"].index("-t") + 1], "2")
        self.assertIn("-T2", cmds["nmap"])
        self.assertNotIn("-T4", cmds["nmap"])

    def test_speed_keeps_database_ports(self):
        # gentle timing must not wipe out the database profile's custom port list
        gentle = {"nmap": {"timing": "2"}}
        cmd = self._commands(profile="database", overrides=gentle)["nmap"]
        self.assertIn("3306,5432", " ".join(cmd))
        self.assertIn("-T2", cmd)
        self.assertNotIn("-T3", cmd)

    def test_report_roundtrip(self):
        runs = [ToolRun("nuclei", "http://x", ["nuclei"], "ok", findings=[
            Finding("nuclei", "http://x", "<script>xss</script>", "high", references=["https://a"])])]
        with tempfile.TemporaryDirectory() as d:
            write_reports(Path(d), {"targets": ["http://x"], "tools": ["nuclei"]}, runs)
            html = (Path(d) / "report.html").read_text()
            self.assertIn("&lt;script&gt;xss", html)
            self.assertNotIn("<script>xss", html)
            meta, loaded = load_runs(Path(d))
            self.assertEqual(loaded[0].findings[0].severity, "high")


class AiAnalysisTests(unittest.TestCase):
    """The AI stage reads findings only; it must rank them, survive a dead endpoint,
    and never raise."""

    def _runs(self):
        return [ToolRun("ffuf", "http://x", ["ffuf"], "ok", findings=[
            Finding("ffuf", "http://x", "Discovered path / (200)", "info", evidence="HTTP 200"),
            Finding("nuclei", "http://x", "SQL Injection", "critical", evidence="error-based")])]

    def _fake_opener(self, captured):
        class Resp:
            def __init__(self, text): self._t = text
            def read(self, _=None): return self._t
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def opener(req, timeout=None):
            captured["body"] = json.loads(req.data)
            return Resp(json.dumps({"choices": [{"message": {"content": "# Report\nCritical SQLi found."}}]}).encode())
        return opener

    def test_messages_rank_critical_first_and_cap(self):
        from xscanner.ai import build_messages
        msgs = build_messages({"targets": ["http://x"], "profile": "web"}, self._runs(), max_findings=10)
        self.assertEqual(msgs[0]["role"], "system")
        payload = msgs[1]["content"]
        self.assertLess(payload.index("SQL Injection"), payload.index("Discovered path"))  # severity-sorted

    def test_analyze_returns_model_text_and_sends_findings(self):
        from xscanner.ai import analyze
        captured = {}
        out = analyze({"targets": ["http://x"], "profile": "web"}, self._runs(),
                      {"model": "fongai", "_opener": self._fake_opener(captured)})
        self.assertIn("Critical SQLi", out)
        self.assertEqual(captured["body"]["model"], "fongai")
        self.assertEqual(captured["body"]["messages"][0]["role"], "system")

    def test_analyze_degrades_gracefully_when_endpoint_down(self):
        from xscanner.ai import analyze
        def dead(req, timeout=None):
            raise OSError("connection refused")
        out = analyze({"targets": ["http://x"]}, self._runs(), {"_opener": dead})
        self.assertIn("unavailable", out.lower())  # a note, not an exception

    def test_language_and_guidance_shape_the_prompt(self):
        from xscanner.ai import system_prompt
        base = system_prompt({})
        self.assertIn("authorization", base.lower())
        km = system_prompt({"language": "en+km", "guidance": "Focus on Broken Access Control."})
        self.assertIn("ភាសាខ្មែរ", km)                       # Khmer requested
        self.assertIn("Broken Access Control", km)            # operator guidance appended

    def test_max_findings_truncates(self):
        from xscanner.ai import _condense
        runs = [ToolRun("ffuf", "http://x", ["ffuf"], "ok", findings=[
            Finding("ffuf", "http://x", f"p{i}", "info", evidence="HTTP 200") for i in range(50)])]
        data = _condense(runs, max_findings=10)
        self.assertEqual(len(data["findings"]), 10)
        self.assertEqual(data["truncated"], 40)


if __name__ == "__main__":
    unittest.main()
