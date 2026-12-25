"""Full pipeline against fake scanners that mimic each real tool's CLI and output."""
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xscanner import cli
from xscanner.config import load_config
from xscanner.engine import Engine
from xscanner.models import Finding, Target, ToolRun
from xscanner.tools import REGISTRY

FAKE = Path(__file__).with_name("fake_tool.py").resolve()
ALL_TOOLS = list(REGISTRY)


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = tempfile.mkdtemp()
        for tool in REGISTRY.values():
            shim = Path(cls.bin) / tool.binary
            shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" {tool.binary} "$@"\n')
            shim.chmod(shim.stat().st_mode | stat.S_IEXEC)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.bin)

    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + "/usr/bin:/bin",
                                                "GVM_PASSWORD": "s3cret-gvm", "WPSCAN_API_TOKEN": "tok-123",
                                                "XSCANNER_NO_PROBE": "1"})  # no real catch-all probe in tests
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.out)

    def engine(self, **over):
        cfg = load_config(None)
        cfg["scope"]["allow"] = ["127.0.0.1"]
        cfg["tools"]["openvas"]["poll_interval"] = 0
        for tool, opts in over.items():
            cfg["tools"][tool].update(opts)
        return Engine(cfg, intrusive=True, log=lambda *_: None)

    def test_all_eleven_tools(self):
        res = self.engine().scan(["127.0.0.1"], tools=ALL_TOOLS, outdir=self.out)
        runs = {(r.tool, r.target): r for r in res.runs}

        # 3 network tools + 8 web tools on each of the 2 discovered web services
        self.assertEqual(len(res.runs), 3 + 8 * 2)
        bad = [(r.tool, r.target, r.status, r.message) for r in res.runs if r.status != "ok"]
        self.assertEqual(bad, [])
        web_targets = {r.target for r in res.runs if REGISTRY[r.tool].kind == "web"}
        self.assertEqual(web_targets, {"http://127.0.0.1", "https://127.0.0.1:8443"})
        self.assertNotIn("ptr-name", json.dumps([f.to_dict() for f in res.findings]))

        by_tool = {}
        for f in res.findings:
            by_tool.setdefault(f.tool, []).append(f)
        self.assertEqual(set(by_tool), set(ALL_TOOLS))  # every parser produced findings
        sev = lambda t: sorted({f.severity for f in by_tool[t]})  # noqa: E731
        self.assertEqual(sev("sqlmap"), ["critical"])
        self.assertEqual(sev("openvas"), ["high"])
        self.assertIn("high", sev("nmap"))
        self.assertIn("medium", sev("ffuf"))  # /.env
        self.assertIn("medium", sev("dirbuster"))  # /phpinfo.php, written after a chdir
        self.assertEqual(runs[("wpscan", "http://127.0.0.1")].returncode, 5)

        # secrets never reach the report
        report = (res.outdir / "report.html").read_text()
        data = (res.outdir / "findings.json").read_text()
        for secret in ("s3cret-gvm", "tok-123"):
            self.assertNotIn(secret, report)
            self.assertNotIn(secret, data)
        self.assertEqual(len(json.loads(data)["findings"]), len(res.findings))

    def test_failed_and_hung_tools_do_not_stop_the_scan(self):
        with mock.patch.dict(os.environ, {"FAKE_FAIL": "nikto", "FAKE_SLEEP": "nuclei"}):
            res = self.engine(nuclei={"timeout": 1}).scan(
                ["http://127.0.0.1"], tools=["nikto", "nuclei", "ffuf"], outdir=self.out)
        status = {r.tool: r.status for r in res.runs}
        self.assertEqual(status, {"nikto": "error", "nuclei": "timeout", "ffuf": "ok"})
        self.assertTrue((res.outdir / "report.html").exists())

    def test_missing_tools_fall_back_to_http(self):
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
            res = self.engine().scan(["127.0.0.1"], tools=["nmap", "nuclei"], outdir=self.out)
        self.assertEqual([(r.tool, r.status) for r in res.runs], [("nmap", "missing"), ("nuclei", "missing")])
        self.assertEqual(res.runs[1].target, "http://127.0.0.1")

    def test_discovered_url_outside_scope_is_dropped(self):
        run = ToolRun("nmap", "127.0.0.1", [], "ok", findings=[
            Finding("nmap", "127.0.0.1", "p", service_url="http://127.0.0.1:8080"),
            Finding("nmap", "127.0.0.1", "p", service_url="http://other-host.example")])
        urls = self.engine()._web_urls(Target.parse("127.0.0.1"), [run])
        self.assertEqual(urls, ["http://127.0.0.1:8080"])

    def test_two_scans_same_second_get_separate_folders(self):
        e = self.engine()
        a = e.scan(["http://127.0.0.1"], tools=["ffuf"], outdir=self.out)
        b = e.scan(["http://127.0.0.1"], tools=["ffuf"], outdir=self.out)
        self.assertNotEqual(a.outdir, b.outdir)

    def test_cli_fail_on_and_report_rebuild(self):
        cfg = Path(self.out) / "x.toml"
        cfg.write_text('[scope]\nallow = ["127.0.0.1"]\n')
        with mock.patch("sys.stdout"):
            code = cli.main(["scan", "127.0.0.1:8080", "-t", "nuclei", "-c", str(cfg),
                             "-o", self.out, "--fail-on", "medium"])
        self.assertEqual(code, 1)  # nuclei fake reports a medium
        folder = next(p for p in Path(self.out).iterdir() if p.is_dir())
        (folder / "report.html").unlink()
        with mock.patch("sys.stdout"):
            self.assertEqual(cli.main(["report", str(folder)]), 0)
        self.assertIn("Git Config File Exposure", (folder / "report.html").read_text())


class TargetParsing(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(Target.parse("app.local:8080").url, "http://app.local:8080")
        self.assertEqual(Target.parse("app.local:8443").url, "https://app.local:8443")
        self.assertIsNone(Target.parse("::1").url)
        self.assertTrue(Target.parse("10.0.0.0/24").is_range)
        with self.assertRaises(ValueError):
            Target.parse("ftp://x")


if __name__ == "__main__":
    unittest.main()
