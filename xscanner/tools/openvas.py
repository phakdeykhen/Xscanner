"""OpenVAS / Greenbone adapter. Drives gvmd over GMP using gvm-cli (gvm-tools)."""
from __future__ import annotations

import os
import subprocess
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from ..models import Finding, ToolRun, cvss_to_severity
from .base import Context, Tool


class OpenVAS(Tool):
    name = "openvas"
    binary = "gvm-cli"
    kind = "network"
    description = "Greenbone/OpenVAS full vulnerability scan via a running gvmd"

    def _base_cmd(self, ctx: Context) -> list[str]:
        o = ctx.options
        user = o.get("username") or os.environ.get("GVM_USERNAME", "admin")
        password = o.get("password") or os.environ.get("GVM_PASSWORD", "")
        if password:
            ctx.secrets.append(password)
        # Without a password, gvm-cli falls back to ~/.config/gvm-tools.conf.
        cmd = ["gvm-cli", "--gmp-username", user] + (["--gmp-password", password] if password else [])
        if o.get("connection", "socket") == "tls":
            cmd += ["tls", "--hostname", str(o.get("host", "127.0.0.1")), "--port", str(o.get("port", 9390))]
        else:
            cmd += ["socket", "--socketpath", o.get("socket_path", "/run/gvmd/gvmd.sock")]
        return cmd

    def _gmp(self, ctx: Context, xml: str) -> ET.Element:
        cmd = self._base_cmd(ctx) + ["--xml", xml]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip()[:500] or "gvm-cli failed")
        root = ET.fromstring(proc.stdout)
        if not root.get("status", "200").startswith("2"):
            raise RuntimeError(f"GMP error {root.get('status')}: {root.get('status_text')}")
        return root

    def execute(self, subject: str, ctx: Context) -> ToolRun:
        o = ctx.options
        shown = self._base_cmd(ctx) + ["--xml", "<create_target/create_task/start_task/get_reports ...>"]
        run = ToolRun(tool=self.name, target=subject,
                      command=["***" if a in ctx.secrets else a for a in shown], status="dry-run")
        if ctx.dry_run:
            return run
        if not self.available():
            run.status, run.message = "missing", "'gvm-cli' not found in PATH (install gvm-tools)"
            return run
        ctx.outdir.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        name = escape(f"xscanner {subject} {time.strftime('%Y-%m-%d %H:%M:%S')}")
        try:
            target_id = self._gmp(ctx, (
                f"<create_target><name>{name}</name><hosts>{escape(subject)}</hosts>"
                f"<port_list id={quoteattr(o['port_list_id'])}/></create_target>")).get("id")
            task_id = self._gmp(ctx, (
                f"<create_task><name>{name}</name><config id={quoteattr(o['scan_config_id'])}/>"
                f"<target id={quoteattr(target_id)}/><scanner id={quoteattr(o['scanner_id'])}/>"
                f"</create_task>")).get("id")
            report_id = self._gmp(ctx, f"<start_task task_id={quoteattr(task_id)}/>").findtext("report_id")
            deadline = start + float(o.get("timeout", 14400))
            while True:
                status = self._gmp(ctx, f"<get_tasks task_id={quoteattr(task_id)}/>").findtext(".//task/status")
                if status == "Done":
                    break
                if status in ("Stopped", "Interrupted"):
                    raise RuntimeError(f"OpenVAS task {task_id} {status.lower()}")
                if time.monotonic() > deadline:
                    run.status = "timeout"
                    run.message = f"task {task_id} still running in gvmd; collect its report later"
                    run.duration = round(time.monotonic() - start, 1)
                    return run
                time.sleep(float(o.get("poll_interval", 30)))
            report = self._gmp(ctx, (
                f"<get_reports report_id={quoteattr(report_id)} details=\"1\" ignore_pagination=\"1\" "
                f"filter=\"apply_overrides=1 min_qod=70 rows=-1\"/>"))
            xml_text = ET.tostring(report, encoding="unicode")
            ctx.file("openvas-report.xml").write_text(xml_text)
            run.findings = parse_openvas_xml(xml_text, subject)
            run.status = "ok"
        except Exception as exc:
            run.status, run.message = "error", str(exc)
        run.duration = round(time.monotonic() - start, 1)
        return run


def parse_openvas_xml(text: str, subject: str) -> list[Finding]:
    root = ET.fromstring(text)
    findings = []
    for r in root.iter("result"):
        if r.find("nvt") is None:  # skip summary/reference <result id=.../> stubs
            continue
        nvt = r.find("nvt")
        score = r.findtext("severity") or nvt.findtext("cvss_base")
        refs = [ref.get("id") for ref in nvt.iter("ref") if ref.get("type") in ("cve", "url") and ref.get("id")]
        host = (r.findtext("host") or subject).strip()
        solution = (nvt.findtext("solution") or "").strip()
        desc = (r.findtext("description") or "").strip()
        findings.append(Finding(
            tool="openvas", target=subject, title=r.findtext("name") or nvt.findtext("name") or "OpenVAS result",
            severity=cvss_to_severity(score),
            description=(desc + ("\n\nSolution: " + solution if solution else "")).strip()[:4000],
            location=f"{host} {r.findtext('port') or ''}".strip(),
            evidence=f"CVSS {score}; NVT {nvt.get('oid', '')}", references=refs,
        ))
    return findings
