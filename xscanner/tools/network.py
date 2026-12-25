"""Network discovery adapters: nmap and masscan."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import xml.etree.ElementTree as ET

from ..models import Finding
from .base import Context, Tool

WEB_PORTS = {80: "http", 8000: "http", 8008: "http", 8080: "http", 8888: "http",
             443: "https", 8443: "https", 9443: "https"}


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def web_url(host: str, port: int | str, scheme: str) -> str:
    port = int(port)
    if (scheme, port) in (("http", 80), ("https", 443)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


# --------------------------------------------------------------------- nmap
class Nmap(Tool):
    name = "nmap"
    binary = "nmap"
    kind = "network"
    description = "Port, service and version discovery (+ NSE vuln scripts)"

    def command(self, subject, ctx: Context):
        args = list(ctx.options.get("args", ["-sV", "-T4", "--top-ports", "1000"]))
        timing = ctx.options.get("timing")  # speed control: override the -T level only
        if timing:
            args = [a for a in args if not re.fullmatch(r"-T[0-5]", a)] + [f"-T{timing}"]
        return ["nmap", *args, "-oX", ctx.file("nmap.xml"), subject]

    def parse(self, subject, ctx: Context):
        path = ctx.file("nmap.xml")
        if not path.exists():
            return []
        return parse_nmap_xml(path.read_text(errors="replace"), subject)


def parse_nmap_xml(text: str, subject: str) -> list[Finding]:
    findings: list[Finding] = []
    root = ET.fromstring(text)
    for host in root.iter("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr") if addr_el is not None else subject
        # Use the name the user scanned, never a reverse-DNS (PTR) name: it may be out of scope.
        names = [h.get("name") for h in host.iter("hostname") if h.get("name") and h.get("type") == "user"]
        hostname = names[0] if names else addr
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            proto, portid = port.get("protocol"), port.get("portid")
            svc = port.find("service")
            name = svc.get("name", "") if svc is not None else ""
            tunnel = svc.get("tunnel", "") if svc is not None else ""
            product = ""
            if svc is not None:
                product = " ".join(filter(None, [svc.get("product"), svc.get("version"), svc.get("extrainfo")]))
            service_url = None
            if "http" in name:
                https = tunnel == "ssl" or "https" in name or portid in ("443", "8443", "9443")
                service_url = web_url(hostname, portid, "https" if https else "http")
            findings.append(Finding(
                tool="nmap", target=subject,
                title=f"Open port {portid}/{proto} ({name or 'unknown'})",
                severity="info", location=f"{addr}:{portid}", evidence=product,
                service_url=service_url,
            ))
            for script in port.iter("script"):
                out = script.get("output", "")
                if "VULNERABLE" not in out:
                    continue
                cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", out)))
                findings.append(Finding(
                    tool="nmap", target=subject,
                    title=f"{script.get('id')}: vulnerable",
                    severity="high", location=f"{addr}:{portid}",
                    evidence=out.strip()[:4000], references=cves,
                ))
    return findings


# ------------------------------------------------------------------ masscan
class Masscan(Tool):
    name = "masscan"
    binary = "masscan"
    kind = "network"
    description = "Very fast full-range TCP port sweep (needs root / NET_RAW)"

    def command(self, subject, ctx: Context):
        target = subject
        if not is_ip(subject):  # masscan only accepts IPs
            try:
                target = socket.gethostbyname(subject)
            except socket.gaierror:
                pass
        return ["masscan", target, "-p", ctx.options.get("ports", "1-65535"),
                "--rate", ctx.options.get("rate", 1000), "-oJ", ctx.file("masscan.json")]

    def parse(self, subject, ctx: Context):
        path = ctx.file("masscan.json")
        if not path.exists():
            return []
        return parse_masscan_json(path.read_text(errors="replace"), subject)


def parse_masscan_json(text: str, subject: str) -> list[Finding]:
    text = text.strip()
    if not text:
        return []
    try:
        records = json.loads(text)
    except json.JSONDecodeError:  # older masscan writes a trailing comma
        records = []
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if line.startswith("{"):
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    host_is_name = not is_ip(subject)
    findings, seen = [], set()
    for rec in records:
        ip = rec.get("ip", "")
        for p in rec.get("ports", []):
            if p.get("status", "open") != "open":
                continue
            port, proto = int(p.get("port")), p.get("proto", "tcp")
            if (ip, port, proto) in seen:
                continue
            seen.add((ip, port, proto))
            scheme = WEB_PORTS.get(port)
            url = web_url(subject if host_is_name else ip, port, scheme) if scheme else None
            findings.append(Finding(
                tool="masscan", target=subject, title=f"Open port {port}/{proto}",
                severity="info", location=f"{ip}:{port}", service_url=url,
            ))
    return findings
