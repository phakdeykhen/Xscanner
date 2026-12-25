"""Authorization guard: Xscanner only scans targets listed in [scope].allow."""
from __future__ import annotations

import ipaddress
import socket
from fnmatch import fnmatch

from .models import Target


class ScopeError(Exception):
    pass


class Scope:
    def __init__(self, allow: list[str]):
        self.networks = []
        self.patterns = []
        for entry in allow or []:
            entry = str(entry).strip()
            if not entry:
                continue
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                self.patterns.append(entry.lower())

    def _ip_allowed(self, ip) -> bool:
        return any(ip.version == n.version and ip in n for n in self.networks)

    def check(self, target: Target, resolve: bool = True) -> None:
        if not self.networks and not self.patterns:
            raise ScopeError(
                "No authorized scope configured. Add the systems you own or are "
                "permitted to test to [scope].allow in xscanner.toml."
            )
        host = target.host.lower()

        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if any(net.version == n.version and net.subnet_of(n) for n in self.networks):
                return
            raise ScopeError(f"{target.raw} is outside the authorized scope")

        if any(fnmatch(host, p) for p in self.patterns):
            return

        # A hostname is also in scope when every address it resolves to is.
        if resolve and self.networks:
            try:
                ips = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
            except socket.gaierror:
                ips = set()
            if ips and all(self._ip_allowed(ipaddress.ip_address(ip)) for ip in ips):
                return
        raise ScopeError(f"{target.raw} is outside the authorized scope")
