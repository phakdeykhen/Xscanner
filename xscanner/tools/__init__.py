"""Registry of every scanner Xscanner can drive."""
from .base import Context, Tool
from .discovery import DirBuster, Dirsearch, Ffuf, Gobuster
from .network import Masscan, Nmap
from .openvas import OpenVAS
from .vuln import Nikto, Nuclei, Sqlmap, WPScan

REGISTRY: dict[str, Tool] = {t.name: t for t in (
    Nmap(), Masscan(), OpenVAS(),
    Nuclei(), Nikto(), WPScan(), Sqlmap(),
    Ffuf(), Gobuster(), Dirsearch(), DirBuster(),
)}

__all__ = ["REGISTRY", "Context", "Tool"]
