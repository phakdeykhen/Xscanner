"""Configuration: built-in defaults merged with xscanner.toml."""
from __future__ import annotations

import copy
import tomllib
from pathlib import Path

DIRB_COMMON = "/usr/share/dirb/wordlists/common.txt"
BUNDLED_WORDLIST = str(Path(__file__).with_name("wordlists") / "common.txt")
DIRBUSTER_SMALL = "/usr/share/dirbuster/wordlists/directory-list-2.3-small.txt"

DEFAULTS: dict = {
    "scope": {"allow": []},
    "general": {
        "output_dir": "results",
        "max_workers": 4,
        "allow_intrusive": False,
        "default_profile": "quick",
    },
    # Optional AI triage of the findings (off by default). Works with a local Fong AI
    # server, Ollama (http://localhost:11434/v1), or the OpenAI API. The model only
    # reads findings already collected from in-scope targets; it runs no tools.
    "ai": {
        "enabled": False,
        "base_url": "http://localhost:11434/v1",
        "model": "fongai",
        "api_key_env": "",      # name of an env var holding an API key, if the endpoint needs one
        "language": "en",       # "en", "km" (Khmer), or "en+km" (English + Khmer summary)
        "guidance": "",         # extra instructions appended to the analyst system prompt
        "max_findings": 200,
        "temperature": 0.2,
        "timeout": 120,
    },
    "profiles": {
        "quick": ["nmap", "nuclei", "ffuf"],
        "network": ["nmap", "masscan"],
        "web": ["nuclei", "nikto", "ffuf", "dirsearch"],
        "api": ["nuclei", "ffuf", "dirsearch"],
        "owasp": ["nuclei", "nikto", "sqlmap"],
        "secrets": ["nuclei", "ffuf"],
        "database": ["nmap", "nuclei"],
        "wordpress": ["nuclei", "wpscan"],
        "vuln": ["nmap", "openvas", "nuclei"],
        "full": ["nmap", "masscan", "openvas", "nuclei", "nikto", "ffuf",
                 "gobuster", "dirsearch", "wpscan", "sqlmap"],
    },
    # Per-profile tweaks to a tool's options, merged over [tools] when that profile runs.
    "profile_tools": {
        # OWASP-style web weaknesses: SQLi, XSS, SSRF, LFI/RCE, XXE/SSTI, IDOR, auth, uploads.
        "owasp": {"nuclei": {"tags": "sqli,xss,ssrf,lfi,rce,xxe,ssti,idor,fileupload,"
                                     "auth-bypass,default-login,exposure,token,jwt,cve"}},
        # API checks: exposed docs, keys, auth and known CVEs.
        "api": {"nuclei": {"tags": "exposure,token,jwt,misconfig,default-login,cve,api"}},
        # Leaked secrets, keys, .env, backups, source disclosure.
        "secrets": {"nuclei": {"tags": "exposure,token,secret,disclosure,backup"}},
        # Databases: let nuclei run its network default-login checks (not just http),
        # and point nmap at the common database ports.
        "database": {
            "nuclei": {"protocols": "", "tags": "default-login,exposure,misconfig"},
            "nmap": {"args": ["-sV", "-T3", "-p",
                              "1433,1521,3306,5432,6379,9200,11211,27017,5984,9042,7199,8086"]},
        },
    },
    "tools": {
        "nmap": {"timeout": 1800, "args": ["-sV", "-T4", "--top-ports", "1000"]},
        "masscan": {"timeout": 1800, "ports": "1-65535", "rate": 1000},
        "openvas": {
            "timeout": 14400,
            "poll_interval": 30,
            "connection": "socket",
            "socket_path": "/run/gvmd/gvmd.sock",
            "host": "127.0.0.1",
            "port": 9390,
            # Greenbone built-in IDs: "Full and fast", "All IANA assigned TCP", "OpenVAS Default"
            "scan_config_id": "daba56c8-73ec-11df-a475-002264764cea",
            "port_list_id": "33d0cd82-57c6-11e1-8ed1-406186ea4fc5",
            "scanner_id": "08b69003-5fc2-4037-a479-93b440211c73",
        },
        "nuclei": {"timeout": 3600, "rate_limit": 50, "severity": "", "protocols": "http",
                   "tags": "", "exclude_tags": "dos,fuzz,intrusive"},
        "nikto": {"timeout": 3600},
        "ffuf": {"timeout": 1800, "wordlist": DIRB_COMMON, "threads": 10, "rate": 0,
                 "match_codes": "200,204,301,302,307,401,403"},
        "gobuster": {"timeout": 1800, "wordlist": DIRB_COMMON, "threads": 10},
        "dirsearch": {"timeout": 1800, "wordlist": "", "threads": 5},
        "dirbuster": {"timeout": 3600, "wordlist": DIRBUSTER_SMALL, "threads": 20},
        "wpscan": {"timeout": 3600, "enumerate": "vp,vt,u"},
        "sqlmap": {"timeout": 3600, "crawl": 2, "level": 1, "risk": 1},
    },
}


def _merge(base: dict, override: dict) -> dict:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def load_config(path: str | Path | None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"config file not found: {p}")
        with open(p, "rb") as fh:
            _merge(cfg, tomllib.load(fh))
    # Outside Kali (e.g. macOS) the system wordlists don't exist: use the bundled one.
    for opts in cfg["tools"].values():
        wl = opts.get("wordlist")
        if wl and not Path(wl).exists():
            opts["wordlist"] = BUNDLED_WORDLIST
    return cfg
