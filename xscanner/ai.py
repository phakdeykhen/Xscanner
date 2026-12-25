"""Optional AI analysis stage.

After the scanners have run, their normalized findings can be handed to a large
language model for triage: rank by real risk, merge duplicates, flag likely
false positives (e.g. catch-all/soft-404 noise), explain each issue in plain
words and suggest a fix. The model only ever reads findings Xscanner already
produced against in-scope targets - it does not reach the target itself, choose
targets, or run any tool - so this adds analysis, not attack surface.

The call speaks the OpenAI /chat/completions format, so it works with a local
Fong AI server, Ollama (http://localhost:11434/v1), or the OpenAI API. No extra
dependency: the request goes out through urllib.
"""
from __future__ import annotations

import json
import os
import urllib.request
from urllib.error import HTTPError, URLError

from .models import SEVERITIES, ToolRun

SYSTEM_PROMPT = (
    "You are a senior application security analyst reviewing the output of an authorized "
    "security scan. You are given the scanner's findings as JSON. You never instruct the "
    "reader to attack any system; you only analyze results that were already collected from "
    "targets the operator is authorized to test. Produce a concise Markdown report:\n"
    "1. Executive summary (2-3 sentences: how exposed is this target, really).\n"
    "2. Confirmed / high-confidence issues, most severe first, each with: what it is, why it "
    "matters, and how to fix it.\n"
    "3. Likely false positives or noise to ignore (e.g. catch-all/soft-404 'discovered path' "
    "hits, purely informational banners), with a one-line reason.\n"
    "4. Suggested next checks that stay within the already-authorized scope.\n"
    "Be specific and brief. Do not invent findings that are not in the data."
)


def _condense(runs: list[ToolRun], max_findings: int) -> dict:
    """Shrink the run data to the fields the model needs, newest/most-severe first,
    capped so the prompt stays small."""
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings = []
    for r in runs:
        for f in r.findings:
            findings.append({
                "severity": f.severity,
                "tool": f.tool,
                "title": f.title,
                "location": f.location,
                "evidence": (f.evidence or "")[:300],
            })
    findings.sort(key=lambda f: rank.get(f["severity"], 0), reverse=True)
    tool_status = {r.tool: r.status for r in runs}
    return {
        "tool_status": tool_status,
        "total_findings": len(findings),
        "findings": findings[:max_findings],
        "truncated": max(0, len(findings) - max_findings),
    }


def build_messages(meta: dict, runs: list[ToolRun], max_findings: int) -> list[dict]:
    data = _condense(runs, max_findings)
    user = (
        f"Target(s): {', '.join(meta.get('targets', []))}\n"
        f"Profile: {meta.get('profile')}\n"
        f"Scan data (JSON):\n{json.dumps(data, ensure_ascii=False)}"
    )
    return [{"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user}]


def analyze(meta: dict, runs: list[ToolRun], cfg: dict) -> str:
    """Send the findings to the configured model and return its Markdown report.
    Any transport problem is returned as a readable note, never raised, so a scan
    is never lost because the AI endpoint was down."""
    base = str(cfg.get("base_url", "http://localhost:11434/v1")).rstrip("/")
    model = cfg.get("model", "fongai")
    timeout = int(cfg.get("timeout", 120))
    max_findings = int(cfg.get("max_findings", 200))
    messages = build_messages(meta, runs, max_findings)
    body = json.dumps({"model": model, "messages": messages,
                       "temperature": float(cfg.get("temperature", 0.2)),
                       "stream": False}).encode()
    headers = {"Content-Type": "application/json"}
    key = os.environ.get(cfg.get("api_key_env", "")) if cfg.get("api_key_env") else None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    opener = cfg.get("_opener") or urllib.request.urlopen
    req = urllib.request.Request(f"{base}/chat/completions", data=body, headers=headers, method="POST")
    try:
        with opener(req, timeout=timeout) as resp:
            payload = json.loads(resp.read())
    except HTTPError as e:
        return f"_AI analysis unavailable: {model} endpoint returned HTTP {e.code}._"
    except (URLError, TimeoutError, OSError) as e:
        return f"_AI analysis unavailable: could not reach {base} ({e})._"
    except (ValueError, json.JSONDecodeError) as e:
        return f"_AI analysis unavailable: bad response from {base} ({e})._"
    return extract_text(payload) or "_AI analysis unavailable: empty response._"


def extract_text(payload: dict) -> str:
    try:
        return payload["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""
