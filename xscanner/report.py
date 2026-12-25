"""Writes findings.json and a self-contained report.html."""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .models import SEV_RANK, SEVERITIES, ToolRun

COLORS = {"critical": "#b42318", "high": "#d9480f", "medium": "#b08800", "low": "#1f6feb", "info": "#6e7781"}


def write_reports(outdir: Path, meta: dict, runs: list[ToolRun]) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    findings = sorted((f for r in runs for f in r.findings), key=lambda f: -SEV_RANK[f.severity])
    data = {"meta": meta, "runs": [r.to_dict() for r in runs], "findings": [f.to_dict() for f in findings]}
    (outdir / "findings.json").write_text(json.dumps(data, indent=2))
    (outdir / "report.html").write_text(render_html(meta, runs))


def render_html(meta: dict, runs: list[ToolRun]) -> str:
    e = lambda s: html.escape(str(s if s is not None else ""))  # noqa: E731
    findings = sorted((f for r in runs for f in r.findings), key=lambda f: (-SEV_RANK[f.severity], f.tool))
    counts = Counter(f.severity for f in findings)

    tiles = "".join(
        f'<label class="tile" style="--c:{COLORS[s]}"><input type="checkbox" class="sev" value="{s}" checked>'
        f'<b>{counts.get(s, 0)}</b><span>{s}</span></label>'
        for s in reversed(SEVERITIES))

    rows = []
    for f in findings:
        refs = " ".join(
            f'<a href="{e(r)}" target="_blank" rel="noreferrer">{e(r)}</a>' if r.startswith("http") else e(r)
            for r in f.references)
        detail = "".join(filter(None, [
            f"<p>{e(f.description)}</p>" if f.description else "",
            f"<pre>{e(f.evidence)}</pre>" if f.evidence else "",
            f"<p class='refs'>{refs}</p>" if refs else "",
        ]))
        rows.append(
            f'<tr data-sev="{f.severity}"><td><span class="pill" style="--c:{COLORS[f.severity]}">{f.severity}</span></td>'
            f"<td>{e(f.tool)}</td><td><details><summary>{e(f.title)}</summary>{detail}</details></td>"
            f"<td class='loc'>{e(f.location)}</td></tr>")

    run_rows = "".join(
        f"<tr><td>{e(r.tool)}</td><td class='loc'>{e(r.target)}</td><td class='st-{e(r.status)}'>{e(r.status)}</td>"
        f"<td>{r.duration}s</td><td>{len(r.findings)}</td><td class='loc'>{e(r.message)}</td></tr>"
        for r in runs)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xscanner report</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--ink:#1c2128;--muted:#59636e;--line:#e3e6ea}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1216;--card:#171b21;--ink:#e6e9ed;--muted:#9aa4af;--line:#2a3038}}}}
*{{box-sizing:border-box}} body{{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--ink)}}
main{{max-width:1200px;margin:0 auto;padding:32px 20px}} h1{{margin:0 0 4px;font-size:24px}} h2{{font-size:16px;margin:32px 0 12px}}
.meta{{color:var(--muted)}} .tiles{{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}}
.tile{{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--c);border-radius:8px;padding:10px 16px;min-width:110px;cursor:pointer;display:flex;flex-direction:column}}
.tile input{{display:none}} .tile b{{font-size:24px}} .tile span{{color:var(--muted);text-transform:capitalize}}
.tile:has(input:not(:checked)){{opacity:.4}}
input[type=search]{{width:100%;padding:8px 12px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;margin-top:12px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}} th{{font-size:12px;color:var(--muted);text-transform:uppercase}}
.pill{{display:inline-block;padding:1px 8px;border-radius:10px;background:var(--c);color:#fff;font-size:12px;text-transform:capitalize}}
.loc{{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}} summary{{cursor:pointer}}
pre{{white-space:pre-wrap;background:var(--bg);padding:8px;border-radius:6px;font-size:12px;max-height:300px;overflow:auto}}
.refs{{font-size:12px;word-break:break-all}} .st-ok{{color:#1a7f37}} .st-error,.st-timeout,.st-missing{{color:#cf222e}}
</style></head><body><main>
<h1>Xscanner report</h1>
<div class="meta">Targets: {e(", ".join(meta.get("targets", [])))} &middot; Tools: {e(", ".join(meta.get("tools", [])))}
&middot; Started {e(meta.get("started"))} &middot; {e(meta.get("duration"))}s</div>
<div class="tiles">{tiles}</div>
<input type="search" id="q" placeholder="Filter findings by text, tool or location">
<table id="findings"><thead><tr><th>Severity</th><th>Tool</th><th>Finding</th><th>Location</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="4">No findings.</td></tr>'}</tbody></table>
<h2>Tool runs</h2>
<table><thead><tr><th>Tool</th><th>Target</th><th>Status</th><th>Time</th><th>Findings</th><th>Notes</th></tr></thead>
<tbody>{run_rows}</tbody></table>
</main><script>
const q=document.getElementById('q'),boxes=[...document.querySelectorAll('.sev')];
function apply(){{const t=q.value.toLowerCase(),on=new Set(boxes.filter(b=>b.checked).map(b=>b.value));
document.querySelectorAll('#findings tbody tr[data-sev]').forEach(r=>{{r.style.display=on.has(r.dataset.sev)&&r.textContent.toLowerCase().includes(t)?'':'none'}})}}
q.addEventListener('input',apply);boxes.forEach(b=>b.addEventListener('change',apply));
</script></body></html>
"""
