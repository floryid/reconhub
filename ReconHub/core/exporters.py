from __future__ import annotations

from pathlib import Path

import orjson

from ReconHub.core.models import ScanResult
from ReconHub.reports.graph import export_interactive_graph


def export_json(result: ScanResult, path: Path) -> None:
    path.write_bytes(orjson.dumps(result.to_dict(), option=orjson.OPT_INDENT_2))


def export_markdown(result: ScanResult, path: Path) -> None:
    lines = [
        f"# ReconHub AI Report: {result.target}",
        "",
        "## AI Summary",
        result.ai_summary or "Belum ada ringkasan AI.",
        "",
        "## Crawled Pages",
        *[f"- {url}" for url in result.crawled_pages],
        "",
        "## Forms",
        *[
            f"- [{form.method}] {form.action} | fields: {', '.join(form.fields) if form.fields else '-'}"
            for form in result.crawled_forms
        ],
        "",
        "## Alive Hosts",
        *[f"- {host}" for host in result.alive_hosts],
        "",
        "## Findings",
        *[
            f"- [{item.severity}] {item.title} | confidence={item.confidence} | {item.evidence}"
            for item in result.findings
        ],
        "",
        "## Raw Parameters",
        *[f"- {param}" for param in result.discovered_parameters],
        "",
        "## Parameter Clusters",
        *[
            f"- {cluster.cluster_name}: {', '.join(cluster.parameters)} (score {cluster.risk_score})"
            for cluster in result.parameter_clusters
        ],
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def export_html(result: ScanResult, path: Path) -> None:
    html = f"""
    <html>
      <head>
        <meta charset="utf-8">
        <title>ReconHub Report</title>
        <style>
          body {{ background: #0f172a; color: #e2e8f0; font-family: Arial, sans-serif; padding: 24px; }}
          h1, h2 {{ color: #38bdf8; }}
          code {{ color: #f8fafc; background: #1e293b; padding: 2px 4px; }}
          .card {{ background: #111827; border: 1px solid #334155; padding: 16px; margin-bottom: 16px; border-radius: 12px; }}
        </style>
      </head>
      <body>
        <h1>ReconHub AI Report</h1>
        <div class="card"><strong>Target:</strong> {result.target}</div>
        <div class="card"><h2>AI Summary</h2><p>{result.ai_summary}</p></div>
        <div class="card"><h2>Crawled Pages</h2><ul>{''.join(f'<li>{url}</li>' for url in result.crawled_pages)}</ul></div>
        <div class="card"><h2>Forms</h2><ul>{''.join(f'<li>[{form.method}] {form.action} | fields: {", ".join(form.fields) if form.fields else "-"}</li>' for form in result.crawled_forms)}</ul></div>
        <div class="card"><h2>Alive Hosts</h2><ul>{''.join(f'<li>{host}</li>' for host in result.alive_hosts)}</ul></div>
        <div class="card"><h2>Findings</h2><ul>{''.join(f'<li>[{item.severity}] {item.title} - {item.evidence}</li>' for item in result.findings)}</ul></div>
        <div class="card"><h2>Raw Parameters</h2><ul>{''.join(f'<li>{param}</li>' for param in result.discovered_parameters)}</ul></div>
        <div class="card"><h2>Parameter Clusters</h2><ul>{''.join(f'<li>{cluster.cluster_name}: {", ".join(cluster.parameters)} (score {cluster.risk_score})</li>' for cluster in result.parameter_clusters)}</ul></div>
      </body>
    </html>
    """
    path.write_text(html, encoding="utf-8")


def export_pdf(result: ScanResult, path: Path) -> None:
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise RuntimeError("Install optional dependency 'reconhub-ai[report]' untuk export PDF.") from exc

    html_path = path.with_suffix(".html")
    export_html(result, html_path)
    HTML(filename=str(html_path)).write_pdf(str(path))


def export_graph(result: ScanResult, path: Path) -> None:
    export_interactive_graph(result.graph, path)
