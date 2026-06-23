from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from ReconHub.ai.assistant import AIAssistant
from ReconHub.app.live_terminal import LiveTerminalDashboard
from ReconHub.core.exporters import export_graph, export_html, export_markdown, export_json, export_pdf
from ReconHub.core.settings import AppSettings
from ReconHub.database.store import SQLiteStore
from ReconHub.scanner.orchestrator import ReconOrchestrator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ReconHub AI CLI")
    parser.add_argument("--target", required=True, help="Target URL or domain")
    parser.add_argument("--workspace", default="workspace", help="Output workspace path")
    parser.add_argument("--format", nargs="*", default=["json", "md", "html"], choices=["json", "md", "html", "pdf"])
    parser.add_argument("--crawl-depth", type=int, default=None, help="Kedalaman crawl internal (default: 2)")
    parser.add_argument("--crawl-pages", type=int, default=None, help="Maksimal halaman internal yang di-crawl (default: 12)")
    parser.add_argument("--active-testing", action="store_true", help="Aktifkan active parameter testing (dibatasi untuk localhost/private)")
    parser.add_argument("--payload-profile", default="modern", choices=["basic", "modern"], help="Profil payload untuk active testing")
    parser.add_argument("--max-param-tests", type=int, default=25, help="Maksimal parameter yang diuji (default: 25)")
    return parser


def _normalize_formats(formats: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in formats:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


async def run_scan(
    target: str,
    workspace: str,
    formats: list[str],
    crawl_depth: int | None,
    crawl_pages: int | None,
    active_testing: bool,
    payload_profile: str,
    max_param_tests: int,
) -> Path:
    settings = AppSettings.default(target=target, workspace=Path(workspace))
    if crawl_depth is not None:
        settings.crawler.max_depth = max(0, crawl_depth)
    if crawl_pages is not None:
        settings.crawler.max_pages = max(1, crawl_pages)
    settings.security.active_testing = bool(active_testing)
    settings.security.payload_profile = payload_profile
    settings.security.max_parameter_tests = max(1, max_param_tests)
    store = SQLiteStore(settings.database.sqlite_path)
    assistant = AIAssistant(settings.ai)
    orchestrator = ReconOrchestrator(settings=settings, store=store, assistant=assistant)
    dashboard = LiveTerminalDashboard(target=settings.target, workspace=settings.workspace)
    dashboard.bind(orchestrator.events)
    dashboard.start()
    normalized_formats = _normalize_formats(formats)
    try:
        result = await orchestrator.scan()

        output_dir = settings.workspace / "reports"
        output_dir.mkdir(parents=True, exist_ok=True)
        if "json" in normalized_formats:
            export_json(result, output_dir / "report.json")
        if "md" in normalized_formats:
            export_markdown(result, output_dir / "report.md")
        if "html" in normalized_formats:
            export_html(result, output_dir / "report.html")
        if "pdf" in normalized_formats:
            export_pdf(result, output_dir / "report.pdf")
        export_graph(result, output_dir / "graph.html")
        dashboard.finalize(result, output_dir)
    except Exception as exc:
        dashboard.fail(str(exc))
        raise
    finally:
        dashboard.stop()
    return output_dir


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    output_dir = asyncio.run(
        run_scan(
            args.target,
            args.workspace,
            args.format,
            args.crawl_depth,
            args.crawl_pages,
            args.active_testing,
            args.payload_profile,
            args.max_param_tests,
        )
    )
    print(f"Report akhir tersedia di: {output_dir}")


if __name__ == "__main__":
    main()
