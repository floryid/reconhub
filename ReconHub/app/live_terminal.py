from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Sequence

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ReconHub.core.events import Event, EventBus
from ReconHub.core.models import ScanResult


class LiveTerminalDashboard:
    def __init__(self, target: str, workspace: Path) -> None:
        self.console = Console()
        self.target = target
        self.workspace = workspace
        self.stage = "Booting Recon Engine"
        self.status = "initializing"
        self.metrics = {
            "subdomains": 0,
            "alive_hosts": 0,
            "javascript": 0,
            "parameters": 0,
            "findings": 0,
        }
        self.subdomains: list[str] = []
        self.live_hosts: list[str] = []
        self.js_files: list[str] = []
        self.archive_urls: list[str] = []
        self.parameter_clusters: deque[str] = deque(maxlen=8)
        self.form_actions: deque[str] = deque(maxlen=6)
        self.raw_parameters: deque[str] = deque(maxlen=12)
        self.crawled_pages: deque[str] = deque(maxlen=8)
        self.recent_logs: deque[str] = deque(maxlen=14)
        self.recent_findings: deque[tuple[str, str, str]] = deque(maxlen=8)
        self.seen_finding_keys: set[tuple[str, str, str]] = set()
        self.last_log_message = ""
        self.parameter_probe_status = "Active testing: disabled"
        self.parameter_probe_attempts: deque[str] = deque(maxlen=8)
        self.ai_summary = "AI summary belum tersedia."
        self.live: Live | None = None

    def bind(self, events: EventBus) -> None:
        events.subscribe("scan_started", self._on_scan_started)
        events.subscribe("subdomains", self._on_subdomains)
        events.subscribe("http_probe", self._on_http_probe)
        events.subscribe("javascript", self._on_javascript)
        events.subscribe("archive", self._on_archive)
        events.subscribe("parameters", self._on_parameters)
        events.subscribe("parameter_probe_progress", self._on_parameter_probe_progress)
        events.subscribe("parameter_probe", self._on_parameter_probe)
        events.subscribe("reflection", self._on_reflection)
        events.subscribe("technology", self._on_technology)
        events.subscribe("graph", self._on_graph)
        events.subscribe("plugins", self._on_plugins)
        events.subscribe("finding", self._on_finding)
        events.subscribe("ai", self._on_ai)
        events.subscribe("scan_finished", self._on_scan_finished)

    def start(self) -> None:
        self.live = Live(
            self.render(),
            console=self.console,
            refresh_per_second=8,
            vertical_overflow="visible",
        )
        self.live.start()

    def stop(self) -> None:
        if self.live is not None:
            self.live.update(self.render())
            self.live.stop()
            self.live = None

    def refresh(self) -> None:
        if self.live is not None:
            self.live.update(self.render())

    def finalize(self, result: ScanResult, output_dir: Path) -> None:
        self.stage = "Report export completed"
        self.status = "done"
        self.metrics["subdomains"] = len(result.subdomains)
        self.metrics["alive_hosts"] = len(result.alive_hosts)
        self.metrics["javascript"] = len(result.javascript)
        self.metrics["parameters"] = len(result.parameter_clusters)
        self.metrics["findings"] = len(result.findings)
        self.subdomains = list(result.subdomains)
        self.live_hosts = list(result.alive_hosts)
        self.js_files = [item.file_url for item in result.javascript]
        self.parameter_clusters.clear()
        self.parameter_clusters.extend(
            f"{cluster.cluster_name}: {', '.join(cluster.parameters)}" for cluster in result.parameter_clusters
        )
        self.form_actions.clear()
        self.form_actions.extend(result.crawled_form_actions[:6])
        self.raw_parameters.clear()
        self.raw_parameters.extend(result.discovered_parameters[:12])
        self.crawled_pages.clear()
        self.crawled_pages.extend(result.crawled_pages[:8])
        self.ai_summary = result.ai_summary or self.ai_summary
        self._log(f"Report tersimpan di {output_dir}")

    def fail(self, message: str) -> None:
        self.status = "failed"
        self.stage = "Scan aborted"
        self._log(f"Error: {message}")

    def render(self):
        width = self.console.size.width
        return Group(
            self._render_header(),
            self._render_metrics(),
            self._render_discovery_section(width),
            self._render_activity_section(width),
            self._render_findings(),
            self._render_summary(),
        )

    def _render_header(self) -> Panel:
        header = Text()
        header.append("ReconHub AI Live Terminal\n", style="bold cyan")
        header.append(f"Target: {self.target}\n", style="white")
        header.append(f"Workspace: {self.workspace}\n", style="bright_black")
        header.append(f"Status: {self.status.upper()} | Stage: {self.stage}", style="bold magenta")
        return Panel(header, border_style="bright_blue")

    def _render_metrics(self) -> Table:
        table = Table(expand=True, box=None)
        table.add_column("Subdomains", justify="center", no_wrap=False, overflow="fold")
        table.add_column("Alive Hosts", justify="center", no_wrap=False, overflow="fold")
        table.add_column("JS Files", justify="center", no_wrap=False, overflow="fold")
        table.add_column("Param Clusters", justify="center", no_wrap=False, overflow="fold")
        table.add_column("Findings", justify="center", no_wrap=False, overflow="fold")
        table.add_row(
            str(self.metrics["subdomains"]),
            str(self.metrics["alive_hosts"]),
            str(self.metrics["javascript"]),
            str(self.metrics["parameters"]),
            str(self.metrics["findings"]),
        )
        return table

    def _render_discovery_section(self, width: int):
        if width < 120:
            return Group(
                self._render_list_panel("Subdomains", self.subdomains, "Belum ada subdomain.", "cyan"),
                self._render_list_panel("Live Hosts", self.live_hosts, "Belum ada host hidup.", "green"),
                self._render_list_panel("JavaScript URLs", self.js_files, "Belum ada JavaScript URL.", "blue"),
            )
        table = Table(expand=True, show_header=True)
        table.add_column("Subdomains", ratio=1, no_wrap=False, overflow="fold")
        table.add_column("Live Hosts", ratio=1, no_wrap=False, overflow="fold")
        table.add_column("JavaScript URLs", ratio=2, no_wrap=False, overflow="fold")
        table.add_row(
            self._format_lines(self.subdomains, empty_text="Belum ada subdomain."),
            self._format_lines(self.live_hosts, empty_text="Belum ada host hidup."),
            self._format_lines(self.js_files, empty_text="Belum ada JavaScript URL."),
        )
        return table

    def _render_activity_section(self, width: int):
        if width < 120:
            return Group(
                self._render_list_panel("Archive URLs", self.archive_urls, "Belum ada archive URL.", "yellow"),
                self._render_list_panel("Logs", list(self.recent_logs), "Menunggu event...", "magenta"),
            )
        table = Table(expand=True, show_header=True)
        table.add_column("Archive URLs", ratio=2, no_wrap=False, overflow="fold")
        table.add_column("Logs", ratio=2, no_wrap=False, overflow="fold")
        table.add_row(
            self._format_lines(self.archive_urls, empty_text="Belum ada archive URL."),
            self._format_lines(self.recent_logs, empty_text="Menunggu event..."),
        )
        return table

    def _render_findings(self) -> Table:
        table = Table(title="Recent Findings", expand=True)
        table.add_column("Severity", width=10, no_wrap=False, overflow="fold")
        table.add_column("Title", ratio=2, no_wrap=False, overflow="fold")
        table.add_column("Evidence", ratio=2, no_wrap=False, overflow="fold")
        if not self.recent_findings:
            table.add_row("info", "Belum ada finding real-time", "-")
            return table
        for severity, title, evidence in self.recent_findings:
            color = {"high": "red", "medium": "yellow", "low": "cyan", "info": "green"}.get(severity, "white")
            table.add_row(f"[{color}]{severity}[/{color}]", title, evidence)
        return table

    def _render_summary(self) -> Panel:
        extras = "\n".join(self.parameter_clusters) or "Belum ada cluster parameter."
        content = Text()
        content.append("Parameter Clusters\n", style="bold")
        content.append(f"{extras}\n\n")
        content.append("Form Actions\n", style="bold")
        content.append(f"{self._format_lines(list(self.form_actions), 'Belum ada form action.')}\n\n")
        content.append("Crawled Pages\n", style="bold")
        content.append(f"{self._format_lines(list(self.crawled_pages), 'Belum ada halaman yang di-crawl.')}\n\n")
        content.append("Raw Parameters\n", style="bold")
        content.append(f"{self._format_lines(list(self.raw_parameters), 'Belum ada parameter mentah.')}\n\n")
        content.append("Active Testing\n", style="bold")
        content.append(f"{self.parameter_probe_status}\n")
        content.append(f"{self._format_lines(list(self.parameter_probe_attempts), 'Belum ada pengujian aktif.')}\n\n")
        content.append("AI Summary\n", style="bold")
        content.append(self.ai_summary)
        return Panel(content, title="Live Intelligence", border_style="magenta")

    def _format_lines(self, items: Sequence[str], empty_text: str) -> str:
        if not items:
            return empty_text
        return "\n".join(f"- {item}" for item in items)

    def _render_list_panel(self, title: str, items: Sequence[str], empty_text: str, border_style: str) -> Panel:
        return Panel(
            self._format_lines(items, empty_text),
            title=title,
            border_style=border_style,
            expand=True,
        )

    def _log(self, message: str) -> None:
        if message == self.last_log_message:
            return
        self.last_log_message = message
        self.recent_logs.appendleft(message)
        self.refresh()

    def _on_scan_started(self, event: Event) -> None:
        self.status = "running"
        self.stage = "Scan pipeline started"
        self._log(f"Memulai scan untuk {event.payload['target']}")

    def _on_subdomains(self, event: Event) -> None:
        self.stage = "Subdomain discovery"
        self.metrics["subdomains"] = event.payload["count"]
        self.subdomains = list(event.payload.get("items", []))
        self._log(f"Subdomain ditemukan: {event.payload['count']}")

    def _on_http_probe(self, event: Event) -> None:
        self.stage = "HTTP probing"
        self.metrics["alive_hosts"] = event.payload["count"]
        self.live_hosts = list(event.payload.get("items", []))
        self._log(f"Host hidup: {event.payload['count']}")

    def _on_javascript(self, event: Event) -> None:
        self.stage = "JavaScript analysis"
        self.metrics["javascript"] = event.payload["count"]
        self.js_files = list(event.payload.get("items", []))
        self._log(
            f"JS dianalisis: {event.payload['count']} file | endpoint: {event.payload.get('endpoints', 0)}"
        )

    def _on_archive(self, event: Event) -> None:
        self.stage = "Archive collection"
        self.archive_urls = list(event.payload.get("items", []))
        self._log(f"Archive URL terkumpul: {event.payload['count']}")

    def _on_parameters(self, event: Event) -> None:
        self.stage = "Parameter intelligence"
        self.metrics["parameters"] = event.payload["count"]
        self.parameter_clusters.clear()
        self.parameter_clusters.extend(event.payload.get("items", [])[:5])
        self.form_actions.clear()
        self.form_actions.extend(event.payload.get("form_actions", [])[:6])
        self.crawled_pages.clear()
        self.crawled_pages.extend(event.payload.get("crawled_pages", [])[:8])
        self.raw_parameters.clear()
        self.raw_parameters.extend(event.payload.get("raw_parameters", [])[:12])
        self._log(
            f"Cluster parameter: {event.payload['count']} | raw={len(event.payload.get('raw_parameters', []))} | forms={len(event.payload.get('form_actions', []))} | pages={len(event.payload.get('crawled_pages', []))}"
        )

    def _on_parameter_probe_progress(self, event: Event) -> None:
        if not event.payload.get("enabled", False):
            return
        tested = event.payload.get("tested", 0)
        total = event.payload.get("total", 0)
        host = event.payload.get("host", "")
        param = event.payload.get("param", "")
        probability = event.payload.get("probability")
        suffix = f" prob={probability}" if isinstance(probability, int) else ""
        self.parameter_probe_attempts.appendleft(f"{tested}/{total} {host} ?{param}{suffix}".strip())
        if tested == 1 or tested % 10 == 0:
            self._log(f"Active parameter test progress: {tested}/{total}")

    def _on_parameter_probe(self, event: Event) -> None:
        enabled = bool(event.payload.get("enabled", False))
        if not enabled:
            reason = str(event.payload.get("reason", "disabled"))
            self.parameter_probe_status = f"Active testing: disabled ({reason})"
            self._log(f"Active testing disabled: {reason}")
            return
        tested = int(event.payload.get("tested", 0) or 0)
        total = int(event.payload.get("total", 0) or 0)
        hits = int(event.payload.get("hits", 0) or 0)
        profile = str(event.payload.get("profile", "modern"))
        stopped = bool(event.payload.get("stopped", False))
        stop_note = " (stopped on first high)" if stopped else ""
        self.parameter_probe_status = f"Active testing: profile={profile} tested={tested}/{total} hits={hits}{stop_note}"
        self._log(f"Active testing done: tested={tested} hits={hits}")

    def _on_reflection(self, event: Event) -> None:
        self.stage = "Reflection analysis"
        if event.payload.get("enabled") is False:
            self._log(f"Reflection disabled: {event.payload.get('reason', 'disabled')}")
            return
        self._log(f"Reflection checked: {event.payload['count']}")

    def _on_technology(self, event: Event) -> None:
        self.stage = "Technology detection"
        self._log(
            f"Fingerprint: server={event.payload['server']} framework={event.payload['framework']} language={event.payload['language']}"
        )

    def _on_graph(self, event: Event) -> None:
        self.stage = "Relationship graph"
        self._log(f"Graph nodes={event.payload['nodes']} edges={event.payload['edges']}")

    def _on_plugins(self, event: Event) -> None:
        self.stage = "Plugin execution"
        self._log(f"Plugin berjalan: {event.payload['count']} | finding plugin: {event.payload.get('findings', 0)}")

    def _on_finding(self, event: Event) -> None:
        finding_key = (
            str(event.payload["severity"]),
            str(event.payload["title"]),
            str(event.payload["evidence"]),
        )
        if finding_key in self.seen_finding_keys:
            return
        self.seen_finding_keys.add(finding_key)
        self.metrics["findings"] = len(self.seen_finding_keys)
        self.recent_findings.appendleft(finding_key)
        self._log(f"Finding [{event.payload['severity']}] {event.payload['title']}")

    def _on_ai(self, event: Event) -> None:
        self.stage = "AI prioritization"
        self.ai_summary = event.payload.get("summary", self.ai_summary)
        self._log("AI summary selesai dibuat")

    def _on_scan_finished(self, event: Event) -> None:
        self.status = "finishing"
        self.stage = "Exporting reports"
        self.metrics["subdomains"] = event.payload.get("subdomains", self.metrics["subdomains"])
        self.metrics["alive_hosts"] = event.payload["alive_hosts"]
        self.metrics["javascript"] = event.payload["js_files"]
        self.metrics["parameters"] = event.payload.get("parameter_clusters", self.metrics["parameters"])
        self.metrics["findings"] = event.payload["findings"]
        self._log("Pipeline scan selesai, menyiapkan export report")
