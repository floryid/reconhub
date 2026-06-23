from __future__ import annotations

from ReconHub.ai.assistant import AIAssistant
from ReconHub.archive.providers import ArchiveCollector
from ReconHub.core.events import EventBus
from ReconHub.core.models import Finding, ScanResult
from ReconHub.core.plugin_loader import PluginLoader
from ReconHub.core.settings import AppSettings
from ReconHub.crawler.async_crawler import AsyncCrawler
from ReconHub.database.store import SQLiteStore
from ReconHub.http.client import HTTPClient
from ReconHub.javascript.analyzer import SmartJSAnalyzer
from ReconHub.modules.pipeline import ScanPipeline
from ReconHub.scanner.steps import (
    ai_prioritization_step,
    archive_step,
    graph_step,
    http_probe_step,
    js_analysis_step,
    parameter_intelligence_step,
    parameter_probe_step,
    plugin_step,
    reflection_step,
    subdomain_discovery_step,
    technology_detection_step,
)


class ReconOrchestrator:
    def __init__(self, settings: AppSettings, store: SQLiteStore, assistant: AIAssistant) -> None:
        self.settings = settings
        self.store = store
        self.assistant = assistant
        self.events = EventBus()
        self.http = HTTPClient(settings.http)
        self.crawler = AsyncCrawler(self.http, settings.crawler)
        self.archive = ArchiveCollector(self.http)
        self.js_analyzer = SmartJSAnalyzer()
        self.plugins = PluginLoader().load()

    async def scan(self) -> ScanResult:
        self.events.emit("scan_started", target=self.settings.target)
        result = ScanResult(target=self.settings.target)
        try:
            pipeline = ScanPipeline(
                steps=[
                    lambda current: subdomain_discovery_step(current, self.events),
                    lambda current: http_probe_step(current, self.http, self.events),
                    lambda current: js_analysis_step(current, self.crawler, self.js_analyzer, self.events),
                    lambda current: archive_step(current, self.archive, self.events),
                    lambda current: parameter_intelligence_step(current, self.crawler, self.events),
                    lambda current: parameter_probe_step(current, self.http, self.settings.security, self.events),
                    lambda current: reflection_step(current, self.http, self.settings.security, self.events),
                    lambda current: technology_detection_step(current, self.http, self.events),
                    lambda current: graph_step(current, self.events),
                    lambda current: plugin_step(current, self.plugins, self.events),
                    lambda current: ai_prioritization_step(current, self.assistant, self.events),
                ]
            )
            result = await pipeline.run(result)
            self.store.initialize()
            self.store.save_result(result)
            if not result.findings:
                result.findings.append(
                    Finding(
                        category="info",
                        title="No critical findings yet",
                        severity="info",
                        evidence="Pipeline selesai dan data dasar berhasil dikumpulkan.",
                        confidence=60,
                    )
                )
                self.events.emit(
                    "finding",
                    title="No critical findings yet",
                    severity="info",
                    evidence="Pipeline selesai dan data dasar berhasil dikumpulkan.",
                    confidence=60,
                    source="orchestrator",
                )
            self.events.emit(
                "scan_finished",
                target=result.target,
                subdomains=len(result.subdomains),
                alive_hosts=len(result.alive_hosts),
                js_files=len(result.javascript),
                parameter_clusters=len(result.parameter_clusters),
                findings=len(result.findings),
            )
            return result
        finally:
            await self.http.aclose()
