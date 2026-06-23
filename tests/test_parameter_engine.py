import asyncio

from ReconHub.core.events import EventBus
from ReconHub.core.models import JSAnalysis, ScanResult
from ReconHub.crawler.async_crawler import AsyncCrawler
from ReconHub.scanner.steps import parameter_intelligence_step


class DummyCrawler:
    async def collect_parameter_sources(self, targets: list[str]) -> dict[str, list[str]]:
        return {
            "urls": ["https://example.com/profile?token=abc"],
            "form_actions": ["https://example.com/upload"],
            "field_names": ["csrf_token", "redirect", "file"],
        }


class DummyHTTP:
    async def safe_get(self, url: str) -> dict:
        pages = {
            "https://example.com/": {
                "ok": True,
                "text": '<a href="/account?tab=profile">Account</a><form action="/upload"><input name="csrf_token"></form>',
                "url": "https://example.com/",
                "content_type": "text/html",
            },
            "https://example.com/account": {
                "ok": True,
                "text": '<a href="/settings?next=/dashboard">Settings</a><input name="redirect">',
                "url": "https://example.com/account",
                "content_type": "text/html",
            },
        }
        return pages.get(url, {"ok": False, "text": "", "url": url, "content_type": "text/html"})


def test_parameter_intelligence_groups_common_parameters() -> None:
    result = ScanResult(
        target="https://example.com",
        archived_urls=[
            "https://example.com/search?q=test&id=1",
            "https://example.com/redirect?next=/home",
            "https://example.com/export?userid=1",
        ],
        javascript=[JSAnalysis(file_url="https://example.com/app.js", hidden_parameters=["access_token"])],
    )
    updated = asyncio.run(parameter_intelligence_step(result, DummyCrawler(), EventBus()))
    clusters = {cluster.cluster_name: cluster.parameters for cluster in updated.parameter_clusters}
    assert "Search Parameters" in clusters
    assert "Redirect/Callback Parameters" in clusters
    assert "ID Parameters" in clusters
    assert "Auth Parameters" in clusters
    assert "File Parameters" in clusters
    assert "csrf_token" in updated.discovered_parameters


def test_collect_parameter_sources_crawls_internal_pages() -> None:
    crawler = AsyncCrawler(DummyHTTP())
    sources = asyncio.run(crawler.collect_parameter_sources(["https://example.com/"]))
    assert "https://example.com/account?tab=profile" in sources["urls"]
    assert "https://example.com/upload" in sources["form_actions"]
    assert "csrf_token" in sources["field_names"]
    assert "redirect" in sources["field_names"]
