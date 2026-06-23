import asyncio

from ReconHub.core.events import EventBus
from ReconHub.core.models import JSAnalysis, ScanResult, TechnologyFingerprint
from ReconHub.core.settings import normalize_target
from ReconHub.javascript.analyzer import SmartJSAnalyzer
from ReconHub.plugins.graphql import GraphQLPlugin
from ReconHub.plugins.headers import HeadersPlugin
from ReconHub.scanner.steps import graph_step, subdomain_discovery_step


def test_subdomain_discovery_uses_real_target_host_only() -> None:
    result = ScanResult(target="https://example.com")
    updated = asyncio.run(subdomain_discovery_step(result, EventBus()))
    assert updated.subdomains == ["example.com"]


def test_normalize_target_adds_https_and_trims_trailing_slash() -> None:
    assert normalize_target("Example.com/") == "https://example.com"


def test_graph_step_uses_real_paths_without_static_demo_nodes() -> None:
    result = ScanResult(
        target="https://example.com",
        javascript=[JSAnalysis(file_url="https://example.com/app.js", endpoints=["/api/user", "/admin/export"])],
        archived_urls=["https://example.com/search?q=test"],
    )
    updated = asyncio.run(graph_step(result, EventBus()))
    assert "login" not in updated.graph.nodes
    assert "/api" in updated.graph.nodes
    assert "/admin" in updated.graph.nodes
    assert "/search" in updated.graph.nodes


def test_graphql_plugin_requires_actual_signal() -> None:
    plugin = GraphQLPlugin()
    empty_result = asyncio.run(plugin.run({"target": "https://example.com", "javascript": [], "technologies": None}))
    assert empty_result["findings"] == []

    signal_result = asyncio.run(
        plugin.run(
            {
                "target": "https://example.com",
                "javascript": [JSAnalysis(file_url="https://example.com/app.js", graphql=["/graphql"])],
                "technologies": None,
            }
        )
    )
    assert signal_result["findings"]


def test_js_analyzer_normalizes_absolute_endpoints() -> None:
    analyzer = SmartJSAnalyzer()
    analysis = analyzer.analyze(
        "https://example.com/app.js",
        "fetch('https://example.com/api/users'); axios.get('/admin/export');",
    )
    assert "/api/users" in analysis.endpoints
    assert "/admin/export" in analysis.endpoints


def test_headers_plugin_reports_only_missing_headers() -> None:
    plugin = HeadersPlugin()
    no_issue = asyncio.run(
        plugin.run(
            {
                "technologies": TechnologyFingerprint(
                    security_headers={
                        "content-security-policy": True,
                        "x-frame-options": True,
                    }
                )
            }
        )
    )
    assert no_issue["findings"] == []
