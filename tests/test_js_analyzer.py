from ReconHub.javascript.analyzer import SmartJSAnalyzer


def test_js_analyzer_extracts_endpoints_and_secrets() -> None:
    analyzer = SmartJSAnalyzer()
    result = analyzer.analyze(
        "https://example.com/app.js",
        "const a='/api/internal/user'; const b='/admin/export'; const c='/graphql'; "
        "const key='AIzaSyDemoKeyDemoKeyDemoKey123';",
    )
    assert "/api/internal/user" in result.endpoints
    assert "/admin/export" in result.endpoints
    assert "/graphql" in result.graphql
    assert result.potential_secrets
    assert result.risk_score >= 80
