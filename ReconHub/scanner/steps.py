from __future__ import annotations

from collections import defaultdict
from urllib.parse import parse_qs, urlparse

from ReconHub.ai.assistant import AIAssistant
from ReconHub.archive.providers import ArchiveCollector
from ReconHub.core.events import EventBus
from ReconHub.core.models import (
    CrawledForm,
    Finding,
    ParameterCluster,
    ReflectionResult,
    ScanGraph,
    ScanResult,
    TechnologyFingerprint,
)
from ReconHub.core.scope import is_safe_active_target
from ReconHub.core.settings import SecurityTestingSettings
from ReconHub.crawler.async_crawler import AsyncCrawler
from ReconHub.http.client import HTTPClient
from ReconHub.javascript.analyzer import SmartJSAnalyzer
from ReconHub.scanner.payloads import get_payloads

SEARCH_NAMES = {"q", "query", "search", "keyword"}
ID_NAMES = {"id", "uid", "pid", "userid"}
REDIRECT_NAMES = {"url", "next", "redirect", "return"}
AUTH_NAMES = {"token", "auth", "authorization", "access_token", "refresh_token", "jwt"}
FILE_NAMES = {"file", "filename", "path", "filepath", "download"}
CSRF_NAMES = {"csrf", "csrf_token", "_token", "xsrf", "xsrf_token"}
CREDENTIAL_NAMES = {"username", "user", "email", "login", "password", "passwd", "pwd"}
OTP_NAMES = {"otp", "code", "pin", "totp"}
PAGINATION_NAMES = {"page", "limit", "offset", "per_page", "size"}
SORT_NAMES = {"sort", "order", "orderby", "direction"}
FILTER_NAMES = {"filter", "from", "to", "start", "end", "date", "status", "type", "category", "role"}
CALLBACK_NAMES = {"callback", "return_to", "continue", "cb"}
DEBUG_NAMES = {"debug", "test", "dev", "stage", "staging"}


def _dedupe_strings(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        normalized = item.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def _same_origin(url: str, target: str) -> bool:
    parsed_url = urlparse(url)
    parsed_target = urlparse(target)
    if not parsed_url.netloc:
        return True
    return parsed_url.netloc == parsed_target.netloc


def _finding_key(finding: Finding) -> tuple[str, str, str]:
    return (finding.category, finding.title, finding.evidence)


def _append_unique_finding(result: ScanResult, finding: Finding, events: EventBus, source: str) -> None:
    if any(_finding_key(existing) == _finding_key(finding) for existing in result.findings):
        return
    result.findings.append(finding)
    _publish_finding(events, finding, source)


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = _finding_key(finding)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result


def _publish_finding(events: EventBus, finding: Finding, source: str) -> None:
    events.emit(
        "finding",
        title=finding.title,
        severity=finding.severity,
        evidence=finding.evidence,
        confidence=finding.confidence,
        source=source,
    )


async def subdomain_discovery_step(result: ScanResult, events: EventBus) -> ScanResult:
    base = urlparse(result.target)
    host = (base.netloc or result.target).strip().strip("/")
    result.subdomains = _dedupe_strings([host])
    events.emit("subdomains", count=len(result.subdomains), items=result.subdomains)
    return result


async def http_probe_step(result: ScanResult, http: HTTPClient, events: EventBus) -> ScanResult:
    alive: list[str] = []
    parsed_target = urlparse(result.target if result.target.startswith("http") else f"https://{result.target}")
    preferred_scheme = parsed_target.scheme or "https"
    for host in result.subdomains:
        candidates = [host] if host.startswith("http") else [f"{preferred_scheme}://{host}"]
        if preferred_scheme == "https" and not host.startswith("http"):
            candidates.append(f"http://{host}")
        for candidate in candidates:
            response = await http.safe_get(candidate)
            if response["ok"] and response.get("status_code", 0) < 500:
                alive.append(response.get("url", candidate))
                break
    result.alive_hosts = _dedupe_strings(alive)
    events.emit("http_probe", count=len(result.alive_hosts), items=result.alive_hosts)
    return result


async def js_analysis_step(
    result: ScanResult, crawler: AsyncCrawler, analyzer: SmartJSAnalyzer, events: EventBus
) -> ScanResult:
    js_targets = result.alive_hosts or [result.target]
    js_files = await crawler.discover_js(js_targets)
    seen_js_urls = {analysis.file_url for analysis in result.javascript}
    for file_url, content in js_files.items():
        if file_url in seen_js_urls:
            continue
        result.javascript.append(analyzer.analyze(file_url, content))
        seen_js_urls.add(file_url)
    for analysis in result.javascript:
        for secret in analysis.potential_secrets:
            finding = Finding(
                category="secret",
                title=f"Potential secret in {analysis.file_url}",
                severity="high",
                evidence=secret,
                confidence=min(95, analysis.risk_score),
            )
            _append_unique_finding(result, finding, events, "javascript")
    events.emit(
        "javascript",
        count=len(result.javascript),
        items=_dedupe_strings([analysis.file_url for analysis in result.javascript]),
        endpoints=sum(len(analysis.endpoints) for analysis in result.javascript),
    )
    return result


async def archive_step(result: ScanResult, archive: ArchiveCollector, events: EventBus) -> ScanResult:
    archived = await archive.collect(result.target)
    result.archived_urls = _dedupe_strings([url for url in archived if _same_origin(url, result.target)])
    events.emit("archive", count=len(result.archived_urls), items=result.archived_urls)
    return result


async def parameter_intelligence_step(result: ScanResult, crawler: AsyncCrawler, events: EventBus) -> ScanResult:
    buckets: dict[str, set[str]] = defaultdict(set)
    parameter_candidates: set[str] = set()
    urls_for_parameters = list(result.archived_urls)
    parameter_sources = await crawler.collect_parameter_sources(result.alive_hosts or [result.target])
    result.crawled_form_actions = _dedupe_strings(parameter_sources.get("form_actions", []))
    result.crawled_pages = _dedupe_strings(parameter_sources.get("visited_pages", []))
    urls_for_parameters.extend(parameter_sources.get("urls", []))
    urls_for_parameters.extend(result.crawled_form_actions)
    parameter_candidates.update(parameter_sources.get("field_names", []))
    result.crawled_forms = []
    for form in parameter_sources.get("forms", []) or []:
        action = str(form.get("action", "")).strip()
        method = str(form.get("method", "GET")).strip().upper()
        fields = [str(item).strip() for item in (form.get("fields", []) or []) if str(item).strip()]
        if not action:
            continue
        result.crawled_forms.append(CrawledForm(action=action, method=method or "GET", fields=_dedupe_strings(fields)))
    for analysis in result.javascript:
        parameter_candidates.update(analysis.hidden_parameters)
        for endpoint in analysis.endpoints:
            if "?" in endpoint:
                urls_for_parameters.append(endpoint)
    for url in urls_for_parameters:
        parsed = urlparse(url)
        for param in parse_qs(parsed.query).keys():
            normalized = param.strip()
            if normalized:
                parameter_candidates.add(normalized)
    for param in sorted(parameter_candidates):
        lowered = param.lower()
        if lowered in CREDENTIAL_NAMES:
            buckets["Credential Parameters"].add(param)
        elif lowered in CSRF_NAMES:
            buckets["CSRF Parameters"].add(param)
        elif lowered in OTP_NAMES:
            buckets["OTP Parameters"].add(param)
        elif lowered in AUTH_NAMES:
            buckets["Auth Parameters"].add(param)
        elif lowered in REDIRECT_NAMES or lowered in CALLBACK_NAMES:
            buckets["Redirect/Callback Parameters"].add(param)
        elif lowered in FILE_NAMES:
            buckets["File Parameters"].add(param)
        elif lowered in SEARCH_NAMES:
            buckets["Search Parameters"].add(param)
        elif lowered in ID_NAMES:
            buckets["ID Parameters"].add(param)
        elif lowered in PAGINATION_NAMES:
            buckets["Pagination Parameters"].add(param)
        elif lowered in SORT_NAMES:
            buckets["Sort Parameters"].add(param)
        elif lowered in FILTER_NAMES:
            buckets["Filter Parameters"].add(param)
        elif lowered in DEBUG_NAMES:
            buckets["Debug Parameters"].add(param)
        else:
            buckets["Interesting Parameters"].add(param)
    result.discovered_parameters = sorted(parameter_candidates)
    cluster_severity = {
        "Credential Parameters": "high",
        "Auth Parameters": "high",
        "CSRF Parameters": "medium",
        "OTP Parameters": "high",
        "Redirect/Callback Parameters": "medium",
        "File Parameters": "high",
        "Debug Parameters": "medium",
        "ID Parameters": "low",
        "Search Parameters": "low",
        "Pagination Parameters": "info",
        "Sort Parameters": "info",
        "Filter Parameters": "info",
        "Interesting Parameters": "low",
    }
    severity_weight = {"high": 32, "medium": 22, "low": 12, "info": 6}
    result.parameter_clusters = []
    for name, values in buckets.items():
        severity = cluster_severity.get(name, "low")
        risk_score = min(100, 40 + len(values) * 8 + severity_weight.get(severity, 10))
        result.parameter_clusters.append(ParameterCluster(cluster_name=name, parameters=sorted(values), risk_score=risk_score))
    for cluster in result.parameter_clusters:
        severity = cluster_severity.get(cluster.cluster_name, "low")
        if severity in {"high", "medium"}:
            finding = Finding(
                category="parameter",
                title=f"{cluster.cluster_name} discovered",
                severity=severity,
                evidence=", ".join(cluster.parameters),
                confidence=86 if severity == "high" else 78,
            )
            _append_unique_finding(result, finding, events, "parameters")
    events.emit(
        "parameters",
        count=len(result.parameter_clusters),
        items=[
            f"{cluster.cluster_name}: {', '.join(cluster.parameters)}"
            for cluster in result.parameter_clusters
        ],
        raw_parameters=result.discovered_parameters,
        form_actions=result.crawled_form_actions,
        crawled_pages=result.crawled_pages,
    )
    return result


async def parameter_probe_step(
    result: ScanResult, http: HTTPClient, security: SecurityTestingSettings, events: EventBus
) -> ScanResult:
    if not security.active_testing:
        events.emit("parameter_probe", enabled=False, reason="disabled")
        return result
    if not is_safe_active_target(result.target):
        events.emit("parameter_probe", enabled=False, reason="target_not_allowed")
        return result

    payloads = get_payloads(security.payload_profile)
    candidates = list(result.discovered_parameters)[: max(1, security.max_parameter_tests)]
    hosts = result.alive_hosts[:3] or [result.target]
    total = len(hosts) * len(candidates) * len(payloads)
    tested = 0
    hits = 0
    for host in hosts:
        for param in candidates:
            for payload in payloads:
                tested += 1
                response = await http.safe_get(host, params={param: payload})
                if not response.get("ok"):
                    if tested == 1 or tested % 10 == 0:
                        events.emit(
                            "parameter_probe_progress",
                            enabled=True,
                            tested=tested,
                            total=total,
                            host=host,
                            param=param,
                            status="request_failed",
                        )
                    continue
                body = response.get("text", "")
                content_type = response.get("content_type", "").lower()
                probability = _estimate_xss_probability(body, content_type, payload)
                if tested == 1 or tested % 5 == 0 or probability >= 80:
                    events.emit(
                        "parameter_probe_progress",
                        enabled=True,
                        tested=tested,
                        total=total,
                        host=host,
                        param=param,
                        probability=probability,
                        profile=security.payload_profile,
                    )
                if probability >= 80:
                    hits += 1
                    finding = Finding(
                        category="xss",
                        title="Parameter reflection candidate (local active test)",
                        severity="high",
                        evidence=f"{host} | param={param}",
                        confidence=probability,
                        metadata={"payload_profile": security.payload_profile},
                    )
                    _append_unique_finding(result, finding, events, "parameter_probe")
                    if security.stop_on_first_high:
                        break
            if security.stop_on_first_high and hits:
                break
        if security.stop_on_first_high and hits:
            break
    events.emit(
        "parameter_probe",
        enabled=True,
        tested=tested,
        hits=hits,
        profile=security.payload_profile,
        total=total,
        stopped=bool(security.stop_on_first_high and hits),
    )
    return result


async def reflection_step(
    result: ScanResult, http: HTTPClient, security: SecurityTestingSettings, events: EventBus
) -> ScanResult:
    if not security.active_testing:
        events.emit("reflection", enabled=False, reason="disabled", count=0, items=[])
        return result
    if not is_safe_active_target(result.target):
        events.emit("reflection", enabled=False, reason="target_not_allowed", count=0, items=[])
        return result

    payloads = get_payloads(security.payload_profile)
    payload = payloads[1] if len(payloads) > 1 else payloads[0]
    reflection_items: list[str] = []
    for host in result.alive_hosts[:3] or [result.target]:
        response = await http.safe_get(host, params={"q": payload})
        body = response.get("text", "")
        content_type = response.get("content_type", "").lower()
        reflection = ReflectionResult(
            payload=payload,
            reflected=payload in body and "html" in content_type,
            quote_double='"' in body,
            quote_single="'" in body,
            tag_escape="<svg" in body,
            attribute_injection="onload=" in body,
            script_context="<script" in body,
            xss_probability=_estimate_xss_probability(body, content_type, payload),
        )
        result.reflection_results.append(reflection)
        if reflection.xss_probability >= 80:
            reflection_items.append(host)
            finding = Finding(
                category="xss",
                title="High probability reflection sink",
                severity="high",
                evidence=host,
                confidence=reflection.xss_probability,
            )
            _append_unique_finding(result, finding, events, "reflection")
    events.emit(
        "reflection",
        enabled=True,
        count=len(result.reflection_results),
        items=_dedupe_strings(reflection_items),
    )
    return result


async def technology_detection_step(result: ScanResult, http: HTTPClient, events: EventBus) -> ScanResult:
    fingerprint = TechnologyFingerprint()
    if result.alive_hosts:
        response = await http.safe_get(result.alive_hosts[0])
        headers = response.get("headers", {})
        server = headers.get("server") or headers.get("Server")
        powered_by = headers.get("x-powered-by") or headers.get("X-Powered-By")
        generator = headers.get("x-generator") or headers.get("X-Generator")
        fingerprint.web_server = server
        fingerprint.language = powered_by or generator
        text = response.get("text", "")
        text_lower = text.lower()
        cookies = " ".join(value for key, value in headers.items() if key.lower() == "set-cookie").lower()
        if "laravel" in text_lower or "laravel_session" in cookies:
            fingerprint.framework = "Laravel"
        elif "wp-content" in text_lower or "wordpress" in text_lower:
            fingerprint.framework = "WordPress"
        elif "__next" in text_lower or "_next/static" in text_lower:
            fingerprint.framework = "Next.js"
        elif "react" in text_lower and not fingerprint.framework:
            fingerprint.framework = "React"
        if "graphql" in text_lower:
            fingerprint.auth.append("GraphQL")
        if "jwt" in text_lower or "bearer " in text_lower:
            fingerprint.auth.append("JWT")
        fingerprint.security_headers = {
            "content-security-policy": bool(headers.get("content-security-policy") or headers.get("Content-Security-Policy")),
            "x-frame-options": bool(headers.get("x-frame-options") or headers.get("X-Frame-Options")),
            "x-content-type-options": bool(
                headers.get("x-content-type-options") or headers.get("X-Content-Type-Options")
            ),
            "strict-transport-security": bool(
                headers.get("strict-transport-security") or headers.get("Strict-Transport-Security")
            ),
        }
        missing = [name for name, present in fingerprint.security_headers.items() if not present]
        if missing:
            fingerprint.extras.extend(f"missing-header:{name}" for name in missing)
        fingerprint.auth = _dedupe_strings(fingerprint.auth)
    result.technologies = fingerprint
    events.emit(
        "technology",
        server=fingerprint.web_server or "unknown",
        framework=fingerprint.framework or "unknown",
        language=fingerprint.language or "unknown",
    )
    return result


async def graph_step(result: ScanResult, events: EventBus) -> ScanResult:
    nodes: set[str] = set()
    edges: list[tuple[str, str]] = []
    root = urlparse(result.target).netloc or result.target
    nodes.add(root)

    def add_path(path_or_url: str) -> None:
        parsed = urlparse(path_or_url)
        path = parsed.path if parsed.scheme else path_or_url
        segments = [segment for segment in path.strip("/").split("/") if segment]
        if not segments:
            return
        parent = root
        current_path = ""
        for segment in segments:
            current_path = f"{current_path}/{segment}" if current_path else f"/{segment}"
            nodes.add(current_path)
            edges.append((parent, current_path))
            parent = current_path

    for js in result.javascript:
        for endpoint in js.endpoints:
            add_path(endpoint)
    for archived_url in result.archived_urls:
        add_path(archived_url)
    unique_edges = list(dict.fromkeys(edges))
    result.graph = ScanGraph(nodes=sorted(nodes), edges=unique_edges)
    events.emit(
        "graph",
        nodes=len(result.graph.nodes),
        edges=len(result.graph.edges),
        items=result.graph.nodes,
    )
    return result


async def plugin_step(result: ScanResult, plugins: list, events: EventBus) -> ScanResult:
    context = {
        "target": result.target,
        "alive_hosts": result.alive_hosts,
        "javascript": result.javascript,
        "technologies": result.technologies,
        "archived_urls": result.archived_urls,
    }
    plugin_finding_count = 0
    for plugin in plugins:
        data = await plugin.run(context)
        for finding in data.get("findings", []):
            built_finding = Finding(**finding)
            before_count = len(result.findings)
            _append_unique_finding(
                result,
                built_finding,
                events,
                str(finding.get("metadata", {}).get("source", plugin.name)),
            )
            if len(result.findings) > before_count:
                plugin_finding_count += 1
    events.emit(
        "plugins",
        count=len(plugins),
        findings=plugin_finding_count,
        items=_dedupe_strings([plugin.name for plugin in plugins]),
    )
    return result


async def ai_prioritization_step(result: ScanResult, assistant: AIAssistant, events: EventBus) -> ScanResult:
    result.findings = _dedupe_findings(result.findings)
    for index, finding in enumerate(result.findings):
        result.findings[index].confidence = min(100, max(1, finding.confidence))
    result.ai_summary = assistant.summarize(result)
    result.findings.sort(key=lambda item: (item.confidence, item.severity), reverse=True)
    events.emit("ai", summary_ready=bool(result.ai_summary), summary=result.ai_summary)
    return result


def _estimate_xss_probability(body: str, content_type: str, payload: str) -> int:
    content = (content_type or "").lower()
    body_text = body or ""
    if not payload or payload not in body_text:
        if "html" in content:
            return 15
        if "json" in content or "javascript" in content:
            return 10
        return 5

    score = 30
    if "html" in content:
        score += 20
    elif "json" in content or "javascript" in content:
        score += 8
    elif "xml" in content:
        score += 10
    else:
        score += 4

    lowered = body_text.lower()
    if "&lt;" in lowered or "&gt;" in lowered or "&quot;" in lowered or "&#x" in lowered:
        score -= 8

    if "<svg" in lowered:
        score += 16
    if "onload=" in lowered or "onerror=" in lowered or "ontoggle=" in lowered or "onfocus=" in lowered:
        score += 14
    if "<script" in lowered or "</script" in lowered:
        score += 8
    if '"' in body_text:
        score += 8
    if "'" in body_text:
        score += 6

    if score < 1:
        return 1
    return min(score, 95)
