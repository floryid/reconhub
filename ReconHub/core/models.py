from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Finding:
    category: str
    title: str
    severity: str
    evidence: str
    confidence: int
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class JSAnalysis:
    file_url: str
    endpoints: list[str] = field(default_factory=list)
    graphql: list[str] = field(default_factory=list)
    hidden_parameters: list[str] = field(default_factory=list)
    potential_secrets: list[str] = field(default_factory=list)
    internal_urls: list[str] = field(default_factory=list)
    admin_routes: list[str] = field(default_factory=list)
    risk_score: int = 0


@dataclass(slots=True)
class ParameterCluster:
    cluster_name: str
    parameters: list[str]
    risk_score: int


@dataclass(slots=True)
class ReflectionResult:
    payload: str
    reflected: bool
    quote_double: bool
    quote_single: bool
    tag_escape: bool
    attribute_injection: bool
    script_context: bool
    xss_probability: int


@dataclass(slots=True)
class TechnologyFingerprint:
    web_server: str | None = None
    framework: str | None = None
    language: str | None = None
    auth: list[str] = field(default_factory=list)
    extras: list[str] = field(default_factory=list)
    security_headers: dict[str, bool] = field(default_factory=dict)


@dataclass(slots=True)
class ScanGraph:
    nodes: list[str] = field(default_factory=list)
    edges: list[tuple[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class CrawledForm:
    action: str
    method: str
    fields: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    target: str
    subdomains: list[str] = field(default_factory=list)
    alive_hosts: list[str] = field(default_factory=list)
    javascript: list[JSAnalysis] = field(default_factory=list)
    archived_urls: list[str] = field(default_factory=list)
    crawled_pages: list[str] = field(default_factory=list)
    crawled_form_actions: list[str] = field(default_factory=list)
    crawled_forms: list[CrawledForm] = field(default_factory=list)
    discovered_parameters: list[str] = field(default_factory=list)
    parameter_clusters: list[ParameterCluster] = field(default_factory=list)
    reflection_results: list[ReflectionResult] = field(default_factory=list)
    technologies: TechnologyFingerprint = field(default_factory=TechnologyFingerprint)
    graph: ScanGraph = field(default_factory=ScanGraph)
    findings: list[Finding] = field(default_factory=list)
    ai_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
