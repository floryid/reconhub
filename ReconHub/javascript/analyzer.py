from __future__ import annotations

import re
from urllib.parse import urlparse

from ReconHub.core.models import JSAnalysis


ENDPOINT_RE = re.compile(
    r"""(?P<endpoint>/(?:api|admin|debug|graphql)[A-Za-z0-9_\-/]*|https?://[A-Za-z0-9.\-_/]+(?:api|graphql|admin|debug)[A-Za-z0-9_\-/]*)""",
    re.IGNORECASE,
)
GRAPHQL_RE = re.compile(r"""/(?:graphql|gql)[A-Za-z0-9_\-/]*""", re.IGNORECASE)
PARAM_RE = re.compile(
    r"""(?:[?&](?P<param>[a-zA-Z_][a-zA-Z0-9_]{1,20})=)|(?:["'](?P<param2>[a-zA-Z_][a-zA-Z0-9_]{1,20})["']\s*:)"""
)
AWS_RE = re.compile(r"""AKIA[0-9A-Z]{16}""")
FIREBASE_RE = re.compile(r"""AIza[0-9A-Za-z\-_]{20,}""")
JWT_HINT_RE = re.compile(r"""jwt|bearer|authorization""", re.IGNORECASE)
INTERNAL_RE = re.compile(r"""https?://[^"']*(?:internal|admin|staging)[^"']*""", re.IGNORECASE)
FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete)|open)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE)
SENSITIVE_KEYS_RE = re.compile(
    r"""\b(password|passwd|pwd|email|username|user|login|csrf|csrf_token|_token|token|access_token|refresh_token|otp|code|redirect|return_to|next|url|callback|file|path)\b\s*[:=]""",
    re.IGNORECASE,
)


class SmartJSAnalyzer:
    def analyze(self, file_url: str, content: str) -> JSAnalysis:
        endpoints = {
            _normalize_endpoint(match.group("endpoint"))
            for match in ENDPOINT_RE.finditer(content)
        }
        endpoints.update(_normalize_endpoint(item) for item in FETCH_RE.findall(content))
        endpoints.discard("")
        normalized_endpoints = sorted(endpoints)
        graphql = sorted(set(GRAPHQL_RE.findall(content)))
        params = sorted(
            {
                m.group("param") or m.group("param2")
                for m in PARAM_RE.finditer(content)
                if m.group("param") or m.group("param2")
            }
        )
        params = sorted(set(params) | {item.lower() for item in SENSITIVE_KEYS_RE.findall(content)})
        secrets = sorted(set(AWS_RE.findall(content) + FIREBASE_RE.findall(content)))
        internal_urls = sorted(set(INTERNAL_RE.findall(content)))
        admin_routes = [endpoint for endpoint in normalized_endpoints if endpoint.startswith("/admin")]
        risk_score = min(
            100,
            35
            + len(normalized_endpoints) * 10
            + len(secrets) * 30
            + len(graphql) * 15
            + len(internal_urls) * 10
            + (10 if JWT_HINT_RE.search(content) else 0),
        )
        return JSAnalysis(
            file_url=file_url,
            endpoints=normalized_endpoints,
            graphql=graphql,
            hidden_parameters=params,
            potential_secrets=secrets,
            internal_urls=internal_urls,
            admin_routes=admin_routes,
            risk_score=risk_score,
        )


def _normalize_endpoint(value: str) -> str:
    candidate = value.strip()
    if not candidate:
        return ""
    if candidate.startswith("http://") or candidate.startswith("https://"):
        parsed = urlparse(candidate)
        return parsed.path or candidate
    return candidate
