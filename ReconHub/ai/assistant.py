from __future__ import annotations

from ReconHub.core.models import ScanResult
from ReconHub.core.settings import AISettings


class AIAssistant:
    def __init__(self, settings: AISettings) -> None:
        self.settings = settings

    def summarize(self, result: ScanResult) -> str:
        tech = ", ".join(
            filter(None, [result.technologies.framework, result.technologies.language, result.technologies.web_server])
        )
        graphql = any(js.graphql for js in result.javascript)
        jwt_like = "JWT" in result.technologies.auth or any("jwt" in finding.title.lower() for finding in result.findings)
        internal = sorted(
            {
                endpoint
                for js in result.javascript
                for endpoint in js.endpoints
                if "internal" in endpoint or endpoint.startswith("/admin")
            }
        )
        missing_headers = [name for name, present in result.technologies.security_headers.items() if not present]
        finding_count = len(result.findings)
        priorities = [
            "kontrol akses",
            "validasi input GraphQL" if graphql else "pengujian endpoint sensitif",
            "konfigurasi autentikasi JWT" if jwt_like else "review parameter sensitif",
        ]
        if missing_headers:
            priorities.append("hardening security headers")
        return (
            f"Target menggunakan {tech or 'stack yang belum teridentifikasi penuh'}. "
            f"Ditemukan {finding_count} finding unik dan {len(internal)} endpoint internal/admin. "
            f"Prioritaskan analisis {', '.join(priorities)}."
        )
