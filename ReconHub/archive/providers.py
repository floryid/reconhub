from __future__ import annotations

import re
from urllib.parse import urlparse
from urllib.parse import urljoin

from ReconHub.http.client import HTTPClient


URL_ATTR_PATTERN = re.compile(r"""(?:href|action|src)=["']([^"']+)["']""", re.IGNORECASE)
RAW_URL_PATTERN = re.compile(r"""https?://[^\s"'<>]+|/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+""")


class ArchiveCollector:
    def __init__(self, http: HTTPClient) -> None:
        self.http = http

    async def collect(self, target: str) -> list[str]:
        parsed = urlparse(target if target.startswith("http") else f"https://{target}")
        base = f"{parsed.scheme}://{parsed.netloc}"
        response = await self.http.safe_get(base)
        if not response.get("ok"):
            return []
        html = response.get("text", "")
        discovered: list[str] = []
        raw_candidates = URL_ATTR_PATTERN.findall(html) + RAW_URL_PATTERN.findall(html)
        for raw_url in raw_candidates:
            absolute = urljoin(base, raw_url)
            parsed_url = urlparse(absolute)
            if parsed_url.scheme not in {"http", "https"}:
                continue
            if parsed_url.netloc != parsed.netloc:
                continue
            if not parsed_url.path and not parsed_url.query:
                continue
            discovered.append(absolute)
        final_url = response.get("url", base)
        if urlparse(final_url).path or "?" in final_url:
            discovered.append(final_url)
        return sorted(dict.fromkeys(discovered))
