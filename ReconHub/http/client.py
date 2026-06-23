from __future__ import annotations

from typing import Any

import httpx

from ReconHub.core.settings import HTTPSettings


class HTTPClient:
    def __init__(self, settings: HTTPSettings) -> None:
        self.settings = settings
        self._client = httpx.AsyncClient(
            timeout=settings.timeout,
            headers={"User-Agent": settings.user_agent},
            follow_redirects=settings.follow_redirects,
            http2=True,
        )

    async def safe_get(self, url: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        try:
            response = await self._client.get(url, params=params)
            return {
                "ok": response.status_code < 500,
                "status_code": response.status_code,
                "text": response.text,
                "headers": dict(response.headers),
                "url": str(response.url),
                "content_type": response.headers.get("content-type", ""),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "text": "", "headers": {}, "url": url, "content_type": ""}

    async def aclose(self) -> None:
        await self._client.aclose()
