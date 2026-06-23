from __future__ import annotations

import asyncio
import re
from collections import deque
from urllib.parse import urljoin, urlparse

from ReconHub.http.client import HTTPClient
from ReconHub.core.settings import CrawlerSettings


JS_PATTERN = re.compile(r"""<script[^>]+src=["']([^"']+\.js[^"']*)["']""", re.IGNORECASE)
INLINE_SCRIPT_PATTERN = re.compile(r"""<script\b(?![^>]*\bsrc=)[^>]*>(?P<body>[\s\S]*?)</script>""", re.IGNORECASE)
FORM_BLOCK_PATTERN = re.compile(r"""<form\b(?P<attrs>[^>]*)>(?P<body>[\s\S]*?)</form>""", re.IGNORECASE)
FORM_ACTION_PATTERN = re.compile(r"""action=["']([^"']*)["']""", re.IGNORECASE)
FORM_METHOD_PATTERN = re.compile(r"""method=["']([^"']+)["']""", re.IGNORECASE)
INPUT_NAME_PATTERN = re.compile(r"""<(?:input|select|textarea)[^>]*name=["']([^"']+)["'][^>]*>""", re.IGNORECASE)
QUERY_ATTR_PATTERN = re.compile(r"""(?:href|action|src)=["']([^"']+\?[^"']*)["']""", re.IGNORECASE)
LINK_ATTR_PATTERN = re.compile(r"""(?:href|action)=["']([^"']+)["']""", re.IGNORECASE)


class AsyncCrawler:
    def __init__(self, http: HTTPClient, settings: CrawlerSettings | None = None) -> None:
        self.http = http
        self.settings = settings or CrawlerSettings()

    async def discover_js(self, targets: list[str]) -> dict[str, str]:
        pages = await self.crawl_pages(
            targets,
            max_depth=min(2, max(0, self.settings.max_depth)),
            max_pages=max(1, min(self.settings.max_pages, 25)),
        )
        results: dict[str, str] = {}
        for page in pages:
            html = page.get("text", "")
            page_url = page.get("url", "")
            assets = {urljoin(page_url, path) for path in JS_PATTERN.findall(html)} if page_url else set()
            for asset in assets:
                body = await self.http.safe_get(asset)
                if body.get("ok") and "javascript" in body.get("content_type", "").lower():
                    results[asset] = body.get("text", "")
            for index, match in enumerate(INLINE_SCRIPT_PATTERN.finditer(html), start=1):
                script_body = match.group("body").strip()
                if len(script_body) < 20:
                    continue
                results[f"{page.get('url', page_url)}#inline-script-{index}"] = script_body
        return results

    async def collect_parameter_sources(self, targets: list[str]) -> dict[str, list[str]]:
        pages = await self.crawl_pages(
            targets,
            max_depth=max(0, self.settings.max_depth),
            max_pages=max(1, min(self.settings.max_pages, 50)),
        )
        urls: list[str] = []
        form_actions: list[str] = []
        field_names: list[str] = []
        forms: list[dict[str, object]] = []
        visited_pages: list[str] = []
        for page in pages:
            html = page.get("text", "")
            page_url = page.get("url", "")
            if page_url:
                visited_pages.append(page_url)
            urls.append(page_url)
            for raw in QUERY_ATTR_PATTERN.findall(html):
                urls.append(urljoin(page_url, raw))
            for form_match in FORM_BLOCK_PATTERN.finditer(html):
                attrs = form_match.group("attrs") or ""
                body = form_match.group("body") or ""
                raw_action = ""
                action_match = FORM_ACTION_PATTERN.search(attrs)
                if action_match:
                    raw_action = action_match.group(1) or ""
                action_url = urljoin(page_url, raw_action or page_url)
                method_match = FORM_METHOD_PATTERN.search(attrs)
                method = (method_match.group(1) if method_match else "GET").upper()
                fields = []
                for field in INPUT_NAME_PATTERN.findall(body):
                    normalized = field.strip()
                    if normalized:
                        field_names.append(normalized)
                        fields.append(normalized)
                form_actions.append(action_url)
                forms.append({"action": action_url, "method": method, "fields": list(dict.fromkeys(fields))})
        return {
            "urls": list(dict.fromkeys(urls)),
            "form_actions": list(dict.fromkeys(form_actions)),
            "field_names": list(dict.fromkeys(field_names)),
            "visited_pages": list(dict.fromkeys(visited_pages)),
            "forms": forms,
        }

    async def crawl_pages(self, targets: list[str], max_depth: int, max_pages: int) -> list[dict[str, str]]:
        if not targets:
            return []
        seed = targets[0]
        parsed_seed = urlparse(seed if seed.startswith("http") else f"https://{seed}")
        queue: deque[tuple[str, int]] = deque((target, 0) for target in targets)
        visited: set[str] = set()
        pages: list[dict[str, str]] = []

        while queue and len(pages) < max_pages:
            current_url, depth = queue.popleft()
            normalized_url = self._normalize_url(current_url)
            if not normalized_url or normalized_url in visited:
                continue
            visited.add(normalized_url)
            response = await self.http.safe_get(normalized_url)
            if not response.get("ok") or "html" not in response.get("content_type", "").lower():
                continue
            pages.append(response)
            if depth >= max_depth:
                continue
            for link in self._extract_internal_links(response.get("text", ""), response.get("url", normalized_url), parsed_seed.netloc):
                if link not in visited:
                    queue.append((link, depth + 1))
        return pages

    def _extract_internal_links(self, html: str, page_url: str, scope_host: str) -> list[str]:
        links: list[str] = []
        for raw in LINK_ATTR_PATTERN.findall(html):
            absolute = urljoin(page_url, raw)
            parsed = urlparse(absolute)
            if parsed.scheme not in {"http", "https"}:
                continue
            if parsed.netloc != scope_host:
                continue
            links.append(self._normalize_url(absolute))
        return list(dict.fromkeys(link for link in links if link))

    def _normalize_url(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return ""
        path = parsed.path or "/"
        return f"{parsed.scheme}://{parsed.netloc}{path}"
