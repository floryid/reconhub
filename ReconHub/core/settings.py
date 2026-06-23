from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse, urlunparse


@dataclass(slots=True)
class DatabaseSettings:
    sqlite_path: Path
    postgres_dsn: str | None = None
    redis_url: str | None = None
    elasticsearch_url: str | None = None


@dataclass(slots=True)
class AISettings:
    provider: str = "heuristic"
    model: str = "reconhub-local"
    enabled: bool = True


@dataclass(slots=True)
class HTTPSettings:
    timeout: float = 10.0
    concurrency: int = 20
    follow_redirects: bool = True
    user_agent: str = "ReconHub-AI/0.1"


@dataclass(slots=True)
class CrawlerSettings:
    max_depth: int = 2
    max_pages: int = 12


@dataclass(slots=True)
class SecurityTestingSettings:
    active_testing: bool = False
    payload_profile: str = "modern"
    max_parameter_tests: int = 25
    stop_on_first_high: bool = True


@dataclass(slots=True)
class AppSettings:
    target: str
    workspace: Path
    database: DatabaseSettings
    ai: AISettings = field(default_factory=AISettings)
    http: HTTPSettings = field(default_factory=HTTPSettings)
    crawler: CrawlerSettings = field(default_factory=CrawlerSettings)
    security: SecurityTestingSettings = field(default_factory=SecurityTestingSettings)
    dark_mode: bool = True
    live_dashboard: bool = True

    @classmethod
    def default(cls, target: str, workspace: Path) -> "AppSettings":
        workspace.mkdir(parents=True, exist_ok=True)
        normalized_target = normalize_target(target)
        return cls(
            target=normalized_target,
            workspace=workspace,
            database=DatabaseSettings(sqlite_path=workspace / "reconhub.db"),
        )


def normalize_target(target: str) -> str:
    candidate = target.strip()
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    if not netloc and parsed.path:
        netloc = parsed.path.lower()
        path = ""
    normalized = parsed._replace(scheme=scheme, netloc=netloc, path=path, params="", fragment="")
    return urlunparse(normalized)
