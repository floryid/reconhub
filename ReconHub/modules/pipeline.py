from __future__ import annotations

from dataclasses import dataclass
from typing import Awaitable, Callable

from ReconHub.core.models import ScanResult

PipelineStep = Callable[[ScanResult], Awaitable[ScanResult]]


@dataclass(slots=True)
class ScanPipeline:
    steps: list[PipelineStep]

    async def run(self, result: ScanResult) -> ScanResult:
        current = result
        for step in self.steps:
            current = await step(current)
        return current
