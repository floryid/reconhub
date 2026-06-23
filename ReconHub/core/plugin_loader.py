from __future__ import annotations

import importlib
import pkgutil
from types import ModuleType
from typing import Protocol


class ReconPlugin(Protocol):
    name: str

    async def run(self, context: dict) -> dict: ...


class PluginLoader:
    def __init__(self, package: str = "ReconHub.plugins") -> None:
        self.package = package

    def discover(self) -> list[ModuleType]:
        package = importlib.import_module(self.package)
        modules: list[ModuleType] = []
        for info in pkgutil.iter_modules(package.__path__, package.__name__ + "."):
            modules.append(importlib.import_module(info.name))
        return modules

    def load(self) -> list[ReconPlugin]:
        plugins: list[ReconPlugin] = []
        for module in self.discover():
            plugin = getattr(module, "PLUGIN", None)
            if plugin is not None:
                plugins.append(plugin)
        return plugins
