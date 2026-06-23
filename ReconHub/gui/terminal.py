from __future__ import annotations

import asyncio
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Container
from textual.widgets import Button, Footer, Header, Input, Log, Static

from ReconHub.ai.assistant import AIAssistant
from ReconHub.core.settings import AppSettings
from ReconHub.database.store import SQLiteStore
from ReconHub.scanner.orchestrator import ReconOrchestrator


class ReconHubTerminal(App[None]):
    CSS = """
    Screen {
        background: #0f172a;
        color: #e2e8f0;
    }
    #panel {
        padding: 1 2;
    }
    #analysis {
        height: 8;
        border: round #38bdf8;
        padding: 1;
        background: #020617;
        color: #e2e8f0;
        margin-top: 1;
    }
    #status {
        height: 3;
        border: round #8b5cf6;
        padding: 1;
        margin: 1 0;
        background: #111827;
        color: #c4b5fd;
    }
    #log {
        height: 1fr;
        border: round #1d4ed8;
        background: #020617;
        color: #bfdbfe;
    }
    #target {
        margin-bottom: 1;
    }
    Button {
        width: 24;
        margin-bottom: 1;
        background: #06b6d4;
        color: #020617;
        text-style: bold;
    }
    Button:disabled {
        background: #334155;
        color: #94a3b8;
    }
    """

    BINDINGS = [("ctrl+r", "focus_target", "Focus Target")]

    def __init__(self) -> None:
        super().__init__()
        self._spinner_frames = ["[ cyan ]Scan Pulse 01[/]", "[ blue ]Scan Pulse 02[/]", "[ magenta ]Scan Pulse 03[/]"]
        self._frame_index = 0
        self._scan_stage = "Idle"
        self._animation_timer = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="panel"):
            yield Input(placeholder="https://target.com", id="target")
            yield Input(placeholder="Active testing (localhost/private): off/on", id="active_testing")
            yield Input(placeholder="Payload profile: modern/basic", id="payload_profile")
            yield Input(placeholder="Max param tests: 25", id="max_param_tests")
            yield Button("Scan", id="scan")
            yield Static("System ready. Waiting for target.", id="status")
            yield Log(id="log")
            yield Static("AI analysis akan muncul di sini.", id="analysis")
        yield Footer()

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "scan":
            return
        target = self.query_one("#target", Input).value.strip()
        active_raw = self.query_one("#active_testing", Input).value.strip().lower()
        profile_raw = self.query_one("#payload_profile", Input).value.strip().lower()
        max_tests_raw = self.query_one("#max_param_tests", Input).value.strip()
        log = self.query_one("#log", Log)
        analysis = self.query_one("#analysis", Static)
        status = self.query_one("#status", Static)
        scan_button = self.query_one("#scan", Button)
        if not target:
            log.write("Masukkan target terlebih dahulu.")
            return
        active_testing = active_raw in {"1", "true", "on", "yes", "y"}
        payload_profile = profile_raw if profile_raw in {"modern", "basic"} else "modern"
        try:
            max_param_tests = int(max_tests_raw) if max_tests_raw else 25
        except ValueError:
            max_param_tests = 25
        scan_button.disabled = True
        self._scan_stage = "Initializing scan pipeline"
        self._start_loading_animation()
        log.write(f"Memulai scan untuk {target}")
        analysis.update("Preparing recon engine and warming up modules...")
        settings = AppSettings.default(target=target, workspace=Path("workspace-tui"))
        settings.security.active_testing = bool(active_testing)
        settings.security.payload_profile = payload_profile
        settings.security.max_parameter_tests = max(1, int(max_param_tests))
        orchestrator = ReconOrchestrator(
            settings=settings,
            store=SQLiteStore(settings.database.sqlite_path),
            assistant=AIAssistant(settings.ai),
        )
        stage_labels = {
            "subdomains": "Enumerating subdomains",
            "http_probe": "Probing live hosts",
            "javascript": "Analyzing JavaScript",
            "archive": "Collecting URL archive",
            "parameters": "Clustering parameters",
            "parameter_probe": "Active parameter testing",
            "reflection": "Running reflection analysis",
            "technology": "Fingerprinting technology",
            "graph": "Building endpoint graph",
            "plugins": "Running plugins",
            "ai": "Generating AI summary",
        }
        for event_name, label in stage_labels.items():
            orchestrator.events.subscribe(event_name, lambda _evt, stage=label: self._update_stage(stage))
        orchestrator.events.subscribe(
            "parameter_probe_progress",
            lambda evt: log.write(
                f"[active-test] {evt.payload.get('tested', 0)}/{evt.payload.get('total', 0)} {evt.payload.get('host', '')} ?{evt.payload.get('param', '')} prob={evt.payload.get('probability', '-')}"
            )
            if evt.payload.get("enabled", False)
            else None,
        )
        orchestrator.events.subscribe(
            "parameter_probe",
            lambda evt: log.write(
                f"[active-test] done tested={evt.payload.get('tested', 0)}/{evt.payload.get('total', 0)} hits={evt.payload.get('hits', 0)} profile={evt.payload.get('profile', '')}"
            )
            if evt.payload.get("enabled", False)
            else log.write(f"[active-test] disabled: {evt.payload.get('reason', 'disabled')}"),
        )
        orchestrator.events.subscribe(
            "reflection",
            lambda evt: log.write(f"[reflection] disabled: {evt.payload.get('reason', 'disabled')}")
            if evt.payload.get("enabled") is False
            else None,
        )
        orchestrator.events.subscribe(
            "finding",
            lambda evt: log.write(
                f"[finding] {evt.payload.get('severity', 'info')} {evt.payload.get('title', '')} | {evt.payload.get('evidence', '')}"
            ),
        )
        try:
            result = await orchestrator.scan()
        except Exception as exc:
            self._stop_loading_animation()
            scan_button.disabled = False
            status.update(f"[bold red]Scan failed[/] | {exc}")
            log.write(f"Error: {exc}")
            return
        self._stop_loading_animation()
        scan_button.disabled = False
        status.update("[bold green]Scan complete[/] | All modules returned data")
        analysis.update(result.ai_summary)
        log.write(f"Scan selesai. {len(result.findings)} finding dicatat.")

    def _start_loading_animation(self) -> None:
        if self._animation_timer is not None:
            self._animation_timer.stop()
        self._animation_timer = self.set_interval(0.16, self._tick_loading_animation)

    def _stop_loading_animation(self) -> None:
        if self._animation_timer is not None:
            self._animation_timer.stop()
            self._animation_timer = None

    def _tick_loading_animation(self) -> None:
        status = self.query_one("#status", Static)
        frame = self._spinner_frames[self._frame_index % len(self._spinner_frames)]
        self._frame_index += 1
        status.update(f"{frame} [bold white]|[/] [bold cyan]{self._scan_stage}[/]")

    def _update_stage(self, stage: str) -> None:
        log = self.query_one("#log", Log)
        self._scan_stage = stage
        log.write(f"[stage] {stage}")

    def action_focus_target(self) -> None:
        self.query_one("#target", Input).focus()


def run() -> None:
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    ReconHubTerminal().run()


if __name__ == "__main__":
    run()
