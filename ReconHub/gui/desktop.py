from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from PySide6.QtCore import QThread, QTimer, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ReconHub.ai.assistant import AIAssistant
from ReconHub.core.settings import AppSettings
from ReconHub.database.store import SQLiteStore
from ReconHub.scanner.orchestrator import ReconOrchestrator


class ScanWorker(QThread):
    finished_scan = Signal(object)
    failed_scan = Signal(str)
    progress = Signal(str)

    def __init__(self, target: str) -> None:
        super().__init__()
        self.target = target

    def run(self) -> None:
        try:
            result = asyncio.run(self._scan())
            self.finished_scan.emit(result)
        except Exception as exc:  # pragma: no cover - UI fallback
            self.failed_scan.emit(str(exc))

    async def _scan(self):
        settings = AppSettings.default(target=self.target, workspace=Path("workspace-gui"))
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
            "reflection": "Running reflection analysis",
            "technology": "Fingerprinting technology",
            "graph": "Building endpoint graph",
            "plugins": "Running plugins",
            "ai": "Generating AI summary",
        }
        for event_name, label in stage_labels.items():
            orchestrator.events.subscribe(event_name, lambda _event, stage=label: self.progress.emit(stage))
        return await orchestrator.scan()


class ReconHubWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ReconHub Professional")
        self.resize(900, 700)
        self.setStyleSheet(
            """
            QMainWindow {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #020617, stop:0.55 #0f172a, stop:1 #111827);
            }
            QLabel#title {
                color: #f8fafc;
                font-size: 28px;
                font-weight: 700;
            }
            QLabel#subtitle {
                color: #93c5fd;
                font-size: 12px;
                letter-spacing: 1px;
            }
            QLabel#statusBadge {
                color: #e2e8f0;
                background: rgba(15, 23, 42, 0.75);
                border: 1px solid #334155;
                border-radius: 14px;
                padding: 6px 12px;
                font-weight: 600;
            }
            QFrame#glassPanel {
                background: rgba(15, 23, 42, 0.82);
                border: 1px solid rgba(56, 189, 248, 0.28);
                border-radius: 18px;
            }
            QLineEdit {
                color: #f8fafc;
                background: rgba(15, 23, 42, 0.88);
                border: 1px solid #334155;
                border-radius: 12px;
                padding: 12px 14px;
                selection-background-color: #0ea5e9;
            }
            QPushButton {
                color: #020617;
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #22d3ee, stop:1 #38bdf8);
                border: none;
                border-radius: 12px;
                padding: 12px 18px;
                font-weight: 700;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #67e8f9, stop:1 #60a5fa);
            }
            QPushButton:disabled {
                color: #94a3b8;
                background: #1e293b;
            }
            QTextEdit {
                color: #e2e8f0;
                background: rgba(2, 6, 23, 0.92);
                border: 1px solid #1e40af;
                border-radius: 14px;
                padding: 10px;
            }
            QProgressBar {
                min-height: 12px;
                max-height: 12px;
                border: 1px solid #1e293b;
                border-radius: 6px;
                background: rgba(15, 23, 42, 0.9);
            }
            QProgressBar::chunk {
                border-radius: 6px;
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #06b6d4, stop:0.5 #3b82f6, stop:1 #8b5cf6);
            }
            """
        )
        self._spinner_frames = ["Scanning", "Scanning.", "Scanning..", "Scanning...", "Scanning...."]
        self._spinner_index = 0
        self._scan_stage = "Idle"
        self._worker: ScanWorker | None = None
        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(140)
        self._pulse_timer.timeout.connect(self._advance_loading_frame)

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("https://target.com")
        self.scan_button = QPushButton("Scan")
        self.scan_button.setCursor(Qt.PointingHandCursor)
        self.status_badge = QLabel("System Ready")
        self.status_badge.setObjectName("statusBadge")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.hide()
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.analysis_output = QTextEdit()
        self.analysis_output.setReadOnly(True)
        self.analysis_output.setPlaceholderText("AI analysis akan muncul di sini.")

        header_title = QLabel("ReconHub Professional")
        header_title.setObjectName("title")
        header_subtitle = QLabel("ASYNC RECON | AI TRIAGE | LIVE INTELLIGENCE")
        header_subtitle.setObjectName("subtitle")

        hero_panel = QFrame()
        hero_panel.setObjectName("glassPanel")
        hero_shadow = QGraphicsDropShadowEffect(self)
        hero_shadow.setBlurRadius(36)
        hero_shadow.setOffset(0, 14)
        hero_shadow.setColor(QColor(14, 165, 233, 90))
        hero_panel.setGraphicsEffect(hero_shadow)

        layout = QVBoxLayout()
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(16)

        hero_layout = QVBoxLayout(hero_panel)
        hero_layout.setContentsMargins(20, 20, 20, 20)
        hero_layout.setSpacing(14)

        top_row = QHBoxLayout()
        top_row.addWidget(header_title)
        top_row.addStretch(1)
        top_row.addWidget(self.status_badge)

        action_row = QHBoxLayout()
        action_row.addWidget(self.target_input, 1)
        action_row.addWidget(self.scan_button)

        hero_layout.addLayout(top_row)
        hero_layout.addWidget(header_subtitle)
        hero_layout.addLayout(action_row)
        hero_layout.addWidget(self.progress_bar)

        log_label = QLabel("Live Log")
        log_label.setObjectName("subtitle")
        analysis_label = QLabel("AI Analysis")
        analysis_label.setObjectName("subtitle")

        layout.addWidget(hero_panel)
        layout.addWidget(log_label)
        layout.addWidget(self.log_output, 1)
        layout.addWidget(analysis_label)
        layout.addWidget(self.analysis_output, 1)

        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)
        self.scan_button.clicked.connect(self.start_scan)

    def start_scan(self) -> None:
        target = self.target_input.text().strip()
        if not target:
            self.log_output.append("Masukkan target terlebih dahulu.")
            return
        self._set_loading_state(True)
        self._scan_stage = "Initializing scan pipeline"
        self.log_output.append(f"Memulai scan untuk {target}")
        self.analysis_output.setPlainText("Preparing recon engine and warming up modules...")
        self._worker = ScanWorker(target)
        self._worker.progress.connect(self._handle_progress)
        self._worker.finished_scan.connect(self._handle_finished_scan)
        self._worker.failed_scan.connect(self._handle_failed_scan)
        self._worker.start()

    def _set_loading_state(self, active: bool) -> None:
        self.scan_button.setDisabled(active)
        self.target_input.setDisabled(active)
        self.progress_bar.setVisible(active)
        if active:
            self.progress_bar.setRange(0, 0)
            self.status_badge.setText("Booting Recon Engine")
            self._spinner_index = 0
            self._pulse_timer.start()
        else:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(100)
            self._pulse_timer.stop()

    def _advance_loading_frame(self) -> None:
        frame = self._spinner_frames[self._spinner_index % len(self._spinner_frames)]
        self._spinner_index += 1
        self.status_badge.setText(f"{frame} | {self._scan_stage}")

    def _handle_progress(self, stage: str) -> None:
        self._scan_stage = stage
        self.log_output.append(f"[stage] {stage}")

    def _handle_finished_scan(self, result: object) -> None:
        self._set_loading_state(False)
        self.status_badge.setText("Scan Complete")
        self.target_input.setDisabled(False)
        self.analysis_output.setPlainText(result.ai_summary)
        self.log_output.append(f"Scan selesai. {len(result.findings)} finding dicatat.")

    def _handle_failed_scan(self, message: str) -> None:
        self._set_loading_state(False)
        self.status_badge.setText("Scan Failed")
        self.target_input.setDisabled(False)
        self.analysis_output.setPlainText("ReconHub gagal menyelesaikan scan.")
        self.log_output.append(f"Error: {message}")


def run() -> None:
    app = QApplication(sys.argv)
    window = ReconHubWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    run()
