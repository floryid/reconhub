from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from PySide6.QtCore import QThread, QTimer, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ReconHub.ai.assistant import AIAssistant
from ReconHub.core.exporters import export_graph, export_html, export_json, export_markdown, export_pdf
from ReconHub.core.events import Event
from ReconHub.core.settings import AppSettings
from ReconHub.database.store import SQLiteStore
from ReconHub.scanner.orchestrator import ReconOrchestrator


class ScanWorker(QThread):
    finished_scan = Signal(object, object)
    failed_scan = Signal(str)
    progress = Signal(str)
    event = Signal(str, object)

    def __init__(self, target: str, active_testing: bool, payload_profile: str, max_param_tests: int) -> None:
        super().__init__()
        self.target = target
        self.active_testing = bool(active_testing)
        self.payload_profile = payload_profile
        self.max_param_tests = int(max_param_tests)

    def run(self) -> None:
        try:
            result, output_dir = asyncio.run(self._scan())
            self.finished_scan.emit(result, output_dir)
        except Exception as exc:  # pragma: no cover - UI fallback
            self.failed_scan.emit(str(exc))

    async def _scan(self):
        settings = AppSettings.default(target=self.target, workspace=Path("workspace-gui"))
        settings.security.active_testing = bool(self.active_testing)
        settings.security.payload_profile = str(self.payload_profile or "modern")
        settings.security.max_parameter_tests = max(1, int(self.max_param_tests))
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
            orchestrator.events.subscribe(event_name, lambda _event, stage=label: self.progress.emit(stage))
        for event_name in [
            "scan_started",
            "subdomains",
            "http_probe",
            "javascript",
            "archive",
            "parameters",
            "parameter_probe_progress",
            "parameter_probe",
            "reflection",
            "technology",
            "graph",
            "plugins",
            "finding",
            "ai",
            "scan_finished",
        ]:
            orchestrator.events.subscribe(event_name, lambda evt: self._forward_event(evt))
        result = await orchestrator.scan()
        output_dir = settings.workspace / "reports"
        output_dir.mkdir(parents=True, exist_ok=True)
        export_json(result, output_dir / "report.json")
        export_markdown(result, output_dir / "report.md")
        export_html(result, output_dir / "report.html")
        export_graph(result, output_dir / "graph.html")
        try:
            export_pdf(result, output_dir / "report.pdf")
        except Exception:
            pass
        return result, output_dir

    def _forward_event(self, event: Event) -> None:
        self.event.emit(event.name, dict(event.payload))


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
            QCheckBox, QComboBox, QSpinBox {
                color: #e2e8f0;
                background: rgba(15, 23, 42, 0.88);
                border: 1px solid #334155;
                border-radius: 10px;
                padding: 8px 10px;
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
            QListWidget, QTableWidget {
                color: #e2e8f0;
                background: rgba(2, 6, 23, 0.92);
                border: 1px solid #1e40af;
                border-radius: 14px;
            }
            QTabWidget::pane {
                border: 1px solid rgba(56, 189, 248, 0.28);
                border-radius: 14px;
                background: rgba(15, 23, 42, 0.55);
            }
            QTabBar::tab {
                color: #cbd5e1;
                background: rgba(15, 23, 42, 0.8);
                border: 1px solid rgba(51, 65, 85, 0.8);
                padding: 8px 12px;
                border-top-left-radius: 10px;
                border-top-right-radius: 10px;
                margin-right: 4px;
            }
            QTabBar::tab:selected {
                color: #020617;
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #22d3ee, stop:1 #38bdf8);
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
        self.active_testing_checkbox = QCheckBox("Active testing (localhost/private)")
        self.payload_profile_combo = QComboBox()
        self.payload_profile_combo.addItems(["modern", "basic"])
        self.max_param_tests_spin = QSpinBox()
        self.max_param_tests_spin.setMinimum(1)
        self.max_param_tests_spin.setMaximum(200)
        self.max_param_tests_spin.setValue(25)
        self.status_badge = QLabel("System Ready")
        self.status_badge.setObjectName("statusBadge")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.hide()
        self.tabs = QTabWidget()
        self.summary_output = QTextEdit()
        self.summary_output.setReadOnly(True)
        self.summary_output.setPlaceholderText("Ringkasan scan akan tampil di sini.")
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.ai_output = QTextEdit()
        self.ai_output.setReadOnly(True)
        self.ai_output.setPlaceholderText("AI analysis akan muncul di sini.")
        self.subdomain_list = QListWidget()
        self.host_list = QListWidget()
        self.js_list = QListWidget()
        self.archive_list = QListWidget()
        self.crawled_pages_list = QListWidget()
        self.form_list = QListWidget()
        self.parameter_output = QTextEdit()
        self.parameter_output.setReadOnly(True)
        self.tech_output = QTextEdit()
        self.tech_output.setReadOnly(True)
        self.reflection_output = QTextEdit()
        self.reflection_output.setReadOnly(True)
        self.findings_table = QTableWidget(0, 5)
        self.findings_table.setHorizontalHeaderLabels(["Severity", "Source", "Title", "Confidence", "Evidence"])
        self.findings_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.findings_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.findings_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.findings_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.setAlternatingRowColors(True)
        self._seen_finding_rows: set[tuple[str, str, str]] = set()
        self._latest_output_dir: Path | None = None
        self._latest_result = None

        self.tabs.addTab(self.summary_output, "Summary")
        self.tabs.addTab(self.findings_table, "Findings")
        self.tabs.addTab(self.subdomain_list, "Subdomains")
        self.tabs.addTab(self.host_list, "Alive Hosts")
        self.tabs.addTab(self.js_list, "JavaScript")
        self.tabs.addTab(self.crawled_pages_list, "Crawled Pages")
        self.tabs.addTab(self.archive_list, "Archive URLs")
        self.tabs.addTab(self.form_list, "Forms")
        self.tabs.addTab(self.parameter_output, "Parameters")
        self.tabs.addTab(self.tech_output, "Technology")
        self.tabs.addTab(self.reflection_output, "Reflection")
        self.tabs.addTab(self.log_output, "Live Log")
        self.tabs.addTab(self.ai_output, "AI Analysis")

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

        options_row = QHBoxLayout()
        options_row.addWidget(self.active_testing_checkbox)
        options_row.addWidget(QLabel("Payload"))
        options_row.addWidget(self.payload_profile_combo)
        options_row.addWidget(QLabel("Max Params"))
        options_row.addWidget(self.max_param_tests_spin)
        options_row.addStretch(1)

        hero_layout.addLayout(top_row)
        hero_layout.addWidget(header_subtitle)
        hero_layout.addLayout(action_row)
        hero_layout.addLayout(options_row)
        hero_layout.addWidget(self.progress_bar)

        layout.addWidget(hero_panel)
        layout.addWidget(self.tabs, 1)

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
        self._reset_outputs()
        self.log_output.append(f"Memulai scan untuk {target}")
        self.ai_output.setPlainText("Preparing recon engine and warming up modules...")
        self._worker = ScanWorker(
            target,
            self.active_testing_checkbox.isChecked(),
            self.payload_profile_combo.currentText(),
            self.max_param_tests_spin.value(),
        )
        self._worker.progress.connect(self._handle_progress)
        self._worker.event.connect(self._handle_event)
        self._worker.finished_scan.connect(self._handle_finished_scan)
        self._worker.failed_scan.connect(self._handle_failed_scan)
        self._worker.start()

    def _set_loading_state(self, active: bool) -> None:
        self.scan_button.setDisabled(active)
        self.target_input.setDisabled(active)
        self.active_testing_checkbox.setDisabled(active)
        self.payload_profile_combo.setDisabled(active)
        self.max_param_tests_spin.setDisabled(active)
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

    def _handle_finished_scan(self, result: object, output_dir: object) -> None:
        self._set_loading_state(False)
        self.status_badge.setText("Scan Complete")
        self.target_input.setDisabled(False)
        self.active_testing_checkbox.setDisabled(False)
        self.payload_profile_combo.setDisabled(False)
        self.max_param_tests_spin.setDisabled(False)
        self._latest_result = result
        self._latest_output_dir = output_dir if isinstance(output_dir, Path) else None
        self.ai_output.setPlainText(getattr(result, "ai_summary", ""))
        self._fill_all_outputs(result)
        self.log_output.append(f"Scan selesai. {len(getattr(result, 'findings', []))} finding dicatat.")

    def _handle_failed_scan(self, message: str) -> None:
        self._set_loading_state(False)
        self.status_badge.setText("Scan Failed")
        self.target_input.setDisabled(False)
        self.active_testing_checkbox.setDisabled(False)
        self.payload_profile_combo.setDisabled(False)
        self.max_param_tests_spin.setDisabled(False)
        self.ai_output.setPlainText("ReconHub gagal menyelesaikan scan.")
        self.log_output.append(f"Error: {message}")

    def _reset_outputs(self) -> None:
        self.summary_output.clear()
        self.ai_output.clear()
        self.log_output.clear()
        self.subdomain_list.clear()
        self.host_list.clear()
        self.js_list.clear()
        self.archive_list.clear()
        self.crawled_pages_list.clear()
        self.form_list.clear()
        self.parameter_output.clear()
        self.tech_output.clear()
        self.reflection_output.clear()
        self.findings_table.setRowCount(0)
        self._seen_finding_rows.clear()
        self._latest_output_dir = None
        self._latest_result = None

    def _handle_event(self, name: str, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        if name == "subdomains":
            self._set_list_items(self.subdomain_list, payload.get("items", []))
        elif name == "http_probe":
            self._set_list_items(self.host_list, payload.get("items", []))
        elif name == "javascript":
            self._set_list_items(self.js_list, payload.get("items", []))
        elif name == "archive":
            self._set_list_items(self.archive_list, payload.get("items", []))
        elif name == "parameters":
            pages = payload.get("crawled_pages", [])
            if isinstance(pages, list):
                self._set_list_items(self.crawled_pages_list, pages)
            form_actions = payload.get("form_actions", [])
            if isinstance(form_actions, list):
                self._set_list_items(self.form_list, form_actions)
            self._render_parameters(payload)
        elif name == "parameter_probe_progress":
            if payload.get("enabled", False):
                tested = payload.get("tested", 0)
                total = payload.get("total", 0)
                host = payload.get("host", "")
                param = payload.get("param", "")
                probability = payload.get("probability")
                suffix = f" prob={probability}" if isinstance(probability, int) else ""
                self.log_output.append(f"[active-test] {tested}/{total} {host} ?{param}{suffix}".strip())
        elif name == "parameter_probe":
            if not payload.get("enabled", False):
                self.log_output.append(f"[active-test] disabled: {payload.get('reason', 'disabled')}")
            else:
                self.log_output.append(
                    f"[active-test] done: tested={payload.get('tested', 0)}/{payload.get('total', 0)} hits={payload.get('hits', 0)} profile={payload.get('profile', '')}"
                )
        elif name == "technology":
            self._render_technology(payload)
        elif name == "reflection":
            if payload.get("enabled") is False:
                self.reflection_output.setPlainText(f"disabled: {payload.get('reason', 'disabled')}")
                return
            count = payload.get("count", 0)
            items = payload.get("items", [])
            lines = [f"Checked: {count}"]
            if isinstance(items, list) and items:
                lines.append("")
                lines.append("High-probability hosts:")
                lines.extend(f"- {item}" for item in items)
            self.reflection_output.setPlainText("\n".join(lines))
        elif name == "ai":
            summary = payload.get("summary", "")
            if isinstance(summary, str) and summary.strip():
                self.ai_output.setPlainText(summary)
        elif name == "finding":
            self._append_finding_row(
                str(payload.get("severity", "info")),
                str(payload.get("source", "")),
                str(payload.get("title", "")),
                str(payload.get("confidence", "")),
                str(payload.get("evidence", "")),
            )

    def _set_list_items(self, widget: QListWidget, items: object) -> None:
        widget.clear()
        if not isinstance(items, list):
            return
        for item in items:
            widget.addItem(str(item))

    def _append_finding_row(self, severity: str, category: str, title: str, confidence: str, evidence: str) -> None:
        key = (severity, title, evidence)
        if key in self._seen_finding_rows:
            return
        self._seen_finding_rows.add(key)
        row = self.findings_table.rowCount()
        self.findings_table.insertRow(row)
        self.findings_table.setItem(row, 0, QTableWidgetItem(severity))
        self.findings_table.setItem(row, 1, QTableWidgetItem(category))
        self.findings_table.setItem(row, 2, QTableWidgetItem(title))
        self.findings_table.setItem(row, 3, QTableWidgetItem(confidence))
        self.findings_table.setItem(row, 4, QTableWidgetItem(evidence))

    def _render_parameters(self, payload: dict) -> None:
        clusters = payload.get("items", [])
        raw_parameters = payload.get("raw_parameters", [])
        form_actions = payload.get("form_actions", [])
        pages = payload.get("crawled_pages", [])
        lines = []
        if isinstance(raw_parameters, list):
            lines.append("Raw Parameters")
            lines.extend(f"- {param}" for param in raw_parameters)
            lines.append("")
        if isinstance(clusters, list):
            lines.append("Parameter Clusters")
            lines.extend(f"- {item}" for item in clusters)
            lines.append("")
        if isinstance(form_actions, list):
            lines.append("Form Actions")
            lines.extend(f"- {item}" for item in form_actions)
            lines.append("")
        if isinstance(pages, list):
            lines.append("Crawled Pages")
            lines.extend(f"- {item}" for item in pages)
        self.parameter_output.setPlainText("\n".join(lines).strip())

    def _render_technology(self, payload: dict) -> None:
        lines = [
            f"server: {payload.get('server', 'unknown')}",
            f"framework: {payload.get('framework', 'unknown')}",
            f"language: {payload.get('language', 'unknown')}",
        ]
        extras = payload.get("extras")
        if isinstance(extras, list) and extras:
            lines.append("")
            lines.append("extras:")
            lines.extend(f"- {item}" for item in extras)
        self.tech_output.setPlainText("\n".join(lines))

    def _fill_all_outputs(self, result: object) -> None:
        target = getattr(result, "target", "")
        alive = getattr(result, "alive_hosts", [])
        subs = getattr(result, "subdomains", [])
        js = getattr(result, "javascript", [])
        archived = getattr(result, "archived_urls", [])
        pages = getattr(result, "crawled_pages", [])
        forms = getattr(result, "crawled_forms", [])
        params = getattr(result, "discovered_parameters", [])
        clusters = getattr(result, "parameter_clusters", [])
        tech = getattr(result, "technologies", None)
        findings = getattr(result, "findings", [])
        reflections = getattr(result, "reflection_results", [])
        graph = getattr(result, "graph", None)
        output_dir = self._latest_output_dir

        self._set_list_items(self.subdomain_list, subs)
        self._set_list_items(self.host_list, alive)
        self._set_list_items(self.archive_list, archived)
        self._set_list_items(self.crawled_pages_list, pages)
        self._set_list_items(self.js_list, [getattr(item, "file_url", "") for item in js])
        self._set_list_items(self.form_list, [getattr(item, "action", "") for item in forms] or getattr(result, "crawled_form_actions", []))

        self.findings_table.setRowCount(0)
        self._seen_finding_rows.clear()
        for item in findings:
            self._append_finding_row(
                str(getattr(item, "severity", "info")),
                str(getattr(item, "category", "")),
                str(getattr(item, "title", "")),
                str(getattr(item, "confidence", "")),
                str(getattr(item, "evidence", "")),
            )

        summary_lines = [
            f"Target: {target}",
            f"Subdomains: {len(subs) if isinstance(subs, list) else 0}",
            f"Alive Hosts: {len(alive) if isinstance(alive, list) else 0}",
            f"JS Files: {len(js) if isinstance(js, list) else 0}",
            f"Archive URLs: {len(archived) if isinstance(archived, list) else 0}",
            f"Crawled Pages: {len(pages) if isinstance(pages, list) else 0}",
            f"Forms: {len(forms) if isinstance(forms, list) else 0}",
            f"Raw Parameters: {len(params) if isinstance(params, list) else 0}",
            f"Clusters: {len(clusters) if isinstance(clusters, list) else 0}",
            f"Findings: {len(findings) if isinstance(findings, list) else 0}",
        ]
        if graph is not None:
            summary_lines.append(f"Graph: nodes={len(getattr(graph, 'nodes', []))} edges={len(getattr(graph, 'edges', []))}")
        if output_dir is not None:
            summary_lines.append("")
            summary_lines.append("Reports:")
            summary_lines.append(f"- {output_dir / 'report.json'}")
            summary_lines.append(f"- {output_dir / 'report.md'}")
            summary_lines.append(f"- {output_dir / 'report.html'}")
            summary_lines.append(f"- {output_dir / 'graph.html'}")
            summary_lines.append(f"- {output_dir / 'report.pdf'}")
        self.summary_output.setPlainText("\n".join(summary_lines))

        lines = ["Raw Parameters", *[f"- {param}" for param in params], "", "Parameter Clusters"]
        for cluster in clusters:
            lines.append(f"- {getattr(cluster, 'cluster_name', '')}: {', '.join(getattr(cluster, 'parameters', []))}")
        self.parameter_output.setPlainText("\n".join(line for line in lines if line != "").strip())

        if tech is not None:
            headers = getattr(tech, "security_headers", {})
            header_lines = []
            if isinstance(headers, dict) and headers:
                header_lines.append("")
                header_lines.append("security_headers:")
                for key, present in headers.items():
                    header_lines.append(f"- {key}: {'ok' if present else 'missing'}")
            self.tech_output.setPlainText(
                "\n".join(
                    [
                        f"web_server: {getattr(tech, 'web_server', None) or 'unknown'}",
                        f"framework: {getattr(tech, 'framework', None) or 'unknown'}",
                        f"language: {getattr(tech, 'language', None) or 'unknown'}",
                        f"auth: {', '.join(getattr(tech, 'auth', [])) or '-'}",
                        f"extras: {', '.join(getattr(tech, 'extras', [])) or '-'}",
                        *header_lines,
                    ]
                )
            )

        reflection_lines = [f"Total checks: {len(reflections) if isinstance(reflections, list) else 0}"]
        for item in reflections:
            reflection_lines.append("")
            reflection_lines.append(f"payload: {getattr(item, 'payload', '')}")
            reflection_lines.append(f"reflected: {getattr(item, 'reflected', False)}")
            reflection_lines.append(f"xss_probability: {getattr(item, 'xss_probability', 0)}")
            reflection_lines.append(
                f"context: dq={getattr(item, 'quote_double', False)} sq={getattr(item, 'quote_single', False)} tag={getattr(item, 'tag_escape', False)} attr={getattr(item, 'attribute_injection', False)} script={getattr(item, 'script_context', False)}"
            )
        self.reflection_output.setPlainText("\n".join(reflection_lines).strip())


def run() -> None:
    app = QApplication(sys.argv)
    window = ReconHubWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    run()
