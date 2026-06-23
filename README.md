<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:22d3ee,35:38bdf8,70:3b82f6,100:8b5cf6&height=150&section=header&text=ReconHub%20AI&fontColor=ffffff&fontSize=54&animation=fadeIn" alt="ReconHub AI" />
</p>

<h3 align="center">
  <span style="color:#22d3ee;">Modern Recon</span>
  <span style="color:#38bdf8;">&middot;</span>
  <span style="color:#3b82f6;">Live Intelligence</span>
  <span style="color:#38bdf8;">&middot;</span>
  <span style="color:#8b5cf6;">AI Triage</span>
</h3>

<p align="center">
  <a href="https://github.com/floryid/reconhub/actions/workflows/ci.yml">
    <img alt="CI" src="https://github.com/floryid/reconhub/actions/workflows/ci.yml/badge.svg" />
  </a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.13+-1f2937?style=for-the-badge&logo=python&logoColor=ffd43b" />
  <img alt="HTTPX" src="https://img.shields.io/badge/httpx-http%2F2-0f172a?style=for-the-badge&color=38bdf8" />
  <img alt="Rich" src="https://img.shields.io/badge/rich-live%20dashboard-0f172a?style=for-the-badge&color=22d3ee" />
  <img alt="Textual" src="https://img.shields.io/badge/textual-TUI-0f172a?style=for-the-badge&color=3b82f6" />
  <img alt="PySide6" src="https://img.shields.io/badge/PySide6-GUI-0f172a?style=for-the-badge&color=8b5cf6" />
</p>

<p align="center">
  ReconHub AI adalah platform recon modern untuk bug hunter yang menggabungkan discovery, crawling multi-page, analisis JavaScript, intel parameter, reflection analysis, endpoint graph, dan AI-assisted prioritization dalam satu aplikasi Python.
</p>

---

## Responsible Use

Gunakan hanya untuk target yang Anda miliki atau Anda punya izin eksplisit untuk menguji. Aplikasi ini berfokus pada pengumpulan intel dan prioritisasi untuk membantu pengujian manual yang bertanggung jawab.

---

## Highlights

- <b>Async end-to-end pipeline</b> berbasis `asyncio` + `httpx` (HTTP/2) untuk scanning yang cepat dan smooth.
- <b>Multi-page internal crawling</b> (link + form action + field names) untuk menaikkan coverage parameter & endpoint.
- <b>Smart JS Analyzer</b> untuk endpoint discovery + sinyal risk (graphql/jwt/secret hints) tanpa data demo.
- <b>Parameter Intelligence</b>: clustering parameter (auth/csrf/redirect/file/debug/dll) + risk scoring.
- <b>Live output realtime</b>:
  - Terminal dashboard (Rich Live) untuk metrics + findings + intel ringkas.
  - Desktop GUI (PySide6) dengan tab lengkap dan update event-driven.
  - TUI (Textual) untuk workflow ringan dan cepat.
- <b>Export report</b>: JSON + Markdown + HTML + Graph interaktif (PDF opsional).
- <b>Plugin system</b>: auto-discovery plugins dan findings berbasis sinyal nyata.

---

## Quick Start

Install:

```bash
pip install -e .
```

CLI scan:

```bash
reconhub --target https://example.com
```

Tingkatkan crawling coverage:

```bash
reconhub --target https://example.com --crawl-depth 3 --crawl-pages 25
```

Export format report:

```bash
reconhub --target https://example.com --format json md html
```

Desktop GUI:

```bash
reconhub-gui
```

TUI:

```bash
reconhub-tui
```

---

## Safe Active Testing (Local/Private Only)

Fitur ini melakukan pengujian parameter satu per satu menggunakan payload XSS (termasuk `<script>alert(1)</script>` dan payload modern lain) untuk mendeteksi kandidat reflection sink.

- Default: <b>OFF</b>
- Scope: <b>hanya localhost/private</b> (contoh: `127.0.0.1`, `localhost`, IP private)
- Target publik otomatis <b>ditolak</b> oleh guard scope

CLI:

```bash
reconhub --target http://127.0.0.1:8000 --active-testing --payload-profile modern --max-param-tests 25
```

---

## Output & Report

Di akhir scan, report disimpan ke folder workspace:

- `report.json` (raw data)
- `report.md` (ringkasan teknis)
- `report.html` (report HTML)
- `graph.html` (graph interaktif)
- `report.pdf` (opsional; butuh dependency report)

Install dependency report (PDF):

```bash
pip install -e ".[report]"
```

---

## Testing

Install dependency test:

```bash
pip install -e ".[test]"
python -m pytest -q
```

---

## Tech Stack

- Networking: `httpx` (HTTP/2), `asyncio`
- UI: `rich` (live dashboard), `textual` (TUI), `PySide6` (GUI)
- Data: SQLite (opsional: PostgreSQL/Redis/Elasticsearch via extras)
- Report: JSON/MD/HTML + Graph interaktif, PDF opsional

---

## License

MIT
