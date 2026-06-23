# ReconHub AI

ReconHub AI adalah platform recon modern untuk bug hunter yang menggabungkan discovery, crawling, analisis JavaScript, intel parameter, reflection analysis, endpoint graph, dan AI-assisted prioritization dalam satu aplikasi Python.

## Responsible Use

Gunakan hanya untuk target yang Anda miliki atau Anda punya izin eksplisit untuk menguji. Tool ini berfokus pada pengumpulan intel dan prioritisasi untuk membantu pengujian manual yang bertanggung jawab.

## Fitur

- Pipeline async end-to-end
- Plugin system auto-discovery
- Smart JS Analyzer
- Parameter Intelligence Engine
- Multi-page internal crawling (form + parameter + JS)
- Reflection Analyzer
- Endpoint Relationship Graph
- GUI desktop PySide6
- Penyimpanan SQLite dengan opsi perluasan PostgreSQL, Redis, dan Elasticsearch
- Export JSON, Markdown, HTML, PDF, dan Graph interaktif

## Menjalankan

```bash
pip install -e .
reconhub --target https://example.com
```

Opsi crawling:

```bash
reconhub --target https://example.com --crawl-depth 3 --crawl-pages 25
```

Format report:

```bash
reconhub --target https://example.com --format json md html pdf
```

GUI desktop:

```bash
reconhub-gui
```

TUI:

```bash
reconhub-tui
```
