<div align="center">

```
 ██████╗ ██╗   ██╗████████╗██████╗  ██████╗ ███████╗████████╗
██╔═══██╗██║   ██║╚══██╔══╝██╔══██╗██╔═══██╗██╔════╝╚══██╔══╝
██║   ██║██║   ██║   ██║   ██████╔╝██║   ██║███████╗   ██║   
██║   ██║██║   ██║   ██║   ██╔═══╝ ██║   ██║╚════██║   ██║   
╚██████╔╝╚██████╔╝   ██║   ██║     ╚██████╔╝███████║   ██║   
 ╚═════╝  ╚═════╝    ╚═╝   ╚═╝      ╚═════╝ ╚══════╝   ╚═╝   
```

**A self-hosted phishing-kit intelligence pipeline for defensive security research.**

Hunt the kit. Dissect the code. Map the actor. File the takedown.

<br/>

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.139-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?style=flat-square&logo=postgresql&logoColor=white)](https://postgresql.org)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)
[![Test suite](https://img.shields.io/badge/Tests-unit%20%26%20regression-blue?style=flat-square&logo=pytest&logoColor=white)](tests/)
[![Ethical](https://img.shields.io/badge/Passive%20Research%20Only-Ethical%20%26%20Legal-00ff88?style=flat-square)](docs/SCOPE_AND_ETHICS.md)
[![Report DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21826361.svg)](https://doi.org/10.5281/zenodo.21826361)
[![Software DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21826597.svg)](https://doi.org/10.5281/zenodo.21826597)

<br/>

[Latest release](https://github.com/faseehfawaz/outpost/releases/tag/v1.0.0) · [Technical report and reproduction materials](https://doi.org/10.5281/zenodo.21826361) · [Ethics Policy](docs/SCOPE_AND_ETHICS.md) · [Research](#research)

</div>

---

## What it does

Most threat-intel tooling stops at the URL. Outpost goes further.

When deployed, it watches public phishing feeds, and when a site scores as a confirmed phish, it checks whether the attacker made a common mistake — leaving their source archive exposed in an open directory. If they did, it grabs the zip, seals it in a no-network sandbox, and statically reads every PHP file to find exactly where stolen credentials get sent: a Telegram bot, a Discord or Slack webhook, a personal email address.

Those exfil channels are then hashed, clustered against every other kit we have ever seen, and linked to a threat actor profile. A redacted IOC feed goes public. Abuse reports go to the host, the registrar, and the relevant platform. The attacker's infrastructure gets smaller.

---

## The Pipeline

```
 PUBLIC FEEDS                INGEST                 TRIAGE
 ┌──────────────┐          ┌─────────┐           ┌──────────────┐
 │ URLhaus      │          │         │           │ Is it live?  │
 │ OpenPhish    │──────────│Normalize│──────────▶│ Brand match? │
 │ CT Logs      │          │ Dedupe  │           │ Score 0-100  │
 │ GitHub Lists │          │ Enqueue │           └──────┬───────┘
 └──────────────┘          └─────────┘                  │
                                                         │ score ≥ 50
                                                         ▼
 ACTOR GRAPH              KIT HUNTER              ANALYZER SANDBOX
 ┌──────────────┐          ┌──────────────┐       ┌──────────────────┐
 │ Cluster by   │          │ Open dir?    │       │ --network none   │
 │ fingerprint  │◀─────────│ *.zip probe  │──────▶│ --read-only      │
 │ & token hash │          │ Log files    │       │ --cap-drop ALL   │
 │ → Actor card │          └──────────────┘       │ mem/cpu/pid caps │
 └──────┬───────┘                                 │ static PHP read  │
        │                                         └──────────────────┘
        │
        ▼
 TAKEDOWN ENGINE           DASHBOARD               IOC FEED
 ┌──────────────┐          ┌──────────────┐       ┌──────────────────┐
 │ RDAP lookup  │          │ Live phish   │       │ Telegram tokens  │
 │ Host report  │          │ Actor cards  │──────▶│ Discord webhooks │
 │ Registrar    │          │ Real-time    │       │ Email drops      │
 │ Telegram     │          │ IOC feed     │       │ (all redacted)   │
 │ GSB / APWG   │          └──────────────┘       └──────────────────┘
 └──────────────┘
```

---

## Five Subsystems

Each subsystem is independently runnable and has its own test coverage. They share a single Postgres queue coordinated by `SELECT FOR UPDATE SKIP LOCKED` — no message broker required.

<br/>

**`01 · Ingest`** — Pulls candidate URLs from five public sources every cycle. URLhaus abuse reports, OpenPhish community feed, Certificate Transparency logs (filtered by brand keyword), urlscan.io, and a curated GitHub community list. Deduplicates by URL hash, rate-limited at the source.

**`02 · Triage`** — Visits each candidate. Checks if the page is live, reads the HTML to identify brand impersonation (PayPal, Apple, Emirates NBD, etc.), extracts login form structure, perceptual-hashes the favicon and logo, and produces a 0–100 confidence score. Anything above 50 proceeds.

**`03 · Kit Hunter`** — For confirmed phishing URLs, walks up the directory tree looking for exposed kit archives. It checks a short, fixed list of names — no fuzzing, no wordlists. If it finds a `.zip`, it checks the file magic, downloads it, stores it in Cloudflare R2, and records the SHA256.

**`04 · Analyzer`** — Extracts the archive inside a hardened container, launched per kit by `pkintel.analyzer.runner` under rootless Podman (or Docker): `--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, non-root user, a single `noexec` tmpfs, plus memory, CPU, pids and wall-clock bounds (`PKINTEL_ANALYZER_*`). The image carries no database driver and no credentials, so a compromise has nothing to steal and nowhere to send it. Reads every PHP file statically to extract exfiltration channels (Telegram, Discord, Slack, Teams, SendGrid, Resend, Firebase, Supabase, SMTP, exfil URLs). Computes a normalized token hash per file — stable across trivial obfuscation and variable renaming — using TLSH for fuzzy similarity.

> The static guards inside that container — zip-slip and symlink rejection, file-count and uncompressed-size caps, a 32 MB decompression cap, a linear-time deobfuscation pattern and a per-file wall-clock budget — are defence in depth. The container is the boundary.

**`05 · Fingerprint & Takedown`** — Clusters kits by Jaccard similarity on their file-hash sets and by shared exfil tokens. Generates actor profiles. Drafts and sends abuse reports to the hosting provider, domain registrar, and platform (Telegram, Google Safe Browsing, APWG eCrime Exchange).

---

## Quick Start

### Prerequisites
- Python 3.12+
- Docker & Docker Compose
- PostgreSQL 16 (or run it via Compose)

### Setup

```bash
git clone https://github.com/faseehfawaz/outpost.git
cd outpost

# Create the virtual environment
uv venv .venv --python 3.12
uv pip install -e ".[dev]" --python .venv/bin/python

# Copy and fill in the environment file
cp .env.example .env

# Start Postgres
docker compose up -d db

# Apply the schema and register feed sources
pkintel db migrate
pkintel db seed
```

### Run the pipeline

```bash
# Run each stage once
pkintel run ingest
pkintel run triage
pkintel run kithunt
pkintel run analyze
pkintel run cluster
pkintel run takedown

# Or run everything in a continuous loop (every 30 seconds)
pkintel run all --loop --interval 30
```

### Start the API & Dashboard

```bash
# Terminal 1 — backend API
uvicorn pkintel.api.app:app --host 0.0.0.0 --port 8000

# Terminal 2 — pipeline loop
pkintel run all --loop --interval 30
```

Open **`http://localhost:8000`** — the dashboard is served directly from the API.

---

## API Reference

The FastAPI backend auto-generates docs at `/docs` (Swagger UI) and `/redoc`.

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/feeds/stats` | Pipeline totals: URLs, phish, kits, actors, takedowns |
| `GET` | `/api/feeds/live` | Currently live phishing URLs |
| `GET` | `/api/feeds/recent` | Last 50 triaged URLs |
| `GET` | `/api/actors` | All identified threat actor profiles |
| `GET` | `/api/actors/{id}` | Single actor with kit list |
| `GET` | `/api/ioc` | Redacted IOC feed (filterable by type, date) |
| `GET` | `/health` | Health check |
| `GET` | `/metrics` | Prometheus metrics |

---

## Project Structure

```
outpost/
├── src/pkintel/
│   ├── ingest/          # Feed adapters (URLhaus, OpenPhish, CT, GitHub, urlscan)
│   ├── triage/          # Brand detection, favicon hash, form analysis, scoring
│   ├── kithunter/       # Open-dir detection, zip probing, log sighting
│   ├── analyzer/        # Static PHP analysis, indicator extraction, TLSH inventory
│   ├── fingerprint/     # Similarity metrics, union-find clustering, actor graph
│   ├── takedown/        # RDAP enrichment, abuse report templates, email dispatch
│   ├── api/             # FastAPI app + routes (actors, ioc, feeds)
│   ├── cli/             # Typer CLI entry point
│   ├── config.py        # All settings via environment variables
│   ├── db.py            # SKIP LOCKED queue primitives
│   ├── models.py        # Pydantic data models
│   ├── redact.py        # Single path from raw indicator to public string
│   └── storage.py       # Cloudflare R2 / S3 object store
├── analyzer_container/  # Hardened Docker sandbox for kit analysis
├── frontend/            # Static dashboard (HTML / CSS / JS)
├── db/migrations/       # SQL schema (14 tables)
├── tests/               # Unit and regression coverage
├── ops/                 # Prometheus scrape config
├── terraform/           # OCI + Cloudflare infrastructure as code
├── .github/workflows/   # CI (lint + test) and CD (build + deploy)
└── docs/
    └── SCOPE_AND_ETHICS.md
```

---

## Tests

```bash
pytest tests/ -v
```

On macOS, set `PKINTEL_RENDER_TMPFS_DIR` to a writable temporary directory before running the suite, because the Linux default `/dev/shm` is unavailable. For example, `export PKINTEL_RENDER_TMPFS_DIR="$(mktemp -d)"`.

```
322 passed
```

The 322 passing result was reproduced on macOS with Python 3.12 on 21 December 2026. The unit suite mocks external dependencies and does not require the former hosted service. Notable suites:

- `tests/test_regressions.py` — 16 tests pinning specific defects that shipped, including three that assert **wall-clock complexity** (a doubled input must not more than 2.5× the time), so an algorithmic-complexity regression fails CI.
- `tests/test_schema_consistency.py` — parses every SQL literal in the source and validates it against the migrations, with no database.

---

## Research

This system is also the subject of a security research report:

**The Analyser Is the Target: Adversarial Inputs Against Phishing-Kit Analysis Pipelines.**
*Public technical report, August 2026 (not peer reviewed).*
[Report DOI: 10.5281/zenodo.21826361](https://doi.org/10.5281/zenodo.21826361) · [Archived software version 1.0.0](https://doi.org/10.5281/zenodo.21826598)

A phishing-kit analyser parses input the adversary wrote, by construction. The report presents four remotely-triggerable availability defects found and fixed in this codebase — exponential and quadratic regex backtracking, an unenforceable timeout, and unbounded decompression — and argues that a documented security guarantee not asserted by a test is a guarantee you do not have.

The report documents a historical deployment that ingested more than 50,000 candidate URLs and describes the measured effect of the analyzer hardening. The research is a single-system case study.

The [Zenodo report record](https://zenodo.org/records/21826361) contains the self-contained reproduction script and the report. The [repository paper directory](paper/) contains the report and recorded measurement results. See also the [coordinated disclosure log](SECURITY_DISCLOSURES.md) and the [August 2026 audit and fixes](OUTPOST_FIXES_APPLIED_2026-08-04.md).

---

## Deployment

**Deployment status (December 2026):** The formerly hosted dashboard and public API are offline. Automatic deployment to the retired host has been disabled. Outpost remains available as self-hosted source code and as an archived release. The historical operational figures in the research report refer to the original deployment.

For local deployment instructions, see [Quick Start](#quick-start) and the [deployment guide](docs/DEPLOY.md). The API documentation is available locally at `/docs` when the API is running.

---

## Contributing

See the [contribution guide](CONTRIBUTING.md) for local development and test instructions, and the [security policy](SECURITY.md) for confidential vulnerability reports.

---

## Ethics & Legal

This is a **passive research tool**. Five hard rules are enforced in code, not just policy:

| Rule | How it is enforced |
|------|--------------------|
| Never execute a kit | `analyzer/runner.py` launches every kit in a `--network none --read-only --cap-drop ALL` container; pure static reads, `pytest` asserts the flags |
| Never use an extracted token | No code path makes outbound requests to extracted indicators |
| Never retain victim credentials | Kit hunter stores only SHA256 + byte count of log files, then deletes |
| Redact publicly | `redact.py` is the single path from raw value to any public-facing string |
| Passive collection only | `http.py` throttles per-host; fixed candidate list, no wordlists |

Read the full policy: [`docs/SCOPE_AND_ETHICS.md`](docs/SCOPE_AND_ETHICS.md)

---

## License

Outpost source code is distributed under the [MIT License](LICENSE). The [scope and ethics policy](docs/SCOPE_AND_ETHICS.md) documents responsible research and handling of intelligence data. Any third-party data used with Outpost remains subject to its applicable rights and terms.

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.12 |
| Web Framework | FastAPI + Uvicorn |
| Queue / DB | PostgreSQL 16 (`SKIP LOCKED`) |
| HTTP Client | HTTPX (async, rate-limited) |
| Archive Safety | Custom zip-slip / tar-slip / bomb guards |
| Fuzzy Hashing | TLSH |
| Clustering | Jaccard similarity + Union-Find |
| Frontend | Vanilla HTML / CSS / JS |
| Infrastructure | Docker Compose, Terraform (OCI + Cloudflare) |
| Observability | Prometheus + Grafana |
| CI/CD | GitHub Actions |

---

<div align="center">

**Built for the frontier, not the perimeter.**

*Passive research only — see [`docs/SCOPE_AND_ETHICS.md`](docs/SCOPE_AND_ETHICS.md)*

</div>
