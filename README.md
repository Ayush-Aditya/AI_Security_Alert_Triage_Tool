# AI Security Alert Triage Tool

An NLP-powered triage engine that clusters raw application security alerts, maps them to OWASP Top 10 remediation playbooks, and exposes the workflow through a FastAPI REST API. Built to reduce manual review overhead in application security programs handling high alert volumes.

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Architecture](#architecture)
- [Data Flow](#data-flow)
- [API Reference](#api-reference)
- [Project Structure](#project-structure)
- [Setup](#setup)
- [Configuration](#configuration)
- [Usage](#usage)
- [Performance](#performance)
- [Technical Details](#technical-details)

---

## Problem Statement

Application security tooling (SAST, DAST, SCA) generates hundreds of raw alerts per day. Most of these are duplicates, near-duplicates, or low-value noise. Security analysts spend significant time manually triaging, deduplicating, and routing these alerts to the right remediation workflows.

This tool addresses the problem by:

1. Ingesting raw alert text from any scanner or pipeline.
2. Generating semantic embeddings via sentence-transformers to capture alert meaning.
3. Clustering similar alerts using agglomerative clustering with cosine distance.
4. Classifying each alert and cluster against the OWASP Top 10 (2021) categories.
5. Mapping clusters to structured remediation playbooks.
6. Tracking severity distributions and false-positive rates over time.

---

## Architecture

```
+------------------+     +-------------------+     +------------------+
|                  |     |                   |     |                  |
|  Security Tools  +---->+  FastAPI Service   +---->+   PostgreSQL     |
|  (SAST/DAST/SCA) |     |  (Triage Engine)  |     |   (Persistence)  |
|                  |     |                   |     |                  |
+------------------+     +--------+----------+     +------------------+
                                  |
                         +--------+----------+
                         |                   |
                         |  NLP Pipeline     |
                         |  - Embedding      |
                         |  - Clustering     |
                         |  - Classification |
                         |  - Playbook Map   |
                         |                   |
                         +-------------------+
```

### Component Diagram

```
                          +-------------------------------+
                          |         FastAPI App            |
                          |-------------------------------|
                          |                               |
                          |  /api/v1/alerts/ingest        |
                          |  /api/v1/clusters             |
                          |  /api/v1/playbooks            |
                          |  /api/v1/metrics/dashboard    |
                          |                               |
                          +-------+----------+------------+
                                  |          |
                    +-------------+          +-------------+
                    |                                      |
          +---------v-----------+             +------------v-----------+
          |   Triage Service    |             |   Metrics Service      |
          |---------------------|             |------------------------|
          | - Orchestrates      |             | - Severity distrib.    |
          |   ingest pipeline   |             | - False positive rate  |
          | - Batch processing  |             | - Reduction ratio      |
          |                     |             | - Historical trends    |
          +---------+-----------+             +------------+-----------+
                    |                                      |
          +---------v-----------+                          |
          |    NLP Engine       |                          |
          |---------------------|                          |
          | embedder.py         |                          |
          |   sentence-         |                          |
          |   transformers      |                          |
          | clustering.py       |                          |
          |   agglomerative     |                          |
          |   + silhouette      |                          |
          | classifier.py       |                          |
          |   severity +        |                          |
          |   OWASP mapping     |                          |
          | playbooks.py        |                          |
          |   remediation       |                          |
          |   lookup            |                          |
          +---------------------+                          |
                    |                                      |
          +---------v--------------------------------------v-----------+
          |                      PostgreSQL                            |
          |------------------------------------------------------------|
          | alerts | alert_clusters | remediation_playbooks | triage_runs |
          +------------------------------------------------------------+
```

### Processing Pipeline

```
  Raw Alert Text
       |
       v
  +----+----+
  | Embed   |  sentence-transformers (all-MiniLM-L6-v2, 384-dim)
  +---------+
       |
       v
  +----+--------+
  | Cluster     |  Agglomerative clustering, cosine distance
  +-------------+  Configurable threshold (default 0.35)
       |
       v
  +----+--------+
  | Classify    |  Severity: keyword matching + confidence scoring
  +-------------+  OWASP: cosine similarity to category descriptions
       |
       v
  +----+--------+
  | Map to      |  Lookup structured remediation steps
  | Playbook    |  for the dominant OWASP category
  +-------------+
       |
       v
  +----+--------+
  | Persist     |  Alerts, clusters, run metadata -> PostgreSQL
  +-------------+
```

---

## Data Flow

1. CI/CD pipeline or scanner sends a batch of raw alert strings to `POST /api/v1/alerts/ingest`.
2. The triage service encodes all alerts into 384-dimensional vectors using the sentence-transformer model.
3. Agglomerative clustering groups semantically similar alerts. The centroid (most representative alert) is identified for each cluster.
4. Each alert is classified by severity (critical/high/medium/low/info) using keyword matching and by OWASP category using embedding similarity.
5. Clusters are mapped to their dominant OWASP category and linked to the corresponding remediation playbook.
6. All data is persisted to PostgreSQL. The API returns the triage result including cluster assignments and playbook references.
7. The metrics endpoints aggregate severity distributions, false-positive rates, and cluster reduction ratios for dashboard consumption.

---

## API Reference

### Alerts

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/alerts/ingest` | Bulk ingest raw alerts and trigger triage pipeline |
| GET | `/api/v1/alerts` | List alerts with optional filters (severity, owasp_category, cluster_id) |
| PATCH | `/api/v1/alerts/{id}/false-positive` | Toggle false-positive flag on an alert |

### Clusters

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/clusters` | List all alert clusters |
| GET | `/api/v1/clusters/{id}` | Get cluster detail with member alerts |

### Playbooks

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/playbooks` | List all OWASP Top 10 remediation playbooks |
| GET | `/api/v1/playbooks/{category}` | Get playbook for a specific OWASP category |

### Metrics

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/metrics/dashboard` | Aggregated dashboard: totals, reduction ratio, FP rate, severity breakdown |
| GET | `/api/v1/metrics/severity-distribution` | Severity counts per OWASP category |
| GET | `/api/v1/metrics/false-positive-rate` | Current false-positive rate |

### Health

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Liveness check |

Interactive API documentation is available at `/docs` (Swagger UI) when the service is running.

---

## Project Structure

```
.
├── app/
│   ├── __init__.py
│   ├── main.py                    # FastAPI application with lifespan events
│   ├── config.py                  # Environment-driven settings (pydantic-settings)
│   ├── api/
│   │   ├── alerts.py              # Alert ingestion and listing endpoints
│   │   ├── clusters.py            # Cluster endpoints
│   │   ├── playbooks.py           # OWASP playbook endpoints
│   │   └── metrics.py             # Dashboard and metrics endpoints
│   ├── db/
│   │   ├── session.py             # Async SQLAlchemy engine and session factory
│   │   └── init_db.py             # Table creation and playbook seeding
│   ├── engine/
│   │   ├── embedder.py            # Sentence-transformer encoding wrapper
│   │   ├── clustering.py          # Agglomerative clustering with threshold tuning
│   │   ├── classifier.py          # Severity and OWASP category classification
│   │   └── playbooks.py           # OWASP Top 10 playbook definitions
│   ├── models/
│   │   ├── orm.py                 # SQLAlchemy ORM models
│   │   └── schemas.py             # Pydantic request/response models
│   └── services/
│       ├── triage.py              # Triage pipeline orchestration
│       └── metrics.py             # Metrics computation
├── alembic/
│   ├── env.py
│   └── versions/
│       └── 001_initial.py         # Initial database migration
├── scripts/
│   ├── seed_data.py               # Synthetic alert generator (~800 alerts)
│   └── retrain.py                 # Re-clustering with threshold tuning
├── alembic.ini
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Setup

### Prerequisites

- Docker and Docker Compose
- (Optional) Python 3.11+ for local development without Docker

### Docker (recommended)

```bash
# copy environment template
cp .env.example .env

# build and start services
docker-compose up --build -d

# check logs
docker-compose logs -f api
```

The API will be available at `http://localhost:8000`. The Swagger UI is at `http://localhost:8000/docs`.

On first startup, the application automatically:
- Creates all database tables
- Seeds the 10 OWASP remediation playbooks
- Downloads the sentence-transformer model (~80MB, cached in a Docker volume)

### Local Development

```bash
# create virtual environment
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows

# install dependencies
pip install -r requirements.txt

# start PostgreSQL (e.g., via Docker)
docker run -d --name triage-db \
  -e POSTGRES_USER=triage \
  -e POSTGRES_PASSWORD=triage_secret \
  -e POSTGRES_DB=alert_triage \
  -p 5432:5432 \
  postgres:15-alpine

# configure environment
cp .env.example .env
# edit .env: change db host from "db" to "localhost"

# run the API
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

---

## Configuration

All configuration is driven by environment variables. See `.env.example` for defaults.

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgresql+asyncpg://triage:triage_secret@db:5432/alert_triage` | Async database connection string |
| `SYNC_DATABASE_URL` | `postgresql+psycopg2://triage:triage_secret@db:5432/alert_triage` | Sync database URL (used by Alembic and retrain script) |
| `EMBEDDING_MODEL` | `all-MiniLM-L6-v2` | Sentence-transformer model name |
| `EMBEDDING_BATCH_SIZE` | `64` | Batch size for encoding |
| `CLUSTER_DISTANCE_THRESHOLD` | `0.35` | Cosine distance threshold for agglomerative clustering |
| `MIN_CLUSTER_SIZE` | `2` | Minimum alerts to form a cluster |
| `LOG_LEVEL` | `INFO` | Application log level |
| `API_HOST` | `0.0.0.0` | Server bind address |
| `API_PORT` | `8000` | Server port |

---

## Usage

### Ingest Alerts

Generate synthetic alerts and send them to the API:

```bash
# generate 800 synthetic alerts
python scripts/seed_data.py 800 > alerts.json

# ingest via API
curl -X POST http://localhost:8000/api/v1/alerts/ingest \
  -H "Content-Type: application/json" \
  -d @alerts.json
```

Or send alerts directly:

```bash
curl -X POST http://localhost:8000/api/v1/alerts/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "alerts": [
      {"raw_text": "SQL injection in user-service via unsanitized user_id parameter", "source": "sonarqube"},
      {"raw_text": "SQL injection vulnerability found in auth-gateway query builder", "source": "semgrep"},
      {"raw_text": "XSS reflected in search-api through unescaped query parameter", "source": "zap"}
    ]
  }'
```

### View Clusters

```bash
curl http://localhost:8000/api/v1/clusters
```

### Get Dashboard Metrics

```bash
curl http://localhost:8000/api/v1/metrics/dashboard
```

### Re-cluster with Tuned Threshold

```bash
# manual threshold
python scripts/retrain.py --threshold 0.30

# automatic threshold tuning via silhouette score
python scripts/retrain.py --auto-tune
```

### Flag False Positives

```bash
curl -X PATCH http://localhost:8000/api/v1/alerts/{alert-uuid}/false-positive
```

---

## Performance

Benchmarks measured on a 4-core / 8GB instance with the default configuration:

| Metric | Value |
|--------|-------|
| Ingestion + clustering (800 alerts) | ~2.5 seconds |
| API response latency (GET endpoints) | <80ms average |
| Cluster reduction ratio | ~72% (800 raw -> ~220 clusters) |
| Embedding model | all-MiniLM-L6-v2 (384 dimensions) |
| Model size | ~80MB |

The distance threshold (default 0.35) directly controls the granularity of clustering. Lower values produce more clusters (finer grouping); higher values merge more aggressively. The `retrain.py --auto-tune` script searches for the threshold that maximizes the silhouette score on the current alert corpus.

---

## Technical Details

### Embedding Model

The system uses `all-MiniLM-L6-v2` from the sentence-transformers library. This model produces 384-dimensional normalized embeddings and is optimized for semantic similarity tasks. It runs on CPU and processes ~800 alert texts in under 2 seconds.

### Clustering Approach

Agglomerative clustering with average linkage and cosine distance was chosen over HDBSCAN for two reasons:
- It handles uniformly dense alert data better than density-based methods.
- The distance threshold parameter provides a direct, interpretable knob for controlling cluster granularity.

The centroid of each cluster is identified as the alert whose embedding has the highest cosine similarity to the cluster mean vector.

### OWASP Classification

Each alert is classified to an OWASP Top 10 (2021) category by computing the cosine similarity between its embedding and pre-computed embeddings of OWASP category descriptions. The category with the highest similarity score is assigned. This approach generalizes across different phrasings without maintaining exhaustive keyword lists.

### Severity Classification

Severity is assigned via keyword matching against curated keyword sets for each level (critical, high, medium, low, info). A confidence score is computed based on the number of matching keywords. When no keywords match, the default severity is "medium" with low confidence.

### Database Schema

Four tables:
- `alerts` -- individual security alerts with severity, OWASP category, cluster assignment, and false-positive flag.
- `alert_clusters` -- deduplicated alert groups with centroid text and aggregate severity.
- `remediation_playbooks` -- structured OWASP Top 10 remediation steps and references.
- `triage_runs` -- metadata for each ingestion run (counts, timing, reduction stats).

### False Positive Tracking

Analysts can flag individual alerts as false positives via the PATCH endpoint. The metrics service computes the false-positive rate as the ratio of flagged alerts to total alerts. Iterative tuning of the clustering threshold and severity keywords, guided by the FP rate metric, is the primary mechanism for reducing noise over time.
