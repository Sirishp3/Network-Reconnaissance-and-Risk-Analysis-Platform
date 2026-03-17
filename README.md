# Network Reconnaissance and Risk Analysis Platform

A Dockerized network scanning and risk analysis platform that performs port discovery, enriches findings with live CVE data, calculates risk scores, and tracks historical exposure over time.

---

## Overview

This project simulates a lightweight security analysis platform that:

* Scans hosts and networks for open ports
* Identifies exposed services
* Enriches findings with real-world CVEs
* Calculates risk scores and priority levels
* Stores scan history in PostgreSQL
* Tracks changes in exposure across scans

It’s designed to demonstrate practical skills in backend engineering, networking, and security analysis.

---

## Features

### Network Scanning

* Supports single IPs and CIDR ranges
* Asynchronous scanning for performance
* Service detection (e.g., MySQL, PostgreSQL, HTTP)

### Vulnerability Enrichment

* Integrates live CVE data based on detected services
* Attaches vulnerability descriptions to findings

### Risk Engine

* Computes:

  * Risk score
  * Risk level (low / medium / high)
* Based on exposed services and known vulnerabilities

### ML-Based Prioritization

* Assigns priority scores to hosts
* Helps identify which assets should be addressed first

### Historical Tracking

* Stores scans, hosts, and findings in PostgreSQL
* Tracks:

  * Risk changes over time
  * Newly opened or closed ports
* Provides trend analysis between scans

### REST API (FastAPI)

* Fully documented via Swagger (`/docs`)
* Endpoints for scans, hosts, history, and summaries

---

## Tech Stack

* **Backend:** FastAPI
* **Database:** PostgreSQL
* **ORM:** SQLAlchemy
* **Async:** asyncio
* **Containerization:** Docker + Docker Compose

---

## Architecture

```
Client (Swagger / curl)
        ↓
FastAPI (main.py)
        ↓
 ┌───────────────┬───────────────┬───────────────┐
 │ Scanner       │ CVE Engine    │ Risk Engine   │
 │               │               │               │
 └───────────────┴───────────────┴───────────────┘
        ↓
 ML Prioritization Engine
        ↓
 PostgreSQL (Scans, Hosts, Findings)
```

---

## Setup (Docker)

### 1. Clone the repo

```bash
git clone <your-repo-url>
cd network-risk-platform
```

### 2. Run the system

```bash
docker compose up --build
```

### 3. Access API

```
http://localhost:8000/docs
```

---

## Example Usage

### Run a Scan

```http
POST /scan
```

```json
{
  "host": "127.0.0.1",
  "ports": "3306,5432"
}
```

### Example Response

```json
{
  "scan_id": 7,
  "target": "127.0.0.1",
  "hosts_scanned": 1,
  "open_ports_found": 2,
  "risk": {
    "risk_score": 50,
    "risk_level": "medium"
  },
  "ml_priority": {
    "priority_score": 70,
    "priority_level": "high"
  },
  "results": [
    {
      "port": 3306,
      "service": "mysql",
      "cves": [...]
    },
    {
      "port": 5432,
      "service": "postgresql",
      "cves": [...]
    }
  ]
}
```

---

## API Endpoints

### Scanning

* `POST /scan`

### Scan Data

* `GET /scans`
* `GET /scans/{scan_id}`
* `GET /scans/{scan_id}/summary`

### Hosts

* `GET /hosts`
* `GET /hosts/{ip}`

### Risk & History

* `GET /risks/{ip}`
* `GET /hosts/{ip}/history`
* `GET /hosts/{ip}/trend`

---

## Key Design Decisions

* **Async scanning** improves performance across multiple targets
* **Service-based CVE mapping** provides realistic vulnerability context
* **Normalized database schema** supports historical analysis
* **Modular engines** (scanner, risk, ML, CVE) keep logic clean and extensible

---

## Future Improvements

* Version-based CVE matching (more accurate vulnerability detection)
* Authentication and user accounts
* Frontend dashboard (React or similar)
* Real-time scan progress tracking
* Integration with external threat intelligence feeds

---

## Why This Project Matters

This project demonstrates:

* Real-world backend system design
* API development with FastAPI
* Working with asynchronous I/O
* Database modeling and persistence
* Security-focused thinking (risk + vulnerabilities)
* Ability to build and deploy containerized systems

---

## Author

Sirish Patibanda
GitHub: 

---
