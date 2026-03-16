# Network-Reconnaissance-and-Risk-Analysis-Platform


## Final project scope

**Project name:**
**Intelligent Network Reconnaissance and Risk Analysis Platform**

## What the finished project should do

A user can:

1. launch a scan on a host or subnet
2. detect open TCP ports
3. grab simple service banners
4. store results in a database
5. calculate a host risk score
6. view results through an API
7. run the full stack with Docker

---

## Tech stack

Use this stack:

* **C++** → scanner engine
* **Python + FastAPI** → backend API
* **PostgreSQL** → result storage
* **Python ML logic** → risk scoring/anomaly logic
* **Docker** → containerized deployment

Optional later:

* React dashboard
* AWS/GCP deployment

Do **not** start with the dashboard.

---

## Build order

### Phase 1 — Scanner engine

Features:

* target single IP
* target CIDR subnet
* configurable port range
* multithreaded TCP scan
* timeout handling
* banner grabbing for common ports:

  * 22
  * 80
  * 443
  * 21
  * 25
* structured JSON output

Output per finding:

* IP
* port
* state
* service guess
* banner
* timestamp

Example:

```json
{
  "host": "192.168.1.10",
  "port": 22,
  "state": "open",
  "service": "ssh",
  "banner": "OpenSSH_8.9",
  "timestamp": "2026-03-16T16:00:00Z"
}
```

### Phase 2 — Backend API

Then build the backend around it.

Endpoints:

* `POST /scan` → launch scan
* `GET /scans/{id}` → scan summary
* `GET /hosts` → hosts discovered
* `GET /hosts/{ip}` → detailed host findings
* `GET /risks/{ip}` → host risk score

Backend jobs:

* receive scan request
* call scanner
* parse JSON
* store findings in PostgreSQL
* return scan results

### Phase 3 — ML/risk layer

Keep ML simple and useful.

Version 1:

* rule-based + lightweight score

Example features:

* number of open ports
* risky ports exposed
* outdated banner match
* unusual service combinations
* number of internet-facing services

Example output:

```json
{
  "host": "192.168.1.10",
  "risk_score": 78,
  "risk_level": "high",
  "reasons": [
    "SSH exposed",
    "Multiple high-risk ports open",
    "Outdated service banner detected"
  ]
}
```

Later, if you want true ML:

* Isolation Forest for anomaly detection
* clustering hosts by service profile

But first finish the scoring pipeline.

### Phase 4 — Docker

Dockerize:

* scanner service
* FastAPI backend
* PostgreSQL

Use `docker-compose.yml`.

That gives you cloud/devops coverage already.

---

## Suggested repo structure

```text
network-risk-platform/
│
├── scanner/
│   ├── src/
│   │   ├── main.cpp
│   │   ├── scanner.cpp
│   │   ├── scanner.hpp
│   │   ├── banner.cpp
│   │   ├── banner.hpp
│   │   ├── subnet.cpp
│   │   ├── subnet.hpp
│   │   ├── thread_pool.cpp
│   │   └── thread_pool.hpp
│   ├── CMakeLists.txt
│   └── README.md
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── routes/
│   │   │   ├── scan.py
│   │   │   ├── hosts.py
│   │   │   └── risks.py
│   │   ├── services/
│   │   │   ├── scan_runner.py
│   │   │   ├── parser.py
│   │   │   └── risk_engine.py
│   │   ├── db/
│   │   │   ├── models.py
│   │   │   ├── session.py
│   │   │   └── crud.py
│   │   └── schemas.py
│   ├── requirements.txt
│   └── Dockerfile
│
├── ml/
│   ├── feature_engineering.py
│   ├── risk_scoring.py
│   └── anomaly_detection.py
│
├── database/
│   └── init.sql
│
├── docker-compose.yml
├── .gitignore
└── README.md
```

---


## Minimum viable database schema

### `scans`

* id
* target
* started_at
* completed_at
* status

### `hosts`

* id
* scan_id
* ip_address
* risk_score
* risk_level

### `findings`

* id
* host_id
* port
* protocol
* state
* service
* banner


---

## What to finish this week

### Day 1

Finish scanner core:

* threaded TCP connect scanning
* port range support
* JSON output

### Day 2

Add:

* CIDR subnet support
* banner grabbing
* service guessing

### Day 3

Build FastAPI backend:

* POST `/scan`
* GET `/hosts/{ip}`

### Day 4

Set up PostgreSQL:

* store scan and finding data
* parse scanner output into DB

### Day 5

Add risk scoring:

* feature extraction
* simple score + reasons

### Day 6

Dockerize everything:

* backend
* DB
* scanner execution flow

### Day 7

Polish:

* README
* screenshots
* architecture diagram
* sample outputs

---

## What “finished” actually means

You do **not** need:

* fancy frontend
* full Nmap-level fingerprinting
* advanced deep learning
* Kubernetes
* distributed workers

A project is finished when:

* it runs
* it stores results
* it produces risk output
* it is containerized
* you can demo it cleanly

That’s enough.

---

##  final demo flow

1. submit scan for `192.168.1.0/24`
2. scanner finds hosts and open ports
3. backend stores results
4. API returns service/banner data
5. risk engine assigns host scores
6. Docker runs the stack locally



## Best final resume framing after it’s done

You’ll be able to honestly frame it like this:

* built a multithreaded network recon engine in C++
* developed a backend API and persistent storage layer
* implemented ML-based host risk scoring
* containerized cloud-ready services with Docker

That is exactly the multi-role coverage you want.

Next, I’d write the **exact MVP feature checklist** so you can build it without overcomplicating it.
