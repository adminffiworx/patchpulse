# PatchPulse — Vulnerability & Patch Management Tracker

**PatchPulse** is a full-stack cybersecurity asset and vulnerability tracking dashboard built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Docker**, and a responsive **HTML/CSS/Vanilla JavaScript** frontend. It enables security teams to inventory critical infrastructure, log CVEs with CVSS severity ratings, monitor open exposure metrics, and track remediation status in real time.

---

## Key Features

- **Real-Time Executive Metrics:** Automatically calculates total tracked assets, open vulnerabilities, active Critical/High exposures, and patched findings.
- **Asset Inventory Management:** Register, view, and remove network assets (`hostname`, `ip_address`, `asset_type`, `os_name`, `os_version`, `owner_agency`, and `criticality`).
- **CVE & Vulnerability Logging:** Log vulnerabilities tied directly to tracked assets with CVE IDs, CVSS v3 scores (`0.0–10.0`), severity levels, and technical descriptions.
- **One-Click Patch Remediation & Filtering:** Mark open vulnerabilities as `patched` with a single click and filter findings dynamically by remediation status.
- **Interactive API Documentation:** Auto-generated OpenAPI/Swagger UI available at `/docs`.

---

## Tech Stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0
- **Database:** PostgreSQL 16 (containerized via Docker Compose)
- **Frontend:** Semantic HTML5, Custom Dark-Mode CSS3, Vanilla JavaScript (`Fetch API`)

---

## Project Structure

```text
patchpulse/
├── backend/
│ ├── database.py # SQLAlchemy engine, session management, and Base declaration
│ ├── main.py # FastAPI application, CORS setup, and CRUD endpoints
│ ├── models.py # Asset and Vulnerability ORM models
│ ├── schemas.py # Pydantic request/response validation schemas
│ └── requirements.txt # Python backend dependencies
├── frontend/
│ ├── index.html # Dashboard UI structure
│ ├── styles.css # Dark-theme security dashboard styling and severity badges
│ └── app.js # API integration, state updates, and DOM rendering
├── docker-compose.yml # PostgreSQL 16 service configuration
└── README.md
'''

## Screenshots

<img width="1272" height="612" alt="Screenshot 2026-12-26 225901" src="https://github.com/user-attachments/assets/12a53831-15df-4595-ac81-a2ed9965f0dd" />

<img width="1196" height="616" alt="Screenshot 2026-12-26 230009" src="https://github.com/user-attachments/assets/0c5769f7-dd10-4aac-800c-c0923d157caf" />
