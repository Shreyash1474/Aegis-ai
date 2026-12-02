# AEGIS-AI

### AI-Powered Cyber Threat Detection and Incident Intelligence Platform

![Python](https://img.shields.io/badge/Python-Backend-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688)
![React](https://img.shields.io/badge/React-Frontend-61DAFB)
![Docker](https://img.shields.io/badge/Docker-Containerized-2496ED)
![Gemini](https://img.shields.io/badge/Gemini-AI%20Analyst-4285F4)
![License](https://img.shields.io/badge/License-AGPL--3.0-red)

AEGIS-AI is a cybersecurity monitoring and incident
intelligence platform designed to detect suspicious HTTP
traffic, correlate security events and assist security
analysts with threat investigation.

It combines machine learning, rule-based detection,
real-time event processing and generative AI to support
security operations workflows.

## Core Capabilities

| Capability | Description |
|---|---|
| Threat Detection | Rule-based and ML-based traffic analysis |
| Incident Correlation | Groups related security events |
| Risk Scoring | Supports threat prioritization |
| MITRE ATT&CK | Maps detected activity to attack techniques |
| AI SOC Analyst | Gemini-assisted security investigations |
| Investigation Reports | PDF and TXT report generation |
| Real-Time Monitoring | WebSocket-based security alerts |
| Model Management | Training and model lifecycle management |

## Detection Engine

The detection engine combines:

- Autoencoder-based anomaly detection
- Random Forest classification
- Isolation Forest anomaly detection
- Rule-based attack pattern detection
- ONNX model inference

## System Architecture

```mermaid
flowchart TD
    A[HTTP Logs / Event Ingestion] --> B[Parsing and Feature Extraction]
    B --> C[Rule-Based and ML Detection]
    C --> D[Risk Scoring]
    D --> E[PostgreSQL]
    D --> F[Redis and WebSocket Alerts]
    E --> G[Incident Intelligence]
    G --> H[Gemini SOC Analyst]
    H --> I[Investigation Reports]
    F --> J[AEGIS-AI Dashboard]
    G --> J
```

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| Event Processing | Redis, WebSockets |
| Machine Learning | PyTorch, scikit-learn, ONNX |
| Generative AI | Google Gemini |
| Infrastructure | Docker, Docker Compose, Nginx |
| Security Framework | MITRE ATT&CK |

## Local Development

### Prerequisites

- Git
- Docker Engine or Docker Desktop
- Docker Compose v2
- Gemini API key for AI-assisted investigations

### Installation

```bash
git clone https://github.com/Shreyash1474/Aegis-ai.git
cd Aegis-ai
cp .env.example .env
```

Configure the environment variables in `.env`.

Start the development stack:

```bash
docker compose -f dev.compose.yml up -d --build
```

Do not use `docker compose down -v` unless you intend
to delete persistent development data.

### Access the Platform

| Service | URL |
|---|---|
| Dashboard | http://localhost:46969 |
| Backend API | http://localhost:36969 |
| API Documentation | http://localhost:36969/docs |
| Health Endpoint | http://localhost:36969/health |

## Project Structure

- `backend/` - API, detection engine and AI services
- `frontend/` - Security monitoring dashboard
- `infra/` - Container and infrastructure configuration
- `dev-log/` - Development traffic generation
- `learn/` - Technical learning documentation
- `compose.yml` - Production configuration
- `dev.compose.yml` - Development configuration

## Independent Engineering Contributions

- Standalone platform and infrastructure restructuring
- Incident correlation and risk scoring
- MITRE ATT&CK technique mapping
- Gemini SOC investigation assistant
- AI failure handling and fallback mechanisms
- Incident intelligence dashboard
- PDF and TXT investigation reports
- WebSocket lifecycle stabilization
- Automated regression tests
- Database and Docker infrastructure migration

## Development Status

Active development.

Planned enhancements include interactive threat
visualization, dashboard redesign, security hardening,
performance optimization and cloud deployment.

This platform is intended for educational, research
and authorized defensive security monitoring.

## Maintainer

**Shreyash**

[GitHub Profile](https://github.com/Shreyash1474)

## License and Attribution

Licensed under the GNU Affero General Public License v3.0.

AEGIS-AI incorporates upstream open-source code and
independently developed extensions.

See [NOTICE](NOTICE), [AUTHORS](AUTHORS.md) and
[LICENSE](LICENSE) for attribution and licensing details.

## Interactive Threat Intelligence Dashboard

AEGIS-AI provides a black-and-crimson security operations
dashboard with interactive threat intelligence visualizations.

- Interactive 3D threat globe powered by Three.js.
- Geographic threat visualization using MaxMind GeoLite2 City.
- Threat activity radar with severity-based signal positioning.
- Attack relationship graph connecting source IPs to requested endpoints.
- Interactive investigations with machine learning component scores.
- Persistent database-backed visualizations and real-time WebSocket updates.
- Responsive layouts and reduced-motion support.

### Geographic Data

The globe uses public-domain Natural Earth geographic data:
https://www.naturalearthdata.com/

Optional IP geolocation uses MaxMind GeoLite2 City:
https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/

For local development, obtain the database from MaxMind
and place GeoLite2-City.mmdb inside data/geoip/.

The database is excluded from Git and Docker build contexts.
IP geolocation is approximate and does not identify an
attacker's precise physical location.

### Visualization Scope

The globe and relationship graph display a bounded subset
of recent stored threat events. Radar positions represent
risk scores and illustrative angular placement, not
physical radar measurements.

Synthetic test events are used for development verification
and must not be interpreted as genuine security incidents.

## AI-Powered SOC Investigation

AEGIS-AI combines automated threat detection with
AI-assisted security incident investigation.

### Intelligence capabilities

- Automated incident correlation using source IP and time windows.
- Explainable incident risk scoring with frequency and diversity bonuses.
- MITRE ATT&CK technique mapping.
- Gemini-powered security incident investigation.
- Automatic local analysis fallback when AI is unavailable.
- Structured and validated AI investigation reports.
- Evidence-origin labels for test-tagged, mixed and unverified events.
- Interactive incident filtering and risk breakdowns.
- Professional PDF and plain-text investigation reports.

### Reliability and resource protection

- SHA-256 evidence fingerprints for investigation caching.
- Redis-backed report caching with a 30-minute expiration.
- Distributed duplicate-investigation prevention.
- Global fixed-window limit of 10 new investigations per minute.
- Soft cache capacity limit of 200 reports.
- Cached reports bypass the fresh-investigation rate limit.
- Local fallback reports are not cached.
- Status-specific frontend API error handling.
- Isolated database integration testing.

### Verification

The combined development regression suite passed all 51 tests,
covering incident intelligence, investigation caching, correlation,
WebSocket lifecycle, pipeline integration and GeoIP functionality.

### Operational limitations

AI reports assist security analysts and do not establish confirmed
compromise. MITRE mappings represent candidate techniques.
Test markers are untrusted indicators of evidence origin.
The cache capacity limit is approximate under concurrency.
Production security and deployment validation remain separate tasks.

## Advanced Threat Detection and Live Monitoring

AEGIS-AI extends its hybrid machine-learning and rule-based
detection pipeline with application-layer behavioral intelligence.

### Advanced detection capabilities

- HTTP denial-of-service indicators using request frequency,
  timing, target concentration, and error rates.
- Distributed HTTP flood indicators using bounded cross-source
  request aggregation.
- Brute force and credential stuffing detection logic.
- Suspicious bot and automated scanning indicators.
- Offline phishing URL analysis using lexical risk indicators.
- Attack category analytics based on stored detection events.

### Real-time security operations

- Shared WebSocket connection across application pages.
- Automatic reconnection with exponential backoff.
- High-risk notifications with notification cooldown.
- Flood alert publication deduplication.
- Clickable live alerts linked to stored threat records.
- Test-tagged activity identification.
- Independent geographical threat queries.
- Interactive threat radar and request relationship graph.

### AI investigation integration

Advanced behavioral detection indicators are integrated with
the AI SOC investigation context and candidate MITRE ATT&CK
technique mappings where applicable.

### Resource safeguards

- Bounded distributed request aggregation.
- Development Redis memory ceiling.
- Rule-based detection fallback during Redis aggregation errors.
- Preservation of the existing ML feature vector dimensions.
- Controlled notification frequency during suspicious traffic bursts.

### Verification

Module 5B verification completed:

- 385 backend tests passed.
- Zero failing backend tests.
- 13 manual live-alert and connection-resilience checks passed.
- Frontend TypeScript validation passed.
- Development and production Compose configuration validation passed.

### Scope and limitations

- Detection indicators do not establish successful exploitation.
- HTTP flood detection does not replace network-layer DDoS protection.
- Distributed aggregation is currently process-local.
- Authentication detectors require trusted login telemetry integration.
- Phishing analysis does not visit URLs or check external reputation.
- Low phishing risk does not guarantee URL safety.
- Redis Pub/Sub does not replay missed live notifications.
- Test-tagged activity markers are not trusted provenance.
- Geographical coordinates represent approximate IP geolocation.
- Production security and deployment validation remain separate milestones.


### Security audit protection and retention

- Persistent security audit records with administrator-only access.
- Redis-backed duplicate suppression and audit write rate limiting.
- Live suppression statistics in the security audit dashboard.
- Configurable 90-day retention with bounded, oldest-first cleanup.
- Manual retention maintenance defaults to read-only dry-run mode.
- Automatic scheduled deletion is not enabled or implemented in v1.0.

Run the retention preview inside the backend container:

    python -m scripts.audit_retention

The optional --apply flag explicitly authorizes deletion of one
bounded batch of expired audit records. Review retention requirements
and backups before using it.

Suppression counters are cumulative Redis-confirmed statistics.
They may reset following Redis data loss and do not capture every
audit logging failure.

## Platform Security and Identity Management

AEGIS-AI implements a layered security architecture
for authenticated security operations.

### Identity and access management

- Argon2id password hashing.
- Server-side Redis sessions with cryptographically
  random session tokens.
- HttpOnly and SameSite authentication cookies,
  with Secure cookies in production.
- Eight-hour absolute session expiration.
- Role-based access control for administrators,
  analysts and demonstration users.
- Administrator-controlled account activation.
- Persistent PostgreSQL session generations that
  prevent revoked sessions from becoming valid
  after account reactivation.
- Protected REST endpoints and WebSocket connections.
- Origin validation for sensitive browser operations.

### Security monitoring

- Login rate limiting.
- Behavioural brute-force and credential stuffing
  detection with MITRE ATT&CK mappings.
- Administrator security audit dashboard.
- Audit event filtering and pagination.
- Audit flood protection and suppression monitoring.
- Configurable manual audit retention with dry-run support.

### Deployment safeguards

- Loopback-only development port configuration.
- Explicit HTTPS public origin for production.
- Nginx security headers and request size restrictions.
- Bounded Redis memory configuration.
- Server-side management of Gemini credentials.
- Session authentication for security intelligence features.

### Validation

The Module 6 security regression suite passed
280 automated tests. Frontend TypeScript validation
and both Docker Compose configuration checks passed.

### Remaining deployment requirements

Public registration remains disabled until infrastructure
isolation is implemented and verified.

Production TLS, trusted proxy handling, runtime network
restrictions and infrastructure isolation require
deployment validation.

Automatic inactivity logout is scheduled for final testing.
The public demonstration uses simulated security data.
