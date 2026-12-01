# Software Requirements Specification (SRS): `csn-vigil`

**Version:** 1.0  
**Project:** `csn-vigil` — Modular OSINT Workbench & Threat Intelligence / CVE Relevance Radar  
**Target Stack:** Pure Go (`CGO_ENABLED=0`), Embedded Web UI (`html/template` + Vanilla JS/CSS + SSE), SQLite (`modernc.org/sqlite`)

---

## 1. Purpose & Scope

### 1.1 Problem Statement
Security analysts, penetration testers, and developers frequently juggle fragmented tools: CLI scripts for OSINT reconnaissance, separate feeds for CVE/KEV advisories, and spreadsheets for tracking which vulnerabilities actually impact their exposed infrastructure or software dependencies. Traditional event-driven platforms solve this decoupling problem but require heavy infrastructure (Kafka, PostgreSQL, Docker, Node.js toolchains), sacrificing portability.

### 1.2 Product Vision
`csn-vigil` is a **single-binary, zero-dependency cybersecurity intelligence workbench** built on an **in-process Event-Driven Architecture (EDA)**. It unifies two workflows into one closed loop:
1. **OSINT Workbench:** Discovers external assets (domains, subdomains, IPs, TLS certs, software stacks) through modular collectors and visualizes relationships in a self-contained interactive graph.
2. **TI & CVE Relevance Radar:** Ingests public threat feeds (CISA KEV, OSV.dev) and correlates them against both *discovered OSINT assets* and *imported dependency manifests* (`go.mod`, `package.json`, `requirements.txt`) to surface prioritized exposures.

### 1.3 In Scope (v1.0 MVP)
* In-process typed Event Bus with deduplication, hop-depth limits, bounded worker pools, and panic/error isolation.
* Portable single-file `.db` case storage (SQLite WAL mode + FTS5 full-text search + append-only event log).
* Modular plugin kernel with declarative `ConfigSchema`, per-module rate limiting, and scheduled polling.
* Built-in OSINT modules (`osint.dns`, `osint.crtsh`, `osint.http_probe`), TI modules (`ti.cisa_kev`, `ti.osv`), and CVE correlator (`correlator.cve`).
* Embedded Web UI served locally over HTTP/SSE with zero Node.js/npm dependencies and a zero-dependency Vanilla JS SVG/Canvas OSINT graph.
* Scope Guard & SSRF protections on outbound OSINT probes.

### 1.4 Out of Scope (v1.0)
* Multi-user authentication, RBAC, or remote SaaS deployment.
* Active exploitation, brute-force subdomain enumeration, or intrusive vulnerability scanning.
* Out-of-process third-party plugin binaries (deferred to v2).

---

## 2. User Personas & Operating Environment

### 2.1 Target Personas
| Persona | Primary Goal | Key `csn-vigil` Workflow |
| :--- | :--- | :--- |
| **AppSec / DevSecOps Engineer** | Know immediately if new CVEs/KEVs affect deployed apps or libraries. | Uploads `go.mod`/`package.json`, syncs CISA KEV + OSV, triages `ExposureDetected` inbox. |
| **OSINT Investigator / Recon Analyst** | Map an authorized target's attack surface and technology stack cleanly. | Enters seed domain under Scope Guard, pivots on graph nodes, exports portable `.db` case. |
| **Engineering Reviewer / Hiring Manager** | Evaluate clean Go concurrency, EDA patterns, and security hygiene. | Inspects Live Event Console (`/events`), modular interface design, and static binary portability. |

### 2.2 Operating Constraints
* **OC-1 (Zero Runtime Dependencies):** Must compile with `CGO_ENABLED=0` to a single executable for Linux, Windows, and macOS without external databases, message brokers, or Node.js runtimes.
* **OC-2 (Offline-Capable UI):** All HTML templates, CSS, and JavaScript (including graph rendering) must be embedded via `//go:embed` with zero runtime CDN requests.
* **OC-3 (Portable Case Storage):** All investigation state, configuration, and event history for a session must live in a single user-specified SQLite `.db` file.

---

## 3. System Overview

```mermaid
flowchart LR
    User["Analyst Browser (Embedded Web UI)"] <-->|"HTTP + SSE"| Web["Web & SSE Bridge"]
    Web -->|"Seed / Actions"| Bus["In-Process Event Bus"]
    Sched["TI Feed Scheduler"] -->|"Poll Triggers"| Bus
    Bus <-->|"Subscribe / Emit"| OSINT["OSINT Modules (DNS, crt.sh, HTTP)"]
    Bus <-->|"Subscribe / Emit"| Intel["TI Modules (CISA KEV, OSV)"]
    Bus <-->|"Subscribe / Emit"| Corr["Correlator (Manifest + CVE Matcher)"]
    Bus -->|"Persist All"| Store["SQLite Store (WAL + FTS5)"]
```

---

## 4. Functional Requirements

### 4.1 Core Event Bus (`FR-BUS`)
* **FR-BUS-01 (Typed Pub/Sub Routing):** The bus shall route `Event` envelopes by `EventType` to registered module subscribers and support wildcard (`*`) subscriptions for persistence and live UI streaming.
  * *Acceptance Criteria:* Publishing an `entity.discovered` event delivers copies to `osint.dns`, `osint.crtsh`, `osint.http_probe`, the SQLite store, and connected SSE clients without blocking the publisher.
* **FR-BUS-02 (Cycle & Storm Prevention):** The bus shall suppress duplicate events using a bounded `DedupeKey` cache and enforce a maximum causal hop depth (`MaxDepth`, default `5`) carried in event metadata.
  * *Acceptance Criteria:* Re-emitting an identical `(Type, DedupeKey)` within the deduplication window or exceeding `MaxDepth` drops the event and increments an observability counter without invoking downstream handlers.
* **FR-BUS-03 (Error & Panic Isolation):** Module handler panics or returned errors shall be recovered by the bus, logged, and emitted as `module.error` events rather than terminating the process.
  * *Acceptance Criteria:* Injecting a panic inside a test module emits a `module.error` event visible in `/events` while other modules continue processing normally.

### 4.2 Portable Storage & Event Log (`FR-STORE`)
* **FR-STORE-01 (Append-Only Event Log):** Every accepted bus event shall be persisted sequentially to an `events` table with `seq_id`, `id`, `type`, `source`, `correlation_id`, `payload`, and `created_at`.
  * *Acceptance Criteria:* Restarting `csn-vigil` against the same `.db` file retains full event history in chronological `seq_id` order.
* **FR-STORE-02 (Materialized Projections):** A dedicated storage subscriber shall maintain normalized relational tables (`entities`, `edges`, `advisories`, `exposures`) using idempotent upserts.
  * *Acceptance Criteria:* Discovering the same `domain` or `ip` twice updates `last_seen` without creating duplicate graph nodes.
* **FR-STORE-03 (Full-Text Advisory Search):** Advisories shall be indexed in an SQLite FTS5 virtual table (`advisories_fts`) supporting sub-second keyword queries across CVE IDs, titles, and summaries.
  * *Acceptance Criteria:* Searching `"nginx"` or `"CVE-2021-23017"` on `/radar` returns matching advisories sorted by relevance/KEV status.
* **FR-STORE-04 (Portable Case Export & Event Replay):** Users shall be able to export a clean, consistent `.db` snapshot (`VACUUM INTO`) from the UI and replay historical `events` through currently enabled modules.
  * *Acceptance Criteria:* Exporting a case produces a valid standalone SQLite file containing all tables; clicking **Replay Case** re-evaluates stored `tech.fingerprinted` and `dependency.discovered` events against newly synced advisories.

### 4.3 Modular Kernel & Scope Guard (`FR-MOD`)
* **FR-MOD-01 (Declarative Module Contract):** Every OSINT, TI, and Correlator component shall implement a unified `Module` interface exposing `Manifest()` (ID, Name, Category, `ConfigSchema`, `PollInterval`), `Subscriptions()`, `Configure()`, `RunPoll()`, and `Handle()`.
  * *Acceptance Criteria:* Adding a new Go module to the registry automatically exposes its configuration form on `/modules` and wires its subscriptions on startup without editing UI templates.
* **FR-MOD-02 (Dynamic Enable/Disable & Scheduling):** Users shall be able to enable/disable modules, update settings, and trigger on-demand runs (`RunPoll`) at runtime; settings persist in `module_configs`.
  * *Acceptance Criteria:* Disabling `osint.crtsh` stops it from reacting to new `entity.discovered` events until re-enabled.
* **FR-MOD-03 (Scope Guard):** Before any OSINT module executes an external query or network probe for a target domain/IP, the Scope Guard shall verify the target matches the configured domain/CIDR allowlist (if non-empty).
  * *Acceptance Criteria:* When scope is restricted to `example.com`, discovering an out-of-scope CNAME like `cdn.thirdparty.net` records the node/edge but suppresses outbound `osint.http_probe` and `osint.crtsh` expansion on `thirdparty.net`, emitting a `module.status` notice.

### 4.4 OSINT Workbench Collectors (`FR-OSINT`)
* **FR-OSINT-01 (DNS Collector — `osint.dns`):** On `entity.discovered` (`domain` or `subdomain`), resolve `A`, `AAAA`, `MX`, `NS`, and `TXT` records, emitting child IP/host entities (`RESOLVES_TO`, `MX_FOR`, `NS_FOR`) and `tech.fingerprinted` hints from TXT verification/SPF records.
* **FR-OSINT-02 (Certificate Transparency — `osint.crtsh`):** On `entity.discovered` (`domain`), query `crt.sh` JSON output (rate-limited), normalize wildcard/duplicate SANs, and emit `subdomain` entities (`HAS_SUBDOMAIN`).
* **FR-OSINT-03 (HTTP/TLS Probe — `osint.http_probe`):** On `entity.discovered` (`domain` or `subdomain`), perform safe `HEAD`/`GET` and TLS handshake inspection to extract certificate metadata (issuer, SANs, expiry), security headers (`HSTS`, `CSP`, `X-Frame-Options`), and software fingerprints (`Server`, `X-Powered-By`, meta generators), emitting `tech.fingerprinted` events.

### 4.5 Threat Intelligence & CVE Radar (`FR-INTEL`)
* **FR-INTEL-01 (CISA KEV Feed — `ti.cisa_kev`):** Periodically and on-demand fetch the CISA Known Exploited Vulnerabilities JSON feed, normalizing entries into `advisory.ingested` events with `is_kev = true`.
* **FR-INTEL-02 (OSV.dev Lookup — `ti.osv`):** On `dependency.discovered` (or batched triggers), query OSV.dev (`querybatch`) for ecosystem/version vulnerabilities and emit `advisory.ingested` events.
* **FR-INTEL-03 (Manifest / Dependency Importer — `correlator.cve`):** Accept `go.mod`, `package.json`, and `requirements.txt` uploads via `/radar`, creating a `project` entity and emitting `dependency.discovered` events for parsed packages and versions.
* **FR-INTEL-04 (Bidirectional CVE Correlation — `correlator.cve`):** Subscribe to `tech.fingerprinted`, `dependency.discovered`, and `advisory.ingested`. Match asset technologies/dependencies against stored advisories and emit `exposure.detected` events with confidence (`exact_version` vs. `product_hint`) and initial status `open`.

### 4.6 Embedded Web UI & Live Streaming (`FR-WEB`)
* **FR-WEB-01 (OSINT Graph Workbench — `/`):** Provide a seed target form, scope indicator, interactive zero-dependency Vanilla JS SVG/Canvas force-directed graph (pan, zoom, click-to-inspect node, manual pivot/re-enrich button), and entity/edge tables.
* **FR-WEB-02 (TI & CVE Radar — `/radar`):** Display prioritized `exposures` (KEV and severity highlighted), allow status triage (`open`, `acknowledged`, `mitigated`, `false_positive`), host dependency manifest upload, and provide FTS5 advisory search.
* **FR-WEB-03 (Live Event Console — `/events`):** Stream live bus events over Server-Sent Events (`/api/events/stream`) with filtering by `type`, `source`, and `correlation_id`, plus a **Replay Case** action.
* **FR-WEB-04 (Modules & Case Manager — `/modules`):** Render dynamic configuration forms from each module's `ConfigSchema`, show last run status/timestamps, allow manual TI sync, and provide one-click `.db` Case Export.

---

## 5. Non-Functional Requirements (`NFR`)

| ID | Category | Requirement & Target Metric |
| :--- | :--- | :--- |
| **NFR-PORT-01** | Portability | Compiles cleanly with `CGO_ENABLED=0` for `linux/amd64`, `windows/amd64`, and `darwin/arm64` into a single static binary `< 35 MB`. |
| **NFR-SEC-01** | Local Exposure | HTTP server binds strictly to `127.0.0.1` by default; binding to a non-loopback address logs a prominent security warning. |
| **NFR-SEC-02** | SSRF Protection | `osint.http_probe` uses a custom `net.Dialer` `Control` hook rejecting connections to loopback, private (RFC 1918 / RFC 4193), link-local (`169.254.0.0/16`), and CGNAT IP ranges, and re-validates HTTP redirect targets. |
| **NFR-SEC-03** | Untrusted Content | All HTML rendering uses Go `html/template` contextual escaping; responses include strict `Content-Security-Policy: default-src 'self'`; HTTP probe reads are capped at `2 MiB` with `10s` timeouts. |
| **NFR-SEC-04** | Secret Hygiene | Module config fields marked `type: "secret"` are masked in UI responses/HTML values and stripped from `module.error` or SSE payloads. |
| **NFR-PERF-01** | Concurrency & Backpressure | Event bus supports >= 500 events/sec in-memory; slow external HTTP collectors run inside bounded worker pools (default 4 workers/module) and never stall SQLite writes or SSE delivery. |
| **NFR-REL-01** | Data Integrity | SQLite runs in `WAL` mode with `busy_timeout=5000`; `SIGINT`/`SIGTERM` cleanly drains in-flight bus events (up to 5s grace) and checkpoints WAL before exit. |
| **NFR-UX-01** | Zero-Config Startup | Running `./csn-vigil` starts with sensible defaults (`./csn-vigil-case.db`, `127.0.0.1:8443`) and optionally opens the default OS browser without requiring a config file. |

---

## 6. External Interface Summary

### 6.1 CLI Flags
```text
csn-vigil [--case ./csn-vigil-case.db] [--listen 127.0.0.1:8443] [--scope example.com,198.51.100.0/24] [--no-open]
```

### 6.2 External Data Sources
| Source | Module | Protocol & Auth | Failure Behavior |
| :--- | :--- | :--- | :--- |
| System / Custom DNS | `osint.dns` | UDP/TCP 53 (no key) | Emits `module.error`; does not block other collectors. |
| `crt.sh` | `osint.crtsh` | HTTPS JSON (no key) | Rate-limited (1 req / 2s); retries with jittered backoff on 429/5xx. |
| Target HTTP/TLS | `osint.http_probe` | HTTPS/HTTP (no key) | SSRF dialer check + 10s timeout + 2 MiB body cap. |
| CISA KEV Catalog | `ti.cisa_kev` | HTTPS JSON (no key) | Cached locally in `advisories`; logs warning if offline. |
| OSV.dev Batch API | `ti.osv` | HTTPS POST JSON (no key) | Batches up to 100 queries; graceful fallback on network error. |
