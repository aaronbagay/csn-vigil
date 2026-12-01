# API & Embedded Web UI Specification: `csn-vigil`

## 1. Embedded Web Server Architecture (`internal/web`)

* **Static & Template Embedding:** All UI assets live in `internal/web/templates/*.html` and `internal/web/static/{app.css,graph.js,sse.js}` and are compiled directly into the Go binary via `//go:embed`.
* **No Frontend Build Step:** Templates render server-side HTML on initial navigation; live updates arrive via **Server-Sent Events (SSE)** and lightweight `fetch()` calls using vanilla ES modules.
* **Security Middleware:**
  * `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'`
  * `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`
  * **Origin / Host Guard on `POST`/`PATCH`:** Rejects state-changing requests whose `Origin` (if present) does not match the bound `Host` (mitigates local CSRF).

---

## 2. HTTP & SSE Route Table

### 2.1 HTML Page Routes
| Method | Path | View | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | **OSINT Workbench** | Seed target bar, Scope Guard pills, interactive SVG/Canvas graph, entity detail drawer. |
| `GET` | `/radar` | **TI & CVE Radar** | Prioritized exposures table, manifest uploader (`go.mod`, `package.json`, `requirements.txt`), FTS5 advisory search. |
| `GET` | `/events` | **Live Event Console** | Real-time SSE bus log with filters (`type`, `source`, `correlation_id`) and **Replay Case** trigger. |
| `GET` | `/modules` | **Modules & Case** | Auto-rendered module settings forms, manual poll triggers, Scope Guard editor, `.db` case export. |

### 2.2 JSON / Action / Streaming API Routes
| Method | Path | Request / Query | Response / Side Effect |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/events/stream` | `?types=...` | `text/event-stream` pushing live `bus.Event` frames + `: keepalive` every 15s. |
| `GET` | `/api/graph` | `?kind=...&q=...` | JSON `{ "nodes": [...], "edges": [...] }` for the OSINT graph renderer. |
| `POST` | `/api/seeds` | `{ "kind": "domain", "value": "example.com", "auto_scope": true }` | Validates input, optionally adds scope rule, emits `entity.discovered`, returns `202 Accepted` + `correlation_id`. |
| `POST` | `/api/entities/{id}/pivot` | — | Re-emits `entity.discovered` for an existing entity (depth reset to `0`) to trigger fresh enrichment. |
| `GET` | `/api/exposures` | `?status=open&kev_only=1` | JSON list of correlated exposures joined with entity and advisory fields. |
| `PATCH` | `/api/exposures/{id}` | `{ "status": "mitigated" }` | Updates triage status (`open`, `acknowledged`, `mitigated`, `false_positive`). |
| `POST` | `/api/manifests` | `multipart/form-data` (`file`, `project_name`) | Parses `go.mod`, `package.json`, or `requirements.txt` in memory; emits `entity.discovered` (`project`) + `dependency.discovered` events. |
| `GET` | `/api/advisories` | `?q=nginx&kev=1&limit=50` | Queries `advisories_fts` and returns matching CVE/OSV/KEV records. |
| `GET` | `/api/modules` | — | Returns all module `Manifest`s + current masked settings + `last_run_at`/`last_status`. |
| `POST` | `/api/modules/{id}/config` | `{ "enabled": true, "settings": {...} }` | Validates against `ConfigSchema`, saves to `module_configs`, calls `Configure()`. |
| `POST` | `/api/modules/{id}/run` | — | Triggers immediate `RunPoll()` for scheduled modules (`ti.cisa_kev`, etc.); returns `202 Accepted`. |
| `POST` | `/api/scope` | `{ "rule_type": "domain", "pattern": "example.com" }` | Adds a Scope Guard rule; `DELETE /api/scope/{id}` removes it. |
| `POST` | `/api/case/replay` | `{ "types": ["tech.fingerprinted", "dependency.discovered"] }` | Re-emits stored historical events onto the bus (with replay correlation ID). |
| `GET` | `/api/case/export` | `?strip_secrets=1` | Snapshots SQLite DB via `VACUUM INTO` and streams `csn-vigil-case-<ts>.db` download. |

---

## 3. SSE Stream Protocol (`/api/events/stream`)

Each bus event is serialized as a standard SSE frame using `event: <EventType>` and `id: <seq_id>`:

```text
id: 142
event: exposure.detected
data: {"id":"0193...","type":"exposure.detected","source":"correlator.cve","correlation_id":"0193...","timestamp":"2026-12-01T16:50:00Z","payload":{"entity_value":"api.example.com","cve_id":"CVE-2021-23017","severity":"HIGH","is_kev":true}}

```

**Client Behavior (`static/sse.js`):**
* Opens `new EventSource("/api/events/stream")` once per page.
* Updates a global top-bar **Open Exposures** counter badge whenever `exposure.detected` arrives.
* On `/`, incrementally adds nodes/edges or highlights exposed nodes when `entity.discovered` / `exposure.detected` arrives.
* On `/events`, prepends formatted event rows to the live log without reloading the page.

---

## 4. GUI View Specifications

### 4.1 View 1: OSINT Workbench (`/`)
* **Top Control Bar:** Seed input (`domain` / `subdomain` / `ip`), checkbox **"Add to Scope Guard"**, active scope badge (`Scope: example.com (+2)`), and live collector activity indicator.
* **Center Canvas (Zero-Dependency Vanilla JS Graph — `static/graph.js`):**
  * Renders an interactive **force-directed SVG (or HTML5 Canvas) graph** with pan, mouse-wheel zoom, node dragging, and click selection.
  * **Color & Shape Encoding:**
    * `domain` — Indigo hexagon/circle
    * `subdomain` — Cyan circle (dashed border if `in_scope == false`)
    * `ip` — Emerald node
    * `project` — Amber square
    * Red pulse ring around any node with an `open` KEV or Critical/High exposure.
  * **Performance Cap:** Defaults to rendering up to 300 nodes in force simulation with a toggleable filter by `kind` and a tabular fallback view for large scans.
* **Right Detail Drawer:** Clicking a node displays its metadata JSON, detected `entity_components` (e.g., `nginx 1.18.0`), linked `exposures`, and a **Re-enrich / Pivot** button (`POST /api/entities/{id}/pivot`).

### 4.2 View 2: TI & CVE Relevance Radar (`/radar`)
* **Summary Strip:** Counts of `Open KEV Exposures`, `High/Critical Exposures`, `Tracked Components`, and `Indexed Advisories`.
* **Left/Main Panel — Prioritized Exposures Inbox:**
  * Sorted by `is_kev DESC, cvss_score DESC, detected_at DESC`.
  * Inline triage dropdown (`open` -> `acknowledged` / `mitigated` / `false_positive`) calling `PATCH /api/exposures/{id}`.
  * Shows exact match reason (e.g., `Matched go.mod dependency golang.org/x/net@0.17.0` or `HTTP Server nginx/1.18.0`).
* **Side Panel — Dependency Manifest Importer & FTS5 Advisory Search:**
  * Drag-and-drop / file picker for `go.mod`, `package.json`, and `requirements.txt`.
  * Instant search input querying `/api/advisories?q=...` (FTS5) with KEV-only filter toggle.

### 4.3 View 3: Live Event Console (`/events`)
* **Filter Bar:** Filter chips for Event Type (`entity.discovered`, `tech.fingerprinted`, `advisory.ingested`, `exposure.detected`, `module.error`), Source module, and Correlation ID.
* **Live Stream Table:** Shows `seq_id`, `timestamp`, `type` badge, `source`, `correlation_id` (clickable to filter a single trace), and expandable JSON payload viewer.
* **Action:** **Replay Historical Events** button (`POST /api/case/replay`) for re-correlating past discoveries after syncing new TI feeds.

### 4.4 View 4: Modules & Portable Case Manager (`/modules`)
* **Dynamic Module Cards:** Generated strictly from `/api/modules` (`Manifest.ConfigSchema`):
  * Toggle switch (`Enabled`), status pill (`idle` / `running` / `error`), `Last Run` timestamp, **Run Now** button (`POST /api/modules/{id}/run`), and auto-generated inputs (`string`, `int`, `bool`, masked `secret`).
* **Scope Guard Manager:** Add/remove authorized `domain` or `cidr` patterns.
* **Portable Case Actions:** Displays active `.db` path, SQLite file size, total events/entities, and **Export Clean Case (.db)** button (`GET /api/case/export`).
