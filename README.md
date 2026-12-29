# `csn-vigil` (Design Stage, Not working yet)

**A portable, single-binary OSINT Workbench and Threat Intelligence / CVE Relevance Radar built in Pure Go on an in-process Event-Driven Architecture (EDA).**

`csn-vigil` unifies attack-surface discovery and vulnerability relevance tracking into one closed intelligence loop—without requiring Kafka, Docker, PostgreSQL, or a Node.js build pipeline. Every OSINT collector, threat feed poller, and CVE correlator runs as an isolated module wired to an internal typed event bus, persisting every event and materialized finding into a single portable `.db` case file.

---

## Why `csn-vigil`?

Security practitioners often have to glue together one-off recon scripts, separate CVE feeds, and spreadsheets just to answer a simple question: *"Does this newly disclosed vulnerability affect anything I expose or ship?"*

`csn-vigil` solves this with two tightly coupled halves:
1. **OSINT Workbench:** Discovers domains, subdomains, IPs, TLS metadata, and software fingerprints through modular collectors and renders an interactive entity relationship graph.
2. **TI & CVE Relevance Radar:** Ingests public threat intelligence (CISA KEV, OSV.dev) and correlates advisories against both **OSINT-discovered assets** and **imported dependency manifests** (`go.mod`, `package.json`, `requirements.txt`).

---

## Key Features

* **In-Process Event-Driven Core (`internal/bus`):** Typed pub/sub routing, wildcard audit/SSE streaming, `DedupeKey` TTL deduplication, hop-depth (`MaxDepth`) cycle prevention, bounded per-module worker pools, and panic-to-event error isolation.
* **True Zero-Dependency Portability (`CGO_ENABLED=0`):** Compiles to a single static binary for Linux, Windows, and macOS using pure-Go `modernc.org/sqlite` (WAL mode + FTS5) and `//go:embed` web assets.
* **Portable Case Files & Replay:** Each investigation lives in one `.db` file containing an append-only `events` log alongside relational/FTS5 projections. Export clean snapshots (`VACUUM INTO`) or replay historical events after syncing new threat feeds.
* **Embedded Real-Time Web UI:** Server-rendered Go `html/template` views paired with Server-Sent Events (SSE) and a zero-dependency Vanilla JS SVG/Canvas force-directed OSINT graph.
* **Security-Hardened Collector Pipeline:**
  * **Scope Guard:** Domain suffix and CIDR allowlist checks before outbound OSINT expansion.
  * **SSRF Protection:** Custom `net.Dialer.Control` hook blocking loopback, RFC 1918, link-local (`169.254.0.0/16`), CGNAT, and ULA targets (including HTTP redirect re-validation).
  * **Strict Browser & Secret Hygiene:** Contextual HTML escaping, `Content-Security-Policy: default-src 'self'`, `Origin`/`Host` CSRF validation, loopback-only default bind (`127.0.0.1`), and secret masking in UI/error streams.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["Embedded Web UI (html/template + SSE)"] <-->|"HTTP / SSE"| Web["internal/web"]
    Web -->|"Seed / Triage / Replay"| Bus["internal/bus (Typed Event Bus)"]
    Sched["TI Feed Scheduler"] -->|"Poll Ticks"| Bus

    subgraph Modules ["Modular Plugins (internal/modules)"]
        OSINT["OSINT: osint.dns, osint.crtsh, osint.http_probe"]
        Intel["TI Feeds: ti.cisa_kev, ti.osv"]
        Corr["Correlator: correlator.cve + Manifest Parser"]
    end

    Bus <-->|"Subscribe / Emit"| OSINT
    Bus <-->|"Subscribe / Emit"| Intel
    Bus <-->|"Subscribe / Emit"| Corr
    Bus -->|"Atomic Event Log + Projections"| Store["internal/store (SQLite WAL + FTS5)"]
```

---

## Built-In Modules

| Module ID | Category | Subscribes / Trigger | Emits |
| :--- | :--- | :--- | :--- |
| `osint.dns` | `osint` | `entity.discovered` (`domain`, `subdomain`) | `entity.discovered` (IPs/MX/NS), `tech.fingerprinted` (TXT hints) |
| `osint.crtsh` | `osint` | `entity.discovered` (`domain`) | `entity.discovered` (`subdomain` via Certificate Transparency) |
| `osint.http_probe` | `osint` | `entity.discovered` (`domain`, `subdomain`) | `tech.fingerprinted` (Server/Headers/TLS/Generator) |
| `ti.cisa_kev` | `intel` | Scheduled poll + manual sync | `advisory.ingested` (`is_kev: true`) |
| `ti.osv` | `intel` | `dependency.discovered` | `advisory.ingested` (Go/npm/PyPI OSV vulnerabilities) |
| `correlator.cve` | `correlator` | `tech.fingerprinted`, `dependency.discovered`, `advisory.ingested` | `exposure.detected` (ranked by KEV & confidence) |

---

## Tech Stack

* **Language:** Go (`1.24+`, `CGO_ENABLED=0`)
* **Database:** SQLite via [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite) (WAL mode + FTS5 full-text search)
* **Web UI:** Go `net/http`, `html/template`, `embed.FS`, Server-Sent Events (SSE), Vanilla CSS & Vanilla ES Modules

---

## Quickstart *(Target CLI & Build Workflow)*

### Build from Source
```bash
# Run offline unit tests
go test ./...

# Same, with the race detector (needs cgo and a C compiler)
CGO_ENABLED=1 go test -race ./...

# Build single static binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ./bin/csn-vigil ./cmd/csn-vigil
```

### Working on the Stubs
Most functions are stubs: the signature, the spec section it comes from, and TODO notes, with a body of `panic(todo.NotImplemented("..."))`. Tests that reach a stub are **skipped** and name it. Replace the panic with real code and those tests start running.

```bash
go test -v ./tests/store          # shows which stub each skipped test needs
CSN_STRICT=1 go test ./...        # unfinished stubs fail instead of skip
go test -coverpkg=./internal/... ./tests/...
```

### Run
```bash
# Start with a portable case database and optional initial Scope Guard
./bin/csn-vigil --case ./my-investigation.db --scope example.com
```

**CLI Flags:**
* `--case <path>` — Path to the portable SQLite case file (default: `./csn-vigil-case.db`)
* `--listen <addr>` — HTTP bind address (default: `127.0.0.1:8443`)
* `--scope <patterns>` — Comma-separated authorized domains or CIDRs for the Scope Guard
* `--no-open` — Disable auto-launching the default browser on startup

### Cross-Compile Static Binaries
```bash
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-linux-amd64 ./cmd/csn-vigil
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-windows-amd64.exe ./cmd/csn-vigil
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-darwin-arm64 ./cmd/csn-vigil
```

---

## Web UI Views

1. **`/` — OSINT Workbench:** Submit seed targets, manage Scope Guard rules, explore the interactive force-directed entity graph, and inspect/re-pivot nodes.
2. **`/radar` — TI & CVE Relevance Radar:** Triage prioritized `open` / `acknowledged` / `mitigated` / `false_positive` exposures, upload `go.mod` / `package.json` / `requirements.txt`, and search advisories via FTS5.
3. **`/events` — Live Event Console:** Watch events stream across modules in real time via SSE, filter by correlation trace, and replay historical events.
4. **`/modules` — Modules & Case Manager:** Toggle modules, configure settings from declarative `ConfigSchema` forms, trigger manual feed syncs, and export clean `.db` case snapshots.

---

## Project Structure

### Project Layout

```text
csn-vigil/
├── cmd/csn-vigil/          # CLI entrypoint, wiring, graceful shutdown
├── docs/                   # SRS, architecture, schemas, API/UI specs, roadmap
├── internal/
│   ├── bus/                # Typed in-process event bus, dedupe, worker pools
│   ├── store/              # SQLite WAL + FTS5 persistence & case export/replay
│   ├── module/             # Module contract, registry, scheduler, Scope Guard
│   ├── modules/
│   │   ├── osint/          # osint.dns, osint.crtsh, osint.http_probe
│   │   ├── intel/          # ti.cisa_kev, ti.osv
│   │   └── correlator/     # correlator.cve + manifest parsers
│   └── web/                # Embedded HTTP/SSE server, templates, static JS/CSS
└── go.mod
```
### Project Tree

```text
csn-vigil
├── cmd/app/main.go
├── internal/
│   ├── bus/
│   │   ├── event.go
│   │   ├── bus.go
│   │   └── bus_test.go
│   ├── store/
│   │   ├── sqlite.go
│   │   ├── migrations.go
│   │   ├── repository.go
│   │   └── sqlite_test.go
│   ├── module/
│   │   ├── module.go
│   │   ├── registry.go
│   │   └── ratelimit.go
│   ├── modules/
│   │   ├── osint/
│   │   │   ├── dns.go
│   │   │   ├── crtsh.go
│   │   │   ├── http_probe.go
│   │   │   └── osint_test.go
│   │   ├── intel/
│   │   │   ├── kev.go
│   │   │   ├── osv.go
│   │   │   └── intel_test.go
│   │   └── correlator/
│   │       ├── cve_matcher.go
│   │       ├── dep_parser.go
│   │       └── matcher_test.go
│   └── web/
│       ├── server.go
│       ├── handlers.go
│       ├── sse.go
│       ├── web_test.go
│       ├── templates/
│       │   ├── layout.html
│       │   ├── dashboard.html
│       │   ├── radar.html
│       │   ├── events.html
│       │   └── modules.html
│       └── static/
│           ├── app.css
│           └── app.js
└── go.mod
```
---

## Engineering Documentation

* `docs/srs.md` — Software Requirements Specification (`FR-*`, `NFR-*`, acceptance criteria)
* `docs/architecture.md` — Microkernel EDA Architecture, Concurrency Model & Threat Model
* `docs/event_and_schema_spec.md` — Event Payload Contracts & SQLite WAL/FTS5 DDL
* `docs/api_and_ui_spec.md` — HTTP/SSE Endpoints & Embedded Web UI Specifications
* `docs/roadmap_and_test_plan.md` — Phased Build Milestones & Offline Verification Matrix

---

## Responsible Use

`csn-vigil` is intended for **authorized security research, defensive asset inventory, and vulnerability triage** on domains, networks, and codebases you own or have explicit permission to assess. Always configure the **Scope Guard** before running OSINT collectors.


## Package Dependancy Graph

```mermaid
flowchart TD
    CMD["cmd/csn-vigil (Wire & Lifecycle)"] --> WEB["internal/web (HTTP + SSE + Templates)"]
    CMD --> REG["internal/module (Kernel, Scope Guard, Rate Limiter)"]
    CMD --> MODS["internal/modules/{osint,intel,correlator}"]
    CMD --> STORE["internal/store (SQLite WAL + FTS5)"]
    CMD --> BUS["internal/bus (Pub/Sub, Dedupe, Workers)"]

    WEB --> BUS
    WEB --> STORE
    WEB --> REG
    MODS --> REG
    MODS --> BUS
    MODS --> STORE
    REG --> BUS
    REG --> STORE
    STORE --> BUS
```

> **Boundary Rule:** `internal/modules/*` may read from `store` only through narrow query interfaces (for correlation lookups) and **must never** write directly to `entities`, `edges`, `advisories`, or `exposures`. All state mutations happen via emitted `bus.Event`s processed by the single Storage Subscriber—guaranteeing a complete audit trail in `events` and live UI consistency.

## End-to-End Sequence: OSINT + CVE Correlation

```mermaid
sequenceDiagram
    participant UI as "Web UI (/)"
    participant Bus as "Event Bus"
    participant Store as "SQLite Store"
    participant CRT as "osint.crtsh"
    participant HTTP as "osint.http_probe"
    participant KEV as "ti.cisa_kev"
    participant CORR as "correlator.cve"

    UI->>Bus: "Emit entity.discovered (domain: example.com)"
    Bus->>Store: "Persist event + upsert entity"
    Bus->>CRT: "Dispatch entity.discovered"
    CRT->>Bus: "Emit entity.discovered (subdomain: api.example.com)"
    Bus->>HTTP: "Dispatch entity.discovered (api.example.com)"
    HTTP->>Bus: "Emit tech.fingerprinted (nginx 1.18.0)"
    KEV->>Bus: "Emit advisory.ingested (CVE-2021-23017, KEV)"
    Bus->>CORR: "Dispatch tech.fingerprinted & advisory.ingested"
    CORR->>Store: "Query matching advisories / entities"
    CORR->>Bus: "Emit exposure.detected (HIGH, KEV)"
    Bus->>UI: "SSE push -> live badge & graph update"
```
