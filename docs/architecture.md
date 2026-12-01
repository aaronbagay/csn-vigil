# Architecture & Security Threat Model: `csn-vigil`

## 1. Architectural Style: Modular Microkernel + In-Process EDA

`csn-vigil` uses a **microkernel (core) + plugin module** architecture wired through an **in-process asynchronous Event Bus**:

* **Why in-process EDA?** Modules never call each other directly. `osint.crtsh` does not know `osint.http_probe` exists, and `ti.cisa_kev` does not know `correlator.cve` exists. Every module simply emits typed `bus.Event` envelopes and declares which `EventType`s it consumes.
* **Why microkernel?** Keeping `internal/bus`, `internal/store`, `internal/module`, and `internal/web` stable means adding a new OSINT collector, threat feed, or future capability (e.g., phishing `.eml` analyzer) requires writing **one Go file** and registering it in `cmd/csn-vigil/main.go`.

---

## 2. Package Dependency Graph

Dependencies strictly flow downward so there are **zero import cycles** and every layer can be unit-tested in isolation:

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

---

## 3. Core Event Bus & Concurrency Model (`internal/bus`)

### 3.1 Dispatch Pipeline
When a producer calls `bus.Emit(ctx, evt)`:
1. **Envelope Validation & Depth Check:** Assigns `ID` (UUIDv7/v4), `Timestamp`, and increments `Depth`. If `Depth > MaxDepth` (default `5`), the event is rejected and logged to prevent recursive OSINT loops.
2. **Deduplication Gate:** Checks `(evt.Type, evt.DedupeKey)` against a bounded ring/TTL cache (e.g., 10,000 keys or 15-minute TTL). Duplicate emissions within the window are dropped cleanly.
3. **Ordered Persistence First (Critical Invariant):** The **Storage Subscriber** receives every event synchronously or on a dedicated single-writer channel *before* (or strictly ordered with) UI broadcast so `/events` and `/api/entities` never race ahead of SQLite state.
4. **Bounded Per-Subscriber Worker Pools:** Each module subscriber gets a buffered channel (e.g., size `256`) and a configurable worker goroutine pool (default `4`). Slow network I/O in `osint.crtsh` never stalls `store` or `sse` delivery.
5. **Panic & Error Recovery:** Each worker wraps `Handle(ctx, evt, emit)` in a `defer recover()`. Any panic or returned error emits an `EvtModuleError` (with secrets redacted) onto the bus.

### 3.2 End-to-End Sequence: OSINT + CVE Correlation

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

---

## 4. Module Kernel, Rate Limiting & Scope Guard (`internal/module`)

### 4.1 Module Lifecycle
1. **Register:** Modules register in `cmd/csn-vigil/main.go`.
2. **Hydrate Config:** `Registry` loads saved JSON settings from `module_configs` in SQLite (merging defaults from `Manifest().ConfigSchema`) and calls `mod.Configure(settings)`.
3. **Wire Subscriptions:** `Registry` wraps each module's `Handle` with:
   - **Enable check** (skip if disabled in `module_configs`)
   - **Scope Guard** (for `osint` category modules)
   - **Token-bucket Rate Limiter** (e.g., `crt.sh` limited to 1 req / 2s)
4. **Start Poll Loop:** Modules with `PollInterval > 0` run in a ticker goroutine respecting `ctx.Done()`, plus support manual `TriggerPoll(moduleID)` calls from `/modules`.

### 4.2 Scope Guard Enforcement
To ensure `csn-vigil` stays strictly within authorized boundaries:
* Scope rules live in memory and SQLite (`scope_rules` / CLI `--scope`), accepting exact domains (`example.com`, matching `*.example.com`) and CIDRs (`198.51.100.0/24`).
* If a seed domain is added via the UI and no explicit scope exists yet, the UI offers a checkbox **"Auto-add seed domain to Scope Guard"** (enabled by default for ease of use).
* When an OSINT collector discovers a third-party domain (e.g., `spf.protection.outlook.com` via `MX`/`TXT`), the **node and edge are recorded** for visibility, **but** the Scope Guard blocks `osint.crtsh` and `osint.http_probe` from pivoting onto `outlook.com`.

---

## 5. Security & Threat Model

Because `csn-vigil` actively ingests untrusted third-party inputs (arbitrary websites, HTTP headers, TLS certificates, `crt.sh` JSON, public CVE descriptions, and user-uploaded manifests), the application itself must be hardened against hostile targets.

| Threat | Attack Vector | Mitigation in `csn-vigil` |
| :--- | :--- | :--- |
| **SSRF / Internal Network Probing** | Target domain resolves to `127.0.0.1`, `169.254.169.254` (cloud metadata), or `10.0.0.0/8`, or returns an HTTP `302` redirect to `http://127.0.0.1:8080`. | Custom `net.Dialer.Control` inspects resolved IP *after* DNS resolution and *before* TCP connect, rejecting loopback/private/link-local/CGNAT/ULA IPs. `http.Client.CheckRedirect` re-validates every redirect hop (max 5 hops). |
| **Stored / Reflected XSS in GUI** | Hostile target returns `<script>alert(1)</script>` in `Server` header, HTML `<meta name="generator">`, or TLS CN; malicious CVE summary contains HTML. | All templates use Go `html/template` (auto-escaping). Vanilla JS graph renders text via `textContent` / SVG text nodes (never `innerHTML` with raw entity data). HTTP responses enforce `Content-Security-Policy: default-src 'self'`. |
| **Resource Exhaustion / Tar-Pitting** | Target server sends a 500 MB response body, infinite HTTP chunked stream, or slow-loris headers; OSINT graph enters an infinite CNAME/subdomain loop. | `http.Client` enforces `10s` total request timeout, `io.LimitReader(resp.Body, 2<<20)` (2 MiB cap), and `MaxDepth=5` + `DedupeKey` cache on the Event Bus. |
| **Path Traversal on Upload / Export** | Malicious filename in `go.mod` upload (`../../etc/passwd`) or case export. | Uploaded manifest bytes are parsed purely in memory (never written by user-supplied filename to disk). Case export uses fixed parameterized `VACUUM INTO` to a temp path and streams bytes via `Content-Disposition`. |
| **Local Network Exposure** | Another user or LAN host accesses the unauthenticated local web UI. | Server binds strictly to `127.0.0.1:8443` by default; `Host` / `Origin` checks reject cross-origin state-changing `POST` requests (CSRF protection). |
| **Secret Leakage** | Module API key or auth header leaks in `module.error` events, SSE stream, or exported `.db` snapshots. | `ConfigField.Type == "secret"` values are masked (`********`) in API responses, scrubbed from error strings before emitting `EvtModuleError`, and optionally stripped during case export. |

---

## 6. Graceful Shutdown & Data Integrity

On `SIGINT` or `SIGTERM`:
1. Cancel root `context.Context` -> stops TI poll tickers and aborts outbound HTTP requests cleanly.
2. Stop accepting new UI seeds (`http.Server.Shutdown`).
3. Drain in-flight Event Bus worker queues (bounded by a 5-second shutdown timeout).
4. Close the Storage Subscriber and execute `PRAGMA wal_checkpoint(TRUNCATE);` before closing the SQLite connection so the `.db` file is clean and immediately portable (no dangling `-wal` / `-shm` files needed when copying).
