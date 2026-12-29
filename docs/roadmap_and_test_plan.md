# Implementation Roadmap & Test Plan: `csn-vigil`

This guide breaks `csn-vigil` into **6 sequential milestones** so you can build, test, and verify each layer cleanly without getting stuck debugging multiple moving parts at once.

---

## 1. Phased Implementation Roadmap

### Milestone 1 — Core Microkernel: Event Bus + SQLite Store
**Packages:** `internal/bus`, `internal/store`
* [ ] Initialize `go mod init csn-vigil` with `modernc.org/sqlite` and `github.com/google/uuid`.
* [ ] Implement `bus.Event`, `bus.Bus` (topic + `*` subscriptions, bounded worker pool, `DedupeKey` TTL cache, `MaxDepth` guard, panic recovery -> `module.error`).
* [ ] Implement `store.DB` with `WAL` pragmas, DDL migrations (`events`, `entities`, `edges`, `entity_components`, `advisories`, `advisories_fts`, `exposures`, `module_configs`, `scope_rules`), and atomic Storage Subscriber.
* [ ] Implement `VACUUM INTO` case snapshot export and `events` replay reader.
* **Exit Gate:** `CGO_ENABLED=1 go test -race ./tests/bus/... ./tests/store/...` passes.

### Milestone 2 — Module Kernel, Rate Limiter & Scope Guard
**Packages:** `internal/module`
* [ ] Define `Module`, `Manifest`, `ConfigField`, and `Registry`.
* [ ] Implement `ScopeGuard` (domain suffix matching + `netip.Prefix` CIDR matching).
* [ ] Implement per-module token-bucket rate limiter and `RunPoll` scheduler loop.
* [ ] Wire config hydration/persistence to `module_configs` with secret masking.
* **Exit Gate:** Unit tests prove out-of-scope targets are blocked before handler network execution and secrets never serialize in plaintext via masked config getters.

### Milestone 3 — Embedded Web Shell & Live SSE Console
**Packages:** `internal/web`, `cmd/csn-vigil`
* [ ] Create `//go:embed` layout + CSS dark theme + `sse.js` client.
* [ ] Build `/events` (Live Event Console) and `/modules` (Dynamic Config Forms + Case Export) first—this gives you instant visual observability while building all remaining modules!
* [ ] Implement CSP headers, loopback binding warning, and `Origin`/`Host` guard on `POST`/`PATCH`.
* **Exit Gate:** Running `go run ./cmd/csn-vigil --no-open` serves `/events` and `/modules`; triggering a test event updates `/events` live via SSE.

### Milestone 4 — OSINT Collector Modules & Vanilla JS Graph
**Packages:** `internal/modules/osint`, `internal/web/static/graph.js`
* [ ] Implement SSRF-safe HTTP client (`net.Dialer.Control` blocking loopback/private/link-local/CGNAT IPs + `CheckRedirect` re-validation + 2 MiB body cap).
* [ ] Implement `osint.dns` (`A`, `AAAA`, `MX`, `NS`, `TXT` hints).
* [ ] Implement `osint.crtsh` (rate-limited JSON query + wildcard/duplicate normalization).
* [ ] Implement `osint.http_probe` (TLS cert summary + security headers + `Server`/`X-Powered-By`/generator tech fingerprinting).
* [ ] Build `/` (OSINT Workbench) with `graph.js` (force-directed SVG/Canvas graph, pan/zoom, click-to-inspect drawer, pivot action).
* **Exit Gate:** Seeding a domain populates nodes/edges live on `/` while Scope Guard blocks third-party pivots.

### Milestone 5 — Threat Intel Feeds, Manifest Parser & CVE Correlator
**Packages:** `internal/modules/intel`, `internal/modules/correlator`
* [ ] Implement `ti.cisa_kev` JSON feed poller and normalizer.
* [ ] Implement `correlator.cve` manifest parsers (`go.mod`, `package.json`, `requirements.txt`) and `POST /api/manifests`.
* [ ] Implement `ti.osv` (`querybatch` lookup on `dependency.discovered`).
* [ ] Implement bidirectional correlation (`tech.fingerprinted` / `dependency.discovered` <-> `advisories`) emitting `exposure.detected`.
* [ ] Build `/radar` (Exposures inbox with triage status, manifest upload, and FTS5 advisory search).
* **Exit Gate:** Uploading a vulnerable `go.mod` or discovering an outdated `nginx` header produces prioritized `exposure.detected` items on `/radar` and red alert rings on `/`.

### Milestone 6 — Portfolio Polish & Cross-Platform Release
* [ ] Write `README.md` with architecture diagram, screenshots/GIFs of all 4 views, security design highlights, and quickstart.
* [ ] Add a `Makefile` or Taskfile for `test`, `race`, `lint`, and cross-compiled static binaries (`linux/amd64`, `windows/amd64`, `darwin/arm64`).
* [ ] Verify clean shutdown (`SIGINT` drains bus + checkpoints WAL so exported `.db` is single-file portable).

---

## 2. Automated Test Strategy & Matrix

All automated tests must run **100% offline** using `httptest.NewServer`, custom `net.Resolver` interfaces, and temporary SQLite databases (`t.TempDir()`).

| Test Suite | Key Cases to Cover |
| :--- | :--- |
| `internal/bus` | Fan-out to multiple subscribers; `DedupeKey` drops duplicates; `Depth > 5` stops cycles; handler panic emits `module.error` without crashing; graceful drain on `ctx.Done()`. |
| `internal/store` | Migrations are idempotent; `entities`/`edges` upserts don't duplicate; `exposures` conflict update preserves user `status`; `advisories_fts` matches CVE/product keywords; `VACUUM INTO` creates valid standalone `.db`. |
| `internal/module` | `ScopeGuard` matches `*.example.com` and CIDRs while rejecting `evil-example.com` and `thirdparty.net`; `ConfigSchema` masks `secret` fields. |
| `internal/modules/osint` | Mock `crt.sh` JSON parsing; `http_probe` SSRF dialer blocks `127.0.0.1` and `169.254.169.254` (including via `302` redirect); response body stops cleanly at 2 MiB; XSS payload in `Server` header is escaped in templates. |
| `internal/modules/intel` & `correlator` | Sample CISA KEV JSON ingestion; `go.mod` / `package.json` / `requirements.txt` parsing; OSV `querybatch` mock; bidirectional matching (OSINT tech arrives *before* advisory AND advisory arrives *before* OSINT tech). |
| `internal/web` | CSP header present on all HTML routes; CSRF `Origin` mismatch returns `403`; SSE stream receives emitted events; manifest upload and exposure `PATCH` triage persist in SQLite. |

### Verification Commands
```bash
# 1. Full unit + concurrency race suite (the race detector needs cgo)
CGO_ENABLED=1 go test -race -v ./...

# 2. Static vulnerability & vet checks
go vet ./...

# 3. Verify pure-Go cross-compilation
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-linux-amd64 ./cmd/csn-vigil
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-windows-amd64.exe ./cmd/csn-vigil
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ./dist/csn-vigil-darwin-arm64 ./cmd/csn-vigil
```

---

## 3. Portfolio Showcase Checklist

To make `csn-vigil` stand out to engineering reviewers:
* **Architectural Clarity:** Include the Mermaid EDA diagram from `architecture.md` at the top of your `README.md`.
* **Security-First Engineering:** Explicitly highlight the SSRF `net.Dialer.Control` check, Scope Guard, CSP, and secret redaction—reviewers love seeing defensive engineering in security tools.
* **Live EDA Demo GIF:** Record a short clip of seeding a domain on `/` while `/events` streams `entity.discovered` -> `tech.fingerprinted` -> `exposure.detected` in real time.
* **Single-File Portability Proof:** Show `ldd ./dist/csn-vigil-linux-amd64` printing `not a dynamic executable` alongside exporting a `.db` case file.
