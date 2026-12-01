# Event Catalog & SQLite Schema Specification: `csn-vigil`

## 1. Canonical Event Envelope (`internal/bus/event.go`)

Every message traversing the Event Bus uses a uniform JSON-serializable envelope so raw events can be persisted, replayed, and streamed over SSE without schema translation.

```go
type EventType string

const (
    EvtEntityDiscovered     EventType = "entity.discovered"
    EvtTechFingerprinted    EventType = "tech.fingerprinted"
    EvtDependencyDiscovered EventType = "dependency.discovered"
    EvtAdvisoryIngested     EventType = "advisory.ingested"
    EvtExposureDetected     EventType = "exposure.detected"
    EvtModuleStatus         EventType = "module.status"
    EvtModuleError          EventType = "module.error"
)

type Event struct {
    ID            string          `json:"id"`
    Type          EventType       `json:"type"`
    Source        string          `json:"source"`         // e.g., "ui", "osint.crtsh", "ti.cisa_kev"
    CorrelationID string          `json:"correlation_id"` // traces back to root seed or sync run
    Depth         int             `json:"depth"`          // hop counter; max 5
    DedupeKey     string          `json:"dedupe_key,omitempty"`
    Timestamp     time.Time       `json:"timestamp"`
    Payload       json.RawMessage `json:"payload"`
}
```

### Deduplication & Hop Rules
* **`DedupeKey` Convention:** Deterministic lowercase key per event type (e.g., `domain:api.example.com`). If `(Type, DedupeKey)` was processed within the TTL cache window, the bus drops the duplicate before dispatching.
* **Causal Propagation:** When module $M$ handles `evt` and emits `childEvt`, `childEvt.CorrelationID = evt.CorrelationID` and `childEvt.Depth = evt.Depth + 1`.

---

## 2. Event Payload Contracts

### 2.1 `entity.discovered`
Emitted by UI seed actions and OSINT collectors (`osint.dns`, `osint.crtsh`, `correlator.cve` manifest upload).
* **DedupeKey:** `<kind>:<normalized_value>` (e.g., `subdomain:api.example.com`)
* **Allowed `kind` values:** `domain`, `subdomain`, `ip`, `cert`, `project`, `email`
* **Allowed `relation` values (optional edge from `parent`):** `HAS_SUBDOMAIN`, `RESOLVES_TO`, `MX_FOR`, `NS_FOR`, `USES_CERT`, `BELONGS_TO`

```json
{
  "kind": "subdomain",
  "value": "api.example.com",
  "parent_kind": "domain",
  "parent_value": "example.com",
  "relation": "HAS_SUBDOMAIN",
  "in_scope": true,
  "metadata": {
    "discovered_via": "crt.sh",
    "wildcard": false
  }
}
```

### 2.2 `tech.fingerprinted`
Emitted by `osint.http_probe` and `osint.dns` (TXT SaaS verification hints).
* **DedupeKey:** `<entity_kind>:<entity_value>|<product>|<version>`

```json
{
  "entity_kind": "subdomain",
  "entity_value": "api.example.com",
  "product": "nginx",
  "version": "1.18.0",
  "vendor": "f5",
  "ecosystem": "",
  "evidence": "HTTP Header Server: nginx/1.18.0",
  "confidence": "header"
}
```

### 2.3 `dependency.discovered`
Emitted by `correlator.cve` when parsing an uploaded `go.mod`, `package.json`, or `requirements.txt`.
* **DedupeKey:** `<project>|<ecosystem>|<package>@<version>`

```json
{
  "project": "billing-api (go.mod)",
  "ecosystem": "Go",
  "package": "golang.org/x/net",
  "version": "0.17.0",
  "direct": true
}
```

### 2.4 `advisory.ingested`
Emitted by `ti.cisa_kev` and `ti.osv`.
* **DedupeKey:** `<source>:<advisory_id>` (e.g., `cisa_kev:CVE-2021-23017` or `osv:GO-2024-2687`)

```json
{
  "advisory_id": "CVE-2021-23017",
  "cve_id": "CVE-2021-23017",
  "source": "cisa_kev",
  "title": "Nginx Off-by-One Heap Write in DNS Resolver",
  "summary": "A vulnerability in the DNS resolver of Nginx allows an attacker to cause 1-byte memory overwrite.",
  "severity": "HIGH",
  "cvss_score": 7.7,
  "is_kev": true,
  "kev_due_date": "2022-05-03",
  "published_at": "2021-06-01T00:00:00Z",
  "affected": [
    {
      "ecosystem": "",
      "vendor": "nginx",
      "product": "nginx",
      "version_range": "< 1.20.1",
      "fixed": "1.20.1"
    }
  ]
}
```

### 2.5 `exposure.detected`
Emitted by `correlator.cve` whenever an entity's tech/dependency matches an advisory.
* **DedupeKey:** `<entity_kind>:<entity_value>|<advisory_id>|<matched_component>`

```json
{
  "entity_kind": "subdomain",
  "entity_value": "api.example.com",
  "advisory_id": "CVE-2021-23017",
  "cve_id": "CVE-2021-23017",
  "matched_component": "nginx",
  "matched_version": "1.18.0",
  "confidence": "exact_version",
  "severity": "HIGH",
  "is_kev": true,
  "reason": "Detected nginx 1.18.0 < fixed 1.20.1"
}
```

### 2.6 `module.status` & `module.error`
Emitted by the Module Registry / Bus error wrapper for GUI observability.

```json
// module.status
{
  "module_id": "ti.cisa_kev",
  "state": "completed",
  "message": "Synced 1,184 KEV advisories (14 new)",
  "duration_ms": 842
}

// module.error
{
  "module_id": "osint.crtsh",
  "target": "example.com",
  "error": "upstream HTTP 503 after 2 retries",
  "recoverable": true
}
```

---

## 3. SQLite Schema Specification (`internal/store/migrations.go`)

### 3.1 Connection Pragmas
Applied on every DB open:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### 3.2 Relational & FTS5 DDL

```sql
-- 1. Append-only Event Log (Audit + Replay)
CREATE TABLE IF NOT EXISTS events (
    seq_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    id             TEXT NOT NULL UNIQUE,
    type           TEXT NOT NULL,
    source         TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    depth          INTEGER NOT NULL DEFAULT 0,
    dedupe_key     TEXT NOT NULL DEFAULT '',
    payload        TEXT NOT NULL,
    created_at     DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_type_created ON events(type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_corr ON events(correlation_id);

-- 2. OSINT Graph Nodes (Entities)
CREATE TABLE IF NOT EXISTS entities (
    id            TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    value         TEXT NOT NULL,
    in_scope      INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    first_seen    DATETIME NOT NULL,
    last_seen     DATETIME NOT NULL,
    UNIQUE(kind, value)
);
CREATE INDEX IF NOT EXISTS idx_entities_kind ON entities(kind);

-- 3. OSINT Graph Edges
CREATE TABLE IF NOT EXISTS edges (
    id             TEXT PRIMARY KEY,
    from_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    to_entity_id   TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation       TEXT NOT NULL,
    source_module  TEXT NOT NULL,
    created_at     DATETIME NOT NULL,
    UNIQUE(from_entity_id, to_entity_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_entity_id);
CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_entity_id);

-- 4. Detected Tech & Dependencies per Entity
CREATE TABLE IF NOT EXISTS entity_components (
    id          TEXT PRIMARY KEY,
    entity_id   TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL DEFAULT '',
    product     TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL,
    detected_at DATETIME NOT NULL,
    UNIQUE(entity_id, ecosystem, product, version)
);
CREATE INDEX IF NOT EXISTS idx_components_product ON entity_components(product);

-- 5. Threat Advisories (CVEs, KEVs, OSV)
CREATE TABLE IF NOT EXISTS advisories (
    id            TEXT PRIMARY KEY,
    cve_id        TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL,
    title         TEXT NOT NULL,
    summary       TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT 'UNKNOWN',
    cvss_score    REAL NOT NULL DEFAULT 0.0,
    is_kev        INTEGER NOT NULL DEFAULT 0,
    kev_due_date  TEXT NOT NULL DEFAULT '',
    affected_json TEXT NOT NULL DEFAULT '[]',
    published_at  DATETIME NOT NULL,
    updated_at    DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_advisories_kev_sev ON advisories(is_kev DESC, cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories(cve_id);

-- 6. FTS5 Virtual Table for Fast Advisory Search
CREATE VIRTUAL TABLE IF NOT EXISTS advisories_fts USING fts5(
    id UNINDEXED,
    cve_id,
    title,
    summary,
    affected_json,
    content='advisories',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS advisories_ai AFTER INSERT ON advisories BEGIN
    INSERT INTO advisories_fts(rowid, id, cve_id, title, summary, affected_json)
    VALUES (new.rowid, new.id, new.cve_id, new.title, new.summary, new.affected_json);
END;

CREATE TRIGGER IF NOT EXISTS advisories_au AFTER UPDATE ON advisories BEGIN
    INSERT INTO advisories_fts(advisories_fts, rowid, id, cve_id, title, summary, affected_json)
    VALUES ('delete', old.rowid, old.id, old.cve_id, old.title, old.summary, old.affected_json);
    INSERT INTO advisories_fts(rowid, id, cve_id, title, summary, affected_json)
    VALUES (new.rowid, new.id, new.cve_id, new.title, new.summary, new.affected_json);
END;

-- 7. Correlated Exposures (Entity <-> Advisory)
CREATE TABLE IF NOT EXISTS exposures (
    id                TEXT PRIMARY KEY,
    entity_id         TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    advisory_id       TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
    matched_component TEXT NOT NULL,
    matched_version   TEXT NOT NULL DEFAULT '',
    confidence        TEXT NOT NULL, -- "exact_version" | "product_hint"
    reason            TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'open', -- "open" | "acknowledged" | "mitigated" | "false_positive"
    detected_at       DATETIME NOT NULL,
    updated_at        DATETIME NOT NULL,
    UNIQUE(entity_id, advisory_id, matched_component)
);
CREATE INDEX IF NOT EXISTS idx_exposures_status ON exposures(status, detected_at DESC);

-- 8. Persisted Module Configs & Scope Rules
CREATE TABLE IF NOT EXISTS module_configs (
    module_id     TEXT PRIMARY KEY,
    enabled       INTEGER NOT NULL DEFAULT 1,
    settings_json TEXT NOT NULL DEFAULT '{}',
    last_run_at   DATETIME,
    last_status   TEXT NOT NULL DEFAULT 'idle'
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id         TEXT PRIMARY KEY,
    rule_type  TEXT NOT NULL, -- "domain" | "cidr"
    pattern    TEXT NOT NULL UNIQUE,
    created_at DATETIME NOT NULL
);
```

---

## 4. Event-to-Projection Mapping Rules

| Incoming Event | Storage Action (Single Atomic SQLite Transaction) |
| :--- | :--- |
| `entity.discovered` | Insert into `events`; upsert `entities` (merging `metadata_json`, updating `last_seen`); if `parent_value` is present, ensure parent exists and upsert `edges`. |
| `tech.fingerprinted` | Insert into `events`; ensure entity exists; upsert `entity_components`. |
| `dependency.discovered` | Insert into `events`; ensure `project` entity exists; upsert `entity_components` with `ecosystem`. |
| `advisory.ingested` | Insert into `events`; upsert `advisories` (automatically updates `advisories_fts` via triggers). |
| `exposure.detected` | Insert into `events`; insert into `exposures` **preserving user triage `status`** (`ON CONFLICT DO UPDATE SET matched_version=..., reason=..., updated_at=...` without overwriting `status`). |
| `module.status` / `module.error` | Insert into `events`; update `module_configs.last_run_at` and `last_status`. |
