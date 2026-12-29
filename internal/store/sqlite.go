// Package store keeps a case in one SQLite file: an append-only event log and
// the tables built from it.
//
// Only Apply writes entities, edges, components, advisories, and exposures.
// Everything else in the program changes them by emitting bus events.
package store

import (
	"context"
	"database/sql"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// Store is an open case file. It is safe for concurrent use.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens the case file at path, creates it if needed, and migrates it.
//
// Spec: docs/event_and_schema_spec.md section 3, OC-3.
//
// TODO:
//   - go get modernc.org/sqlite, and import it here for its side effect. The
//     driver name is "sqlite".
//   - sql.DB is a pool, and pragmas belong to a connection. Put them in the DSN
//     (?_pragma=foreign_keys(1)&...) so that every connection gets them.
//   - Escape the path in the DSN. Windows paths and "?" both matter.
//   - Call migrate, and close the database if it fails.
func Open(ctx context.Context, path string) (*Store, error) {
	panic(todo.NotImplemented("store.Open"))
}

// Close checkpoints the WAL and closes the database, leaving a single file that
// can be copied.
//
// Spec: NFR-REL-01, docs/architecture.md section 6.
//
// TODO: run PRAGMA wal_checkpoint(TRUNCATE) first. Close even if that fails.
func (s *Store) Close() error {
	panic(todo.NotImplemented("store.Store.Close"))
}

// Apply appends evt to the event log and updates the tables for its type, all in
// one transaction. It has the signature of bus.PersistFunc.
//
// Spec: FR-STORE-01, FR-STORE-02, docs/event_and_schema_spec.md section 4.
//
// TODO:
//   - Insert into events. An ID that is already there is an error.
//   - Switch on evt.Type, decode the payload, and call one helper per type:
//     entity.discovered: upsert the entity (merge metadata, move last_seen).
//     If parent_value is set, upsert the parent and the edge parent -> entity.
//     tech.fingerprinted: ensure the entity exists, upsert its component.
//     dependency.discovered: ensure a "project" entity, upsert its component.
//     advisory.ingested: upsert the advisory. The triggers update the index.
//     exposure.detected: upsert the exposure and never overwrite status.
//     module.status, module.error: update last_run_at and last_status.
//   - Roll back everything on any error, including a payload that won't decode.
//   - Normalize entity values the way DedupeKey does (trim, lowercase), or
//     "API.example.com" becomes a second node.
//   - Store severity in upper case. AdvisorySeverity.Valid also accepts "high".
//   - The same CVE can come from KEV and from OSV. Decide how the two merge. A
//     later OSV record should not clear is_kev.
func (s *Store) Apply(ctx context.Context, evt bus.Event) error {
	panic(todo.NotImplemented("store.Store.Apply"))
}

// ExportSnapshot writes a clean copy of the case to destPath, which must not
// exist yet.
//
// secretKeys maps a module ID to the names of its secret settings. Those are
// removed from the copy, never from the open case. nil removes nothing.
//
// Spec: FR-STORE-04, docs/architecture.md section 5 (path traversal, secrets).
//
// TODO:
//   - VACUUM INTO ? takes the path as a bound parameter.
//   - Strip secrets in the copy, then VACUUM it, so that the old values do not
//     survive in free pages.
//   - Delete the copy if any step fails.
func (s *Store) ExportSnapshot(ctx context.Context, destPath string, secretKeys map[string][]string) error {
	panic(todo.NotImplemented("store.Store.ExportSnapshot"))
}
