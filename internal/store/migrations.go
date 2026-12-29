package store

import (
	"context"
	"database/sql"

	"csn-vigil/internal/todo"
)

// migrate creates or updates the schema. Running it again changes nothing.
//
// Spec: docs/event_and_schema_spec.md section 3.2 has the full DDL: events,
// entities, edges, entity_components, advisories, advisories_fts with its
// triggers, exposures, module_configs, scope_rules.
//
// TODO:
//   - Keep the DDL in a schema.sql next to this file and load it with
//     //go:embed, or in a constant here.
//   - Run it in one transaction.
//   - Record the version in PRAGMA user_version, so that later migrations know
//     where to start. Refuse a file with a newer version than this binary knows.
func migrate(ctx context.Context, db *sql.DB) error {
	panic(todo.NotImplemented("store.migrate"))
}
