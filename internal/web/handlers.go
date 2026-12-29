package web

import (
	"net/http"

	"csn-vigil/internal/todo"
)

// Spec for this file: docs/api_and_ui_spec.md section 2.
//
// Shared rules:
//   - JSON errors look like {"error": "..."}. Do not send internal error text.
//   - Wrap request bodies in http.MaxBytesReader.
//   - A list with no rows is [], not null.
//   - Emit events with bus.Emit. Do not write to the graph tables.

// maxManifestBytes limits a manifest upload.
const maxManifestBytes = 5 << 20

// === Pages ===

// handleDashboard: GET /
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleDashboard"))
}

// handleRadar: GET /radar
func (s *Server) handleRadar(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleRadar"))
}

// handleEvents: GET /events
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleEvents"))
}

// handleModules: GET /modules
func (s *Server) handleModules(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleModules"))
}

// === Graph ===

// handleGraph: GET /api/graph?kind=&q=
//
// Returns {"nodes": [store.Entity], "edges": [store.Edge]}.
//
// TODO: after filtering nodes, drop edges that lost an end.
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleGraph"))
}

// handleSeed: POST /api/seeds {"kind", "value", "auto_scope"}
//
// Returns 202 and {"correlation_id": "..."}.
//
// TODO:
//   - Allow only the kinds domain, subdomain, and ip. Answer 400 to the rest.
//   - With auto_scope, add the rule to the guard and to the store before emitting,
//     so that the collectors already see it.
//   - Emit can return bus.ErrDuplicate for a seed that was entered twice. Decide
//     whether that is still a 202.
func (s *Server) handleSeed(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleSeed"))
}

// handlePivot: POST /api/entities/{id}/pivot
//
// Emits entity.discovered again with depth 0. Returns 202, or 404.
//
// TODO: the dedupe cache will drop this event. Clear its DedupeKey first.
func (s *Server) handlePivot(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handlePivot"))
}

// === Radar ===

// handleExposures: GET /api/exposures?status=&kev_only=1
//
// Returns [store.Exposure].
func (s *Server) handleExposures(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleExposures"))
}

// handleExposureStatus: PATCH /api/exposures/{id} {"status"}
//
// Returns 200, 400 for an unknown status, or 404.
func (s *Server) handleExposureStatus(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleExposureStatus"))
}

// handleManifestUpload: POST /api/manifests, multipart with "file" and
// "project_name"
//
// Emits the project as entity.discovered, then a dependency.discovered per
// package, all with one correlation ID. Returns 202 and {"correlation_id",
// "dependencies": <count>}, or 400 for a file it cannot parse.
//
// TODO: read the file in memory. Never use its name as a path.
func (s *Server) handleManifestUpload(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleManifestUpload"))
}

// handleAdvisories: GET /api/advisories?q=&kev=1&limit=50
//
// Returns [bus.AdvisoryIngested].
//
// TODO: default to 50, and set an upper limit.
func (s *Server) handleAdvisories(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleAdvisories"))
}

// === Modules and scope ===

// handleModuleList: GET /api/modules
//
// Returns [module.Info]. Registry.Modules has already masked the secrets.
func (s *Server) handleModuleList(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleModuleList"))
}

// handleModuleConfig: POST /api/modules/{id}/config {"enabled", "settings"}
//
// Returns 200, 400 for invalid settings, or 404.
func (s *Server) handleModuleConfig(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleModuleConfig"))
}

// handleModuleRun: POST /api/modules/{id}/run
//
// Starts Registry.TriggerPoll and returns 202 without waiting, or 404.
//
// TODO: do not pass r.Context(), which ends with this response.
func (s *Server) handleModuleRun(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleModuleRun"))
}

// handleScopeAdd: POST /api/scope {"rule_type", "pattern"}
//
// Returns 201 and the store.ScopeRule, or 400.
func (s *Server) handleScopeAdd(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleScopeAdd"))
}

// handleScopeDelete: DELETE /api/scope/{id}
//
// Returns 204, or 404.
//
// TODO: removing the last rule leaves an empty guard, which allows everything.
// Warn about that in the UI.
func (s *Server) handleScopeDelete(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleScopeDelete"))
}

// === Case file ===

// handleReplay: POST /api/case/replay {"types": [...]}
//
// Emits stored events again under a new correlation ID. Returns 202 and
// {"correlation_id", "replayed": <count>}.
//
// TODO: give each copy a new ID, because the log rejects one it has. Clear the
// DedupeKey, and set Depth to 0.
func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleReplay"))
}

// handleExport: GET /api/case/export?strip_secrets=1
//
// Streams csn-vigil-case-<timestamp>.db as an attachment.
//
// TODO: export into a new directory from os.MkdirTemp, and remove it afterwards.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleExport"))
}
