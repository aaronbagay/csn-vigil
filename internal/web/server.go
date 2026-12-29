// Package web serves the embedded UI, its JSON API, and the live event stream.
package web

import (
	"context"
	"embed"
	"net/http"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/store"
	"csn-vigil/internal/todo"
)

// assets holds the UI, so that the binary needs no files next to it (OC-2).
//
//go:embed templates/*.html static
var assets embed.FS

// ContentSecurityPolicy is sent with every response. It forbids inline scripts
// and styles, so event handlers belong in static/app.js.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'"

// ManifestParser is correlator.ParseManifest. main passes it in, so that web does
// not import a module.
type ManifestParser func(filename, project string, data []byte) ([]bus.DependencyDiscovered, error)

// Config holds what the server needs. Every field is required.
type Config struct {
	Bus           *bus.Bus
	Store         *store.Store
	Registry      *module.Registry
	Scope         *module.ScopeGuard
	ParseManifest ManifestParser
}

// Server is the web UI.
//
// TODO: add the parsed templates and a mux.
type Server struct {
	cfg Config
}

// New parses the templates and sets up the routes.
//
// Spec: docs/api_and_ui_spec.md section 2.
//
// TODO:
//   - Use html/template, never text/template.
//   - Parse layout.html once per page together with that page. If all pages share
//     one set, their "content" blocks overwrite each other.
//   - Register patterns with a method, such as "GET /api/graph" and
//     "PATCH /api/exposures/{id}". "GET /{$}" matches only the root.
func New(cfg Config) (*Server, error) {
	panic(todo.NotImplemented("web.New"))
}

// Handler returns the routes wrapped in securityHeaders and originGuard.
func (s *Server) Handler() http.Handler {
	panic(todo.NotImplemented("web.Server.Handler"))
}

// ListenAndServe serves on addr until ctx ends, then shuts down gracefully. It
// logs a warning if addr is not loopback.
//
// Spec: NFR-SEC-01, NFR-REL-01.
//
// TODO:
//   - Set ReadHeaderTimeout. Do not set WriteTimeout, because it would cut the
//     event stream.
//   - Use ctx as BaseContext. Shutdown waits for open streams, so they must end
//     with ctx.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	panic(todo.NotImplemented("web.Server.ListenAndServe"))
}

// IsLoopback reports whether a listen address is reachable from this machine
// only. ":8443" and "0.0.0.0:8443" are not.
func IsLoopback(addr string) bool {
	panic(todo.NotImplemented("web.IsLoopback"))
}

// securityHeaders adds ContentSecurityPolicy, X-Content-Type-Options: nosniff, and
// X-Frame-Options: DENY.
//
// Spec: docs/api_and_ui_spec.md section 1.
func securityHeaders(next http.Handler) http.Handler {
	panic(todo.NotImplemented("web.securityHeaders"))
}

// originGuard answers 403 to a POST, PATCH, PUT, or DELETE whose Origin header is
// present and does not match Host.
//
// Spec: docs/api_and_ui_spec.md section 1.
//
// TODO:
//   - Compare the parsed host and port, not a prefix. "null" never matches.
//   - A page can point its own name at 127.0.0.1 (DNS rebinding), and then Origin
//     and Host agree. Consider refusing unknown Host values for reads as well.
func originGuard(next http.Handler) http.Handler {
	panic(todo.NotImplemented("web.originGuard"))
}
