package osint

import (
	"context"
	"net/http"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/todo"
)

var _ module.Module = (*HTTPProbe)(nil)

// HTTPProbe is the osint.http_probe module.
type HTTPProbe struct {
	client *http.Client
}

// NewHTTPProbe returns the collector. Outside of tests, client must come from
// NewSafeClient.
func NewHTTPProbe(client *http.Client) *HTTPProbe {
	return &HTTPProbe{client: client}
}

// Manifest describes the module: ID "osint.http_probe", CategoryOSINT, never
// polled.
func (p *HTTPProbe) Manifest() module.Manifest {
	panic(todo.NotImplemented("osint.HTTPProbe.Manifest"))
}

// Subscriptions returns entity.discovered.
func (p *HTTPProbe) Subscriptions() []bus.EventType {
	panic(todo.NotImplemented("osint.HTTPProbe.Subscriptions"))
}

// Configure accepts the module's settings.
func (p *HTTPProbe) Configure(s module.Settings) error {
	panic(todo.NotImplemented("osint.HTTPProbe.Configure"))
}

// RunPoll does nothing, because this module only reacts to events.
func (p *HTTPProbe) RunPoll(ctx context.Context, emit module.EmitFunc) error { return nil }

// Handle requests a domain or subdomain and emits the software it can identify.
//
// Spec: FR-OSINT-03.
//
// TODO:
//   - Ignore every other entity kind.
//   - GET https://<host>/, and fall back to http:// if that fails. Return an
//     error only if both fail.
//   - Read the body with ReadCapped, close it, and emit Fingerprint's results.
//   - Later: a "cert" entity (USES_CERT) from resp.TLS with issuer, SANs, and
//     expiry, and the missing security headers. No event type carries header
//     findings yet, so entity metadata is the likely place.
func (p *HTTPProbe) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	panic(todo.NotImplemented("osint.HTTPProbe.Handle"))
}

// Fingerprint reads software hints from a response. Confidence is "header" for
// Server and X-Powered-By, and "meta" for the generator tag.
//
// Everything here was written by the target. Copy it as plain text. The templates
// escape it.
func Fingerprint(kind bus.EntityKind, value string, header http.Header, body []byte) []bus.TechFingerprinted {
	panic(todo.NotImplemented("osint.Fingerprint"))
}

// ParseProduct splits a token such as "nginx/1.18.0 (Ubuntu)" into a lowercase
// product and a version. The version is empty when there is none.
func ParseProduct(token string) (product, version string) {
	panic(todo.NotImplemented("osint.ParseProduct"))
}

// MetaGenerator returns the content of <meta name="generator">, or "".
//
// TODO: attributes come in any order, case, and quote style. golang.org/x/net/html
// is the sturdy choice. A regular expression is enough to start.
func MetaGenerator(body []byte) string {
	panic(todo.NotImplemented("osint.MetaGenerator"))
}
