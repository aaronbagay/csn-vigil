package osint

import (
	"context"
	"net/http"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/todo"
)

// CRTShURL is the public Certificate Transparency search.
const CRTShURL = "https://crt.sh/"

var _ module.Module = (*CRTSh)(nil)

// CRTSh is the osint.crtsh module.
type CRTSh struct {
	client  *http.Client
	baseURL string
	scope   *module.ScopeGuard

	// RetryDelay is the base wait before a retry. Tests make it tiny.
	RetryDelay time.Duration
}

// NewCRTSh returns the collector. scope sets in_scope on what it finds.
func NewCRTSh(client *http.Client, baseURL string, scope *module.ScopeGuard) *CRTSh {
	return &CRTSh{client: client, baseURL: baseURL, scope: scope, RetryDelay: 2 * time.Second}
}

// Manifest describes the module: ID "osint.crtsh", CategoryOSINT, never polled,
// RateInterval 2s.
func (c *CRTSh) Manifest() module.Manifest {
	panic(todo.NotImplemented("osint.CRTSh.Manifest"))
}

// Subscriptions returns entity.discovered.
func (c *CRTSh) Subscriptions() []bus.EventType {
	panic(todo.NotImplemented("osint.CRTSh.Subscriptions"))
}

// Configure accepts the module's settings.
func (c *CRTSh) Configure(s module.Settings) error {
	panic(todo.NotImplemented("osint.CRTSh.Configure"))
}

// RunPoll does nothing, because this module only reacts to events.
func (c *CRTSh) RunPoll(ctx context.Context, emit module.EmitFunc) error { return nil }

// Handle looks up a domain and emits its subdomains with HAS_SUBDOMAIN.
//
// Spec: FR-OSINT-02, docs/srs.md section 6.2.
//
// TODO:
//   - React to kind "domain" only.
//   - GET baseURL?q=%25.<domain>&output=json. Build it with url.Values.
//   - The body is a JSON array. Use "name_value", which holds several names
//     separated by newlines. Pass them to NormalizeNames.
//   - Retry twice on 429 and 5xx, after RetryDelay with jitter, and stop when ctx
//     ends. Then return an error.
//   - Read the body with a limit. Popular domains return many megabytes, so
//     MaxBodyBytes may cut the JSON. Decide on a larger limit for this source.
func (c *CRTSh) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	panic(todo.NotImplemented("osint.CRTSh.Handle"))
}

// NormalizeNames turns certificate names into a sorted list of unique subdomains
// of domain.
//
// TODO: split on newlines, trim, lowercase, and drop "*." and a trailing dot.
// Leave out domain itself, names that are not below it, and email addresses.
func NormalizeNames(domain string, names []string) []string {
	panic(todo.NotImplemented("osint.NormalizeNames"))
}
