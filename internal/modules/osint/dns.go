package osint

import (
	"context"
	"net"
	"net/netip"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/todo"
)

// Resolver is the part of net.Resolver that the DNS collector uses. Tests pass a
// fake one, so they need no network.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

var (
	_ Resolver      = (*net.Resolver)(nil)
	_ module.Module = (*DNS)(nil)
)

// DNS is the osint.dns module.
type DNS struct {
	resolver Resolver
	scope    *module.ScopeGuard
}

// NewDNS returns the collector. scope sets in_scope on what it finds.
func NewDNS(resolver Resolver, scope *module.ScopeGuard) *DNS {
	return &DNS{resolver: resolver, scope: scope}
}

// Manifest describes the module: ID "osint.dns", CategoryOSINT, never polled.
func (d *DNS) Manifest() module.Manifest {
	panic(todo.NotImplemented("osint.DNS.Manifest"))
}

// Subscriptions returns entity.discovered.
func (d *DNS) Subscriptions() []bus.EventType {
	panic(todo.NotImplemented("osint.DNS.Subscriptions"))
}

// Configure accepts the module's settings.
func (d *DNS) Configure(s module.Settings) error {
	panic(todo.NotImplemented("osint.DNS.Configure"))
}

// RunPoll does nothing, because this module only reacts to events.
func (d *DNS) RunPoll(ctx context.Context, emit module.EmitFunc) error { return nil }

// Handle resolves a domain or subdomain and emits what it finds.
//
// Spec: FR-OSINT-01.
//
// TODO:
//   - Ignore every other entity kind.
//   - A and AAAA: an "ip" entity with RESOLVES_TO. MX: MX_FOR. NS: NS_FOR. The
//     parent is always the name that was looked up.
//   - Drop the trailing dot from MX and NS names. Skip the null MX ".".
//   - Emit TXTHints as tech.fingerprinted.
//   - One failed lookup must not lose the others. A name with no such record
//     (net.DNSError.IsNotFound) is not a failure. Join real errors with
//     errors.Join and return them at the end.
func (d *DNS) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	panic(todo.NotImplemented("osint.DNS.Handle"))
}

// TXTHints finds SaaS products in TXT records, such as
// "google-site-verification=..." or "v=spf1 include:_spf.google.com".
//
// TODO: start with a small table of prefix or substring -> product and vendor.
// Put the record in Evidence and "txt" in Confidence. Return each product once.
func TXTHints(kind bus.EntityKind, value string, records []string) []bus.TechFingerprinted {
	panic(todo.NotImplemented("osint.TXTHints"))
}
