package module

import "csn-vigil/internal/todo"

// ScopeGuard decides which targets collectors may touch. An empty guard allows
// everything, as FR-MOD-03 says. It is safe for concurrent use.
//
// TODO: add a sync.RWMutex, a set of domains, and a []netip.Prefix.
type ScopeGuard struct{}

// NewScopeGuard builds a guard from domains and CIDRs, as in --scope.
func NewScopeGuard(patterns ...string) (*ScopeGuard, error) {
	panic(todo.NotImplemented("module.NewScopeGuard"))
}

// Add allows a domain with all its subdomains, or a CIDR. Adding a pattern twice
// is not an error.
//
// TODO:
//   - Normalize domains: trim, lowercase, drop a trailing dot, drop "*.".
//   - Reject blanks, URLs, and anything that is neither a domain nor a CIDR. A
//     pattern that is silently ignored leaves the guard empty, which allows
//     everything.
//   - Accept a single IP as a /32 or /128.
func (g *ScopeGuard) Add(pattern string) error {
	panic(todo.NotImplemented("module.ScopeGuard.Add"))
}

// Remove drops a pattern. Unknown patterns are ignored.
func (g *ScopeGuard) Remove(pattern string) {
	panic(todo.NotImplemented("module.ScopeGuard.Remove"))
}

// Patterns returns the normalized patterns, sorted.
func (g *ScopeGuard) Patterns() []string {
	panic(todo.NotImplemented("module.ScopeGuard.Patterns"))
}

// Allows reports whether a domain or IP is in scope.
//
// Spec: FR-MOD-03, docs/architecture.md section 4.2.
//
// TODO:
//   - "example.com" allows "example.com" and "a.example.com", but not
//     "evil-example.com". Compare with "."+domain.
//   - Unmap IPv4-in-IPv6 addresses before the CIDR check.
func (g *ScopeGuard) Allows(target string) bool {
	panic(todo.NotImplemented("module.ScopeGuard.Allows"))
}
