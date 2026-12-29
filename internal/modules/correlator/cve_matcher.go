package correlator

import (
	"context"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/store"
	"csn-vigil/internal/todo"
)

// Lookup is the read-only part of store.Store that the correlator needs. Modules
// never write to the store. They emit events instead.
type Lookup interface {
	AdvisoriesForProduct(ctx context.Context, ecosystem, product string) ([]bus.AdvisoryIngested, error)
	Components(ctx context.Context, f store.ComponentFilter) ([]store.Component, error)
}

var (
	_ Lookup        = (*store.Store)(nil)
	_ module.Module = (*Correlator)(nil)
)

// Correlator is the correlator.cve module.
type Correlator struct {
	lookup Lookup
}

// New returns the module.
func New(lookup Lookup) *Correlator { return &Correlator{lookup: lookup} }

// Manifest describes the module: ID "correlator.cve", CategoryCorrelator, never
// polled.
func (c *Correlator) Manifest() module.Manifest {
	panic(todo.NotImplemented("correlator.Correlator.Manifest"))
}

// Subscriptions returns tech.fingerprinted, dependency.discovered, and
// advisory.ingested.
func (c *Correlator) Subscriptions() []bus.EventType {
	panic(todo.NotImplemented("correlator.Correlator.Subscriptions"))
}

// Configure accepts the module's settings.
func (c *Correlator) Configure(s module.Settings) error {
	panic(todo.NotImplemented("correlator.Correlator.Configure"))
}

// RunPoll does nothing, because this module only reacts to events.
func (c *Correlator) RunPoll(ctx context.Context, emit module.EmitFunc) error { return nil }

// Handle matches in both directions, so the order of arrival does not matter.
//
// Spec: FR-INTEL-04.
//
// TODO:
//   - tech.fingerprinted and dependency.discovered: build a store.Component from
//     the payload and Match it with each of AdvisoriesForProduct. The entity of a
//     dependency has kind "project".
//   - advisory.ingested: for each Affected target, Match the advisory with each
//     of Components.
//   - Emit every match as a child of evt.
func (c *Correlator) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	panic(todo.NotImplemented("correlator.Correlator.Handle"))
}

// Match compares one component with one advisory. ok is false when the advisory
// does not affect it.
//
// Rules:
//   - Product must be equal, ignoring case. Ecosystem must be equal unless one
//     side is empty.
//   - If the version is in range, Confidence is "exact_version".
//   - If the version or the range is missing or cannot be read, Confidence is
//     "product_hint". That covers all KEV entries.
//   - If the version is known and outside the range, there is no match.
//   - Reason explains the match, such as "Detected nginx 1.18.0 < fixed 1.20.1".
//
// TODO: an advisory can list the same product more than once. Prefer an exact
// match over a hint.
func Match(comp store.Component, adv bus.AdvisoryIngested) (exp bus.ExposureDetected, ok bool) {
	panic(todo.NotImplemented("correlator.Match"))
}

// VersionInRange reports whether version is inside rng. A range is a list of
// comparisons that must all hold, separated by commas. " || " separates
// alternatives: ">= 1.0.0, < 1.2.3 || >= 2.0.0, < 2.0.5". The operators are <,
// <=, >, >=, and =.
//
// It returns an error for an empty range and for anything it cannot read.
func VersionInRange(version, rng string) (bool, error) {
	panic(todo.NotImplemented("correlator.VersionInRange"))
}

// CompareVersions returns -1, 0, or 1, or an error if a version cannot be read.
//
// TODO:
//   - Compare numbers as numbers: 1.10.0 is newer than 1.9.0.
//   - Ignore a leading "v" and build metadata ("+incompatible"). Treat missing
//     parts as 0, so 1.2 equals 1.2.0.
//   - A pre-release is older than its release: 1.0.0-rc1 < 1.0.0.
//   - PyPI writes "1.0rc1" (PEP 440). Handle it or return an error, but do not
//     guess.
func CompareVersions(a, b string) (int, error) {
	panic(todo.NotImplemented("correlator.CompareVersions"))
}
