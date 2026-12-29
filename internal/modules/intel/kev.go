// Package intel holds the threat intelligence feeds: CISA KEV and OSV.dev.
package intel

import (
	"context"
	"io"
	"net/http"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/todo"
)

// KEVFeedURL is CISA's catalog. The same file is at
// https://github.com/cisagov/kev-data.
const KEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

var _ module.Module = (*CISAKEV)(nil)

// CISAKEV is the ti.cisa_kev module.
type CISAKEV struct {
	client  *http.Client
	feedURL string
}

// NewCISAKEV returns the feed poller.
func NewCISAKEV(client *http.Client, feedURL string) *CISAKEV {
	return &CISAKEV{client: client, feedURL: feedURL}
}

// Manifest describes the module: ID "ti.cisa_kev", CategoryIntel, and a
// PollInterval of some hours (CISA updates on working days).
func (k *CISAKEV) Manifest() module.Manifest {
	panic(todo.NotImplemented("intel.CISAKEV.Manifest"))
}

// Subscriptions returns nothing, because this module only polls.
func (k *CISAKEV) Subscriptions() []bus.EventType { return nil }

// Configure accepts the module's settings.
func (k *CISAKEV) Configure(s module.Settings) error {
	panic(todo.NotImplemented("intel.CISAKEV.Configure"))
}

// Handle does nothing, because this module only polls.
func (k *CISAKEV) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error { return nil }

// RunPoll fetches the feed and emits one advisory.ingested per entry. All events
// of a run share a new CorrelationID.
//
// Spec: FR-INTEL-01.
//
// TODO:
//   - Any status except 200 is an error. Limit the body. The feed is over 1 MB,
//     so MaxBodyBytes from osint is too tight.
//   - The catalog has far more entries than the bus queue has places. Check that
//     emitting them all at once does what you expect.
func (k *CISAKEV) RunPoll(ctx context.Context, emit module.EmitFunc) error {
	panic(todo.NotImplemented("intel.CISAKEV.RunPoll"))
}

// ParseKEV converts the feed.
//
// Fields per entry: cveID, vendorProject, product, vulnerabilityName, dateAdded,
// shortDescription, dueDate (dates are YYYY-MM-DD).
//
// The feed has no version range, no severity, and no publication date. Leave
// VersionRange empty, use AdvisorySeverityUnknown, and put dateAdded in
// PublishedAt. This is why a KEV entry alone only supports a "product_hint".
//
// TODO:
//   - AdvisoryID and CVEID are both cveID. Source is "cisa_kev". IsKEV is true.
//   - Skip an entry that does not Validate, and keep the rest.
//   - Return an error if the document is not JSON, or has no "vulnerabilities".
func ParseKEV(r io.Reader) ([]bus.AdvisoryIngested, error) {
	panic(todo.NotImplemented("intel.ParseKEV"))
}
