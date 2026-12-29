package intel

import (
	"context"
	"net/http"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/todo"
)

// OSVBaseURL is the public OSV.dev API.
const OSVBaseURL = "https://api.osv.dev"

var _ module.Module = (*OSV)(nil)

// OSV is the ti.osv module.
type OSV struct {
	client  *http.Client
	baseURL string
}

// NewOSV returns the lookup module.
func NewOSV(client *http.Client, baseURL string) *OSV {
	return &OSV{client: client, baseURL: baseURL}
}

// Manifest describes the module: ID "ti.osv", CategoryIntel, never polled.
func (o *OSV) Manifest() module.Manifest {
	panic(todo.NotImplemented("intel.OSV.Manifest"))
}

// Subscriptions returns dependency.discovered.
func (o *OSV) Subscriptions() []bus.EventType {
	panic(todo.NotImplemented("intel.OSV.Subscriptions"))
}

// Configure accepts the module's settings.
func (o *OSV) Configure(s module.Settings) error {
	panic(todo.NotImplemented("intel.OSV.Configure"))
}

// RunPoll does nothing, because this module only reacts to events.
func (o *OSV) RunPoll(ctx context.Context, emit module.EmitFunc) error { return nil }

// Handle looks up one dependency and emits an advisory.ingested per match.
//
// Spec: FR-INTEL-02, docs/srs.md section 6.2.
//
// TODO:
//   - POST /v1/querybatch with
//     {"queries":[{"version":"0.17.0","package":{"name":"...","ecosystem":"Go"}}]}
//   - The answer is {"results":[{"vulns":[{"id":"...","modified":"..."}]}]}. It
//     has IDs only, so GET /v1/vulns/{id} for each and pass it to ParseOSV.
//   - Follow "next_page_token" if a result has one.
//   - Later: collect dependencies for a moment and send up to 100 per request. A
//     cache of IDs also helps, because projects share vulnerabilities.
func (o *OSV) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	panic(todo.NotImplemented("intel.OSV.Handle"))
}

// ParseOSV converts one OSV record (https://ossf.github.io/osv-schema/).
//
// TODO:
//   - AdvisoryID is "id". CVEID is the first alias that starts with "CVE-".
//     Source is "osv". PublishedAt is "published".
//   - Title is "summary". Some records have none, so fall back to the ID, because
//     Validate needs a title. Summary is "details".
//   - Severity is database_specific.severity. GitHub writes MODERATE for MEDIUM.
//     Use UNKNOWN when it is missing or unfamiliar.
//   - One AffectedTarget per package: Product is package.name, and Ecosystem is
//     package.ecosystem.
//   - VersionRange comes from the SEMVER and ECOSYSTEM events. "introduced" 1.0.0
//     and "fixed" 1.2.3 become ">= 1.0.0, < 1.2.3". Leave out introduced "0".
//     Join several ranges with " || ". "last_affected" becomes "<=". Fixed is the
//     last fixed version.
func ParseOSV(data []byte) (bus.AdvisoryIngested, error) {
	panic(todo.NotImplemented("intel.ParseOSV"))
}
