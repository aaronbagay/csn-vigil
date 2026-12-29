package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/store"
	"csn-vigil/tests/testutil"
)

var ctx = context.Background()

func open(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s := open(t, filepath.Join(t.TempDir(), "case.db"))
	t.Cleanup(func() {
		defer testutil.Pending(t)
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func apply[T bus.EventPayload](t *testing.T, s *store.Store, payload T) bus.Event {
	t.Helper()
	evt := testutil.MustEvent(t, "test", payload)
	if err := s.Apply(ctx, evt); err != nil {
		t.Fatalf("Apply(%s): %v", evt.Type, err)
	}
	return evt
}

// must unwraps a query result: must(s.Edges(ctx))(t).
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func subdomain() bus.EntityDiscovered {
	return bus.EntityDiscovered{
		Kind: bus.KindSubdomain, Value: "api.example.com", InScope: true,
		ParentKind: bus.KindDomain, ParentValue: "example.com", Relation: bus.RelHasSubdomain,
	}
}

func nginxAdvisory() bus.AdvisoryIngested {
	return bus.AdvisoryIngested{
		AdvisoryID: "CVE-2021-23017", CVEID: "CVE-2021-23017", Source: "cisa_kev",
		Title: "Resolver off-by-one", Summary: "Memory overwrite.", Severity: bus.AdvisorySeverityHigh, CVSSScore: 7.7, IsKEV: true,
		Affected: []bus.AffectedTarget{{Vendor: "f5", Product: "nginx", VersionRange: "< 1.20.1", Fixed: "1.20.1"}},
	}
}

func goAdvisory() bus.AdvisoryIngested {
	return bus.AdvisoryIngested{
		AdvisoryID: "GO-2024-2687", CVEID: "CVE-2023-45288", Source: "osv",
		Title: "HTTP/2 CONTINUATION flood", Severity: bus.AdvisorySeverityCritical, CVSSScore: 9.9,
		Affected: []bus.AffectedTarget{{Ecosystem: bus.EcosystemGo, Product: "golang.org/x/net", VersionRange: "< 0.23.0", Fixed: "0.23.0"}},
	}
}

func exposure(advisoryID, component string) bus.ExposureDetected {
	return bus.ExposureDetected{
		EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", AdvisoryID: advisoryID,
		MatchedComponent: component, MatchedVersion: "1.18.0", Confidence: bus.ConfidenceExactVersion, Severity: "HIGH", Reason: "first",
	}
}

func TestReopenKeepsTheLogInOrder(t *testing.T) {
	defer testutil.Pending(t)
	path := filepath.Join(t.TempDir(), "case.db")
	s := open(t, path)
	first := apply(t, s, subdomain())
	second := apply(t, s, bus.ModuleStatus{ModuleID: "osint.dns", State: bus.ModuleStateIdle})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path + "-wal"); err == nil && info.Size() > 0 {
		t.Errorf("Close left %d bytes in the WAL, so the .db file alone is not complete", info.Size())
	}

	s = open(t, path) // runs the migrations again
	defer s.Close()
	events := must(s.Events(ctx, store.EventFilter{}))(t)
	if len(events) != 2 || events[0].ID != first.ID || events[1].ID != second.ID || events[0].SeqID >= events[1].SeqID {
		t.Fatalf("events after reopening = %+v", events)
	}
	got := events[0]
	if got.Type != first.Type || got.Source != "test" || got.CorrelationID != "corr-1" || got.DedupeKey != first.DedupeKey ||
		!got.Timestamp.Equal(first.Timestamp) || string(got.Payload) != string(first.Payload) {
		t.Errorf("stored event differs:\n got %+v\nwant %+v", got, first)
	}
	if seq := must(s.EventSeq(ctx, second.ID))(t); seq != events[1].SeqID {
		t.Errorf("EventSeq = %d, want %d", seq, events[1].SeqID)
	}
	if _, err := s.EventSeq(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("EventSeq of an unknown ID: %v, want ErrNotFound", err)
	}
}

func TestEventFilter(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	apply(t, s, subdomain())
	apply(t, s, bus.ModuleStatus{ModuleID: "a", State: bus.ModuleStateIdle})
	last := apply(t, s, bus.ModuleError{ModuleID: "a", Error: "x"})
	seq := must(s.EventSeq(ctx, last.ID))(t)

	for name, tt := range map[string]struct {
		filter store.EventFilter
		want   int
	}{
		"two types":           {store.EventFilter{Types: []bus.EventType{bus.EvtModuleStatus, bus.EvtModuleError}}, 2},
		"source":              {store.EventFilter{Source: "test"}, 3},
		"other source":        {store.EventFilter{Source: "nobody"}, 0},
		"correlation":         {store.EventFilter{CorrelationID: "corr-1"}, 3},
		"after a sequence ID": {store.EventFilter{AfterSeqID: seq - 1}, 1},
		"limit":               {store.EventFilter{Limit: 2}, 2},
	} {
		if got := must(s.Events(ctx, tt.filter))(t); len(got) != tt.want {
			t.Errorf("%s: got %d events, want %d", name, len(got), tt.want)
		}
	}
}

func TestEntityUpsertAndEdge(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	p := subdomain()
	p.Metadata = map[string]any{"discovered_via": "crt.sh"}
	first := apply(t, s, p)

	p.Value = "API.example.com"
	p.Metadata = map[string]any{"wildcard": false}
	again := testutil.MustEvent(t, "test", p)
	again.Timestamp = first.Timestamp.Add(3600e9)
	if err := s.Apply(ctx, again); err != nil {
		t.Fatal(err)
	}

	subs := must(s.Entities(ctx, store.EntityFilter{Kind: bus.KindSubdomain}))(t)
	if len(subs) != 1 {
		t.Fatalf("got %d subdomains, want 1: %+v", len(subs), subs)
	}
	node := subs[0]
	if node.Value != "api.example.com" || !node.InScope {
		t.Errorf("node = %+v", node)
	}
	if !node.LastSeen.Equal(again.Timestamp) || !node.FirstSeen.Equal(first.Timestamp) {
		t.Errorf("first/last seen = %v / %v, want %v / %v", node.FirstSeen, node.LastSeen, first.Timestamp, again.Timestamp)
	}
	if node.Metadata["discovered_via"] != "crt.sh" || node.Metadata["wildcard"] != false {
		t.Errorf("metadata was not merged: %v", node.Metadata)
	}

	parents := must(s.Entities(ctx, store.EntityFilter{Kind: bus.KindDomain}))(t)
	edges := must(s.Edges(ctx))(t)
	if len(parents) != 1 || len(edges) != 1 {
		t.Fatalf("got %d parents and %d edges, want 1 and 1", len(parents), len(edges))
	}
	if e := edges[0]; e.FromEntityID != parents[0].ID || e.ToEntityID != node.ID || e.Relation != bus.RelHasSubdomain || e.SourceModule != "test" {
		t.Errorf("edge = %+v", e)
	}

	if got := must(s.Entity(ctx, node.ID))(t); got.Value != node.Value {
		t.Errorf("Entity by ID = %+v", got)
	}
	if _, err := s.Entity(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown entity: %v, want ErrNotFound", err)
	}
	if got := must(s.Entities(ctx, store.EntityFilter{Query: "api"}))(t); len(got) != 1 {
		t.Errorf("query api: got %d entities, want 1", len(got))
	}
	if got := must(s.Entities(ctx, store.EntityFilter{Query: "%"}))(t); len(got) != 0 {
		t.Errorf("%% was treated as a wildcard: got %d entities", len(got))
	}
}

func TestComponents(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	for range 2 {
		apply(t, s, bus.TechFingerprinted{EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", Product: "nginx", Version: "1.18.0", Evidence: "Server"})
	}
	apply(t, s, bus.DependencyDiscovered{Project: "billing (go.mod)", Ecosystem: "Go", Package: "golang.org/x/net", Version: "0.17.0"})

	tech := must(s.Components(ctx, store.ComponentFilter{Product: "NGINX"}))(t)
	if len(tech) != 1 {
		t.Fatalf("got %d nginx components, want 1", len(tech))
	}
	if c := tech[0]; c.EntityKind != bus.KindSubdomain || c.EntityValue != "api.example.com" || c.Version != "1.18.0" || c.Evidence != "Server" {
		t.Errorf("component = %+v", c)
	}
	deps := must(s.Components(ctx, store.ComponentFilter{Ecosystem: "Go"}))(t)
	if len(deps) != 1 || deps[0].EntityKind != bus.KindProject || deps[0].Product != "golang.org/x/net" || deps[0].Version != "0.17.0" {
		t.Errorf("dependencies = %+v", deps)
	}
}

func TestApplyIsAtomic(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	// The advisory does not exist, so the foreign key fails after the log insert.
	bad := testutil.MustEvent(t, "test", exposure("CVE-0000-0000", "nginx"))
	if err := s.Apply(ctx, bad); err == nil {
		t.Error("exposure for an unknown advisory: want an error")
	}
	broken := testutil.MustEvent(t, "test", subdomain())
	broken.Payload = json.RawMessage(`{"kind": 7}`)
	if err := s.Apply(ctx, broken); err == nil {
		t.Error("payload that does not decode: want an error")
	}
	if events := must(s.Events(ctx, store.EventFilter{}))(t); len(events) != 0 {
		t.Errorf("failed events stayed in the log: %+v", events)
	}
	if entities := must(s.Entities(ctx, store.EntityFilter{}))(t); len(entities) != 0 {
		t.Errorf("failed events left entities: %+v", entities)
	}
}

func TestSearchAdvisories(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	apply(t, s, goAdvisory())
	apply(t, s, nginxAdvisory())

	for query, want := range map[string]string{
		"nginx":          "CVE-2021-23017", // only in the affected products
		"CVE-2021-23017": "CVE-2021-23017", // "-" is an FTS5 operator
		"overwrite":      "CVE-2021-23017",
		"continuation":   "GO-2024-2687",
	} {
		got := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{Query: query}))(t)
		if len(got) != 1 || got[0].AdvisoryID != want {
			t.Errorf("search %q = %+v, want only %s", query, got, want)
		}
	}
	for _, hostile := range []string{`"`, `nginx" OR "x`, `NEAR(`, `*`, `'; DROP TABLE advisories; --`} {
		if _, err := s.SearchAdvisories(ctx, store.AdvisoryFilter{Query: hostile}); err != nil {
			t.Errorf("search %q: %v, want no error", hostile, err)
		}
	}

	all := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{}))(t)
	if len(all) != 2 || !all[0].IsKEV {
		t.Errorf("empty query = %+v, want both with the KEV entry first", all)
	}
	if got := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{KEVOnly: true}))(t); len(got) != 1 || !got[0].IsKEV {
		t.Errorf("KEV only = %+v", got)
	}
	if got := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{Limit: 1}))(t); len(got) != 1 {
		t.Errorf("limit 1 returned %d", len(got))
	}

	// An update must also replace the search index.
	updated := nginxAdvisory()
	updated.Summary = "Rewritten."
	apply(t, s, updated)
	if got := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{Query: "overwrite"}))(t); len(got) != 0 {
		t.Errorf("old text still matches: %+v", got)
	}
	if got := must(s.SearchAdvisories(ctx, store.AdvisoryFilter{Query: "rewritten"}))(t); len(got) != 1 {
		t.Errorf("new text gives %d matches, want 1", len(got))
	}
}

func TestAdvisoriesForProduct(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	apply(t, s, goAdvisory())
	apply(t, s, nginxAdvisory())
	for _, tt := range []struct {
		ecosystem, product string
		want               int
	}{
		{"", "NGINX", 1},
		{"Go", "golang.org/x/net", 1},
		{"", "golang.org/x/net", 1},
		{"npm", "golang.org/x/net", 0},
		{"", "ngin", 0}, // whole names only
	} {
		got := must(s.AdvisoriesForProduct(ctx, tt.ecosystem, tt.product))(t)
		if len(got) != tt.want {
			t.Errorf("AdvisoriesForProduct(%q, %q): got %d, want %d", tt.ecosystem, tt.product, len(got), tt.want)
		}
		if tt.want == 1 && len(got) == 1 && len(got[0].Affected) != 1 {
			t.Errorf("Affected was not restored: %+v", got[0])
		}
	}
}

func TestExposureTriage(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	apply(t, s, subdomain())
	apply(t, s, goAdvisory())
	apply(t, s, nginxAdvisory())
	apply(t, s, exposure("GO-2024-2687", "golang.org/x/net"))
	apply(t, s, exposure("CVE-2021-23017", "nginx"))

	list := must(s.Exposures(ctx, store.ExposureFilter{}))(t)
	if len(list) != 2 {
		t.Fatalf("got %d exposures, want 2", len(list))
	}
	kev := list[0]
	if !kev.IsKEV || kev.CVEID != "CVE-2021-23017" || kev.EntityValue != "api.example.com" || kev.Severity != "HIGH" || kev.CVSSScore != 7.7 {
		t.Errorf("first exposure = %+v, want the KEV one although its CVSS score is lower", kev)
	}
	if kev.Status != store.StatusOpen {
		t.Errorf("new exposure has status %q, want open", kev.Status)
	}

	if err := s.SetExposureStatus(ctx, kev.ID, store.StatusMitigated); err != nil {
		t.Fatal(err)
	}
	again := exposure("CVE-2021-23017", "nginx")
	again.Reason = "second"
	apply(t, s, again)
	mitigated := must(s.Exposures(ctx, store.ExposureFilter{Status: store.StatusMitigated}))(t)
	if len(mitigated) != 1 || mitigated[0].Reason != "second" {
		t.Errorf("detecting it again must update the reason and keep the user's status, got %+v", mitigated)
	}
	if got := must(s.Exposures(ctx, store.ExposureFilter{KEVOnly: true}))(t); len(got) != 1 {
		t.Errorf("KEV only: got %d, want 1", len(got))
	}

	if err := s.SetExposureStatus(ctx, kev.ID, "ignored"); err == nil {
		t.Error("unknown status: want an error")
	}
	if err := s.SetExposureStatus(ctx, "missing", store.StatusOpen); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown exposure: %v, want ErrNotFound", err)
	}
}

func TestExposureStatusValid(t *testing.T) {
	defer testutil.Pending(t)
	for _, s := range []store.ExposureStatus{"open", "acknowledged", "mitigated", "false_positive"} {
		if !s.Valid() {
			t.Errorf("%q: want valid", s)
		}
	}
	for _, s := range []store.ExposureStatus{"", "Open", "closed"} {
		if s.Valid() {
			t.Errorf("%q: want invalid", s)
		}
	}
}

func TestModuleConfigAndStatus(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	if _, err := s.ModuleConfig(ctx, "ti.osv"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("never saved: %v, want ErrNotFound", err)
	}
	if err := s.SaveModuleConfig(ctx, store.ModuleConfig{ModuleID: "ti.osv", Settings: json.RawMessage(`{"batch":10}`)}); err != nil {
		t.Fatal(err)
	}
	status := apply(t, s, bus.ModuleStatus{ModuleID: "ti.osv", State: bus.ModuleStateCompleted})
	got := must(s.ModuleConfig(ctx, "ti.osv"))(t)
	if got.Enabled || string(got.Settings) != `{"batch":10}` {
		t.Errorf("a status event changed the settings: %+v", got)
	}
	if got.LastStatus != "completed" || !got.LastRunAt.Equal(status.Timestamp) {
		t.Errorf("last run = %q at %v, want completed at %v", got.LastStatus, got.LastRunAt, status.Timestamp)
	}
	if err := s.SaveModuleConfig(ctx, store.ModuleConfig{ModuleID: "ti.osv", Enabled: true, Settings: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if got := must(s.ModuleConfig(ctx, "ti.osv"))(t); !got.Enabled || got.LastStatus != "completed" {
		t.Errorf("saving again = %+v, want enabled with the last status kept", got)
	}
}

func TestScopeRules(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	rule := must(s.AddScopeRule(ctx, "domain", "example.com"))(t)
	if same := must(s.AddScopeRule(ctx, "domain", "example.com"))(t); same.ID != rule.ID {
		t.Errorf("adding a pattern twice made two rules: %+v and %+v", rule, same)
	}
	if rules := must(s.ScopeRules(ctx))(t); len(rules) != 1 || rules[0] != rule {
		t.Errorf("rules = %+v", rules)
	}
	if err := s.DeleteScopeRule(ctx, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteScopeRule(ctx, rule.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleting twice: %v, want ErrNotFound", err)
	}
}

func TestExportSnapshot(t *testing.T) {
	defer testutil.Pending(t)
	s := newStore(t)
	apply(t, s, nginxAdvisory())
	const secret = "s3cr3t-api-key-value"
	settings := json.RawMessage(`{"api_key":"` + secret + `","batch":10}`)
	if err := s.SaveModuleConfig(ctx, store.ModuleConfig{ModuleID: "ti.osv", Enabled: true, Settings: settings}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "it's a copy.db")
	if err := s.ExportSnapshot(ctx, dest, map[string][]string{"ti.osv": {"api_key"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Error("the secret is still somewhere in the exported file")
	}

	snapshot := open(t, dest)
	defer snapshot.Close()
	if got := must(snapshot.SearchAdvisories(ctx, store.AdvisoryFilter{Query: "nginx"}))(t); len(got) != 1 {
		t.Errorf("search in the copy found %d advisories, want 1", len(got))
	}
	if cfg := must(snapshot.ModuleConfig(ctx, "ti.osv"))(t); !strings.Contains(string(cfg.Settings), "batch") {
		t.Errorf("other settings were lost: %s", cfg.Settings)
	}
	if cfg := must(s.ModuleConfig(ctx, "ti.osv"))(t); !strings.Contains(string(cfg.Settings), secret) {
		t.Error("exporting removed the secret from the open case")
	}
	if err := s.ExportSnapshot(ctx, dest, nil); err == nil {
		t.Error("exporting over an existing file: want an error")
	}
}
