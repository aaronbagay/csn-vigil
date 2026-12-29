package correlator_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/modules/correlator"
	"csn-vigil/internal/store"
	"csn-vigil/tests/testutil"
)

var ctx = context.Background()

// === Manifest parsers ===

const goMod = `module example.com/billing

go 1.24

require golang.org/x/net v0.17.0

require (
	github.com/google/uuid v1.6.0
	github.com/docker/docker v24.0.7+incompatible // indirect
)
`

func dep(ecosystem, name, version string, direct bool) bus.DependencyDiscovered {
	return bus.DependencyDiscovered{Project: "p", Ecosystem: ecosystem, Package: name, Version: version, Direct: direct}
}

func TestParsers(t *testing.T) {
	type parser = func(string, []byte) ([]bus.DependencyDiscovered, error)
	for name, tt := range map[string]struct {
		parse parser
		in    string
		want  []bus.DependencyDiscovered
	}{
		"go.mod": {correlator.ParseGoMod, goMod, []bus.DependencyDiscovered{
			dep("Go", "golang.org/x/net", "0.17.0", true),
			dep("Go", "github.com/google/uuid", "1.6.0", true),
			dep("Go", "github.com/docker/docker", "24.0.7+incompatible", false),
		}},
		"package.json": {correlator.ParsePackageJSON, `{
			"dependencies": {"lodash": "^4.17.20", "express": "4.18.2", "any": "*", "newest": "latest", "local": "file:../x", "fork": "git+https://example.com/x.git"},
			"devDependencies": {"jest": "~29.7.0", "@types/node": ">=20.1.0"}
		}`, []bus.DependencyDiscovered{
			dep("npm", "@types/node", "20.1.0", true),
			dep("npm", "express", "4.18.2", true),
			dep("npm", "jest", "29.7.0", true),
			dep("npm", "lodash", "4.17.20", true),
		}},
		"requirements.txt": {correlator.ParseRequirements, strings.Join([]string{
			"# comment", "", "Django==4.2.1  # inline", "requests[socks] == 2.31.0", "zope.interface==6.0 ; python_version >= '3.8'",
			"flask>=2.0", "numpy", "-r other.txt", "--index-url https://example.com",
		}, "\r\n"), []bus.DependencyDiscovered{
			dep("PyPI", "django", "4.2.1", true),
			dep("PyPI", "requests", "2.31.0", true),
			dep("PyPI", "zope-interface", "6.0", true),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			defer testutil.Pending(t)
			got, err := tt.parse("p", []byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got\n%+v\nwant\n%+v", got, tt.want)
			}
			for _, d := range got {
				if err := d.Validate(); err != nil {
					t.Errorf("%s: %v", d.Package, err)
				}
			}
		})
	}
}

func TestParsersRejectGarbage(t *testing.T) {
	t.Run("go.mod", func(t *testing.T) {
		defer testutil.Pending(t)
		if _, err := correlator.ParseGoMod("p", []byte("<html>")); err == nil {
			t.Error("want an error")
		}
	})
	t.Run("package.json", func(t *testing.T) {
		defer testutil.Pending(t)
		if _, err := correlator.ParsePackageJSON("p", []byte("{")); err == nil {
			t.Error("want an error")
		}
	})
}

func TestParseManifest(t *testing.T) {
	defer testutil.Pending(t)
	for _, filename := range []string{"go.mod", "../../etc/go.mod", `C:\work\go.mod`} {
		got, err := correlator.ParseManifest(filename, "billing", []byte(goMod))
		if err != nil || len(got) != 3 {
			t.Fatalf("%s: %d dependencies, err %v", filename, len(got), err)
		}
		if got[0].Project != "billing (go.mod)" {
			t.Errorf("%s: project = %q", filename, got[0].Project)
		}
	}
	if _, err := correlator.ParseManifest("Cargo.toml", "x", nil); !errors.Is(err, correlator.ErrUnsupportedManifest) {
		t.Errorf("Cargo.toml: %v, want ErrUnsupportedManifest", err)
	}
}

// === Versions ===

func TestCompareVersions(t *testing.T) {
	defer testutil.Pending(t)
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.18.0", "1.20.1", -1},
		{"1.10.0", "1.9.0", 1}, // numbers, not text
		{"1.2", "1.2.0", 0},
		{"v1.2.3", "1.2.3", 0},
		{"24.0.7+incompatible", "24.0.7", 0},
		{"1.0.0-rc1", "1.0.0", -1},
		{"2", "1.99.99", 1},
	} {
		if got, err := correlator.CompareVersions(tt.a, tt.b); err != nil || got != tt.want {
			t.Errorf("CompareVersions(%s, %s) = %d, %v, want %d", tt.a, tt.b, got, err, tt.want)
		}
		if got, err := correlator.CompareVersions(tt.b, tt.a); err != nil || got != -tt.want {
			t.Errorf("CompareVersions(%s, %s) = %d, %v, want %d", tt.b, tt.a, got, err, -tt.want)
		}
	}
	for _, bad := range []string{"", "unknown", "x.y.z"} {
		if _, err := correlator.CompareVersions(bad, "1.0.0"); err == nil {
			t.Errorf("CompareVersions(%q): want an error", bad)
		}
	}
}

func TestVersionInRange(t *testing.T) {
	defer testutil.Pending(t)
	const two = ">= 1.0.0, < 1.2.3 || >= 2.0.0, < 2.0.5"
	for _, tt := range []struct {
		version, rng string
		want         bool
	}{
		{"1.18.0", "< 1.20.1", true},
		{"1.20.1", "< 1.20.1", false},
		{"1.20.1", "<= 1.20.1", true},
		{"1.0.1", "> 1.0.1", false},
		{"1.0.1", "= 1.0.1", true},
		{"0.9.0", two, false},
		{"1.0.0", two, true},
		{"1.2.3", two, false},
		{"2.0.4", two, true},
		{"2.0.5", two, false},
	} {
		if got, err := correlator.VersionInRange(tt.version, tt.rng); err != nil || got != tt.want {
			t.Errorf("VersionInRange(%s, %q) = %v, %v, want %v", tt.version, tt.rng, got, err, tt.want)
		}
	}
	for _, bad := range [][2]string{{"1.0.0", ""}, {"1.0.0", "before 2"}, {"1.0.0", "< "}, {"unknown", "< 2.0.0"}} {
		if _, err := correlator.VersionInRange(bad[0], bad[1]); err == nil {
			t.Errorf("VersionInRange(%q, %q): want an error", bad[0], bad[1])
		}
	}
}

// === Matching ===

func nginx(version string) store.Component {
	return store.Component{EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", Product: "nginx", Version: version}
}

func advisory() bus.AdvisoryIngested {
	return bus.AdvisoryIngested{
		AdvisoryID: "CVE-2021-23017", CVEID: "CVE-2021-23017", Source: "cisa_kev", Title: "Resolver off-by-one",
		Severity: bus.AdvisorySeverityHigh, IsKEV: true,
		Affected: []bus.AffectedTarget{{Vendor: "f5", Product: "NGINX", VersionRange: "< 1.20.1", Fixed: "1.20.1"}},
	}
}

func TestMatch(t *testing.T) {
	noRange := advisory()
	noRange.Affected = []bus.AffectedTarget{{Product: "nginx"}} // like every KEV entry
	npm := advisory()
	npm.Affected[0].Ecosystem = "npm"
	twice := advisory()
	twice.Affected = append([]bus.AffectedTarget{{Product: "nginx"}}, twice.Affected...)
	pypi := nginx("1.18.0")
	pypi.Ecosystem = "PyPI"

	for name, tt := range map[string]struct {
		comp store.Component
		adv  bus.AdvisoryIngested
		want bus.ExposureConfidence // "" means no match
	}{
		"vulnerable version":                {nginx("1.18.0"), advisory(), bus.ConfidenceExactVersion},
		"fixed version":                     {nginx("1.20.1"), advisory(), ""},
		"unknown version":                   {nginx(""), advisory(), bus.ConfidenceProductHint},
		"unreadable version":                {nginx("stable"), advisory(), bus.ConfidenceProductHint},
		"advisory without range":            {nginx("1.18.0"), noRange, bus.ConfidenceProductHint},
		"ecosystem on one side":             {nginx("1.18.0"), npm, bus.ConfidenceExactVersion},
		"different ecosystems":              {pypi, npm, ""},
		"exact match wins over hint":        {nginx("1.18.0"), twice, bus.ConfidenceExactVersion},
		"other product with similar prefix": {store.Component{EntityKind: bus.KindDomain, EntityValue: "x", Product: "nginx-ui", Version: "1.0.0"}, advisory(), ""},
	} {
		t.Run(name, func(t *testing.T) {
			defer testutil.Pending(t)
			got, ok := correlator.Match(tt.comp, tt.adv)
			if ok != (tt.want != "") || got.Confidence != tt.want {
				t.Fatalf("Match = %+v, %v, want confidence %q", got, ok, tt.want)
			}
			if !ok {
				return
			}
			if err := got.Validate(); err != nil {
				t.Error(err)
			}
			if got.EntityValue != "api.example.com" || got.AdvisoryID != "CVE-2021-23017" || got.CVEID != "CVE-2021-23017" ||
				got.MatchedComponent != "nginx" || got.MatchedVersion != tt.comp.Version || got.Severity != "HIGH" || !got.IsKEV || got.Reason == "" {
				t.Errorf("exposure = %+v", got)
			}
		})
	}
}

// fakeLookup returns fixed rows and leaves the filtering to Match.
type fakeLookup struct {
	advisories []bus.AdvisoryIngested
	components []store.Component
}

func (f fakeLookup) AdvisoriesForProduct(context.Context, string, string) ([]bus.AdvisoryIngested, error) {
	return f.advisories, nil
}

func (f fakeLookup) Components(context.Context, store.ComponentFilter) ([]store.Component, error) {
	return f.components, nil
}

func TestCorrelatorManifest(t *testing.T) {
	defer testutil.Pending(t)
	c := correlator.New(fakeLookup{})
	if m := c.Manifest(); m.ID != "correlator.cve" || m.Category != module.CategoryCorrelator || m.PollInterval != 0 {
		t.Errorf("Manifest() = %+v", m)
	}
	want := map[bus.EventType]bool{bus.EvtTechFingerprinted: true, bus.EvtDependencyDiscovered: true, bus.EvtAdvisoryIngested: true}
	got := map[bus.EventType]bool{}
	for _, s := range c.Subscriptions() {
		got[s] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Subscriptions() = %v", got)
	}
}

func TestCorrelatorHandlesBothDirections(t *testing.T) {
	goAdvisory := bus.AdvisoryIngested{
		AdvisoryID: "GO-2024-2687", Source: "osv", Title: "Flood", Severity: bus.AdvisorySeverityHigh,
		Affected: []bus.AffectedTarget{{Ecosystem: "Go", Product: "golang.org/x/net", VersionRange: "< 0.23.0"}},
	}
	for name, tt := range map[string]struct {
		lookup fakeLookup
		event  bus.Event
		entity string // "" means nothing is emitted
	}{
		"advisory first, then technology": {
			fakeLookup{advisories: []bus.AdvisoryIngested{advisory()}},
			testutil.MustEvent(t, "osint.http_probe", bus.TechFingerprinted{EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", Product: "nginx", Version: "1.18.0"}),
			"subdomain:api.example.com",
		},
		"advisory first, then dependency": {
			fakeLookup{advisories: []bus.AdvisoryIngested{goAdvisory}},
			testutil.MustEvent(t, "ui", bus.DependencyDiscovered{Project: "billing (go.mod)", Ecosystem: "Go", Package: "golang.org/x/net", Version: "0.17.0"}),
			"project:billing (go.mod)",
		},
		"technology first, then advisory": {
			fakeLookup{components: []store.Component{nginx("1.18.0"), nginx("1.25.0")}},
			testutil.MustEvent(t, "ti.cisa_kev", advisory()),
			"subdomain:api.example.com",
		},
		"no match": {
			fakeLookup{components: []store.Component{nginx("1.25.0")}},
			testutil.MustEvent(t, "ti.cisa_kev", advisory()),
			"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer testutil.Pending(t)
			var rec testutil.Recorder
			if err := correlator.New(tt.lookup).Handle(ctx, tt.event, rec.Emit); err != nil {
				t.Fatal(err)
			}
			events := rec.Events()
			if tt.entity == "" {
				if len(events) != 0 {
					t.Errorf("emitted %+v, want nothing", events)
				}
				return
			}
			if len(events) != 1 {
				t.Fatalf("emitted %d events, want 1", len(events))
			}
			evt := events[0]
			if evt.Type != bus.EvtExposureDetected || evt.Source != "correlator.cve" || evt.CorrelationID != "corr-1" || evt.Depth != 1 {
				t.Errorf("event = %+v", evt)
			}
			var p bus.ExposureDetected
			if err := json.Unmarshal(evt.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if got := string(p.EntityKind) + ":" + p.EntityValue; got != tt.entity {
				t.Errorf("exposure is on %s, want %s", got, tt.entity)
			}
		})
	}
}
