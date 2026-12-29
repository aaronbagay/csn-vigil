package bus_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"csn-vigil/internal/bus"
)

func validTech() bus.TechFingerprinted {
	return bus.TechFingerprinted{EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", Product: "nginx", Version: "1.18.0"}
}

func validDependency() bus.DependencyDiscovered {
	return bus.DependencyDiscovered{Project: "billing-api (go.mod)", Ecosystem: bus.EcosystemGo, Package: "golang.org/x/net", Version: "0.17.0", Direct: true}
}

func validAdvisory() bus.AdvisoryIngested {
	return bus.AdvisoryIngested{
		AdvisoryID: "CVE-2021-23017", CVEID: "CVE-2021-23017", Source: "cisa_kev", Title: "Nginx off-by-one",
		Severity: bus.AdvisorySeverityHigh, IsKEV: true,
		Affected: []bus.AffectedTarget{{Vendor: "nginx", Product: "nginx", VersionRange: "< 1.20.1", Fixed: "1.20.1"}},
	}
}

func validExposure() bus.ExposureDetected {
	return bus.ExposureDetected{
		EntityKind: bus.KindSubdomain, EntityValue: "api.example.com", AdvisoryID: "CVE-2021-23017",
		MatchedComponent: "nginx", MatchedVersion: "1.18.0", Confidence: bus.ConfidenceExactVersion, Severity: "HIGH",
	}
}

// with returns a copy of v after edit has changed it.
func with[T any](v T, edit func(*T)) T {
	edit(&v)
	return v
}

func TestNewEventFillsEnvelope(t *testing.T) {
	payload := validTech()
	evt, err := bus.NewEvent("osint.http_probe", "corr", 3, payload)
	if err != nil {
		t.Fatalf("NewEvent: %v", err)
	}
	if evt.Type != bus.EvtTechFingerprinted || evt.Source != "osint.http_probe" || evt.CorrelationID != "corr" || evt.Depth != 3 {
		t.Errorf("envelope = %+v", evt)
	}
	if evt.DedupeKey != payload.DedupeKey() {
		t.Errorf("DedupeKey = %q, want %q", evt.DedupeKey, payload.DedupeKey())
	}
	if evt.Timestamp.IsZero() || evt.Timestamp.Location() != time.UTC {
		t.Errorf("Timestamp = %v, want the current time in UTC", evt.Timestamp)
	}
	var got bus.TechFingerprinted
	if err := json.Unmarshal(evt.Payload, &got); err != nil || got != payload {
		t.Errorf("payload = %+v (err %v), want %+v", got, err, payload)
	}
}

func TestNewEventIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		evt, err := bus.NewEvent("ui", "c", 0, domain("example.com"))
		if err != nil {
			t.Fatal(err)
		}
		if evt.ID == "" || seen[evt.ID] {
			t.Fatalf("empty or repeated ID %q", evt.ID)
		}
		seen[evt.ID] = true
	}
}

func TestNewEventErrors(t *testing.T) {
	if evt, err := bus.NewEvent("ui", "c", 0, domain("  ")); err == nil || evt.ID != "" {
		t.Errorf("invalid payload: got (%+v, %v), want a zero event and an error", evt, err)
	}
	bad := domain("example.com")
	bad.Metadata = map[string]any{"channel": make(chan int)}
	if _, err := bus.NewEvent("ui", "c", 0, bad); err == nil || !strings.Contains(err.Error(), "entity.discovered") {
		t.Errorf("payload that cannot be marshalled: err = %v, want one naming the event type", err)
	}
}

func TestEventTypesAndDedupeKeys(t *testing.T) {
	tests := []struct {
		payload bus.EventPayload
		typ     bus.EventType
		key     string
	}{
		{bus.EntityDiscovered{Kind: bus.KindSubdomain, Value: "  API.Example.com "}, "entity.discovered", "subdomain:api.example.com"},
		{with(validTech(), func(p *bus.TechFingerprinted) { p.Product = " NGINX " }), "tech.fingerprinted", "subdomain:api.example.com|nginx|1.18.0"},
		{validDependency(), "dependency.discovered", "billing-api (go.mod)|go|golang.org/x/net@0.17.0"},
		{validAdvisory(), "advisory.ingested", "cisa_kev:cve-2021-23017"},
		{validExposure(), "exposure.detected", "subdomain:api.example.com|cve-2021-23017|nginx"},
		// Status and error events repeat legitimately, so they have no key.
		{bus.ModuleStatus{ModuleID: "ti.osv", State: bus.ModuleStateIdle}, "module.status", ""},
		{bus.ModuleError{ModuleID: "ti.osv", Error: "x"}, "module.error", ""},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ), func(t *testing.T) {
			if got := tt.payload.EventType(); got != tt.typ {
				t.Errorf("EventType() = %q, want %q", got, tt.typ)
			}
			if got := tt.payload.DedupeKey(); got != tt.key {
				t.Errorf("DedupeKey() = %q, want %q", got, tt.key)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	type tech = bus.TechFingerprinted
	type dep = bus.DependencyDiscovered
	type adv = bus.AdvisoryIngested
	type exp = bus.ExposureDetected
	tests := []struct {
		name    string
		payload bus.EventPayload
		ok      bool
	}{
		{"entity: minimal", domain("example.com"), true},
		{"entity: with parent", bus.EntityDiscovered{Kind: bus.KindIP, Value: "198.51.100.7", ParentKind: bus.KindDomain, ParentValue: "example.com", Relation: bus.RelResolvesTo}, true},
		{"entity: no kind", bus.EntityDiscovered{Value: "example.com"}, false},
		{"entity: unknown kind", bus.EntityDiscovered{Kind: "planet", Value: "mars"}, false},
		{"entity: blank value", domain(" \t"), false},
		{"entity: unknown relation", bus.EntityDiscovered{Kind: bus.KindIP, Value: "x", Relation: "LIKES"}, false},
		{"entity: unknown parent kind", bus.EntityDiscovered{Kind: bus.KindIP, Value: "x", ParentKind: "planet"}, false},

		{"entity: parent value without kind", bus.EntityDiscovered{Kind: bus.KindIP, Value: "x", ParentValue: "example.com"}, false},
		{"entity: parent kind without value", bus.EntityDiscovered{Kind: bus.KindIP, Value: "x", ParentKind: bus.KindDomain, ParentValue: " "}, false},

		{"tech: valid", validTech(), true},
		{"tech: version is optional", with(validTech(), func(p *tech) { p.Version = "" }), true},
		{"tech: unknown entity kind", with(validTech(), func(p *tech) { p.EntityKind = "planet" }), false},
		{"tech: blank entity", with(validTech(), func(p *tech) { p.EntityValue = " " }), false},
		{"tech: blank product", with(validTech(), func(p *tech) { p.Product = " " }), false},

		{"dependency: valid", validDependency(), true},
		{"dependency: blank project", with(validDependency(), func(p *dep) { p.Project = " " }), false},
		{"dependency: blank ecosystem", with(validDependency(), func(p *dep) { p.Ecosystem = " " }), false},
		{"dependency: blank package", with(validDependency(), func(p *dep) { p.Package = " " }), false},
		{"dependency: blank version", with(validDependency(), func(p *dep) { p.Version = " " }), false},

		{"advisory: valid", validAdvisory(), true},
		{"advisory: severity is optional", with(validAdvisory(), func(p *adv) { p.Severity = "" }), true},
		{"advisory: nothing affected", with(validAdvisory(), func(p *adv) { p.Affected = nil }), true},
		{"advisory: blank id", with(validAdvisory(), func(p *adv) { p.AdvisoryID = " " }), false},
		{"advisory: blank source", with(validAdvisory(), func(p *adv) { p.Source = " " }), false},
		{"advisory: blank title", with(validAdvisory(), func(p *adv) { p.Title = " " }), false},
		{"advisory: unknown severity", with(validAdvisory(), func(p *adv) { p.Severity = "SPICY" }), false},
		{"advisory: affected without product", with(validAdvisory(), func(p *adv) { p.Affected = []bus.AffectedTarget{{Vendor: "nginx"}} }), false},

		{"exposure: valid", validExposure(), true},
		{"exposure: product hint", with(validExposure(), func(p *exp) { p.Confidence = bus.ConfidenceProductHint }), true},
		{"exposure: unknown entity kind", with(validExposure(), func(p *exp) { p.EntityKind = "planet" }), false},
		{"exposure: unknown confidence", with(validExposure(), func(p *exp) { p.Confidence = "maybe" }), false},
		{"exposure: blank entity", with(validExposure(), func(p *exp) { p.EntityValue = " " }), false},
		{"exposure: blank advisory", with(validExposure(), func(p *exp) { p.AdvisoryID = " " }), false},
		{"exposure: blank component", with(validExposure(), func(p *exp) { p.MatchedComponent = " " }), false},

		{"status: valid", bus.ModuleStatus{ModuleID: "ti.osv", State: bus.ModuleStateRunning}, true},
		{"status: blank module", bus.ModuleStatus{State: bus.ModuleStateRunning}, false},
		{"status: unknown state", bus.ModuleStatus{ModuleID: "ti.osv", State: "napping"}, false},

		{"error: valid", bus.ModuleError{ModuleID: "ti.osv", Error: "timeout"}, true},
		{"error: blank module", bus.ModuleError{Error: "timeout"}, false},
		{"error: blank error", bus.ModuleError{ModuleID: "ti.osv"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.payload.Validate(); (err == nil) != tt.ok {
				t.Errorf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestEnumValid(t *testing.T) {
	for _, k := range []bus.EntityKind{"domain", "subdomain", "ip", "cert", "project", "email"} {
		if !k.Valid() {
			t.Errorf("EntityKind %q: want valid", k)
		}
	}
	for _, r := range []bus.EntityRelation{"HAS_SUBDOMAIN", "RESOLVES_TO", "MX_FOR", "NS_FOR", "USES_CERT", "BELONGS_TO"} {
		if !r.Valid() {
			t.Errorf("EntityRelation %q: want valid", r)
		}
	}
	for _, s := range []bus.AdvisorySeverity{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
		if !s.Valid() {
			t.Errorf("AdvisorySeverity %q: want valid", s)
		}
	}
	for _, s := range []bus.ModuleStatusState{"completed", "error", "idle", "running"} {
		if !s.Valid() {
			t.Errorf("ModuleStatusState %q: want valid", s)
		}
	}
	if bus.EntityKind("Domain").Valid() || bus.EntityRelation("").Valid() ||
		bus.AdvisorySeverity("").Valid() || bus.ModuleStatusState("").Valid() {
		t.Error("an unknown value was reported as valid")
	}
}

func TestParseDateOnly(t *testing.T) {
	got, err := bus.ParseDateOnly("2022-05-03")
	if err != nil || !got.Equal(time.Date(2022, 5, 3, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("got (%v, %v)", got, err)
	}
	for _, blank := range []string{"", "  "} {
		if got, err := bus.ParseDateOnly(blank); err != nil || !got.IsZero() {
			t.Errorf("ParseDateOnly(%q) = (%v, %v), want zero and no error", blank, got, err)
		}
	}
	for _, bad := range []string{"05/03/2022", "2022-13-01", "2022-05-03T00:00:00Z"} {
		if _, err := bus.ParseDateOnly(bad); err == nil {
			t.Errorf("ParseDateOnly(%q): want an error", bad)
		}
	}
}

func TestDateOnlyJSON(t *testing.T) {
	for _, text := range []string{`"2022-05-03"`, `""`} {
		var d bus.DateOnly
		if err := json.Unmarshal([]byte(text), &d); err != nil {
			t.Fatalf("Unmarshal(%s): %v", text, err)
		}
		if out, err := json.Marshal(d); err != nil || string(out) != text {
			t.Errorf("round trip of %s = %s, %v", text, out, err)
		}
	}
	for _, bad := range []string{`"tomorrow"`, `20220503`} {
		var d bus.DateOnly
		if err := json.Unmarshal([]byte(bad), &d); err == nil {
			t.Errorf("Unmarshal(%s): want an error", bad)
		}
	}
}

func TestAdvisoryJSON(t *testing.T) {
	// The example from docs/event_and_schema_spec.md, section 2.4.
	const doc = `{
	  "advisory_id": "CVE-2021-23017", "cve_id": "CVE-2021-23017", "source": "cisa_kev",
	  "title": "Nginx Off-by-One Heap Write in DNS Resolver", "summary": "1-byte memory overwrite.",
	  "severity": "HIGH", "cvss_score": 7.7, "is_kev": true, "kev_due_date": "2022-05-03",
	  "published_at": "2021-06-01T00:00:00Z",
	  "affected": [{"ecosystem": "", "vendor": "nginx", "product": "nginx", "version_range": "< 1.20.1", "fixed": "1.20.1"}]
	}`
	var p bus.AdvisoryIngested
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(doc), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip changed the payload:\n got %v\nwant %v", got, want)
	}

	out, err = json.Marshal(bus.AdvisoryIngested{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"affected":[]`) {
		t.Errorf("nil Affected should be [], got %s", out)
	}
}

func TestAdvisorySeverityIsNormalized(t *testing.T) {
	for in, want := range map[bus.AdvisorySeverity]bus.AdvisorySeverity{
		" high ": bus.AdvisorySeverityHigh, "Critical": bus.AdvisorySeverityCritical, "LOW": bus.AdvisorySeverityLow, "": "",
	} {
		evt, err := bus.NewEvent("ti.osv", "c", 0, with(validAdvisory(), func(p *bus.AdvisoryIngested) { p.Severity = in }))
		if err != nil {
			t.Fatalf("severity %q: %v", in, err)
		}
		var got bus.AdvisoryIngested
		if err := json.Unmarshal(evt.Payload, &got); err != nil {
			t.Fatal(err)
		}
		if got.Severity != want {
			t.Errorf("severity %q was stored as %q, want %q", in, got.Severity, want)
		}
	}
}
