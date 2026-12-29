package intel_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/modules/intel"
	"csn-vigil/tests/testutil"
)

var ctx = context.Background()

// Shortened from the live feed. The last entry has no ID and must be skipped.
const kevFeed = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.28", "count": 3,
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
     "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability", "dateAdded": "2021-12-10",
     "shortDescription": "JNDI features do not protect against attacker-controlled endpoints.", "dueDate": "2021-12-24"},
    {"cveID": "CVE-2023-4966", "vendorProject": "Citrix", "product": "NetScaler ADC",
     "vulnerabilityName": "Citrix Bleed", "dateAdded": "2023-10-18", "shortDescription": "Buffer overflow.", "dueDate": "2023-11-08"},
    {"cveID": "", "vendorProject": "Nobody", "product": "Nothing", "vulnerabilityName": "Broken", "dateAdded": "2023-10-18"}
  ]
}`

const osvRecord = `{
  "id": "GHSA-4374-p667-p6c8", "aliases": ["GO-2023-2102", "CVE-2023-39325"],
  "summary": "HTTP/2 rapid reset", "details": "A malicious client can cause excessive work.",
  "published": "2023-10-11T20:35:43Z", "modified": "2024-05-20T21:41:51Z",
  "database_specific": {"severity": "MODERATE"},
  "affected": [{
    "package": {"name": "golang.org/x/net", "ecosystem": "Go"},
    "ranges": [
      {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.17.0"}]},
      {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}
    ]
  }]
}`

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestManifests(t *testing.T) {
	t.Run("ti.cisa_kev", func(t *testing.T) {
		defer testutil.Pending(t)
		m := intel.NewCISAKEV(http.DefaultClient, intel.KEVFeedURL).Manifest()
		if m.ID != "ti.cisa_kev" || m.Category != module.CategoryIntel || m.PollInterval <= 0 {
			t.Errorf("Manifest() = %+v", m)
		}
	})
	t.Run("ti.osv", func(t *testing.T) {
		defer testutil.Pending(t)
		o := intel.NewOSV(http.DefaultClient, intel.OSVBaseURL)
		if m := o.Manifest(); m.ID != "ti.osv" || m.Category != module.CategoryIntel || m.PollInterval != 0 {
			t.Errorf("Manifest() = %+v", m)
		}
		if got := o.Subscriptions(); !reflect.DeepEqual(got, []bus.EventType{bus.EvtDependencyDiscovered}) {
			t.Errorf("Subscriptions() = %v", got)
		}
	})
}

func TestParseKEV(t *testing.T) {
	defer testutil.Pending(t)
	got, err := intel.ParseKEV(strings.NewReader(kevFeed))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d advisories, want 2 (the broken entry is skipped)", len(got))
	}
	a := got[0]
	if a.AdvisoryID != "CVE-2021-44228" || a.CVEID != "CVE-2021-44228" || a.Source != "cisa_kev" || !a.IsKEV ||
		a.Severity != bus.AdvisorySeverityUnknown || a.Title != "Apache Log4j2 Remote Code Execution Vulnerability" || a.Summary == "" {
		t.Errorf("advisory = %+v", a)
	}
	if a.KEVDueDate.Format("2006-01-02") != "2021-12-24" || a.PublishedAt.Format("2006-01-02") != "2021-12-10" {
		t.Errorf("due %v, published %v", a.KEVDueDate, a.PublishedAt)
	}
	if want := []bus.AffectedTarget{{Vendor: "Apache", Product: "Log4j2"}}; !reflect.DeepEqual(a.Affected, want) {
		t.Errorf("Affected = %+v, want %+v", a.Affected, want)
	}
	for _, bad := range []string{"", "<html>", `{"error": "maintenance"}`} {
		if _, err := intel.ParseKEV(strings.NewReader(bad)); err == nil {
			t.Errorf("ParseKEV(%q): want an error", bad)
		}
	}
}

func TestKEVRunPoll(t *testing.T) {
	defer testutil.Pending(t)
	status := http.StatusOK
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, kevFeed)
	})
	k := intel.NewCISAKEV(srv.Client(), srv.URL)
	var rec testutil.Recorder
	if err := k.RunPoll(ctx, rec.Emit); err != nil {
		t.Fatal(err)
	}
	events := rec.Events()
	if len(events) != 2 {
		t.Fatalf("emitted %d events, want 2", len(events))
	}
	for _, evt := range events {
		if evt.Type != bus.EvtAdvisoryIngested || evt.Source != "ti.cisa_kev" || evt.CorrelationID == "" || evt.CorrelationID != events[0].CorrelationID {
			t.Errorf("event = %+v", evt)
		}
	}
	status = http.StatusBadGateway
	if err := k.RunPoll(ctx, rec.Emit); err == nil {
		t.Error("HTTP 502: want an error")
	}
	if len(rec.Events()) != 2 {
		t.Error("a failed poll emitted events")
	}
}

func TestParseOSV(t *testing.T) {
	defer testutil.Pending(t)
	a, err := intel.ParseOSV([]byte(osvRecord))
	if err != nil {
		t.Fatal(err)
	}
	if a.AdvisoryID != "GHSA-4374-p667-p6c8" || a.CVEID != "CVE-2023-39325" || a.Source != "osv" || a.IsKEV ||
		a.Title != "HTTP/2 rapid reset" || a.Severity != bus.AdvisorySeverityMedium || a.PublishedAt.Year() != 2023 {
		t.Errorf("advisory = %+v", a)
	}
	want := []bus.AffectedTarget{{Ecosystem: "Go", Product: "golang.org/x/net", VersionRange: "< 0.17.0 || >= 1.0.0, < 1.2.3", Fixed: "1.2.3"}}
	if !reflect.DeepEqual(a.Affected, want) {
		t.Errorf("Affected = %+v, want %+v", a.Affected, want)
	}

	a, err = intel.ParseOSV([]byte(`{"id": "GO-2024-0001", "published": "2024-01-01T00:00:00Z",
	  "affected": [{"package": {"name": "x", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if a.Title != "GO-2024-0001" || a.Severity != bus.AdvisorySeverityUnknown || a.Affected[0].VersionRange != ">= 1.0.0, <= 1.4.0" {
		t.Errorf("sparse record = %+v", a)
	}
	for _, bad := range []string{"", "{}", "[]"} {
		if _, err := intel.ParseOSV([]byte(bad)); err == nil {
			t.Errorf("ParseOSV(%q): want an error", bad)
		}
	}
}

func dependency(t *testing.T) bus.Event {
	return testutil.MustEvent(t, "correlator.cve", bus.DependencyDiscovered{
		Project: "billing (go.mod)", Ecosystem: "Go", Package: "golang.org/x/net", Version: "0.16.0",
	})
}

func TestOSVHandle(t *testing.T) {
	defer testutil.Pending(t)
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/querybatch":
			var body struct {
				Queries []struct {
					Version string
					Package struct{ Name, Ecosystem string }
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Queries) != 1 ||
				body.Queries[0].Version != "0.16.0" || body.Queries[0].Package.Name != "golang.org/x/net" || body.Queries[0].Package.Ecosystem != "Go" {
				t.Errorf("query = %+v (err %v)", body, err)
			}
			io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-4374-p667-p6c8","modified":"2024-05-20T21:41:51Z"}]}]}`)
		case "GET /v1/vulns/GHSA-4374-p667-p6c8":
			io.WriteString(w, osvRecord)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	var rec testutil.Recorder
	if err := intel.NewOSV(srv.Client(), srv.URL).Handle(ctx, dependency(t), rec.Emit); err != nil {
		t.Fatal(err)
	}
	events := rec.Events()
	if len(events) != 1 {
		t.Fatalf("emitted %d events, want 1", len(events))
	}
	if e := events[0]; e.Type != bus.EvtAdvisoryIngested || e.Source != "ti.osv" || e.CorrelationID != "corr-1" || e.Depth != 1 {
		t.Errorf("event = %+v", e)
	}
}

func TestOSVHandleNothingFoundAndFailure(t *testing.T) {
	defer testutil.Pending(t)
	status, body := http.StatusOK, `{"results":[{}]}`
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	o := intel.NewOSV(srv.Client(), srv.URL)
	var rec testutil.Recorder
	if err := o.Handle(ctx, dependency(t), rec.Emit); err != nil {
		t.Errorf("no vulnerabilities: %v, want nil", err)
	}
	status, body = http.StatusInternalServerError, "oops"
	if err := o.Handle(ctx, dependency(t), rec.Emit); err == nil {
		t.Error("HTTP 500: want an error")
	}
	if n := len(rec.Events()); n != 0 {
		t.Errorf("emitted %d events, want 0", n)
	}
}
