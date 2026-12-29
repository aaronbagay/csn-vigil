package osint_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/modules/osint"
	"csn-vigil/tests/testutil"
)

var ctx = context.Background()

func seed(t *testing.T, kind bus.EntityKind, value string) bus.Event {
	t.Helper()
	return testutil.MustEvent(t, "ui", bus.EntityDiscovered{Kind: kind, Value: value, InScope: true})
}

func scope(t *testing.T, patterns ...string) *module.ScopeGuard {
	t.Helper()
	g, err := module.NewScopeGuard(patterns...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// payloads decodes the recorded events of one type.
func payloads[T bus.EventPayload](t *testing.T, r *testutil.Recorder) []T {
	t.Helper()
	var out []T
	for _, evt := range r.Events() {
		var p T
		if evt.Type != p.EventType() {
			continue
		}
		if err := json.Unmarshal(evt.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if evt.CorrelationID != "corr-1" || evt.Depth != 1 {
			t.Errorf("%s is not a child of the seed: correlation %q, depth %d", evt.Type, evt.CorrelationID, evt.Depth)
		}
		out = append(out, p)
	}
	return out
}

func TestManifests(t *testing.T) {
	for id, m := range map[string]module.Module{
		"osint.dns":        osint.NewDNS(fakeDNS{}, nil),
		"osint.crtsh":      osint.NewCRTSh(http.DefaultClient, osint.CRTShURL, nil),
		"osint.http_probe": osint.NewHTTPProbe(http.DefaultClient),
	} {
		t.Run(id, func(t *testing.T) {
			defer testutil.Pending(t)
			got := m.Manifest()
			if got.ID != id || got.Name == "" || got.Category != module.CategoryOSINT || got.PollInterval != 0 {
				t.Errorf("Manifest() = %+v", got)
			}
			if id == "osint.crtsh" && got.RateInterval != 2*time.Second {
				t.Errorf("RateInterval = %v, want 2s", got.RateInterval)
			}
			if subs := m.Subscriptions(); !reflect.DeepEqual(subs, []bus.EventType{bus.EvtEntityDiscovered}) {
				t.Errorf("Subscriptions() = %v", subs)
			}
		})
	}
}

// === SSRF protection ===

func TestIsBlockedAddr(t *testing.T) {
	defer testutil.Pending(t)
	for addr, want := range map[string]bool{
		"127.0.0.1":            true,
		"127.8.8.8":            true,
		"::1":                  true,
		"10.0.0.1":             true,
		"172.16.0.1":           true,
		"192.168.1.1":          true,
		"169.254.169.254":      true, // cloud metadata
		"100.64.0.1":           true, // CGNAT
		"0.0.0.0":              true,
		"0.1.2.3":              true,
		"::":                   true,
		"224.0.0.1":            true,
		"255.255.255.255":      true,
		"fe80::1":              true,
		"fd00::1":              true, // ULA
		"ff02::1":              true,
		"::ffff:127.0.0.1":     true, // IPv4 inside IPv6
		"::ffff:10.0.0.1":      true,
		"64:ff9b::7f00:1":      true, // NAT64 of 127.0.0.1
		"8.8.8.8":              false,
		"172.32.0.1":           false,
		"100.128.0.1":          false,
		"::ffff:8.8.8.8":       false,
		"2606:4700:4700::1111": false,
	} {
		if got := osint.IsBlockedAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsBlockedAddr(%s) = %v, want %v", addr, got, want)
		}
	}
	if !osint.IsBlockedAddr(netip.Addr{}) {
		t.Error("the zero address must be blocked")
	}
}

func TestDialControl(t *testing.T) {
	defer testutil.Pending(t)
	for _, addr := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "not-an-address"} {
		if err := osint.DialControl("tcp", addr, nil); !errors.Is(err, osint.ErrBlockedAddress) {
			t.Errorf("DialControl(%s) = %v, want ErrBlockedAddress", addr, err)
		}
	}
	if err := osint.DialControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("public address: %v", err)
	}
}

func TestSafeClientRefusesLoopback(t *testing.T) {
	defer testutil.Pending(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	client := osint.NewSafeClient()

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for _, target := range []string{srv.URL, "http://localhost:" + port} {
		resp, err := client.Get(target)
		if err == nil {
			resp.Body.Close()
		}
		if !errors.Is(err, osint.ErrBlockedAddress) {
			t.Errorf("GET %s: err = %v, want ErrBlockedAddress", target, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the server got %d requests, want 0", hits.Load())
	}
	if client.Timeout != osint.RequestTimeout {
		t.Errorf("Timeout = %v, want %v", client.Timeout, osint.RequestTimeout)
	}
}

func TestSafeClientChecksRedirects(t *testing.T) {
	defer testutil.Pending(t)
	client := osint.NewSafeClient()
	if client.CheckRedirect == nil {
		t.Fatal("CheckRedirect is not set")
	}
	hop := func(target string, previous int) error {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		return client.CheckRedirect(req, make([]*http.Request, previous))
	}
	if err := hop("https://www.example.com/", 1); err != nil {
		t.Errorf("ordinary redirect: %v", err)
	}
	if err := hop("https://www.example.com/", osint.MaxRedirects); err != nil {
		t.Errorf("hop %d: %v, want it allowed", osint.MaxRedirects, err)
	}
	if err := hop("https://www.example.com/", osint.MaxRedirects+1); err == nil {
		t.Errorf("hop %d: want an error", osint.MaxRedirects+1)
	}
	for _, bad := range []string{"http://127.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "file:///etc/passwd"} {
		if err := hop(bad, 1); err == nil {
			t.Errorf("redirect to %s: want an error", bad)
		}
	}
}

// endless is a body that never stops.
type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestReadCapped(t *testing.T) {
	defer testutil.Pending(t)
	if got, err := osint.ReadCapped(endless{}); err != nil || len(got) != osint.MaxBodyBytes {
		t.Errorf("endless body: %d bytes, err %v, want %d and nil", len(got), err, osint.MaxBodyBytes)
	}
	if got, err := osint.ReadCapped(strings.NewReader("short")); err != nil || string(got) != "short" {
		t.Errorf("short body: %q, %v", got, err)
	}
}

// === osint.dns ===

// fakeDNS answers from fixed records. A nil field means "no such record".
type fakeDNS struct {
	ips   []string
	mx    []string
	ns    []string
	txt   []string
	mxErr error
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range f.ips {
		a := netip.MustParseAddr(s)
		if network == "ip" || (network == "ip4") == a.Is4() {
			out = append(out, a)
		}
	}
	if out == nil {
		return nil, notFound(host)
	}
	return out, nil
}

func (f fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if f.mxErr != nil {
		return nil, f.mxErr
	}
	if f.mx == nil {
		return nil, notFound(name)
	}
	var out []*net.MX
	for _, h := range f.mx {
		out = append(out, &net.MX{Host: h, Pref: 10})
	}
	return out, nil
}

func (f fakeDNS) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if f.ns == nil {
		return nil, notFound(name)
	}
	var out []*net.NS
	for _, h := range f.ns {
		out = append(out, &net.NS{Host: h})
	}
	return out, nil
}

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.txt == nil {
		return nil, notFound(name)
	}
	return f.txt, nil
}

func TestDNSHandle(t *testing.T) {
	defer testutil.Pending(t)
	d := osint.NewDNS(fakeDNS{
		ips: []string{"198.51.100.7", "2001:db8::7"},
		mx:  []string{"mail.thirdparty.net.", "."},
		ns:  []string{"ns1.example.com."},
		txt: []string{"google-site-verification=abc"},
	}, scope(t, "example.com"))
	var rec testutil.Recorder
	if err := d.Handle(ctx, seed(t, bus.KindDomain, "example.com"), rec.Emit); err != nil {
		t.Fatal(err)
	}
	got := map[string]bus.EntityDiscovered{}
	for _, p := range payloads[bus.EntityDiscovered](t, &rec) {
		if p.ParentKind != bus.KindDomain || p.ParentValue != "example.com" {
			t.Errorf("%s has parent %s:%s", p.Value, p.ParentKind, p.ParentValue)
		}
		got[p.Value] = p
	}
	want := map[string]bus.EntityRelation{
		"198.51.100.7": bus.RelResolvesTo, "2001:db8::7": bus.RelResolvesTo,
		"mail.thirdparty.net": bus.RelMXFor, "ns1.example.com": bus.RelNSFor,
	}
	if len(got) != len(want) {
		t.Errorf("found %d entities, want %d: %+v", len(got), len(want), got)
	}
	for value, relation := range want {
		if got[value].Relation != relation {
			t.Errorf("%s: relation %q, want %q", value, got[value].Relation, relation)
		}
	}
	if got["198.51.100.7"].Kind != bus.KindIP {
		t.Errorf("address has kind %q", got["198.51.100.7"].Kind)
	}
	if got["mail.thirdparty.net"].InScope || !got["ns1.example.com"].InScope {
		t.Error("in_scope must follow the Scope Guard")
	}
	if tech := payloads[bus.TechFingerprinted](t, &rec); len(tech) != 1 {
		t.Errorf("got %d technology hints, want 1", len(tech))
	}
}

func TestDNSHandlePartialFailure(t *testing.T) {
	defer testutil.Pending(t)
	timeout := errors.New("i/o timeout")
	d := osint.NewDNS(fakeDNS{ips: []string{"198.51.100.7"}, mxErr: timeout}, scope(t))
	var rec testutil.Recorder
	if err := d.Handle(ctx, seed(t, bus.KindDomain, "example.com"), rec.Emit); !errors.Is(err, timeout) {
		t.Errorf("err = %v, want the MX failure", err)
	}
	if got := payloads[bus.EntityDiscovered](t, &rec); len(got) != 1 {
		t.Errorf("found %d entities, want the address despite the MX failure", len(got))
	}
}

func TestDNSHandleIgnoresOtherKinds(t *testing.T) {
	defer testutil.Pending(t)
	var rec testutil.Recorder
	d := osint.NewDNS(fakeDNS{ips: []string{"198.51.100.7"}}, scope(t))
	if err := d.Handle(ctx, seed(t, bus.KindIP, "198.51.100.7"), rec.Emit); err != nil || len(rec.Events()) != 0 {
		t.Errorf("err %v, %d events, want nil and 0", err, len(rec.Events()))
	}
}

func TestTXTHints(t *testing.T) {
	defer testutil.Pending(t)
	records := []string{"google-site-verification=abc", "google-site-verification=def", "hello world"}
	got := osint.TXTHints(bus.KindDomain, "example.com", records)
	if len(got) != 1 {
		t.Fatalf("got %+v, want one hint", got)
	}
	if h := got[0]; h.Validate() != nil || h.EntityValue != "example.com" || h.Confidence != "txt" || h.Evidence != records[0] {
		t.Errorf("hint = %+v", h)
	}
}

// === osint.crtsh ===

func TestNormalizeNames(t *testing.T) {
	defer testutil.Pending(t)
	got := osint.NormalizeNames("example.com", []string{
		"www.example.com\n*.api.example.com", "WWW.Example.com.", " mail.example.com ",
		"example.com", "*.example.com", "evil-example.com", "example.com.evil.net", "admin@example.com", "",
	})
	want := []string{"api.example.com", "mail.example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestCRTShHandle(t *testing.T) {
	defer testutil.Pending(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("q") != "%.example.com" || q.Get("output") != "json" {
			t.Errorf("query = %q", r.URL.RawQuery)
		}
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, `[{"name_value":"www.example.com\n*.example.com"},{"name_value":"www.example.com"},{"name_value":"api.example.com"}]`)
	}))
	defer srv.Close()
	c := osint.NewCRTSh(srv.Client(), srv.URL+"/", scope(t, "example.com"))
	c.RetryDelay = time.Millisecond

	var rec testutil.Recorder
	if err := c.Handle(ctx, seed(t, bus.KindDomain, "example.com"), rec.Emit); err != nil {
		t.Fatalf("two failures and then success: %v", err)
	}
	var names []string
	for _, p := range payloads[bus.EntityDiscovered](t, &rec) {
		names = append(names, p.Value)
		if p.Kind != bus.KindSubdomain || p.Relation != bus.RelHasSubdomain || p.ParentValue != "example.com" || !p.InScope {
			t.Errorf("entity = %+v", p)
		}
	}
	if want := []string{"api.example.com", "www.example.com"}; !reflect.DeepEqual(names, want) {
		t.Errorf("found %v, want %v", names, want)
	}

	before := calls.Load()
	if err := c.Handle(ctx, seed(t, bus.KindSubdomain, "www.example.com"), rec.Emit); err != nil || calls.Load() != before {
		t.Errorf("subdomains must be ignored: err %v, %d new requests", err, calls.Load()-before)
	}
}

func TestCRTShGivesUp(t *testing.T) {
	defer testutil.Pending(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := osint.NewCRTSh(srv.Client(), srv.URL+"/", scope(t))
	c.RetryDelay = time.Millisecond
	var rec testutil.Recorder
	if err := c.Handle(ctx, seed(t, bus.KindDomain, "example.com"), rec.Emit); err == nil {
		t.Error("want an error")
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("made %d requests, want 1 and 2 retries", got)
	}
}

// === osint.http_probe ===

func TestParseProduct(t *testing.T) {
	defer testutil.Pending(t)
	for in, want := range map[string][2]string{
		"nginx/1.18.0 (Ubuntu)":          {"nginx", "1.18.0"},
		"Apache/2.4.41 (Ubuntu) PHP/7.4": {"apache", "2.4.41"},
		"cloudflare":                     {"cloudflare", ""},
		"PHP/8.1.2":                      {"php", "8.1.2"},
		"  ":                             {"", ""},
	} {
		if p, v := osint.ParseProduct(in); p != want[0] || v != want[1] {
			t.Errorf("ParseProduct(%q) = %q, %q, want %q, %q", in, p, v, want[0], want[1])
		}
	}
}

func TestMetaGenerator(t *testing.T) {
	defer testutil.Pending(t)
	for in, want := range map[string]string{
		`<head><meta name="generator" content="WordPress 6.4.2"></head>`: "WordPress 6.4.2",
		`<META CONTENT='Hugo 0.120.4' NAME='Generator' />`:               "Hugo 0.120.4",
		`<meta name="description" content="generator">`:                  "",
		``: "",
	} {
		if got := osint.MetaGenerator([]byte(in)); got != want {
			t.Errorf("MetaGenerator(%q) = %q, want %q", in, got, want)
		}
	}
}

// roundTrip lets a function stand in for the network.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(r *http.Request, header http.Header, body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func TestHTTPProbeHandle(t *testing.T) {
	defer testutil.Pending(t)
	header := http.Header{"Server": {"nginx/1.18.0"}, "X-Powered-By": {"PHP/8.1.2"}}
	var schemes []string
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		schemes = append(schemes, r.URL.Scheme)
		if r.URL.Hostname() != "api.example.com" {
			t.Errorf("requested host %q", r.URL.Hostname())
		}
		if r.URL.Scheme == "https" {
			return nil, errors.New("connection refused")
		}
		return respond(r, header, `<meta name="generator" content="WordPress 6.4.2">`), nil
	})}
	var rec testutil.Recorder
	if err := osint.NewHTTPProbe(client).Handle(ctx, seed(t, bus.KindSubdomain, "api.example.com"), rec.Emit); err != nil {
		t.Fatalf("HTTPS fails and HTTP works: %v", err)
	}
	if len(schemes) == 0 || schemes[0] != "https" {
		t.Errorf("tried %v, want https first", schemes)
	}
	got := map[string]bus.TechFingerprinted{}
	for _, p := range payloads[bus.TechFingerprinted](t, &rec) {
		got[p.Product] = p
		if p.EntityKind != bus.KindSubdomain || p.EntityValue != "api.example.com" {
			t.Errorf("fingerprint is on %s:%s", p.EntityKind, p.EntityValue)
		}
	}
	for product, want := range map[string][2]string{
		"nginx": {"1.18.0", "header"}, "php": {"8.1.2", "header"}, "wordpress": {"6.4.2", "meta"},
	} {
		if p := got[product]; p.Version != want[0] || p.Confidence != want[1] || p.Evidence == "" {
			t.Errorf("%s = %+v, want version %s, confidence %s, and some evidence", product, p, want[0], want[1])
		}
	}
}

func TestHTTPProbeUnreachableAndIgnored(t *testing.T) {
	defer testutil.Pending(t)
	requests := 0
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("connection refused")
	})}
	var rec testutil.Recorder
	probe := osint.NewHTTPProbe(client)
	if err := probe.Handle(ctx, seed(t, bus.KindDomain, "example.com"), rec.Emit); err == nil {
		t.Error("both schemes fail: want an error")
	}
	requests = 0
	if err := probe.Handle(ctx, seed(t, bus.KindProject, "billing"), rec.Emit); err != nil || requests != 0 {
		t.Errorf("other kinds must be ignored: err %v, %d requests", err, requests)
	}
}
