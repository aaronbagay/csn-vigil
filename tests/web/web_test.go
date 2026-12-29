package web_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/modules/correlator"
	"csn-vigil/internal/store"
	"csn-vigil/internal/web"
	"csn-vigil/tests/testutil"
)

const host = "127.0.0.1:8443"

var pages = []string{"/", "/radar", "/events", "/modules"}

// secretModule exists to have a secret setting.
type secretModule struct{}

func (secretModule) Manifest() module.Manifest {
	return module.Manifest{ID: "ti.secret", Name: "Secret", Category: module.CategoryIntel,
		ConfigSchema: []module.ConfigField{{Key: "api_key", Type: module.FieldSecret}}}
}
func (secretModule) Subscriptions() []bus.EventType                 { return nil }
func (secretModule) Configure(module.Settings) error                { return nil }
func (secretModule) RunPoll(context.Context, module.EmitFunc) error { return nil }
func (secretModule) Handle(context.Context, bus.Event, module.EmitFunc) error {
	return nil
}

// app is the whole server on a real store, without a network listener. Requests
// run in the test's goroutine, so a stub in a handler skips the test.
type app struct {
	t       *testing.T
	bus     *bus.Bus
	store   *store.Store
	scope   *module.ScopeGuard
	handler http.Handler
}

func newApp(t *testing.T) *app {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "case.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer testutil.Pending(t)
		st.Close()
	})
	b := bus.New()
	b.SetPersister(st.Apply)
	scope, err := module.NewScopeGuard()
	if err != nil {
		t.Fatal(err)
	}
	reg := module.NewRegistry(b, st, scope)
	if err := reg.Register(ctx, secretModule{}); err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(web.Config{Bus: b, Store: st, Registry: reg, Scope: scope, ParseManifest: correlator.ParseManifest})
	if err != nil {
		t.Fatal(err)
	}
	return &app{t: t, bus: b, store: st, scope: scope, handler: srv.Handler()}
}

func (a *app) do(r *http.Request) *httptest.ResponseRecorder {
	r.Host = host
	w := httptest.NewRecorder()
	a.handler.ServeHTTP(w, r)
	return w
}

// call sends a request, checks the status, and decodes the answer into out.
func (a *app) call(method, path, body string, status int, out any) {
	a.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := a.do(r)
	if w.Code != status {
		a.t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			a.t.Fatalf("%s %s: %v in %s", method, path, err, w.Body)
		}
	}
}

func emit[T bus.EventPayload](a *app, payload T) bus.Event {
	a.t.Helper()
	evt := testutil.MustEvent(a.t, "test", payload)
	if err := a.bus.Emit(context.Background(), evt); err != nil {
		a.t.Fatal(err)
	}
	return evt
}

// seedExposure stores an entity, an advisory, and the match between them.
func seedExposure(a *app, reason string) {
	a.t.Helper()
	emit(a, bus.EntityDiscovered{Kind: bus.KindDomain, Value: "example.com", InScope: true})
	emit(a, bus.AdvisoryIngested{AdvisoryID: "CVE-2021-23017", CVEID: "CVE-2021-23017", Source: "cisa_kev", Title: "Resolver " + reason, IsKEV: true,
		Severity: bus.AdvisorySeverityHigh, Affected: []bus.AffectedTarget{{Product: "nginx"}}})
	emit(a, bus.ExposureDetected{EntityKind: bus.KindDomain, EntityValue: "example.com", AdvisoryID: "CVE-2021-23017",
		MatchedComponent: "nginx", Confidence: bus.ConfidenceProductHint, Severity: "HIGH", IsKEV: true, Reason: reason})
}

func TestIsLoopback(t *testing.T) {
	defer testutil.Pending(t)
	for addr, want := range map[string]bool{
		"127.0.0.1:8443": true, "localhost:8443": true, "[::1]:8443": true,
		"0.0.0.0:8443": false, ":8443": false, "192.168.1.5:8443": false, "[::]:8443": false,
	} {
		if got := web.IsLoopback(addr); got != want {
			t.Errorf("IsLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestPagesAndSecurityHeaders(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	for _, path := range pages {
		w := a.do(httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s = %d, %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		for name, want := range map[string]string{
			"Content-Security-Policy": web.ContentSecurityPolicy, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
		} {
			if got := w.Header().Get(name); got != want {
				t.Errorf("GET %s: %s = %q, want %q", path, name, got, want)
			}
		}
	}
	for path, want := range map[string]int{"/static/app.css": 200, "/static/app.js": 200, "/nope": 404} {
		if w := a.do(httptest.NewRequest("GET", path, nil)); w.Code != want {
			t.Errorf("GET %s = %d, want %d", path, w.Code, want)
		}
	}
}

func TestHostileTextIsEscaped(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	const attack = "<script>alert(1)</script>"
	seedExposure(a, attack)
	for _, path := range pages {
		if w := a.do(httptest.NewRequest("GET", path, nil)); strings.Contains(w.Body.String(), attack) {
			t.Errorf("GET %s contains the unescaped script", path)
		}
	}
}

func TestOriginGuard(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	for origin, allowed := range map[string]bool{
		"":                            true, // not a browser
		"http://" + host:              true,
		"http://evil.example":         false,
		"http://127.0.0.1:9999":       false,
		"http://" + host + ".evil.io": false,
		"null":                        false,
	} {
		r := httptest.NewRequest("POST", "/api/scope", strings.NewReader(`{"rule_type":"domain","pattern":"example.com"}`))
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if w := a.do(r); (w.Code != http.StatusForbidden) != allowed {
			t.Errorf("POST with Origin %q = %d, want allowed=%v", origin, w.Code, allowed)
		}
	}
	r := httptest.NewRequest("GET", "/api/graph", nil)
	r.Header.Set("Origin", "http://evil.example")
	if w := a.do(r); w.Code != 200 {
		t.Errorf("GET with a foreign Origin = %d, want 200", w.Code)
	}
}

func TestSeedAndGraph(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	var res struct {
		CorrelationID string `json:"correlation_id"`
	}
	a.call("POST", "/api/seeds", `{"kind":"domain","value":"example.com","auto_scope":true}`, 202, &res)
	if res.CorrelationID == "" {
		t.Error("no correlation_id")
	}
	if got := a.scope.Patterns(); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("scope = %v, want the seed", got)
	}
	var graph struct {
		Nodes []store.Entity
		Edges []store.Edge
	}
	a.call("GET", "/api/graph?kind=domain", "", 200, &graph)
	if len(graph.Nodes) != 1 || graph.Nodes[0].Value != "example.com" || graph.Edges == nil {
		t.Errorf("graph = %+v, want one node and [] for edges", graph)
	}

	pivots := 0
	a.bus.SubscribeRaw(bus.EvtEntityDiscovered, func(_ context.Context, evt bus.Event) {
		if evt.Depth == 0 {
			pivots++
		}
	})
	a.call("POST", "/api/entities/"+graph.Nodes[0].ID+"/pivot", "", 202, nil)
	if pivots != 1 {
		t.Errorf("pivot delivered %d events, want 1 (dedupe must not drop it)", pivots)
	}
	a.call("POST", "/api/entities/missing/pivot", "", 404, nil)

	for _, bad := range []string{`{`, `{"kind":"domain","value":""}`, `{"kind":"project","value":"x"}`} {
		a.call("POST", "/api/seeds", bad, 400, nil)
	}
}

func TestExposureTriage(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	seedExposure(a, "match")
	var list []store.Exposure
	a.call("GET", "/api/exposures?status=open&kev_only=1", "", 200, &list)
	if len(list) != 1 {
		t.Fatalf("got %d open exposures, want 1", len(list))
	}
	path := "/api/exposures/" + list[0].ID
	a.call("PATCH", path, `{"status":"mitigated"}`, 200, nil)
	a.call("PATCH", path, `{"status":"whatever"}`, 400, nil)
	a.call("PATCH", "/api/exposures/missing", `{"status":"open"}`, 404, nil)
	saved, err := a.store.Exposures(context.Background(), store.ExposureFilter{Status: store.StatusMitigated})
	if err != nil || len(saved) != 1 {
		t.Errorf("mitigated in the store: %d (err %v), want 1", len(saved), err)
	}
	list = nil
	a.call("GET", "/api/exposures?status=open", "", 200, &list)
	if list == nil || len(list) != 0 {
		t.Errorf("open exposures = %v, want []", list)
	}

	var advisories []bus.AdvisoryIngested
	a.call("GET", "/api/advisories?q=nginx&kev=1", "", 200, &advisories)
	if len(advisories) != 1 {
		t.Errorf("advisory search found %d, want 1", len(advisories))
	}
}

func (a *app) upload(filename, content string) *httptest.ResponseRecorder {
	a.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("project_name", "billing")
	file, err := form.CreateFormFile("file", filename)
	if err != nil {
		a.t.Fatal(err)
	}
	io.WriteString(file, content)
	form.Close()
	r := httptest.NewRequest("POST", "/api/manifests", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	return a.do(r)
}

func TestManifestUpload(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	if w := a.upload("requirements.txt", "django==4.2.1\nflask==2.0.0\n"); w.Code != 202 {
		t.Fatalf("upload = %d: %s", w.Code, w.Body)
	}
	comps, err := a.store.Components(context.Background(), store.ComponentFilter{Ecosystem: "PyPI"})
	if err != nil || len(comps) != 2 {
		t.Errorf("stored %d components (err %v), want 2", len(comps), err)
	}
	if w := a.upload("notes.txt", "hello"); w.Code != 400 {
		t.Errorf("unsupported file = %d, want 400", w.Code)
	}
}

func TestModulesAPIHidesSecrets(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	a.call("POST", "/api/modules/ti.secret/config", `{"enabled":true,"settings":{"api_key":"hunter2"}}`, 200, nil)
	a.call("POST", "/api/modules/ti.secret/config", `{"enabled":true,"settings":{"nope":1}}`, 400, nil)
	a.call("POST", "/api/modules/missing/config", `{"enabled":true,"settings":{}}`, 404, nil)
	a.call("POST", "/api/modules/missing/run", "", 404, nil)
	for _, path := range []string{"/api/modules", "/modules"} {
		w := a.do(httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "hunter2") {
			t.Errorf("GET %s = %d, or it shows the secret: %s", path, w.Code, w.Body)
		}
	}
}

func TestScopeAPI(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	var rule store.ScopeRule
	a.call("POST", "/api/scope", `{"rule_type":"cidr","pattern":"198.51.100.0/24"}`, 201, &rule)
	if !a.scope.Allows("198.51.100.1") || a.scope.Allows("203.0.113.1") {
		t.Error("the rule is not active")
	}
	a.call("POST", "/api/scope", `{"rule_type":"cidr","pattern":"nonsense/99"}`, 400, nil)
	a.call("DELETE", "/api/scope/"+rule.ID, "", 204, nil)
	if len(a.scope.Patterns()) != 0 {
		t.Errorf("patterns after DELETE = %v", a.scope.Patterns())
	}
	a.call("DELETE", "/api/scope/"+rule.ID, "", 404, nil)
}

func TestReplay(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	original := emit(a, bus.TechFingerprinted{EntityKind: bus.KindDomain, EntityValue: "example.com", Product: "nginx", Version: "1.18.0"})
	var replayed []bus.Event
	a.bus.SubscribeAll(func(_ context.Context, evt bus.Event) { replayed = append(replayed, evt) })
	var res struct {
		CorrelationID string `json:"correlation_id"`
		Replayed      int
	}
	a.call("POST", "/api/case/replay", `{"types":["tech.fingerprinted"]}`, 202, &res)
	if res.Replayed != 1 || len(replayed) != 1 {
		t.Fatalf("replayed %d, delivered %d, want 1 and 1", res.Replayed, len(replayed))
	}
	if e := replayed[0]; e.ID == original.ID || e.CorrelationID != res.CorrelationID || e.CorrelationID == original.CorrelationID || !bytes.Equal(e.Payload, original.Payload) {
		t.Errorf("replayed event = %+v", e)
	}
}

func TestExport(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	a.call("POST", "/api/modules/ti.secret/config", `{"enabled":true,"settings":{"api_key":"hunter2-long-secret"}}`, 200, nil)
	w := a.do(httptest.NewRequest("GET", "/api/case/export?strip_secrets=1", nil))
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "SQLite format 3\x00") {
		t.Fatalf("export = %d with %d bytes, want a SQLite file", w.Code, w.Body.Len())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, "csn-vigil-case-") {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if strings.Contains(w.Body.String(), "hunter2-long-secret") {
		t.Error("the export contains the secret")
	}
}

func TestWriteSSE(t *testing.T) {
	defer testutil.Pending(t)
	evt := testutil.MustEvent(t, "ui", bus.EntityDiscovered{Kind: bus.KindDomain, Value: "line\nbreak"})
	var out strings.Builder
	if err := web.WriteSSE(&out, 142, evt); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if len(lines) != 5 || lines[0] != "id: 142" || lines[1] != "event: entity.discovered" || lines[3] != "" || lines[4] != "" {
		t.Fatalf("frame = %q", out.String())
	}
	var got bus.Event
	if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[2], "data: ")), &got); err != nil || got.ID != evt.ID {
		t.Errorf("data = %q (err %v)", lines[2], err)
	}
}

// streamWriter passes the body on through a pipe and reports the first flush.
type streamWriter struct {
	header http.Header
	pipe   *io.PipeWriter
	ready  chan struct{}
	opened bool
}

func (w *streamWriter) Header() http.Header         { return w.header }
func (w *streamWriter) WriteHeader(int)             {}
func (w *streamWriter) Write(p []byte) (int, error) { return w.pipe.Write(p) }
func (w *streamWriter) Flush() {
	if !w.opened {
		w.opened = true
		close(w.ready)
	}
}

func TestEventStream(t *testing.T) {
	defer testutil.Pending(t)
	a := newApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	w := &streamWriter{header: http.Header{}, pipe: pw, ready: make(chan struct{})}

	stopped := make(chan any, 1)
	go func() {
		defer func() { stopped <- recover() }()
		r := httptest.NewRequest("GET", "/api/events/stream?types=entity.discovered", nil).WithContext(ctx)
		r.Host = host
		a.handler.ServeHTTP(w, r)
	}()
	select {
	case <-w.ready:
	case p := <-stopped:
		if p != nil {
			panic(p) // a stub: Pending turns it into a skip
		}
		t.Fatal("the stream ended at once")
	case <-time.After(5 * time.Second):
		t.Fatal("the headers were never flushed")
	}
	if ct := w.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Errorf("Content-Type = %q", ct)
	}

	lines := make(chan string, 64)
	go func() {
		for sc := bufio.NewScanner(pr); sc.Scan(); {
			lines <- sc.Text()
		}
	}()
	emit(a, bus.ModuleStatus{ModuleID: "x", State: bus.ModuleStateIdle}) // filtered out
	evt := emit(a, bus.EntityDiscovered{Kind: bus.KindDomain, Value: "example.com"})
	for deadline := time.After(5 * time.Second); ; {
		var line string
		select {
		case line = <-lines:
		case <-deadline:
			t.Fatal("the event never arrived")
		}
		if strings.Contains(line, "module.status") {
			t.Errorf("the types filter let %q through", line)
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, evt.ID) {
			break
		}
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the handler kept running after the client left")
	}
}
