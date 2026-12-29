package module_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/module"
	"csn-vigil/internal/store"
	"csn-vigil/tests/testutil"
)

var ctx = context.Background()

var schema = []module.ConfigField{
	{Key: "endpoint", Type: module.FieldString, Required: true},
	{Key: "batch", Type: module.FieldInt, Default: 10},
	{Key: "verbose", Type: module.FieldBool, Default: false},
	{Key: "api_key", Type: module.FieldSecret},
}

// === Settings ===

func TestValidateSettings(t *testing.T) {
	defer testutil.Pending(t)
	in := module.Settings{"endpoint": "https://x", "batch": float64(25)}
	got, err := module.ValidateSettings(schema, in)
	if err != nil {
		t.Fatal(err)
	}
	if got["endpoint"] != "https://x" || got["batch"] != 25 || got["verbose"] != false {
		t.Errorf("got %#v, want batch as an int and the default for verbose", got)
	}
	if len(in) != 2 {
		t.Errorf("the input was modified: %v", in)
	}

	for name, bad := range map[string]module.Settings{
		"missing required": {"batch": 1},
		"unknown key":      {"endpoint": "x", "colour": "red"},
		"wrong type":       {"endpoint": 7},
		"fractional int":   {"endpoint": "x", "batch": 1.5},
		"int as text":      {"endpoint": "x", "batch": "10"},
	} {
		if _, err := module.ValidateSettings(schema, bad); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	_, err = module.ValidateSettings(schema, module.Settings{"endpoint": "x", "api_key": []any{"hunter2"}})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("bad secret: err = %v, want an error that does not show the value", err)
	}
}

func TestMaskSettings(t *testing.T) {
	defer testutil.Pending(t)
	in := module.Settings{"endpoint": "https://x", "api_key": "hunter2"}
	got := module.MaskSettings(schema, in)
	if got["api_key"] != module.SecretMask || got["endpoint"] != "https://x" {
		t.Errorf("got %v", got)
	}
	if in["api_key"] != "hunter2" {
		t.Error("the input was modified")
	}
	if got := module.MaskSettings(schema, module.Settings{"api_key": ""}); got["api_key"] != "" {
		t.Errorf("an unset secret became %q", got["api_key"])
	}
}

func TestRedactSecrets(t *testing.T) {
	defer testutil.Pending(t)
	const secret = "a+b/c d"
	settings := module.Settings{"endpoint": "https://x", "api_key": secret}
	text := "GET https://x?key=" + url.QueryEscape(secret) + ": bad key " + secret
	got := module.RedactSecrets(schema, settings, text)
	if strings.Contains(got, secret) || strings.Contains(got, url.QueryEscape(secret)) {
		t.Errorf("the secret is still in %q", got)
	}
	if !strings.Contains(got, "https://x") {
		t.Errorf("other text was lost: %q", got)
	}
	if got := module.RedactSecrets(schema, module.Settings{"api_key": ""}, "plain"); got != "plain" {
		t.Errorf("empty secret: got %q, want the text unchanged", got)
	}
}

// === Scope Guard ===

func TestScopeGuardAllows(t *testing.T) {
	defer testutil.Pending(t)
	g, err := module.NewScopeGuard("Example.com.", "*.example.org", "198.51.100.0/24", "2001:db8::/32", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]bool{
		"example.com":              true,
		"api.example.com":          true,
		"a.b.example.com":          true,
		"API.EXAMPLE.COM.":         true,
		"api.example.org":          true,
		"198.51.100.7":             true,
		"::ffff:198.51.100.7":      true,
		"2001:db8::1":              true,
		"203.0.113.9":              true,
		"evil-example.com":         false,
		"example.com.evil.net":     false,
		"thirdparty.net":           false,
		"com":                      false,
		"198.51.101.7":             false,
		"203.0.113.10":             false,
		"2001:db9::1":              false,
		"":                         false,
		"198.51.100.7.example.net": false,
	} {
		if got := g.Allows(target); got != want {
			t.Errorf("Allows(%q) = %v, want %v", target, got, want)
		}
	}
}

func TestScopeGuardEditing(t *testing.T) {
	defer testutil.Pending(t)
	g, err := module.NewScopeGuard()
	if err != nil {
		t.Fatal(err)
	}
	if !g.Allows("anything.net") {
		t.Error("an empty guard must allow everything (FR-MOD-03)")
	}
	for _, p := range []string{"example.com", "EXAMPLE.com", "10.0.0.0/8"} {
		if err := g.Add(p); err != nil {
			t.Fatalf("Add(%q): %v", p, err)
		}
	}
	if got, want := g.Patterns(), []string{"10.0.0.0/8", "example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Patterns() = %v, want %v", got, want)
	}
	for _, bad := range []string{"", "  ", "https://example.com/", "10.0.0.0/99", "exa mple.com"} {
		if err := g.Add(bad); err == nil {
			t.Errorf("Add(%q): want an error", bad)
		}
	}
	g.Remove("example.com")
	g.Remove("never-added.com")
	if g.Allows("example.com") {
		t.Error("a removed pattern still matches")
	}
}

// === Rate limiter ===

func TestRateLimiterAllow(t *testing.T) {
	defer testutil.Pending(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := module.NewRateLimiter(2*time.Second, 2, func() time.Time { return now })
	take := func(want ...bool) {
		t.Helper()
		for i, w := range want {
			if got := l.Allow(); got != w {
				t.Errorf("take %d = %v, want %v", i, got, w)
			}
		}
	}
	take(true, true, false)
	now = now.Add(time.Second)
	take(false)
	now = now.Add(time.Second)
	take(true, false)
	now = now.Add(time.Hour) // the bucket holds 2, however long it waits
	take(true, true, false)
}

func TestRateLimiterWait(t *testing.T) {
	defer testutil.Pending(t)
	const interval = 30 * time.Millisecond
	l := module.NewRateLimiter(interval, 1, time.Now)
	start := time.Now()
	for range 3 {
		if err := l.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took < 2*interval-5*time.Millisecond {
		t.Errorf("3 tokens took %v, want about %v", took, 2*interval)
	}

	slow := module.NewRateLimiter(time.Hour, 1, time.Now)
	_ = slow.Wait(ctx)
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := slow.Wait(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Wait = %v, want DeadlineExceeded", err)
	}
}

// === Registry ===

// memoryStore is a ConfigStore in a map.
type memoryStore map[string]store.ModuleConfig

func (m memoryStore) ModuleConfig(_ context.Context, id string) (store.ModuleConfig, error) {
	cfg, ok := m[id]
	if !ok {
		return store.ModuleConfig{}, store.ErrNotFound
	}
	return cfg, nil
}

func (m memoryStore) SaveModuleConfig(_ context.Context, cfg store.ModuleConfig) error {
	m[cfg.ModuleID] = cfg
	return nil
}

// fakeModule records what the registry does with it.
type fakeModule struct {
	manifest   module.Manifest
	configured []module.Settings
	handled    []string
	polls      int
	handle     func(ctx context.Context, evt bus.Event, emit module.EmitFunc) error
	poll       error
}

func (f *fakeModule) Manifest() module.Manifest      { return f.manifest }
func (f *fakeModule) Subscriptions() []bus.EventType { return []bus.EventType{bus.EvtEntityDiscovered} }
func (f *fakeModule) Configure(s module.Settings) error {
	f.configured = append(f.configured, s)
	return nil
}
func (f *fakeModule) RunPoll(context.Context, module.EmitFunc) error { f.polls++; return f.poll }
func (f *fakeModule) Handle(ctx context.Context, evt bus.Event, emit module.EmitFunc) error {
	f.handled = append(f.handled, evt.ID)
	if f.handle != nil {
		return f.handle(ctx, evt, emit)
	}
	return nil
}

func fake(id string, category module.Category) *fakeModule {
	return &fakeModule{manifest: module.Manifest{ID: id, Category: category, ConfigSchema: []module.ConfigField{
		{Key: "batch", Type: module.FieldInt, Default: 10},
		{Key: "api_key", Type: module.FieldSecret},
	}}}
}

type fixture struct {
	bus    *bus.Bus
	saved  memoryStore
	reg    *module.Registry
	events []bus.Event // everything that reached the bus
}

func newFixture(t *testing.T, scope []string, modules ...module.Module) *fixture {
	t.Helper()
	guard, err := module.NewScopeGuard(scope...)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{bus: bus.New(), saved: memoryStore{}}
	f.bus.SubscribeAll(func(_ context.Context, evt bus.Event) { f.events = append(f.events, evt) })
	f.reg = module.NewRegistry(f.bus, f.saved, guard)
	for _, m := range modules {
		if err := f.reg.Register(ctx, m); err != nil {
			t.Fatalf("Register: %v", err)
		}
	}
	return f
}

func entity(t *testing.T, value string) bus.Event {
	t.Helper()
	return testutil.MustEvent(t, "ui", bus.EntityDiscovered{Kind: bus.KindDomain, Value: value})
}

func (f *fixture) states(t *testing.T) []bus.ModuleStatusState {
	t.Helper()
	var out []bus.ModuleStatusState
	for _, evt := range f.events {
		if evt.Type == bus.EvtModuleStatus {
			var p bus.ModuleStatus
			if err := json.Unmarshal(evt.Payload, &p); err != nil {
				t.Fatal(err)
			}
			out = append(out, p.State)
		}
	}
	return out
}

func TestRegisterLoadsSettings(t *testing.T) {
	defer testutil.Pending(t)
	fresh, saved := fake("a.fresh", module.CategoryIntel), fake("b.saved", module.CategoryIntel)
	f := newFixture(t, nil)
	f.saved["b.saved"] = store.ModuleConfig{ModuleID: "b.saved", Enabled: false, Settings: json.RawMessage(`{"batch":99}`)}
	for _, m := range []*fakeModule{saved, fresh} {
		if err := f.reg.Register(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if len(fresh.configured) != 1 || fresh.configured[0]["batch"] != 10 {
		t.Errorf("new module was configured with %v, want its default", fresh.configured)
	}
	if len(saved.configured) != 1 || saved.configured[0]["batch"] != 99 {
		t.Errorf("saved module was configured with %v, want the saved value", saved.configured)
	}
	infos, err := f.reg.Modules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 || infos[0].Manifest.ID != "a.fresh" || !infos[0].Enabled || infos[1].Enabled {
		t.Errorf("Modules() = %+v, want a.fresh enabled, then b.saved disabled", infos)
	}
	if err := f.reg.Register(ctx, fake("a.fresh", module.CategoryIntel)); err == nil {
		t.Error("registering an ID twice: want an error")
	}
	if err := f.reg.Register(ctx, fake("", module.CategoryIntel)); err == nil {
		t.Error("registering an empty ID: want an error")
	}
}

func TestDispatchEnforcesScopeForOSINT(t *testing.T) {
	defer testutil.Pending(t)
	osint, intel := fake("osint.x", module.CategoryOSINT), fake("ti.x", module.CategoryIntel)
	f := newFixture(t, []string{"example.com"}, osint, intel)

	if err := f.reg.Dispatch(ctx, "osint.x", entity(t, "api.example.com")); err != nil {
		t.Fatal(err)
	}
	if len(osint.handled) != 1 || len(f.events) != 0 {
		t.Fatalf("in scope: handled %d, bus events %d, want 1 and 0", len(osint.handled), len(f.events))
	}
	if err := f.reg.Dispatch(ctx, "osint.x", entity(t, "cdn.thirdparty.net")); err != nil {
		t.Errorf("out of scope: %v, want nil", err)
	}
	if len(osint.handled) != 1 {
		t.Error("the collector ran on an out-of-scope target")
	}
	if got := f.states(t); len(got) != 1 {
		t.Errorf("out of scope: got %d module.status events, want 1", len(got))
	}
	if err := f.reg.Dispatch(ctx, "ti.x", entity(t, "cdn.thirdparty.net")); err != nil || len(intel.handled) != 1 {
		t.Errorf("scope applies to osint only: err %v, handled %d", err, len(intel.handled))
	}
	if err := f.reg.Dispatch(ctx, "nope", entity(t, "example.com")); !errors.Is(err, module.ErrUnknownModule) {
		t.Errorf("unknown module: %v, want ErrUnknownModule", err)
	}
}

func TestDispatchEmitsAndToleratesDuplicates(t *testing.T) {
	defer testutil.Pending(t)
	m := fake("ti.x", module.CategoryIntel)
	found := entity(t, "found.example.com")
	var emitErrs []error
	m.handle = func(ctx context.Context, _ bus.Event, emit module.EmitFunc) error {
		emitErrs = append(emitErrs, emit(ctx, found), emit(ctx, found))
		return nil
	}
	f := newFixture(t, nil, m)
	if err := f.reg.Dispatch(ctx, "ti.x", entity(t, "example.com")); err != nil {
		t.Fatal(err)
	}
	if len(emitErrs) != 2 || emitErrs[0] != nil || emitErrs[1] != nil {
		t.Errorf("emit returned %v, want nil twice", emitErrs)
	}
	if len(f.events) != 1 {
		t.Errorf("the bus got %d events, want 1", len(f.events))
	}
}

func TestDispatchRedactsSecretsInErrors(t *testing.T) {
	defer testutil.Pending(t)
	m := fake("ti.x", module.CategoryIntel)
	m.handle = func(context.Context, bus.Event, module.EmitFunc) error {
		return errors.New("upstream rejected key hunter2")
	}
	f := newFixture(t, nil, m)
	if err := f.reg.SetConfig(ctx, "ti.x", true, module.Settings{"api_key": "hunter2"}); err != nil {
		t.Fatal(err)
	}
	err := f.reg.Dispatch(ctx, "ti.x", entity(t, "example.com"))
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "upstream") {
		t.Errorf("err = %v, want the message without the secret", err)
	}
}

func TestSetConfig(t *testing.T) {
	defer testutil.Pending(t)
	m := fake("osint.x", module.CategoryOSINT)
	f := newFixture(t, nil, m)
	if err := f.reg.SetConfig(ctx, "osint.x", true, module.Settings{"batch": 20, "api_key": "hunter2"}); err != nil {
		t.Fatal(err)
	}
	infos, err := f.reg.Modules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := infos[0].Settings; got["api_key"] != module.SecretMask || got["batch"] != 20 {
		t.Errorf("Modules() shows %v, want the secret masked", got)
	}

	// The UI sends back the mask when the user edits another field.
	if err := f.reg.SetConfig(ctx, "osint.x", false, module.Settings{"batch": 30, "api_key": module.SecretMask}); err != nil {
		t.Fatal(err)
	}
	if last := m.configured[len(m.configured)-1]; last["api_key"] != "hunter2" || last["batch"] != 30 {
		t.Errorf("module was configured with %v, want the old secret and the new batch", last)
	}
	if saved := f.saved["osint.x"]; saved.Enabled || !strings.Contains(string(saved.Settings), "hunter2") {
		t.Errorf("saved %+v", saved)
	}

	if err := f.reg.Dispatch(ctx, "osint.x", entity(t, "example.com")); err != nil || len(m.handled) != 0 {
		t.Errorf("disabled module: err %v, handled %d, want nil and 0", err, len(m.handled))
	}

	calls := len(m.configured)
	if err := f.reg.SetConfig(ctx, "osint.x", true, module.Settings{"batch": "many"}); err == nil {
		t.Error("invalid settings: want an error")
	}
	if len(m.configured) != calls || f.saved["osint.x"].Enabled {
		t.Error("invalid settings were applied or saved")
	}
	if err := f.reg.SetConfig(ctx, "nope", true, nil); !errors.Is(err, module.ErrUnknownModule) {
		t.Errorf("unknown module: %v, want ErrUnknownModule", err)
	}
}

func TestTriggerPoll(t *testing.T) {
	defer testutil.Pending(t)
	m := fake("ti.x", module.CategoryIntel)
	f := newFixture(t, nil, m)
	if err := f.reg.TriggerPoll(ctx, "ti.x"); err != nil {
		t.Fatal(err)
	}
	if want := []bus.ModuleStatusState{"running", "completed"}; m.polls != 1 || !reflect.DeepEqual(f.states(t), want) {
		t.Errorf("polls = %d, states = %v, want 1 and %v", m.polls, f.states(t), want)
	}

	f.events, m.poll = nil, errors.New("offline")
	if err := f.reg.TriggerPoll(ctx, "ti.x"); err == nil {
		t.Error("failed poll: want an error")
	}
	if want := []bus.ModuleStatusState{"running", "error"}; !reflect.DeepEqual(f.states(t), want) {
		t.Errorf("states = %v, want %v", f.states(t), want)
	}

	if err := f.reg.SetConfig(ctx, "ti.x", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.reg.TriggerPoll(ctx, "ti.x"); err == nil || m.polls != 2 {
		t.Errorf("disabled module: err %v, polls %d, want an error and no new poll", err, m.polls)
	}
	if err := f.reg.TriggerPoll(ctx, "nope"); !errors.Is(err, module.ErrUnknownModule) {
		t.Errorf("unknown module: %v, want ErrUnknownModule", err)
	}
}

func TestStartConnectsModulesToTheBus(t *testing.T) {
	defer testutil.Pending(t)
	m := fake("ti.x", module.CategoryIntel)
	got := make(chan string, 1)
	m.handle = func(_ context.Context, evt bus.Event, _ module.EmitFunc) error { got <- evt.ID; return nil }
	guard, err := module.NewScopeGuard()
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New()
	reg := module.NewRegistry(b, memoryStore{}, guard)
	if err := reg.Register(ctx, m); err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := reg.Start(run); err != nil {
		t.Fatal(err)
	}
	evt := entity(t, "example.com")
	if err := b.Emit(run, evt); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-got:
		if id != evt.ID {
			t.Errorf("handled %q, want %q", id, evt.ID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the module never got the event")
	}
}
