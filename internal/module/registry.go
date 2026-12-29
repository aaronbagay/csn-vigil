package module

import (
	"context"
	"errors"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/store"
	"csn-vigil/internal/todo"
)

// ErrUnknownModule is returned for a module ID that is not registered.
var ErrUnknownModule = errors.New("module: unknown module")

// ConfigStore is the part of store.Store that the registry needs. ModuleConfig
// returns store.ErrNotFound for a module that was never saved.
type ConfigStore interface {
	ModuleConfig(ctx context.Context, moduleID string) (store.ModuleConfig, error)
	SaveModuleConfig(ctx context.Context, cfg store.ModuleConfig) error
}

// Info is what /modules shows. Settings are masked.
type Info struct {
	Manifest   Manifest  `json:"manifest"`
	Enabled    bool      `json:"enabled"`
	Settings   Settings  `json:"settings"`
	LastRunAt  time.Time `json:"last_run_at"`
	LastStatus string    `json:"last_status"`
}

// Registry owns the modules and connects them to the bus.
//
// TODO: add the bus, the store, the scope guard, and a map from ID to module with
// its settings, enabled flag, and rate limiter, behind a sync.RWMutex.
type Registry struct{}

// NewRegistry returns an empty registry.
func NewRegistry(b *bus.Bus, cfg ConfigStore, scope *ScopeGuard) *Registry {
	panic(todo.NotImplemented("module.NewRegistry"))
}

// Register adds a module, loads its saved settings, and calls Configure. A module
// that was never saved starts enabled, with its defaults.
//
// Spec: FR-MOD-01, docs/architecture.md section 4.1 steps 1 and 2.
//
// TODO: reject an empty ID and an ID that is already registered.
func (r *Registry) Register(ctx context.Context, m Module) error {
	panic(todo.NotImplemented("module.Registry.Register"))
}

// Start subscribes every module to its event types with bus.SubscribeWorkers, and
// starts a ticker for each PollInterval. Everything stops when ctx ends.
//
// Spec: docs/architecture.md section 4.1 steps 3 and 4.
//
// TODO: the worker handler is a call to Dispatch.
func (r *Registry) Start(ctx context.Context) error {
	panic(todo.NotImplemented("module.Registry.Start"))
}

// Dispatch hands one event to one module, after the checks. It runs in the
// caller's goroutine, which keeps the checks testable without the worker pools.
//
// Spec: FR-MOD-02, FR-MOD-03.
//
// TODO, in this order:
//  1. Return ErrUnknownModule if the ID is unknown.
//  2. Return nil if the module is disabled.
//  3. For CategoryOSINT and entity.discovered, ask the Scope Guard about the
//     entity's value. If it is out of scope, emit a module.status that says so,
//     and return nil.
//  4. Wait for the rate limiter. This comes last, so that skipped events do not
//     use tokens.
//  5. Call Handle with an emit function that calls bus.Emit and treats
//     bus.ErrDuplicate and bus.ErrMaxDepth as success. Finding a known host
//     again is normal.
//  6. Pass the error text through RedactSecrets.
func (r *Registry) Dispatch(ctx context.Context, moduleID string, evt bus.Event) error {
	panic(todo.NotImplemented("module.Registry.Dispatch"))
}

// TriggerPoll runs a module's RunPoll now and waits for it. It emits
// module.status events: running, then completed or error.
//
// Spec: FR-MOD-02.
//
// TODO: refuse a disabled module. Do not run the same module twice at once.
func (r *Registry) TriggerPoll(ctx context.Context, moduleID string) error {
	panic(todo.NotImplemented("module.Registry.TriggerPoll"))
}

// SetConfig validates, saves, and applies new settings.
//
// Spec: FR-MOD-02, NFR-SEC-04.
//
// TODO:
//   - A secret that equals SecretMask means "unchanged". The UI only ever had the
//     mask, so it sends that back. Keep the stored value.
//   - Save only after ValidateSettings and Configure succeed.
func (r *Registry) SetConfig(ctx context.Context, moduleID string, enabled bool, in Settings) error {
	panic(todo.NotImplemented("module.Registry.SetConfig"))
}

// Modules lists every module, sorted by ID, with secrets masked.
func (r *Registry) Modules(ctx context.Context) ([]Info, error) {
	panic(todo.NotImplemented("module.Registry.Modules"))
}
