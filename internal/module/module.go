// Package module defines what a collector, feed, or correlator must provide, and
// runs them: configuration, scheduling, rate limits, and the Scope Guard.
package module

import (
	"context"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// Category groups modules. The Scope Guard applies to CategoryOSINT only.
type Category string

const (
	CategoryOSINT      Category = "osint"
	CategoryIntel      Category = "intel"
	CategoryCorrelator Category = "correlator"
)

// FieldType is the type of a setting. It also picks the input on /modules.
type FieldType string

const (
	FieldString FieldType = "string"
	FieldInt    FieldType = "int"
	FieldBool   FieldType = "bool"
	FieldSecret FieldType = "secret"
)

// ConfigField declares one setting of a module.
type ConfigField struct {
	Key      string    `json:"key"`
	Label    string    `json:"label"`
	Type     FieldType `json:"type"`
	Default  any       `json:"default,omitempty"`
	Required bool      `json:"required"`
	Help     string    `json:"help,omitempty"`
}

// Manifest describes a module to the registry and to the UI.
type Manifest struct {
	ID           string        `json:"id"` // for example "osint.crtsh"
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	Category     Category      `json:"category"`
	ConfigSchema []ConfigField `json:"config_schema"`
	PollInterval time.Duration `json:"poll_interval"` // 0 means it is never polled
	RateInterval time.Duration `json:"rate_interval"` // 0 means no rate limit
}

// Settings holds a module's values by ConfigField.Key. A FieldInt value is an
// int after ValidateSettings, even though JSON decodes numbers as float64.
type Settings map[string]any

// EmitFunc publishes an event that a module produced.
type EmitFunc func(ctx context.Context, evt bus.Event) error

// Module is the contract that every plugin implements.
//
// Spec: FR-MOD-01.
type Module interface {
	Manifest() Manifest
	Subscriptions() []bus.EventType
	// Configure applies validated settings. It may be called again at runtime,
	// while Handle is running.
	Configure(Settings) error
	// RunPoll does one scheduled or manual run. Modules with no PollInterval
	// return nil.
	RunPoll(ctx context.Context, emit EmitFunc) error
	// Handle reacts to one event. Build results with bus.NewChildEvent.
	Handle(ctx context.Context, evt bus.Event, emit EmitFunc) error
}

// SecretMask replaces secret values in everything that leaves the process.
const SecretMask = "********"

// ValidateSettings checks in against schema and returns a complete copy, with
// defaults filled in.
//
// Spec: docs/api_and_ui_spec.md section 2.2 (POST /api/modules/{id}/config).
//
// TODO:
//   - Reject unknown keys, wrong types, and missing required fields.
//   - Accept float64 for FieldInt only when it is a whole number.
//   - Never put a secret's value in an error message.
func ValidateSettings(schema []ConfigField, in Settings) (Settings, error) {
	panic(todo.NotImplemented("module.ValidateSettings"))
}

// MaskSettings returns a copy with every non-empty secret set to SecretMask. An
// empty secret stays empty, so that the UI can show it as unset.
//
// Spec: NFR-SEC-04.
//
// TODO: do not modify in.
func MaskSettings(schema []ConfigField, in Settings) Settings {
	panic(todo.NotImplemented("module.MaskSettings"))
}

// RedactSecrets replaces every secret value that appears in text. Use it on
// errors before they go into a module.error event.
//
// Spec: NFR-SEC-04, docs/architecture.md section 5 (secret leakage).
//
// TODO: skip empty secrets, because strings.ReplaceAll with "" matches between
// every letter. Also replace the url.QueryEscape form, because net/http errors
// contain the URL.
func RedactSecrets(schema []ConfigField, settings Settings, text string) string {
	panic(todo.NotImplemented("module.RedactSecrets"))
}
