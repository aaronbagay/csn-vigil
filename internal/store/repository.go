package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// ErrNotFound is returned when a row that was asked for by ID does not exist.
var ErrNotFound = errors.New("store: not found")

// === Rows ===

// StoredEvent is an event with its position in the log.
type StoredEvent struct {
	SeqID int64 `json:"seq_id"`
	bus.Event
}

// Entity is a node of the OSINT graph.
type Entity struct {
	ID        string         `json:"id"`
	Kind      bus.EntityKind `json:"kind"`
	Value     string         `json:"value"`
	InScope   bool           `json:"in_scope"`
	Metadata  map[string]any `json:"metadata"`
	FirstSeen time.Time      `json:"first_seen"`
	LastSeen  time.Time      `json:"last_seen"`
}

// Edge is a directed link of the OSINT graph, from parent to child.
type Edge struct {
	ID           string             `json:"id"`
	FromEntityID string             `json:"from"`
	ToEntityID   string             `json:"to"`
	Relation     bus.EntityRelation `json:"relation"`
	SourceModule string             `json:"source_module"`
}

// Component is a technology or dependency found on an entity. EntityKind and
// EntityValue are joined from entities.
type Component struct {
	ID          string         `json:"id"`
	EntityID    string         `json:"entity_id"`
	EntityKind  bus.EntityKind `json:"entity_kind"`
	EntityValue string         `json:"entity_value"`
	Ecosystem   string         `json:"ecosystem"`
	Product     string         `json:"product"`
	Version     string         `json:"version"`
	Evidence    string         `json:"evidence"`
	Source      string         `json:"source"`
}

// ExposureStatus is the triage state that the user sets.
type ExposureStatus string

const (
	StatusOpen          ExposureStatus = "open"
	StatusAcknowledged  ExposureStatus = "acknowledged"
	StatusMitigated     ExposureStatus = "mitigated"
	StatusFalsePositive ExposureStatus = "false_positive"
)

// Valid reports whether s is one of the four triage states.
func (s ExposureStatus) Valid() bool {
	panic(todo.NotImplemented("store.ExposureStatus.Valid"))
}

// Exposure is a match between an entity and an advisory. The second group of
// fields is joined from entities and advisories.
type Exposure struct {
	ID               string                 `json:"id"`
	MatchedComponent string                 `json:"matched_component"`
	MatchedVersion   string                 `json:"matched_version"`
	Confidence       bus.ExposureConfidence `json:"confidence"`
	Reason           string                 `json:"reason"`
	Status           ExposureStatus         `json:"status"`
	DetectedAt       time.Time              `json:"detected_at"`

	EntityKind  bus.EntityKind       `json:"entity_kind"`
	EntityValue string               `json:"entity_value"`
	AdvisoryID  string               `json:"advisory_id"`
	CVEID       string               `json:"cve_id"`
	Title       string               `json:"title"`
	Severity    bus.AdvisorySeverity `json:"severity"`
	CVSSScore   float64              `json:"cvss_score"`
	IsKEV       bool                 `json:"is_kev"`
}

// ModuleConfig is a module's saved state. Settings is a JSON object.
type ModuleConfig struct {
	ModuleID   string          `json:"module_id"`
	Enabled    bool            `json:"enabled"`
	Settings   json.RawMessage `json:"settings"`
	LastRunAt  time.Time       `json:"last_run_at"`
	LastStatus string          `json:"last_status"`
}

// ScopeRule is a saved Scope Guard pattern. RuleType is "domain" or "cidr".
type ScopeRule struct {
	ID       string `json:"id"`
	RuleType string `json:"rule_type"`
	Pattern  string `json:"pattern"`
}

// === Filters: a zero field means "any" ===

type EventFilter struct {
	Types         []bus.EventType
	Source        string
	CorrelationID string
	AfterSeqID    int64
	Limit         int
}

type EntityFilter struct {
	Kind  bus.EntityKind
	Query string // substring of Value
}

type ComponentFilter struct {
	EntityID  string
	Ecosystem string
	Product   string // ignores case
}

type AdvisoryFilter struct {
	Query   string // words to search for
	KEVOnly bool
	Limit   int
}

type ExposureFilter struct {
	Status  ExposureStatus
	KEVOnly bool
}

// === Queries ===

// Events returns logged events, oldest first. Replay and /events use it.
//
// Spec: FR-STORE-01, FR-STORE-04.
//
// TODO: ORDER BY seq_id. Bind every value, including the list of types.
func (s *Store) Events(ctx context.Context, f EventFilter) ([]StoredEvent, error) {
	panic(todo.NotImplemented("store.Store.Events"))
}

// EventSeq returns the seq_id of a stored event, or ErrNotFound. The SSE stream
// needs it, because bus.Event does not carry one.
func (s *Store) EventSeq(ctx context.Context, eventID string) (int64, error) {
	panic(todo.NotImplemented("store.Store.EventSeq"))
}

// Entities returns the graph nodes that match f.
//
// TODO: escape % and _ in Query, or use instr().
func (s *Store) Entities(ctx context.Context, f EntityFilter) ([]Entity, error) {
	panic(todo.NotImplemented("store.Store.Entities"))
}

// Entity returns one node by ID, or ErrNotFound.
func (s *Store) Entity(ctx context.Context, id string) (Entity, error) {
	panic(todo.NotImplemented("store.Store.Entity"))
}

// Edges returns every link of the graph.
func (s *Store) Edges(ctx context.Context) ([]Edge, error) {
	panic(todo.NotImplemented("store.Store.Edges"))
}

// Components returns detected technologies and dependencies with their entity.
// The correlator uses it when an advisory arrives after the asset.
func (s *Store) Components(ctx context.Context, f ComponentFilter) ([]Component, error) {
	panic(todo.NotImplemented("store.Store.Components"))
}

// SearchAdvisories runs a full-text search, KEV entries first. An empty Query
// returns everything that matches the other fields.
//
// Spec: FR-STORE-03.
//
// TODO: user text is not valid FTS5 syntax. "CVE-2021-23017" contains the "-"
// operator. Split Query on spaces and wrap each word in double quotes, doubling
// any quote inside it.
func (s *Store) SearchAdvisories(ctx context.Context, f AdvisoryFilter) ([]bus.AdvisoryIngested, error) {
	panic(todo.NotImplemented("store.Store.SearchAdvisories"))
}

// AdvisoriesForProduct returns the advisories that name product as affected. The
// correlator uses it when an asset arrives after the advisory.
//
// TODO: json_each over affected_json, ignoring case. An empty ecosystem on
// either side matches any ecosystem.
func (s *Store) AdvisoriesForProduct(ctx context.Context, ecosystem, product string) ([]bus.AdvisoryIngested, error) {
	panic(todo.NotImplemented("store.Store.AdvisoriesForProduct"))
}

// Exposures returns matches in inbox order: KEV first, then CVSS score, then
// newest.
//
// Spec: docs/api_and_ui_spec.md section 4.2.
func (s *Store) Exposures(ctx context.Context, f ExposureFilter) ([]Exposure, error) {
	panic(todo.NotImplemented("store.Store.Exposures"))
}

// SetExposureStatus saves a triage decision. It returns an error for an unknown
// status and ErrNotFound for an unknown ID.
//
// Spec: FR-WEB-02.
func (s *Store) SetExposureStatus(ctx context.Context, id string, status ExposureStatus) error {
	panic(todo.NotImplemented("store.Store.SetExposureStatus"))
}

// ModuleConfig returns a module's saved state, or ErrNotFound if it has none.
func (s *Store) ModuleConfig(ctx context.Context, moduleID string) (ModuleConfig, error) {
	panic(todo.NotImplemented("store.Store.ModuleConfig"))
}

// SaveModuleConfig upserts Enabled and Settings. It leaves LastRunAt and
// LastStatus alone, because Apply maintains those.
//
// Spec: FR-MOD-02.
func (s *Store) SaveModuleConfig(ctx context.Context, cfg ModuleConfig) error {
	panic(todo.NotImplemented("store.Store.SaveModuleConfig"))
}

// ScopeRules returns the saved Scope Guard patterns.
func (s *Store) ScopeRules(ctx context.Context) ([]ScopeRule, error) {
	panic(todo.NotImplemented("store.Store.ScopeRules"))
}

// AddScopeRule saves a pattern. A pattern that is already saved is returned as it
// is, without an error. The caller validates it with module.ScopeGuard.Add first.
func (s *Store) AddScopeRule(ctx context.Context, ruleType, pattern string) (ScopeRule, error) {
	panic(todo.NotImplemented("store.Store.AddScopeRule"))
}

// DeleteScopeRule removes a pattern by ID, or returns ErrNotFound.
func (s *Store) DeleteScopeRule(ctx context.Context, id string) error {
	panic(todo.NotImplemented("store.Store.DeleteScopeRule"))
}
