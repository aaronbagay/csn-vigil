package bus

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// === Type Declarations ===

type EventType string

type EventPayload interface {
	EventType() EventType
	DedupeKey() string
	Validate() error
}

// === Event Envelope ===

type Event struct {
	ID            string          `json:"id"`
	Type          EventType       `json:"type"`
	Source        string          `json:"source"`
	CorrelationID string          `json:"correlation_id"`
	Depth         int             `json:"depth"`
	DedupeKey     string          `json:"dedupe_key,omitempty"`
	Timestamp     time.Time       `json:"timestamp"`
	Payload       json.RawMessage `json:"payload"`
}

// NewEvent validates a typed payload, marshals it into JSON, and wraps it in an Event envelope.
func NewEvent[T EventPayload](source, correlationID string, depth int, payload T) (Event, error) {
	if err := payload.Validate(); err != nil {
		return Event{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Event{}, fmt.Errorf("marshal %s payload: %w", payload.EventType(), err)
	}
	return Event{
		ID:            newEventID(),
		Type:          payload.EventType(),
		Source:        source,
		CorrelationID: correlationID,
		Depth:         depth,
		DedupeKey:     payload.DedupeKey(),
		Timestamp:     time.Now().UTC(),
		Payload:       raw,
	}, nil
}

func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("evt-%d", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// === Event Type Definitions ===

const (
	EvtEntityDiscovered     EventType = "entity.discovered"
	EvtTechFingerprinted    EventType = "tech.fingerprinted"
	EvtDependencyDiscovered EventType = "dependency.discovered"
	EvtAdvisoryIngested     EventType = "advisory.ingested"
	EvtExposureDetected     EventType = "exposure.detected"
	EvtModuleStatus         EventType = "module.status"
	EvtModuleError          EventType = "module.error"
)

// === Entity Kind & Relation Definitions ===

type EntityKind string

const (
	KindDomain    EntityKind = "domain"
	KindSubdomain EntityKind = "subdomain"
	KindIP        EntityKind = "ip"
	KindCert      EntityKind = "cert"
	KindProject   EntityKind = "project"
	KindEmail     EntityKind = "email"
)

// Valid reports whether k is a supported entity kind.
func (k EntityKind) Valid() bool {
	switch k {
	case KindDomain, KindSubdomain, KindIP, KindCert, KindProject, KindEmail:
		return true
	default:
		return false
	}
}

type EntityRelation string

const (
	RelHasSubdomain EntityRelation = "HAS_SUBDOMAIN"
	RelResolvesTo   EntityRelation = "RESOLVES_TO"
	RelMXFor        EntityRelation = "MX_FOR"
	RelNSFor        EntityRelation = "NS_FOR"
	RelUsesCert     EntityRelation = "USES_CERT"
	RelBelongsTo    EntityRelation = "BELONGS_TO"
)

// Valid reports whether r is a supported graph edge relation.
func (r EntityRelation) Valid() bool {
	switch r {
	case RelHasSubdomain, RelResolvesTo, RelMXFor, RelNSFor, RelUsesCert, RelBelongsTo:
		return true
	default:
		return false
	}
}

// === 2.1 entity.discovered ===

type EntityDiscovered struct {
	Kind        EntityKind     `json:"kind"`
	Value       string         `json:"value"`
	ParentKind  EntityKind     `json:"parent_kind,omitempty"`
	ParentValue string         `json:"parent_value,omitempty"`
	Relation    EntityRelation `json:"relation,omitempty"`
	InScope     bool           `json:"in_scope"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

func (p EntityDiscovered) EventType() EventType { return EvtEntityDiscovered }

func (p EntityDiscovered) DedupeKey() string {
	return fmt.Sprintf("%s:%s", p.Kind, strings.ToLower(strings.TrimSpace(p.Value)))
}

func (p EntityDiscovered) Validate() error {
	if !p.Kind.Valid() {
		return fmt.Errorf("invalid entity kind %q", p.Kind)
	}
	if strings.TrimSpace(p.Value) == "" {
		return fmt.Errorf("entity value is required")
	}
	if p.Relation != "" && !p.Relation.Valid() {
		return fmt.Errorf("invalid relation %q", p.Relation)
	}
	if p.ParentKind != "" && !p.ParentKind.Valid() {
		return fmt.Errorf("invalid parent_kind %q", p.ParentKind)
	}
	if (p.ParentKind == "") != (strings.TrimSpace(p.ParentValue) == "") {
		return fmt.Errorf("parent_kind and parent_value must be set together")
	}
	return nil
}

// === 2.2 tech.fingerprinted ===

type TechFingerprinted struct {
	EntityKind  EntityKind `json:"entity_kind"`
	EntityValue string     `json:"entity_value"`
	Product     string     `json:"product"`
	Version     string     `json:"version"`
	Vendor      string     `json:"vendor"`
	Ecosystem   string     `json:"ecosystem"`
	Evidence    string     `json:"evidence"`
	Confidence  string     `json:"confidence"`
}

func (p TechFingerprinted) EventType() EventType { return EvtTechFingerprinted }

func (p TechFingerprinted) DedupeKey() string {
	return strings.ToLower(fmt.Sprintf(
		"%s:%s|%s|%s",
		p.EntityKind,
		strings.TrimSpace(p.EntityValue),
		strings.TrimSpace(p.Product),
		strings.TrimSpace(p.Version),
	))
}

func (p TechFingerprinted) Validate() error {
	if !p.EntityKind.Valid() {
		return fmt.Errorf("invalid entity_kind %q", p.EntityKind)
	}
	if strings.TrimSpace(p.EntityValue) == "" || strings.TrimSpace(p.Product) == "" {
		return fmt.Errorf("entity_value and product are required")
	}
	return nil
}

// === 2.3 dependency.discovered ===

const (
	EcosystemGo   = "Go"
	EcosystemNPM  = "npm"
	EcosystemPyPI = "PyPI"
)

type DependencyDiscovered struct {
	Project   string `json:"project"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Direct    bool   `json:"direct"`
}

func (p DependencyDiscovered) EventType() EventType { return EvtDependencyDiscovered }

func (p DependencyDiscovered) DedupeKey() string {
	return strings.ToLower(fmt.Sprintf(
		"%s|%s|%s@%s",
		strings.TrimSpace(p.Project),
		strings.TrimSpace(p.Ecosystem),
		strings.TrimSpace(p.Package),
		strings.TrimSpace(p.Version),
	))
}

func (p DependencyDiscovered) Validate() error {
	if strings.TrimSpace(p.Project) == "" ||
		strings.TrimSpace(p.Ecosystem) == "" ||
		strings.TrimSpace(p.Package) == "" ||
		strings.TrimSpace(p.Version) == "" {
		return fmt.Errorf("project, ecosystem, package, and version are required")
	}
	return nil
}

// === 2.4 advisory.ingested ===

type AdvisorySeverity string

const (
	AdvisorySeverityCritical AdvisorySeverity = "CRITICAL"
	AdvisorySeverityHigh     AdvisorySeverity = "HIGH"
	AdvisorySeverityMedium   AdvisorySeverity = "MEDIUM"
	AdvisorySeverityLow      AdvisorySeverity = "LOW"
	AdvisorySeverityUnknown  AdvisorySeverity = "UNKNOWN"
)

// Normalize returns s trimmed and in upper case, the form of the constants above.
func (s AdvisorySeverity) Normalize() AdvisorySeverity {
	return AdvisorySeverity(strings.ToUpper(strings.TrimSpace(string(s))))
}

// Valid reports whether s is a supported severity, ignoring case and outer spaces.
func (s AdvisorySeverity) Valid() bool {
	switch s.Normalize() {
	case AdvisorySeverityCritical, AdvisorySeverityHigh, AdvisorySeverityMedium, AdvisorySeverityLow, AdvisorySeverityUnknown:
		return true
	default:
		return false
	}
}

type DateOnly struct {
	time.Time
}

func ParseDateOnly(s string) (DateOnly, error) {
	if strings.TrimSpace(s) == "" {
		return DateOnly{}, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return DateOnly{}, err
	}
	return DateOnly{Time: t.UTC()}, nil
}

func (d DateOnly) MarshalJSON() ([]byte, error) {
	if d.IsZero() {
		return []byte(`""`), nil
	}
	return json.Marshal(d.Format(time.DateOnly))
}

func (d *DateOnly) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseDateOnly(s)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

type AffectedTarget struct {
	Ecosystem    string `json:"ecosystem"`
	Vendor       string `json:"vendor"`
	Product      string `json:"product"`
	VersionRange string `json:"version_range"`
	Fixed        string `json:"fixed"`
}

type AdvisoryIngested struct {
	AdvisoryID  string           `json:"advisory_id"`
	CVEID       string           `json:"cve_id,omitempty"`
	Source      string           `json:"source"`
	Title       string           `json:"title"`
	Summary     string           `json:"summary"`
	Severity    AdvisorySeverity `json:"severity"`
	CVSSScore   float64          `json:"cvss_score,omitempty"`
	IsKEV       bool             `json:"is_kev"`
	KEVDueDate  DateOnly         `json:"kev_due_date,omitempty"`
	PublishedAt time.Time        `json:"published_at"`
	Affected    []AffectedTarget `json:"affected"`
}

func (p AdvisoryIngested) EventType() EventType { return EvtAdvisoryIngested }

func (p AdvisoryIngested) DedupeKey() string {
	return strings.ToLower(fmt.Sprintf(
		"%s:%s",
		strings.TrimSpace(p.Source),
		strings.TrimSpace(p.AdvisoryID),
	))
}

func (p AdvisoryIngested) Validate() error {
	if strings.TrimSpace(p.AdvisoryID) == "" ||
		strings.TrimSpace(p.Source) == "" ||
		strings.TrimSpace(p.Title) == "" {
		return fmt.Errorf("advisory_id, source, and title are required")
	}
	if p.Severity != "" && !p.Severity.Valid() {
		return fmt.Errorf("invalid severity %q", p.Severity)
	}
	for i, a := range p.Affected {
		if strings.TrimSpace(a.Product) == "" {
			return fmt.Errorf("affected[%d].product is required", i)
		}
	}
	return nil
}

// MarshalJSON normalizes Severity and ensures a nil Affected slice serializes as
// [] rather than null.
func (p AdvisoryIngested) MarshalJSON() ([]byte, error) {
	type advisoryAlias AdvisoryIngested
	alias := advisoryAlias(p)
	alias.Severity = alias.Severity.Normalize()
	if alias.Affected == nil {
		alias.Affected = []AffectedTarget{}
	}
	return json.Marshal(alias)
}

// === 2.5 exposure.detected ===

type ExposureConfidence string

const (
	ConfidenceExactVersion ExposureConfidence = "exact_version"
	ConfidenceProductHint  ExposureConfidence = "product_hint"
)

type ExposureDetected struct {
	EntityKind       EntityKind         `json:"entity_kind"`
	EntityValue      string             `json:"entity_value"`
	AdvisoryID       string             `json:"advisory_id"`
	CVEID            string             `json:"cve_id,omitempty"`
	MatchedComponent string             `json:"matched_component"`
	MatchedVersion   string             `json:"matched_version,omitempty"`
	Confidence       ExposureConfidence `json:"confidence"`
	Severity         string             `json:"severity"`
	IsKEV            bool               `json:"is_kev"`
	Reason           string             `json:"reason"`
}

func (p ExposureDetected) EventType() EventType { return EvtExposureDetected }

func (p ExposureDetected) DedupeKey() string {
	return strings.ToLower(fmt.Sprintf(
		"%s:%s|%s|%s",
		p.EntityKind,
		strings.TrimSpace(p.EntityValue),
		strings.TrimSpace(p.AdvisoryID),
		strings.TrimSpace(p.MatchedComponent),
	))
}

func (p ExposureDetected) Validate() error {
	if !p.EntityKind.Valid() {
		return fmt.Errorf("invalid entity_kind %q", p.EntityKind)
	}
	if p.Confidence != ConfidenceExactVersion && p.Confidence != ConfidenceProductHint {
		return fmt.Errorf("invalid confidence %q", p.Confidence)
	}
	if strings.TrimSpace(p.EntityValue) == "" ||
		strings.TrimSpace(p.AdvisoryID) == "" ||
		strings.TrimSpace(p.MatchedComponent) == "" {
		return fmt.Errorf("entity_value, advisory_id, and matched_component are required")
	}
	return nil
}

// === 2.6 module.status & module.error ===

type ModuleStatusState string

const (
	ModuleStateCompleted ModuleStatusState = "completed"
	ModuleStateError     ModuleStatusState = "error"
	ModuleStateIdle      ModuleStatusState = "idle"
	ModuleStateRunning   ModuleStatusState = "running"
)

func (s ModuleStatusState) Valid() bool {
	switch s {
	case ModuleStateCompleted, ModuleStateError, ModuleStateIdle, ModuleStateRunning:
		return true
	default:
		return false
	}
}

type ModuleStatus struct {
	ModuleID   string            `json:"module_id"`
	State      ModuleStatusState `json:"state"`
	Message    string            `json:"message,omitempty"`
	DurationMs int64             `json:"duration_ms,omitempty"`
}

func (p ModuleStatus) EventType() EventType { return EvtModuleStatus }
func (p ModuleStatus) DedupeKey() string    { return "" }

func (p ModuleStatus) Validate() error {
	if strings.TrimSpace(p.ModuleID) == "" {
		return fmt.Errorf("module_id is required")
	}
	if !p.State.Valid() {
		return fmt.Errorf("invalid module state %q", p.State)
	}
	return nil
}

type ModuleError struct {
	ModuleID    string `json:"module_id"`
	Target      string `json:"target,omitempty"`
	Error       string `json:"error"`
	Recoverable bool   `json:"recoverable"`
}

func (p ModuleError) EventType() EventType { return EvtModuleError }
func (p ModuleError) DedupeKey() string    { return "" }

func (p ModuleError) Validate() error {
	if strings.TrimSpace(p.ModuleID) == "" || strings.TrimSpace(p.Error) == "" {
		return fmt.Errorf("module_id and error are required")
	}
	return nil
}

