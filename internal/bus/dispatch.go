package bus

import (
	"context"
	"errors"
	"time"

	"csn-vigil/internal/todo"
)

// This file holds the parts of the bus that docs/architecture.md section 3.1
// describes and bus.go does not do yet: hop limit, deduplication, persistence
// before broadcast, worker pools, panic isolation, and drain on shutdown.
//
// Bus needs new fields for these (a persister, a *Deduper, counters, a wait
// group). Add them to the struct in bus.go and set them up in New.

// Defaults from docs/architecture.md section 3.1.
const (
	DefaultMaxDepth       = 5
	DefaultDedupeTTL      = 15 * time.Minute
	DefaultDedupeCapacity = 10_000
	DefaultWorkers        = 4
	DefaultQueueSize      = 256
)

// Reasons Emit gives for not delivering an event.
var (
	ErrMaxDepth  = errors.New("bus: event exceeds the maximum hop depth")
	ErrDuplicate = errors.New("bus: duplicate event within the dedupe window")
	ErrClosed    = errors.New("bus: closed")
)

// PersistFunc stores an event. store.Store.Apply has this signature.
type PersistFunc func(ctx context.Context, evt Event) error

// ErrorHandlerFunc handles an event and may fail. SubscribeWorkers turns a
// returned error or a panic into a module.error event.
type ErrorHandlerFunc func(ctx context.Context, evt Event) error

// WorkerOptions configures one module's worker pool. Zero values mean defaults.
type WorkerOptions struct {
	ModuleID  string // reported in module.error events
	Workers   int    // DefaultWorkers when 0
	QueueSize int    // DefaultQueueSize when 0
}

// Stats are the counters that FR-BUS-02 asks for.
type Stats struct {
	Published        uint64
	DroppedDuplicate uint64
	DroppedDepth     uint64
	HandlerErrors    uint64
}

// NewChildEvent builds an event caused by parent. It keeps the parent's
// CorrelationID and sets Depth to parent.Depth + 1.
//
// Spec: docs/event_and_schema_spec.md section 1, "Causal Propagation".
//
// TODO: call NewEvent with those two values.
func NewChildEvent[T EventPayload](parent Event, source string, payload T) (Event, error) {
	panic(todo.NotImplemented("bus.NewChildEvent"))
}

// Emit is the guarded way to publish. PublishRaw stays the unguarded primitive.
//
// Spec: FR-BUS-01, FR-BUS-02, docs/architecture.md section 3.1.
//
// TODO, in this order:
//  1. Return ErrClosed after Shutdown.
//  2. Fill ID and Timestamp when they are empty.
//  3. Return ErrMaxDepth when Depth > DefaultMaxDepth. Depth 5 is allowed. Do
//     not change Depth here, because NewChildEvent already did.
//  4. Return ErrDuplicate when the Deduper has seen (Type, DedupeKey). An empty
//     DedupeKey is never a duplicate.
//  5. Call the persister. If it fails, return the error and deliver nothing.
//     Decide whether a failed event should stay in the dedupe cache: if it
//     does, a retry is dropped as a duplicate.
//  6. Call PublishRaw and count the event as published.
func (b *Bus) Emit(ctx context.Context, evt Event) error {
	panic(todo.NotImplemented("bus.Bus.Emit"))
}

// SetPersister registers the storage subscriber. Emit calls it before any other
// handler, so the UI never sees an event that SQLite does not have.
//
// SubscribeAll cannot do this job: PublishRaw runs type subscribers before
// wildcard ones, and map iteration makes the order within each group random.
//
// TODO: store fn under the lock. nil turns persistence off.
func (b *Bus) SetPersister(fn PersistFunc) {
	panic(todo.NotImplemented("bus.Bus.SetPersister"))
}

// SubscribeWorkers registers a handler that runs on its own bounded worker pool,
// so slow network calls do not stall the publisher.
//
// Spec: FR-BUS-01, FR-BUS-03, NFR-PERF-01.
//
// TODO:
//   - Make a channel of QueueSize and start Workers goroutines that read it.
//   - SubscribeRaw a function that sends to the channel. Decide what a full
//     queue does (block, or drop and count), and write the choice down here.
//   - Recover panics in each worker. Emit a ModuleError with opts.ModuleID for a
//     panic or an error, and add to Stats.HandlerErrors.
//   - Do not emit a ModuleError for a failure while handling a module.error, or
//     a broken handler will loop.
//   - The returned function unsubscribes and lets the workers finish and exit.
func (b *Bus) SubscribeWorkers(eventType EventType, opts WorkerOptions, fn ErrorHandlerFunc) (unsubscribe func()) {
	panic(todo.NotImplemented("bus.Bus.SubscribeWorkers"))
}

// Stats returns a snapshot of the counters.
//
// TODO: keep them as atomic.Uint64 fields on Bus.
func (b *Bus) Stats() Stats {
	panic(todo.NotImplemented("bus.Bus.Stats"))
}

// Shutdown refuses new events, then waits for queued ones to be handled. It
// returns ctx.Err() if ctx ends first. The caller passes the 5 second limit.
//
// Spec: NFR-REL-01, docs/architecture.md section 6.
//
// TODO: make it safe to call twice.
func (b *Bus) Shutdown(ctx context.Context) error {
	panic(todo.NotImplemented("bus.Bus.Shutdown"))
}

// Deduper remembers recent (EventType, DedupeKey) pairs. It is safe for
// concurrent use.
//
// TODO: add a mutex, a map of pair to expiry, and the insertion order.
type Deduper struct{}

// NewDeduper returns a cache that forgets a pair after ttl and holds at most
// capacity pairs. now is the clock (time.Now outside of tests).
func NewDeduper(ttl time.Duration, capacity int, now func() time.Time) *Deduper {
	panic(todo.NotImplemented("bus.NewDeduper"))
}

// Seen records the pair and reports whether it was already there and not expired.
//
// Spec: FR-BUS-02.
//
// TODO:
//   - Return false for an empty key without recording it.
//   - Do not extend the expiry on a hit. Otherwise a steady stream of
//     duplicates would hide the target forever.
//   - Remove the oldest pair when the cache is full.
func (d *Deduper) Seen(eventType EventType, key string) bool {
	panic(todo.NotImplemented("bus.Deduper.Seen"))
}
