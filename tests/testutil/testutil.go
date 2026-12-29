// Package testutil holds helpers shared by the test suites.
package testutil

import (
	"context"
	"os"
	"sync"
	"testing"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// Pending skips the test when it reaches a function that is still a stub. Any
// other panic is passed on. Use it as the first line of a test or subtest:
//
//	defer testutil.Pending(t)
//
// Set CSN_STRICT=1 to make unfinished stubs fail instead of skip.
func Pending(t testing.TB) {
	t.Helper()
	switch r := recover().(type) {
	case nil:
	case todo.NotImplemented:
		if os.Getenv("CSN_STRICT") != "" {
			t.Fatal(r.Error())
		}
		t.Skip(r.Error())
	default:
		panic(r)
	}
}

// MustEvent builds an event with correlation ID "corr-1" and depth 0.
func MustEvent[T bus.EventPayload](t testing.TB, source string, payload T) bus.Event {
	t.Helper()
	evt, err := bus.NewEvent(source, "corr-1", 0, payload)
	if err != nil {
		t.Fatalf("NewEvent(%T): %v", payload, err)
	}
	return evt
}

// Recorder collects emitted events. Its Emit method fits module.EmitFunc.
type Recorder struct {
	mu     sync.Mutex
	events []bus.Event
}

// Emit stores evt and always succeeds.
func (r *Recorder) Emit(_ context.Context, evt bus.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, evt)
	return nil
}

// Events returns a copy of everything recorded so far.
func (r *Recorder) Events() []bus.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bus.Event(nil), r.events...)
}
