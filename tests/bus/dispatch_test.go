package bus_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/tests/testutil"
)

// closeBus shuts b down at the end of a test, so no worker outlives it.
func closeBus(t *testing.T, b *bus.Bus) {
	t.Cleanup(func() {
		defer testutil.Pending(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = b.Shutdown(ctx)
	})
}

func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func TestNewChildEventPropagatesCause(t *testing.T) {
	defer testutil.Pending(t)
	parent := testutil.MustEvent(t, "ui", domain("example.com"))
	parent.Depth = 2
	child, err := bus.NewChildEvent(parent, "osint.crtsh", domain("api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if child.CorrelationID != parent.CorrelationID || child.Depth != 3 || child.Source != "osint.crtsh" || child.ID == parent.ID {
		t.Errorf("child = %+v", child)
	}
	if _, err := bus.NewChildEvent(parent, "osint.crtsh", domain("")); err == nil {
		t.Error("invalid payload: want an error")
	}
}

func TestEmitFillsEnvelopeAndDelivers(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	var got []bus.Event
	b.SubscribeAll(func(_ context.Context, evt bus.Event) { got = append(got, evt) })
	if err := b.Emit(context.Background(), bus.Event{Type: bus.EvtModuleStatus}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID == "" || got[0].Timestamp.IsZero() {
		t.Errorf("delivered %+v, want one event with an ID and a timestamp", got)
	}
}

func TestEmitEnforcesMaxDepth(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	delivered := 0
	b.SubscribeAll(func(context.Context, bus.Event) { delivered++ })

	evt := testutil.MustEvent(t, "ui", domain("example.com"))
	evt.Depth = bus.DefaultMaxDepth
	if err := b.Emit(context.Background(), evt); err != nil {
		t.Errorf("depth %d: %v, want it accepted", evt.Depth, err)
	}
	deep := testutil.MustEvent(t, "ui", domain("deeper.example.com"))
	deep.Depth = bus.DefaultMaxDepth + 1
	if err := b.Emit(context.Background(), deep); !errors.Is(err, bus.ErrMaxDepth) {
		t.Errorf("depth %d: err = %v, want ErrMaxDepth", deep.Depth, err)
	}
	if delivered != 1 {
		t.Errorf("delivered %d events, want 1", delivered)
	}
	if got := b.Stats().DroppedDepth; got != 1 {
		t.Errorf("Stats().DroppedDepth = %d, want 1", got)
	}
}

func TestEmitDropsDuplicates(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	delivered := 0
	b.SubscribeAll(func(context.Context, bus.Event) { delivered++ })
	emit := func(p bus.EventPayload) error { return b.Emit(context.Background(), testutil.MustEvent(t, "ui", p)) }

	if err := emit(domain("example.com")); err != nil {
		t.Fatal(err)
	}
	if err := emit(domain("EXAMPLE.com")); !errors.Is(err, bus.ErrDuplicate) {
		t.Errorf("same key again: err = %v, want ErrDuplicate", err)
	}
	if err := emit(domain("example.org")); err != nil {
		t.Errorf("another key: %v", err)
	}
	// module.status has no key, so repeats are fine.
	status := bus.ModuleStatus{ModuleID: "ti.osv", State: bus.ModuleStateIdle}
	for range 2 {
		if err := emit(status); err != nil {
			t.Errorf("event without a key: %v", err)
		}
	}
	if delivered != 4 {
		t.Errorf("delivered %d events, want 4", delivered)
	}
	if s := b.Stats(); s.DroppedDuplicate != 1 || s.Published != 4 {
		t.Errorf("Stats() = %+v, want 1 duplicate and 4 published", s)
	}
}

func TestEmitPersistsBeforeDelivery(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	var order []string
	b.SubscribeAll(func(context.Context, bus.Event) { order = append(order, "ui") })
	b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) { order = append(order, "module") })
	b.SetPersister(func(context.Context, bus.Event) error { order = append(order, "store"); return nil })

	if err := b.Emit(context.Background(), testutil.MustEvent(t, "ui", domain("example.com"))); err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 || order[0] != "store" {
		t.Errorf("order = %v, want store first and 3 calls", order)
	}
}

func TestEmitDoesNotDeliverWhatWasNotPersisted(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	delivered := 0
	b.SubscribeAll(func(context.Context, bus.Event) { delivered++ })
	diskFull := errors.New("disk full")
	b.SetPersister(func(context.Context, bus.Event) error { return diskFull })

	if err := b.Emit(context.Background(), testutil.MustEvent(t, "ui", domain("example.com"))); !errors.Is(err, diskFull) {
		t.Errorf("err = %v, want the persister's error", err)
	}
	if delivered != 0 {
		t.Errorf("delivered %d events, want 0", delivered)
	}
}

func TestWorkersDoNotBlockThePublisher(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	closeBus(t, b)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	b.SubscribeWorkers(bus.EvtEntityDiscovered, bus.WorkerOptions{ModuleID: "slow", Workers: 1}, func(context.Context, bus.Event) error {
		started <- struct{}{}
		<-release
		return nil
	})
	defer close(release)

	emitted := make(chan error, 1)
	evt := testutil.MustEvent(t, "ui", domain("example.com"))
	go func() { emitted <- b.Emit(context.Background(), evt) }()
	if err := receive(t, emitted, "Emit to return while the handler is busy"); err != nil {
		t.Error(err)
	}
	receive(t, started, "the handler to start")
}

func TestWorkersLimitConcurrency(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	closeBus(t, b)
	const workers, events = 3, 12
	var running, peak atomic.Int32
	done := make(chan struct{}, events)
	b.SubscribeWorkers(bus.EvtModuleStatus, bus.WorkerOptions{ModuleID: "m", Workers: workers}, func(context.Context, bus.Event) error {
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		done <- struct{}{}
		return nil
	})
	for range events {
		if err := b.Emit(context.Background(), bus.Event{Type: bus.EvtModuleStatus}); err != nil {
			t.Fatal(err)
		}
	}
	for range events {
		receive(t, done, "all events to be handled")
	}
	if got := peak.Load(); got > workers {
		t.Errorf("%d handlers ran at once, want at most %d", got, workers)
	}
}

func TestWorkerFailuresBecomeModuleErrors(t *testing.T) {
	for name, handler := range map[string]bus.ErrorHandlerFunc{
		"panic": func(context.Context, bus.Event) error { panic("boom") },
		"error": func(context.Context, bus.Event) error { return errors.New("boom") },
	} {
		t.Run(name, func(t *testing.T) {
			defer testutil.Pending(t)
			b := bus.New()
			closeBus(t, b)
			failures := make(chan bus.Event, 4)
			healthy := make(chan struct{}, 4)
			b.SubscribeRaw(bus.EvtModuleError, func(_ context.Context, evt bus.Event) { failures <- evt })
			b.SubscribeWorkers(bus.EvtEntityDiscovered, bus.WorkerOptions{ModuleID: "bad", Workers: 1}, handler)
			b.SubscribeWorkers(bus.EvtEntityDiscovered, bus.WorkerOptions{ModuleID: "good"}, func(context.Context, bus.Event) error {
				healthy <- struct{}{}
				return nil
			})

			// The second event proves that the worker survived the first.
			for _, host := range []string{"a.example.com", "b.example.com"} {
				if err := b.Emit(context.Background(), testutil.MustEvent(t, "ui", domain(host))); err != nil {
					t.Fatal(err)
				}
				var p bus.ModuleError
				if err := json.Unmarshal(receive(t, failures, "a module.error").Payload, &p); err != nil {
					t.Fatal(err)
				}
				if p.ModuleID != "bad" || !strings.Contains(p.Error, "boom") {
					t.Errorf("module.error = %+v", p)
				}
				receive(t, healthy, "the other module to keep working")
			}
		})
	}
}

func TestFailingErrorHandlerDoesNotLoop(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	closeBus(t, b)
	var calls atomic.Int32
	b.SubscribeWorkers(bus.EvtModuleError, bus.WorkerOptions{ModuleID: "bad"}, func(context.Context, bus.Event) error {
		calls.Add(1)
		return errors.New("still broken")
	})
	if err := b.Emit(context.Background(), testutil.MustEvent(t, "x", bus.ModuleError{ModuleID: "x", Error: "first"})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Errorf("handler ran %d times, want 1", got)
	}
}

func TestShutdownDrainsThenRefuses(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	const events = 20
	var handled atomic.Int32
	b.SubscribeWorkers(bus.EvtModuleStatus, bus.WorkerOptions{ModuleID: "m", Workers: 2}, func(context.Context, bus.Event) error {
		time.Sleep(time.Millisecond)
		handled.Add(1)
		return nil
	})
	for range events {
		if err := b.Emit(context.Background(), bus.Event{Type: bus.EvtModuleStatus}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := handled.Load(); got != events {
		t.Errorf("handled %d of %d queued events before returning", got, events)
	}
	if err := b.Emit(context.Background(), bus.Event{Type: bus.EvtModuleStatus}); !errors.Is(err, bus.ErrClosed) {
		t.Errorf("Emit after Shutdown = %v, want ErrClosed", err)
	}
	if err := b.Shutdown(ctx); err != nil {
		t.Errorf("second Shutdown: %v", err)
	}
}

func TestShutdownGivesUpWhenContextEnds(t *testing.T) {
	defer testutil.Pending(t)
	b := bus.New()
	release := make(chan struct{})
	defer close(release)
	b.SubscribeWorkers(bus.EvtModuleStatus, bus.WorkerOptions{ModuleID: "stuck"}, func(context.Context, bus.Event) error {
		<-release
		return nil
	})
	if err := b.Emit(context.Background(), bus.Event{Type: bus.EvtModuleStatus}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := b.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown = %v, want DeadlineExceeded", err)
	}
}

func TestDeduper(t *testing.T) {
	defer testutil.Pending(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := bus.NewDeduper(10*time.Minute, 2, func() time.Time { return now })
	check := func(typ bus.EventType, key string, want bool) {
		t.Helper()
		if got := d.Seen(typ, key); got != want {
			t.Errorf("Seen(%s, %q) = %v, want %v", typ, key, got, want)
		}
	}

	check(bus.EvtEntityDiscovered, "a", false)
	check(bus.EvtEntityDiscovered, "a", true)
	check(bus.EvtTechFingerprinted, "a", false) // the type is part of the pair
	check(bus.EvtEntityDiscovered, "", false)
	check(bus.EvtEntityDiscovered, "", false) // an empty key never repeats

	now = now.Add(9 * time.Minute)
	check(bus.EvtEntityDiscovered, "a", true)
	now = now.Add(2 * time.Minute) // 11 minutes after the first sighting
	check(bus.EvtEntityDiscovered, "a", false)

	check(bus.EvtEntityDiscovered, "b", false)
	check(bus.EvtEntityDiscovered, "c", false) // full: "a" is the oldest
	check(bus.EvtEntityDiscovered, "c", true)
	check(bus.EvtEntityDiscovered, "a", false)
}
