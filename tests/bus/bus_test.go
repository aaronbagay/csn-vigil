package bus_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"csn-vigil/internal/bus"
)

func domain(value string) bus.EntityDiscovered {
	return bus.EntityDiscovered{Kind: bus.KindDomain, Value: value, InScope: true}
}

func TestPublishRawFansOutToMatchingSubscribers(t *testing.T) {
	b := bus.New()
	var first, second, other, wildcard int
	b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) { first++ })
	b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) { second++ })
	b.SubscribeRaw(bus.EvtModuleError, func(context.Context, bus.Event) { other++ })
	b.SubscribeAll(func(context.Context, bus.Event) { wildcard++ })

	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered})

	if first != 1 || second != 1 {
		t.Errorf("matching subscribers got %d and %d events, want 1 each", first, second)
	}
	if other != 0 {
		t.Errorf("subscriber to another type got %d events, want 0", other)
	}
	if wildcard != 1 {
		t.Errorf("wildcard subscriber got %d events, want 1", wildcard)
	}
}

func TestSubscribeAllReceivesEveryType(t *testing.T) {
	b := bus.New()
	var got []bus.EventType
	b.SubscribeAll(func(_ context.Context, evt bus.Event) { got = append(got, evt.Type) })

	want := []bus.EventType{
		bus.EvtEntityDiscovered, bus.EvtTechFingerprinted, bus.EvtDependencyDiscovered,
		bus.EvtAdvisoryIngested, bus.EvtExposureDetected, bus.EvtModuleStatus, bus.EvtModuleError,
	}
	for _, typ := range want {
		b.PublishRaw(context.Background(), bus.Event{Type: typ})
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestPublishWithoutSubscribers(t *testing.T) {
	if err := bus.Publish(context.Background(), bus.New(), "ui", "c", 0, domain("example.com")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
}

func TestUnsubscribeStopsDeliveryAndIsIdempotent(t *testing.T) {
	b := bus.New()
	var removedTyped, removedAll, kept int
	unsubTyped := b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) { removedTyped++ })
	unsubAll := b.SubscribeAll(func(context.Context, bus.Event) { removedAll++ })
	b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) { kept++ })

	for range 2 {
		unsubTyped()
		unsubAll()
	}
	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered})

	if removedTyped != 0 || removedAll != 0 {
		t.Errorf("removed handlers ran: typed=%d all=%d", removedTyped, removedAll)
	}
	if kept != 1 {
		t.Errorf("remaining handler got %d events, want 1", kept)
	}
}

func TestPublishRawTimestamp(t *testing.T) {
	b := bus.New()
	var got time.Time
	b.SubscribeAll(func(_ context.Context, evt bus.Event) { got = evt.Timestamp })

	before := time.Now()
	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtModuleStatus})
	if got.Before(before.Add(-time.Second)) || got.After(time.Now().Add(time.Second)) || got.Location() != time.UTC {
		t.Errorf("zero timestamp became %v, want the current time in UTC", got)
	}

	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtModuleStatus, Timestamp: fixed})
	if !got.Equal(fixed) {
		t.Errorf("timestamp = %v, want the caller's %v", got, fixed)
	}
}

// Handlers run after the lock is released, so they may use the bus themselves.
func TestHandlersCanReenterTheBus(t *testing.T) {
	b := bus.New()
	var statuses int
	b.SubscribeRaw(bus.EvtModuleStatus, func(context.Context, bus.Event) { statuses++ })
	var unsub func()
	unsub = b.SubscribeRaw(bus.EvtEntityDiscovered, func(ctx context.Context, _ bus.Event) {
		b.PublishRaw(ctx, bus.Event{Type: bus.EvtModuleStatus})
		b.SubscribeAll(func(context.Context, bus.Event) {})
		unsub()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered})
		b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock: a handler could not use the bus")
	}
	if statuses != 1 {
		t.Errorf("nested publish ran %d times, want 1 (the handler unsubscribed itself)", statuses)
	}
}

func TestPublishDeliversTypedPayloadAndEnvelope(t *testing.T) {
	b := bus.New()
	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "kept")
	want := domain("example.com")
	calls := 0
	bus.Subscribe(b, bus.EvtEntityDiscovered, func(ctx context.Context, evt bus.Event, got bus.EntityDiscovered) {
		calls++
		if got.Kind != want.Kind || got.Value != want.Value || !got.InScope {
			t.Errorf("payload = %+v, want %+v", got, want)
		}
		if evt.Source != "ui" || evt.CorrelationID != "corr" || evt.Depth != 2 {
			t.Errorf("envelope = %+v", evt)
		}
		if ctx.Value(ctxKey{}) != "kept" {
			t.Error("the publisher's context was not passed on")
		}
	})
	if err := bus.Publish(ctx, b, "ui", "corr", 2, want); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if calls != 1 {
		t.Errorf("handler ran %d times, want 1", calls)
	}
}

func TestPublishRejectsBadPayloadWithoutDelivering(t *testing.T) {
	b := bus.New()
	calls := 0
	b.SubscribeAll(func(context.Context, bus.Event) { calls++ })

	if err := bus.Publish(context.Background(), b, "ui", "c", 0, domain("")); err == nil {
		t.Error("invalid payload: want an error")
	}
	// JSON cannot hold NaN, so this passes Validate and fails to marshal.
	nan := bus.AdvisoryIngested{AdvisoryID: "A", Source: "osv", Title: "T", CVSSScore: math.NaN()}
	if err := bus.Publish(context.Background(), b, "ti.osv", "c", 0, nan); err == nil {
		t.Error("payload that cannot be marshalled: want an error")
	}
	if calls != 0 {
		t.Errorf("rejected payloads were delivered %d times", calls)
	}
}

func TestTypedSubscribeSkipsMalformedJSON(t *testing.T) {
	b := bus.New()
	calls := 0
	unsub := bus.Subscribe(b, bus.EvtEntityDiscovered, func(context.Context, bus.Event, bus.EntityDiscovered) { calls++ })

	for _, payload := range []string{`{`, `"text"`, `{"value": 7}`} {
		b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered, Payload: json.RawMessage(payload)})
	}
	if calls != 0 {
		t.Errorf("handler ran %d times on malformed payloads, want 0", calls)
	}

	unsub()
	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered, Payload: json.RawMessage(`{}`)})
	if calls != 0 {
		t.Error("handler ran after unsubscribe")
	}
}

func TestTypedSubscribeSkipsOtherPayloadTypes(t *testing.T) {
	b := bus.New()
	mismatched, matched := 0, 0
	bus.Subscribe(b, bus.EvtEntityDiscovered, func(context.Context, bus.Event, bus.TechFingerprinted) { mismatched++ })
	bus.Subscribe(b, bus.EvtEntityDiscovered, func(context.Context, bus.Event, *bus.EntityDiscovered) { matched++ })
	if err := bus.Publish(context.Background(), b, "ui", "c", 0, domain("example.com")); err != nil {
		t.Fatal(err)
	}
	if mismatched != 0 {
		t.Error("a handler for another payload type ran with an empty payload")
	}
	if matched != 1 {
		t.Errorf("handler with a pointer payload ran %d times, want 1", matched)
	}
	// JSON null leaves a pointer payload nil, so there is nothing to handle.
	b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered, Payload: json.RawMessage(`null`)})
	if matched != 1 {
		t.Error("handler ran on a null payload")
	}
}

// Most useful with -race.
func TestConcurrentPublishAndSubscribe(t *testing.T) {
	b := bus.New()
	var steady atomic.Int64
	b.SubscribeAll(func(context.Context, bus.Event) { steady.Add(1) })

	const publishers, each = 8, 200
	var wg sync.WaitGroup
	for range publishers {
		wg.Go(func() {
			for range each {
				b.PublishRaw(context.Background(), bus.Event{Type: bus.EvtEntityDiscovered})
			}
		})
		wg.Go(func() {
			for range each {
				b.SubscribeRaw(bus.EvtEntityDiscovered, func(context.Context, bus.Event) {})()
			}
		})
	}
	wg.Wait()
	if got := steady.Load(); got != publishers*each {
		t.Errorf("steady subscriber got %d events, want %d", got, publishers*each)
	}
}
