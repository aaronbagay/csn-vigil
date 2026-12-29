package bus

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

type HandlerFunc func(ctx context.Context, evt Event)

type Bus struct {
	mu     sync.RWMutex
	nextID atomic.Uint64
	routes map[EventType]map[uint64]HandlerFunc
	all    map[uint64]HandlerFunc
}

func New() *Bus {
	return &Bus{
		routes: make(map[EventType]map[uint64]HandlerFunc),
		all:    make(map[uint64]HandlerFunc),
	}
}

// SubscribeRaw registers an untyped handler for a specific EventType.
func (b *Bus) SubscribeRaw(eventType EventType, fn HandlerFunc) (unsubscribe func()) {
	id := b.nextID.Add(1)

	b.mu.Lock()
	if b.routes[eventType] == nil {
		b.routes[eventType] = make(map[uint64]HandlerFunc)
	}
	b.routes[eventType][id] = fn
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.routes[eventType]; ok {
			delete(subs, id)
			if len(subs) == 0 {
				delete(b.routes, eventType)
			}
		}
	}
}

// SubscribeAll registers a wildcard handler that receives every EventType.
func (b *Bus) SubscribeAll(fn HandlerFunc) (unsubscribe func()) {
	id := b.nextID.Add(1)

	b.mu.Lock()
	b.all[id] = fn
	b.mu.Unlock()

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.all, id)
	}
}

// PublishRaw routes an Event envelope to matching EventType and wildcard subscribers.
func (b *Bus) PublishRaw(ctx context.Context, evt Event) {
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now().UTC()
	}

	// Snapshot handlers under RLock and invoke after RUnlock so handlers can
	// safely call Publish or Unsubscribe without deadlocking.
	b.mu.RLock()
	handlers := make([]HandlerFunc, 0, len(b.routes[evt.Type])+len(b.all))
	for _, fn := range b.routes[evt.Type] {
		handlers = append(handlers, fn)
	}
	for _, fn := range b.all {
		handlers = append(handlers, fn)
	}
	b.mu.RUnlock()

	for _, fn := range handlers {
		fn(ctx, evt)
	}
}

// Subscribe registers a typed handler for events whose payload decodes into T.
// Events are skipped if their payload is malformed or null, or if T is the
// payload of a different EventType.
func Subscribe[T EventPayload](b *Bus, eventType EventType, fn func(context.Context, Event, T)) (unsubscribe func()) {
	return b.SubscribeRaw(eventType, func(ctx context.Context, evt Event) {
		if string(bytes.TrimSpace(evt.Payload)) == "null" {
			return
		}
		var payload T
		if err := json.Unmarshal(evt.Payload, &payload); err != nil {
			return
		}
		// JSON ignores unknown fields, so another type's payload decodes into an
		// empty T without an error.
		if payload.EventType() != evt.Type {
			return
		}
		fn(ctx, evt, payload)
	})
}

// Publish validates a typed EventPayload, wraps it in an Event envelope, and routes it.
func Publish[T EventPayload](ctx context.Context, b *Bus, source, correlationID string, depth int, payload T) error {
	evt, err := NewEvent(source, correlationID, depth, payload)
	if err != nil {
		return err
	}
	b.PublishRaw(ctx, evt)
	return nil
}


