package web

import (
	"io"
	"net/http"
	"time"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// keepaliveInterval is how often an idle stream sends ": keepalive".
const keepaliveInterval = 15 * time.Second

// WriteSSE writes one Server-Sent Events frame: "id: <seq>", "event: <type>",
// "data: <the event as JSON>", and a blank line.
//
// Spec: docs/api_and_ui_spec.md section 3.
//
// TODO: json.Marshal gives one line, which the format needs. Do not indent it.
func WriteSSE(w io.Writer, seqID int64, evt bus.Event) error {
	panic(todo.NotImplemented("web.WriteSSE"))
}

// handleEventStream: GET /api/events/stream?types=a,b
//
// Spec: FR-WEB-03.
//
// TODO:
//   - Content-Type text/event-stream and Cache-Control no-cache. Flush with
//     http.NewResponseController.
//   - Subscribe before sending the headers, so that a client that sees them misses
//     nothing.
//   - The subscriber runs in the publisher's goroutine. Send to a buffered channel
//     and never block. A slow browser must not stall the bus (NFR-PERF-01).
//   - Get the id with store.EventSeq.
//   - Unsubscribe when r.Context() ends.
//   - Later: resume from the Last-Event-ID header with store.Events.
func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	panic(todo.NotImplemented("web.handleEventStream"))
}
