// Client code for all four pages (docs/api_and_ui_spec.md sections 3 and 4).
//
// Event data comes from untrusted targets. Render it with textContent or SVG text
// nodes, never with innerHTML.
//
// TODO:
//   - connect(): one EventSource on /api/events/stream per page.
//   - Update the open exposures badge on "exposure.detected".
//   - /: draw the graph, with pan, zoom, drag, and select. The spec puts this in
//     static/graph.js.
//   - /events: add rows as events arrive.
//   - /radar and /modules: send forms with fetch().
