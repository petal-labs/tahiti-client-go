// Package telemetry maps Tahiti events from PetalFlow runs into
// OpenTelemetry spans and metrics under Tahiti telemetry schema v1.
//
// Spans are metadata only: a closed event name, an outcome, stable codes,
// and keyed references (see References). They never carry tenant,
// workspace, lease, raw IDs, arguments, paths, file content, argument
// digests, or error text. The authoritative record stays in Tahiti's
// external, tenant-scoped audit; telemetry is derived and best effort.
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/petal-labs/petalflow/runtime"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const defaultMaxRuns = 1024

// SpanLookup finds PetalFlow's active spans. PetalFlow's
// *otel.TracingHandler implements it.
type SpanLookup interface {
	ActiveToolSpanContext(runID, nodeID string) trace.SpanContext
	ActiveSpanContext(runID, nodeID string) trace.SpanContext
	ActiveRunSpanContext(runID string) trace.SpanContext
}

// Config configures a Handler. Every field but MaxRuns is required.
type Config struct {
	Tracer     trace.Tracer
	Meter      metric.Meter
	Spans      SpanLookup
	References *References
	// MaxRuns bounds how many run span contexts are remembered for events
	// that arrive after PetalFlow ends the run span; 0 means 1024.
	MaxRuns int
}

// Handler turns Tahiti events into one zero-duration span each, as a child
// of the PetalFlow tool, node, or run span they belong to, and counts every
// event in the tahiti.events counter.
//
// Register it after PetalFlow's TracingHandler on the same event stream, so
// the PetalFlow span exists when the Tahiti event arrives. Handle is safe
// for concurrent use.
type Handler struct {
	tracer       trace.Tracer
	spans        SpanLookup
	references   *References
	events       metric.Int64Counter
	unrecognized metric.Int64Counter

	mu      sync.Mutex
	maxRuns int
	runs    map[string]trace.SpanContext
	order   []string
}

// NewHandler validates the configuration and creates a handler.
func NewHandler(config Config) (*Handler, error) {
	if config.Tracer == nil || config.Meter == nil || config.Spans == nil || config.References == nil {
		return nil, errors.New("tahiti telemetry needs a tracer, meter, span lookup, and references")
	}
	events, err := config.Meter.Int64Counter("tahiti.events",
		metric.WithUnit("{event}"),
		metric.WithDescription("Tahiti events by category, name, and outcome; never sampled"))
	if err != nil {
		return nil, err
	}
	unrecognized, err := config.Meter.Int64Counter("tahiti.events.unrecognized",
		metric.WithUnit("{event}"),
		metric.WithDescription("Tahiti events outside schema v1, which are not traced"))
	if err != nil {
		return nil, err
	}
	maxRuns := config.MaxRuns
	if maxRuns <= 0 {
		maxRuns = defaultMaxRuns
	}
	return &Handler{
		tracer: config.Tracer, spans: config.Spans, references: config.References,
		events: events, unrecognized: unrecognized,
		maxRuns: maxRuns, runs: map[string]trace.SpanContext{},
	}, nil
}

// Handle implements runtime.EventHandler.
func (h *Handler) Handle(event runtime.Event) {
	switch event.Kind {
	case runtime.EventRunStarted, runtime.EventRunResumed:
		h.remember(event.RunID)
		return
	}
	if !strings.HasPrefix(string(event.Kind), "tahiti.") {
		return
	}
	mapped, known := mappings[event.Kind]
	if !known {
		// Never trace what the schema cannot redact; count it instead.
		h.unrecognized.Add(context.Background(), 1)
		return
	}
	result := outcome(mapped.name)
	h.events.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String(AttrCategory, mapped.category),
		attribute.String(AttrName, mapped.name),
		attribute.String(AttrOutcome, result),
	))
	id, err := eventID()
	if err != nil {
		return
	}
	attributes := append([]attribute.KeyValue{
		attribute.Int(AttrSchemaVersion, SchemaVersion),
		attribute.String(AttrEventID, id),
		attribute.String(AttrCategory, mapped.category),
		attribute.String(AttrName, mapped.name),
		attribute.String(AttrOutcome, result),
	}, h.payload(event)...)
	at := event.Time
	if at.IsZero() {
		at = time.Now()
	}
	ctx := trace.ContextWithSpanContext(context.Background(), h.parent(event))
	_, span := h.tracer.Start(ctx, "tahiti "+mapped.name,
		trace.WithTimestamp(at), trace.WithAttributes(attributes...))
	if result == OutcomeFailure {
		reason, _ := code(event.Payload[reasonKey(event.Kind)])
		span.SetStatus(codes.Error, reason)
	}
	span.End(trace.WithTimestamp(at))
}

// payload copies only the allowlisted payload fields, each validated.
func (h *Handler) payload(event runtime.Event) []attribute.KeyValue {
	var attributes []attribute.KeyValue
	if event.RunID == "" {
		return attributes
	}
	attributes = append(attributes, attribute.String(AttrRunRef, h.references.Reference(ReferenceRun, "", event.RunID)))
	if sandbox, ok := identifier(event.Payload["sandbox_id"]); ok {
		attributes = append(attributes, attribute.String(AttrSandboxRef, h.references.Reference(ReferenceSandbox, event.RunID, sandbox)))
	}
	if approval, ok := identifier(event.Payload["approval_id"]); ok {
		attributes = append(attributes, attribute.String(AttrApprovalRef, h.references.Reference(ReferenceApproval, event.RunID, approval)))
	}
	if reason, ok := code(event.Payload[reasonKey(event.Kind)]); ok {
		attributes = append(attributes, attribute.String(AttrReason, reason))
	}
	if action, ok := code(event.Payload["action"]); ok {
		attributes = append(attributes, attribute.String(AttrAction, action))
	}
	if decision, ok := code(event.Payload["decision"]); ok {
		attributes = append(attributes, attribute.String(AttrPolicyDecision, decision))
	}
	if generation, ok := event.Payload["generation"].(uint64); ok && generation <= 1<<53 {
		attributes = append(attributes, attribute.Int64(AttrGeneration, int64(generation)))
	}
	return attributes
}

// reasonKey is the payload key that carries an event's stable reason.
func reasonKey(kind runtime.EventKind) string {
	if strings.HasPrefix(string(kind), "tahiti.computer.") {
		return "error_code"
	}
	return "failure"
}

// parent is the innermost active PetalFlow span: the tool span, the node
// span, or the run span, falling back to the run span remembered at its
// start for events the Guard emits after PetalFlow ends the run.
func (h *Handler) parent(event runtime.Event) trace.SpanContext {
	if event.NodeID != "" {
		if span := h.spans.ActiveToolSpanContext(event.RunID, event.NodeID); span.IsValid() {
			return span
		}
		if span := h.spans.ActiveSpanContext(event.RunID, event.NodeID); span.IsValid() {
			return span
		}
	}
	if span := h.spans.ActiveRunSpanContext(event.RunID); span.IsValid() {
		return span
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.runs[event.RunID]
}

// remember keeps a run's span context, evicting the oldest beyond MaxRuns.
func (h *Handler) remember(runID string) {
	span := h.spans.ActiveRunSpanContext(runID)
	if runID == "" || !span.IsValid() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, known := h.runs[runID]; !known {
		h.order = append(h.order, runID)
	}
	h.runs[runID] = span
	for len(h.order) > h.maxRuns {
		delete(h.runs, h.order[0])
		h.order = h.order[1:]
	}
}

func eventID() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return "evt_" + hex.EncodeToString(random), nil
}
