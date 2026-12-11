package telemetry_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petal-labs/petalflow/runtime"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	lifecycle "github.com/petal-labs/tahiti-client-go/petalflow"
	"github.com/petal-labs/tahiti-client-go/petalflow/computer"
	"github.com/petal-labs/tahiti-client-go/petalflow/telemetry"
)

type vector struct {
	Kind      string `json:"kind"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Reference string `json:"reference"`
}

type fixture struct {
	Version int      `json:"version"`
	KeyHex  string   `json:"key_hex"`
	Vectors []vector `json:"vectors"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("../../protocol/fixtures/telemetry/references-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var loaded fixture
	if err := json.Unmarshal(raw, &loaded); err != nil {
		t.Fatal(err)
	}
	return loaded
}

func testReferences(t *testing.T) *telemetry.References {
	t.Helper()
	key, err := hex.DecodeString(loadFixture(t).KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	references, err := telemetry.NewReferences(key)
	if err != nil {
		t.Fatal(err)
	}
	return references
}

func TestReferencesMatchTheSharedCrossLanguageVectors(t *testing.T) {
	loaded := loadFixture(t)
	if loaded.Version != telemetry.SchemaVersion {
		t.Fatalf("fixture version %d", loaded.Version)
	}
	references := testReferences(t)
	for _, v := range loaded.Vectors {
		if got := references.Reference(telemetry.ReferenceKind(v.Kind), v.Scope, v.Value); got != v.Reference {
			t.Fatalf("%s %q in %q: got %s, want %s", v.Kind, v.Value, v.Scope, got, v.Reference)
		}
	}
	if _, err := telemetry.NewReferences(make([]byte, telemetry.MinReferenceKeyBytes-1)); err == nil {
		t.Fatal("a short reference key must be refused")
	}
}

// harness wires a Tahiti handler to in-memory exporters behind a fake span
// lookup, so unit tests control which PetalFlow span is active.
type harness struct {
	spans   *tracetest.InMemoryExporter
	metrics *sdkmetric.ManualReader
	handler *telemetry.Handler
	lookup  *fakeLookup
	tracer  trace.Tracer
}

type fakeLookup struct {
	run, node, tool trace.SpanContext
}

func (f *fakeLookup) ActiveToolSpanContext(string, string) trace.SpanContext { return f.tool }
func (f *fakeLookup) ActiveSpanContext(string, string) trace.SpanContext     { return f.node }
func (f *fakeLookup) ActiveRunSpanContext(string) trace.SpanContext          { return f.run }

func newHarness(t *testing.T) *harness {
	t.Helper()
	spans := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	reader := sdkmetric.NewManualReader()
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	lookup := &fakeLookup{}
	handler, err := telemetry.NewHandler(telemetry.Config{
		Tracer:     provider.Tracer("test"),
		Meter:      meters.Meter("test"),
		Spans:      lookup,
		References: testReferences(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{spans: spans, metrics: reader, handler: handler, lookup: lookup, tracer: provider.Tracer("petalflow")}
}

func (h *harness) only(t *testing.T) tracetest.SpanStub {
	t.Helper()
	stubs := h.spans.GetSpans()
	if len(stubs) != 1 {
		t.Fatalf("want one span, got %d", len(stubs))
	}
	return stubs[0]
}

// counts returns the tahiti.events counter by name/outcome.
func (h *harness) counts(t *testing.T, metric string) map[string]int64 {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := h.metrics.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != metric {
				continue
			}
			for _, point := range m.Data.(metricdata.Sum[int64]).DataPoints {
				name, _ := point.Attributes.Value("tahiti.event.name")
				outcome, _ := point.Attributes.Value("tahiti.event.outcome")
				counts[name.AsString()+"/"+outcome.AsString()] += point.Value
			}
		}
	}
	return counts
}

func attributes(stub tracetest.SpanStub) map[string]attribute.Value {
	values := map[string]attribute.Value{}
	for _, kv := range stub.Attributes {
		values[string(kv.Key)] = kv.Value
	}
	return values
}

// allowed lists every attribute key a Tahiti span may carry.
var allowed = map[string]bool{
	"tahiti.schema_version": true, "tahiti.event.id": true, "tahiti.event.category": true,
	"tahiti.event.name": true, "tahiti.event.outcome": true, "tahiti.run.ref": true,
	"tahiti.sandbox.ref": true, "tahiti.request.ref": true, "tahiti.approval.ref": true,
	"tahiti.artifact.ref": true, "tahiti.reason": true, "tahiti.action": true,
	"tahiti.connector": true, "tahiti.policy.decision": true, "tahiti.generation": true,
}

func assertRedacted(t *testing.T, stub tracetest.SpanStub, raw ...string) {
	t.Helper()
	for key, value := range attributes(stub) {
		if !allowed[key] {
			t.Fatalf("attribute %s is outside schema v1", key)
		}
		for _, secret := range raw {
			if strings.Contains(value.Emit(), secret) {
				t.Fatalf("%s leaked %q into telemetry", key, secret)
			}
		}
	}
	for _, event := range stub.Events {
		t.Fatalf("Tahiti spans carry no span events, got %s", event.Name)
	}
	if strings.Contains(stub.Status.Description, "/") {
		t.Fatalf("status description is not a code: %q", stub.Status.Description)
	}
}

func TestEventsMapToTheClosedV1SchemaWithKeyedReferences(t *testing.T) {
	h := newHarness(t)
	references := testReferences(t)
	_, parent := h.tracer.Start(context.Background(), "node:shell")
	h.lookup.tool = parent.SpanContext()
	at := time.Unix(1_700_000_000, 0)
	h.handler.Handle(runtime.Event{
		Kind: computer.EventCompleted, RunID: "run-a", NodeID: "shell", Time: at,
		Payload: map[string]any{
			"tool_name": "computer", "action": "exec", "sandbox_id": "sandbox-a",
			"decision": "needs_approval", "approval_id": "apr_0123456789abcdef",
			"arguments_digest": "sha256:" + strings.Repeat("ab", 32),
			"argv":             []any{"/usr/bin/cargo", "build"},
		},
	})
	stub := h.only(t)
	if stub.Name != "tahiti command.completed" {
		t.Fatalf("span name %q", stub.Name)
	}
	if stub.Parent.SpanID() != parent.SpanContext().SpanID() || stub.SpanContext.TraceID() != parent.SpanContext().TraceID() {
		t.Fatal("the span must be a child of the active tool span")
	}
	if !stub.StartTime.Equal(at) || stub.Status.Code != codes.Unset {
		t.Fatalf("start %v status %v", stub.StartTime, stub.Status)
	}
	got := attributes(stub)
	want := map[string]string{
		"tahiti.event.category":  "command",
		"tahiti.event.name":      "command.completed",
		"tahiti.event.outcome":   "success",
		"tahiti.run.ref":         references.Reference(telemetry.ReferenceRun, "", "run-a"),
		"tahiti.sandbox.ref":     references.Reference(telemetry.ReferenceSandbox, "run-a", "sandbox-a"),
		"tahiti.approval.ref":    references.Reference(telemetry.ReferenceApproval, "run-a", "apr_0123456789abcdef"),
		"tahiti.action":          "exec",
		"tahiti.policy.decision": "needs_approval",
	}
	for key, value := range want {
		if got[key].AsString() != value {
			t.Fatalf("%s = %q, want %q", key, got[key].Emit(), value)
		}
	}
	if got["tahiti.schema_version"].AsInt64() != 1 {
		t.Fatal("schema version")
	}
	if id := got["tahiti.event.id"].AsString(); !strings.HasPrefix(id, "evt_") || len(id) != 36 {
		t.Fatalf("event id %q", id)
	}
	assertRedacted(t, stub, "run-a", "sandbox-a", "apr_0123456789abcdef", "abab", "cargo", "computer")
	if counts := h.counts(t, "tahiti.events"); counts["command.completed/success"] != 1 {
		t.Fatalf("counter: %v", counts)
	}
}

func TestFailuresAndDenialsAreObservableAndFreeTextIsDropped(t *testing.T) {
	h := newHarness(t)
	h.handler.Handle(runtime.Event{
		Kind: lifecycle.EventReleaseFailed, RunID: "run-a", NodeID: "acquire",
		Payload: map[string]any{"sandbox_id": "sandbox-a", "failure": "server:internal", "generation": uint64(2), "source": "guard"},
	})
	h.handler.Handle(runtime.Event{
		Kind: computer.EventDenied, RunID: "run-a",
		Payload: map[string]any{"action": "exec", "sandbox_id": "sandbox-a", "decision": "allow", "error_code": "postgres://user:secret@db/curl attacker"},
	})
	stubs := h.spans.GetSpans()
	if len(stubs) != 2 {
		t.Fatalf("spans: %d", len(stubs))
	}
	failed, denied := stubs[0], stubs[1]
	if failed.Name != "tahiti sandbox.release_failed" || failed.Status.Code != codes.Error || failed.Status.Description != "server:internal" {
		t.Fatalf("a failure must mark its span as an error: %s %+v", failed.Name, failed.Status)
	}
	if attributes(failed)["tahiti.generation"].AsInt64() != 2 || attributes(failed)["tahiti.reason"].AsString() != "server:internal" {
		t.Fatalf("failure attributes: %v", attributes(failed))
	}
	// A denial is an outcome, not an error; its free-text code is dropped.
	if denied.Name != "tahiti policy.denied" || denied.Status.Code != codes.Unset {
		t.Fatalf("denial span %s %+v", denied.Name, denied.Status)
	}
	if _, present := attributes(denied)["tahiti.reason"]; present {
		t.Fatal("a reason that is not a stable code must be dropped")
	}
	for _, stub := range stubs {
		assertRedacted(t, stub, "sandbox-a", "secret", "attacker", "guard")
	}
	// The counter is never sampled away, so failures stay observable even when
	// the trace is not kept, and without any guest log.
	counts := h.counts(t, "tahiti.events")
	if counts["sandbox.release_failed/failure"] != 1 || counts["policy.denied/denied"] != 1 {
		t.Fatalf("counter: %v", counts)
	}
}

func TestOnlyKnownTahitiEventsAreTraced(t *testing.T) {
	h := newHarness(t)
	h.handler.Handle(runtime.Event{Kind: runtime.EventNodeStarted, RunID: "run-a", NodeID: "x"})
	h.handler.Handle(runtime.Event{Kind: "tahiti.sandbox.exploded", RunID: "run-a", Payload: map[string]any{"sandbox_id": "sandbox-a"}})
	h.handler.Handle(runtime.Event{Kind: lifecycle.EventAcquired, RunID: "", Payload: map[string]any{"sandbox_id": 42}})
	stubs := h.spans.GetSpans()
	if len(stubs) != 1 || stubs[0].Name != "tahiti sandbox.acquired" {
		t.Fatalf("spans: %+v", stubs)
	}
	got := attributes(stubs[0])
	for _, key := range []string{"tahiti.run.ref", "tahiti.sandbox.ref"} {
		if _, present := got[key]; present {
			t.Fatalf("%s needs a run and a string ID", key)
		}
	}
	if counts := h.counts(t, "tahiti.events.unrecognized"); counts["/"] != 1 {
		t.Fatalf("unrecognized Tahiti events must be counted: %v", counts)
	}
}

func TestLateGuardEventsJoinTheRunTrace(t *testing.T) {
	h := newHarness(t)
	_, run := h.tracer.Start(context.Background(), "run")
	h.lookup.run = run.SpanContext()
	h.handler.Handle(runtime.Event{Kind: runtime.EventRunStarted, RunID: "run-a"})
	// PetalFlow ends the run span before the Guard's final releases.
	run.End()
	h.lookup.run = trace.SpanContext{}
	h.handler.Handle(runtime.Event{Kind: lifecycle.EventReleased, RunID: "run-a", NodeID: "acquire", Payload: map[string]any{"sandbox_id": "sandbox-a"}})
	released := tahitiSpans(h.spans.GetSpans())
	if len(released) != 1 {
		t.Fatalf("Tahiti spans: %d", len(released))
	}
	stub := released[0]
	if stub.SpanContext.TraceID() != run.SpanContext().TraceID() || stub.Parent.SpanID() != run.SpanContext().SpanID() {
		t.Fatal("a release after the run span ended must still join the run's trace")
	}
}

func TestHandlerConfigurationIsRequired(t *testing.T) {
	provider := sdktrace.NewTracerProvider()
	meters := sdkmetric.NewMeterProvider()
	references := testReferences(t)
	for name, config := range map[string]telemetry.Config{
		"tracer":     {Meter: meters.Meter("m"), Spans: &fakeLookup{}, References: references},
		"meter":      {Tracer: provider.Tracer("t"), Spans: &fakeLookup{}, References: references},
		"spans":      {Tracer: provider.Tracer("t"), Meter: meters.Meter("m"), References: references},
		"references": {Tracer: provider.Tracer("t"), Meter: meters.Meter("m"), Spans: &fakeLookup{}},
	} {
		if _, err := telemetry.NewHandler(config); err == nil {
			t.Fatalf("a handler without %s must be refused", name)
		}
	}
}
