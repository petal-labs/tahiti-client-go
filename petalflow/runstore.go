package lifecycle

import (
	"context"
	"errors"

	"github.com/petal-labs/petalflow/runtime"
)

// fencedRuns guards a run's PetalFlow RunStore by worker generation.
// PetalFlow's store has no compare-and-swap, so without it a worker that
// crashed, was superseded by a resume, and then woke up could write its
// stale checkpoint or failure over the resumed run's record, making a
// settled run resumable again. Every write first checks that this
// generation still owns the run; reads pass through.
//
// The check and the write are two steps, because the underlying store
// offers no conditional write. A store with a conditional update keyed on
// the binding generation closes that window.
type fencedRuns struct {
	store      runtime.RunStore
	bindings   BindingStore
	runID      string
	generation uint64
}

// fenceRuns wraps the run store of opts, if any, for one generation.
func fenceRuns(opts *runtime.RunOptions, bindings BindingStore, runID string, generation uint64) {
	if opts.RunStore == nil {
		return
	}
	fenced := fencedRuns{store: opts.RunStore, bindings: bindings, runID: runID, generation: generation}
	if _, ok := opts.RunStore.(runtime.PendingActionCompleter); ok {
		opts.RunStore = fencedCompleter{fenced}
		return
	}
	opts.RunStore = fenced
}

// owns fails unless record belongs to this run and this generation still
// owns it. An unreadable binding fails closed.
func (f fencedRuns) owns(ctx context.Context, runID string) error {
	if runID != f.runID {
		return errors.New("a guarded run store accepts only its own run")
	}
	binding, err := f.bindings.Load(ctx, f.runID)
	if err != nil {
		return err
	}
	if binding.Generation != f.generation {
		return ErrSuperseded
	}
	return nil
}

func (f fencedRuns) Create(ctx context.Context, record *runtime.RunRecord) error {
	if record == nil {
		return errors.New("run record is required")
	}
	if err := f.owns(ctx, record.ID); err != nil {
		return err
	}
	return f.store.Create(ctx, record)
}

func (f fencedRuns) Get(ctx context.Context, runID string) (*runtime.RunRecord, error) {
	return f.store.Get(ctx, runID)
}

func (f fencedRuns) Update(ctx context.Context, record *runtime.RunRecord) error {
	if record == nil {
		return errors.New("run record is required")
	}
	if err := f.owns(ctx, record.ID); err != nil {
		return err
	}
	return f.store.Update(ctx, record)
}

func (f fencedRuns) Cancel(ctx context.Context, runID string) error {
	if err := f.owns(ctx, runID); err != nil {
		return err
	}
	return f.store.Cancel(ctx, runID)
}

// fencedCompleter keeps a store's exactly-once pending-action completion,
// fenced like every other write.
type fencedCompleter struct{ fencedRuns }

func (f fencedCompleter) CompletePendingAction(ctx context.Context, runID, actionID string, response any) (*runtime.RunRecord, error) {
	if err := f.owns(ctx, runID); err != nil {
		return nil, err
	}
	return f.store.(runtime.PendingActionCompleter).CompletePendingAction(ctx, runID, actionID, response)
}
