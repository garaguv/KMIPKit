//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import "context"

// PlanPurge is Client.PlanPurge through a connection of the pool: it changes nothing.
// From 2.0.0 on.
func (p *AsyncPool) PlanPurge(ctx context.Context, id ID, reason ItemSource, options *CallOptions) (*PurgePlan, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	plan, given := &PurgePlan{}, itemOf(reason)
	pending := &Pending{Done: pendingChannel(nil), read: plan.read, ctx: ctx}
	pending, err = p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		named, why := a.idPointer(id), a.item(given)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_plan_purge(pool, named, why, call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return plan, nil
}

// Purge is Client.Purge through a connection of the pool: it destroys the object of plan
// FOR EVER. Read there what it cannot guarantee. When ctx ends no other step is sent, and
// what was done stays done: make another plan, which says it. From 2.0.0 on.
func (p *AsyncPool) Purge(ctx context.Context, plan *PurgePlan, options *CallOptions) (*Purged, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	purged := &Purged{}
	pending := &Pending{Done: pendingChannel(nil), read: purged.read, ctx: ctx}
	pending, err = p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		told := plan.write(a)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_purge(pool, told, call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return purged, nil
}
