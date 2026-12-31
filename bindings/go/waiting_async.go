//go:build !kmipkit_no_async

package kmipkit

/*
#include "shim.h"
*/
import "C"

import (
	"context"
	"time"
)

// WaitFor is Client.WaitFor through the pool: each Poll takes a connection, and
// gives it back before the pause. The end of ctx cuts a Poll under way too. From
// 2.0.0 on.
func (p *AsyncPool) WaitFor(ctx context.Context, value []byte, upTo time.Duration, options ...WaitOption) (*PollResponse, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, stoppedBy(ctx, err, value)
	}
	told, polled := waitTold(options), &PollResponse{}
	pending := &Pending{Request: &PollRequest{}, Done: pendingChannel(nil), into: polled, ctx: ctx}
	pending, err = p.startRaw(pending, told.call, func(pool *C.kmip_async_pool, a *arena) rawSend {
		given, wait := a.bytes(value), told.write(a, upTo)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_wait_for(pool, given.data, given.len, wait, call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return polled, nil
}
