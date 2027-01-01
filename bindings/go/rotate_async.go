//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import "context"

// RotateKey is Client.RotateKey through a connection of the pool. When ctx ends no other
// request is sent, and if the Re-key had been sent the error has Values.Interrupted, and
// its text says how to know whether there is a new key. From 2.0.0 on.
func (p *AsyncPool) RotateKey(ctx context.Context, key ID, options *CallOptions) (*RotatedKey, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	rotated := &RotatedKey{}
	pending := &Pending{Done: pendingChannel(nil), read: rotated.read, ctx: ctx}
	pending, err = p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		old := a.idPointer(key)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_rotate_key(pool, old, call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return rotated, nil
}
