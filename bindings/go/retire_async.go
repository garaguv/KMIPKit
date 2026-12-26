//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
)

// Retire is Client.Retire through the pool: it revokes the object id if it
// is Active (in KMIP 3.0, deactivates it, unless reason is a compromise),
// then destroys it, on a connection of the pool, and waits for
// the response to Destroy, or for the end of the context. The library sends
// the requests Client.Retire lists one after the other, on its own thread,
// each in a message of its own: a Batch cannot hold it.
//
// When the context ends, what was not sent yet is not sent (see AsyncPool): the
// object may be left revoked, or deactivated, and not destroyed. Retire called
// again goes on from there. With a kmipkit_c older than 1.4.0 the requests go on,
// and only their answer is dropped.
//
// Rust: `client.retire(id, reason).send().await`, on a client of
// `kmipkit::aio::Pool`.
func (p *AsyncPool) Retire(ctx context.Context, id ID, reason *Item, options ...RetireOption) (*DestroyResponse, error) {
	ctx, err := contextOf(ctx, p.ctx)
	if err != nil {
		return nil, err
	}
	told, err := retireArguments(nil, id, reason, options)
	if err != nil {
		return nil, err
	}
	response := &DestroyResponse{}
	pending := &Pending{Done: pendingChannel(nil), into: response, retire: true, ctx: ctx}
	err = p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		text := a.cText(id.Text)
		r := a.item(reason)
		if a.err != nil {
			return a.err
		}
		handle := p.handle(pending)
		var failure *C.kmip_error
		status := C.kmipkit_go_async_retire(pool, text, r, C.uint32_t(told.state),
			C.uintptr_t(handle), &failure)
		if status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := wait(ctx, pending); err != nil {
		return nil, err
	}
	return response, nil
}
