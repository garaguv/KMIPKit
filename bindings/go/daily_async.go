//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"unsafe"
)

// PostQuantumReadiness is Client.PostQuantumReadiness through the pool, for the connection
// that is used: it waits for the answer, or for the end of the context (then the request is
// abandoned: see AsyncPool). From 2.0.0 on.
func (p *AsyncPool) PostQuantumReadiness(ctx context.Context) (PostQuantumReadiness, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return PostQuantumReadiness{}, err
	}
	readiness := &PostQuantumReadiness{}
	pending := &Pending{Done: pendingChannel(nil), readiness: true, ctx: ctx, read: func(lent unsafe.Pointer) {
		*readiness = readReadiness((*C.kmip_readiness)(lent))
	}}
	err = p.with(func(pool *C.kmip_async_pool) error {
		handle := p.handle(pending)
		var failure *C.kmip_error
		status := C.kmipkit_go_async_post_quantum_readiness(pool, C.uintptr_t(handle), &failure)
		if status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return PostQuantumReadiness{}, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return PostQuantumReadiness{}, err
	}
	return *readiness, nil
}
