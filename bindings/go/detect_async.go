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

// DetectProfile is Client.DetectProfile through the pool: it asks the
// server what it is (Query with Query Server Information) on a connection
// of the pool, and which profile the library has for it, and waits for the
// answer, or for the end of the context (then the request goes on and its
// answer is dropped). Only a suggestion: the pool goes on exactly as it
// was, and the program decides whether to make another with the profile.
// A refusal of Query, or an answer that cannot be read, is the error of
// that call.
func (p *AsyncPool) DetectProfile(ctx context.Context) (DetectedProfile, error) {
	ctx, err := contextOf(ctx, p.ctx)
	if err != nil {
		return DetectedProfile{}, err
	}
	detected := &DetectedProfile{}
	pending := &Pending{Done: pendingChannel(nil), detected: detected, ctx: ctx}
	err = p.with(func(pool *C.kmip_async_pool) error {
		handle := p.handle(pending)
		var failure *C.kmip_error
		status := C.kmipkit_go_async_detect_profile(pool, C.uintptr_t(handle), &failure)
		if status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return DetectedProfile{}, err
	}
	if err := wait(ctx, pending); err != nil {
		return DetectedProfile{}, err
	}
	return *detected, nil
}
