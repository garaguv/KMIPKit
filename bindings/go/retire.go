package kmipkit

// Retiring an object: a convenience of this library over three operations
// of KMIP, not an operation of its own (Rust's `client.retire(id,
// reason)`).

/*
#include <stdlib.h>
#include "kmipkit.h"
*/
import "C"

import "context"

// RetireOption refines Retire: WithState.
type RetireOption interface{ applyRetire(*retirement) }

// retirement is what Retire is told besides the object and the reason.
type retirement struct {
	reason *Item
	state  State
}

type retireOption func(*retirement)

func (f retireOption) applyRetire(r *retirement) { f(r) }

// WithState gives Retire the state of the object as the program knows it:
// no Get Attributes is sent, and the object is revoked only if state is
// StateActive.
//
// Rust: `.state(state)`.
func WithState(state State) RetireOption {
	return retireOption(func(r *retirement) { r.state = state })
}

// Retire revokes (in KMIP 3.0, deactivates, unless reason is a compromise)
// the object id if it is Active, then destroys it: what a
// program does to take an object out of use whatever state it is in. It is
// a convenience of this library over standard operations, not an operation
// of KMIP, and a method rather than a constructor of a request because it
// sends several.
//
// KMIP destroys an object only in the Pre-Active or Deactivated state
// (KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed Compromised
// (the state model, §4.57), so an Active object must be revoked first; and
// a server may refuse to revoke an object that is not Active (Cosmian KMS
// 5.30.0 refuses it for a Pre-Active one, unless the reason is a
// compromise). So Retire sends, in this order, each in a message of its own:
//
//  1. Get Attributes of the object's State, unless WithState gives it.
//     Only the state is read: an attribute of the answer that cannot be
//     read is set aside (UnreadableAttributesKeep), whatever the options
//     say;
//  2. only if the state is Active, Revoke with reason (a
//     RevocationReason{...}); in KMIP 3.0, where Revoke always makes
//     the object Compromised (§6.1.51), Deactivate unless reason is a
//     compromise, with the message of reason or the name of its code;
//  3. Destroy, whose response it returns.
//
// An object whose state the server does not give is destroyed without
// revoking it. The first request that fails ends the call with its error,
// and what was done stays done. id is the text a server returned (TextID)
// or, in KMIP 3.0, also a Reference or a Name. A place in a batch
// (PlaceholderID, IndexID) names nothing here: it is an error before anything
// is sent, and so are the zero ID and a nil reason.
//
//	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
//	_, err := client.Retire(ctx, kmipkit.TextID(key), reason)
//
// Rust: `client.retire(id, reason).send()`.
func (c *Client) Retire(ctx context.Context, id ID, reason ItemSource, options ...RetireOption) (*DestroyResponse, error) {
	told, err := retireArguments(ctx, reason, options)
	if err != nil {
		return nil, err
	}
	response := &DestroyResponse{}
	err = c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(id)
		r := a.item(told.reason)
		if a.err != nil {
			return a.err
		}
		out := response.newC(a)
		var failure *C.kmip_error
		status := C.kmip_retire(client, named, r, C.uint32_t(told.state),
			(*C.kmip_destroy_response)(out), &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(out)
		response.fromC(out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// retireArguments checks what Retire is given, before anything is sent,
// and reads its options.
func retireArguments(ctx context.Context, reason ItemSource, options []RetireOption) (retirement, error) {
	var told retirement
	if ctx != nil {
		if err := ended(ctx); err != nil {
			return told, err
		}
	}
	if told.reason = itemOf(reason); told.reason == nil {
		return told, argumentError("Retire needs a reason: RevocationReason{...}")
	}
	for _, o := range options {
		if o != nil {
			o.applyRetire(&told)
		}
	}
	return told, nil
}

// Retire takes a connection, retires the object on it as Client.Retire
// does, and gives the connection back.
//
// Rust: `client.retire(id, reason).send()`, on a client of the pool.
func (p *Pool) Retire(ctx context.Context, id ID, reason ItemSource, options ...RetireOption) (*DestroyResponse, error) {
	// Before a connection is taken: it may use the pool.
	if given := itemOf(reason); given != nil {
		reason = given
	} else {
		reason = nil
	}
	client, err := p.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.Retire(ctx, id, reason, options...)
}
