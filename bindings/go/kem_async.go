//go:build !kmipkit_no_async

package kmipkit

/*
#include "shim.h"
*/
import "C"

import "context"

// EncapsulateAESKey is [Client.EncapsulateAESKey] over one connection of the pool. If ctx
// ends half way, what it had made stays in the server: its names begin with kmipkit-kem-.
// From 2.0.0 on.
//
// Rust: `client.encapsulate_aes_key(id, bits, information)` on a client of `kmipkit::aio::Pool`.
func (p *AsyncPool) EncapsulateAESKey(ctx context.Context, publicKey ID, bits int, information []byte, options *SharedKeyOptions) (*SharedKey, error) {
	return p.sharedKey(ctx, publicKey, nil, false, bits, information, options)
}

// DecapsulateAESKey is [Client.DecapsulateAESKey] over one connection of the pool, as
// [AsyncPool.EncapsulateAESKey]. From 2.0.0 on.
//
// Rust: `client.decapsulate_aes_key(id, encapsulated, bits, information)` on a client of
// `kmipkit::aio::Pool`.
func (p *AsyncPool) DecapsulateAESKey(ctx context.Context, privateKey ID, encapsulated []byte, bits int, information []byte, options *SharedKeyOptions) (*SharedKey, error) {
	return p.sharedKey(ctx, privateKey, encapsulated, true, bits, information, options)
}

func (p *AsyncPool) sharedKey(ctx context.Context, id ID, encapsulated []byte, receives bool, bits int, information []byte, options *SharedKeyOptions) (*SharedKey, error) {
	long, err := keyBits(bits)
	if err != nil {
		return nil, err
	}
	ctx, err = p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	shared := &SharedKey{}
	pending := &Pending{Done: pendingChannel(nil), shared: shared, ctx: ctx}
	pending, err = p.startRaw(pending, options.call(), func(pool *C.kmip_async_pool, a *arena) rawSend {
		named, given, info := a.idPointer(id), a.bytes(encapsulated), a.bytes(information)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_shared_key(pool, C.bool(receives), named, given, long, info, options.usage(), call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return shared, nil
}
