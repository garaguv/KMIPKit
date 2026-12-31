//go:build !kmipkit_no_async

package kmipkit

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"context"
	"runtime"
	"sync"
)

// asyncParts are the parts of an AsyncClient.
type asyncParts struct {
	client  *AsyncClient
	mu      sync.Mutex
	parts   *C.kmip_async_parts
	cleanup runtime.Cleanup
}

func (p *AsyncClient) inParts(ctx context.Context, request Request, options *CallOptions) (partsLine, error) {
	if isNil(request) {
		return nil, argumentError("no request")
	}
	if _, err := p.contextOf(ctx); err != nil {
		return nil, err
	}
	begun := &asyncParts{client: p}
	err := p.with(func(*C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		r, call := request.toC(a), a.call(options)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		status := C.kmip_async_parts_new(original(p.self, &p.AsyncPool).held.client, C.uint32_t(request.requestOf()), r, call,
			&begun.parts, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	begun.cleanup = runtime.AddCleanup(begun,
		func(parts *C.kmip_async_parts) { C.kmip_async_parts_free(parts) }, begun.parts)
	return begun, nil
}

// send gives a part, and waits for its answer or for the end of ctx, which closes the
// parts.
func (p *asyncParts) send(ctx context.Context, pending *Pending,
	write func(parts *C.kmip_async_parts, a *arena) func(handle C.uintptr_t, failure **C.kmip_error) C.kmip_status,
) error {
	defer runtime.KeepAlive(p)
	ctx, err := p.client.contextOf(ctx)
	if err != nil {
		return err
	}
	pending.Done, pending.ctx = pendingChannel(nil), ctx
	p.mu.Lock()
	parts := p.parts
	if parts == nil {
		p.mu.Unlock()
		return errClosed("data in parts")
	}
	pending, err = p.client.startRaw(pending, nil, func(_ *C.kmip_async_pool, a *arena) rawSend {
		send := write(parts, a)
		return func(_ *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return send(handle, failure)
		}
	})
	p.mu.Unlock()
	if err != nil {
		return err
	}
	return p.client.wait(ctx, pending)
}

func (p *asyncParts) add(ctx context.Context, data []byte, unverified bool) (piece []byte, err error) {
	defer p.shutIf(&err)
	pending := &Pending{message: true}
	err = p.send(ctx, pending, func(parts *C.kmip_async_parts, a *arena) func(C.uintptr_t, **C.kmip_error) C.kmip_status {
		given := a.bytes(data)
		return func(handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_parts_add(parts, given.data, given.len, C.bool(unverified), handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	return pending.Answer, nil
}

// shutIf is that of clientParts. Also if the library had the part, and the program was told
// that its context ended.
func (p *asyncParts) shutIf(err *error) {
	if *err == nil {
		return
	}
	defer runtime.KeepAlive(p)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.parts != nil {
		C.kmip_async_parts_close(p.parts)
	}
}

func (p *asyncParts) addFile(ctx context.Context, path string, partSize int) (err error) {
	defer p.shutIf(&err)
	if partSize < 0 {
		return argumentError("the size of a part cannot be negative")
	}
	return p.send(ctx, &Pending{message: true}, func(parts *C.kmip_async_parts, a *arena) func(C.uintptr_t, **C.kmip_error) C.kmip_status {
		name := a.text(path)
		return func(handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_parts_add_file(parts, name, C.size_t(partSize), handle, failure)
		}
	})
}

func (p *asyncParts) finish(ctx context.Context, response Response) error {
	return p.send(ctx, &Pending{into: response}, func(parts *C.kmip_async_parts, _ *arena) func(C.uintptr_t, **C.kmip_error) C.kmip_status {
		return func(handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_parts_finish(parts, handle, failure)
		}
	})
}

// Close does not wait: a part under way ends as it would.
func (p *asyncParts) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.parts != nil {
		p.cleanup.Stop()
		C.kmip_async_parts_free(p.parts)
		p.parts = nil
	}
	return nil
}

// EncryptParts is Encrypt of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. The parameters have to say the Block Cipher Mode, and the Tag Length of
// GCM; and the request the IV, unless they ask the server for a random one. From 2.0.0 on.
//
// Rust: `client.encrypt(id, data).in_parts()`.
func (p *AsyncClient) EncryptParts(ctx context.Context, request *EncryptRequest, options *CallOptions) (*EncryptParts, error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &EncryptParts{line}, nil
}

// DecryptParts is Decrypt of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. Nothing
// says that the plaintext is right until Finish: see Unverified. From 2.0.0 on.
//
// Rust: `client.decrypt(id, data).in_parts()`.
func (p *AsyncClient) DecryptParts(ctx context.Context, request *DecryptRequest, options *CallOptions) (*DecryptParts, error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &DecryptParts{line}, nil
}

// SignParts is Sign of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.sign(id, data).in_parts()`.
func (p *AsyncClient) SignParts(ctx context.Context, request *SignRequest, options *CallOptions) (*Parts[*SignResponse], error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*SignResponse]{line, &SignResponse{}}, nil
}

// SignatureVerifyParts is Signature Verify of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.signature_verify(id, data, signature).in_parts()`.
func (p *AsyncClient) SignatureVerifyParts(ctx context.Context, request *SignatureVerifyRequest, options *CallOptions) (*Parts[*SignatureVerifyResponse], error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*SignatureVerifyResponse]{line, &SignatureVerifyResponse{}}, nil
}

// MACParts is MAC of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.mac(id, data).in_parts()`.
func (p *AsyncClient) MACParts(ctx context.Context, request *MACRequest, options *CallOptions) (*Parts[*MACResponse], error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*MACResponse]{line, &MACResponse{}}, nil
}

// MACVerifyParts is MAC Verify of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.mac_verify(id, data, mac).in_parts()`.
func (p *AsyncClient) MACVerifyParts(ctx context.Context, request *MACVerifyRequest, options *CallOptions) (*Parts[*MACVerifyResponse], error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*MACVerifyResponse]{line, &MACVerifyResponse{}}, nil
}

// HashParts is Hash of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.hash(parameters, data).in_parts()`.
func (p *AsyncClient) HashParts(ctx context.Context, request *HashRequest, options *CallOptions) (*Parts[*HashResponse], error) {
	line, err := p.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*HashResponse]{line, &HashResponse{}}, nil
}
