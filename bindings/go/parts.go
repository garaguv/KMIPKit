package kmipkit

// Data that goes to the server in several requests, for what is not whole in memory:
// a convenience of this library over the streams of KMIP (Rust's `in_parts`).

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"context"
	"runtime"
	"unsafe"
)

// Unverified is a piece of plaintext that nobody has verified: what DecryptParts.Add
// gives. A server may give it before it looks at the tag, and if Finish is refused all
// of it is false. Without a tag (CBC, CTR) nothing ever says that it is right. It is
// not printed. From 2.0.0 on.
type Unverified struct{ data []byte }

// UnverifiedBytes is the plaintext, to keep apart until Finish ends well. Without a tag,
// nothing verifies it.
func (u Unverified) UnverifiedBytes() []byte { return u.data }

// String does not show it.
func (u Unverified) String() string { return "<unverified>" }

// GoString does not show it.
func (u Unverified) GoString() string { return u.String() }

// partsLine carries the parts: a client, or one of an asynchronous pool.
type partsLine interface {
	add(ctx context.Context, data []byte, unverified bool) ([]byte, error)
	addFile(ctx context.Context, path string, partSize int) error
	finish(ctx context.Context, response Response) error
	Close() error
}

// Parts is data in parts of an operation that gives its result at the end: Sign,
// Signature Verify, MAC, MAC Verify and Hash.
//
//	parts, err := client.HashParts(ctx, &kmipkit.HashRequest{CryptographicParameters: sha256}, nil)
//	defer parts.Close()
//	for block := range blocks {
//		if err := parts.Add(ctx, block); err != nil {
//			return err
//		}
//	}
//	digest, err := parts.Finish(ctx)
//
// One part is always held back here. Meanwhile the client sends nothing else (one that
// AsyncPool.Acquire gave may). What comes back is checked, and no part is ever sent twice,
// whatever Retry says. What could not be added, for any reason, a context that ended too,
// closes the parts: the data has to begin again. From 2.0.0 on.
type Parts[R Response] struct {
	line     partsLine
	response R
}

// Add adds data, of any length. The part before leaves.
func (p *Parts[R]) Add(ctx context.Context, data []byte) error {
	_, err := p.line.add(ctx, data, false)
	return err
}

// File adds a file, from its beginning to its end, in parts of partSize bytes (from 16
// to 16 MiB; 0: 64 KiB), and finishes.
func (p *Parts[R]) File(ctx context.Context, path string, partSize int) (R, error) {
	if err := p.line.addFile(ctx, path, partSize); err != nil {
		var none R
		return none, err
	}
	return p.Finish(ctx)
}

// Finish sends the last part, and gives the answer of the operation. Its result is never
// missing: if the server gives none, it is an error.
func (p *Parts[R]) Finish(ctx context.Context) (R, error) {
	if err := p.line.finish(ctx, p.response); err != nil {
		var none R
		return none, err
	}
	return p.response, nil
}

// Close ends the parts, finished or not. Closing again does nothing.
func (p *Parts[R]) Close() error { return p.line.Close() }

// EncryptParts is an Encrypt in parts: the ciphertext is what each Add gave, one after
// another, and then the Data of Finish, which has the IV and the tag too. For a file,
// Envelope.SealFile keeps them together. The rest is as in Parts. From 2.0.0 on.
type EncryptParts struct{ line partsLine }

// Add adds data, of any length. The part before leaves, and what the server gave for it
// comes back: often nothing, which is no sign of a failure.
func (p *EncryptParts) Add(ctx context.Context, data []byte) ([]byte, error) {
	return p.line.add(ctx, data, false)
}

// Finish sends the last part, and gives what was left of the ciphertext, the IV and the
// tag. A tag that has to be there is never missing: without it, it is an error.
func (p *EncryptParts) Finish(ctx context.Context) (*EncryptResponse, error) {
	response := &EncryptResponse{}
	if err := p.line.finish(ctx, response); err != nil {
		return nil, err
	}
	return response, nil
}

// Close ends the parts, finished or not. Closing again does nothing.
func (p *EncryptParts) Close() error { return p.line.Close() }

// DecryptParts is a Decrypt in parts, whose plaintext is not verified until Finish ends
// well. The rest is as in Parts. From 2.0.0 on.
type DecryptParts struct{ line partsLine }

// Add adds ciphertext, of any length. The part before leaves, and the plaintext the
// server gave for it comes back.
func (p *DecryptParts) Add(ctx context.Context, data []byte) (Unverified, error) {
	piece, err := p.line.add(ctx, data, true)
	return Unverified{piece}, err
}

// Finish sends the last part. If it ends well, the server found the tag right, and the
// plaintext is what each Add gave and then the Data of this.
func (p *DecryptParts) Finish(ctx context.Context) (*DecryptResponse, error) {
	response := &DecryptResponse{}
	if err := p.line.finish(ctx, response); err != nil {
		return nil, err
	}
	return response, nil
}

// Close ends the parts, finished or not. Closing again does nothing.
func (p *DecryptParts) Close() error { return p.line.Close() }

// clientParts are the parts of a Client. The turn of the client is over them too.
type clientParts struct {
	client  *Client
	parts   *C.kmip_parts
	cleanup runtime.Cleanup
}

func (c *Client) inParts(ctx context.Context, request Request, options *CallOptions) (partsLine, error) {
	if isNil(request) {
		return nil, argumentError("no request")
	}
	c = original(c.self, c)
	p := &clientParts{client: c}
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		r, call := request.toC(a), a.call(options)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		status := C.kmip_parts_new(client, C.uint32_t(request.requestOf()), r, call, &p.parts, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.cleanup = runtime.AddCleanup(p, func(parts *C.kmip_parts) { C.kmip_parts_free(parts) }, p.parts)
	return p, nil
}

// run runs f with the parts of C, in the turn of the client.
func (p *clientParts) run(ctx context.Context, f func(parts *C.kmip_parts, a *arena, failure **C.kmip_error) C.kmip_status) error {
	defer runtime.KeepAlive(p)
	return p.client.run(ctx, func(*C.kmip_client) error {
		if p.parts == nil {
			return errClosed("data in parts")
		}
		a := newArena()
		defer a.free()
		var failure *C.kmip_error
		status := f(p.parts, a, &failure)
		if a.err != nil {
			return a.err
		}
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

func (p *clientParts) add(ctx context.Context, data []byte, unverified bool) (piece []byte, err error) {
	defer p.shutIf(&err)
	err = p.run(ctx, func(parts *C.kmip_parts, a *arena, failure **C.kmip_error) C.kmip_status {
		given := a.bytes(data)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		out := C.kmip_buffer{size: C.size_t(unsafe.Sizeof(C.kmip_buffer{}))}
		defer C.kmip_buffer_free(&out)
		status := C.kmip_status(C.KMIP_STATUS_OK)
		if unverified {
			status = C.kmip_decrypt_parts_add(parts, given.data, given.len, &out, failure)
		} else {
			status = C.kmip_parts_add(parts, given.data, given.len, &out, failure)
		}
		piece = getBytes(C.kmip_bytes{data: out.data, len: out.len})
		return status
	})
	if err != nil {
		return nil, err
	}
	return piece, nil
}

// shutIf closes the parts if what was added did not go in, for whatever reason (a context
// that had ended): with what comes after, the result would be of other data.
func (p *clientParts) shutIf(err *error) {
	if *err == nil {
		return
	}
	defer runtime.KeepAlive(p)
	// Not if a function that this call calls is adding: the C library takes it so too.
	if p.client.turn.take("client") == nil {
		defer p.client.turn.leave()
	}
	if p.parts != nil {
		C.kmip_parts_close(p.parts)
	}
}

func (p *clientParts) addFile(ctx context.Context, path string, partSize int) (err error) {
	defer p.shutIf(&err)
	if partSize < 0 {
		return argumentError("the size of a part cannot be negative")
	}
	return p.run(ctx, func(parts *C.kmip_parts, a *arena, failure **C.kmip_error) C.kmip_status {
		name := a.text(path)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_parts_add_file(parts, name, C.size_t(partSize), failure)
	})
}

func (p *clientParts) finish(ctx context.Context, response Response) error {
	return p.run(ctx, func(parts *C.kmip_parts, a *arena, failure **C.kmip_error) C.kmip_status {
		out := response.newC(a)
		status := C.kmip_parts_finish(parts, out, failure)
		if status == C.KMIP_STATUS_OK {
			defer C.kmip_response_free(out)
			response.fromC(out)
		}
		return status
	})
}

// Close frees them, also when the client is closed.
func (p *clientParts) Close() error {
	if err := p.client.turn.take("client"); err != nil {
		return err
	}
	defer p.client.turn.leave()
	if p.parts != nil {
		p.cleanup.Stop()
		C.kmip_parts_free(p.parts)
		p.parts = nil
	}
	return nil
}

// EncryptParts is Encrypt of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. The parameters have to say the Block Cipher Mode, and the Tag Length of
// GCM; and the request the IV, unless they ask the server for a random one. From 2.0.0 on.
//
// Rust: `client.encrypt(id, data).in_parts()`.
func (c *Client) EncryptParts(ctx context.Context, request *EncryptRequest, options *CallOptions) (*EncryptParts, error) {
	line, err := c.inParts(ctx, request, options)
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
func (c *Client) DecryptParts(ctx context.Context, request *DecryptRequest, options *CallOptions) (*DecryptParts, error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &DecryptParts{line}, nil
}

// SignParts is Sign of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.sign(id, data).in_parts()`.
func (c *Client) SignParts(ctx context.Context, request *SignRequest, options *CallOptions) (*Parts[*SignResponse], error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*SignResponse]{line, &SignResponse{}}, nil
}

// SignatureVerifyParts is Signature Verify of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.signature_verify(id, data, signature).in_parts()`.
func (c *Client) SignatureVerifyParts(ctx context.Context, request *SignatureVerifyRequest, options *CallOptions) (*Parts[*SignatureVerifyResponse], error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*SignatureVerifyResponse]{line, &SignatureVerifyResponse{}}, nil
}

// MACParts is MAC of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.mac(id, data).in_parts()`.
func (c *Client) MACParts(ctx context.Context, request *MACRequest, options *CallOptions) (*Parts[*MACResponse], error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*MACResponse]{line, &MACResponse{}}, nil
}

// MACVerifyParts is MAC Verify of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.mac_verify(id, data, mac).in_parts()`.
func (c *Client) MACVerifyParts(ctx context.Context, request *MACVerifyRequest, options *CallOptions) (*Parts[*MACVerifyResponse], error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*MACVerifyResponse]{line, &MACVerifyResponse{}}, nil
}

// HashParts is Hash of data that is given in parts; Data of request, if it has any, is
// the first. options may be nil. From 2.0.0 on.
//
// Rust: `client.hash(parameters, data).in_parts()`.
func (c *Client) HashParts(ctx context.Context, request *HashRequest, options *CallOptions) (*Parts[*HashResponse], error) {
	line, err := c.inParts(ctx, request, options)
	if err != nil {
		return nil, err
	}
	return &Parts[*HashResponse]{line, &HashResponse{}}, nil
}
