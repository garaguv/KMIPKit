package kmipkit

// Rotating a key or a pair in one call: a convenience of this library over several
// operations of KMIP, not an operation of its own (Rust's `client.rotate_key(key)`).

/*
#include <stdlib.h>
#include "kmipkit.h"
*/
import "C"

import (
	"context"
	"unsafe"
)

// KeyProblemKind is what is not as it should be after a key was rotated
// (KeyProblem.Kind). From 2.0.0 on.
type KeyProblemKind uint32

// The problems.
const (
	// KeyProblemNameNotMoved is that the new key has not a name of the one it replaces,
	// or not alone: another program rotated that one first, or the server does not move
	// names.
	KeyProblemNameNotMoved KeyProblemKind = C.KMIP_KEY_PROBLEM_NAME_NOT_MOVED
	// KeyProblemNotActive is that the new key is not Active.
	KeyProblemNotActive KeyProblemKind = C.KMIP_KEY_PROBLEM_NOT_ACTIVE
	// KeyProblemDates is that the Protect Stop Date or the Deactivation Date of the new
	// key has passed.
	KeyProblemDates KeyProblemKind = C.KMIP_KEY_PROBLEM_DATES
	// KeyProblemUnread is that something could not be read, so it is not known to be
	// right.
	KeyProblemUnread KeyProblemKind = C.KMIP_KEY_PROBLEM_UNREAD
	// KeyProblemNotAsReplaced is that the new key is not of the type, the algorithm, the
	// length or the usage of the one it replaces; or it may leave the server, and that one
	// could not; or the server answered with the one to replace. It was not activated.
	KeyProblemNotAsReplaced KeyProblemKind = C.KMIP_KEY_PROBLEM_NOT_AS_REPLACED
)

// KeyProblem is something that is not as it should be although the new key was made
// (RotatedKey.Problems). From 2.0.0 on.
type KeyProblem struct {
	_ struct{}

	// Kind is what it is, for a program to decide by.
	Kind KeyProblemKind
	// Message is the same in words, with the identifier of the key.
	Message string
}

// String is the message.
func (p KeyProblem) String() string { return p.Message }

// RotatedKey is what RotateKey did: the server has the new key, whatever Problems says.
// From 2.0.0 on.
type RotatedKey struct {
	_ struct{}

	// UniqueIdentifier is the new key; of a pair, the private one.
	UniqueIdentifier ID
	// PublicKey is, of a pair, the new public key; else nil.
	PublicKey *ID
	// State is the state of the new key; 0 if it could not be read.
	State State
	// PublicState is, of a pair, the state of the new public key; 0 if it could not be
	// read.
	PublicState State
	// Replaced is the key it replaces, which the server keeps: what decrypts the data that
	// was encrypted before.
	Replaced ID
	// ReplacedPublicKey is, of a pair, the public key that was replaced; else nil.
	ReplacedPublicKey *ID
	// ReplacedState is the state the server left the replaced key in; 0 if it could not be
	// read.
	ReplacedState State
	// ReplacedPublicState is, of a pair, the state of the replaced public key; 0 if it
	// could not be read.
	ReplacedPublicState State
	// Problems is what is not as it should be although the new key was made. Empty if
	// nothing is.
	Problems []KeyProblem
}

func (r *RotatedKey) read(from unsafe.Pointer) {
	c := (*C.kmip_rotated_key)(from)
	*r = RotatedKey{
		UniqueIdentifier:    getID(c.unique_identifier),
		State:               State(c.state),
		PublicState:         State(c.public_state),
		Replaced:            getID(c.replaced),
		ReplacedState:       State(c.replaced_state),
		ReplacedPublicState: State(c.replaced_public_state),
	}
	if c.is_pair {
		r.PublicKey, r.ReplacedPublicKey = ptrTo(getID(c.public_key)), ptrTo(getID(c.replaced_public_key))
	}
	for _, problem := range unsafe.Slice(c.problems.items, int(c.problems.count)) {
		r.Problems = append(r.Problems, KeyProblem{Kind: KeyProblemKind(problem.kind), Message: goText(problem.message)})
	}
}

// RotateKey replaces a key with a new one of the same kind, which takes its name: a
// symmetric key with Re-key, and a pair, by its private key, with Re-key Key Pair.
//
//	rotated, err := client.RotateKey(ctx, kmipkit.NameID("payments"), nil)
//	for _, problem := range rotated.Problems {
//		log.Print(problem)
//	}
//
// key is an identifier, or a [NameID]: then the library looks for the one Active key with
// that name, in every version of KMIP, and it is an error if there is none or more than
// one. options is what each request is sent with: settings, a time limit and fields of the
// header; or nil.
//
// Before anything changes it reads the key. It is StatusRefused, and nothing was done, if
// it is not Active; if it was replaced already, and then the error says by which key; if
// it is neither a symmetric key nor the private key of a pair; or if the new key could
// not protect data, since Re-key gives it the Protect Stop Date and the Deactivation Date
// of the old one. What the server does not say and has to be known is
// StatusInvalidResponse.
//
// ONCE THE NEW KEY IS MADE IT IS NO ERROR: what goes wrong then is in Problems. Look at
// them: with KeyProblemNameNotMoved, say, the new key is not the one that the name leads
// to. The new key is activated if the server did not, but not if its algorithm, its length
// or its usage are others.
//
// THE OLD KEY STAYS as the server leaves it, neither revoked nor destroyed: what was
// encrypted with it needs it. Keep with the data the identifier of the key that encrypted
// it, which Encrypt answers with: the name leads to another key now.
//
// The Re-key is sent once, on the connection on which the key was read. If it has no clear
// answer, the error has Values.Interrupted, and its text says how to know whether there is
// a new key. Rotate a key from one place: two programs that do it at once may replace it
// twice. This looks at no policy. From 2.0.0 on.
//
// Rust: `client.rotate_key(key)`.
func (c *Client) RotateKey(ctx context.Context, key ID, options *CallOptions) (*RotatedKey, error) {
	rotated := &RotatedKey{}
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		old, call := a.idPointer(key), a.call(options)
		if a.err != nil {
			return a.err
		}
		out := (*C.kmip_rotated_key)(a.alloc(C.sizeof_kmip_rotated_key))
		out.size = C.sizeof_kmip_rotated_key
		var failure *C.kmip_error
		if status := C.kmip_rotate_key(client, old, call, out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(unsafe.Pointer(out))
		rotated.read(unsafe.Pointer(out))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rotated, nil
}

// RotateKey is Client.RotateKey on a connection of the pool. From 2.0.0 on.
func (p *Pool) RotateKey(ctx context.Context, key ID, options *CallOptions) (*RotatedKey, error) {
	client, err := p.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.RotateKey(ctx, key, options)
}
