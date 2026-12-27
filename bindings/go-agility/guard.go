package agility

// #include <stdlib.h>
// #include "shim.h"
import "C"

import (
	"context"
	"fmt"
	"runtime/cgo"
	"sync/atomic"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

const (
	// TagNamespace is the namespace of the mark in an Application Specific
	// Information.
	TagNamespace = "kmipkit-agility"
	// TagVendor is the vendor of the mark as a vendor attribute.
	TagVendor = "kmipkit"
	// TagAttribute is the name of the mark as a vendor attribute.
	TagAttribute = "agility-policy"
	// PublicSuffix is what the name of the public key of a pair ends with.
	PublicSuffix = "-public"
)

// Mode is what a guard does with what its policies find.
type Mode uint32

const (
	// ModeOff: nothing; every request is sent as it is.
	ModeOff Mode = 0
	// ModeWarn: only report; what would be refused or filled in is sent as
	// it is.
	ModeWarn Mode = 1
	// ModeEnforce: refuse what the policies do not allow, and fill in what
	// they say.
	ModeEnforce Mode = 2
)

// PolicyTag is where a guard writes, in each object it makes, which policies
// it was made under (docs/agility.md).
type PolicyTag uint32

const (
	// TagApplicationSpecificInformation: an Application Specific
	// Information of namespace kmipkit-agility (the default).
	TagApplicationSpecificInformation PolicyTag = 0
	// TagVendorAttribute: a vendor attribute kmipkit / agility-policy.
	TagVendorAttribute PolicyTag = 1
	// TagDescription: the Description.
	TagDescription PolicyTag = 2
	// TagOff: nowhere.
	TagOff PolicyTag = 3
)

// FindingKind is what a finding is.
type FindingKind uint32

const (
	// FindingRefused: the request was refused, or would have been.
	FindingRefused FindingKind = 1
	// FindingWarned: a rule of effect: warn matched.
	FindingWarned FindingKind = 2
	// FindingFilled: a field was filled in, or would have been.
	FindingFilled FindingKind = 3
	// FindingUnavailable: the policy could not be had, and the store refuses.
	FindingUnavailable FindingKind = 4
	// FindingNotMarked: the object was sent unmarked, because the program
	// wrote the attribute the mark goes in (SetTag) itself; Rule is "".
	FindingNotMarked FindingKind = 5
)

// A FindingKind or ChangeKind of 0, or above those here, is a kind of a
// later library this package does not know.

// Finding is what a rule of a policy did or found in a request.
type Finding struct {
	// Policy is the policy's name.
	Policy string
	// Rule is the rule's; "" for FindingUnavailable and FindingNotMarked.
	Rule string
	Kind FindingKind
	// Operation is the operation of the request (a kmipkit.Operation), or 0.
	Operation uint32
	Message   string
	// Enforced is false in ModeWarn for a refusal or a field filled in.
	Enforced bool
}

// Created is the key CreateKey or Rotate made: its Unique Identifier (of a pair, the
// private key's) and, of a pair, the public key's; otherwise that is the zero
// ID. Each is as the server wrote it: a kmipkit.ReferenceID if as a Reference
// of KMIP 3.0.
type Created struct {
	UniqueIdentifier kmipkit.ID
	PublicKey        kmipkit.ID
}

// KeyRequest is the request CreateKey sends: Create (a key) or CreateKeyPair
// (a pair); the other is nil.
type KeyRequest struct {
	Create        *kmipkit.CreateRequest
	CreateKeyPair *kmipkit.CreateKeyPairRequest
}

// Guard is policies applied to every request of the clients it is the
// request hook of (Hook), and keys made by recipe (CreateKey). Its methods
// may be called from any goroutine; closed, it refuses every request. A
// guard of a store keeps the store alive, so that it keeps following it.
type Guard struct {
	owned[*C.kmip_agility_guard]
	listener *slot
	store    *Store
	last     *lastSettings
}

// lastSettings are the Mode and the Tag a guard had when it was closed. Apart
// from it, for its copies to be the same guard.
type lastSettings struct{ mode, tag atomic.Uint32 }

// was is what a closed guard had; of one NewGuard did not make, off.
func (g *Guard) was() (Mode, PolicyTag) {
	if g.last == nil {
		return ModeOff, TagOff
	}
	return Mode(g.last.mode.Load()), PolicyTag(g.last.tag.Load())
}

func newGuard(pointer *C.kmip_agility_guard, store *Store) *Guard {
	listener := &slot{}
	g := &Guard{listener: listener, store: store, last: &lastSettings{}}
	own(g, &g.owned, pointer, func(q *C.kmip_agility_guard) {
		C.kmip_agility_guard_free(q)
		listener.forget()
	})
	return g
}

// NewGuard is a guard with policy (copied: close yours when you like) in mode.
func NewGuard(policy *Policy, mode Mode) (*Guard, error) {
	if policy == nil {
		return nil, argument("the policy is nil")
	}
	held, err := policy.get()
	if err != nil {
		return nil, err
	}
	defer policy.done()
	var out *C.kmip_agility_guard
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_new(held, C.uint32_t(mode), &out, e)
	}); err != nil {
		return nil, err
	}
	return newGuard(out, nil), nil
}

// SetPolicy puts policy (copied) in force, alone, for the requests from now on.
func (g *Guard) SetPolicy(policy *Policy) error {
	if policy == nil {
		return argument("the policy is nil")
	}
	pointer, err := g.get()
	if err != nil {
		return err
	}
	defer g.done()
	held, err := policy.get()
	if err != nil {
		return err
	}
	defer policy.done()
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_set_policy(pointer, held, e)
	})
}

// SetMode changes its mode for the requests from now on.
func (g *Guard) SetMode(mode Mode) error {
	pointer, err := g.get()
	if err != nil {
		return err
	}
	defer g.done()
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_set_mode(pointer, C.uint32_t(mode), e)
	})
}

// Mode is its mode; of a closed one, that it had: it refuses every request.
func (g *Guard) Mode() Mode {
	pointer, err := g.get()
	if err != nil {
		mode, _ := g.was()
		return mode
	}
	defer g.done()
	return Mode(C.kmip_agility_guard_mode(pointer))
}

// SetTag changes where it writes the mark of the policies.
func (g *Guard) SetTag(tag PolicyTag) error {
	pointer, err := g.get()
	if err != nil {
		return err
	}
	defer g.done()
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_set_tag(pointer, C.uint32_t(tag), e)
	})
}

// Tag is where it writes the mark of the policies; of a closed one, where it
// did.
func (g *Guard) Tag() PolicyTag {
	pointer, err := g.get()
	if err != nil {
		_, tag := g.was()
		return tag
	}
	defer g.done()
	return PolicyTag(C.kmip_agility_guard_tag(pointer))
}

// Policies are the policies in force, by name: copies, for the caller to close.
func (g *Guard) Policies() ([]*Policy, error) {
	pointer, err := g.get()
	if err != nil {
		return nil, err
	}
	defer g.done()
	// Taken at once: a store may change them between two calls.
	var out *C.kmip_agility_stored
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_policies(pointer, &out, e)
	}); err != nil {
		return nil, err
	}
	defer C.kmip_agility_stored_free(out)
	policies := []*Policy{}
	for index := range C.kmip_agility_stored_count(out) {
		policies = append(policies, copyOf(C.kmip_agility_stored_policy(out, index)))
	}
	return policies, nil
}

// OnFinding calls listener with every finding from now on, on the goroutine
// that sends the request, before it is sent; nil stops it, and once that
// returns it is called no more. It must be quick and must not block; a
// panic of it is logged ([log/slog]). It may use its guard (a request of its own is
// decided, and its findings told, on the same goroutine), but not change
// any listener, its own or another's, nor close it: that is an *Error of
// StatusInvalidArgument.
func (g *Guard) OnFinding(listener func(Finding)) error {
	pointer, err := g.get()
	if err != nil {
		return err
	}
	defer g.done()
	var handle cgo.Handle
	if listener != nil {
		handle = cgo.NewHandle(listener)
	}
	return g.listener.change(handle, func() error {
		return call(func(e **C.kmip_agility_error) C.kmip_status {
			return C.kmipkit_agility_go_on_finding(pointer, C.uintptr_t(handle), e)
		})
	})
}

// Decide is what the policies say of message: the request hook's answer. A
// message the guard cannot read is refused, not sent: the policies are
// always followed.
func (g *Guard) Decide(message *kmipkit.Item) kmipkit.Verdict {
	if message == nil {
		return kmipkit.Refuse("kmipkit-agility: the request message is nil")
	}
	pointer, err := g.get()
	if err != nil {
		return kmipkit.Refuse("kmipkit-agility: the guard is closed")
	}
	defer g.done()
	data, err := kmipkit.Encode(message, kmipkit.EncodingTTLV)
	if err != nil {
		return kmipkit.Refuse("kmipkit-agility: the request cannot be read: " + err.Error())
	}
	c := C.CBytes(data)
	defer func() {
		clear(unsafe.Slice((*byte)(c), len(data)))
		C.free(c)
		clear(data)
	}()
	decision := C.kmip_agility_decision{size: C.size_t(unsafe.Sizeof(C.kmip_agility_decision{}))}
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_decide(pointer, (*C.uint8_t)(c), C.size_t(len(data)), &decision, e)
	}); err != nil {
		return kmipkit.Refuse(err.Error())
	}
	defer C.kmip_agility_decision_free(&decision)
	return verdictOf(uint32(decision.verdict), func() string {
		if decision.reason == nil {
			return ""
		}
		return C.GoString(decision.reason)
	}, func() []byte {
		return C.GoBytes(unsafe.Pointer(decision.message), C.int(decision.message_len))
	})
}

// verdictOf is the Verdict of the guard's: sent as written only when it
// says so (0), filled with message (2); any other is refused, a verdict
// this package does not know too.
func verdictOf(verdict uint32, reason func() string, message func() []byte) kmipkit.Verdict {
	switch verdict {
	case 0:
		return kmipkit.Send()
	case 2:
		bytes := message()
		// The message to send may carry a key.
		defer clear(bytes)
		filled, err := kmipkit.Decode(kmipkit.EncodingTTLV, bytes)
		if err != nil {
			return kmipkit.Refuse("kmipkit-agility: " + err.Error())
		}
		return kmipkit.FillAndWipe(filled)
	default:
		if why := reason(); why != "" {
			return kmipkit.Refuse(why)
		}
		return kmipkit.Refuse(fmt.Sprintf("kmipkit-agility: a verdict this package does not know (%d)", verdict))
	}
}

// Hook is the request hook of this guard, for Options.RequestHook of the
// client or Client.SetRequestHook. It wipes the message it is given, which
// may carry a key; Decide does not.
func (g *Guard) Hook() kmipkit.RequestHook {
	return func(message *kmipkit.Item) kmipkit.Verdict {
		defer message.Wipe()
		return g.Decide(message)
	}
}

// KeyRequest is the request CreateKey sends: the key the recipe says, named
// name, in the KMIP version version, with the mark of the policies; to send
// another way (in a batch, through a pool). An *Error of StatusRefused if no
// policy in force has the recipe.
func (g *Guard) KeyRequest(recipe, name string, version kmipkit.Version) (KeyRequest, error) {
	pointer, err := g.get()
	if err != nil {
		return KeyRequest{}, err
	}
	defer g.done()
	var texts cstrings
	defer texts.free()
	cRecipe, cName := texts.text(recipe), texts.text(name)
	if texts.err != nil {
		return KeyRequest{}, texts.err
	}
	made := C.kmip_agility_key_request{size: C.size_t(unsafe.Sizeof(C.kmip_agility_key_request{}))}
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_guard_key_request(pointer, cRecipe, cName, C.uint32_t(version), &made, e)
	}); err != nil {
		return KeyRequest{}, err
	}
	defer C.kmip_agility_key_request_free(&made)
	return keyRequestOf(&made)
}

// keyRequestOf is the request the library wrote in made.
func keyRequestOf(made *C.kmip_agility_key_request) (KeyRequest, error) {
	key, err := isKey(uint32(made.kind))
	if err != nil {
		return KeyRequest{}, err
	}
	common, err := attributes(made.attributes, made.attributes_len)
	if err != nil {
		return KeyRequest{}, err
	}
	if key {
		return KeyRequest{Create: &kmipkit.CreateRequest{
			ObjectType: kmipkit.ObjectType(made.object_type), Attributes: common,
		}}, nil
	}
	private, err := attributes(made.private_key_attributes, made.private_key_attributes_len)
	if err != nil {
		return KeyRequest{}, err
	}
	public, err := attributes(made.public_key_attributes, made.public_key_attributes_len)
	if err != nil {
		return KeyRequest{}, err
	}
	return KeyRequest{CreateKeyPair: &kmipkit.CreateKeyPairRequest{
		CommonAttributes: common, PrivateKeyAttributes: private, PublicKeyAttributes: public,
	}}, nil
}

// isKey is whether a key request of kind is of a key (1), not of a pair
// (2); any other is an error.
func isKey(kind uint32) (bool, error) {
	if kind != 1 && kind != 2 {
		return false, &Error{Kind: StatusInternal, Message: fmt.Sprintf(
			"kmipkit-agility: a kind of key request this package does not know (%d)", kind)}
	}
	return kind == 1, nil
}

// attributes is the Attributes structure of TTLV at data, or nil for none.
func attributes(data *C.uint8_t, length C.size_t) (*kmipkit.Attributes, error) {
	if data == nil || length == 0 {
		return nil, nil
	}
	structure, err := kmipkit.Decode(kmipkit.EncodingTTLV, C.GoBytes(unsafe.Pointer(data), C.int(length)))
	if err != nil {
		return nil, fmt.Errorf("kmipkit-agility: %w", err)
	}
	return kmipkit.NewAttributes().Add(structure.Items...), nil
}

// CreateKey makes the key the recipe of a policy in force says, named name
// (a pair: the private key name, the public key name + PublicSuffix), with
// client, whose hook this guard should be. An answer without the text of an
// identifier is an *Error of StatusInternal: the server may have made the key.
func (g *Guard) CreateKey(ctx context.Context, client *kmipkit.Client, recipe, name string) (Created, error) {
	return g.createKeyWith(ctx, byClient(client), recipe, name)
}

func (g *Guard) createKeyWith(ctx context.Context, client sender, recipe, name string) (Created, error) {
	if client == nil {
		return Created{}, argument("the client, or the pool, is nil")
	}
	request, err := g.KeyRequest(recipe, name, client.Version())
	if err != nil {
		return Created{}, err
	}
	if request.Create != nil {
		var response kmipkit.CreateResponse
		if err := client.Send(ctx, request.Create, &response); err != nil {
			return Created{}, err
		}
		id, err := made(response.UniqueIdentifier)
		return Created{UniqueIdentifier: id}, err
	}
	var response kmipkit.CreateKeyPairResponse
	if err := client.Send(ctx, request.CreateKeyPair, &response); err != nil {
		return Created{}, err
	}
	private, err := made(response.PrivateKeyUniqueIdentifier)
	if err != nil {
		return Created{}, err
	}
	public, err := made(response.PublicKeyUniqueIdentifier)
	if err != nil {
		return Created{}, err
	}
	return Created{UniqueIdentifier: private, PublicKey: public}, nil
}

// made is the identifier of a key made, as the server wrote it; one that is no
// text (what only a request has) is an error.
func made(id kmipkit.ID) (kmipkit.ID, error) {
	if id.Text == "" {
		return kmipkit.ID{}, &Error{Kind: StatusInternal, Message: fmt.Sprintf(
			"kmipkit-agility: the server named the key it made with %v, which is no identifier", id)}
	}
	return id, nil
}

// Close frees it, once the calls in progress on it end; its listener is
// called no more. From inside its listener it is an *Error of
// StatusInvalidArgument, and the guard stays open.
func (g *Guard) Close() error {
	if pointer, err := g.get(); err == nil {
		g.last.mode.Store(uint32(C.kmip_agility_guard_mode(pointer)))
		g.last.tag.Store(uint32(C.kmip_agility_guard_tag(pointer)))
		g.done()
	}
	return g.closeListened(g.OnFinding(nil))
}
