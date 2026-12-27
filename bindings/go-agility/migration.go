package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
// #include "shim.h"
import "C"

import (
	"bytes"
	"context"
	"errors"
	"math"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// MigratingSuffix is what is added to a name while Migrate makes the new
// key.
const MigratingSuffix = "-migrating"

// Encrypted is data a key encrypted, and all that Decrypt needs: what a
// program keeps, whole.
type Encrypted struct {
	// UniqueIdentifier is the key's, and not its name, which will lead to
	// another.
	UniqueIdentifier string
	// Data is required: nil is a StatusInvalidArgument error, as a field
	// that was forgotten; an empty one is not.
	Data                                  []byte
	IVCounterNonce                        []byte
	AuthenticatedEncryptionTag            []byte
	AuthenticatedEncryptionAdditionalData []byte
	// CryptographicParameters are those it was encrypted with; nil for the
	// key's own.
	CryptographicParameters *kmipkit.Item
	// Reference is whether UniqueIdentifier is a Reference of KMIP 3.0, as a
	// server that names its keys so gives it, and not an Identifier. From 1.3.0
	// on, with kmipkit_agility_c 1.3.0 or later.
	Reference bool
}

// ID is the key as a request of kmipkit takes it. From 1.3.0 on.
func (e Encrypted) ID() kmipkit.ID { return idOf(e.UniqueIdentifier, e.Reference) }

func idOf(text string, reference bool) kmipkit.ID {
	if reference {
		return kmipkit.ReferenceID(text)
	}
	return kmipkit.TextID(text)
}

// idGiven is the identifier text, of the kind the library says (KMIP_ID_*); the
// zero ID for "", which is none.
func idGiven(text string, kind uint32) kmipkit.ID {
	if text == "" {
		return kmipkit.ID{}
	}
	return kmipkit.ID{Text: text, Kind: kmipkit.IDKind(kind)}
}

// idOfStep is the identifier of a step.
func idOfStep(step *C.kmip_agility_step) kmipkit.ID {
	return idGiven(C.GoString(step.unique_identifier), uint32(C.kmipkit_agility_go_step_identifier_kind(step)))
}

// EncryptedOf is what Encrypt answered. It does not have what the request
// had: set AuthenticatedEncryptionAdditionalData and CryptographicParameters
// if there were. The data is copied: answer may be wiped. It has to name the
// key with the identifier the server assigned, or a Reference of KMIP 3.0 to
// it: a Name will lead to another key, and is an error.
func EncryptedOf(answer *kmipkit.EncryptResponse) (Encrypted, error) {
	if answer == nil || answer.Data == nil || answer.UniqueIdentifier.Text == "" ||
		(answer.UniqueIdentifier.Kind != kmipkit.IDText && answer.UniqueIdentifier.Kind != kmipkit.IDReference) {
		return Encrypted{}, argument("the answer of Encrypt has no data, or does not name the key")
	}
	return Encrypted{
		UniqueIdentifier:           answer.UniqueIdentifier.Text,
		Data:                       bytes.Clone(answer.Data),
		IVCounterNonce:             bytes.Clone(answer.IVCounterNonce),
		AuthenticatedEncryptionTag: bytes.Clone(answer.AuthenticatedEncryptionTag),
		Reference:                  answer.UniqueIdentifier.Kind == kmipkit.IDReference,
	}, nil
}

// SignWith is one of the two keys of a SignDual: the one in use named Name,
// of a Recipe that makes a pair.
type SignWith struct {
	Recipe, Name string
	// CryptographicParameters are those to sign with; nil for the key's own.
	CryptographicParameters *kmipkit.Item
}

// KeySignature is a Signature, and what verifies it.
type KeySignature struct {
	// PublicKey is the identifier of the public key of the one that signed.
	PublicKey string
	Signature []byte
	// CryptographicParameters are those it was made with; nil for the key's
	// own. If they come with the data, trust them as little as PublicKey:
	// somebody else may choose a weak hash.
	CryptographicParameters *kmipkit.Item
	// Reference is whether PublicKey is a Reference of KMIP 3.0, as in
	// Encrypted. From 1.3.0 on.
	Reference bool
}

// ID is the public key as a request of kmipkit takes it. From 1.3.0 on.
func (s KeySignature) ID() kmipkit.ID { return idOf(s.PublicKey, s.Reference) }

// SignatureState is what a signature is. Only SignatureValid is good.
type SignatureState uint32

const (
	// SignatureUnknown: not known: the server did not say, no policy is in
	// force, a key of the pair is Compromised; or nobody looked, or a newer
	// library says something this package does not know.
	SignatureUnknown SignatureState = iota
	// SignatureValid: the server says it is valid.
	SignatureValid
	// SignatureInvalid: the server says it is not.
	SignatureInvalid
	// SignatureDenied: the policies refuse its key or its parameters; the
	// server was not asked.
	SignatureDenied
)

func (s SignatureState) String() string {
	switch s {
	case SignatureValid:
		return "valid"
	case SignatureInvalid:
		return "invalid"
	case SignatureDenied:
		return "denied"
	}
	return "unknown"
}

// SignatureCheck is what VerifyDual found of one signature: its State and,
// if it is denied or unknown, Why; print it with %q.
type SignatureCheck struct {
	State SignatureState
	Why   string
}

// checkOf reads what the library says of a signature.
func checkOf(number uint32, why string) SignatureCheck {
	state := SignatureUnknown
	switch number {
	case C.KMIP_AGILITY_CHECK_VALID:
		state = SignatureValid
	case C.KMIP_AGILITY_CHECK_INVALID:
		state = SignatureInvalid
	case C.KMIP_AGILITY_CHECK_DENIED:
		state = SignatureDenied
	}
	return SignatureCheck{State: state, Why: why}
}

// Unfinished is the keys of a migration that Migrate does not go on with.
type Unfinished struct {
	// Named is the Active key with the name; the zero ID if none has it.
	Named kmipkit.ID
	// Replaced have the data, and are not to be destroyed; empty if they are
	// not known.
	Replaced []kmipkit.ID
	// Waiting are the new ones, which wait for the name.
	Waiting []kmipkit.ID
}

// dataOf reads what an error has besides its text.
func (e *Error) dataOf(failure *C.kmip_agility_error) {
	if e.Kind == StatusUnfinished {
		e.Unfinished = &Unfinished{
			Named: idGiven(C.GoString(C.kmip_agility_error_named(failure)), uint32(C.kmipkit_agility_go_named_kind(failure))),
		}
		for index := C.size_t(0); ; index++ {
			key := C.kmip_agility_error_replaced(failure, index)
			if key == nil {
				break
			}
			e.Unfinished.Replaced = append(e.Unfinished.Replaced,
				idGiven(C.GoString(key), uint32(C.kmipkit_agility_go_replaced_kind(failure, index))))
		}
		for index := C.size_t(0); ; index++ {
			key := C.kmip_agility_error_waiting(failure, index)
			if key == nil {
				break
			}
			e.Unfinished.Waiting = append(e.Unfinished.Waiting,
				idGiven(C.GoString(key), uint32(C.kmipkit_agility_go_waiting_kind(failure, index))))
		}
	}
	var checks [2]SignatureCheck
	for index := range checks {
		number := uint32(C.kmip_agility_error_check(failure, C.size_t(index)))
		if number != 0 {
			e.Checks = &checks
		}
		checks[index] = checkOf(number, C.GoString(C.kmip_agility_error_check_why(failure, C.size_t(index))))
	}
}

// ReencryptOptions are the options of Reencrypt.
type ReencryptOptions struct {
	// ThroughTheClient lets the plaintext come to this program and go back,
	// if the server cannot do without it.
	ThroughTheClient bool
	// CryptographicParameters are those of the new data; nil for the key's
	// own. For a mode with an IV, with RandomIV.
	CryptographicParameters *kmipkit.Item
}

// VerifyOptions are the options of VerifyDual. What each accepts is less
// than two good signatures of two sound keys.
type VerifyOptions struct {
	// OneIsEnough is for a verifier that does not know one of the
	// algorithms; who can forge either can forge the whole.
	OneIsEnough bool
	// AcceptDenied: a signature counts although the policies refuse its key
	// or its parameters today, or none is in force.
	AcceptDenied bool
	// WithoutPrivateKey: also if the server does not say the private key, as
	// of a public key imported alone; then nobody says that it is
	// Compromised.
	WithoutPrivateKey bool
}

// Migrate replaces the Active key named name with a new one, made as the
// recipe says now, if it is not what the recipe says (its algorithm, length
// or usage mask, of either key of a pair); nil, without an error, if it is.
// The old key is left Active and without the name, for the data under it
// (Reencrypt); nothing here revokes or destroys a key.
//
// Look at Problems: once the server made the new key this does not fail,
// also if ctx ends. With ProblemNameNotMoved it stopped before its end: call
// it again, and it goes on with the same key. While the name moves, for a
// moment no key has it.
//
// Before the new key, the error is as Rotate's, and StatusUnfinished if
// there are keys of an earlier migration it cannot go on with
// (Error.Unfinished). If the request that makes the key fails without an
// answer, the server may have made it: the next call finds it and says so.
func (g *Guard) Migrate(ctx context.Context, client *kmipkit.Client, recipe, name string) (*Rotated, error) {
	return g.migrateWith(ctx, byClient(client), recipe, name)
}

func (g *Guard) migrateWith(ctx context.Context, client sender, recipe, name string) (*Rotated, error) {
	return g.rotated(ctx, client, C.KMIP_AGILITY_TASK_MIGRATE, recipe, name, nil)
}

// Reencrypt encrypts data, which an old key did, under the key in use named
// name, which has to be what the recipe says now; nil, without an error, if
// that key encrypted it already. Store what it gives whole before letting go
// of data: nothing is given that was not checked, and if it fails data is as
// good as before. options may be nil.
//
// The plaintext does not leave the server, and the error is
// StatusPlaintextNeeded if it cannot do it, as Cosmian KMS 5.30.0. With
// ThroughTheClient it comes to this program and goes back. It is never given
// nor logged, and the copies of this package are wiped, in C and in Go; not
// one that the Go runtime or the core's module may have made of them.
//
// StatusWrongData if what the server encrypted is not the same data.
func (g *Guard) Reencrypt(ctx context.Context, client *kmipkit.Client, recipe, name string, data Encrypted, options *ReencryptOptions) (*Encrypted, error) {
	return g.reencryptWith(ctx, byClient(client), recipe, name, data, options)
}

func (g *Guard) reencryptWith(ctx context.Context, client sender, recipe, name string, data Encrypted, options *ReencryptOptions) (*Encrypted, error) {
	if options == nil {
		options = &ReencryptOptions{}
	}
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_REENCRYPT, recipe, name, func(task *C.kmip_agility_task, texts *cstrings) {
		old := lent[C.kmip_agility_encrypted](texts, C.sizeof_kmip_agility_encrypted)
		old.size = C.sizeof_kmip_agility_encrypted
		old.unique_identifier = texts.text(data.UniqueIdentifier)
		old.identifier_kind = texts.kind(data.Reference)
		old.data = texts.bytes(data.Data)
		old.iv_counter_nonce = texts.bytes(data.IVCounterNonce)
		old.authenticated_encryption_tag = texts.bytes(data.AuthenticatedEncryptionTag)
		old.authenticated_encryption_additional_data = texts.bytes(data.AuthenticatedEncryptionAdditionalData)
		old.cryptographic_parameters = texts.item(data.CryptographicParameters)
		task.encrypted = old
		task.cryptographic_parameters = texts.item(options.CryptographicParameters)
		if options.ThroughTheClient {
			task.options = C.KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT
		}
	})
	return done.encrypted, err
}

// SignDual signs data with the keys in use of two recipes, of different
// kinds (algorithm or length): two signatures, in the order of keys, for the
// program to keep both. If either fails it fails, and gives none. A nil data
// is an error: []byte{} signs no bytes.
func (g *Guard) SignDual(ctx context.Context, client *kmipkit.Client, keys [2]SignWith, data []byte) ([2]KeySignature, error) {
	return g.signDualWith(ctx, byClient(client), keys, data)
}

func (g *Guard) signDualWith(ctx context.Context, client sender, keys [2]SignWith, data []byte) ([2]KeySignature, error) {
	if data == nil {
		return [2]KeySignature{}, argument("there is no data to sign: it is nil")
	}
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_SIGN_DUAL, "", "", func(task *C.kmip_agility_task, texts *cstrings) {
		task.data = texts.given(data)
		for index, key := range keys {
			with := lent[C.kmip_agility_sign_with](texts, C.sizeof_kmip_agility_sign_with)
			with.size = C.sizeof_kmip_agility_sign_with
			with.recipe, with.name = texts.text(key.Recipe), texts.text(key.Name)
			with.cryptographic_parameters = texts.item(key.CryptographicParameters)
			task.keys[index] = with
		}
	})
	return done.signatures, err
}

// VerifyDual verifies the two signatures of data; a nil data, or a nil
// Signature, is an error. The error is nil only if they are what was asked for, by default both valid; otherwise it is
// StatusNotVerified, and what each is in Error.Checks. What it returns says,
// with OneIsEnough, which is valid; with an error, both are unknown. options
// may be nil.
//
// Whose the keys are is the program's to know: identifiers that came with
// the data from somebody else prove nothing.
func (g *Guard) VerifyDual(ctx context.Context, client *kmipkit.Client, data []byte, signatures [2]KeySignature, options *VerifyOptions) ([2]SignatureCheck, error) {
	return g.verifyDualWith(ctx, byClient(client), data, signatures, options)
}

func (g *Guard) verifyDualWith(ctx context.Context, client sender, data []byte, signatures [2]KeySignature, options *VerifyOptions) ([2]SignatureCheck, error) {
	if data == nil || signatures[0].Signature == nil || signatures[1].Signature == nil {
		return [2]SignatureCheck{}, argument("there is nothing to verify: the data, or a signature, is nil")
	}
	if options == nil {
		options = &VerifyOptions{}
	}
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_VERIFY_DUAL, "", "", func(task *C.kmip_agility_task, texts *cstrings) {
		task.data = texts.given(data)
		for index, signature := range signatures {
			held := lent[C.kmip_agility_signature](texts, C.sizeof_kmip_agility_signature)
			held.size = C.sizeof_kmip_agility_signature
			held.public_key = texts.text(signature.PublicKey)
			held.public_key_kind = texts.kind(signature.Reference)
			held.signature = texts.given(signature.Signature)
			held.cryptographic_parameters = texts.item(signature.CryptographicParameters)
			task.signatures[index] = held
		}
		if options.OneIsEnough {
			task.options |= C.KMIP_AGILITY_OPTION_ONE_IS_ENOUGH
		}
		if options.AcceptDenied {
			task.options |= C.KMIP_AGILITY_OPTION_ACCEPT_DENIED
		}
		if options.WithoutPrivateKey {
			task.options |= C.KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY
		}
	})
	return done.checks, err
}

// kind is that of an identifier for the library, which one older than 1.3.0
// does not look at.
func (t *cstrings) kind(reference bool) C.uint32_t {
	if !reference {
		return C.KMIP_ID_TEXT
	}
	if C.kmipkit_agility_go_from_130() == 0 && t.err == nil {
		t.err = before130()
	}
	return C.KMIP_ID_REFERENCE
}

// id is an identifier, or a reference, and its kind; another form of ID is
// refused.
func (t *cstrings) id(id kmipkit.ID, what string) (*C.char, C.uint32_t) {
	if id.Kind != kmipkit.IDText && id.Kind != kmipkit.IDReference && t.err == nil {
		t.err = argument("%s is an identifier or a reference, not %v", what, id)
	}
	return t.text(id.Text), t.kind(id.Kind == kmipkit.IDReference)
}

// lent is a structure in C memory, all zeros, freed with texts.
func lent[T any](texts *cstrings, size C.size_t) *T {
	return (*T)(unsafe.Pointer(unsafe.SliceData(texts.block(int(size)))))
}

// offset is an Offset for C, in seconds; nil is absent.
func (s *cstrings) offset(after *time.Duration) *C.uint32_t {
	if after == nil {
		return nil
	}
	seconds := *after / time.Second
	if *after < 0 || int64(seconds) > math.MaxUint32 {
		if s.err == nil {
			s.err = argument("the offset is negative or too long (%v)", *after)
		}
		return nil
	}
	offset := lent[C.uint32_t](s, C.sizeof_uint32_t)
	*offset = C.uint32_t(seconds)
	return offset
}

// block is size bytes of C memory, all zeros, wiped and freed with the rest.
func (s *cstrings) block(size int) []byte {
	// cgo's calloc does not give NULL: it ends the program.
	block := unsafe.Slice((*byte)(C.calloc(C.size_t(max(size, 1)), 1)), max(size, 1))
	s.blocks = append(s.blocks, block)
	return block
}

// bytes is data for C; nil is absent.
func (s *cstrings) bytes(data []byte) C.kmip_bytes {
	if data == nil {
		return C.kmip_bytes{}
	}
	return s.given(data)
}

// given is data for C, nil being empty.
func (s *cstrings) given(data []byte) C.kmip_bytes {
	block := s.block(len(data))
	copy(block, data)
	return C.kmip_bytes{data: (*C.uint8_t)(unsafe.SliceData(block)), len: C.size_t(len(data))}
}

// item is an item in TTLV for C; nil is absent.
func (s *cstrings) item(item *kmipkit.Item) C.kmip_bytes {
	if item == nil {
		return C.kmip_bytes{}
	}
	encoded, err := kmipkit.Encode(item, kmipkit.EncodingTTLV)
	// It may hold Input Key Material.
	defer clear(encoded)
	if err != nil && s.err == nil {
		s.err = err
	}
	return s.given(encoded)
}

// bytesOf is a copy of bytes of the library; nil if absent.
func bytesOf(bytes C.kmip_bytes) []byte {
	if bytes.data == nil {
		return nil
	}
	return append([]byte{}, unsafe.Slice((*byte)(bytes.data), int(bytes.len))...)
}

// itemOf is an item the library gave in TTLV; nil if absent.
func itemOf(bytes C.kmip_bytes) (*kmipkit.Item, error) {
	encoded := bytesOf(bytes)
	defer clear(encoded)
	if encoded == nil {
		return nil, nil
	}
	return kmipkit.Decode(kmipkit.EncodingTTLV, encoded)
}

// result is what a task gave: each field, of the tasks that have it.
type result struct {
	key        kmipkit.ID
	json       string
	encrypted  *Encrypted
	signatures [2]KeySignature
	checks     [2]SignatureCheck
}

// resultOf copies it: the step is freed.
func resultOf(step *C.kmip_agility_step) (result, error) {
	done := result{key: idOfStep(step), json: C.GoString(step.json)}
	var failed error
	if data := step.encrypted; data != nil {
		parameters, err := itemOf(data.cryptographic_parameters)
		failed = err
		done.encrypted = &Encrypted{
			UniqueIdentifier:                      C.GoString(data.unique_identifier),
			Data:                                  bytesOf(data.data),
			IVCounterNonce:                        bytesOf(data.iv_counter_nonce),
			AuthenticatedEncryptionTag:            bytesOf(data.authenticated_encryption_tag),
			AuthenticatedEncryptionAdditionalData: bytesOf(data.authenticated_encryption_additional_data),
			CryptographicParameters:               parameters,
			// An older library's has no kind.
			Reference: uintptr(data.size) >= unsafe.Offsetof(data.identifier_kind)+unsafe.Sizeof(data.identifier_kind) &&
				data.identifier_kind == C.KMIP_ID_REFERENCE,
		}
	}
	for index, signature := range step.signatures {
		if signature != nil {
			parameters, err := itemOf(signature.cryptographic_parameters)
			failed = errors.Join(failed, err)
			done.signatures[index] = KeySignature{
				PublicKey:               C.GoString(signature.public_key),
				Signature:               bytesOf(signature.signature),
				CryptographicParameters: parameters,
				Reference: uintptr(signature.size) >= unsafe.Offsetof(signature.public_key_kind)+unsafe.Sizeof(signature.public_key_kind) &&
					signature.public_key_kind == C.KMIP_ID_REFERENCE,
			}
		}
		done.checks[index] = checkOf(uint32(step.checks[index]), C.GoString(step.check_whys[index]))
	}
	if failed != nil {
		return result{}, failed
	}
	return done, nil
}
