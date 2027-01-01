package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
// #include "shim.h"
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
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
	_ struct{}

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
	// on.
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

// idFromC is a copy of an identifier of the library; the zero ID if there is none.
func idFromC(id C.kmip_id) kmipkit.ID {
	return idGiven(C.GoString(id.text), uint32(id.kind))
}

// idAt is the same of one that may be nil.
func idAt(id *C.kmip_id) kmipkit.ID {
	if id == nil {
		return kmipkit.ID{}
	}
	return idFromC(*id)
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
	_ struct{}

	Recipe, Name string
	// CryptographicParameters are those to sign with; nil for the key's own.
	CryptographicParameters *kmipkit.Item
}

// KeySignature is a Signature, and what verifies it.
type KeySignature struct {
	_ struct{}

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
	_ struct{}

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
	_ struct{}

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
			Named: idAt(C.kmip_agility_error_named(failure)),
		}
		e.Unfinished.Replaced = idsOf(func(index C.size_t) *C.kmip_id { return C.kmip_agility_error_replaced(failure, index) })
		e.Unfinished.Waiting = idsOf(func(index C.size_t) *C.kmip_id { return C.kmip_agility_error_waiting(failure, index) })
	}
	e.Several = idsOf(func(index C.size_t) *C.kmip_id { return C.kmip_agility_error_several(failure, index) })
	e.During = kmipkit.Operation(C.kmip_agility_error_during(failure))
	e.MayRepeat = bool(C.kmip_agility_error_may_repeat(failure))
	e.back = int(C.kmip_agility_error_cause(failure))
	for left := C.kmip_agility_error_left(failure, 0); left != nil; {
		e.Left = append(e.Left, leftOf(left))
		left = C.kmip_agility_error_left(failure, C.size_t(len(e.Left)))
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

// idsOf are the identifiers that at gives, from index 0 to the first nil.
func idsOf(at func(C.size_t) *C.kmip_id) []kmipkit.ID {
	var all []kmipkit.ID
	for id := at(0); id != nil; id = at(C.size_t(len(all))) {
		all = append(all, idFromC(*id))
	}
	return all
}

// leftOf is a copy of what the library says that is left.
func leftOf(left *C.kmip_left) kmipkit.Left {
	copied := kmipkit.Left{Name: C.GoString(left.name), ObjectType: kmipkit.ObjectType(left.object_type),
		Sure: bool(left.sure), Why: C.GoString(left.why)}
	if left.has_object {
		id := idFromC(left.object)
		copied.Object = &id
	}
	return copied
}

// OldKey is an old key, and how the data under it was encrypted: what the
// program knows of it, and not what the data says. From 1.6.0 on.
type OldKey struct {
	_ struct{}

	// UniqueIdentifier is the identifier of the key.
	UniqueIdentifier string
	// CryptographicParameters are those the data has to say, all of them; nil
	// if it has to say none, and they are the key's own.
	CryptographicParameters *kmipkit.Item
	// Reference is whether UniqueIdentifier is a Reference of KMIP 3.0, as in
	// Encrypted.
	Reference bool
}

// ReencryptOptions are the options of Reencrypt.
type ReencryptOptions struct {
	_ struct{}

	// ThroughTheClient lets the plaintext come to this program and go back,
	// if the server cannot do without it.
	ThroughTheClient bool
	// CryptographicParameters are those of the new data; nil for the key's
	// own. For a mode with an IV, with RandomIV.
	CryptographicParameters *kmipkit.Item
	// OldKeys are the old keys whose data is encrypted again, each with the
	// parameters of its data: the key and the parameters that the data says
	// have to be those of one of them. Without any, the key has to be the one
	// in use, or one it replaced, as the server's links say, and the data has
	// to have a tag that the server checks. From 1.6.0 on.
	OldKeys []OldKey
}

// VerifyOptions are the options of VerifyDual. What each accepts is less
// than two good signatures of two sound keys.
type VerifyOptions struct {
	_ struct{}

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
//
// A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the
// name (from 2.0.0 on): it signs a text of the library's own, and the server has
// to say that the signature is valid, and that it is not of another text. So this
// program needs to be allowed to Sign and Signature Verify, or to call MigrateWith.
// PlanMigration says what this would do.
func (g *Guard) Migrate(ctx context.Context, client *kmipkit.Client, recipe, name string) (*Rotated, error) {
	return g.migrateWith(ctx, byClient(client), recipe, name, nil)
}

// MigrateOptions are the options of MigrateWith. From 2.0.0 on.
type MigrateOptions struct {
	_ struct{}

	// WithoutTrial: the new pair is not tried before it gets the name, for a
	// program that may not sign.
	WithoutTrial bool
}

// MigrateWith is Migrate with its options, which may be nil. From 2.0.0 on.
func (g *Guard) MigrateWith(ctx context.Context, client *kmipkit.Client, recipe, name string, options *MigrateOptions) (*Rotated, error) {
	return g.migrateWith(ctx, byClient(client), recipe, name, options)
}

func (g *Guard) migrateWith(ctx context.Context, client sender, recipe, name string, options *MigrateOptions) (*Rotated, error) {
	return g.rotated(ctx, client, C.KMIP_AGILITY_TASK_MIGRATE, recipe, name, func(task *C.kmip_agility_task, _ *cstrings) {
		if options != nil && options.WithoutTrial {
			task.options = C.KMIP_AGILITY_OPTION_WITHOUT_TRIAL
		}
	})
}

// PlannedKey is a key of a MigrationPlan. What is nil, the server or the recipe
// did not say. From 2.0.0 on.
type PlannedKey struct {
	_ struct{}

	// UniqueIdentifier is the key; without a Text if it is still to be made.
	UniqueIdentifier kmipkit.ID                      `json:"unique_identifier"`
	Algorithm        *kmipkit.CryptographicAlgorithm `json:"algorithm"`
	// Length is in bits.
	Length *int32                          `json:"length"`
	Usage  *kmipkit.CryptographicUsageMask `json:"usage"`
	// State is nil too if it is still to be made.
	State *kmipkit.State `json:"state"`
}

// UnmarshalJSON reads what the library says.
func (k *PlannedKey) UnmarshalJSON(text []byte) error {
	type plain PlannedKey
	var named identifiers
	if err := named.read(text, (*plain)(k)); err != nil {
		return err
	}
	k.UniqueIdentifier, _, _ = named.ids()
	return nil
}

// MigrationPlan is what Migrate would do, as the server was when it was asked.
// It is advice: Migrate looks at everything again. String says it all, for a
// person. From 2.0.0 on.
type MigrationPlan struct {
	_ struct{}

	// Recipe is that of the new key, and Name the one that moves.
	Recipe string `json:"recipe"`
	Name   string `json:"name"`
	// Replaced is the key that loses the name, which stays in the server (of a
	// pair, the private one), and ReplacedPublic its public key.
	Replaced       PlannedKey  `json:"replaced"`
	ReplacedPublic *PlannedKey `json:"replaced_public"`
	// Replacement is the key that gets the name, and ReplacementPublic its public
	// key.
	Replacement       PlannedKey  `json:"replacement"`
	ReplacementPublic *PlannedKey `json:"replacement_public"`
	// GoesOn: an earlier migration made the new key and did not end. Migrate goes
	// on with it, and makes no other.
	GoesOn bool `json:"goes_on"`
	// Certificates are those of the replaced public key, as its Certificate Link
	// says: they are not of the new one, which needs its own. nil, and not empty, if
	// the server did not let it be read.
	Certificates []kmipkit.ID `json:"certificates"`
	// OtherOperation is the usages of the replaced key, or of its public key, that
	// neither new one has: 0 if none, nil if a usage is not known.
	OtherOperation *kmipkit.CryptographicUsageMask `json:"other_operation"`
	// Trial: the new pair is tried before it gets the name, unless
	// MigrateOptions.WithoutTrial says so. nil if the server did not say whether its
	// uses are counted.
	Trial *bool `json:"trial"`
	// Text is all of it in words, a line for each thing.
	Text string `json:"text"`
}

// String is Text.
func (p *MigrationPlan) String() string { return p.Text }

// UnmarshalJSON reads what the library says.
func (p *MigrationPlan) UnmarshalJSON(text []byte) error {
	type plain MigrationPlan
	said := struct {
		*plain
		Certificates []PlannedKey `json:"certificates"`
	}{plain: (*plain)(p)}
	if err := json.Unmarshal(text, &said); err != nil {
		return err
	}
	p.Certificates = nil
	if said.Certificates != nil {
		p.Certificates = []kmipkit.ID{}
	}
	for _, one := range said.Certificates {
		p.Certificates = append(p.Certificates, one.UniqueIdentifier)
	}
	return nil
}

// PlanMigration is what Migrate would do to the key named name; nil, without an
// error, if there is nothing to do. It changes nothing: it only looks for the keys
// and reads their attributes, and it fails where Migrate would before it makes a
// key. It is advice: Migrate looks at everything again. From 2.0.0 on.
func (g *Guard) PlanMigration(ctx context.Context, client *kmipkit.Client, recipe, name string) (*MigrationPlan, error) {
	return g.planWith(ctx, byClient(client), recipe, name)
}

func (g *Guard) planWith(ctx context.Context, client sender, recipe, name string) (*MigrationPlan, error) {
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_PLAN_MIGRATION, recipe, name, nil)
	if err != nil || done.json == "" {
		return nil, err
	}
	return readCheck[*MigrationPlan](done.json)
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
// StatusRefused, and it is not decrypted, if its key or its parameters are not
// among those that OldKeys says.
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
		old.unique_identifier = texts.id(data.UniqueIdentifier, data.Reference)
		old.data = texts.bytes(data.Data)
		old.iv_counter_nonce = texts.bytes(data.IVCounterNonce)
		old.authenticated_encryption_tag = texts.bytes(data.AuthenticatedEncryptionTag)
		old.authenticated_encryption_additional_data = texts.bytes(data.AuthenticatedEncryptionAdditionalData)
		old.cryptographic_parameters = texts.item(data.CryptographicParameters)
		task.encrypted = old
		task.cryptographic_parameters = texts.item(options.CryptographicParameters)
		if count := len(options.OldKeys); count != 0 {
			keys := unsafe.Slice(lent[*C.kmip_agility_old_key](texts, C.size_t(count)*C.size_t(unsafe.Sizeof(uintptr(0)))), count)
			for index, one := range options.OldKeys {
				key := lent[C.kmip_agility_old_key](texts, C.sizeof_kmip_agility_old_key)
				key.size = C.sizeof_kmip_agility_old_key
				key.unique_identifier = texts.id(one.UniqueIdentifier, one.Reference)
				key.cryptographic_parameters = texts.item(one.CryptographicParameters)
				keys[index] = key
			}
			task.old_keys, task.old_keys_count = &keys[0], C.size_t(count)
		}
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
			held.public_key = texts.id(signature.PublicKey, signature.Reference)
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

// id is an identifier for the library.
func (t *cstrings) id(text string, reference bool) C.kmip_id {
	id := C.kmip_id{text: t.text(text)}
	if reference {
		id.kind = C.KMIP_ID_REFERENCE
	}
	return id
}

// idOrReference is the same of an ID; one of another kind is refused.
func (t *cstrings) idOrReference(id kmipkit.ID, what string) C.kmip_id {
	if id.Kind != kmipkit.IDText && id.Kind != kmipkit.IDReference && t.err == nil {
		t.err = argument("%s is an identifier or a reference, not %q", what, id.String())
	}
	return t.id(id.Text, id.Kind == kmipkit.IDReference)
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
	created    bool
	left       []kmipkit.Left
}

// resultOf copies it: the step is freed.
func resultOf(step *C.kmip_agility_step) (result, error) {
	done := result{key: idFromC(step.unique_identifier), json: C.GoString(step.json), created: bool(step.created)}
	for index := range unsafe.Slice(step.left, int(step.left_count)) {
		done.left = append(done.left, leftOf(&unsafe.Slice(step.left, int(step.left_count))[index]))
	}
	var failed error
	if data := step.encrypted; data != nil {
		parameters, err := itemOf(data.cryptographic_parameters)
		failed = err
		done.encrypted = &Encrypted{
			UniqueIdentifier:                      C.GoString(data.unique_identifier.text),
			Data:                                  bytesOf(data.data),
			IVCounterNonce:                        bytesOf(data.iv_counter_nonce),
			AuthenticatedEncryptionTag:            bytesOf(data.authenticated_encryption_tag),
			AuthenticatedEncryptionAdditionalData: bytesOf(data.authenticated_encryption_additional_data),
			CryptographicParameters:               parameters,
			Reference:                             data.unique_identifier.kind == C.KMIP_ID_REFERENCE,
		}
	}
	for index, signature := range step.signatures {
		if signature != nil {
			parameters, err := itemOf(signature.cryptographic_parameters)
			failed = errors.Join(failed, err)
			done.signatures[index] = KeySignature{
				PublicKey:               C.GoString(signature.public_key.text),
				Signature:               bytesOf(signature.signature),
				CryptographicParameters: parameters,
				Reference:               signature.public_key.kind == C.KMIP_ID_REFERENCE,
			}
		}
		done.checks[index] = checkOf(uint32(step.checks[index]), C.GoString(step.check_whys[index]))
	}
	if failed != nil {
		return result{}, failed
	}
	return done, nil
}
