package agility

/*
#include <stdlib.h>
#include "kmipkit_agility.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// RotationProblemKind is what a RotationProblem is.
type RotationProblemKind string

const (
	// ProblemNameNotMoved: a new key does not have the name: another
	// program rotated the key first, or the server does not move names. A
	// Migrate that stopped before its end always has it: call it again.
	ProblemNameNotMoved RotationProblemKind = "name not moved"
	// ProblemNotActive: a new key is not Active, and does not wait for an
	// Offset.
	ProblemNotActive RotationProblemKind = "not active"
	// ProblemDates: a date of a new key ends its use, or will before its
	// next rotation.
	ProblemDates RotationProblemKind = "dates"
	// ProblemReplacedNotActive: with an Offset, a replaced key was not left
	// Active: no key protects data until it passes.
	ProblemReplacedNotActive RotationProblemKind = "replaced not active"
	// ProblemNotMarked: a new key does not have the mark of the policies in
	// force.
	ProblemNotMarked RotationProblemKind = "not marked"
	// ProblemUnread: something could not be read, so it is not known to be
	// right.
	ProblemUnread RotationProblemKind = "unread"
	// ProblemNotAsRecipe: the server made a key that is not what the recipe
	// says, or answered with the one to replace. A rotation neither activates
	// nor marks it; a migration does not move the name to it.
	ProblemNotAsRecipe RotationProblemKind = "not as recipe"
	// ProblemNotLinked, of a migration: the links between the two keys could
	// not be written, or one has another: another program replaces the key
	// too. The name was not moved.
	ProblemNotLinked RotationProblemKind = "not linked"
	// ProblemOtherNames, of a migration: the replaced key has other names,
	// which lead to it.
	ProblemOtherNames RotationProblemKind = "other names"
	// ProblemNotAsReplaced, of a renewal: the new certificate is not for the
	// subject, the names or the key it had to be, or the server answered with
	// the one to replace. Do not install it. From 1.2.0 on.
	ProblemNotAsReplaced RotationProblemKind = "not as replaced"
	// ProblemNotTried, of a migration: the trial of the new pair could not be
	// made, as when the program may not sign (MigrateOptions.WithoutTrial). The
	// name was not moved. From 2.0.0 on.
	ProblemNotTried RotationProblemKind = "not tried"
	// ProblemWrongAnswer, of a migration: in the trial, the server did not say
	// Valid of what the new pair signed, or said it of another text. The name was
	// not moved. From 2.0.0 on.
	ProblemWrongAnswer RotationProblemKind = "wrong answer"
	// ProblemOther: a kind of a newer library that this package does not
	// know.
	ProblemOther RotationProblemKind = "other"
)

// UnmarshalText reads what the library says.
func (k *RotationProblemKind) UnmarshalText(text []byte) error {
	switch read := RotationProblemKind(text); read {
	case ProblemNameNotMoved, ProblemNotActive, ProblemDates,
		ProblemReplacedNotActive, ProblemNotMarked, ProblemUnread,
		ProblemNotAsRecipe, ProblemNotLinked, ProblemOtherNames, ProblemNotAsReplaced,
		ProblemNotTried, ProblemWrongAnswer:
		*k = read
	default:
		*k = ProblemOther
	}
	return nil
}

// RotationProblem is something that is not as it should be after a Rotate, a
// Migrate or a RenewCertificate, although the new key or certificate was made.
type RotationProblem struct {
	_ struct{}

	Kind RotationProblemKind `json:"kind"`
	// Message is the same in words, with the identifier of the key; it may
	// have text of a server: print it with %q.
	Message string `json:"message"`
}

// RotatedKey is one of the two keys of a rotation: its identifiers, as in
// Created, and the states read afterwards: nil if one could not be read,
// and PublicState if it is not a pair.
type RotatedKey struct {
	_ struct{}

	UniqueIdentifier kmipkit.ID     `json:"unique_identifier"`
	PublicKey        kmipkit.ID     `json:"public_key"`
	State            *kmipkit.State `json:"state"`
	PublicState      *kmipkit.State `json:"public_state"`
}

// UnmarshalJSON reads what the library says.
func (k *RotatedKey) UnmarshalJSON(text []byte) error {
	type plain RotatedKey
	var named identifiers
	if err := named.read(text, (*plain)(k)); err != nil {
		return err
	}
	k.UniqueIdentifier, k.PublicKey, _ = named.ids()
	return nil
}

// MarshalJSON writes what UnmarshalJSON reads.
func (k RotatedKey) MarshalJSON() ([]byte, error) {
	type plain RotatedKey
	return identifiersOf(k.UniqueIdentifier, k.PublicKey, kmipkit.ID{}).write(plain(k))
}

// identifiers are those in the library's JSON, each a text with its kind
// (KMIP_ID_*) next to it, which a library before 1.5.0 does not say.
type identifiers struct {
	UniqueIdentifier     string `json:"unique_identifier"`
	UniqueIdentifierKind uint32 `json:"unique_identifier_kind,omitempty"`
	PublicKey            string `json:"public_key,omitempty"`
	PublicKeyKind        uint32 `json:"public_key_kind,omitempty"`
	ReplacedBy           string `json:"replaced_by,omitempty"`
	ReplacedByKind       uint32 `json:"replaced_by_kind,omitempty"`
}

func identifiersOf(unique, public, replacedBy kmipkit.ID) identifiers {
	return identifiers{
		unique.Text, uint32(unique.Kind), public.Text, uint32(public.Kind), replacedBy.Text, uint32(replacedBy.Kind),
	}
}

func (i identifiers) ids() (unique, public, replacedBy kmipkit.ID) {
	return idGiven(i.UniqueIdentifier, i.UniqueIdentifierKind), idGiven(i.PublicKey, i.PublicKeyKind),
		idGiven(i.ReplacedBy, i.ReplacedByKind)
}

// read reads text into i, and its other fields into the structure into points
// to.
func (i *identifiers) read(text []byte, into any) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(text, &fields); err != nil {
		return err
	}
	if err := json.Unmarshal(text, i); err != nil {
		return err
	}
	for _, name := range []string{"unique_identifier", "public_key", "replaced_by"} {
		delete(fields, name)
	}
	others, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return json.Unmarshal(others, into)
}

// write is the JSON of the structure from, with these identifiers.
func (i identifiers) write(from any) ([]byte, error) {
	fields := map[string]json.RawMessage{}
	for _, part := range []any{from, i} {
		text, err := json.Marshal(part)
		if err != nil {
			return nil, err
		}
		for _, name := range []string{"unique_identifier", "public_key", "replaced_by"} {
			delete(fields, name)
		}
		if err := json.Unmarshal(text, &fields); err != nil {
			return nil, err
		}
	}
	return json.Marshal(fields)
}

// Rotated is what Rotate or Migrate did.
type Rotated struct {
	_ struct{}

	// Created is the new key, which has the name now.
	Created RotatedKey `json:"created"`
	// Replaced is the key it replaces, which the server keeps: what
	// decrypts the data encrypted before.
	Replaced RotatedKey `json:"replaced"`
	// Problems are what is not as it should be; empty if nothing is.
	Problems []RotationProblem `json:"problems"`
}

// RotateOptions are the options of Rotate and RotateIfDue.
type RotateOptions struct {
	_ struct{}

	// Offset is after how long the new key is Active, in whole seconds.
	// nil: at once. Until it passes, Key finds no Active key.
	Offset *time.Duration
}

// MadeUnder is which policies a key was made under, as its mark says.
type MadeUnder string

const (
	// MadeUnderInForce: those in force.
	MadeUnderInForce MadeUnder = "in force"
	// MadeUnderOther: another version, or another set of policies.
	MadeUnderOther MadeUnder = "other"
	// MadeUnderUnmarked: it has no mark.
	MadeUnderUnmarked MadeUnder = "unmarked"
	// MadeUnderUnknown: its mark cannot be read; or an answer of a newer
	// library that this package does not know.
	MadeUnderUnknown MadeUnder = "unknown"
	// MadeUnderNotAsked: not looked at, in an inventory without policies
	// (ReadInventory). From 1.3.0 on.
	MadeUnderNotAsked MadeUnder = ""
)

// UnmarshalText reads what the library says.
func (m *MadeUnder) UnmarshalText(text []byte) error {
	switch read := MadeUnder(text); read {
	case MadeUnderInForce, MadeUnderOther, MadeUnderUnmarked, MadeUnderNotAsked:
		*m = read
	default:
		*m = MadeUnderUnknown
	}
	return nil
}

// Rules is whether the rules in force would allow a key to be made today.
type Rules string

const (
	// RulesAllowed: it could be made today.
	RulesAllowed Rules = "allowed"
	// RulesRefused: a rule refuses it.
	RulesRefused Rules = "refused"
	// RulesUnknown: something is not known; or an answer of a newer library
	// that this package does not know.
	RulesUnknown Rules = "unknown"
	// RulesNotAsked: they were not asked, in an inventory without policies
	// (ReadInventory). From 1.3.0 on.
	RulesNotAsked Rules = ""
)

// UnmarshalText reads what the library says.
func (r *Rules) UnmarshalText(text []byte) error {
	switch read := Rules(text); read {
	case RulesAllowed, RulesRefused, RulesNotAsked:
		*r = read
	default:
		*r = RulesUnknown
	}
	return nil
}

// RulesToday is what the rules in force say of a key: with RulesRefused, the
// Policy and its Rule; Why it is refused, or what is not known.
type RulesToday struct {
	_ struct{}

	Rules  Rules  `json:"rules"`
	Policy string `json:"policy"`
	Rule   string `json:"rule"`
	Why    string `json:"why"`
}

// MarkedPolicy is a policy that the mark of a key names: its Version is 16
// digits of its text's SHA-256.
type MarkedPolicy struct {
	_ struct{}

	Name    string `json:"name"`
	Version string `json:"version"`
	Serial  uint64 `json:"serial"`
}

// InventoryKey is a key of an Inventory. Its texts come from the server:
// print them with %q. What the server does not say is nil, or "". In an
// inventory without policies (ReadInventory) nothing is said of them: MadeUnder
// and Today.Rules are ""; Policies, Recipe and Due, empty.
type InventoryKey struct {
	_ struct{}

	// UniqueIdentifier is as the server wrote it: a kmipkit.ReferenceID if as
	// a Reference of KMIP 3.0.
	UniqueIdentifier kmipkit.ID                      `json:"unique_identifier"`
	ObjectType       kmipkit.ObjectType              `json:"object_type"`
	Names            []string                        `json:"names"`
	State            *kmipkit.State                  `json:"state"`
	Algorithm        *kmipkit.CryptographicAlgorithm `json:"algorithm"`
	Length           *int32                          `json:"length"`
	MadeUnder        MadeUnder                       `json:"made_under"`
	// Policies and Recipe are those its mark names.
	Policies []MarkedPolicy `json:"policies"`
	Recipe   string         `json:"recipe"`
	// Today is whether the rules would allow it today.
	Today RulesToday `json:"today"`
	// Due is whether it is older than its recipe's rotate_every; nil if it
	// is not known.
	Due *bool `json:"due"`
	// Failure is why the key could not be read, or "". In an inventory
	// without policies, also which attribute the server gave and cannot be
	// read.
	Failure string `json:"error"`
	// QuantumSafe is whether it resists a quantum computer, from its
	// algorithm and length; nil if it is not known (from 1.1.0 on).
	QuantumSafe *bool `json:"quantum_safe"`
}

// UnmarshalJSON reads what the library says.
func (k *InventoryKey) UnmarshalJSON(text []byte) error {
	type plain InventoryKey
	var named identifiers
	if err := named.read(text, (*plain)(k)); err != nil {
		return err
	}
	k.UniqueIdentifier, _, _ = named.ids()
	return nil
}

// MarshalJSON writes what UnmarshalJSON reads.
func (k InventoryKey) MarshalJSON() ([]byte, error) {
	type plain InventoryKey
	return identifiersOf(k.UniqueIdentifier, kmipkit.ID{}, kmipkit.ID{}).write(plain(k))
}

// Inventory is the keys a client sees (Guard.Inventory, ReadInventory).
type Inventory struct {
	_ struct{}

	Keys []InventoryKey `json:"keys"`
	// Complete is false if the server did not give every key it says it has.
	Complete bool `json:"complete"`
	// JSON is the library's JSON of it, as it was read (from 1.1.0 on). CSV and
	// CBOM do not look at it: they write the Keys there are.
	JSON string `json:"-"`
}

// written is the JSON the library reads, of the keys there are now.
func (i *Inventory) written() (string, error) {
	keys := make([]map[string]json.RawMessage, len(i.Keys))
	for index, key := range i.Keys {
		var err error
		if keys[index], err = fieldsOf(key); err != nil {
			return "", err
		}
		if key.MadeUnder == MadeUnderNotAsked {
			for _, name := range []string{"made_under", "policies", "recipe", "today", "due"} {
				delete(keys[index], name)
			}
			continue
		}
		today, err := fieldsOf(key.Today)
		if err != nil {
			return "", err
		}
		if keys[index]["today"], err = json.Marshal(today); err != nil {
			return "", err
		}
	}
	text, err := json.Marshal(map[string]any{"complete": i.Complete, "keys": keys})
	return string(text), err
}

// fieldsOf are the fields of value in JSON, as the library writes them: null
// for the text that is not known, which Go says with "", and an empty array for
// a nil one.
func fieldsOf(value any) (map[string]json.RawMessage, error) {
	text, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(text, &fields); err != nil {
		return nil, err
	}
	for name, field := range fields {
		switch {
		case string(field) == `""` && name != "unique_identifier":
			fields[name] = json.RawMessage("null")
		case string(field) == "null" && (name == "names" || name == "alternative_names" || name == "policies"):
			fields[name] = json.RawMessage("[]")
		}
	}
	return fields, nil
}

// CSV is the Keys as CSV: a header, then a row for each. No
// request is sent. From 1.1.0 on.
func (i *Inventory) CSV() (string, error) {
	return i.export(C.KMIP_AGILITY_EXPORT_CSV)
}

// CBOM is the Keys as a CycloneDX 1.6 CBOM in JSON. No request is
// sent. From 1.1.0 on.
func (i *Inventory) CBOM() (string, error) {
	return i.export(C.KMIP_AGILITY_EXPORT_CBOM)
}

// CBOMWith is CBOM with the certificates of the same server, that Certificates
// gave (docs/agility.md, "The certificates in the CBOM"). No request is sent.
// From 1.3.0 on.
func (i *Inventory) CBOMWith(certificates *CertificateInventory) (string, error) {
	if certificates == nil {
		return "", argument("the certificates are nil")
	}
	var texts cstrings
	defer texts.free()
	mine, err := i.written()
	if err != nil {
		return "", err
	}
	theirs, err := certificates.written()
	if err != nil {
		return "", err
	}
	keys, others := texts.text(mine), texts.text(theirs)
	if texts.err != nil {
		return "", texts.err
	}
	var out *C.char
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_inventory_cbom(keys, others, &out, e)
	}); err != nil {
		return "", err
	}
	return taken(out), nil
}

func (i *Inventory) export(format C.uint32_t) (string, error) {
	var texts cstrings
	defer texts.free()
	written, err := i.written()
	if err != nil {
		return "", err
	}
	c := texts.text(written)
	if texts.err != nil {
		return "", texts.err
	}
	var out *C.char
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_inventory_export(c, format, &out, e)
	}); err != nil {
		return "", err
	}
	return taken(out), nil
}

// InventoryOptions are the options of Inventory, ReadInventory and Certificates.
type InventoryOptions struct {
	_ struct{}

	// PageSize is how many objects each Locate asks for. 0: 500.
	PageSize int
	// TimeLimit is how long it may take in all; 0: an hour. Negative: for as
	// long as it takes. It is looked at before each request, and the one under
	// way has the time limits of the client. If the server has not ended its
	// list by then, it is an *Error; if it has, the objects that were not read
	// yet are given with their Failure, and are not asked for. From 1.6.0 on.
	TimeLimit time.Duration
}

// toC is o for C; o may be nil.
func (o *InventoryOptions) toC() (C.kmip_agility_inventory_options, error) {
	options := C.kmip_agility_inventory_options{size: C.sizeof_kmip_agility_inventory_options}
	if o == nil {
		return options, nil
	}
	if o.PageSize < 0 || uint64(o.PageSize) > math.MaxUint32 {
		return options, argument("the page size is negative or too large (%d)", o.PageSize)
	}
	options.page_size, options.time_limit_ms = C.uint32_t(o.PageSize), limit(o.TimeLimit)
	return options, nil
}

// Key is the Unique Identifier of the Active key named name; of a pair, the
// private key's, and name + PublicSuffix leads to the public one. It asks
// the server each time, so it follows a rotation. As in the methods that
// follow, client sends each request and its hook sees it. An *Error of
// StatusNotFound or StatusSeveral if it is not one key, and of
// StatusNotKnown if the server did not look at the name. It is as the server
// wrote it: a kmipkit.ReferenceID if as a Reference of KMIP 3.0.
func (g *Guard) Key(ctx context.Context, client *kmipkit.Client, name string) (kmipkit.ID, error) {
	return g.keyWith(ctx, byClient(client), name)
}

func (g *Guard) keyWith(ctx context.Context, client sender, name string) (kmipkit.ID, error) {
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_KEY, "", name, nil)
	return done.key, err
}

// KeyInUse is what KeyOrCreate gives. From 2.0.0 on.
type KeyInUse struct {
	_ struct{}

	// Key is the Unique Identifier of the key, Active and compared with the
	// recipe; as
	// the server wrote it: a kmipkit.ReferenceID if as a Reference of KMIP 3.0.
	Key kmipkit.ID
	// Created is whether this call made it.
	Created bool
	// Left is what this call may have made besides, when its Create had no answer
	// and the key of another was found; nil if nothing.
	Left []kmipkit.Left
}

// KeyOrCreate is the key in use named name, or a new one that recipe says if
// nobody has the name: for a program that starts and wants its key. The key was
// read, and it is Active and compared with the recipe. Unlike CreateKey, which
// leaves a key Pre-Active, this one gives it Active. Symmetric keys only. From
// 2.0.0 on.
//
// What is compared with the recipe: the type, the algorithm, the length and the
// usage mask; Sensitive and Extractable, if it says them; a Protection Storage
// Mask or a NIST Key Type that the server gives; and the recipe that the mark
// of the key names. Nothing else that the recipe sets is, as an Object Group:
// the server or somebody may have changed it since.
//
// It never destroys, renames nor activates what another made, and what it made
// stays. Nothing is made if an archived object has the name, or if a key waits for
// it (StatusUnfinished): Migrate, called again, ends that. More than 16 objects
// with the name are StatusNotKnown.
//
// KMIP has no request that makes a key only if there is none. Where names are
// unique, as KMIP says, two programs at once end with one key. On a server that
// repeats names (Eviden KMS does) they may make two, and one of them at least gets
// StatusSeveral: make the keys of such a server from one place, or before the
// programs start.
//
// The error is as in Rotate, and StatusInterrupted after a Create whose answer did
// not come, or if something failed after it: also if ctx ended, whose error is then
// joined to that one.
func (g *Guard) KeyOrCreate(ctx context.Context, client *kmipkit.Client, recipe, name string) (*KeyInUse, error) {
	return g.keyOrCreateWith(ctx, byClient(client), recipe, name)
}

func (g *Guard) keyOrCreateWith(ctx context.Context, client sender, recipe, name string) (*KeyInUse, error) {
	done, err := g.steps(ctx, client, C.KMIP_AGILITY_TASK_KEY_OR_CREATE, recipe, name, nil)
	if err != nil {
		return nil, err
	}
	return &KeyInUse{Key: done.key, Created: done.created, Left: done.left}, nil
}

// Rotate gives the key named name, made as recipe says, new material with
// Re-key (Re-key Key Pair for a pair): a new key that has its name. The old
// one is left as the server leaves it. options may be nil.
//
// Look at Problems: once the server made the new key this does not fail,
// whatever happens to the requests that follow (the connection lost, ctx
// done, the client closed, a hook that refuses). If it was the Re-key that
// failed, and not a refusal, the server may have made the key: ask Key
// before trying again. Before it, the error is the request's, or an *Error: StatusNotFound, StatusSeveral,
// StatusNotAsRecipe, StatusNotKnown or StatusExpired, and StatusRefused if
// no policy in force has the recipe.
func (g *Guard) Rotate(ctx context.Context, client *kmipkit.Client, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotateWith(ctx, byClient(client), recipe, name, options)
}

func (g *Guard) rotateWith(ctx context.Context, client sender, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotate(ctx, client, C.KMIP_AGILITY_TASK_ROTATE, recipe, name, options)
}

// RotateIfDue is Rotate if the key is older than the rotate_every of its
// recipe; nil, without an error, if it is not due or the recipe has no
// rotate_every. Nothing calls it by itself: call it from one program, or
// one scheduled task.
func (g *Guard) RotateIfDue(ctx context.Context, client *kmipkit.Client, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotateIfDueWith(ctx, byClient(client), recipe, name, options)
}

func (g *Guard) rotateIfDueWith(ctx context.Context, client sender, recipe, name string, options *RotateOptions) (*Rotated, error) {
	return g.rotate(ctx, client, C.KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe, name, options)
}

func (g *Guard) rotate(ctx context.Context, client sender, kind C.uint32_t, recipe, name string, options *RotateOptions) (*Rotated, error) {
	if options == nil || options.Offset == nil {
		return g.rotated(ctx, client, kind, recipe, name, nil)
	}
	return g.rotated(ctx, client, kind, recipe, name, func(task *C.kmip_agility_task, texts *cstrings) {
		task.offset = texts.offset(options.Offset)
	})
}

// rotated does a task that makes a key: nil if there was nothing to do.
func (g *Guard) rotated(ctx context.Context, client sender, kind C.uint32_t, recipe, name string, fill func(*C.kmip_agility_task, *cstrings)) (*Rotated, error) {
	done, err := g.steps(ctx, client, kind, recipe, name, fill)
	if err != nil || done.json == "" {
		return nil, err
	}
	return readCheck[*Rotated](done.json)
}

// Inventory is the keys client sees and, of each, which policies it was
// made under, whether the rules would allow it today and whether it is due
// to rotate. It only reads: a Locate for each page, then a request for each
// key. It fails only if the keys cannot be listed, in the TimeLimit of the
// options too, or ctx ends first. options may be nil.
func (g *Guard) Inventory(ctx context.Context, client *kmipkit.Client, options *InventoryOptions) (*Inventory, error) {
	return g.inventoryWith(ctx, byClient(client), options)
}

func (g *Guard) inventoryWith(ctx context.Context, client sender, options *InventoryOptions) (*Inventory, error) {
	if client == nil {
		return nil, argument("the client, or the pool, is nil")
	}
	given, err := options.toC()
	if err != nil {
		return nil, err
	}
	pointer, err := g.get()
	if err != nil {
		return nil, err
	}
	// As in steps: until the task ends, and not only until it begins.
	defer runtime.KeepAlive(g)
	done, err := runSteps(ctx, client, false, func(version C.uint32_t, steps **C.kmip_agility_steps, e **C.kmip_agility_error) C.kmip_status {
		defer g.done()
		return C.kmip_agility_inventory_start(pointer, &given, version, steps, e)
	})
	if err != nil {
		return nil, err
	}
	return inventoryOf(done.json)
}

// ReadInventory is the keys client sees, compared with nothing: for a program
// without policies that wants to know what is in the server. It needs no
// Guard. It only reads, as Guard.Inventory, and fails only if the keys cannot
// be listed or ctx ends first: a key that cannot be read has its Failure.
// options may be nil. From 1.3.0 on.
func ReadInventory(ctx context.Context, client *kmipkit.Client, options *InventoryOptions) (*Inventory, error) {
	return readInventoryWith(ctx, byClient(client), options)
}

func readInventoryWith(ctx context.Context, client sender, options *InventoryOptions) (*Inventory, error) {
	if client == nil {
		return nil, argument("the client, or the pool, is nil")
	}
	given, err := options.toC()
	if err != nil {
		return nil, err
	}
	done, err := runSteps(ctx, client, false, func(version C.uint32_t, steps **C.kmip_agility_steps, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_inventory_start(nil, &given, version, steps, e)
	})
	if err != nil {
		return nil, err
	}
	return inventoryOf(done.json)
}

func inventoryOf(json string) (*Inventory, error) {
	inventory, err := readCheck[*Inventory](json)
	if inventory != nil {
		inventory.JSON = json
	}
	return inventory, err
}

// sender is what sends the requests of a task: a Client, or an AsyncPool.
type sender interface {
	Version() kmipkit.Version
	NewBatch() *kmipkit.Batch
	Send(ctx context.Context, request kmipkit.Request, response kmipkit.Response) error
	SendRaw(ctx context.Context, request kmipkit.Request, options *kmipkit.CallOptions) (*kmipkit.Item, error)
}

// byClient is client as a sender: nil, which is refused, for none.
func byClient(client *kmipkit.Client) sender {
	if client == nil {
		return nil
	}
	return client
}

// steps does a task of kind, whose other fields fill writes if there are.
func (g *Guard) steps(ctx context.Context, client sender, kind C.uint32_t, recipe, name string, fill func(*C.kmip_agility_task, *cstrings)) (result, error) {
	if client == nil {
		return result{}, argument("the client, or the pool, is nil")
	}
	var texts cstrings
	defer texts.free()
	task := lent[C.kmip_agility_task](&texts, C.sizeof_kmip_agility_task)
	task.size, task.kind = C.sizeof_kmip_agility_task, kind
	task.recipe, task.name = texts.text(recipe), texts.text(name)
	if fill != nil {
		fill(task, &texts)
	}
	if texts.err != nil {
		return result{}, texts.err
	}
	pointer, err := g.get()
	if err != nil {
		return result{}, err
	}
	// Until the task ends: the hook may be one that only asks it, and its
	// listener is told every finding.
	defer runtime.KeepAlive(g)
	makes := kind == C.KMIP_AGILITY_TASK_ROTATE || kind == C.KMIP_AGILITY_TASK_ROTATE_IF_DUE ||
		kind == C.KMIP_AGILITY_TASK_MIGRATE || kind == C.KMIP_AGILITY_TASK_KEY_OR_CREATE
	return runSteps(ctx, client, makes, func(version C.uint32_t, steps **C.kmip_agility_steps, e **C.kmip_agility_error) C.kmip_status {
		// Not until the task ends: a function of the client may close the guard.
		defer g.done()
		return C.kmip_agility_guard_start(pointer, task, version, steps, e)
	})
}

// runSteps does the task start begins: the library says each request and
// what the answers mean, and client sends it (decision 0039). makes says
// whether it makes an object: one that makes none is not waited for in a pool
// once its context ends. What a request fails with is told to the
// library, which knows whether it was made: only then does it not end the
// task.
func runSteps(ctx context.Context, client sender, makes bool, start func(C.uint32_t, **C.kmip_agility_steps, **C.kmip_agility_error) C.kmip_status) (result, error) {
	if !makes {
		client = asItIs(client)
	}
	var steps *C.kmip_agility_steps
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return start(C.uint32_t(client.Version()), &steps, e)
	}); err != nil {
		return result{}, err
	}
	defer C.kmip_agility_steps_free(steps)
	if hand, is := client.(*byHand); is {
		if err := hand.begun(ctx); err != nil {
			return result{}, err
		}
	}

	var stopped error
	var failures []error
	sent := false // whether the server may have a request of the task
	for {
		step := C.kmip_agility_step{size: C.sizeof_kmip_agility_step}
		err := call(func(e **C.kmip_agility_error) C.kmip_status {
			return C.kmip_agility_steps_next(steps, &step, e)
		})
		if err != nil {
			var ended *Error
			if errors.As(err, &ended) && ended.back > 0 && ended.back <= len(failures) {
				ended.cause = failures[len(failures)-ended.back]
				if ended.Kind == statusSending {
					return result{}, ended.cause
				}
			}
			if stopped != nil && ended != nil && len(ended.Left) > 0 {
				// What is left in the server is told too.
				return result{}, errors.Join(stopped, err)
			}
			if stopped != nil {
				return result{}, stopped
			}
			return result{}, err
		}
		if step.operation == 0 {
			defer C.kmip_agility_step_free(&step)
			return resultOf(&step)
		}
		failure := exchange(ctx, client, steps, &step, &failures)
		var core *kmipkit.Error
		if errors.As(failure, &core) && core.NothingWasSent {
			core.NothingWasSent = !sent
		} else {
			sent = true
		}
		// ctx may be nil, and the one that ended that of the client or the pool.
		// shortcut: that one is seen only by the next request, so a last one that
		// failed otherwise hides it; look at it here if a view ever tells its context.
		ended := failure
		if failure != nil && !ofContext(failure) {
			ended = nil
			if ctx != nil && ctx.Err() != nil {
				ended = errors.Join(ctx.Err(), failure)
			}
		}
		if ended != nil {
			// What makes a key goes on to its end, which knows whether there
			// is one to tell; the library may take the failure for less.
			stopped = ended
			if !makes {
				return result{}, stopped
			}
		}
	}
}

// ofContext reports whether failure is that of a context that ended.
func ofContext(failure error) bool {
	return errors.Is(failure, context.Canceled) || errors.Is(failure, context.DeadlineExceeded)
}

// exchange sends the request of step, which it frees, or all in one message
// if there are several, and tells the library their answers, or what was
// wrong instead: the first failure is returned, and each is added to failures.
func exchange(ctx context.Context, client sender, steps *C.kmip_agility_steps, step *C.kmip_agility_step, failures *[]error) error {
	tell := func(payload []byte, failure error) {
		tell(steps, payload, failure)
		if failure != nil {
			*failures = append(*failures, failure)
		}
	}
	defer C.kmip_agility_step_free(step)
	if hand, is := client.(*byHand); is {
		return hand.exchange(ctx, step, tell)
	}
	if step.next == nil && !bool(step.ephemeral) {
		payload, err := send(ctx, client, step)
		tell(payload, err)
		return err
	}
	batch := client.NewBatch()
	var receipts []kmipkit.Receipt
	var responses []kmipkit.Response
	for part := step; part != nil; part = part.next {
		request, wipe, err := requestOf(part)
		defer wipe()
		operation := kmipkit.Operation(part.operation)
		if err == nil && operation != kmipkit.OperationDecrypt && operation != kmipkit.OperationEncrypt {
			err = unknown(operation) // payloadOf would lose its answer.
		}
		response := kmipkit.NewResponse(operation)
		// It may have the plaintext, of a server that does not keep it to itself.
		if answer, ok := response.(interface{ Wipe() }); ok {
			defer answer.Wipe()
		}
		if err == nil {
			var receipt kmipkit.Receipt
			receipt, err = batch.Add(request, response)
			if err == nil && bool(part.ephemeral) {
				err = batch.Ephemeral(receipt)
			}
			if bool(part.send_once) {
				kmipkit.BatchOnce(batch)
			}
			receipts, responses = append(receipts, receipt), append(responses, response)
		}
		if err != nil {
			tell(nil, err)
			return err
		}
	}
	results, err := sendBatch(ctx, client, batch)
	if err != nil {
		tell(nil, err)
		return err
	}
	defer results.Wipe()
	var first error
	for index, receipt := range receipts {
		payload, err := payloadOf(responses[index], results.Err(receipt))
		if first == nil {
			first = err
		}
		tell(payload, err)
	}
	return first
}

// payloadOf is the answer of a Decrypt or an Encrypt of a batch as a
// payload: what the library reads of it, which is all but the identifier it
// asked with. failure is how the request failed, or nil.
func payloadOf(response kmipkit.Response, failure error) ([]byte, error) {
	if failure != nil {
		return nil, failure
	}
	payload := kmipkit.Structure(kmipkit.TagResponsePayload)
	add := func(tag kmipkit.Tag, data []byte) {
		if data != nil {
			payload.Add(kmipkit.Bytes(tag, data))
		}
	}
	switch answer := response.(type) {
	case *kmipkit.DecryptResponse:
		add(kmipkit.TagData, answer.Data)
	case *kmipkit.EncryptResponse:
		add(kmipkit.TagData, answer.Data)
		add(kmipkit.TagIVCounterNonce, answer.IVCounterNonce)
		add(kmipkit.TagAuthenticatedEncryptionTag, answer.AuthenticatedEncryptionTag)
	}
	defer payload.Wipe()
	return kmipkit.Encode(payload, kmipkit.EncodingTTLV)
}

// tell gives the library the answer of a request, which is wiped, or why
// there is none.
func tell(steps *C.kmip_agility_steps, payload []byte, failure error) {
	defer clear(payload)
	data, length := (*C.uint8_t)(unsafe.SliceData(payload)), C.size_t(len(payload))
	if failure == nil {
		C.kmip_agility_steps_answer(steps, data, length, nil)
		return
	}
	var texts cstrings
	defer texts.free()
	told := C.kmip_agility_failure{size: C.sizeof_kmip_agility_failure}
	told.message = texts.text(strings.ReplaceAll(failure.Error(), "\x00", ""))
	var core *kmipkit.Error
	if errors.As(failure, &core) {
		told.status = C.kmip_status(core.Kind)
		told.result_status = C.uint32_t(core.ResultStatus)
		told.result_reason = C.uint32_t(core.ResultReason)
		told.connection_lost = C.bool(core.ConnectionFailure)
		told.nothing_was_sent = C.bool(core.NothingWasSent)
		if len(core.CorrelationValue) > 0 {
			value := C.CBytes(core.CorrelationValue)
			defer C.free(value)
			told.correlation_value = C.kmip_bytes{data: (*C.uint8_t)(value), len: C.size_t(len(core.CorrelationValue))}
		}
	}
	if ofContext(failure) {
		// Nor is anything else asked once the context ended.
		told.connection_lost = true
	}
	C.kmip_agility_steps_answer(steps, data, length, &told)
}

// send sends the request of step, and gives the payload of the answer.
func send(ctx context.Context, client sender, step *C.kmip_agility_step) ([]byte, error) {
	request, wipe, err := requestOf(step)
	defer wipe()
	if err != nil {
		return nil, err
	}
	var options *kmipkit.CallOptions
	if bool(step.send_once) {
		options = kmipkit.CallOnce(nil)
	}
	answer, err := client.SendRaw(ctx, request, options)
	if err != nil {
		return nil, err
	}
	defer answer.Wipe()
	return kmipkit.Encode(answer, kmipkit.EncodingTTLV)
}

// decoded is a structure of a step, to wipe: it may have the plaintext.
func decoded(data *C.uint8_t, length C.size_t) (*kmipkit.Item, error) {
	// The memory of the step, which lives until it is freed.
	item, err := kmipkit.Decode(kmipkit.EncodingTTLV, unsafe.Slice((*byte)(data), int(length)))
	if err != nil {
		return kmipkit.Structure(0), fmt.Errorf("kmipkit-agility: %w", err)
	}
	return item, nil
}

// requestOf is the request of step, typed, and what wipes it once sent.
func requestOf(step *C.kmip_agility_step) (kmipkit.Request, func(), error) {
	listed, err := decoded(step.items, step.items_len)
	held, wrong := decoded(step.fields, step.fields_len)
	wipe := func() {
		listed.Wipe()
		held.Wipe()
	}
	if err = errors.Join(err, wrong); err != nil {
		return nil, wipe, err
	}
	// An ID cannot carry it: the request would name no object, and the server
	// would take the one of the ID Placeholder.
	if step.unique_identifier.text != nil && *step.unique_identifier.text == 0 {
		return nil, wipe, argument("the unique identifier of an object is empty")
	}
	asked := asked{
		operation: kmipkit.Operation(step.operation), id: idFromC(step.unique_identifier),
		most: int32(step.maximum_items), past: int32(step.offset_items), items: listed.Items,
	}
	if step.has_offset {
		seconds := uint32(step.offset)
		asked.offset = &seconds
	}
	request, err := asked.request(held.Items)
	return request, wipe, err
}

// asked is what a step asks for, without its fields.
type asked struct {
	operation  kmipkit.Operation
	id         kmipkit.ID
	offset     *uint32
	most, past int32
	items      []*kmipkit.Item
}

// request is the request, typed, with the fields held. One this package does
// not know is an error: without it the request would ask for something else.
func (a asked) request(held []*kmipkit.Item) (kmipkit.Request, error) {
	id, items, fields := a.id, a.items, map[kmipkit.Tag]*kmipkit.Item{}
	for _, field := range held {
		fields[field.Tag] = field
	}
	take := func(tag kmipkit.Tag) *kmipkit.Item {
		field := fields[tag]
		delete(fields, tag)
		return field
	}
	// One of another type is left, and so is not known.
	bytes := func(tag kmipkit.Tag) []byte {
		if field := fields[tag]; field != nil && field.Type == kmipkit.ItemTypeByteString {
			return take(tag).Bytes
		}
		return nil
	}
	requestType := func() kmipkit.CertificateRequestType {
		value, ok := fields[kmipkit.TagCertificateRequestType].AsEnumeration()
		if ok {
			take(kmipkit.TagCertificateRequestType)
		}
		return kmipkit.CertificateRequestType(value)
	}
	list := func(tag kmipkit.Tag) *kmipkit.Attributes {
		if field := take(tag); field != nil {
			return kmipkit.NewAttributes().Add(field.Items...)
		}
		return nil
	}
	data := func() kmipkit.OperationData {
		if of, ok := fields[kmipkit.TagData].AsEnumeration(); ok {
			take(kmipkit.TagData)
			return kmipkit.DataOutputOf(kmipkit.Data(of))
		}
		return kmipkit.DataBytes(bytes(kmipkit.TagData))
	}
	var request kmipkit.Request
	switch a.operation {
	case kmipkit.OperationLocate:
		locate := &kmipkit.LocateRequest{Attributes: kmipkit.NewAttributes().Add(items...)}
		if value, ok := fields[kmipkit.TagStorageStatusMask].AsInteger(); ok {
			take(kmipkit.TagStorageStatusMask)
			mask := kmipkit.StorageStatusMask(value)
			locate.StorageStatusMask = &mask
		}
		if a.most != 0 {
			locate.MaximumItems = &a.most
		}
		if a.past != 0 {
			locate.OffsetItems = &a.past
		}
		request = locate
	case kmipkit.OperationGetAttributes:
		request = &kmipkit.GetAttributesRequest{UniqueIdentifier: id, AttributeReferences: items}
	case kmipkit.OperationQuery:
		if function, ok := fields[kmipkit.TagQueryFunction].AsEnumeration(); ok {
			take(kmipkit.TagQueryFunction)
			request = &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunction(function)}}
		}
	case kmipkit.OperationActivate:
		request = &kmipkit.ActivateRequest{UniqueIdentifier: id}
	case kmipkit.OperationReKey:
		request = &kmipkit.ReKeyRequest{UniqueIdentifier: id, Offset: a.offset}
	case kmipkit.OperationReKeyKeyPair:
		request = &kmipkit.ReKeyKeyPairRequest{PrivateKeyUniqueIdentifier: id, Offset: a.offset}
	case kmipkit.OperationAddAttribute:
		if len(items) == 1 {
			request = &kmipkit.AddAttributeRequest{UniqueIdentifier: id, NewAttribute: items[0]}
		}
	case kmipkit.OperationModifyAttribute:
		if len(items) == 2 {
			request = &kmipkit.ModifyAttributeRequest{UniqueIdentifier: id, NewAttribute: items[0], CurrentAttribute: items[1]}
		}
	case kmipkit.OperationDeleteAttribute:
		if len(items) == 1 {
			request = &kmipkit.DeleteAttributeRequest{UniqueIdentifier: id, CurrentAttribute: items[0]}
		}
	case kmipkit.OperationCreate:
		if kind := take(kmipkit.TagObjectType); kind != nil {
			number, _ := kind.AsEnumeration()
			request = &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectType(number), Attributes: kmipkit.NewAttributes().Add(items...)}
		}
	case kmipkit.OperationCreateKeyPair:
		request = &kmipkit.CreateKeyPairRequest{
			CommonAttributes:     list(kmipkit.TagCommonAttributes),
			PrivateKeyAttributes: list(kmipkit.TagPrivateKeyAttributes),
			PublicKeyAttributes:  list(kmipkit.TagPublicKeyAttributes),
		}
	case kmipkit.OperationEncrypt:
		request = &kmipkit.EncryptRequest{
			UniqueIdentifier: id, CryptographicParameters: take(kmipkit.TagCryptographicParameters),
			Data: data(), IVCounterNonce: bytes(kmipkit.TagIVCounterNonce),
			AuthenticatedEncryptionAdditionalData: bytes(kmipkit.TagAuthenticatedEncryptionAdditionalData),
		}
	case kmipkit.OperationDecrypt:
		request = &kmipkit.DecryptRequest{
			UniqueIdentifier: id, CryptographicParameters: take(kmipkit.TagCryptographicParameters),
			Data: data(), IVCounterNonce: bytes(kmipkit.TagIVCounterNonce),
			AuthenticatedEncryptionAdditionalData: bytes(kmipkit.TagAuthenticatedEncryptionAdditionalData),
			AuthenticatedEncryptionTag:            bytes(kmipkit.TagAuthenticatedEncryptionTag),
		}
	case kmipkit.OperationSign:
		request = &kmipkit.SignRequest{
			UniqueIdentifier: id, CryptographicParameters: take(kmipkit.TagCryptographicParameters), Data: data(),
		}
	case kmipkit.OperationSignatureVerify:
		request = &kmipkit.SignatureVerifyRequest{
			UniqueIdentifier: id, CryptographicParameters: take(kmipkit.TagCryptographicParameters),
			Data: data(), SignatureData: bytes(kmipkit.TagSignatureData),
		}
	case kmipkit.OperationGet:
		request = &kmipkit.GetRequest{UniqueIdentifier: id}
	case kmipkit.OperationCertify:
		request = &kmipkit.CertifyRequest{
			CertificateRequestType: requestType(), CertificateRequestValue: bytes(kmipkit.TagCertificateRequestValue),
			UniqueIdentifier: id, Attributes: list(kmipkit.TagAttributes),
		}
	case kmipkit.OperationReCertify:
		request = &kmipkit.ReCertifyRequest{
			CertificateRequestType: requestType(), CertificateRequestValue: bytes(kmipkit.TagCertificateRequestValue),
			UniqueIdentifier: id, Offset: a.offset, Attributes: list(kmipkit.TagAttributes),
		}
	}
	if request == nil || len(fields) != 0 {
		return nil, unknown(a.operation)
	}
	return request, nil
}

func unknown(operation kmipkit.Operation) error {
	return &Error{Kind: StatusInternal, Message: fmt.Sprintf(
		"kmipkit-agility: a request this package does not know (%d)", uint32(operation))}
}
