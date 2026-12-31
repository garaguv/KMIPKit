package agility_test

// Migration, re-encryption and two signatures (decision 0040), with the
// client of the core's module.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const changing = `format: 1
name: payments
serial: %[1]d
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: %[1]d
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: %[2]s, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  classic:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
`

func (on *connected) policy(text string) {
	on.t.Helper()
	policy := must(agility.PolicyFromYAML(text))
	defer policy.Close()
	check(on.t, on.guard.SetPolicy(policy))
}

// now puts in force what the policy asks for after it changed.
func (on *connected) now() { on.policy(fmt.Sprintf(changing, 256, "Ed25519")) }

// old makes a key before the policy changed, which it does then.
func (on *connected) old(recipe, name string) kmipkit.ID {
	on.t.Helper()
	on.policy(fmt.Sprintf(changing, 128, "ECDSA"))
	id := on.make(recipe, name)
	on.now()
	return id
}

func (on *connected) migrate(recipe, name string) (*agility.Rotated, error) {
	return on.guard.Migrate(on.ctx, on.client, recipe, name)
}

func (on *connected) key(name string) kmipkit.ID {
	on.t.Helper()
	return must(on.guard.Key(on.ctx, on.client, name))
}

func TestAKeyIsReplacedAndFoundByItsName(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	for _, recipe := range []string{"dek", "signing"} {
		name := "go-migrated-" + recipe
		old := on.old(recipe, name)
		migrated := must(on.migrate(recipe, name))
		if migrated == nil || len(migrated.Problems) != 0 || migrated.Replaced.UniqueIdentifier != old ||
			!active(migrated.Created.State, migrated.Replaced.State) || migrated.Created.PublicKey.IsZero() != (recipe == "dek") {
			t.Fatalf("migrated %+v", migrated)
		}
		if id := on.key(name); id != migrated.Created.UniqueIdentifier {
			t.Fatalf("the name leads to %q", id)
		}
		if again := must(on.migrate(recipe, name)); again != nil {
			t.Fatalf("migrated again: %+v", again)
		}
	}
	if _, err := on.migrate("dek", "go-nobody"); kindOf(err) != agility.StatusNotFound {
		t.Fatal(err)
	}
}

// Before the key is made the request's own error comes back; after it, the
// new key. Then it goes on with the same one, or says which there are. Half
// of the times it is ctx that ends.
func TestAMigrationStoppedAtEachRequestGoesOn(t *testing.T) {
	for _, recipe := range []string{"dek", "signing"} {
		for _, withCtx := range []bool{false, true} {
			t.Run(fmt.Sprint(recipe, withCtx), func(t *testing.T) { stopAtEach(t, recipe, withCtx) })
		}
	}
}

func stopAtEach(t *testing.T, recipe string, withCtx bool) {
	on := connect(t, needServer(t).pairs)
	makes := kmipkit.OperationCreate
	if recipe != "dek" {
		makes = kmipkit.OperationCreateKeyPair
	}
	before, unfinished, continued := 0, 0, 0
	for number := 1; ; number++ {
		name := fmt.Sprintf("go-%s-%t-%d", recipe, withCtx, number)
		old := on.old(recipe, name)
		ctx, cancel := context.WithCancel(on.ctx)
		on.before = func() error {
			if len(on.sent) < number {
				return nil
			}
			return errors.New("the program stopped")
		}
		if withCtx {
			on.before = nil
			on.during = func(kmipkit.Operation) {
				if len(on.sent) == number {
					cancel() // This request goes, and none after it.
				}
			}
		}
		migrated, err := on.guard.Migrate(ctx, on.client, recipe, name)
		on.before, on.during = nil, nil
		sent := len(on.sent)
		cancel()
		if err != nil {
			var refused *kmipkit.Error
			if withCtx != errors.Is(err, context.Canceled) || (!withCtx && !errors.As(err, &refused)) ||
				on.times(makes) != 0 || on.key(name) != old {
				t.Fatalf("before the new key: %v, sent %v", err, on.sent)
			}
			before++
			continue
		}
		if on.times(makes) != 1 || migrated.Created.UniqueIdentifier.IsZero() {
			t.Fatalf("migrated %+v, sent %v", migrated, on.sent)
		}
		id := migrated.Created.UniqueIdentifier
		if len(migrated.Problems) == 0 {
			break
		}
		if sent != number {
			t.Fatalf("%d requests were sent, not %d", sent, number)
		}
		if !slices.ContainsFunc(migrated.Problems, func(p agility.RotationProblem) bool { return p.Kind == agility.ProblemNameNotMoved }) {
			if on.key(name) != id {
				t.Fatalf("the name does not lead to %q", id)
			}
			continue
		}
		again, err := on.migrate(recipe, name)
		if err != nil {
			var why *agility.Error
			if !errors.As(err, &why) || why.Kind != agility.StatusUnfinished || why.Checks != nil ||
				!reflect.DeepEqual(why.Unfinished, &agility.Unfinished{Named: old, Replaced: []kmipkit.ID{old}, Waiting: []kmipkit.ID{id}}) ||
				!strings.Contains(why.Message, old.Text) {
				t.Fatalf("%v: %+v", err, why)
			}
			unfinished++
			continue
		}
		if (again != nil && again.Created.UniqueIdentifier != id) || on.key(name) != id {
			t.Fatalf("it went on as %+v, not with %q", again, id)
		}
		continued++
	}
	if before < 2 || unfinished < 1 || continued < 2 {
		t.Fatalf("stopped %d times before the key, %d unfinished, %d continued", before, unfinished, continued)
	}
}

var order = []byte("order 1: 3 pens, and more than sixteen bytes")

func gcm() *kmipkit.Item {
	tagLength, randomIV := int32(16), true
	return must(kmipkit.CryptographicParameters{
		BlockCipherMode: kmipkit.BlockCipherModeGCM, TagLength: &tagLength, RandomIV: &randomIV,
	}.ToItem())
}

func (on *connected) encrypt(id kmipkit.ID) agility.Encrypted {
	on.t.Helper()
	request := kmipkit.NewEncryptRequest(id, order, kmipkit.WithParameters(gcm()))
	request.AuthenticatedEncryptionAdditionalData = []byte("shelf 7")
	answer := must(on.client.Encrypt(on.ctx, request))
	kept := must(agility.EncryptedOf(answer))
	answer.Wipe() // What is kept is a copy.
	kept.AuthenticatedEncryptionAdditionalData = request.AuthenticatedEncryptionAdditionalData
	kept.CryptographicParameters = gcm()
	return kept
}

// encrypted is what the key of before encrypted, with the key migrated since.
func (on *connected) encrypted(name string) agility.Encrypted {
	on.t.Helper()
	kept := on.encrypt(on.old("dek", name))
	if _, err := on.reencrypt(name, kept, nil); kindOf(err) != agility.StatusNotAsRecipe {
		on.t.Fatalf("before the migration: %v", err)
	}
	must(on.migrate("dek", name))
	on.sent = nil
	return kept
}

func (on *connected) reencrypt(name string, data agility.Encrypted, options *agility.ReencryptOptions) (*agility.Encrypted, error) {
	return on.guard.Reencrypt(on.ctx, on.client, "dek", name, data, options)
}

func (on *connected) reads(data *agility.Encrypted) {
	on.t.Helper()
	request := kmipkit.NewDecryptRequest(kmipkit.TextID(data.UniqueIdentifier), data.Data,
		kmipkit.WithParameters(data.CryptographicParameters), kmipkit.WithIV(data.IVCounterNonce), kmipkit.WithTag(data.AuthenticatedEncryptionTag))
	request.AuthenticatedEncryptionAdditionalData = data.AuthenticatedEncryptionAdditionalData
	if read := must(on.client.Decrypt(on.ctx, request)); !bytes.Equal(read.Data, order) {
		on.t.Fatal("it is not the data")
	}
}

func TestDataIsEncryptedAgainInsideTheServer(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	kept := on.encrypted("go-inside")
	var items []int
	on.client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		items = append(items, len(message.Children(kmipkit.TagBatchItem)))
		return on.guard.Decide(message)
	})
	moved := must(on.reencrypt("go-inside", kept, &agility.ReencryptOptions{CryptographicParameters: gcm()}))
	// Two requests, and four, in one message, which the hook saw once.
	sorted := slices.Sorted(slices.Values(items))
	if !reflect.DeepEqual(sorted[len(sorted)-3:], []int{2, 2, 4}) {
		t.Fatalf("messages of %v requests", items)
	}
	if moved.ID() != on.key("go-inside") || bytes.Equal(moved.Data, kept.Data) ||
		string(moved.AuthenticatedEncryptionAdditionalData) != "shelf 7" || !reflect.DeepEqual(moved.CryptographicParameters, gcm()) {
		t.Fatalf("moved %+v", moved)
	}
	on.reads(moved)
	// That key did it already.
	if again := must(on.reencrypt("go-inside", *moved, nil)); again != nil {
		t.Fatal("encrypted again")
	}
	// The server refuses data that is not whole: the client's own error.
	kept.AuthenticatedEncryptionTag = []byte("no, not this tag")
	for _, through := range []bool{false, true} {
		_, err := on.reencrypt("go-inside", kept, &agility.ReencryptOptions{CryptographicParameters: gcm(), ThroughTheClient: through})
		var core *kmipkit.Error
		if !errors.As(err, &core) {
			t.Fatalf("with a wrong tag, through the client %t: %v", through, err)
		}
	}
	if _, err := agility.EncryptedOf(&kmipkit.EncryptResponse{}); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("of nothing: %v", err)
	}
}

func TestThePlaintextComesOnlyIfTheProgramSaysSo(t *testing.T) {
	on := connect(t, needServer(t).forgets)
	kept := on.encrypted("go-through")
	if _, err := on.reencrypt("go-through", kept, &agility.ReencryptOptions{CryptographicParameters: gcm()}); kindOf(err) != agility.StatusPlaintextNeeded {
		t.Fatal(err)
	}
	on.reads(must(on.reencrypt("go-through", kept, &agility.ReencryptOptions{CryptographicParameters: gcm(), ThroughTheClient: true})))
}

func TestDataWithoutATagIsWrong(t *testing.T) {
	// The first server authenticates nothing, so nor the additional data.
	on := connect(t, needServer(t).port)
	kept := on.encrypted("go-wrong")
	kept.CryptographicParameters = nil
	for _, through := range []bool{false, true} {
		options := &agility.ReencryptOptions{ThroughTheClient: through}
		if _, err := on.reencrypt("go-wrong", kept, options); kindOf(err) != agility.StatusRefused {
			t.Errorf("through the client %t: %v", through, err)
		}
		// Also if the program says that this key encrypts without one.
		options.OldKeys = []agility.OldKey{{UniqueIdentifier: kept.UniqueIdentifier}}
		if _, err := on.reencrypt("go-wrong", kept, options); kindOf(err) != agility.StatusWrongData {
			t.Errorf("through the client %t: %v", through, err)
		}
	}
}

func TestTwoSignatures(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	on.now()
	private := on.make("signing", "go-one")
	on.make("classic", "go-two")
	sha256 := must(kmipkit.CryptographicParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256}.ToItem())
	keys := [2]agility.SignWith{{Recipe: "signing", Name: "go-one"}, {Recipe: "classic", Name: "go-two", CryptographicParameters: sha256}}
	text := []byte("contract 1")
	if _, err := on.guard.SignDual(on.ctx, on.client, [2]agility.SignWith{keys[0], keys[0]}, text); kindOf(err) != agility.StatusRefused {
		t.Fatalf("one key twice: %v", err)
	}
	if _, err := on.guard.SignDual(on.ctx, on.client, keys, nil); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatal(err)
	}
	signed := must(on.guard.SignDual(on.ctx, on.client, keys, text))
	version := on.client.Version()
	again := must(byHand(t, on.guard.SignDualSteps(version, keys, text), on.client))
	for _, one := range must(byHand(t, on.guard.VerifyDualSteps(version, text, again, nil), on.client)) {
		if one.State != agility.SignatureValid {
			t.Errorf("a request at a time: %+v", one)
		}
	}
	_, noData := on.guard.VerifyDual(on.ctx, on.client, nil, signed, nil)
	_, noSignature := on.guard.VerifyDual(on.ctx, on.client, text, [2]agility.KeySignature{signed[0], {PublicKey: "one"}}, nil)
	if kindOf(noData) != agility.StatusInvalidArgument || kindOf(noSignature) != agility.StatusInvalidArgument {
		t.Fatal(noData, noSignature)
	}

	if signed[0].ID() != on.key("go-one"+agility.PublicSuffix) || signed[0].CryptographicParameters != nil ||
		!reflect.DeepEqual(signed[1].CryptographicParameters, sha256) {
		t.Fatalf("signed %+v", signed)
	}
	valid, invalid := agility.SignatureValid, agility.SignatureInvalid
	accepted := func(signatures [2]agility.KeySignature, options *agility.VerifyOptions, one, other agility.SignatureState) {
		t.Helper()
		if checks := must(on.guard.VerifyDual(on.ctx, on.client, text, signatures, options)); checks[0].State != one || checks[1].State != other {
			t.Fatalf("checks %v", checks)
		}
	}
	refused := func(signatures [2]agility.KeySignature, options *agility.VerifyOptions) *[2]agility.SignatureCheck {
		t.Helper()
		checks, err := on.guard.VerifyDual(on.ctx, on.client, text, signatures, options)
		var why *agility.Error
		if !errors.As(err, &why) || why.Kind != agility.StatusNotVerified || why.Unfinished != nil ||
			checks != [2]agility.SignatureCheck{} || checks[0].State != agility.SignatureUnknown {
			t.Fatalf("%v, with %v", err, checks)
		}
		return why.Checks
	}
	accepted(signed, nil, valid, valid)

	altered := signed
	altered[1].Signature = []byte("no")
	if checks := refused(altered, nil); checks[0].State != valid || checks[1].State != invalid {
		t.Fatalf("one altered: %v", checks)
	}
	accepted(altered, &agility.VerifyOptions{OneIsEnough: true}, valid, invalid)
	// The same one twice: none is looked at.
	if checks := refused([2]agility.KeySignature{signed[0], signed[0]}, &agility.VerifyOptions{OneIsEnough: true}); checks != nil {
		t.Fatalf("one twice: %v", checks)
	}

	on.policy("format: 1\nname: strict\nrules:\n  - {rule: no-rsa, field: Cryptographic Algorithm, deny: [RSA]}\n")
	if checks := refused(signed, nil); checks[1].State != agility.SignatureDenied || !strings.Contains(checks[1].Why, "no-rsa") {
		t.Fatalf("denied: %v", checks)
	}
	accepted(signed, &agility.VerifyOptions{AcceptDenied: true}, valid, valid)
	on.now()

	// More than a TTLV message has by default, and nothing.
	for _, data := range [][]byte{make([]byte, 16<<20+1), {}} {
		pair := must(on.guard.SignDual(on.ctx, on.client, keys, data))
		must(on.guard.VerifyDual(on.ctx, on.client, append([]byte{}, data...), pair, nil))
	}
	unsigned := signed
	unsigned[1].Signature = []byte{}
	if checks := refused(unsigned, nil); checks[1].State != invalid {
		t.Fatalf("not signed: %v", checks)
	}
	if _, err := on.reencrypt("go-one", agility.Encrypted{UniqueIdentifier: private.Text}, nil); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("no data: %v", err)
	}

	// The private key alone, whatever is accepted.
	revoke := (&kmipkit.RevokeRequest{
		UniqueIdentifier: private,
	}).WithRevocationReason(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise})
	must(on.client.Revoke(on.ctx, revoke))
	checks := refused(signed, &agility.VerifyOptions{AcceptDenied: true, WithoutPrivateKey: true})
	if checks[0].State != agility.SignatureUnknown || !strings.Contains(checks[0].Why, "Compromised") || checks[1].State != valid {
		t.Fatalf("compromised: %v", checks)
	}
}

// What makes no key ends with ctx, and a guard closed or collected under
// way changes nothing.
func TestWhatEndsDuringTheOthers(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	kept := on.encrypted("go-ctx")
	ctx, cancel := context.WithCancel(on.ctx)
	on.during = func(operation kmipkit.Operation) {
		if operation == kmipkit.OperationDecrypt {
			cancel()
		}
	}
	if _, err := on.guard.Reencrypt(ctx, on.client, "dek", "go-ctx", kept,
		&agility.ReencryptOptions{CryptographicParameters: gcm()}); !errors.Is(err, context.Canceled) ||
		on.times(kmipkit.OperationDecrypt) != 1 {
		t.Fatalf("%v, sent %v", err, on.sent)
	}

	on.old("dek", "go-closed")
	guard := on.guard
	on.client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		guard.Close()
		runtime.GC()
		return kmipkit.Send()
	})
	if migrated := must(on.migrate("dek", "go-closed")); len(migrated.Problems) != 0 {
		t.Fatalf("with the guard closed: %+v", migrated)
	}
}
