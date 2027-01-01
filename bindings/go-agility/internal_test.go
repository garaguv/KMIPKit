package agility

// What the library does not say today, and a newer one may: tested here,
// on the functions that read it.

import (
	"bytes"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestALibraryOfAnotherABIIsRefused(t *testing.T) {
	if abiProblem(abi) != "" || !strings.Contains(abiProblem(99), "has ABI 99, and this program was built for ABI 3:") {
		t.Fatalf("got %q and %q", abiProblem(abi), abiProblem(99))
	}
}

func TestAVerdictThisPackageDoesNotKnowRefuses(t *testing.T) {
	none := func() []byte { t.Fatal("no message to read"); return nil }
	nothing := func() string { return "" }
	if got := verdictOf(3, nothing, none); got != kmipkit.Refuse("kmipkit-agility: a verdict this package does not know (3)") {
		t.Fatalf("verdict 3: %v", got)
	}
	if got := verdictOf(3, func() string { return "why" }, none); got != kmipkit.Refuse("why") {
		t.Fatalf("verdict 3 with a reason: %v", got)
	}
	if verdictOf(0, nothing, none) != kmipkit.Send() {
		t.Fatal("verdict 0 is not sent")
	}
}

func TestAnAnswerThisPackageDoesNotKnowIsNotLost(t *testing.T) {
	answers, err := readCheck[[]CheckAnswer](`[
		{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "asleep", "since": 3}},
		{"cn": "b", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
			{"name": "main", "vendor": null, "server": null, "product": null, "server_version": null,
			 "kmip": "4.1", "measured": null, "recipes": [{"recipe": "dek", "can": "maybe", "why": "who knows"}]}]}}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := answers[0]; got.Outcome.State != CheckOther || got.Connection != 0 || !got.HasTrouble {
		t.Fatalf("an unknown state: %+v", got)
	}
	report := answers[1].Outcome.Connections[0].Report
	if report.Version != 0x401 || report.Measured != nil ||
		report.Recipes[0] != (RecipeCheck{Recipe: "dek", Can: CapabilityUnknown, Why: "who knows"}) {
		t.Fatalf("an unknown answer: %+v", report)
	}
	var failed *Error
	if _, err := readCheck[[]CheckAnswer]("nothing"); !errors.As(err, &failed) || failed.Kind != StatusInternal {
		t.Fatalf("not JSON: %v", err)
	}
}

func TestAKeyMadeHasAnIdentifier(t *testing.T) {
	for _, id := range []kmipkit.ID{kmipkit.TextID("k1"), kmipkit.ReferenceID("k1")} {
		if given, err := made(id); given != id || err != nil {
			t.Fatalf("%#v: %#v, %v", id, given, err)
		}
		if kept, err := EncryptedOf(&kmipkit.EncryptResponse{UniqueIdentifier: id, Data: []byte("data")}); kept.ID() != id || err != nil {
			t.Fatalf("%#v: kept %+v, %v", id, kept, err)
		}
	}
	for _, id := range []kmipkit.ID{
		kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder), kmipkit.IndexID(1), kmipkit.TextID(""),
		kmipkit.ReferenceID(""),
	} {
		var failed *Error
		if _, err := made(id); !errors.As(err, &failed) || failed.Kind != StatusInternal {
			t.Fatalf("%v: %v", id, err)
		}
		if _, err := EncryptedOf(&kmipkit.EncryptResponse{UniqueIdentifier: id, Data: []byte("data")}); !errors.As(err, &failed) || failed.Kind != StatusInvalidArgument {
			t.Fatalf("encrypted by %v: %v", id, err)
		}
	}
}

func TestNeitherAKeyNorAPairIsAnError(t *testing.T) {
	if key, err := isKey(1); !key || err != nil {
		t.Fatal("kind 1")
	}
	if key, err := isKey(2); key || err != nil {
		t.Fatal("kind 2")
	}
	var failed *Error
	if _, err := isKey(3); !errors.As(err, &failed) || failed.Kind != StatusInternal {
		t.Fatalf("kind 3: %v", err)
	}
}

func TestTheMessageFilledInIsWipedOnceRead(t *testing.T) {
	item := kmipkit.Text(kmipkit.TagApplicationData, "a secret")
	bytes, err := kmipkit.Encode(item, kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	got := verdictOf(2, func() string { return "" }, func() []byte { return bytes })
	if !reflect.DeepEqual(got, kmipkit.FillAndWipe(item)) {
		t.Fatalf("verdict 2: %v", got)
	}
	for _, b := range bytes {
		if b != 0 {
			t.Fatalf("not wiped: %x", bytes)
		}
	}
}

// The same for a rotation and an inventory, and the numbers that are nil.
func TestARotationOfANewerLibraryIsRead(t *testing.T) {
	rotated, err := readCheck[*Rotated](`{"created": {"unique_identifier": "a", "public_key": null, "state": 99,
		"public_state": null}, "replaced": {"unique_identifier": "b", "public_key": "c", "state": null, "public_state": 2},
		"problems": [{"kind": "new", "message": "m"}], "x": 1}`)
	if err != nil {
		t.Fatal(err)
	}
	if *rotated.Created.State != 99 || rotated.Created.PublicState != nil || !rotated.Created.PublicKey.IsZero() ||
		rotated.Replaced.State != nil || *rotated.Replaced.PublicState != kmipkit.StateActive ||
		rotated.Problems[0] != (RotationProblem{Kind: ProblemOther, Message: "m"}) {
		t.Fatalf("%+v", rotated)
	}
	inventory, err := readCheck[*Inventory](`{"complete": false, "keys": [{"unique_identifier": "a", "object_type": 77,
		"names": [], "state": null, "algorithm": 2147483649, "length": null, "made_under": "new",
		"policies": [{"name": "n", "version": "v", "serial": 18446744073709551615}],
		"recipe": null, "today": {"rules": "new"}, "due": null, "error": "why"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if key := inventory.Keys[0]; *key.Algorithm != 0x80000001 || key.MadeUnder != MadeUnderUnknown ||
		key.Today.Rules != RulesUnknown || key.Due != nil || key.State != nil || key.Failure != "why" ||
		key.Policies[0].Serial != 1<<64-1 || inventory.Complete {
		t.Fatalf("%+v", inventory)
	}
}

func TestACheckOfANewerLibraryIsNotValid(t *testing.T) {
	for number, want := range map[uint32]SignatureState{
		0: SignatureUnknown, 1: SignatureValid, 2: SignatureInvalid, 3: SignatureDenied, 4: SignatureUnknown, 99: SignatureUnknown,
	} {
		if got := checkOf(number, "why"); got != (SignatureCheck{State: want, Why: "why"}) {
			t.Errorf("%d: %v", number, got)
		}
	}
}

func TestThePlaintextOfABatchIsWiped(t *testing.T) {
	data := kmipkit.Secret("a secret")
	payload, err := payloadOf(&kmipkit.DecryptResponse{Data: data}, nil)
	if err != nil || !bytes.Contains(payload, []byte("a secret")) {
		t.Fatalf("payload %x, %v", payload, err)
	}
	if !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatal("not wiped")
	}
}

func TestARequestThisPackageDoesNotKnow(t *testing.T) {
	known := []*kmipkit.Item{
		kmipkit.Bytes(kmipkit.TagData, []byte("data")), kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey),
	}
	refused := func(operation kmipkit.Operation, fields []*kmipkit.Item) {
		t.Helper()
		var failed *Error
		if _, err := (asked{operation: operation}).request(fields); !errors.As(err, &failed) || failed.Kind != StatusInternal {
			t.Errorf("operation %v: %v", operation, err)
		}
	}
	refused(0x7F, nil)
	refused(kmipkit.OperationAddAttribute, nil) // without its attribute
	for _, operation := range []kmipkit.Operation{
		kmipkit.OperationCreate, kmipkit.OperationCreateKeyPair, kmipkit.OperationEncrypt,
		kmipkit.OperationDecrypt, kmipkit.OperationSign, kmipkit.OperationSignatureVerify,
	} {
		refused(operation, append(known, kmipkit.Text(kmipkit.TagComment, "new")))
	}
	// One it knows, of a type it does not.
	for _, tag := range []kmipkit.Tag{kmipkit.TagData, kmipkit.TagIVCounterNonce} {
		refused(kmipkit.OperationEncrypt, []*kmipkit.Item{kmipkit.Integer(tag, 1)})
	}
	// No Maximum Items is not a limit of 0.
	locate, err := (asked{operation: kmipkit.OperationLocate}).request(nil)
	if err != nil || locate.(*kmipkit.LocateRequest).MaximumItems != nil {
		t.Errorf("a Locate without Maximum Items: %v, %v", locate, err)
	}
	if _, err := (asked{operation: kmipkit.OperationEncrypt}).request(known[:1]); err != nil {
		t.Errorf("a request it knows: %v", err)
	}
}

// What a call uses is freed once the call ends, and no call starts once it is
// being closed.
func TestCloseWaitsForTheCallsInProgress(t *testing.T) {
	var holder struct{ owned[*int] }
	var freed atomic.Bool
	own(&holder, &holder.owned, new(int), func(*int) { freed.Store(true) })
	for range 2 { // As a listener that uses its own store.
		if _, err := holder.get(); err != nil {
			t.Fatal(err)
		}
	}
	closed := make(chan bool)
	go func() {
		holder.close()
		close(closed)
	}()
	for {
		if _, err := holder.get(); err != nil {
			break // It is being closed.
		}
		holder.done()
		runtime.Gosched()
	}
	holder.done()
	select {
	case <-closed:
		t.Fatal("closed under a call")
	case <-time.After(50 * time.Millisecond):
	}
	if freed.Load() {
		t.Fatal("freed under a call")
	}
	holder.done()
	<-closed
	if !freed.Load() {
		t.Fatal("not freed")
	}
	holder.close()
}

// Two closes at once: neither returns before it is freed. A copy is the
// original, and frees nothing again.
func TestEveryCloseWaitsForTheFree(t *testing.T) {
	var holder struct{ owned[*int] }
	var freed atomic.Int64
	freeing := make(chan struct{})
	own(&holder, &holder.owned, new(int), func(*int) {
		close(freeing)
		time.Sleep(50 * time.Millisecond)
		freed.Add(1)
	})
	other := func(o *owned[*int]) *owned[*int] {
		return &owned[*int]{self: o.self, pointer: o.pointer, held: o.held, free: o.free}
	}(&holder.owned)
	go holder.close()
	<-freeing
	holder.close()
	if freed.Load() != 1 {
		t.Fatal("the second close did not wait")
	}
	other.close()
	if _, err := other.get(); err != ErrClosed || freed.Load() != 1 {
		t.Fatalf("a copy: %v, freed %d times", err, freed.Load())
	}
}

// The message the hook of a guard is given may carry a key.
func TestTheHookWipesItsMessage(t *testing.T) {
	message := kmipkit.Structure(kmipkit.TagRequestMessage, kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte("a key")))
	key := message.Items[0].Bytes
	new(Guard).Hook()(message)
	if !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("not wiped")
	}
}

// Every word of the library is known: those of steps.rs and check.rs.
func TestEveryWordOfTheLibraryIsKnown(t *testing.T) {
	for _, word := range []string{
		"name not moved", "not active", "dates", "replaced not active", "not marked", "unread", "not as recipe",
		"not linked", "other names", "not as replaced", "not tried", "wrong answer",
	} {
		rotated, err := readCheck[*Rotated](`{"created": {}, "replaced": {}, "problems": [{"kind": "` + word + `", "message": "m"}]}`)
		if err != nil || string(rotated.Problems[0].Kind) != word {
			t.Errorf("%s: %+v, %v", word, rotated, err)
		}
	}
	for _, mark := range []string{"in force", "other", "unmarked", "unknown"} {
		for _, rules := range []string{"allowed", "refused", "unknown"} {
			inventory, err := readCheck[*Inventory](`{"complete": true, "keys": [{"made_under": "` + mark +
				`", "today": {"rules": "` + rules + `", "why": "w"}}]}`)
			if err != nil || !inventory.Complete || string(inventory.Keys[0].MadeUnder) != mark ||
				inventory.Keys[0].Today != (RulesToday{Rules: Rules(rules), Why: "w"}) {
				t.Errorf("%s, %s: %+v, %v", mark, rules, inventory, err)
			}
		}
	}
	for _, state := range []string{"checked", "no connections", "invalid", "unsupported", "not connected", "no answer", "failed"} {
		answers, err := readCheck[[]CheckAnswer](`[{"cn": "a", "outcome": {"state": "` + state + `", "why": "w"}}]`)
		if err != nil || string(answers[0].Outcome.State) != state || answers[0].Outcome.Why != "w" {
			t.Errorf("%s: %+v, %v", state, answers, err)
		}
	}
	report, err := readCheck[*KMSReport](`{"vendor": "v", "server": "s", "product": "p", "server_version": "1",
		"kmip": "3.0", "measured": {"product": "m", "version": "2"}, "recipes": [{"recipe": "a", "can": "yes", "why": "w"},
		{"recipe": "b", "can": "no", "why": "w"}, {"recipe": "c", "can": "unknown", "why": "w"}]}`)
	want := &KMSReport{
		VendorIdentification: "v", ServerName: "s", ProductName: "p", ServerVersion: "1", Version: kmipkit.Version30,
		Measured: &MeasuredOn{Product: "m", Version: "2"},
		Recipes:  []RecipeCheck{{Recipe: "a", Can: CapabilityYes, Why: "w"}, {Recipe: "b", Can: CapabilityNo, Why: "w"}, {Recipe: "c", Can: CapabilityUnknown, Why: "w"}},
	}
	want.JSON = report.JSON // Its own: TestEachReportHasItsJSON.
	if err != nil || !reflect.DeepEqual(report, want) {
		t.Errorf("report %+v, %v", report, err)
	}
	if _, err := readCheck[*KMSReport](`{"kmip": "new", "recipes": []}`); err == nil {
		t.Error("a version that is not one")
	}
}
