package agility_test

// Keys by name, their rotation and the inventory, with the client of the
// core's module: what is asked, what fails, and that no failure after the
// Re-key loses the new key.

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"weak"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const recipes = `format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  short:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
`

// connected is a guard and a client of it, whose hook keeps the operation
// of each request; it runs before first if there is one, and then during.
type connected struct {
	t      *testing.T
	ctx    context.Context
	guard  *agility.Guard
	client *kmipkit.Client
	sent   []kmipkit.Operation
	before func() error
	during func(kmipkit.Operation)
}

func connect(t *testing.T, port uint16) *connected {
	t.Helper()
	policy := must(agility.PolicyFromYAML(recipes))
	defer policy.Close()
	on := &connected{t: t, ctx: context.Background(), guard: must(agility.NewGuard(policy, agility.ModeEnforce))}
	options := needServer(t).options(func(message *kmipkit.Item) kmipkit.Verdict {
		if on.before != nil {
			if err := on.before(); err != nil {
				return kmipkit.Refuse(err.Error())
			}
		}
		operation := kmipkit.Operation(message.Find(kmipkit.TagOperation).Number)
		on.sent = append(on.sent, operation)
		if on.during != nil {
			on.during(operation)
		}
		return on.guard.Decide(message)
	})
	options.Port = port
	on.client = must(kmipkit.Connect(options))
	t.Cleanup(func() {
		on.client.Close()
		on.guard.Close()
	})
	return on
}

// times is how many requests of operation were sent.
func (on *connected) times(operation kmipkit.Operation) int {
	count := 0
	for _, sent := range on.sent {
		if sent == operation {
			count++
		}
	}
	return count
}

// make makes an Active key, or pair, of recipe: its identifier.
func (on *connected) make(recipe, name string) kmipkit.ID {
	on.t.Helper()
	made := must(on.guard.CreateKey(on.ctx, on.client, recipe, name))
	for _, id := range []kmipkit.ID{made.UniqueIdentifier, made.PublicKey} {
		if !id.IsZero() {
			request := &kmipkit.ActivateRequest{UniqueIdentifier: id}
			check(on.t, on.client.Send(on.ctx, request, &kmipkit.ActivateResponse{}))
		}
	}
	on.sent = nil
	return made.UniqueIdentifier
}

func (on *connected) date(id kmipkit.ID, tag kmipkit.Tag, ago time.Duration) {
	on.t.Helper()
	request := &kmipkit.SetAttributeRequest{
		UniqueIdentifier: id, NewAttribute: kmipkit.DateTime(tag, time.Now().Add(-ago)),
	}
	check(on.t, on.client.Send(on.ctx, request, &kmipkit.SetAttributeResponse{}))
}

func active(states ...*kmipkit.State) bool {
	for _, state := range states {
		if state == nil || *state != kmipkit.StateActive {
			return false
		}
	}
	return true
}

func TestAKeyIsRotatedAndFoundByItsName(t *testing.T) {
	on := connect(t, needServer(t).port)
	old := on.make("dek", "go-orders")
	if id := must(on.guard.Key(on.ctx, on.client, "go-orders")); id != old {
		t.Fatalf("the name leads to %q, not %q", id, old)
	}
	if none := must(on.guard.RotateIfDue(on.ctx, on.client, "dek", "go-orders", nil)); none != nil {
		t.Fatalf("not due: %+v", none)
	}
	on.sent = nil
	rotated := must(on.guard.Rotate(on.ctx, on.client, "dek", "go-orders", nil))
	id := rotated.Created.UniqueIdentifier
	if id.IsZero() || id == old || rotated.Replaced.UniqueIdentifier != old || len(rotated.Problems) != 0 ||
		!active(rotated.Created.State, rotated.Replaced.State) || rotated.Created.PublicState != nil ||
		!rotated.Created.PublicKey.IsZero() || on.times(kmipkit.OperationReKey) != 1 {
		t.Fatalf("rotated %+v, sent %v", rotated, on.sent)
	}
	if now := must(on.guard.Key(on.ctx, on.client, "go-orders")); now != id {
		t.Fatalf("the name leads to %q, not %q", now, id)
	}

	// Old enough, it is due.
	on.date(id, kmipkit.TagInitialDate, 100*24*time.Hour)
	due := must(on.guard.RotateIfDue(on.ctx, on.client, "dek", "go-orders", nil))
	if due == nil || due.Replaced.UniqueIdentifier != id {
		t.Fatalf("due: %+v", due)
	}

	// With an Offset the name leads to no Active key until it passes.
	hour := time.Hour
	later := must(on.guard.Rotate(on.ctx, on.client, "dek", "go-orders", &agility.RotateOptions{Offset: &hour}))
	if later.Created.State == nil || *later.Created.State != kmipkit.StatePreActive || len(later.Problems) != 0 {
		t.Fatalf("with an offset: %+v", later)
	}
	if _, err := on.guard.Key(on.ctx, on.client, "go-orders"); kindOf(err) != agility.StatusNotFound ||
		!strings.Contains(err.Error(), later.Created.UniqueIdentifier.Text) {
		t.Fatalf("it waits: %v", err)
	}
	for _, wrong := range []time.Duration{-1, time.Second << 32} {
		if _, err := on.guard.Rotate(on.ctx, on.client, "dek", "go-orders", &agility.RotateOptions{Offset: &wrong}); kindOf(err) != agility.StatusInvalidArgument {
			t.Fatalf("an offset of %v: %v", wrong, err)
		}
	}
}

func one(t *testing.T, inventory *agility.Inventory, id kmipkit.ID) agility.InventoryKey {
	t.Helper()
	var found []agility.InventoryKey
	for _, key := range inventory.Keys {
		if key.UniqueIdentifier == id {
			found = append(found, key)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%q is %d times in the inventory", id, len(found))
	}
	return found[0]
}

func TestAPairIsRotatedWholeAndMarkedAgain(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	on.make("signing", "go-signer")
	// Another version in force: the mark of both new keys is modified.
	second := must(agility.PolicyFromYAML(strings.Replace(recipes, "serial: 1", "serial: 2", 1)))
	defer second.Close()
	check(t, on.guard.SetPolicy(second))
	rotated := must(on.guard.Rotate(on.ctx, on.client, "signing", "go-signer", nil))
	public := rotated.Created.PublicKey
	if len(rotated.Problems) != 0 || on.times(kmipkit.OperationReKeyKeyPair) != 1 ||
		on.times(kmipkit.OperationModifyAttribute) != 2 || public.IsZero() || public == rotated.Replaced.PublicKey ||
		!active(rotated.Created.State, rotated.Created.PublicState, rotated.Replaced.State, rotated.Replaced.PublicState) {
		t.Fatalf("rotated %+v, sent %v", rotated, on.sent)
	}
	if id := must(on.guard.Key(on.ctx, on.client, "go-signer"+agility.PublicSuffix)); id != public {
		t.Fatalf("the public name leads to %q, not %q", id, public)
	}
	inventory := must(on.guard.Inventory(on.ctx, on.client, nil))
	if one(t, inventory, public).MadeUnder != agility.MadeUnderInForce ||
		one(t, inventory, rotated.Replaced.UniqueIdentifier).MadeUnder != agility.MadeUnderOther {
		t.Fatalf("inventory %+v", inventory)
	}
}

func TestEachKindOfErrorOfARotation(t *testing.T) {
	on := connect(t, needServer(t).forgets) // which takes a name twice
	on.make("dek", "go-twice")
	on.make("dek", "go-twice")
	id := on.make("short", "go-errors")
	on.date(on.make("dek", "go-early"), kmipkit.TagInitialDate, -24*time.Hour) // in the future
	rotate := func(recipe, name string) error {
		_, err := on.guard.Rotate(on.ctx, on.client, recipe, name, nil)
		return err
	}
	key := func(name string) error {
		_, err := on.guard.Key(on.ctx, on.client, name)
		return err
	}
	fails := func(want agility.Status, err error) {
		t.Helper()
		if kindOf(err) != want {
			t.Errorf("%v, not the status %d", err, want)
		}
	}
	on.sent = nil
	fails(agility.StatusNotFound, key("go-nobody"))
	fails(agility.StatusSeveral, key("go-twice"))
	fails(agility.StatusInvalidArgument, key("a\x00b"))
	fails(agility.StatusNotAsRecipe, rotate("dek", "go-errors"))
	fails(agility.StatusRefused, rotate("nothing", "go-errors"))
	_, err := on.guard.RotateIfDue(on.ctx, on.client, "dek", "go-early", nil)
	fails(agility.StatusNotKnown, err)
	on.date(id, kmipkit.TagProtectStopDate, time.Minute)
	fails(agility.StatusExpired, rotate("short", "go-errors"))
	if on.times(kmipkit.OperationReKey) != 0 {
		t.Errorf("sent %v", on.sent)
	}
	_, err = on.guard.Inventory(on.ctx, on.client, &agility.InventoryOptions{PageSize: -1})
	fails(agility.StatusInvalidArgument, err)
	_, err = on.guard.Key(on.ctx, nil, "go-errors")
	fails(agility.StatusInvalidArgument, err)
}

func TestNoFailureAfterTheReKeyLosesTheNewKey(t *testing.T) {
	on := connect(t, needServer(t).port)
	before, after := 0, 0
	for number := 0; ; number++ {
		name := fmt.Sprint("go-stopped-", number)
		on.make("dek", name)
		on.before = func() error {
			if len(on.sent) >= number {
				return errors.New("the program stopped")
			}
			return nil
		}
		rotated, err := on.guard.Rotate(on.ctx, on.client, "dek", name, nil)
		on.before = nil
		if err != nil {
			before++
			var refused *kmipkit.Error
			if !errors.As(err, &refused) || refused.Kind != kmipkit.StatusRefused || on.times(kmipkit.OperationReKey) != 0 {
				t.Fatalf("before the Re-key: %v, sent %v", err, on.sent)
			}
			continue
		}
		if rotated.Created.UniqueIdentifier.IsZero() {
			t.Fatalf("rotated %+v", rotated)
		}
		if len(rotated.Problems) == 0 {
			break
		}
		after++
		if first := rotated.Problems[0]; first.Kind != agility.ProblemUnread || !strings.Contains(first.Message, "the program stopped") {
			t.Fatalf("problems %+v", rotated.Problems)
		}
	}
	if before < 2 || after < 2 {
		t.Fatalf("stopped %d times before the Re-key and %d after", before, after)
	}
}

func TestWhatTheProgramEndsUnderWay(t *testing.T) {
	for what, act := range map[string]func(*connected, context.CancelFunc){
		"the guard is closed": func(on *connected, _ context.CancelFunc) { on.guard.Close() },
		"ctx is done":         func(_ *connected, cancel context.CancelFunc) { cancel() },
		"the client is closed": func(on *connected, _ context.CancelFunc) {
			go on.client.Close() // waits for this request
			time.Sleep(50 * time.Millisecond)
		},
		"the hook panics": func(*connected, context.CancelFunc) { panic("of the program") },
	} {
		t.Run(what, func(t *testing.T) {
			for attempt := 1; ; attempt++ {
				on := connect(t, needServer(t).port)
				name := fmt.Sprint("go-", strings.ReplaceAll(what, " ", "-"), "-", attempt)
				on.make("dek", name)
				ctx, cancel := context.WithCancel(on.ctx)
				defer cancel()
				on.before = func() error {
					if on.times(kmipkit.OperationReKey) == 1 {
						act(on, cancel)
					}
					return nil
				}
				rotated := must(on.guard.Rotate(ctx, on.client, "dek", name, nil))
				if !rotated.Created.UniqueIdentifier.IsZero() && len(rotated.Problems) != 0 {
					return
				}
				// A mutex may let the requests that are left go before the
				// Close that waits: then nothing was cut, and it is tried again.
				if what != "the client is closed" || rotated.Created.UniqueIdentifier.IsZero() || attempt == 10 {
					t.Fatalf("rotated %+v", rotated)
				}
			}
		})
	}
	on := connect(t, needServer(t).port)
	done, cancel := context.WithCancel(on.ctx)
	cancel()
	// Before the Re-key, the error is the request's own.
	if _, err := on.guard.Rotate(done, on.client, "dek", "go-nobody", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("with ctx done: %v", err)
	}
	on.client.Close()
	if _, err := on.guard.Key(on.ctx, on.client, "go-nobody"); err == nil || kindOf(err) != 0 {
		t.Fatalf("with the client closed: %v", err)
	}
	on.guard.Close()
	if _, err := on.guard.Key(on.ctx, on.client, "go-nobody"); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("with the guard closed: %v", err)
	}
}

// What ends with ctx says so, and not what the library makes of it: no key
// with the name, or an inventory whose keys could not be read.
func TestTheEndOfCtxIsNotTakenForAnotherFailure(t *testing.T) {
	on := connect(t, needServer(t).port)
	on.make("dek", "go-ctx-one")
	on.make("dek", "go-ctx-two")
	for what, test := range map[string]struct {
		during kmipkit.Operation
		task   func(context.Context) error
	}{
		"a key": {kmipkit.OperationLocate, func(ctx context.Context) error {
			_, err := on.guard.Key(ctx, on.client, "go-ctx-nobody")
			return err
		}},
		"a rotation": {kmipkit.OperationLocate, func(ctx context.Context) error {
			_, err := on.guard.Rotate(ctx, on.client, "dek", "go-ctx-nobody", nil)
			return err
		}},
		"an inventory": {kmipkit.OperationGetAttributes, func(ctx context.Context) error {
			_, err := on.guard.Inventory(ctx, on.client, nil)
			return err
		}},
	} {
		ctx, cancel := context.WithCancel(on.ctx)
		on.sent, on.during = nil, func(operation kmipkit.Operation) {
			if operation == test.during {
				cancel()
			}
		}
		if err := test.task(ctx); !errors.Is(err, context.Canceled) || on.times(test.during) != 1 {
			t.Errorf("%s: %v, sent %v", what, err, on.sent)
		}
		on.during = nil
		cancel()
	}
}

// Whatever the request on its way fails with: here it is the second Locate,
// which only says more of a key that is not there.
func TestAContextThatEndsIsTheError(t *testing.T) {
	on := connect(t, needServer(t).port)
	for what, task := range map[string]func(context.Context) error{
		"a key": func(ctx context.Context) error {
			_, err := on.guard.Key(ctx, on.client, "go-ctx-nobody")
			return err
		},
		"a rotation": func(ctx context.Context) error {
			_, err := on.guard.Rotate(ctx, on.client, "dek", "go-ctx-nobody", nil)
			return err
		},
	} {
		ctx, cancel := context.WithCancel(on.ctx)
		on.sent, on.before = nil, func() error {
			if len(on.sent) < 1 {
				return nil
			}
			cancel()
			return errors.New("the program stopped")
		}
		var core *kmipkit.Error
		if err := task(ctx); !errors.Is(err, context.Canceled) || (what == "a key" && !errors.As(err, &core)) {
			t.Errorf("%s: %v", what, err)
		}
		on.before = nil
		cancel()
	}
}

// The guard lives until the task ends, whoever else has it.
func TestAGuardLivesAsLongAsItsTask(t *testing.T) {
	policy := must(agility.PolicyFromYAML(recipes))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	held, asked := weak.Make(guard), 0
	client := must(kmipkit.Connect(needServer(t).options(func(*kmipkit.Item) kmipkit.Verdict {
		asked++
		runtime.GC()
		if held.Value() == nil {
			t.Error("the guard was collected under way")
		}
		return kmipkit.Send()
	})))
	defer client.Close()
	if _, err := guard.Key(context.Background(), client, "go-nobody"); kindOf(err) != agility.StatusNotFound || asked == 0 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
}

func TestTheInventory(t *testing.T) {
	on := connect(t, needServer(t).port)
	mine := on.make("dek", "go-inventory")
	whole := must(on.guard.Inventory(on.ctx, on.client, nil))
	key := one(t, whole, mine)
	if !whole.Complete || key.ObjectType != kmipkit.ObjectTypeSymmetricKey || !active(key.State) ||
		key.Algorithm == nil || *key.Algorithm != kmipkit.CryptographicAlgorithmAES || key.Length == nil || *key.Length != 256 ||
		!reflect.DeepEqual(key.Names, []string{"go-inventory"}) || key.Recipe != "dek" || key.Due == nil || *key.Due ||
		key.Failure != "" || key.MadeUnder != agility.MadeUnderInForce || key.Today != (agility.RulesToday{Rules: agility.RulesAllowed}) ||
		len(key.Policies) != 1 || key.Policies[0].Name != "orders" || key.Policies[0].Serial != 1 ||
		key.QuantumSafe == nil || !*key.QuantumSafe {
		t.Fatalf("%+v", key)
	}
	csv, cbom := must(whole.CSV()), must(whole.CBOM())
	if !strings.HasPrefix(csv, "unique_identifier,object_type,names,") || !strings.Contains(csv, ",go-inventory,Active,AES,256,yes,") ||
		!strings.Contains(cbom, `"specVersion": "1.6"`) || !strings.Contains(cbom, `"bom-ref": "key:`+mine.Text+`"`) {
		t.Fatalf("%s\n%s", csv, cbom)
	}
	// What is written is the Keys there are now, those a program left out or changed.
	compromised := kmipkit.StateCompromised
	changed := key
	changed.Names, changed.State = []string{`an "other" é`}, &compromised
	if csv := must((&agility.Inventory{Keys: []agility.InventoryKey{changed}, Complete: true}).CSV()); strings.Count(csv, "\n") != 2 ||
		!strings.Contains(csv, `,"an ""other"" é",Compromised,AES,256,yes,`) {
		t.Fatalf("%s", csv)
	}
	on.sent = nil
	paged := must(on.guard.Inventory(on.ctx, on.client, &agility.InventoryOptions{PageSize: 1}))
	if !reflect.DeepEqual(paged, whole) || on.times(kmipkit.OperationLocate) <= len(whole.Keys) {
		t.Fatalf("a key at a time: %+v, sent %v", paged, on.sent)
	}

	stricter := must(agility.PolicyFromYAML(`format: 1
name: orders
rules:
  - {rule: no-aes, operations: [Create], field: Cryptographic Algorithm, deny: AES}
`))
	defer stricter.Close()
	check(t, on.guard.SetPolicy(stricter))
	key = one(t, must(on.guard.Inventory(on.ctx, on.client, nil)), mine)
	if key.MadeUnder != agility.MadeUnderOther || key.Today.Rules != agility.RulesRefused ||
		key.Today.Policy != "orders" || key.Today.Rule != "no-aes" || key.Today.Why == "" {
		t.Fatalf("%+v", key)
	}

	// Without a list there is no inventory: the client's own error.
	on.before = func() error { return errors.New("no more") }
	if _, err := on.guard.Inventory(on.ctx, on.client, nil); err == nil || kindOf(err) != 0 || !strings.Contains(err.Error(), "no more") {
		t.Fatalf("not listed: %v", err)
	}
}
