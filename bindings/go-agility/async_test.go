//go:build !kmipkit_no_async

package agility_test

// The same tasks over an asynchronous pool: what they give, and that a
// context that ends does not lose the new key.

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// pool is one to the port of on, whose hook runs during, if any, and asks the guard.
func (on *connected) pool(port uint16, during func(kmipkit.Operation)) *kmipkit.AsyncPool {
	on.t.Helper()
	options := needServer(on.t).options(func(message *kmipkit.Item) kmipkit.Verdict {
		if during != nil {
			during(kmipkit.Operation(message.Find(kmipkit.TagOperation).Number))
		}
		return on.guard.Decide(message)
	})
	options.Port = port
	pool := must(kmipkit.NewAsyncPool(options, 2))
	on.t.Cleanup(func() { pool.Close() })
	return pool
}

func TestKeysOverAPool(t *testing.T) {
	port := needServer(t).port
	on := connect(t, port)
	pool := on.pool(port, nil)
	made := must(on.guard.CreateKeyAsync(on.ctx, pool, "dek", "go-async"))
	must(on.client.Activate(on.ctx, &kmipkit.ActivateRequest{UniqueIdentifier: made.UniqueIdentifier}))
	if key := must(on.guard.KeyAsync(on.ctx, pool, "go-async")); key != made.UniqueIdentifier {
		t.Fatalf("the key is %s, not %s", key, made.UniqueIdentifier)
	}
	if due := must(on.guard.RotateIfDueAsync(on.ctx, pool, "dek", "go-async", nil)); due != nil {
		t.Fatalf("it was not due: %+v", due)
	}
	rotated := must(on.guard.RotateAsync(on.ctx, pool, "dek", "go-async", nil))
	if len(rotated.Problems) != 0 || rotated.Replaced.UniqueIdentifier != made.UniqueIdentifier ||
		rotated.Created.UniqueIdentifier != on.key("go-async") {
		t.Fatalf("rotated %+v", rotated)
	}
	// nil is no context, as with a client.
	found := must(on.guard.InventoryAsync(nil, pool, &agility.InventoryOptions{PageSize: 1})) //nolint:staticcheck // It is allowed.
	if !found.Complete || !reflect.DeepEqual(found.Keys, must(on.guard.Inventory(on.ctx, on.client, nil)).Keys) {
		t.Fatalf("inventory %+v", found)
	}
	plain := must(agility.ReadInventoryAsync(on.ctx, pool, nil))
	if !reflect.DeepEqual(plain.Keys, must(agility.ReadInventory(on.ctx, on.client, nil)).Keys) {
		t.Fatalf("inventory without policies %+v", plain)
	}

	if _, err := on.guard.RotateAsync(on.ctx, pool, "dek", "go-async-nobody", nil); kindOf(err) != agility.StatusNotFound {
		t.Fatalf("no key: %v", err)
	}
	if _, err := on.guard.KeyAsync(on.ctx, nil, "go-async"); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("no pool: %v", err)
	}
	pool.Close()
	if _, err := on.guard.KeyAsync(on.ctx, pool, "go-async"); err == nil || kindOf(err) != 0 {
		t.Fatalf("with the pool closed: %v", err)
	}
}

func TestMigrationOverAPool(t *testing.T) {
	port := needServer(t).pairs
	on := connect(t, port)
	kept := on.encrypted("go-async-data")
	old := on.old("dek", "go-async-old")
	on.make("signing", "go-async-one")
	on.make("classic", "go-async-two")
	pool := on.pool(port, nil)

	pair := must(on.guard.CreateKeyAsync(on.ctx, pool, "signing", "go-async-pair"))
	if pair.UniqueIdentifier.IsZero() || pair.PublicKey.IsZero() {
		t.Fatalf("the pair is %+v", pair)
	}
	migrated := must(on.guard.MigrateAsync(on.ctx, pool, "dek", "go-async-old"))
	if migrated == nil || len(migrated.Problems) != 0 || migrated.Replaced.UniqueIdentifier != old {
		t.Fatalf("migrated %+v", migrated)
	}
	if again := must(on.guard.MigrateAsync(on.ctx, pool, "dek", "go-async-old")); again != nil {
		t.Fatalf("migrated again: %+v", again)
	}
	// Several requests in one message.
	moved := must(on.guard.ReencryptAsync(on.ctx, pool, "dek", "go-async-data", kept,
		&agility.ReencryptOptions{CryptographicParameters: gcm()}))
	if moved == nil || moved.ID() != on.key("go-async-data") {
		t.Fatalf("moved %+v", moved)
	}
	on.reads(moved)

	keys := [2]agility.SignWith{{Recipe: "signing", Name: "go-async-one"}, {Recipe: "classic", Name: "go-async-two"}}
	signed := must(on.guard.SignDualAsync(on.ctx, pool, keys, []byte("contract")))
	checks := must(on.guard.VerifyDualAsync(on.ctx, pool, []byte("contract"), signed, nil))
	if checks[0].State != agility.SignatureValid || checks[1].State != agility.SignatureValid {
		t.Fatalf("checks %v", checks)
	}
	if _, err := on.guard.VerifyDualAsync(on.ctx, pool, []byte("another"), signed, nil); kindOf(err) != agility.StatusNotVerified {
		t.Fatalf("another text: %v", err)
	}
}

func TestCertificatesOverAPool(t *testing.T) {
	s := needServer(t)
	options := s.options(nil)
	options.Port = s.certificates(t)
	client := must(kmipkit.Connect(options))
	defer client.Close()
	pool := must(kmipkit.NewAsyncPool(options, 1))
	defer pool.Close()
	ctx := context.Background()

	found := must(agility.CertificatesAsync(ctx, pool, month, nil))
	if !reflect.DeepEqual(found, must(agility.Certificates(ctx, client, month, nil))) || len(found.Certificates) != 3 {
		t.Fatalf("certificates %+v", found)
	}
	old := named(t, client, "web").UniqueIdentifier
	renewed := must(agility.RenewCertificateAsync(ctx, pool, old, nil))
	if len(renewed.Problems) != 0 || renewed.Replaced.UniqueIdentifier != old ||
		renewed.Created.UniqueIdentifier != named(t, client, "web").UniqueIdentifier {
		t.Fatalf("renewed %+v", renewed)
	}
}

// The pool drops the answer of a request whose context ends: here it would
// lose the identifier of a key that exists.
func TestCommonAgilityCancelledRotationKeepsTheNewKey(t *testing.T) {
	port := needServer(t).port
	on := connect(t, port)
	on.make("dek", "go-async-ctx")
	t.Run("given", func(t *testing.T) { keepsTheNewKey(t, on, port, "go-async-ctx", false) })
	on.make("dek", "go-async-view")
	t.Run("of the pool", func(t *testing.T) { keepsTheNewKey(t, on, port, "go-async-view", true) })
}

// keepsTheNewKey ends the context of a task while the new key is made: the one
// given, or that of the pool.
func keepsTheNewKey(t *testing.T, on *connected, port uint16, name string, view bool) {
	ctx, cancel := context.WithCancel(on.ctx)
	defer cancel()
	during := kmipkit.OperationReKey
	var last kmipkit.Operation
	pool := on.pool(port, func(operation kmipkit.Operation) {
		if last = operation; operation == during {
			cancel()
		}
	})
	with := func(ctx context.Context) (context.Context, *kmipkit.AsyncPool) {
		if view {
			return nil, pool.WithContext(ctx)
		}
		return ctx, pool
	}
	given, over := with(ctx)
	rotated := must(on.guard.RotateAsync(given, over, "dek", name, nil))
	if last != kmipkit.OperationReKey || len(rotated.Problems) == 0 || rotated.Created.UniqueIdentifier != on.key(name) {
		t.Fatalf("after %v, rotated %+v", last, rotated)
	}

	ctx, cancel = context.WithCancel(on.ctx)
	defer cancel()
	during = kmipkit.OperationCreate
	given, over = with(ctx)
	if made := must(on.guard.CreateKeyAsync(given, over, "dek", name+"-made")); made.UniqueIdentifier.IsZero() {
		t.Fatal("a key without an identifier")
	}
	// Before the Re-key the error is that of the context.
	if _, err := on.guard.RotateAsync(given, over, "dek", name, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("with ctx done: %v", err)
	}
}

// silentTransport has a server that does not answer until ended is closed.
type silentTransport struct {
	asked func()
	ended chan struct{}
	late  bool
}

func (s *silentTransport) Exchange([]byte) ([]byte, error) {
	s.asked()
	select {
	case <-s.ended:
	case <-time.After(20 * time.Second):
		s.late = true
	}
	return nil, errors.New("no answer")
}

// What makes no key does not wait for the request under way.
func TestAContextThatEndsOverAPoolCutsWhatOnlyReads(t *testing.T) {
	port := needServer(t).port
	on := connect(t, port)
	on.make("dek", "go-async-read")
	for what, read := range map[string]func(context.Context, *kmipkit.AsyncPool) error{
		"Key": func(ctx context.Context, pool *kmipkit.AsyncPool) error {
			_, err := on.guard.KeyAsync(ctx, pool, "go-async-read")
			return err
		},
		"Inventory": func(ctx context.Context, pool *kmipkit.AsyncPool) error {
			_, err := on.guard.InventoryAsync(ctx, pool, nil)
			return err
		},
		"Certificates": func(ctx context.Context, pool *kmipkit.AsyncPool) error {
			_, err := agility.CertificatesAsync(ctx, pool, month, nil)
			return err
		},
	} {
		ctx, cancel := context.WithCancel(on.ctx)
		silent := &silentTransport{asked: cancel, ended: make(chan struct{})}
		pool := must(kmipkit.AsyncPoolOver(silent, kmipkit.Version21))
		err := read(ctx, pool)
		close(silent.ended)
		pool.Close()
		var failure *kmipkit.Error
		if !errors.Is(err, context.Canceled) || !errors.As(err, &failure) || failure.NothingWasSent || silent.late {
			t.Errorf("%s: %v, waited for: %v", what, err, silent.late)
		}
	}
}

// Every request of a task, those after the first too, is told with the context
// of the task, or that of the pool or the client it is given (WithContext): the
// span of each is under the span of the program.
func TestTheRequestsOfATaskHaveItsContext(t *testing.T) {
	port := needServer(t).port
	on := connect(t, port)
	pool := on.pool(port, nil)
	type taskKey struct{}
	var mu sync.Mutex
	told := map[any]int{}
	trace := func(event kmipkit.Event) {
		if event.Kind != kmipkit.EventCall {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if event.Context == nil {
			told["none"]++
		} else {
			told[event.Context.Value(taskKey{})]++
		}
	}
	if err := errors.Join(pool.SetTrace(trace), on.client.SetTrace(trace)); err != nil {
		t.Fatal(err)
	}
	named := func(name string) context.Context { return context.WithValue(on.ctx, taskKey{}, name) }
	of := func(what string, name any) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if told[name] < 2 || len(told) != 1 {
			t.Errorf("%s: %v, and not several requests, all of %v", what, told, name)
		}
		told = map[any]int{}
	}
	// It is Active, for the rotation to have all its steps.
	made := must(on.guard.CreateKey(on.ctx, on.client, "dek", "go-traced"))
	must(on.client.Activate(on.ctx, &kmipkit.ActivateRequest{UniqueIdentifier: made.UniqueIdentifier}))
	told = map[any]int{}
	must(on.guard.RotateAsync(named("asynchronous"), pool, "dek", "go-traced", nil))
	of("a pool", "asynchronous")
	must(on.guard.Rotate(named("synchronous"), on.client, "dek", "go-traced", nil))
	of("a client", "synchronous")
	must(on.guard.RotateAsync(nil, pool.WithContext(named("of the pool")), "dek", "go-traced", nil)) //nolint:staticcheck // It is allowed.
	of("a view of a pool", "of the pool")
	must(on.guard.Rotate(nil, on.client.WithContext(named("of the client")), "dek", "go-traced", nil)) //nolint:staticcheck // It is allowed.
	of("a view of a client", "of the client")
}
