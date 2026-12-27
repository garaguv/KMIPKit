// Deprecating a policy, and restoring it: whoever administers the central
// server writes a new version that says deprecated: true
// (agility.Deprecate, or kmipkit-agility-server deprecate); the program
// stops applying it, its recipes are gone, and the server's status says
// where the program stands. Nothing is deleted: agility.Restore brings it
// back as it was.
//
// The variables are those of examples/central; the folder of the server is
// one of the example's own.
//
//	go run ./examples/policy_deprecate
package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// makeKey makes a key as the recipe says, removed at once.
func makeKey(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) (kmipkit.ID, error) {
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return kmipkit.ID{}, err
	}
	common.Retire(ctx, client, key.UniqueIdentifier)
	return key.UniqueIdentifier, nil
}

// told waits for the change, and says it.
func told(changes <-chan agility.Change, kind agility.ChangeKind) error {
	change, err := common.Expect(changes, kind)
	if err != nil {
		return err
	}
	fmt.Printf("the store: %q %s\n", change.Policy, common.ChangeName(change.Kind))
	return nil
}

func run(ctx context.Context, folder string) error {
	const everyone = "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n"
	if err := common.Write(folder, "clients.yaml", everyone); err != nil {
		return err
	}
	central, err := common.Central(folder)
	if err != nil {
		return err
	}
	defer central.Close()
	store, err := common.CentralStore(central)
	if err != nil {
		return err
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	if err != nil {
		return err
	}
	defer client.Close()
	changes := make(chan agility.Change, 16)
	if err := store.OnChange(func(change agility.Change) { changes <- change }); err != nil {
		return err
	}
	if err := common.WaitListening(central); err != nil {
		return err
	}
	key, err := makeKey(ctx, client, guard)
	if err != nil {
		return err
	}
	fmt.Println("made", key, "as the recipe payments-dek says")

	// [deprecate]
	// Deprecated: a new version of the file, serial raised, with deprecated:
	// true; its rules and recipes stay in it.
	path, err := agility.Deprecate(folder, "payments", nil)
	if err != nil {
		return err
	}
	fmt.Println(path + ": deprecated")
	if err := told(changes, agility.ChangeDeprecated); err != nil {
		return err
	}
	_, err = makeKey(ctx, client, guard)
	if err == nil {
		return errors.New("a recipe of a deprecated policy was used")
	}
	var refused *agility.Error
	if !errors.As(err, &refused) || refused.Kind != agility.StatusRefused {
		return err
	}
	fmt.Println("refused:", refused.Message)
	// Where the program stands, once its answer is there.
	time.Sleep(500 * time.Millisecond)
	status, err := central.Status()
	if err != nil {
		return err
	}
	fmt.Print("what the server knows:\n", status)

	// Restored: the next version, as it was.
	if _, err := agility.Restore(folder, "payments", nil); err != nil {
		return err
	}
	if err := told(changes, agility.ChangeApplied); err != nil {
		return err
	}
	if key, err = makeKey(ctx, client, guard); err != nil {
		return err
	}
	fmt.Println("made", key, "again")
	// [/deprecate]
	return nil
}

func main() {
	common.Exit(common.InFolder("deprecate", func(folder string) error {
		return run(context.Background(), folder)
	}))
}
