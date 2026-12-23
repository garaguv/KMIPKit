// Policies kept in a folder, changed while the program runs: a store reads
// them and puts each new version in force in its guard. A stricter version
// refuses ChaCha20 from then on; a version with a mistake is reported, and
// the previous one stays. The policy is docs/agility/samples/payments.yaml
// (or the file given as the first argument), copied to a folder of the
// example's own.
//
//	go run ./examples/store [policy.yaml]
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// [told]
// told is what the store tells: on the goroutine that read the policy.
func told(change agility.Change) {
	if change.Kind == agility.ChangeApplied {
		fmt.Println("the store put a new version of", change.Policy, "in force")
	} else {
		fmt.Printf("the store says of %s: %s\n", change.Policy, change.Message)
	}
}

// [/told]

func makeKey(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe payments-dek says")
	common.Retire(ctx, client, key.UniqueIdentifier)
	return nil
}

// write puts a new version in the folder as a whole.
func write(folder, text string) error {
	return common.Write(folder, "payments.yaml", text)
}

func run(ctx context.Context, folder, first string) error {
	// [store]
	// 1. A store of the folder, and a guard that applies every policy in
	//    it. Without Every, no goroutine of its own: the program calls
	//    Refresh. The first guard reads every policy, and fails if one is
	//    invalid.
	source, err := agility.SourceFolder(folder)
	if err != nil {
		return err
	}
	store, err := agility.NewStore(source, nil)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.OnChange(told); err != nil {
		return err
	}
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
	// [/store]
	if err := makeKey(ctx, client, guard); err != nil {
		return err
	}

	// 2. A new version, which also refuses ChaCha20: in force at the next
	//    Refresh, and the program has not changed.
	if err := write(folder, strings.Replace(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)); err != nil {
		return err
	}
	if _, err := store.Refresh(); err != nil {
		return err
	}
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmChaCha20, 256), &made)
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier.Text)
		return fmt.Errorf("the new version did not refuse ChaCha20")
	}
	refused := common.Refused(err)
	if refused == "" {
		return err
	}
	fmt.Println("refused, as the new version says:", refused)

	// 3. A version with a mistake: reported, and the previous one stays.
	if err := write(folder, strings.Replace(first, "[DES, 3DES, RC4]", "[DES, 3DES, Rc4]", 1)); err != nil {
		return err
	}
	if _, err := store.Refresh(); err != nil {
		return err
	}
	return makeKey(ctx, client, guard)
}

func main() {
	path := "docs/agility/samples/payments.yaml"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	first, err := os.ReadFile(path)
	common.Exit(err)
	// The folder the policies are kept in; a real program is given one.
	folder, err := os.MkdirTemp("", "kmipkit-example-policies")
	common.Exit(err)
	defer os.RemoveAll(folder)
	common.Exit(write(folder, string(first)))
	if err := run(context.Background(), folder, string(first)); err != nil {
		os.RemoveAll(folder)
		common.Exit(err)
	}
}
