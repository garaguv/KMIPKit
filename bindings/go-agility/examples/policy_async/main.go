//go:build !kmipkit_no_async

// One guard for an asynchronous pool: the hook is in the options of the
// pool, so every request goes through the same policy on whatever
// connection it leaves, and a key is made by recipe without blocking the
// goroutine that asks. The policy is docs/agility/samples/payments.yaml.
//
//	go run ./examples/policy_async
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// [create]
// createKey asks the pool for the key the recipe says, with the request the
// guard writes: what guard.CreateKey sends on a client. It returns at once;
// the answer arrives on Done, and response is filled then.
func createKey(pool *kmipkit.AsyncPool, guard *agility.Guard, recipe, name string, response *kmipkit.CreateResponse) (*kmipkit.Pending, error) {
	request, err := guard.KeyRequest(recipe, name, pool.Version())
	if err != nil {
		return nil, err
	}
	if request.Create == nil {
		return nil, fmt.Errorf("%s is the recipe of a pair", recipe)
	}
	return pool.Go(request.Create, response, nil, nil)
}

// [/create]

func run(ctx context.Context) error {
	// [pool]
	// Every connection the pool opens asks this guard.
	policy, err := agility.PolicyFromFile(common.Sample())
	if err != nil {
		return err
	}
	defer policy.Close()
	guard, err := agility.NewGuard(policy, agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	pool, err := kmipkit.NewAsyncPool(common.Options(guard.Hook()), 2)
	if err != nil {
		return err
	}
	defer pool.Close()
	// [/pool]

	// [async]
	var created kmipkit.CreateResponse
	creating, err := createKey(pool, guard, "payments-dek", common.UniqueName("async-dek"), &created)
	if err != nil {
		return err
	}
	// The goroutine is free until it reads the answer.
	if pending := <-creating.Done; pending.Err != nil {
		return pending.Err
	}
	key := created.UniqueIdentifier
	fmt.Println("made", key.Text, "as the recipe payments-dek says")

	// Another request, on any connection of the pool: the same policy
	// refuses a DES key, and nothing is sent. Send waits for the answer.
	var made kmipkit.CreateResponse
	failure := pool.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmDES, 64), &made)

	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
	if _, err := pool.Retire(ctx, key, reason); err != nil {
		return err
	}
	if failure == nil {
		return fmt.Errorf("the policy did not refuse %s", made.UniqueIdentifier.Text)
	}
	refused := common.Refused(failure)
	if refused == "" {
		return failure
	}
	fmt.Println("refused:", refused)
	// [/async]
	return nil
}

func main() {
	common.Exit(run(context.Background()))
}
