// Make keys as a policy kept outside the program says, and see the policy
// refuse what it forbids. The policy is docs/agility/samples/payments.yaml
// (or the file given as the first argument): the program asks for a
// "payments-dek" and names no algorithm; a DES key is refused before the
// request leaves. The server is named as for every example
// (internal/common).
//
//	go run ./examples/policy [policy.yaml]
package main

import (
	"context"
	"fmt"
	"os"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// [example]
func example(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	// 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
	//    encrypt and decrypt. The program names no algorithm.
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe payments-dek says")
	defer common.Retire(ctx, client, key.UniqueIdentifier)

	// 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmDES, 64), &made)
	if refused := common.Refused(err); refused != "" {
		fmt.Println("refused, as the policy says:", refused)
		return nil
	}
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier)
		return fmt.Errorf("the policy did not refuse a DES key")
	}
	return err
}

// [/example]

func main() {
	ctx := context.Background()
	// [guard]
	path := "docs/agility/samples/payments.yaml"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	policy, err := agility.PolicyFromFile(path)
	common.Exit(err)
	defer policy.Close()
	guard, err := agility.NewGuard(policy, agility.ModeEnforce)
	common.Exit(err)
	defer guard.Close()
	// The guard is the hook of the client: every request goes through it.
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	common.Exit(err)
	defer client.Close()
	common.Exit(example(ctx, client, guard))
	// [/guard]
}
