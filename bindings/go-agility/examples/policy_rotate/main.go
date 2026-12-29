// A key asked for by its name, rotated, and the inventory: the program
// keeps the identifier of the key with what it encrypts, so what was
// encrypted before the rotation is still read. It destroys at the end only
// the two keys it made. The server is named as for every example
// (internal/common).
//
//	go run ./examples/policy_rotate
package main

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

const orders = `format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
`

var ivLength int32 = 96  // in bits
var tagLength int32 = 16 // in bytes: GCM needs both

var gcm = kmipkit.WithParameters(kmipkit.CryptographicParameters{
	BlockCipherMode:        kmipkit.BlockCipherModeGCM,
	CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
	IVLength:               &ivLength,
	TagLength:              &tagLength,
}.Item())

// To encrypt, the server makes the IV, and returns it.
var randomIV = true
var gcmRandomIV = kmipkit.WithParameters(kmipkit.CryptographicParameters{
	BlockCipherMode:        kmipkit.BlockCipherModeGCM,
	CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
	IVLength:               &ivLength,
	TagLength:              &tagLength,
	RandomIV:               &randomIV,
}.Item())

func shown(state *kmipkit.State) string {
	if state == nil {
		return "not known"
	}
	return state.String()
}

// rotate adds each key it makes to mine, for main to destroy.
func rotate(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, name string, mine *[]kmipkit.ID) error {
	// [rotate]
	// A key is made Pre-Active: the program activates it, once.
	first, err := guard.CreateKey(ctx, client, "orders-dek", name)
	if err != nil {
		return err
	}
	*mine = append(*mine, first.UniqueIdentifier)
	activate := &kmipkit.ActivateRequest{UniqueIdentifier: first.UniqueIdentifier}
	if _, err := client.Activate(ctx, activate); err != nil {
		return err
	}

	// The key in use, by its name. What is kept is the identifier of the
	// key with the data, not the name: the name will lead to another key.
	key, err := guard.Key(ctx, client, name)
	if err != nil {
		return err
	}
	order := []byte("order 1: 3 pens")
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, order, gcmRandomIV))
	if err != nil {
		return err
	}

	// Just made, it is not due: nothing happens.
	due, err := guard.RotateIfDue(ctx, client, "orders-dek", name, nil)
	if err != nil {
		return err
	}
	fmt.Println("rotated because it was due:", due != nil)
	if due != nil {
		*mine = append(*mine, due.Created.UniqueIdentifier)
	}

	// New material now, whatever its age.
	rotated, err := guard.Rotate(ctx, client, "orders-dek", name, nil)
	if err != nil {
		return err
	}
	*mine = append(*mine, rotated.Created.UniqueIdentifier)
	fmt.Printf("rotated: the new key is %s, the old one %s\n", shown(rotated.Created.State), shown(rotated.Replaced.State))
	// The new key was made all the same: whether the program can go on
	// with it depends on the kind of each problem. %q escapes the server's
	// text.
	for _, problem := range rotated.Problems {
		fmt.Printf("problem: %s: %q\n", problem.Kind, problem.Message)
	}
	now, err := guard.Key(ctx, client, name)
	if err != nil {
		return err
	}
	fmt.Println("the name leads to the new key:", now == rotated.Created.UniqueIdentifier)

	// With the identifier kept, what the old key encrypted is still read.
	read, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, encrypted.Data, gcm,
		kmipkit.WithIV(encrypted.IVCounterNonce), kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag)))
	if err != nil {
		return err
	}
	defer read.Wipe()
	fmt.Println("the old order is read:", bytes.Equal(read.Data, order))
	// [/rotate]
	return nil
}

func inventory(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, mine []kmipkit.ID) error {
	// [inventory]
	// Every key this client can see; shown, only those of this example.
	inventory, err := guard.Inventory(ctx, client, nil)
	if err != nil {
		return err
	}
	fmt.Println("every page was read:", inventory.Complete)
	for _, key := range inventory.Keys {
		if !slices.Contains(mine, key.UniqueIdentifier) {
			continue
		}
		which, rules, due := "the new key", "allowed today", "not known"
		if len(key.Names) == 0 {
			which = "the old key"
		}
		if key.Today.Rules != agility.RulesAllowed {
			rules = fmt.Sprintf("%s: %q", key.Today.Rule, key.Today.Why)
		}
		if key.Due != nil {
			due = fmt.Sprint(*key.Due)
		}
		fmt.Printf("%s, %s: made under %q, %s, due: %s\n", which, shown(key.State), key.MadeUnder, rules, due)
	}
	// The same inventory as a CycloneDX CBOM, for tools that read one.
	cbom, err := inventory.CBOM()
	if err != nil {
		return err
	}
	fmt.Println("the CBOM is CycloneDX 1.6:", strings.Contains(cbom, `"specVersion": "1.6"`))
	// [/inventory]
	return nil
}

func main() {
	ctx := context.Background()
	policy, err := agility.PolicyFromYAML(orders)
	common.Exit(err)
	defer policy.Close()
	guard, err := agility.NewGuard(policy, agility.ModeEnforce)
	common.Exit(err)
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	common.Exit(err)
	defer client.Close()
	var mine []kmipkit.ID
	err = rotate(ctx, client, guard, common.UniqueName("orders"), &mine)
	if err == nil {
		err = inventory(ctx, client, guard, mine)
	}
	// Before Exit, which runs nothing deferred.
	for _, key := range mine {
		common.Retire(ctx, client, key)
	}
	common.Exit(err)
}
