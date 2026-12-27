// Which policies each key was made under: the guard writes them in the key
// (Application Specific Information, namespace kmipkit-agility), the program
// reads them back, and a Locate by the same text finds every key made under
// the same versions. The policy is docs/agility/samples/payments.yaml.
//
//	go run ./examples/policy_tag
package main

import (
	"context"
	"fmt"
	"slices"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// [read]
// mark is the mark of a key, as the server keeps it; "" if it has none. A
// key may have several Application Specific Information, each of a
// namespace: the guard's is one.
func mark(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (string, error) {
	answer, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(key,
		kmipkit.WithAttributeReference(kmipkit.TagApplicationSpecificInformation)))
	if err != nil {
		return "", err
	}
	for _, information := range answer.Attributes.All(kmipkit.TagApplicationSpecificInformation) {
		namespace, _ := information.Child(kmipkit.TagApplicationNamespace).AsText()
		if namespace == agility.TagNamespace {
			data, _ := information.Child(kmipkit.TagApplicationData).AsText()
			return data, nil
		}
	}
	return "", nil
}

// [/read]

func example(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	found, err := mark(ctx, client, key)
	if err != nil {
		return err
	}
	if found == "" {
		return fmt.Errorf("the key has no mark")
	}
	fmt.Printf("%s was made under %#q\n", key, found)
	// [locate]
	// Every key made under the same versions, by recipe.
	information := kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
		kmipkit.Text(kmipkit.TagApplicationNamespace, agility.TagNamespace),
		kmipkit.Text(kmipkit.TagApplicationData, found))
	located, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithAttribute(information)))
	if err != nil {
		return err
	}
	among := slices.Contains(located.UniqueIdentifiers, key)
	fmt.Printf("a Locate by it finds %d key(s), %s among them: %t\n", len(located.UniqueIdentifiers), key, among)
	// [/locate]
	return nil
}

func run(ctx context.Context) error {
	policy, err := agility.PolicyFromFile(common.Sample())
	if err != nil {
		return err
	}
	defer policy.Close()
	fmt.Printf("policy %q, version %s, serial %d\n", policy.Name(), policy.Version(), policy.Serial())
	guard, err := agility.NewGuard(policy, agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	options := common.Options(guard.Hook())
	// An attribute the library cannot read, which a server may send with the
	// one asked for, is kept apart: it does not hide the mark.
	options.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer client.Close()
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key.UniqueIdentifier)
	return example(ctx, client, key.UniqueIdentifier)
}

func main() {
	common.Exit(run(context.Background()))
}
