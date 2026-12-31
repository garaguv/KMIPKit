// A rule for the keys the program asks the server to create, in one place:
// a function that sees each request before it leaves (Options.RequestHook).
// This one refuses a Create of any algorithm but AES, or of none, and every
// Create Key Pair, and puts the key of a Create in a group when the program
// did not name one. Register, Import, Derive Key, Re-key, Re-key Key Pair,
// Create Split Key and Join Split Key also make keys, and it lets them
// through: a rule that has to be complete looks at them too.
//
//	go run ./examples/request_hook
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// group is the group the rule puts new keys in.
const group = "kmipkit-example-by-policy"

// withGroup puts the group in every Attributes inside item that has none.
func withGroup(item *kmipkit.Item) {
	for _, child := range item.Items {
		withGroup(child)
	}
	if item.Tag == kmipkit.TagAttributes && item.Child(kmipkit.TagObjectGroup) == nil {
		item.Add(kmipkit.Text(kmipkit.TagObjectGroup, group))
	}
}

// policy is the rule: given every request message (without the credentials
// of its header), it says to send it as it is (kmipkit.Send), to refuse it
// (kmipkit.Refuse) or to send it with fields added (kmipkit.Fill). A batch
// is one message: every request in it is looked at. The message is the
// hook's own: what it changes counts only if it is returned in Fill.
func policy(message *kmipkit.Item) kmipkit.Verdict {
	for _, item := range message.Children(kmipkit.TagBatchItem) {
		operation, _ := item.Child(kmipkit.TagOperation).AsEnumeration()
		if kmipkit.Operation(operation) == kmipkit.OperationCreateKeyPair {
			return kmipkit.Refuse("key pairs are not allowed, only AES keys")
		}
		if kmipkit.Operation(operation) != kmipkit.OperationCreate {
			continue
		}
		algorithm, ok := item.Find(kmipkit.TagCryptographicAlgorithm).AsEnumeration()
		if !ok {
			return kmipkit.Refuse("the request does not say the algorithm: only AES is allowed")
		}
		if kmipkit.CryptographicAlgorithm(algorithm) != kmipkit.CryptographicAlgorithmAES {
			// Refused, not changed: the program asked for this algorithm.
			return kmipkit.Refuse(fmt.Sprintf("%v keys are not allowed, only AES",
				kmipkit.CryptographicAlgorithm(algorithm)))
		}
		withGroup(item)
	}
	return kmipkit.Fill(message)
}

func example(ctx context.Context, client *kmipkit.Client) error {
	// 1. A key the rule lets through, filled with the group. What would be
	//    sent shows it, without sending anything.
	request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		return err
	}
	preview, err := client.PreviewRequest(request, nil)
	if err != nil {
		return err
	}
	if strings.Contains(preview, group) {
		fmt.Printf("the request carries the group %s, which the program did not write\n", group)
	}
	created, err := client.Create(ctx, request)
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier
	fmt.Printf("created %s\n", key)
	defer func() {
		common.Retire(ctx, client, key)
		fmt.Printf("destroyed %s\n", key)
	}()

	// 2. A key the rule refuses: nothing reaches the server.
	refused, err := client.CreateSymmetricKey(ctx, kmipkit.CryptographicAlgorithmTripleDES, 192, kmipkit.KeyPurposeEncrypt)
	var failure *kmipkit.Error
	switch {
	case err == nil:
		fmt.Fprintln(os.Stderr, "the rule let a Triple DES key through")
		common.Retire(ctx, client, refused.UniqueIdentifier)
	case errors.As(err, &failure) && failure.Kind == kmipkit.StatusRefused:
		fmt.Printf("refused: %s\n", failure.Message)
	default:
		return err
	}

	// 3. Without the rule, requests go as the program wrote them.
	return client.SetRequestHook(nil)
}

func main() {
	// Given where the client is made: every request of this client, and of
	// every client of a pool made with these options, passes through it.
	options := common.Options()
	options.RequestHook = policy
	client, err := kmipkit.Connect(options)
	if err == nil {
		err = example(context.Background(), client)
		client.Close()
	}
	common.Exit(err)
}
