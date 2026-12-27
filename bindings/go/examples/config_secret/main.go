// A setting of a program that comes from the KMS: the configuration has the
// name of the secret (name=database-password) and the program reads its
// value once, when it starts. If it cannot be read, the program does not
// start.
//
// Copy secret. The rest registers a secret to read, and destroys it at the
// end. docs/config-secrets.md says what to look after.
//
//	go run ./examples/config_secret
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// secret is the text of the secret that reference names: name=NAME, or a
// Unique Identifier. It fails if there is not exactly one, if it was revoked,
// if its state cannot be read, if it is empty or if it is not text; no error
// has the value.
func secret(ctx context.Context, client *kmipkit.Client, reference string) (string, error) {
	id := kmipkit.TextID(reference)
	if name, ok := strings.CutPrefix(reference, "name="); ok {
		found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
		if err != nil {
			return "", fmt.Errorf("%s: %w", reference, err)
		}
		count := len(found.UniqueIdentifiers)
		// A server may give the first alone, and say how many there are.
		if count == 1 && found.LocatedItems != nil {
			count = max(count, int(*found.LocatedItems))
		}
		if count != 1 {
			return "", fmt.Errorf("%s: the KMS has %d objects with that name", reference, count)
		}
		id = found.UniqueIdentifiers[0]
	}
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	// Set apart, and not an error, with UnreadableAttributesKeep or a profile that has it.
	for _, item := range read.UnreadAttributes {
		if item.Tag == kmipkit.TagState {
			return "", fmt.Errorf("%s: its state cannot be read", reference)
		}
	}
	if state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok &&
		kmipkit.State(state) != kmipkit.StatePreActive && kmipkit.State(state) != kmipkit.StateActive {
		return "", fmt.Errorf("%s: it was revoked or destroyed", reference)
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer got.Wipe()
	if got.Object.Tag != kmipkit.TagSecretData {
		return "", fmt.Errorf("%s: it is not a Secret Data", reference)
	}
	value, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer value.Wipe()
	if len(value) == 0 {
		return "", fmt.Errorf("%s: it is empty", reference)
	}
	if !utf8.Valid(value) {
		return "", fmt.Errorf("%s: it is not text in UTF-8", reference)
	}
	return string(value), nil
}

func example(ctx context.Context, client *kmipkit.Client) error {
	name := common.UniqueName("database-password")
	registered, err := client.Register(ctx, kmipkit.NewRegisterRequest(kmipkit.SecretData{
		SecretDataType: kmipkit.SecretDataTypePassword,
		KeyBlock:       kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: []byte("correct horse")},
	}.Item(), kmipkit.WithName(name)))
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, registered.UniqueIdentifier.Text)

	password, err := secret(ctx, client, "name="+name)
	if err != nil {
		return err
	}
	fmt.Printf("a password of %d characters\n", len(password))
	if _, err := secret(ctx, client, "name="+name+"-of-another-program"); err == nil {
		return errors.New("a secret that is not there was read")
	}
	fmt.Println("without the secret, the program would not start")
	return nil
}

func main() { common.Run(example) }
