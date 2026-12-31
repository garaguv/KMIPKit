// The policy changes, and the program follows it: a key of 128 bits is
// replaced by one of 256, what it encrypted is encrypted again, and a
// document gets two signatures, of two algorithms. It destroys at the end
// only the keys it made. The server is named as for every example
// (internal/common).
//
//	go run ./examples/policy_migrate
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

const archive = `format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 128
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  archive-ed25519:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
`

// newKey makes an Active key, or a pair, by recipe. mine receives each key
// made, for main to destroy.
func newKey(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, recipe, name string, mine *[]kmipkit.ID) (kmipkit.ID, error) {
	made, err := guard.CreateKey(ctx, client, recipe, name)
	if err != nil {
		return kmipkit.ID{}, err
	}
	keys := []kmipkit.ID{made.UniqueIdentifier}
	if !made.PublicKey.IsZero() {
		keys = append(keys, made.PublicKey) // It is a pair.
	}
	*mine = append(*mine, keys...)
	for _, key := range keys {
		if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: key}); err != nil {
			return kmipkit.ID{}, err
		}
	}
	return made.UniqueIdentifier, nil
}

func data(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, name string, mine *[]kmipkit.ID) error {
	old, err := newKey(ctx, client, guard, "archive-dek", name, mine)
	if err != nil {
		return err
	}
	letter := []byte("letter 1: dear all")
	ivLength := int32(96)  // in bits
	tagLength := int32(16) // in bytes: GCM needs both
	gcm, err := kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		IVLength:               &ivLength,
		TagLength:              &tagLength,
	}.ToItem()
	if err != nil {
		return err
	}
	// To encrypt, the server makes the IV, and returns it.
	random := true
	gcmRandomIV, err := kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		IVLength:               &ivLength,
		TagLength:              &tagLength,
		RandomIV:               &random,
	}.ToItem()
	if err != nil {
		return err
	}
	request := kmipkit.NewEncryptRequest(old, letter, kmipkit.WithParameters(gcmRandomIV))
	request.AuthenticatedEncryptionAdditionalData = []byte("shelf 7")
	answer, err := client.Encrypt(ctx, request)
	if err != nil {
		return err
	}
	// What the program keeps: all that Decrypt needs.
	kept, err := agility.EncryptedOf(answer)
	if err != nil {
		return err
	}
	kept.AuthenticatedEncryptionAdditionalData = request.AuthenticatedEncryptionAdditionalData
	kept.CryptographicParameters = gcm

	// The policy asks for 256 bits from now on.
	after, err := agility.PolicyFromYAML(strings.Replace(archive, "Length: 128", "Length: 256", 1))
	if err != nil {
		return err
	}
	defer after.Close()
	if err := guard.SetPolicy(after); err != nil {
		return err
	}
	// [migrate]
	migrated, err := guard.Migrate(ctx, client, "archive-dek", name)
	if err != nil {
		return err
	}
	if migrated != nil {
		*mine = append(*mine, migrated.Created.UniqueIdentifier)
		// The new key was made all the same: with a problem that the name
		// did not move, Migrate again goes on with it. %q escapes the
		// server's text.
		fmt.Printf("migrated, with %d problems\n", len(migrated.Problems))
		for _, problem := range migrated.Problems {
			fmt.Printf("problem: %s: %q\n", problem.Kind, problem.Message)
		}
	}
	again, err := guard.Migrate(ctx, client, "archive-dek", name)
	if err != nil {
		return err
	}
	fmt.Println("there is nothing more to migrate:", again == nil)
	// [/migrate]

	// [reencrypt]
	// First without the plaintext leaving the server; if it cannot, this
	// program accepts that it comes and goes back.
	options := &agility.ReencryptOptions{CryptographicParameters: gcmRandomIV}
	moved, err := guard.Reencrypt(ctx, client, "archive-dek", name, kept, options)
	var why *agility.Error
	if errors.As(err, &why) && why.Kind == agility.StatusPlaintextNeeded {
		fmt.Println("the server needs the plaintext to come to the program")
		options.ThroughTheClient = true
		moved, err = guard.Reencrypt(ctx, client, "archive-dek", name, kept, options)
	}
	if err != nil {
		return err
	}
	if moved != nil {
		// Here a program stores all of moved, and only then drops kept.
		decrypt := kmipkit.NewDecryptRequest(moved.ID(), moved.Data,
			kmipkit.WithParameters(gcm),
			kmipkit.WithIV(moved.IVCounterNonce), kmipkit.WithTag(moved.AuthenticatedEncryptionTag))
		decrypt.AuthenticatedEncryptionAdditionalData = moved.AuthenticatedEncryptionAdditionalData
		read, err := client.Decrypt(ctx, decrypt)
		if err != nil {
			return err
		}
		defer read.Wipe()
		fmt.Println("the letter is read with the new key:", bytes.Equal(read.Data, letter))
	}
	// [/reencrypt]
	return nil
}

func signatures(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, rsa, ed25519 string) error {
	// [sign]
	contract := []byte("contract 1")
	// An RSA key has to be told how it signs; Ed25519 has one way.
	saltLength := int32(32) // that of the digest
	pss, err := kmipkit.CryptographicParameters{
		CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
		PaddingMethod:                 kmipkit.PaddingMethodPSS,
		HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
		SaltLength:                    &saltLength,
		MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
		MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
	}.ToItem()
	if err != nil {
		return err
	}
	keys := [2]agility.SignWith{
		{Recipe: "archive-rsa", Name: rsa, CryptographicParameters: pss},
		{Recipe: "archive-ed25519", Name: ed25519},
	}
	signed, err := guard.SignDual(ctx, client, keys, contract)
	if err != nil {
		return err
	}
	// Without an error, and only then, both are good.
	checks, err := guard.VerifyDual(ctx, client, contract, signed, nil)
	if err != nil {
		return err
	}
	fmt.Printf("the two signatures: %s, %s\n", checks[0].State, checks[1].State)
	// [/sign]

	// [altered]
	// One that is not right is enough to refuse both, by default.
	altered := signed
	altered[0].Signature = bytes.Clone(signed[0].Signature)
	altered[0].Signature[0] ^= 1
	_, err = guard.VerifyDual(ctx, client, contract, altered, nil)
	var why *agility.Error
	if !errors.As(err, &why) || why.Checks == nil {
		return fmt.Errorf("the altered signature was not refused: %w", err)
	}
	fmt.Printf("with one altered, refused: %s, %s\n", why.Checks[0].State, why.Checks[1].State)
	checks, err = guard.VerifyDual(ctx, client, contract, altered, &agility.VerifyOptions{OneIsEnough: true})
	if err != nil {
		return err
	}
	fmt.Printf("if one is enough: %s, %s\n", checks[0].State, checks[1].State)
	// [/altered]
	return nil
}

func example(ctx context.Context, client *kmipkit.Client, guard *agility.Guard, mine *[]kmipkit.ID) error {
	if err := data(ctx, client, guard, common.UniqueName("archive"), mine); err != nil {
		return err
	}
	rsa, ed25519 := common.UniqueName("rsa"), common.UniqueName("ed25519")
	if _, err := newKey(ctx, client, guard, "archive-rsa", rsa, mine); err != nil {
		return err
	}
	if _, err := newKey(ctx, client, guard, "archive-ed25519", ed25519, mine); err != nil {
		return err
	}
	return signatures(ctx, client, guard, rsa, ed25519)
}

func main() {
	ctx := context.Background()
	policy, err := agility.PolicyFromYAML(archive)
	common.Exit(err)
	defer policy.Close()
	guard, err := agility.NewGuard(policy, agility.ModeEnforce)
	common.Exit(err)
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	common.Exit(err)
	defer client.Close()
	var mine []kmipkit.ID
	err = example(ctx, client, guard, &mine)
	// Before Exit, which runs nothing deferred.
	for _, key := range mine {
		common.Retire(ctx, client, key)
	}
	common.Exit(err)
}
