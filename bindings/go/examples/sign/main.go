// Sign with a private key that never leaves the server, and verify the
// signature.
//
//	go run ./examples/sign
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

var saltLength = int32(32) // that of the digest

// pss is RSASSA-PSS with SHA-256. Saying it in every request, instead of
// relying on what the server does by default, gives the same signature
// scheme on every server.
var pss = kmipkit.WithParameters(kmipkit.CryptographicParameters{
	PaddingMethod:                 kmipkit.PaddingMethodPSS,
	HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
	SaltLength:                    &saltLength,
	MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
	MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
	CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
}.Item())

// verify says whether signature is the signature of data, as the server says.
func verify(ctx context.Context, client *kmipkit.Client, publicKey string, data string, signature []byte) (bool, error) {
	verified, err := client.SignatureVerify(ctx,
		kmipkit.NewSignatureVerifyRequest(kmipkit.TextID(publicKey), []byte(data), signature, pss))
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}

func example(ctx context.Context, client *kmipkit.Client, privateKey, publicKey string) error {
	if err := common.Activate(ctx, client, privateKey); err != nil {
		return err
	}
	if err := common.Activate(ctx, client, publicKey); err != nil {
		return err
	}
	document := "pay 100 to Ana"

	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(kmipkit.TextID(privateKey), []byte(document), pss))
	if err != nil {
		return err
	}
	if signed.SignatureData == nil {
		return errors.New("the server did not return the signature")
	}
	fmt.Printf("signature of %d bytes\n", len(signed.SignatureData))

	// Anyone with the public key can verify: here the server does. (The
	// public key can also be fetched with Get and used locally.)
	valid, err := verify(ctx, client, publicKey, document, signed.SignatureData)
	if err != nil {
		return err
	}
	fmt.Printf("the document: valid = %t\n", valid)
	valid, err = verify(ctx, client, publicKey, "pay 900 to Ana", signed.SignatureData)
	if err != nil {
		return err
	}
	fmt.Printf("another document: valid = %t\n", valid)
	return nil
}

func withKeyPair(ctx context.Context, client *kmipkit.Client) error {
	// A key pair is two objects: the private key signs, the public key
	// verifies. Each gets its own usage mask (WithKeyPairUsage, the private
	// key's first); the algorithm and the length go in the common
	// attributes, which both share.
	pair, err := client.CreateKeyPair(ctx, kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048,
		kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)))
	if err != nil {
		return err
	}
	privateKey := pair.PrivateKeyUniqueIdentifier.Text
	publicKey := pair.PublicKeyUniqueIdentifier.Text
	defer common.Retire(ctx, client, publicKey)
	defer common.Retire(ctx, client, privateKey)
	return example(ctx, client, privateKey, publicKey)
}

func main() {
	common.Run(withKeyPair)
}
