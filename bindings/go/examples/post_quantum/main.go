// Post-quantum keys that never leave the server: sign and verify with
// ML-DSA, and agree on an AES key with ML-KEM.
//
// It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
// Encapsulate and Decapsulate, and the library then refuses the first
// request without sending it. From 1.2.0 on.
//
//	go run ./examples/post_quantum
package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// party makes the requests, and remembers what was made to remove it at the
// end whatever happens.
type party struct {
	client *kmipkit.Client
	made   []kmipkit.ID
}

// usage is a list of attributes with what an object may be used for.
func usage(mask kmipkit.CryptographicUsageMask) *kmipkit.Attributes {
	return kmipkit.NewAttributes().Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, mask))
}

// activePair is a new key pair, Active. The algorithm says the parameter
// set, which fixes the sizes: there is no Cryptographic Length to give, so
// the request is written with its fields, and not with
// NewCreateKeyPairRequest(algorithm, length, purpose).
func (p *party) activePair(ctx context.Context, algorithm kmipkit.CryptographicAlgorithm,
	privateUsage, publicUsage kmipkit.CryptographicUsageMask) (privateKey, publicKey kmipkit.ID, err error) {
	pair, err := p.client.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm)),
		PrivateKeyAttributes: usage(privateUsage),
		PublicKeyAttributes:  usage(publicUsage),
	})
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	privateKey, publicKey = pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier
	p.made = append(p.made, privateKey, publicKey)
	if err = common.Activate(ctx, p.client, privateKey); err == nil {
		err = common.Activate(ctx, p.client, publicKey)
	}
	return privateKey, publicKey, err
}

// signatures is ML-DSA (FIPS 204): the private key signs, the public key
// verifies.
func (p *party) signatures(ctx context.Context) error {
	privateKey, publicKey, err := p.activePair(ctx, kmipkit.CryptographicAlgorithmMLDSA65,
		kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)
	if err != nil {
		return err
	}
	document := "pay 100 to Ana"
	signed, err := p.client.Sign(ctx, kmipkit.NewSignRequest(privateKey, []byte(document)))
	if err != nil {
		return err
	}
	if signed.SignatureData == nil {
		return errors.New("the server did not return the signature")
	}
	fmt.Printf("ML-DSA-65: a signature of %d bytes\n", len(signed.SignatureData))

	for _, try := range []struct{ what, data string }{
		{"the document", document}, {"an altered document", "pay 900 to Ana"},
	} {
		verified, err := p.client.SignatureVerify(ctx,
			kmipkit.NewSignatureVerifyRequest(publicKey, []byte(try.data), signed.SignatureData))
		if err != nil {
			return err
		}
		fmt.Printf("%s: valid = %t\n", try.what, verified.ValidityIndicator == kmipkit.ValidityIndicatorValid)
	}
	return nil
}

// keyAgreement is ML-KEM (FIPS 203): the sender, with the public key, and
// the receiver, with the private key, end with the same secret, and an AES
// key from it. Here one program is both.
func (p *party) keyAgreement(ctx context.Context) error {
	privateKey, publicKey, err := p.activePair(ctx, kmipkit.CryptographicAlgorithmMLKEM768,
		kmipkit.CryptographicUsageMaskKeyAgreement, kmipkit.CryptographicUsageMaskKeyAgreement)
	if err != nil {
		return err
	}

	// The secret is a Secret Data object that other keys are derived from.
	kem := kmipkit.CryptographicParameters{KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM}
	attributes := usage(kmipkit.CryptographicUsageMaskDeriveKey).
		AddDateTime(kmipkit.TagActivationDate, time.Now())

	sent, err := p.client.Encapsulate(ctx, (&kmipkit.EncapsulateRequest{
		UniqueIdentifier: publicKey, Attributes: attributes}).WithCryptographicParameters(kem))
	if err != nil {
		return err
	}
	p.made = append(p.made, sent.UniqueIdentifier)
	fmt.Printf("ML-KEM-768: %d bytes to send\n", len(sent.Data))

	// Only sent.Data travels from one to the other.
	received, err := p.client.Decapsulate(ctx, (&kmipkit.DecapsulateRequest{
		UniqueIdentifier: privateKey, Data: sent.Data, Attributes: attributes}).WithCryptographicParameters(kem))
	if err != nil {
		return err
	}
	p.made = append(p.made, received.UniqueIdentifier)

	senderKey, err := p.aesKey(ctx, sent.UniqueIdentifier)
	if err != nil {
		return err
	}
	receiverKey, err := p.aesKey(ctx, received.UniqueIdentifier)
	if err != nil {
		return err
	}

	// AES-GCM decrypts only with the key it was encrypted with. That is also
	// the check that both have the same secret: ML-KEM gives no error, but
	// another secret, when what was sent arrives changed.
	ivLength, tagLength, randomIV := int32(96), int32(16), true // in bits and in bytes: GCM needs both; and the server makes the IV
	gcm := kmipkit.WithParameters(kmipkit.CryptographicParameters{
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		IVLength:               &ivLength,
		TagLength:              &tagLength,
		RandomIV:               &randomIV,
	})
	encrypted, err := p.client.Encrypt(ctx, kmipkit.NewEncryptRequest(senderKey, []byte("hello, receiver"), gcm))
	if err != nil {
		return err
	}
	decrypted, err := p.client.Decrypt(ctx, kmipkit.NewDecryptRequest(receiverKey, encrypted.Data, gcm,
		kmipkit.WithIV(encrypted.IVCounterNonce), kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag)))
	if err != nil {
		return err
	}
	defer decrypted.Wipe()
	fmt.Printf("the receiver reads: %s\n", []byte(decrypted.Data))
	return nil
}

// derivation is how the AES key comes from the secret: HKDF (RFC 5869), as is
// usual with ML-KEM. For a server without it, another that derives from a
// Secret Data, such as HMAC: both sides use the same one.
const derivation = kmipkit.DerivationMethodHKDF

// aesKey is an AES-256 key derived from a shared secret with derivation and
// SHA-256. The same secret and the same Derivation Data give the same key on
// both sides.
func (p *party) aesKey(ctx context.Context, secret kmipkit.ID) (kmipkit.ID, error) {
	how := kmipkit.DerivationParameters{
		CryptographicParameters: &kmipkit.CryptographicParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		DerivationData:          []kmipkit.Secret{[]byte("kmipkit example, messages")},
	}
	derived, err := p.client.DeriveKey(ctx, (&kmipkit.DeriveKeyRequest{
		ObjectType:        kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers: []kmipkit.ID{secret},
		DerivationMethod:  derivation,
		Attributes: usage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt).
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddDateTime(kmipkit.TagActivationDate, time.Now()),
	}).WithDerivationParameters(how))
	if err != nil {
		return kmipkit.ID{}, err
	}
	p.made = append(p.made, derived.UniqueIdentifier)
	return derived.UniqueIdentifier, nil
}

func main() {
	common.Run(func(ctx context.Context, client *kmipkit.Client) error {
		p := &party{client: client}
		defer func() {
			for i := len(p.made) - 1; i >= 0; i-- {
				common.Retire(ctx, client, p.made[i])
			}
		}()
		if err := p.signatures(ctx); err != nil {
			return err
		}
		return p.keyAgreement(ctx)
	})
}
