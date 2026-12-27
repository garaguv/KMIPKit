// JSON Web Tokens signed with a private key that never leaves the KMS, and the
// JWK Set with which others verify them, through the change of the key.
//
// The tokens are of go-jose, whose signer is kmsSigner; it is a module of its
// own, so that the binding does not depend on go-jose. docs/jwt.md says how
// long to wait at each step of the change. From 1.3.0 on.
//
//	cd examples/jwt && go run .
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// [signer]

// kmsSigner signs the tokens of go-jose with a private key of the KMS (it is a
// jose.OpaqueSigner): one Sign for each.
type kmsSigner struct {
	client  *kmipkit.Client
	private string
	key     *kmipkit.JWSKey
}

func (s *kmsSigner) Public() *jose.JSONWebKey {
	var key jose.JSONWebKey
	if err := json.Unmarshal([]byte(s.key.JWK()), &key); err != nil {
		panic(err) // The library wrote it.
	}
	return &key
}

func (s *kmsSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.SignatureAlgorithm(s.key.Algorithm())}
}

func (s *kmsSigner) SignPayload(payload []byte, _ jose.SignatureAlgorithm) ([]byte, error) {
	return s.key.Sign(s.client, kmipkit.TextID(s.private), payload)
}

func (s *kmsSigner) token(claims jwt.Claims) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: s.Algs()[0], Key: s},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// [/signer]

// newSigner makes a P-256 pair. A real program has the identifiers of its keys
// in its settings.
func newSigner(ctx context.Context, client *kmipkit.Client, made *[]string) (*kmsSigner, error) {
	pair, err := client.CreateKeyPair(ctx, kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmEC, 256,
		kmipkit.WithAttribute(kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}.Item()),
		kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)))
	if err != nil {
		return nil, err
	}
	private, public := pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier.Text
	*made = append(*made, private.Text, public)
	if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: private}); err != nil {
		return nil, err
	}
	key, err := kmipkit.ReadJWSKey(client, kmipkit.TextID(public), "")
	return &kmsSigner{client, private.Text, key}, err
}

// receive is a receiver of tokens: it has read jwks from the program that signs
// them, and takes only ES256 and the keys that are there.
func receive(jwks, token string) string {
	var set jose.JSONWebKeySet
	var claims jwt.Claims
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err == nil {
		err = json.Unmarshal([]byte(jwks), &set)
	}
	if err == nil {
		err = parsed.Claims(set, &claims)
	}
	if err != nil {
		return "refused"
	}
	return claims.Subject
}

func example(ctx context.Context, client *kmipkit.Client, made *[]string) error {
	current, err := newSigner(ctx, client, made)
	if err != nil {
		return err
	}
	// What the program answers at /.well-known/jwks.json.
	jwks, err := kmipkit.JWKSet(current.key)
	if err != nil {
		return err
	}
	fmt.Printf("signs with %s\n", current.key.Algorithm())

	token, err := current.token(jwt.Claims{Subject: "ana"})
	if err != nil {
		return err
	}
	fmt.Printf("the receiver reads: %s\n", receive(jwks, token))
	parts := strings.Split(token, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"eva"}`))
	fmt.Printf("an altered token: %s\n", receive(jwks, strings.Join(parts, ".")))

	// Another key: first it is published, and it does not sign until every
	// receiver has read the set again.
	next, err := newSigner(ctx, client, made)
	if err != nil {
		return err
	}
	if jwks, err = kmipkit.JWKSet(current.key, next.key); err != nil {
		return err
	}
	fmt.Printf("both are published: %s\n", receive(jwks, token))
	// Then it signs, and the old key stays there until its last token expires.
	signed, err := next.token(jwt.Claims{Subject: "luis"})
	if err != nil {
		return err
	}
	fmt.Printf("the new key signs: %s\n", receive(jwks, signed))
	if jwks, err = kmipkit.JWKSet(next.key); err != nil {
		return err
	}
	fmt.Printf("without the old key, its token: %s\n", receive(jwks, token))
	return nil
}

func main() {
	common.Run(func(ctx context.Context, client *kmipkit.Client) error {
		var made []string
		defer func() {
			for _, id := range made {
				common.Retire(ctx, client, id)
			}
		}()
		return example(ctx, client, &made)
	})
}
