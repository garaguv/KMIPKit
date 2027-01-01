//go:build !kmipkit_no_async

package kmipkit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of post-quantum keys: those of the cases
// post_quantum_... and protected_...

// ofKeys is what has them: a client, a pool and an asynchronous pool.
type ofKeys interface {
	GetPrivateKeySeed(ctx context.Context, key kmipkit.ID) (kmipkit.Secret, error)
	GetProtection(ctx context.Context, id kmipkit.ID) (*kmipkit.Protection, error)
}

// postQuantumOf are those of a new server of post-quantum keys. Without an OpenSSL that has
// them the test is skipped.
func (s *testServer) postQuantumOf(t *testing.T) (*kmipkit.Client, []daily) {
	t.Helper()
	if s.ask(t, "shortcuts post-quantum") == "shortcuts 0" {
		t.Skip("openssl has no ML-DSA or ML-KEM")
	}
	client, senders, _ := s.shortcutsOf(t, "post-quantum", "")
	return client, senders
}

func algorithmOf(field string) kmipkit.CryptographicAlgorithm {
	return kmipkit.CryptographicAlgorithm(number(field))
}

func toSign(algorithm kmipkit.CryptographicAlgorithm, context []byte) kmipkit.CryptographicParameters {
	parameters := kmipkit.SLHDSAParameters
	switch {
	case algorithm == 88:
		parameters = kmipkit.HashMLDSAParameters
	case algorithm < 63:
		parameters = kmipkit.MLDSAParameters
	}
	return must(parameters(algorithm, context, false))
}

func changedFirst(data []byte) []byte {
	other := bytes.Clone(data)
	other[0] ^= 1
	return other
}

func TestCommonPostQuantumSignatures(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "post_quantum_signatures") {
		client, _ := s.postQuantumOf(t)
		pair := must(client.CreateKeyPairOf(ctx, algorithmOf(row[0]), kmipkit.WithActive()))
		own, with := algorithmOf(row[1]), bytesOf(row[2])
		signature := must(client.Sign(ctx, kmipkit.NewSignRequest(pair.PrivateKeyUniqueIdentifier, []byte("a text"),
			kmipkit.WithParameters(toSign(own, with))))).SignatureData
		for _, check := range []struct {
			text               string
			signature, context []byte
			says               kmipkit.ValidityIndicator
		}{
			{"a text", signature, with, kmipkit.ValidityIndicatorValid},
			{"a test", signature, with, kmipkit.ValidityIndicatorInvalid},
			{"a text", changedFirst(signature), with, kmipkit.ValidityIndicatorInvalid},
			{"a text", signature, []byte("other"), kmipkit.ValidityIndicatorInvalid},
		} {
			said := must(client.SignatureVerify(ctx, kmipkit.NewSignatureVerifyRequest(pair.PublicKeyUniqueIdentifier,
				[]byte(check.text), check.signature, kmipkit.WithParameters(toSign(own, check.context)))))
			expect(t, said.ValidityIndicator == check.says, fmt.Sprint(row, check.text))
		}
	}
}

func toDerive() *kmipkit.Attributes {
	return (&kmipkit.Attributes{}).AddUsage(kmipkit.CryptographicUsageMaskDeriveKey).AddActive()
}

func derived(ctx context.Context, client *kmipkit.Client, secret kmipkit.ID) []byte {
	key := must(client.DeriveAESKeyHKDF(ctx, secret, 256, kmipkit.KeyPurposeEncrypt, nil, []byte("for two"), 0, kmipkit.WithActive()))
	return keyIn(ctx, client, key.UniqueIdentifier)
}

func keyIn(ctx context.Context, client *kmipkit.Client, id kmipkit.ID, options ...kmipkit.GetOption) []byte {
	object := must(client.Get(ctx, kmipkit.NewGetRequest(id, options...))).Object
	return must(kmipkit.ObjectKeyBytes(object, client.Version()))
}

func TestCommonPostQuantumSecretForTwo(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "post_quantum_secret_for_two") {
		client, _ := s.postQuantumOf(t)
		pair := must(client.CreateKeyPairOf(ctx, algorithmOf(row[0]), kmipkit.WithActive()))
		made := must(client.Encapsulate(ctx, &kmipkit.EncapsulateRequest{UniqueIdentifier: pair.PublicKeyUniqueIdentifier, Attributes: toDerive()}))
		expect(t, len(made.Data) == number(row[1]), fmt.Sprint(row, len(made.Data)))
		ours := derived(ctx, client, made.UniqueIdentifier)
		open := func(data []byte) (*kmipkit.DecapsulateResponse, error) {
			return client.Decapsulate(ctx, &kmipkit.DecapsulateRequest{UniqueIdentifier: pair.PrivateKeyUniqueIdentifier, Data: data, Attributes: toDerive()})
		}
		expect(t, bytes.Equal(ours, derived(ctx, client, must(open(made.Data)).UniqueIdentifier)), fmt.Sprint(row))
		other, err := open(changedFirst(made.Data))
		var refused *kmipkit.Error
		if errors.As(err, &refused) {
			expect(t, refused.Kind == kmipkit.StatusServer, err.Error())
			continue
		}
		expect(t, !bytes.Equal(ours, derived(ctx, client, other.UniqueIdentifier)), fmt.Sprint(row))
	}
}

func TestCommonPostQuantumKeyByItsSeed(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "post_quantum_key_by_its_seed") {
		client, senders := s.postQuantumOf(t)
		algorithm, seed, usage := algorithmOf(row[0]), bytesOf(row[1]), kmipkit.CryptographicUsageMask(number(row[2]))
		pair := must(client.CreateKeyPairOf(ctx, algorithm, kmipkit.WithSeed(seed), kmipkit.WithActive()))
		file := keyIn(ctx, client, pair.PublicKeyUniqueIdentifier, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeX509))
		expect(t, bytes.HasSuffix(file, bytesOf(row[3])), fmt.Sprint(row))
		registered := must(client.RegisterPrivateKeySeed(ctx, algorithm, seed, usage, kmipkit.WithActive()))
		imported := must(client.ImportPrivateKeySeed(ctx, kmipkit.TextID("seeded"), algorithm, seed, usage, kmipkit.WithActive()))
		for _, key := range []kmipkit.ID{pair.PrivateKeyUniqueIdentifier, registered.UniqueIdentifier, imported.UniqueIdentifier} {
			for _, sender := range senders {
				expect(t, bytes.Equal(must(sender.(ofKeys).GetPrivateKeySeed(ctx, key)), seed), fmt.Sprint(row))
			}
		}
	}
	client, _ := s.postQuantumOf(t)
	seed := make([]byte, 48)
	for at := range seed {
		seed[at] = byte(at)
	}
	one := must(client.CreateKeyPairOf(ctx, 64, kmipkit.WithSeed(seed)))
	other := must(client.CreateKeyPairOf(ctx, 64, kmipkit.WithSeed(seed)))
	expect(t, bytes.Equal(keyIn(ctx, client, one.PublicKeyUniqueIdentifier), keyIn(ctx, client, other.PublicKeyUniqueIdentifier)), "SLH-DSA")
	expect(t, must(client.GetPrivateKeySeed(ctx, one.PrivateKeyUniqueIdentifier)) == nil, "SLH-DSA has a seed")
}

// isRefusedWithoutSeed is that nothing was sent, and that what is said has no seed.
func isRefusedWithoutSeed(t *testing.T, err error, words string) {
	t.Helper()
	isSaid(t, err, kmipkit.StatusInvalidRequest, words)
	said := fmt.Sprintf("%v %+v", err, err)
	expect(t, !strings.Contains(said, "abab") && !strings.Contains(said, "171 171"), said)
}

func TestCommonPostQuantumSeedRefused(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	client, _, _ := s.shortcutsOf(t, "3.0", "")
	before, _, _ := s.shortcutsOf(t, "plain", "")
	for _, row := range commonRows(t, "post_quantum_seed_refused") {
		algorithm, usage := algorithmOf(row[1]), kmipkit.CryptographicUsageMask(number(row[3]))
		seed := bytes.Repeat([]byte{171}, number(row[2]))
		if row[0] != "key" {
			_, err := client.CreateKeyPairOf(ctx, algorithm, kmipkit.WithSeed(seed))
			isRefusedWithoutSeed(t, err, row[4])
		}
		if row[0] != "pair" {
			_, err := client.RegisterPrivateKeySeed(ctx, algorithm, seed, usage)
			isRefusedWithoutSeed(t, err, row[4])
			_, err = client.ImportPrivateKeySeed(ctx, kmipkit.TextID("a"), algorithm, seed, usage)
			isRefusedWithoutSeed(t, err, row[4])
		}
	}
	_, err := before.CreateKeyPairOf(ctx, 61, kmipkit.WithSeed(bytes.Repeat([]byte{171}, 32)))
	isRefusedWithoutSeed(t, err, "KMIP 2.1")
	right, sign := bytes.Repeat([]byte{171}, 32), kmipkit.CryptographicUsageMaskSign
	_, err = before.RegisterPrivateKeySeed(ctx, 61, right, sign)
	isRefusedWithoutSeed(t, err, "KMIP 2.1")
	_, err = before.ImportPrivateKeySeed(ctx, kmipkit.TextID("a"), 61, right, sign)
	isRefusedWithoutSeed(t, err, "KMIP 2.1")
	_, err = before.GetPrivateKeySeed(ctx, kmipkit.TextID("a"))
	isRefusedWithoutSeed(t, err, "KMIP 2.1")
	short, _, _ := s.shortcutsOf(t, "3.0,short-seed", "")
	key := must(short.RegisterPrivateKeySeed(ctx, 61, right, sign)).UniqueIdentifier
	_, err = short.GetPrivateKeySeed(ctx, key)
	isSaid(t, err, kmipkit.StatusInvalidResponse, "has 32 bytes")
}

func TestCommonPostQuantumKeyInAFile(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "post_quantum_key_in_a_file") {
		client, _ := s.postQuantumOf(t)
		pair := must(client.CreateKeyPairOf(ctx, algorithmOf(row[0])))
		x509 := kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeX509)
		whole := keyIn(ctx, client, pair.PublicKeyUniqueIdentifier, x509)
		raw := must(client.Get(ctx, kmipkit.NewGetRequest(pair.PublicKeyUniqueIdentifier, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw))))
		file := must(kmipkit.ObjectPEM(raw.Object))
		expect(t, bytes.HasPrefix(file, []byte("-----BEGIN PUBLIC KEY-----\n")), string(file))
		secret := keyIn(ctx, client, pair.PrivateKeyUniqueIdentifier, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypePKCS8))
		key := must(client.RegisterPublicKey(ctx, file, kmipkit.CryptographicUsageMask(number(row[1])))).UniqueIdentifier
		other := must(client.RegisterPrivateKey(ctx, secret, kmipkit.CryptographicUsageMask(number(row[2])), "")).UniqueIdentifier
		for _, each := range []kmipkit.ID{key, other} {
			says := must(client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(each, kmipkit.WithAttributeReference(kmipkit.TagCryptographicAlgorithm))))
			own, _ := says.Attributes.Get(kmipkit.TagCryptographicAlgorithm).AsEnumeration()
			expect(t, kmipkit.CryptographicAlgorithm(own) == algorithmOf(row[0]), fmt.Sprint(row, own))
		}
		expect(t, bytes.Equal(keyIn(ctx, client, key, x509), whole), fmt.Sprint(row))
	}
}

func TestCommonProtectedForYears(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	client, senders, _ := s.shortcutsOf(t, "plain", "")
	drops, _, _ := s.shortcutsOf(t, "drops-protection", "")
	refuses, _, _ := s.shortcutsOf(t, "refuses-protection", "")
	made := func(where *kmipkit.Client, years int, level kmipkit.ProtectionLevel) (kmipkit.ID, error) {
		key, err := where.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithActive(), kmipkit.WithProtection(years, level))
		if err != nil {
			return kmipkit.ID{}, err
		}
		return key.UniqueIdentifier, nil
	}
	for _, row := range commonRows(t, "protected_for_years") {
		if row[0] == "not" {
			_, err := made(client, number(row[1]), kmipkit.ProtectionLevelHigh)
			isSaid(t, err, kmipkit.StatusInvalidRequest, "1 to 136 years, and not for "+row[1])
			continue
		}
		level := kmipkit.ProtectionLevel(number(row[2]))
		key := must(made(client, number(row[1]), level))
		for _, sender := range senders {
			kept := must(sender.(ofKeys).GetProtection(ctx, key))
			expect(t, fmt.Sprint(*kept.Period) == row[3] && *kept.Level == level && *kept.QuantumSafe, fmt.Sprint(row))
		}
	}
	kept := must(drops.GetProtection(ctx, must(made(drops, 13, kmipkit.ProtectionLevelHigh))))
	expect(t, kept.Period == nil && kept.Level == nil && kept.QuantumSafe == nil && kept.Unread == nil, fmt.Sprint(kept))
	other, others, _ := s.shortcutsOf(t, "another-type", "")
	key := must(made(other, 13, kmipkit.ProtectionLevelHigh))
	for _, sender := range others {
		kept := must(sender.(ofKeys).GetProtection(ctx, key))
		expect(t, kept.Period == nil && *kept.Level == kmipkit.ProtectionLevelHigh && *kept.QuantumSafe, fmt.Sprint(kept))
		expect(t, len(kept.Unread) == 1 && kept.Unread[0] == kmipkit.TagProtectionPeriod, fmt.Sprint(kept.Unread))
	}
	_, err := made(refuses, 13, kmipkit.ProtectionLevelHigh)
	isSaid(t, err, kmipkit.StatusServer, "not so safe")
	_, err = client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithAttribute(kmipkit.Integer(kmipkit.TagNISTSecurityCategory, 5)))
	isSaid(t, err, kmipkit.StatusInvalidRequest, "KMIP 2.1")
}
