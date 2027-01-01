//go:build !kmipkit_no_async

package kmipkit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of the calls that programs use most: those
// of the cases shortcut_...

// daily is what has them: a client, a pool and an asynchronous pool.
type daily interface {
	EncryptAESGCM(ctx context.Context, key kmipkit.ID, data []byte, options ...kmipkit.EncryptOption) (*kmipkit.EncryptedData, error)
	DecryptAESGCM(ctx context.Context, encrypted *kmipkit.EncryptedData, options ...kmipkit.DecryptOption) (kmipkit.Secret, error)
	EncryptChaCha20Poly1305(ctx context.Context, key kmipkit.ID, data []byte, options ...kmipkit.EncryptOption) (*kmipkit.EncryptedData, error)
	DecryptChaCha20Poly1305(ctx context.Context, encrypted *kmipkit.EncryptedData, options ...kmipkit.DecryptOption) (kmipkit.Secret, error)
	FindByName(ctx context.Context, name string) (*kmipkit.Found, error)
	GetWrappedKey(ctx context.Context, key, wrappingKey kmipkit.ID, how kmipkit.WrapMode) ([]byte, error)
}

// shortcutsOf are a client and the pools of a new server, which does what words say.
func (s *testServer) shortcutsOf(t *testing.T, words, groups string) (*kmipkit.Client, []daily, *kmipkit.AsyncPool) {
	t.Helper()
	port := strings.TrimPrefix(s.ask(t, "shortcuts "+words), "shortcuts ")
	options := s.options()
	options.Port = uint16(must(strconv.ParseUint(port, 10, 16)))
	options.Version = kmipkit.Version21
	if words == "post-quantum" || strings.Contains(words, "3.0") {
		options.Version = kmipkit.Version30
	}
	options.Groups = groups
	client := s.connect(t, options)
	pool := must(kmipkit.NewPool(options, 1))
	t.Cleanup(func() { _ = pool.Close() })
	async := must(kmipkit.NewAsyncPool(options, 1))
	t.Cleanup(func() { _ = async.Close() })
	return client, []daily{client, pool, async}, async
}

// isSaid is that err is of kind and has the words of a line.
func isSaid(t *testing.T, err error, kind kmipkit.Status, words string) {
	t.Helper()
	var of *kmipkit.Error
	if !errors.As(err, &of) || of.Kind != kind || !strings.Contains(err.Error(), strings.ReplaceAll(words, "_", " ")) {
		t.Fatalf("%v is not of %v or does not say %q", err, kind, words)
	}
}

func bytesOf(text string) []byte { return must(hex.DecodeString(strings.TrimPrefix(text, "-"))) }

func number(text string) int { return must(strconv.Atoi(text)) }

func aeadOf(name string) kmipkit.CryptographicAlgorithm {
	if name == "AES" {
		return kmipkit.CryptographicAlgorithmAES
	}
	return kmipkit.CryptographicAlgorithmChaCha20Poly1305
}

// notHere is whether FIPS is in use, which has no ChaCha20-Poly1305.
func notHere(name string) bool { return name != "AES" && kmipkit.FIPSState().InUse }

const (
	encrypts = kmipkit.CryptographicUsageMaskEncrypt
	decrypts = kmipkit.CryptographicUsageMaskDecrypt
)

func TestCommonShortcutDataInOneCall(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_data_in_one_call") {
		if notHere(row[0]) {
			continue
		}
		client, senders, _ := s.shortcutsOf(t, "plain", "")
		make := func() kmipkit.ID {
			return must(client.CreateSymmetricKey(ctx, aeadOf(row[0]), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithUsage(encrypts|decrypts), kmipkit.WithActive())).UniqueIdentifier
		}
		key, other := make(), make()
		encrypt := func(of daily, data []byte) *kmipkit.EncryptedData {
			call := of.EncryptAESGCM
			if row[0] != "AES" {
				call = of.EncryptChaCha20Poly1305
			}
			return must(call(ctx, key, data, kmipkit.WithAdditionalData([]byte("for 42"))))
		}
		decrypt := func(of daily, made *kmipkit.EncryptedData, more []byte) (kmipkit.Secret, error) {
			call := of.DecryptAESGCM
			if row[0] != "AES" {
				call = of.DecryptChaCha20Poly1305
			}
			if more == nil {
				return call(ctx, made)
			}
			return call(ctx, made, kmipkit.WithAdditionalData(more))
		}
		for _, text := range []string{"a text", ""} {
			for _, sender := range senders {
				made := encrypt(sender, []byte(text))
				expect(t, made.Key == key && len(made.IV) == 12 && len(made.Tag) == 16 && len(made.Data) == len(text), fmt.Sprint(made))
				kept := &kmipkit.EncryptedData{Key: made.Key, IV: made.IV, Data: made.Data, Tag: made.Tag}
				expect(t, string(must(decrypt(sender, kept, []byte("for 42")))) == text, text)
			}
		}
		made := encrypt(client, []byte("a text"))
		changed := func(part func(*kmipkit.EncryptedData) *[]byte) *kmipkit.EncryptedData {
			each := *made
			bytes := append([]byte{}, *part(&each)...)
			bytes[0] ^= 1
			*part(&each) = bytes
			return &each
		}
		ofOther := *made
		ofOther.Key = other
		for _, wrong := range []struct {
			made *kmipkit.EncryptedData
			more string
		}{
			{made, ""},
			{made, "for 43"},
			{changed(func(e *kmipkit.EncryptedData) *[]byte { return &e.Data }), "for 42"},
			{changed(func(e *kmipkit.EncryptedData) *[]byte { return &e.IV }), "for 42"},
			{changed(func(e *kmipkit.EncryptedData) *[]byte { return &e.Tag }), "for 42"},
			{&ofOther, "for 42"},
		} {
			var more []byte
			if wrong.more != "" {
				more = []byte(wrong.more)
			}
			_, err := decrypt(client, wrong.made, more)
			var refused *kmipkit.Error
			if !errors.As(err, &refused) || refused.ResultReason != kmipkit.ResultReasonCryptographicFailure {
				t.Fatal(err)
			}
			expect(t, strings.Contains(refused.Hint, "have to be the same"), refused.Hint)
		}
	}
}

func TestCommonShortcutDataOfAVector(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_data_of_a_vector") {
		if notHere(row[0]) {
			continue
		}
		client, _, _ := s.shortcutsOf(t, "plain", "")
		key := must(client.RegisterSymmetricKey(ctx, aeadOf(row[0]), bytesOf(row[1]), decrypts, kmipkit.WithActive())).UniqueIdentifier
		given := &kmipkit.EncryptedData{Key: key, IV: bytesOf(row[2]), Data: bytesOf(row[4]), Tag: bytesOf(row[5])}
		call := client.DecryptAESGCM
		if row[0] != "AES" {
			call = client.DecryptChaCha20Poly1305
		}
		text := must(call(ctx, given, kmipkit.WithAdditionalData(bytesOf(row[3]))))
		expect(t, bytes.Equal(text, bytesOf(row[6])), row[0])
	}
}

func TestCommonShortcutDataThatIsNotWhole(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_data_that_is_not_whole") {
		if row[0] == "before" {
			client, _, _ := s.shortcutsOf(t, "plain", "")
			given := &kmipkit.EncryptedData{Key: kmipkit.TextID("a-key"), IV: make([]byte, number(row[1])), Data: []byte("abc"), Tag: make([]byte, number(row[2]))}
			_, err := client.DecryptAESGCM(ctx, given)
			isSaid(t, err, kmipkit.StatusInvalidRequest, row[3])
			continue
		}
		client, _, _ := s.shortcutsOf(t, row[1], "")
		key := must(client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithUsage(encrypts|decrypts), kmipkit.WithActive())).UniqueIdentifier
		made, err := client.EncryptAESGCM(ctx, key, []byte("a text"))
		if row[0] == "decrypt" {
			_, err = client.DecryptAESGCM(ctx, made)
		}
		isSaid(t, err, kmipkit.StatusInvalidResponse, row[2])
	}
}

func TestCommonShortcutDataWithSomethingElseSaid(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	_, senders, _ := s.shortcutsOf(t, "plain", "")
	cbc := must(kmipkit.AESCBCPKCS5Parameters(false).ToItem())
	for _, row := range commonRows(t, "shortcut_data_with_something_else_said") {
		for _, sender := range senders {
			var err error
			if row[0] == "decrypt" {
				given := &kmipkit.EncryptedData{Key: kmipkit.TextID("a-key"), IV: make([]byte, 12), Data: []byte("abc"), Tag: make([]byte, 16)}
				_, err = sender.DecryptAESGCM(ctx, given, map[string]kmipkit.DecryptOption{"tag": kmipkit.WithTag([]byte{1}),
					"nonce": kmipkit.WithIV(make([]byte, 11)), "parameters": kmipkit.WithParameters(cbc), "parts": kmipkit.WithFirstPart()}[row[1]])
			} else {
				_, err = sender.EncryptAESGCM(ctx, kmipkit.TextID("a-key"), []byte("a text"), map[string]kmipkit.EncryptOption{
					"nonce": kmipkit.WithIV(make([]byte, 12)), "parameters": kmipkit.WithParameters(cbc), "parts": kmipkit.WithFirstPart()}[row[1]])
			}
			isSaid(t, err, kmipkit.StatusInvalidRequest, row[2])
		}
	}
}

func TestCommonShortcutObjectByItsName(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_object_by_its_name") {
		client, senders, _ := s.shortcutsOf(t, row[0], "")
		var made []kmipkit.ID
		for range number(row[1]) {
			made = append(made, must(client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("the name"))).UniqueIdentifier)
		}
		for _, sender := range senders {
			found, err := sender.FindByName(ctx, "the name")
			if row[2] == "refused" {
				isSaid(t, err, kmipkit.StatusInvalidResponse, "")
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			one := kmipkit.ID{}
			if row[2] == "yes" {
				one = made[0]
			}
			expect(t, found.One == one && len(found.All) == number(row[3]), fmt.Sprint(row, found))
		}
	}
}

func hashOf(t *testing.T, name string) kmipkit.HashingAlgorithm {
	t.Helper()
	switch name {
	case "-":
		return 0
	case "SHA_1":
		return kmipkit.HashingAlgorithmSHA1
	case "SHA_512":
		return kmipkit.HashingAlgorithmSHA512
	}
	t.Fatal(name)
	return 0
}

// toDeriveFrom puts data in the server, to derive from.
func toDeriveFrom(t *testing.T, client *kmipkit.Client, kind kmipkit.SecretDataType, data []byte) kmipkit.ID {
	t.Helper()
	stored := kmipkit.SecretData{SecretDataType: kind, KeyBlock: kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: data}}
	request := kmipkit.NewRegisterRequest(stored, kmipkit.WithUsage(kmipkit.CryptographicUsageMaskDeriveKey), kmipkit.WithActive())
	return must(client.Register(t.Context(), request)).UniqueIdentifier
}

func TestCommonShortcutKeyDerived(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_key_derived") {
		client, _, _ := s.shortcutsOf(t, "plain", "")
		data, salt, length := bytesOf(row[1]), bytesOf(row[2]), int32(number(row[4]))
		hash, active := hashOf(t, row[5]), kmipkit.WithActive()
		var made *kmipkit.DeriveKeyResponse
		if row[0] == "hkdf" {
			key := toDeriveFrom(t, client, kmipkit.SecretDataTypeSeed, data)
			made = must(client.DeriveAESKeyHKDF(ctx, key, length, kmipkit.KeyPurposeEncrypt, salt, bytesOf(row[3]), hash, active))
		} else {
			key := toDeriveFrom(t, client, kmipkit.SecretDataTypePassword, data)
			rounds := int32(0)
			if row[3] != "-" {
				rounds = int32(number(row[3]))
			}
			made = must(client.DeriveAESKeyPBKDF2(ctx, key, length, kmipkit.KeyPurposeEncrypt, salt, rounds, hash, active))
		}
		got := must(client.Get(ctx, kmipkit.NewGetRequest(made.UniqueIdentifier)))
		expect(t, bytes.Equal(must(kmipkit.ObjectKeyBytes(got.Object, kmipkit.Version21)), bytesOf(row[6])), row[0])
		encrypted := must(client.EncryptAESGCM(ctx, made.UniqueIdentifier, []byte("a text")))
		expect(t, string(must(client.DecryptAESGCM(ctx, encrypted))) == "a text", row[0])
	}
}

func TestCommonShortcutAttributesSaidTwice(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	client, _, _ := s.shortcutsOf(t, "plain", "")
	wrapping, key := twoKeys(t, client, kmipkit.WrapModePadded)
	wrapped := must(client.GetWrappedKey(ctx, key, wrapping, kmipkit.WrapModePadded))
	from := must(client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithUsage(kmipkit.CryptographicUsageMaskDeriveKey), kmipkit.WithActive())).UniqueIdentifier
	mask := kmipkit.WithAttribute(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, decrypts))
	derived := must(client.DeriveAESKeyHKDF(ctx, from, 256, kmipkit.KeyPurposeEncrypt, nil, []byte("a"), 0, mask, kmipkit.WithActive()))
	imported := must(client.ImportWrappedKey(ctx, kmipkit.TextID("an"), kmipkit.CryptographicAlgorithmAES, 128, wrapped, wrapping,
		encrypts|decrypts, kmipkit.WrapModePadded, mask, kmipkit.WithActive()))
	date := kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(1, 0)))
	pair := must(client.CreateECKeyPair(ctx, kmipkit.RecommendedCurveP256, kmipkit.KeyPurposeSign, date, kmipkit.WithActive()))
	for n, id := range []kmipkit.ID{derived.UniqueIdentifier, imported.UniqueIdentifier, pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier} {
		says := must(client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
			kmipkit.WithAttributeReference(kmipkit.TagCryptographicUsageMask), kmipkit.WithAttributeReference(kmipkit.TagActivationDate))))
		said, _ := says.Attributes.Get(kmipkit.TagCryptographicUsageMask).AsInteger()
		expect(t, len(says.Attributes.All(kmipkit.TagCryptographicUsageMask)) == 1 && len(says.Attributes.All(kmipkit.TagActivationDate)) == 1, fmt.Sprint(n, says.Attributes))
		expect(t, n > 1 || said == int32(decrypts), fmt.Sprint(n, said))
	}
	// What renews an object too.
	expect(t, kmipkit.NewReKeyRequest(from, date, date).Attributes.Len() == 1, "Re-key")
	expect(t, kmipkit.NewCertifyRequest(from, date, date).Attributes.Len() == 1, "Certify")
}

func TestCommonShortcutKeyDerivedRefused(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	client, _, _ := s.shortcutsOf(t, "plain", "")
	purposes := map[string]kmipkit.KeyPurpose{"encrypt": kmipkit.KeyPurposeEncrypt, "wrap": kmipkit.KeyPurposeWrap, "sign": kmipkit.KeyPurposeSign}
	for _, row := range commonRows(t, "shortcut_key_derived_refused") {
		key, salt, length, purpose := kmipkit.TextID("a"), make([]byte, number(row[1])), int32(number(row[3])), purposes[row[4]]
		var err error
		if row[0] == "hkdf" {
			_, err = client.DeriveAESKeyHKDF(ctx, key, length, purpose, salt, nil, hashOf(t, row[5]))
		} else {
			rounds := int32(0)
			if row[2] != "-" {
				rounds = int32(number(row[2]))
			}
			_, err = client.DeriveAESKeyPBKDF2(ctx, key, length, purpose, salt, rounds, hashOf(t, row[5]))
		}
		isSaid(t, err, kmipkit.StatusInvalidRequest, row[6])
	}
}

var sixteen = []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

// twoKeys are one to wrap, without padding too if how says it, and one of the bytes 0 to 15
// to encrypt and decrypt.
func twoKeys(t *testing.T, client *kmipkit.Client, how kmipkit.WrapMode) (wrapping, key kmipkit.ID) {
	t.Helper()
	options := []kmipkit.CreateOption{kmipkit.WithActive()}
	if how == kmipkit.WrapModeUnpadded {
		options = append(options, kmipkit.WithAttribute(kmipkit.AESKeyWrapParameters(false)))
	}
	wrapping = must(client.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeWrap, options...)).UniqueIdentifier
	key = must(client.RegisterSymmetricKey(t.Context(), kmipkit.CryptographicAlgorithmAES, sixteen, encrypts|decrypts, kmipkit.WithActive())).UniqueIdentifier
	return wrapping, key
}

func TestCommonShortcutKeyWrappedWithAnother(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for _, row := range commonRows(t, "shortcut_key_wrapped_with_another") {
		how := kmipkit.WrapMode(number(row[0]))
		client, senders, _ := s.shortcutsOf(t, "plain", "")
		wrapping, key := twoKeys(t, client, how)
		wrapped := must(client.GetWrappedKey(ctx, key, wrapping, how))
		expect(t, len(wrapped) == 24 && !bytes.Contains(wrapped, sixteen), fmt.Sprint(len(wrapped)))
		for _, sender := range senders {
			expect(t, bytes.Equal(wrapped, must(sender.GetWrappedKey(ctx, key, wrapping, how))), "another")
		}
		aes, usage := kmipkit.CryptographicAlgorithmAES, encrypts|decrypts
		registered := must(client.RegisterWrappedKey(ctx, aes, 128, wrapped, wrapping, usage, how, kmipkit.WithActive()))
		imported := must(client.ImportWrappedKey(ctx, kmipkit.TextID("imported"), aes, 128, wrapped, wrapping, usage, how, kmipkit.WithActive()))
		expect(t, imported.UniqueIdentifier.Text == "imported", imported.UniqueIdentifier.Text)
		for _, id := range []kmipkit.ID{registered.UniqueIdentifier, imported.UniqueIdentifier} {
			object := must(client.Get(ctx, kmipkit.NewGetRequest(id))).Object
			expect(t, bytes.Equal(must(kmipkit.ObjectKeyBytes(object, kmipkit.Version21)), sixteen), id.Text)
			block := object.Child(kmipkit.TagKeyBlock)
			said := fmt.Sprint(block.Child(kmipkit.TagCryptographicAlgorithm).Number, block.Child(kmipkit.TagCryptographicLength).Number)
			expect(t, said == fmt.Sprint(uint32(aes), 128), said)
		}
		encrypted := must(client.EncryptAESGCM(ctx, registered.UniqueIdentifier, []byte("a text")))
		encrypted.Key = key
		expect(t, string(must(client.DecryptAESGCM(ctx, encrypted))) == "a text", row[0])
	}
}

func TestCommonShortcutKeyThatIsNotWrapped(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	for words, why := range map[string]string{"in-clear": "without wrapping it", "another-key": "and not with", "another-way": "and not with AESKeyWrapPadding", "another-algorithm": "and not with AES"} {
		client, senders, _ := s.shortcutsOf(t, words, "")
		wrapping, key := twoKeys(t, client, kmipkit.WrapModePadded)
		for _, sender := range senders {
			_, err := sender.GetWrappedKey(ctx, key, wrapping, kmipkit.WrapModePadded)
			isSaid(t, err, kmipkit.StatusInvalidResponse, why)
		}
	}
	client, _, _ := s.shortcutsOf(t, "plain", "")
	for _, row := range commonRows(t, "shortcut_key_that_is_not_wrapped") {
		kind := kmipkit.StatusInvalidRequest
		if row[4] == "Configuration" {
			kind = kmipkit.StatusConfiguration
		}
		aes, length, wrapped := kmipkit.CryptographicAlgorithmAES, int32(number(row[3])), make([]byte, number(row[1]))
		with, usage := kmipkit.TextID("a"), kmipkit.CryptographicUsageMask(number(row[2]))
		_, err := client.RegisterWrappedKey(ctx, aes, length, wrapped, with, usage, kmipkit.WrapModePadded)
		isSaid(t, err, kind, row[5])
		_, err = client.ImportWrappedKey(ctx, kmipkit.TextID("an"), aes, length, wrapped, with, usage, kmipkit.WrapModePadded)
		isSaid(t, err, kind, row[5])
	}
}

func TestCommonShortcutCertificateOfARequest(t *testing.T) {
	s, ctx := needServer(t), t.Context()
	var text string
	var good, bad [][]byte
	for _, row := range commonRows(t, "shortcut_certificate_of_a_request") {
		switch row[0] {
		case "csr":
			text = row[1]
		case "label":
			label, body := strings.ReplaceAll(row[1], "_", " "), ""
			for at := 0; at < len(text); at += 64 {
				body += text[at:min(at+64, len(text))] + "\n"
			}
			good = append(good, []byte("-----BEGIN "+label+"-----\n"+body+"-----END "+label+"-----\n"))
		case "not":
			bad = append(bad, bytesOf(row[1]))
		}
	}
	der := must(base64.StdEncoding.DecodeString(text))
	bad = append(bad, bytes.Repeat(good[0], 2), append(bytes.Clone(der), 0))
	client, _, _ := s.shortcutsOf(t, "plain", "")
	for _, csr := range append(good, der) {
		made := must(client.CertifyCSR(ctx, csr))
		got := must(client.Get(ctx, kmipkit.NewGetRequest(made.UniqueIdentifier)))
		expect(t, got.ObjectType == kmipkit.ObjectTypeCertificate, got.ObjectType.String())
		expect(t, must(kmipkit.ObjectDER(got.Object))[0] == 0x30, "not a DER")
	}
	for _, csr := range bad {
		_, err := client.CertifyCSR(ctx, csr)
		isSaid(t, err, kmipkit.StatusConfiguration, "")
	}
}

func TestCommonShortcutReadyForPostQuantum(t *testing.T) {
	s := needServer(t)
	known := func(said *bool) string {
		if said == nil {
			return "-"
		}
		return map[bool]string{true: "yes", false: "no"}[*said]
	}
	for _, row := range commonRows(t, "shortcut_ready_for_post_quantum") {
		client, _, pool := s.shortcutsOf(t, row[0], "secp256r1")
		for _, ready := range []kmipkit.PostQuantumReadiness{must(client.PostQuantumReadiness()), must(pool.PostQuantumReadiness(t.Context()))} {
			said := known(ready.Ready) + known(ready.Connection) + known(ready.Server) + known(ready.Encapsulation)
			expect(t, said == "nono"+row[1]+row[2], said)
			why := strings.ReplaceAll(row[3], "_", " ")
			expect(t, strings.HasPrefix(ready.String(), "Not ready for post-quantum") && strings.Contains(ready.String(), why), ready.String())
		}
	}
}
