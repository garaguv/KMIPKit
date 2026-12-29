package kmipkit_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Signing tokens (docs/jwt.md), against the server of the tests whose
// signatures are real, which verifies each token with josekit from the JWK Set
// alone. The example verifies with go-jose.

func signingServer(t *testing.T) (*testServer, string) {
	s := needServer(t)
	return s, strings.Fields(s.ask(t, "signing"))[1]
}

func signingClient(t *testing.T) (*testServer, *kmipkit.Client) {
	s, port := signingServer(t)
	options := s.options()
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options.Port = uint16(number)
	return s, s.connect(t, options)
}

// signingPair is an Active pair: its private and its public key.
func signingPair(t *testing.T, client *kmipkit.Client, algorithm kmipkit.CryptographicAlgorithm, length int32) (string, string) {
	t.Helper()
	common := kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm))
	if length > 0 {
		common.AddInteger(kmipkit.TagCryptographicLength, length)
	}
	pair, err := client.CreateKeyPair(context.Background(), &kmipkit.CreateKeyPairRequest{
		CommonAttributes:     common,
		PrivateKeyAttributes: kmipkit.NewAttributes().AddMask(kmipkit.TagCryptographicUsageMask, uint32(kmipkit.CryptographicUsageMaskSign)),
		PublicKeyAttributes:  kmipkit.NewAttributes().AddMask(kmipkit.TagCryptographicUsageMask, uint32(kmipkit.CryptographicUsageMaskVerify)),
	})
	if err != nil {
		t.Fatal(err)
	}
	private := pair.PrivateKeyUniqueIdentifier
	if _, err := client.Activate(context.Background(), &kmipkit.ActivateRequest{UniqueIdentifier: private}); err != nil {
		t.Fatal(err)
	}
	return private.Text, pair.PublicKeyUniqueIdentifier.Text
}

func readJWSKey(t *testing.T, client *kmipkit.Client, public, algorithm string) *kmipkit.JWSKey {
	t.Helper()
	key, err := kmipkit.ReadJWSKey(client, kmipkit.TextID(public), algorithm)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestJWSAnotherLibraryVerifiesEveryAlgorithm(t *testing.T) {
	s, client := signingClient(t)
	encode := base64.RawURLEncoding.EncodeToString
	for _, c := range []struct {
		algorithm kmipkit.CryptographicAlgorithm
		length    int32
		names     string
	}{
		{kmipkit.CryptographicAlgorithmEC, 256, "ES256"},
		{kmipkit.CryptographicAlgorithmEC, 384, "ES384"},
		{kmipkit.CryptographicAlgorithmEC, 521, "ES512"},
		{kmipkit.CryptographicAlgorithmEd25519, 0, "EdDSA"},
		{kmipkit.CryptographicAlgorithmEd448, 0, "EdDSA"},
		{kmipkit.CryptographicAlgorithmRSA, 2048, "RS256 RS384 RS512 PS256 PS384 PS512"},
	} {
		private, public := signingPair(t, client, c.algorithm, c.length)
		names := strings.Fields(c.names)
		if key := readJWSKey(t, client, public, ""); key.Algorithm() != names[0] {
			t.Errorf("%s, not %s", key.Algorithm(), names[0])
		}
		for _, name := range names {
			key := readJWSKey(t, client, public, name)
			jwks, err := kmipkit.JWKSet(key, key)
			if err != nil || jwks != `{"keys":[`+key.JWK()+`]}` || key.Algorithm() != name {
				t.Fatalf("%s: %s %v", name, jwks, err)
			}
			header := encode([]byte(`{"alg":"` + name + `","kid":"` + key.KID() + `"}`))
			input := header + "." + encode([]byte(`{"sub":"ana"}`))
			signature, err := key.Sign(client, kmipkit.TextID(private), []byte(input))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if said := s.ask(t, "receive "+jwks+" "+input+"."+encode(signature)); said != "receive ana" {
				t.Errorf("%s: %s", name, said)
			}
			forged := header + "." + encode([]byte(`{"sub":"eva"}`)) + "." + encode(signature)
			if said := s.ask(t, "receive "+jwks+" "+forged); said != "receive refused" {
				t.Errorf("%s, altered: %s", name, said)
			}
		}
	}
}

func TestJWSWhatWouldNotVerifyIsRefused(t *testing.T) {
	_, client := signingClient(t)
	private, public := signingPair(t, client, kmipkit.CryptographicAlgorithmEC, 256)
	other, _ := signingPair(t, client, kmipkit.CryptographicAlgorithmEC, 256)
	_, weak := signingPair(t, client, kmipkit.CryptographicAlgorithmRSA, 1024)
	for _, c := range []struct{ id, algorithm, why string }{
		{private, "", "is a Private Key"},
		{weak, "", "1024 bits"},
		{public, "HS256", "not with `HS256`"},
	} {
		_, err := kmipkit.ReadJWSKey(client, kmipkit.TextID(c.id), c.algorithm)
		if kindOf(err) != kmipkit.StatusConfiguration || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", c.why, err)
		}
	}
	key := readJWSKey(t, client, public, "")
	if _, err := key.Sign(client, kmipkit.TextID(other), []byte("a.b")); kindOf(err) != kmipkit.StatusInvalidResponse {
		t.Errorf("the key of another pair: %v", err)
	}
	for _, none := range []*kmipkit.JWSKey{nil, {}} {
		if _, err := none.Sign(client, kmipkit.TextID(private), []byte("a.b")); kindOf(err) != kmipkit.StatusInvalidArgument {
			t.Errorf("a key that was not read: %v", err)
		}
	}
	if jwks, err := kmipkit.JWKSet(); jwks != `{"keys":[]}` || err != nil {
		t.Errorf("%s %v", jwks, err)
	}
	if _, err := kmipkit.JWKSet(key, nil); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Errorf("a nil key: %v", err)
	}
}

// TestJWSTheExample runs the example, a module of its own that has go-jose,
// and compares what it prints with what docs/jwt.md shows.
func TestJWSTheExample(t *testing.T) {
	s, port := signingServer(t)
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "jwt.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, shown, found := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"), "<!-- output: jwt -->\n```text\n")
	shown, _, _ = strings.Cut(shown, "```")
	if !found {
		t.Fatal("the page does not show what the example prints")
	}
	before := s.ask(t, "signing")
	dir := t.TempDir()
	if out, err := goCommand(t, filepath.Join("examples", "jwt"), "", "build", "-o", dir+string(filepath.Separator),
		".").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "jwt", "KMIP_HOST=localhost", "KMIP_PORT="+port, "KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"), "KMIP_KEY="+s.file("client.key")).Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != shown {
		t.Fatalf("%v\n%s", err, out)
	}
	if left := s.ask(t, "signing"); left != before {
		t.Errorf("it left objects behind: %s, not %s", left, before)
	}
}

// A server of KMIP 3.0 that names its objects by references, and takes nothing
// else back.
func TestAReferenceTheServerGaveIsTakenBack(t *testing.T) {
	s := needServer(t)
	options, ctx := s.options(), context.Background()
	port, err := strconv.ParseUint(strings.Fields(s.ask(t, "references"))[1], 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options.Port, options.Versions = uint16(port), []kmipkit.Version{kmipkit.Version30}
	client := s.connect(t, options)
	pair, err := client.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmEC)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
		PrivateKeyAttributes: kmipkit.NewAttributes().AddMask(kmipkit.TagCryptographicUsageMask, uint32(kmipkit.CryptographicUsageMaskSign)),
		PublicKeyAttributes:  kmipkit.NewAttributes().AddMask(kmipkit.TagCryptographicUsageMask, uint32(kmipkit.CryptographicUsageMaskVerify)),
	})
	if err != nil {
		t.Fatal(err)
	}
	private, public := pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier
	expect(t, private.Kind == kmipkit.IDReference, "it is a reference")
	made, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		t.Fatal(err)
	}
	key := made.UniqueIdentifier
	for _, id := range []kmipkit.ID{private, key} {
		if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: id}); err != nil {
			t.Fatal(err)
		}
	}

	jws, err := kmipkit.ReadJWSKey(client, public, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = jws.Sign(client, private, []byte("a.b"))
	expect(t, err == nil, fmt.Sprint("sign: ", err))
	envelope, err := kmipkit.NewEnvelope(key)
	if err != nil {
		t.Fatal(err)
	}
	defer envelope.Close()
	expect(t, envelope.Key() == key && envelope.Accept(key) == nil, "the key of the envelope")
	sealed, err := envelope.Seal(client, []byte("a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := envelope.Open(client, sealed, nil)
	expect(t, err == nil && string(opened) == "a", fmt.Sprint("open: ", err))

	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()
	retired, err := client.Retire(ctx, key, reason)
	expect(t, err == nil && retired.UniqueIdentifier == key, fmt.Sprint("retire: ", err))
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	signing, err := kmipkit.ReadSigningKey(pool, private, public)
	expect(t, err == nil && signing.PrivateKeyID() == private, fmt.Sprint("the signing key: ", err))
}

func TestCommonKeyErrorAfterTheServerWasAsked(t *testing.T) {
	_, client := signingClient(t)
	key := kmipkit.TextID(kmsKey(t, client))
	tooLong := strings.Repeat("a", 1025)
	envelope := newEnvelope(t, key.Text)
	sealed := must(envelope.Seal(client, []byte("data"), nil))
	_, read := kmipkit.ReadJWSKey(client, key, "")
	_, rewrapped := envelope.Rewrap(client, sealed, kmipkit.TextID(tooLong))
	_, unsealed := newEnvelope(t, tooLong).Seal(client, []byte("data"), nil)
	_, wrapped := kmipkit.BYOKWrap(client, key, kmipkit.CloudAWS, []byte("none"), "")
	for _, each := range []struct {
		err            error
		nothingWasSent bool
	}{{read, false}, {rewrapped, false}, {wrapped, true}, {unsealed, true}} {
		var failed *kmipkit.Error
		expect(t, errors.As(each.err, &failed) && failed.Kind == kmipkit.StatusConfiguration &&
			failed.NothingWasSent == each.nothingWasSent, fmt.Sprint(each.err))
	}
}

func TestCommonLaterRequestRefused(t *testing.T) {
	_, client := signingClient(t)
	key := kmipkit.TextID(kmsKey(t, client))
	envelope := newEnvelope(t, key.Text)
	sealed := must(envelope.Seal(client, []byte("data"), nil))
	expect(t, client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		asked, _ := message.Find(kmipkit.TagOperation).AsEnumeration()
		if asked == uint32(kmipkit.OperationDestroy) || asked == uint32(kmipkit.OperationEncrypt) {
			return kmipkit.Refuse("not now")
		}
		return kmipkit.Send()
	}) == nil, "the hook")
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}.Item()
	_, rewrapped := envelope.Rewrap(client, sealed, key)
	_, retired := client.Retire(t.Context(), key, reason)
	_, destroyed := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(key))
	for _, each := range []struct {
		err            error
		nothingWasSent bool
	}{{rewrapped, false}, {retired, false}, {destroyed, true}} {
		var failed *kmipkit.Error
		expect(t, errors.As(each.err, &failed) && failed.Kind == kmipkit.StatusRefused &&
			strings.Contains(failed.Error(), "not now") && failed.NothingWasSent == each.nothingWasSent, fmt.Sprint(each.err))
	}
}

func TestCommonJwtVectors(t *testing.T) {
	_, client := signingClient(t)
	list := must(os.ReadFile("../../docs/jwt/vectors.txt"))
	signed := 0
	for _, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		words := strings.Fields(line)
		if words[0] == "#" || words[3] == "-" {
			continue
		}
		kind := map[string]kmipkit.CryptographicAlgorithm{"RS": kmipkit.CryptographicAlgorithmRSA,
			"ES": kmipkit.CryptographicAlgorithmECDSA, "Ed": kmipkit.CryptographicAlgorithmEd25519}[words[1][:2]]
		bits := int32(256)
		block := func(format kmipkit.KeyFormatType, key string) kmipkit.KeyBlock {
			return kmipkit.KeyBlock{KeyFormatType: format, KeyMaterial: must(hex.DecodeString(key)),
				CryptographicAlgorithm: kind, CryptographicLength: &bits}
		}
		register := func(object kmipkit.ObjectType, item *kmipkit.Item, use kmipkit.CryptographicUsageMask) string {
			made := must(client.Register(t.Context(), &kmipkit.RegisterRequest{ObjectType: object, Object: item,
				Attributes: kmipkit.NewAttributes().AddMask(kmipkit.TagCryptographicUsageMask, uint32(use))}))
			must(client.Activate(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: made.UniqueIdentifier}))
			return made.UniqueIdentifier.Text
		}
		public := register(kmipkit.ObjectTypePublicKey,
			kmipkit.PublicKey{KeyBlock: block(kmipkit.KeyFormatTypeX509, words[4])}.Item(), kmipkit.CryptographicUsageMaskVerify)
		private := register(kmipkit.ObjectTypePrivateKey,
			kmipkit.PrivateKey{KeyBlock: block(kmipkit.KeyFormatTypePKCS8, words[3])}.Item(), kmipkit.CryptographicUsageMaskSign)
		key := readJWSKey(t, client, public, "")
		if key.Algorithm() != words[1] || key.KID() != words[2] {
			t.Errorf("%s: %s %s", words[0], key.Algorithm(), key.KID())
		}
		made := base64.RawURLEncoding.EncodeToString(must(key.Sign(client, kmipkit.TextID(private), []byte(words[5]))))
		if (made == words[6]) == (words[1][:2] == "ES") {
			t.Errorf("%s: %s", words[0], made)
		}
		signed++
	}
	if signed != 4 {
		t.Fatalf("%d signed", signed)
	}
}
