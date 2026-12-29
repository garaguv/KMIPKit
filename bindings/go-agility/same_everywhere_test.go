package agility_test

// What an empty text, a closed object and a number out of the range of Go
// give: the same as in the other languages, and never something else in
// silence.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// An ID of Go cannot carry an empty text: the request went without its object,
// and the server took the one of the ID Placeholder.
func TestAnEmptyIdentifierIsNotSentAsNone(t *testing.T) {
	sent := 0
	client := authority(t, func(*kmipkit.Item) kmipkit.Verdict {
		sent++
		return kmipkit.Send()
	})
	sent = 0
	if _, err := agility.RenewCertificate(t.Context(), client, kmipkit.ID{}, nil); kindOf(err) != agility.StatusInvalidArgument || sent != 0 {
		t.Fatalf("%v, sent %d", err, sent)
	}

	on := connect(t, needServer(t).pairs)
	on.make("signing", "go-empty-id")
	signed := func(key string, signature byte) agility.KeySignature {
		return agility.KeySignature{PublicKey: key, Signature: []byte{signature}}
	}
	_, err := on.guard.VerifyDual(on.ctx, on.client, []byte("contract"), [2]agility.KeySignature{signed("", 1), signed("nobody", 2)}, nil)
	if kindOf(err) != agility.StatusNotVerified || on.times(kmipkit.OperationGetAttributes) != 1 || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("%v, sent %v", err, on.sent)
	}
}

// An empty text is a value, as in the other languages, and not one missing.
func TestAnEmptyTextIsNotAMissingOne(t *testing.T) {
	on := connect(t, needServer(t).port)
	if _, err := on.guard.KeyRequest("", "orders", kmipkit.Version21); kindOf(err) != agility.StatusRefused {
		t.Errorf("no such recipe: %v", err)
	}
	made := must(on.guard.CreateKey(on.ctx, on.client, "dek", ""))
	if key := one(t, must(on.guard.Inventory(on.ctx, on.client, nil)), made.UniqueIdentifier); len(key.Names) != 1 || key.Names[0] != "" {
		t.Errorf("its names are %q", key.Names)
	}
	if _, err := on.guard.Rotate(on.ctx, on.client, "", "orders", nil); kindOf(err) != agility.StatusRefused {
		t.Errorf("a rotation: %v", err)
	}
	if _, err := on.guard.Key(on.ctx, on.client, ""); kindOf(err) != agility.StatusNotFound {
		t.Errorf("a key: %v", err)
	}
	source, err := agility.SourceKMIP(needServer(t).connection(1), []string{""})
	if err != nil {
		t.Fatalf("a policy with an empty name: %v", err)
	}
	source.Close()
}

// Each version of the policies has one of the two recipes, and none of them says
// to sign with both: a refresh between the two keys does not mix them.
func TestCommonAgilityTwoPoliciesDoNotSignTogether(t *testing.T) {
	on := connect(t, needServer(t).pairs)
	on.now()
	on.make("signing", "go-versions-one")
	on.make("classic", "go-versions-two")
	only := func(recipe string) string {
		return "format: 1\nname: payments\nrecipes:\n  " + recipe + ":\n    object_type: Key Pair\n"
	}
	on.policy(only("signing"))
	on.sent, on.during = nil, func(kmipkit.Operation) { on.policy(only("classic")) }
	keys := [2]agility.SignWith{{Recipe: "signing", Name: "go-versions-one"}, {Recipe: "classic", Name: "go-versions-two"}}
	_, err := on.guard.SignDual(on.ctx, on.client, keys, []byte("contract"))
	if kindOf(err) != agility.StatusRefused || len(on.sent) == 0 || on.times(kmipkit.OperationSign) != 0 {
		t.Fatalf("%v, sent %v", err, on.sent)
	}
}

// A server of KMIP 3.0 that names what it finds by reference wants it back so.
func TestCommonAgilityReferenceStaysOne(t *testing.T) {
	s := needServer(t)
	options := s.options(nil)
	options.Port, options.Version = s.another(t, "references"), kmipkit.Version30
	client := must(kmipkit.Connect(options))
	defer client.Close()
	guard := must(agility.NewGuard(must(agility.PolicyFromYAML(asked+
		"  pair:\n    object_type: Key Pair\n"+
		"    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n")), agility.ModeEnforce))
	defer guard.Close()
	key := must(guard.CreateKey(t.Context(), client, "dek", "orders")).UniqueIdentifier
	if key.Kind != kmipkit.IDReference {
		t.Fatalf("%#v is no reference", key)
	}
	check(t, client.Send(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: key}, &kmipkit.ActivateResponse{}))
	if found := must(guard.Key(t.Context(), client, "orders")); found != key {
		t.Fatalf("%#v is not %#v", found, key)
	}
	var answer kmipkit.EncryptResponse
	check(t, client.Send(t.Context(), kmipkit.NewEncryptRequest(key, []byte("data"), kmipkit.WithParameters(gcm())), &answer))
	if kept := must(agility.EncryptedOf(&answer)); kept.ID() != key {
		t.Errorf("kept with %#v", kept.ID())
	}
	rotated := must(guard.Rotate(t.Context(), client, "dek", "orders", nil))
	if rotated.Replaced.UniqueIdentifier != key || rotated.Created.UniqueIdentifier != must(guard.Key(t.Context(), client, "orders")) {
		t.Errorf("rotated: %+v", rotated)
	}
	// The public key of a pair is found by a link, and named as the pair is.
	pair := must(guard.CreateKey(t.Context(), client, "pair", "contracts"))
	for _, one := range []kmipkit.ID{pair.UniqueIdentifier, pair.PublicKey} {
		check(t, client.Send(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: one}, &kmipkit.ActivateResponse{}))
	}
	rotated = must(guard.Rotate(t.Context(), client, "pair", "contracts", nil))
	if rotated.Replaced.PublicKey != pair.PublicKey || rotated.Created.PublicKey.Kind != kmipkit.IDReference || len(rotated.Problems) != 0 {
		t.Errorf("rotated the pair: %+v", rotated)
	}
	for _, one := range must(guard.Inventory(t.Context(), client, nil)).Keys {
		if one.UniqueIdentifier.Kind != kmipkit.IDReference {
			t.Errorf("in the inventory: %#v", one.UniqueIdentifier)
		}
	}
	for _, web := range must(agility.Certificates(t.Context(), client, 0, nil)).Certificates {
		if !slices.Equal(web.Names, []string{"web"}) {
			continue
		}
		renewed := must(agility.RenewCertificate(t.Context(), client, web.UniqueIdentifier, nil))
		if web.UniqueIdentifier.Kind != kmipkit.IDReference || renewed.Replaced.UniqueIdentifier != web.UniqueIdentifier ||
			renewed.Created.UniqueIdentifier.Kind != kmipkit.IDReference {
			t.Errorf("renewed: %+v", renewed)
		}
	}
	// A key the program names so arrives so: the server wants no other.
	made, other := key.Text, must(guard.CreateKey(t.Context(), client, "dek", "others")).UniqueIdentifier.Text
	for reference, expected := range map[bool]string{false: "given as a reference", true: "of one kind"} {
		_, err := guard.VerifyDual(t.Context(), client, []byte{1}, [2]agility.KeySignature{
			{PublicKey: made, Signature: []byte{1}, Reference: reference},
			{PublicKey: other, Signature: []byte{2}, Reference: reference}}, nil)
		if kindOf(err) != agility.StatusNotVerified || !strings.Contains(err.Error(), expected) {
			t.Errorf("reference %v: %v", reference, err)
		}
	}
	// Asked for so, the server answers, and it is not a certificate.
	for reference, id := range map[bool]kmipkit.ID{false: kmipkit.TextID(made), true: key} {
		_, err := agility.RenewCertificate(t.Context(), client, id, &agility.RenewOptions{PublicKey: kmipkit.ReferenceID(other)})
		if err == nil || strings.Contains(err.Error(), "given as a reference") == reference {
			t.Errorf("a renewal, reference %v: %v", reference, err)
		}
	}
	// What it says of the name is one line, whatever the name is.
	if _, err := agility.RenewCertificate(t.Context(), client, kmipkit.NameID("web\nother"), nil); kindOf(err) != agility.StatusInvalidArgument || strings.Contains(err.Error(), "\n") {
		t.Errorf("a name: %v", err)
	}
	if (agility.KeySignature{PublicKey: "a", Reference: true}).ID() != kmipkit.ReferenceID("a") || (agility.Encrypted{UniqueIdentifier: "a"}).ID() != kmipkit.TextID("a") {
		t.Error("not the identifier a request takes")
	}
}

// The secrets of the options are <redacted>, whatever the verb.
func TestAConnectionPrintsNoSecret(t *testing.T) {
	const secret = "a password"
	connection := agility.Connection{Options: &kmipkit.Options{
		Host: "kms.example.com", Password: secret, KeyPassphrase: secret, KeyPEM: []byte(secret), PKCS12: []byte(secret),
	}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{connection, &connection, []agility.Connection{connection}} {
			shown := fmt.Sprintf(verb, value)
			for _, form := range []string{secret, fmt.Sprintf("%x", secret), strings.Trim(fmt.Sprint([]byte(secret)), "[]")} {
				if strings.Contains(shown, form) {
					t.Errorf("%s shows the secret: %s", verb, shown)
				}
			}
		}
	}
	if shown := fmt.Sprintf("%+v", connection); !strings.Contains(shown, "Host:kms.example.com") || !strings.Contains(shown, "<redacted>") {
		t.Error(shown)
	}
	if shown := fmt.Sprintf("%+v", agility.Connection{Host: "kms.example.com", Port: 5696}); !strings.HasPrefix(shown, "{Host:kms.example.com Port:5696 ") {
		t.Error(shown)
	}
}

// The links of a server of KMIP 3.0 may say the name of the object they lead to.
func TestCommonAgilityLinkByName(t *testing.T) {
	s := needServer(t)
	options := s.options(nil)
	options.Port, options.Version = s.another(t, "links-by-name"), kmipkit.Version30
	client := must(kmipkit.Connect(options))
	defer client.Close()
	found := must(agility.Certificates(t.Context(), client, 0, nil)).Certificates
	at := slices.IndexFunc(found, func(one agility.InventoryCertificate) bool {
		return slices.Equal(one.Names, []string{"web"})
	})
	var made kmipkit.ID
	for range 2 {
		renewed := must(agility.RenewCertificate(t.Context(), client, found[at].UniqueIdentifier, nil))
		if made.Text == "" {
			made = renewed.Created.UniqueIdentifier
		}
		if len(renewed.Problems) != 0 || renewed.Created.UniqueIdentifier != made ||
			renewed.Replaced.ReplacedBy != made || renewed.Created.PublicKey != renewed.Replaced.PublicKey {
			t.Errorf("renewed: %+v", renewed)
		}
	}
}

// Two recipes whose names C would cut into one.
func TestCommonAgilityNameWithAZero(t *testing.T) {
	_, err := agility.PolicyFromYAML("format: 1\nname: \"a\\0b\"\n")
	if kindOf(err) != agility.StatusInvalidPolicy || !strings.Contains(err.Error(), "zero character") {
		t.Fatal(err)
	}
}

func TestAClosedObjectSaysWhatItWas(t *testing.T) {
	policy := must(agility.PolicyFromYAML(recipes))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeWarn))
	check(t, guard.SetTag(agility.TagDescription))
	check(t, guard.Close())
	check(t, guard.Close())
	for _, closed := range []*agility.Guard{guard, {}} {
		_, mode := closed.Mode()
		_, tag := closed.Tag()
		if !errors.Is(mode, agility.ErrClosed) || !errors.Is(tag, agility.ErrClosed) {
			t.Errorf("mode %v, tag %v", mode, tag)
		}
	}

	folder := t.TempDir()
	write(t, folder, version(1, "3DES"))
	central, store := centralAndStore(t, folder)
	store.Close()
	address, port := central.Address(), central.Port()
	check(t, central.Close())
	if port == 0 || central.Port() != port || address == "" || central.Address() != address {
		t.Errorf("it was at %s and %d, and is at %s and %d", address, port, central.Address(), central.Port())
	}
}

func TestAnIntervalThatDoesNotFitIsAnError(t *testing.T) {
	const longest = 106751 // days, of a time.Duration
	for days, fits := range map[int64]bool{longest: true, longest + 1: false} {
		policy := must(agility.PolicyFromYAML(strings.Replace(recipes, "90 days", fmt.Sprintf("%d days", days), 1)))
		defer policy.Close()
		recipe, err := policy.Recipe("dek")
		if fits && (err != nil || recipe.RotateEvery.Hours() != float64(days*24)) {
			t.Errorf("%d days: %+v %v", days, recipe, err)
		}
		if !fits && (recipe != nil || kindOf(err) != agility.StatusInvalidPolicy) {
			t.Errorf("%d days: %+v %v", days, recipe, err)
		}
	}
}

// Rust asks for what KMIP can carry when it is more.
func TestThePageSizeOfAnInventoryIsThatOfC(t *testing.T) {
	on := connect(t, needServer(t).port)
	for wanted, fits := range map[int64]bool{1<<31 - 1: true, 1 << 31: true, 1<<32 - 1: true, 1 << 32: false, -1: false} {
		size := int(wanted)
		if int64(size) != wanted {
			continue // on 32 bits
		}
		_, err := on.guard.Inventory(on.ctx, on.client, &agility.InventoryOptions{PageSize: size})
		if fits != (err == nil) || (!fits && kindOf(err) != agility.StatusInvalidArgument) {
			t.Errorf("%d: %v", size, err)
		}
	}
}
