package agility_test

// The package against the fake server, as the C tests of
// kmipkit-agility-ffi and the Java and Python ones do.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const policyText = `format: 1
name: payments
serial: 7
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
      Cryptographic Length: 3072
rules:
  - rule: no-short-aes
    field: Cryptographic Length
    deny: [128]
`

const invalid = "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n"

func version(serial int, denied string) string {
	return "format: 1\nname: payments\nserial: " + itoa(serial) + "\n" +
		"rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [" + denied + "]\n"
}

func itoa(n int) string { return strconv.Itoa(n) }

func aes(length int32) *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			AddEnumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, length),
	}
}

// kindOf is the Kind of an *agility.Error, or 0.
func kindOf(err error) agility.Status {
	var failure *agility.Error
	if errors.As(err, &failure) {
		return failure.Kind
	}
	return 0
}

// must is value, or the test stops with err.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// check stops the test with err, if not nil.
func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPolicies(t *testing.T) {
	policy := must(agility.PolicyFromYAML(policyText))
	if policy.Name() != "payments" || policy.Serial() != 7 || len(policy.Version()) != 16 || policy.Deprecated() {
		t.Fatalf("read %s", policy)
	}
	if !reflect.DeepEqual(policy.Recipes(), []string{"payments-dek", "payments-signing"}) {
		t.Fatalf("recipes %v", policy.Recipes())
	}
	policy.Close()
	policy.Close()
	if _, err := agility.NewGuard(policy, agility.ModeEnforce); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("a closed policy: %v", err)
	}

	_, err := agility.PolicyFromYAML(invalid)
	var failure *agility.Error
	if !errors.As(err, &failure) || failure.Kind != agility.StatusInvalidPolicy || failure.Line == 0 || failure.Key == "" {
		t.Fatalf("an invalid policy: %#v", err)
	}
	if _, err := agility.PolicyFromFile(filepath.Join(t.TempDir(), "nothing.yaml")); kindOf(err) != agility.StatusIO {
		t.Fatalf("a missing file: %v", err)
	}
}

// What is inside a recipe.
func TestRecipes(t *testing.T) {
	policy := must(agility.PolicyFromYAML(`format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
    rotate_every: 90 days
  signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
`))
	defer policy.Close()
	number := func(attributes *kmipkit.Attributes, tag kmipkit.Tag) int64 {
		t.Helper()
		item := attributes.Get(tag)
		if item == nil {
			t.Fatalf("no %v", tag)
		}
		return item.Number
	}
	key := must(policy.Recipe("dek"))
	if key.Name != "dek" || key.RotateEvery != 90*24*time.Hour || key.Makes.CreateKeyPair != nil {
		t.Fatalf("the key: %+v", key)
	}
	if create := key.Makes.Create; create.ObjectType != kmipkit.ObjectTypeSymmetricKey ||
		number(create.Attributes, kmipkit.TagCryptographicLength) != 256 {
		t.Fatalf("the key makes %+v", create)
	}
	pair := must(policy.Recipe("signing"))
	if pair.RotateEvery != 0 || pair.Makes.Create != nil {
		t.Fatalf("the pair: %+v", pair)
	}
	made := pair.Makes.CreateKeyPair
	if number(made.PrivateKeyAttributes, kmipkit.TagCryptographicUsageMask) != int64(kmipkit.CryptographicUsageMaskSign) ||
		number(made.PublicKeyAttributes, kmipkit.TagCryptographicUsageMask) != int64(kmipkit.CryptographicUsageMaskVerify) {
		t.Fatalf("the pair makes %+v", made)
	}
	if none := must(policy.Recipe("other")); none != nil {
		t.Fatalf("a recipe it does not have: %+v", none)
	}
	// Closed, it does not say it has none.
	policy.Close()
	if _, err := policy.Recipe("other"); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("a closed policy: %v", err)
	}
}

// A policy under another: its rules are applied to what is sent.
func TestUnder(t *testing.T) {
	policy := must(agility.PolicyFromYAML("format: 1\nname: open\n"))
	defer policy.Close()
	floor := must(agility.PolicyFromYAML(
		"format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n    field: Cryptographic Algorithm\n    allow: RSA\n"))
	defer floor.Close()
	limited := must(policy.Under(floor))
	defer limited.Close()
	if limited.Name() != "open" {
		t.Fatal(limited)
	}
	guard := must(agility.NewGuard(limited, agility.ModeEnforce))
	defer guard.Close()
	var rules []string
	if err := guard.OnFinding(func(finding agility.Finding) { rules = append(rules, finding.Rule) }); err != nil {
		t.Fatal(err)
	}
	client := must(kmipkit.Connect(needServer(t).options(guard.Hook())))
	defer client.Close()
	if _, err := client.Create(context.Background(), aes(256)); err == nil {
		t.Fatal("the floor lets an AES key be made")
	}
	if !reflect.DeepEqual(rules, []string{"floor/rsa"}) {
		t.Fatalf("the rules: %v", rules)
	}
	low := must(agility.PolicyFromYAML(policyText))
	defer low.Close()
	if _, err := low.Under(floor); kindOf(err) != agility.StatusInvalidPolicy {
		t.Fatalf("a recipe below the floor: %v", err)
	}
	if _, err := low.Under(nil); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("no floor: %v", err)
	}
}

// keyPair is a new EC key pair: the private and public keys in PEM.
func keyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	private := must(x509.MarshalPKCS8PrivateKey(key))
	public := must(x509.MarshalPKIXPublicKey(&key.PublicKey))
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
}

func TestSignatures(t *testing.T) {
	private, public := keyPair(t)
	_, other := keyPair(t)
	signing := must(agility.SigningKeyFromPEM(private))
	defer signing.Close()
	trusted := must(agility.TrustedKeyFromPEM(public))
	defer trusted.Close()
	stranger := must(agility.TrustedKeyFromPEM(other))
	defer stranger.Close()

	signed := must(signing.Sign(policyText))
	policy := must(agility.PolicyFromSignedYAML(signed, []*agility.TrustedKey{trusted}))
	if policy.Name() != "payments" {
		t.Fatal(policy)
	}
	policy.Close()
	if _, err := agility.PolicyFromSignedYAML(signed, []*agility.TrustedKey{stranger}); kindOf(err) != agility.StatusInvalidPolicy {
		t.Fatalf("signed by a stranger: %v", err)
	}
	if _, err := agility.PolicyFromSignedYAML(policyText, []*agility.TrustedKey{trusted}); kindOf(err) != agility.StatusInvalidPolicy {
		t.Fatalf("not signed: %v", err)
	}
	other384 := must(signing.SignWith(policyText, "sha384"))
	if !strings.Contains(other384, "# kmipkit-signature: sha384:") {
		t.Fatal(other384)
	}
	must(agility.PolicyFromSignedYAML(other384, []*agility.TrustedKey{trusted})).Close()
	if _, err := signing.SignWith(policyText, "sha1"); kindOf(err) != agility.StatusSignature {
		t.Fatalf("signed with SHA-1: %v", err)
	}
	if _, err := agility.SigningKeyFromPEM([]byte("not a key")); kindOf(err) != agility.StatusSignature {
		t.Fatalf("not a key: %v", err)
	}
}

// marked is whether the object id has the mark of the policies.
func marked(t *testing.T, client *kmipkit.Client, id kmipkit.ID) bool {
	t.Helper()
	payload := must(client.SendRaw(context.Background(), &kmipkit.GetAttributesRequest{
		UniqueIdentifier: id,
		AttributeReferences: []*kmipkit.Item{
			kmipkit.Enumeration(kmipkit.TagAttributeReference, uint32(kmipkit.TagApplicationSpecificInformation)),
		},
	}, nil))
	attributes := payload.Child(kmipkit.TagAttributes)
	if attributes == nil {
		t.Fatalf("no attributes: %v", payload)
	}
	for _, information := range attributes.Children(kmipkit.TagApplicationSpecificInformation) {
		if namespace := information.Child(kmipkit.TagApplicationNamespace); namespace != nil && namespace.Text == agility.TagNamespace {
			return true
		}
	}
	return false
}

func TestTheGuard(t *testing.T) {
	s := needServer(t)
	ctx := context.Background()
	policy := must(agility.PolicyFromYAML(policyText))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	defer guard.Close()
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()

	var mu sync.Mutex
	var findings []agility.Finding
	if err := guard.OnFinding(func(f agility.Finding) {
		mu.Lock()
		defer mu.Unlock()
		findings = append(findings, f)
	}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(findings)
	}
	if must(guard.Mode()) != agility.ModeEnforce || must(guard.Tag()) != agility.TagApplicationSpecificInformation {
		t.Fatal("mode or tag")
	}

	// Allowed, and marked.
	var created kmipkit.CreateResponse
	if err := client.Send(ctx, aes(256), &created); err != nil {
		t.Fatal(err)
	}
	if !marked(t, client, created.UniqueIdentifier) {
		t.Fatal("not marked")
	}

	// Refused by the rule: nothing is sent.
	err := client.Send(ctx, aes(128), &kmipkit.CreateResponse{})
	var refused *kmipkit.Error
	if !errors.As(err, &refused) || refused.Kind != kmipkit.StatusRefused || !strings.Contains(refused.Message, "no-short-aes") {
		t.Fatalf("not refused: %v", err)
	}
	if count() != 1 {
		t.Fatalf("findings %v", findings)
	}
	finding := findings[0]
	if finding.Kind != agility.FindingRefused || finding.Policy != "payments" || finding.Rule != "no-short-aes" ||
		finding.Operation != uint32(kmipkit.OperationCreate) || !finding.Enforced {
		t.Fatalf("finding %+v", finding)
	}

	// Warn mode: sent as written, and reported.
	check(t, guard.SetMode(agility.ModeWarn))
	if err := client.Send(ctx, aes(128), &kmipkit.CreateResponse{}); err != nil {
		t.Fatal(err)
	}
	if count() != 2 || findings[1].Enforced {
		t.Fatalf("findings %v", findings)
	}

	// Without a listener, nothing is told.
	check(t, guard.OnFinding(nil))
	if err := client.Send(ctx, aes(128), &kmipkit.CreateResponse{}); err != nil {
		t.Fatal(err)
	}
	if count() != 2 {
		t.Fatalf("told without a listener: %v", findings)
	}
	check(t, guard.SetMode(agility.ModeEnforce))

	// A key by recipe, with the recipe in its mark.
	key := must(guard.CreateKey(ctx, client, "payments-dek", "orders"))
	if !key.PublicKey.IsZero() || !marked(t, client, key.UniqueIdentifier) {
		t.Fatalf("key %+v", key)
	}

	// A recipe no policy has: refused before anything is sent.
	if _, err := guard.CreateKey(ctx, client, "nothing", "x"); kindOf(err) != agility.StatusRefused {
		t.Fatalf("an unknown recipe: %v", err)
	}

	// A pair, to send another way.
	pair := must(guard.KeyRequest("payments-signing", "signer", kmipkit.Version21))
	if pair.Create != nil || pair.CreateKeyPair == nil || pair.CreateKeyPair.CommonAttributes == nil {
		t.Fatalf("pair %+v", pair)
	}

	// The policy in force, and another one.
	inForce := must(guard.Policies())
	if len(inForce) != 1 || inForce[0].Name() != "payments" {
		t.Fatalf("in force %v", inForce)
	}
	other := must(agility.PolicyFromYAML(version(1, "DES")))
	check(t, guard.SetPolicy(other))
	other.Close()
	if err := client.Send(ctx, aes(128), &kmipkit.CreateResponse{}); err != nil {
		t.Fatal(err)
	}

	// The mark nowhere.
	check(t, guard.SetTag(agility.TagOff))
	var unmarked kmipkit.CreateResponse
	if err := client.Send(ctx, aes(256), &unmarked); err != nil {
		t.Fatal(err)
	}
	if must(guard.Tag()) != agility.TagOff || marked(t, client, unmarked.UniqueIdentifier) {
		t.Fatal("marked with the mark off")
	}
}

func write(t *testing.T, folder, text string) {
	t.Helper()
	temporary := filepath.Join(folder, ".payments.yaml.new")
	if err := os.WriteFile(temporary, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	// Windows refuses to replace a file while the store reads it.
	err := os.Rename(temporary, filepath.Join(folder, "payments.yaml"))
	for tries := 0; err != nil && tries < 100; tries++ {
		time.Sleep(10 * time.Millisecond)
		err = os.Rename(temporary, filepath.Join(folder, "payments.yaml"))
	}
	if err != nil {
		t.Fatal(err)
	}
}

func serial(t *testing.T, guard *agility.Guard) uint64 {
	t.Helper()
	policies := must(guard.Policies())
	if len(policies) == 0 {
		return 0
	}
	defer policies[0].Close()
	return policies[0].Serial()
}

// copied is a copy of a struct: what go vet reports of one with a lock.
func copied[T any](value *T) *T {
	other := *value
	return &other
}

func TestTheStore(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	store := must(agility.NewStore(must(agility.SourceFolder(folder)), nil))
	var mu sync.Mutex
	var told []agility.Change
	check(t, store.OnChange(func(change agility.Change) {
		mu.Lock()
		defer mu.Unlock()
		told = append(told, change)
	}))
	guard := must(store.Guard(agility.ModeEnforce))
	if len(told) != 1 || told[0].Kind != agility.ChangeApplied {
		t.Fatalf("told %v", told)
	}
	stored := must(store.Policies())
	if len(stored) != 1 || stored[0].Policy.Name() != "payments" || len(stored[0].Fingerprint) != 64 {
		t.Fatalf("stored %v", stored)
	}
	stored[0].Policy.Close()

	if changes := must(store.Refresh()); len(changes) != 0 {
		t.Fatalf("unchanged: %v", changes)
	}
	write(t, folder, version(2, "DES, 3DES"))
	changes := must(store.Refresh())
	if len(changes) != 1 || changes[0].Kind != agility.ChangeApplied || changes[0].Policy != "payments" || serial(t, guard) != 2 {
		t.Fatalf("changes %v", changes)
	}
	write(t, folder, invalid)
	if changes := must(store.Refresh()); changes[0].Kind != agility.ChangeInvalid || serial(t, guard) != 2 {
		t.Fatalf("invalid: %v", changes)
	}
	check(t, store.OnChange(nil))
	write(t, folder, version(4, "DES"))
	must(store.Refresh())
	if len(told) != 3 {
		t.Fatalf("told %v", told)
	}
	guard.Close()
	store.Close()

	// A folder that does not exist: the first guard says so.
	nowhere := must(agility.NewStore(must(agility.SourceFolder(filepath.Join(folder, "nothing"))),
		&agility.StoreOptions{WhenUnavailable: agility.RefuseAll}))
	if _, err := nowhere.Guard(agility.ModeEnforce); kindOf(err) != agility.StatusUnavailable {
		t.Fatalf("unavailable: %v", err)
	}
	nowhere.Close()

	// A source given to a store cannot be used again.
	source := must(agility.SourceFolder(folder))
	must(agility.NewStore(source, nil)).Close()
	if _, err := agility.NewStore(source, nil); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("a source used twice: %v", err)
	}
	// Nor a copy of it: the store took both.
	source = must(agility.SourceFolder(folder))
	must(agility.NewStore(copied(source), nil)).Close()
	if _, err := agility.NewStore(source, nil); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("a source whose copy was used: %v", err)
	}

	// A profile that does not exist.
	if _, err := agility.SourceCentral(agility.Connection{
		Host: "localhost", CertificateFile: s.file("client.pem"), KeyFile: s.file("client.key"),
		ProfileProduct: "Nothing", ProfileVersion: "1",
	}); kindOf(err) != agility.StatusConfiguration {
		t.Fatalf("a profile that does not exist: %v", err)
	}
}

// centralAndStore is a central server of folder, with the policy payments
// given to the program "client", and a store of that program.
func centralAndStore(t *testing.T, folder string) (*agility.CentralServer, *agility.Store) {
	t.Helper()
	s := needServer(t)
	write(t, folder, version(1, "DES"))
	clients := "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"), []byte(clients), 0o600))
	central := must(agility.StartCentral(&agility.CentralOptions{
		Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"), Address: "127.0.0.1:0",
		Every: time.Hour, // what changes is seen by Refresh, and not before
	}))
	store := must(agility.NewStore(must(agility.SourceCentral(s.connection(central.Port()))), nil))
	// In this order: the store first.
	t.Cleanup(func() {
		store.Close()
		central.Close()
	})
	return central, store
}

// clientOf is the connection which says, once there is one: a store listens on
// a thread of its own.
func clientOf(t *testing.T, central *agility.CentralServer, which func(agility.ClientReport) bool) agility.ClientReport {
	t.Helper()
	for range 200 {
		for _, client := range must(central.Clients()) {
			if which(client) {
				return client
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no such connection: %+v", must(central.Clients()))
	return agility.ClientReport{}
}

func TestTheCentralServer(t *testing.T) {
	folder := t.TempDir()
	central, store := centralAndStore(t, folder)
	if mistakes := must(agility.Validate(folder, "", nil, "")); len(mistakes) != 0 {
		t.Fatalf("mistakes %v", mistakes)
	}
	if mistakes := must(agility.Validate(filepath.Join(folder, "nothing"), "", nil, "")); len(mistakes) == 0 {
		t.Fatal("a folder that does not exist has no mistake")
	}

	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	if !strings.HasPrefix(central.Address(), "127.0.0.1:") || serial(t, guard) != 1 {
		t.Fatalf("address %s, serial %d", central.Address(), serial(t, guard))
	}
	listening := clientOf(t, central, func(client agility.ClientReport) bool { return client.Listening })
	if !strings.Contains(listening.Identity, "client") || !strings.HasPrefix(listening.Address, "127.0.0.1:") ||
		!listening.Connected || listening.Number == 0 || !reflect.DeepEqual(listening.Policies, []string{"payments"}) {
		t.Fatalf("listening %+v", listening)
	}

	// Deprecated: no longer applied.
	written := must(agility.Deprecate(folder, "payments", nil))
	if filepath.Base(written) != "payments.yaml" {
		t.Fatal(written)
	}
	if pushed := must(central.Refresh()); !reflect.DeepEqual(pushed, []string{"payments"}) {
		t.Fatalf("pushed %v", pushed)
	}
	must(store.Refresh())
	if serial(t, guard) != 0 {
		t.Fatal("a deprecated policy is applied")
	}

	// Restored: applied again, a later serial.
	must(agility.Restore(folder, "payments", nil))
	if pushed := must(central.Refresh()); !reflect.DeepEqual(pushed, []string{"payments"}) {
		t.Fatalf("pushed %v", pushed)
	}
	must(store.Refresh())
	if serial(t, guard) != 3 {
		t.Fatalf("serial %d", serial(t, guard))
	}

	// The answer to the version in force, which may come after the store has it.
	sent := clientOf(t, central, func(client agility.ClientReport) bool {
		return len(client.Deliveries) != 0 && strings.Contains(must(central.Status()), client.Deliveries[0].Object)
	}).Deliveries[0]
	if sent.Policy != "payments" || sent.Answer != agility.DeliveryApplied || sent.Why != "" {
		t.Fatalf("delivery %+v", sent)
	}
	if given := must(central.Policies()); !reflect.DeepEqual(given, []agility.PublishedPolicy{{Name: "payments", UniqueIdentifier: sent.Object}}) {
		t.Fatalf("policies %+v, sent %+v", given, sent)
	}

	if _, err := agility.Deprecate(folder, "nothing", nil); kindOf(err) != agility.StatusFailed {
		t.Fatalf("deprecate nothing: %v", err)
	}
	status := must(central.Status())
	if !strings.Contains(status, `"payments"`) || !strings.Contains(status, "client") {
		t.Fatal(status)
	}
}

func TestListenersAreReplacedAndAClosedGuardRefuses(t *testing.T) {
	s := needServer(t)
	ctx := context.Background()
	policy := must(agility.PolicyFromYAML(policyText))
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	policy.Close()
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()

	var mu sync.Mutex
	counts := [2]int{}
	for index := range counts {
		check(t, guard.OnFinding(func(agility.Finding) {
			mu.Lock()
			defer mu.Unlock()
			counts[index]++
		}))
	}
	if err := client.Send(ctx, aes(128), &kmipkit.CreateResponse{}); err == nil {
		t.Fatal("sent")
	}
	mu.Lock()
	if counts != [2]int{0, 1} {
		t.Fatalf("listeners called %v", counts)
	}
	mu.Unlock()

	// Closed, it refuses everything: the policies are always followed.
	check(t, guard.Close())
	err := client.Send(ctx, aes(256), &kmipkit.CreateResponse{})
	var refused *kmipkit.Error
	if !errors.As(err, &refused) || refused.Kind != kmipkit.StatusRefused || !strings.Contains(refused.Message, "closed") {
		t.Fatalf("not refused: %v", err)
	}
}

func TestAStoreReadsOnItsOwnAndItsGuardsKeepIt(t *testing.T) {
	private, public := keyPair(t)
	signing := must(agility.SigningKeyFromPEM(private))
	defer signing.Close()
	trusted := must(agility.TrustedKeyFromPEM(public))
	defer trusted.Close()
	floor := must(agility.PolicyFromYAML(version(1, "DES")))
	defer floor.Close()
	folder := filepath.Join(t.TempDir(), "policies")
	check(t, os.Mkdir(folder, 0o700))
	serials := filepath.Join(t.TempDir(), "serials.json")
	write(t, folder, must(signing.Sign(version(1, "DES"))))

	// Nothing but the guard holds the store: it still reads every 20 ms.
	guard := func() *agility.Guard {
		store := must(agility.NewStore(must(agility.SourceFolder(folder)), &agility.StoreOptions{
			Every:             20 * time.Millisecond,
			Floor:             floor,
			SignedBy:          []*agility.TrustedKey{trusted},
			ReconnectShortest: time.Second,
			ReconnectLongest:  2 * time.Second,
			RememberSerials:   serials,
		}))
		return must(store.Guard(agility.ModeEnforce))
	}()
	defer guard.Close()
	runtime.GC()
	write(t, folder, must(signing.Sign(version(2, "DES"))))
	deadline := time.Now().Add(10 * time.Second)
	for serial(t, guard) != 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		runtime.GC()
	}
	if got := serial(t, guard); got != 2 {
		t.Fatalf("serial %d", got)
	}
	if kept := string(must(os.ReadFile(serials))); !strings.Contains(kept, "payments") {
		t.Fatalf("serials %q", kept)
	}
}

func TestTheOptionsOfACentralServerArrive(t *testing.T) {
	s := needServer(t)
	folder, elsewhere := t.TempDir(), t.TempDir()
	write(t, folder, version(1, "DES"))
	clients := filepath.Join(elsewhere, "who.yaml")
	check(t, os.WriteFile(clients, []byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	central := must(agility.StartCentral(&agility.CentralOptions{
		Folder:               folder,
		CertificateFile:      s.file("server.pem"),
		KeyFile:              s.file("server.key"),
		CAFile:               s.file("ca.pem"),
		Address:              "127.0.0.1:0",
		Every:                30 * time.Second,
		PingEvery:            30 * time.Second,
		Clients:              clients,
		State:                filepath.Join(elsewhere, "state"),
		Handshakes:           4,
		HandshakesPerAddress: 2,
		HandshakeTimeout:     2 * time.Second,
		MaxConnections:       8,
		MessageTimeout:       -1,
		Timeout:              -1,
		AcceptTimeout:        -1,
		MaxMessageSize:       1 << 20,
		MaxDepth:             32,

		MaxConnectionsPerClient: 1,
	}))
	connecting := s.options(nil)
	connecting.Port = central.Port()
	first := must(kmipkit.Connect(connecting))
	// The same certificate: one is its limit.
	if _, err := kmipkit.Connect(connecting); err == nil {
		t.Fatal("a second connection of one client")
	}
	first.Close()
	status := must(agility.CentralStatusOf(must(central.Status())))
	if status.HasTrouble || len(status.Problems) != 0 || len(status.Policies) != 1 || status.Policies[0].Name != "payments" ||
		status.Policies[0].Serial != 1 || status.Policies[0].Deprecated || time.Since(status.Policies[0].Since) > time.Hour ||
		time.Since(status.Written) > time.Minute {
		t.Fatalf("%+v", status)
	}
	check(t, central.Close())
	refused := must(agility.CentralStatusOf(`{"policies": [], "problems": [], "clients": [{"number": 1, "identity": "CN=a", "cn": "a",
		"line": null, "connected": true, "since": 10, "policies": [{"policy": "p", "state": "refused", "why": "old"}]}]}`))
	if want := (agility.ClientStatus{Number: 1, Identity: "CN=a", CN: "a", Connected: true, Since: time.Unix(10, 0).UTC(),
		Policies: []agility.PolicyStanding{{Policy: "p", State: agility.StandingRefused, Why: "old"}}}); !refused.HasTrouble || !refused.Written.IsZero() || !reflect.DeepEqual(refused.Clients, []agility.ClientStatus{want}) {
		t.Fatalf("%+v", refused)
	}
	// A value used again says nothing of what it had.
	again := *status
	if err := again.UnmarshalJSON([]byte(`{"policies": [], "problems": [], "clients": []}`)); err != nil || !again.Written.IsZero() {
		t.Fatalf("%v %v", err, again.Written)
	}
	if _, err := agility.CentralStatusOf("{}"); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("not a status: %v", err)
	}
	// The limits are those of the listener.
	small := must(agility.StartCentral(&agility.CentralOptions{Folder: folder, Clients: clients, State: filepath.Join(elsewhere, "small"),
		CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"), CAFile: s.file("ca.pem"), Address: "127.0.0.1:0", MaxMessageSize: 32}))
	defer small.Close()
	connecting.Port = small.Port()
	if client, err := kmipkit.Connect(connecting); err == nil {
		client.Close()
		t.Fatal("a message larger than MaxMessageSize was answered")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "state", "status.json")); err != nil {
		t.Fatal(err)
	}
}

func TestACentralServerTakesItsCertificateFromMemory(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"),
		[]byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	const passphrase = "kmipkit test passphrase"
	bytes := func(name string) []byte { return must(os.ReadFile(s.file(name))) }
	ca, archive, pem, encrypted := bytes("ca.pem"), bytes("server.p12"), bytes("server.pem"), bytes("server-encrypted.key")
	for name, test := range map[string]struct {
		options agility.CentralOptions
		serves  bool
	}{
		"PKCS#12": {agility.CentralOptions{CAPEM: ca, PKCS12: archive, PKCS12Password: passphrase}, true},
		"PEM": {agility.CentralOptions{CAPEM: ca, CertificatePEM: pem, KeyPEM: encrypted,
			KeyPassphrase: passphrase}, true},
		"files": {agility.CentralOptions{CAFile: s.file("ca.pem"), CertificateFile: s.file("server.pem"),
			KeyFile: s.file("server-encrypted.key"), KeyPassphrase: passphrase}, true},
		"another password": {agility.CentralOptions{CAPEM: ca, PKCS12: archive, PKCS12Password: "wrong"}, false},
		"no passphrase":    {agility.CentralOptions{CAPEM: ca, CertificatePEM: pem, KeyPEM: encrypted}, false},
		"no certificate":   {agility.CentralOptions{CAPEM: ca}, false},
		"half of one":      {agility.CentralOptions{CAPEM: ca, CertificatePEM: pem}, false},
		"nobody to accept": {agility.CentralOptions{PKCS12: archive, PKCS12Password: passphrase}, false},
	} {
		test.options.Folder, test.options.Address = folder, "127.0.0.1:0"
		central, err := agility.StartCentral(&test.options)
		if (err == nil) != test.serves {
			t.Fatalf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		// It agrees on a version of KMIP, which the server answers.
		connecting := s.options(nil)
		connecting.Port = central.Port()
		must(kmipkit.Connect(connecting)).Close()
		central.Close()
	}
}

// The certificates of the tests have elliptic curve keys.
func TestACentralServerChoosesItsMinimumTLSVersionAndItsCiphers(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"),
		[]byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	central := func(change func(*agility.CentralOptions)) *agility.CentralOptions {
		options := &agility.CentralOptions{
			Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
			CAFile: s.file("ca.pem"), Address: "127.0.0.1:0",
		}
		change(options)
		return options
	}
	// Whether a client and a central server agree on TLS. The client agrees
	// on a version of KMIP too, which the server answers once it has
	// accepted the connection.
	expect := func(what string, agree bool, options *agility.CentralOptions, client func(*kmipkit.Options)) {
		t.Helper()
		listening := must(agility.StartCentral(options))
		defer listening.Close()
		connecting := s.options(nil)
		connecting.Port = listening.Port()
		client(connecting)
		connected, err := kmipkit.Connect(connecting)
		if err == nil {
			connected.Close()
		} else if !errors.Is(err, kmipkit.StatusTLS) {
			t.Fatalf("%s: not a TLS failure: %v", what, err)
		}
		if (err == nil) != agree {
			t.Fatalf("%s: %v", what, err)
		}
	}
	atMost12 := func(list string) func(*kmipkit.Options) {
		return func(o *kmipkit.Options) { o.MaximumTLSVersion, o.CipherList = kmipkit.TLS12, list }
	}
	only13 := func(suites string) func(*kmipkit.Options) {
		return func(o *kmipkit.Options) { o.MinimumTLSVersion, o.CipherSuites = kmipkit.TLS13, suites }
	}

	minimum13 := central(func(o *agility.CentralOptions) { o.MinimumTLSVersion = kmipkit.TLS13 })
	expect("TLS 1.2 by default", true, central(func(*agility.CentralOptions) {}), atMost12(""))
	expect("TLS 1.2 under a minimum of 1.3", false, minimum13, atMost12(""))
	expect("TLS 1.3 under a minimum of 1.3", true, minimum13, only13(""))

	oneCipher := central(func(o *agility.CentralOptions) { o.CipherList = "ECDHE-ECDSA-AES256-GCM-SHA384" })
	expect("no cipher in common", false, oneCipher, atMost12("ECDHE-ECDSA-AES128-GCM-SHA256"))
	expect("the cipher of the list", true, oneCipher, atMost12("ECDHE-ECDSA-AES256-GCM-SHA384"))

	oneSuite := central(func(o *agility.CentralOptions) { o.CipherSuites = "TLS_AES_256_GCM_SHA384" })
	expect("no suite in common", false, oneSuite, only13("TLS_AES_128_GCM_SHA256"))
	expect("the suite of the list", true, oneSuite, only13("TLS_AES_256_GCM_SHA384"))

	// A list OpenSSL does not have is said when the server starts.
	_, err := agility.StartCentral(central(func(o *agility.CentralOptions) { o.CipherList = "NO-SUCH-CIPHER" }))
	if kindOf(err) != agility.StatusConfiguration {
		t.Fatalf("an unknown cipher: %v", err)
	}
}

// trickling is a transport that sends its requests a byte at a time, with a
// pause after each.
type trickling struct {
	net.Conn
	pause time.Duration
}

func (c trickling) Exchange(request []byte) ([]byte, error) {
	for i := range request {
		if _, err := c.Write(request[i : i+1]); err != nil {
			return nil, err
		}
		time.Sleep(c.pause)
	}
	answer := make([]byte, 8)
	if _, err := io.ReadFull(c, answer); err != nil {
		return nil, err
	}
	answer = append(answer, make([]byte, binary.BigEndian.Uint32(answer[4:]))...)
	_, err := io.ReadFull(c, answer[8:])
	return answer, err
}

// A client whose bytes trickle is cut at the message timeout, however soon
// after each other they come; one that is only slow is answered.
func TestACentralServerGivesAWholeMessageADeadline(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"),
		[]byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	authority := x509.NewCertPool()
	authority.AppendCertsFromPEM(must(os.ReadFile(s.file("ca.pem"))))
	certificate := must(tls.LoadX509KeyPair(s.file("client.pem"), s.file("client.key")))
	for _, honest := range []bool{false, true} {
		limit, wait := time.Second, 200*time.Millisecond
		if honest {
			limit, wait = 0, time.Millisecond
		}
		central := must(agility.StartCentral(&agility.CentralOptions{
			Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
			CAFile: s.file("ca.pem"), Address: "127.0.0.1:0", MessageTimeout: limit,
		}))
		defer central.Close()
		connection := must(tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", central.Port()), &tls.Config{
			ServerName: "localhost", RootCAs: authority, Certificates: []tls.Certificate{certificate}}))
		client := must(kmipkit.ClientOver(trickling{connection, wait}, kmipkit.Version21))
		defer client.Close()
		started := time.Now()
		_, err := client.DiscoverVersions(context.Background(), &kmipkit.DiscoverVersionsRequest{})
		if honest && err != nil {
			t.Fatalf("slow but honest: %v", err)
		}
		if !honest && (err == nil || time.Since(started) > 15*time.Second) {
			t.Fatalf("trickling, after %v: %v", time.Since(started), err)
		}
	}
}

func TestWhatCannotCrossIsRefused(t *testing.T) {
	s := needServer(t)
	refused := func(what string, err error) {
		t.Helper()
		if kindOf(err) != agility.StatusInvalidArgument {
			t.Fatalf("%s: %v", what, err)
		}
	}
	// A zero byte, which C would cut the text short at.
	_, err := agility.PolicyFromYAML(policyText + "\x00# more")
	refused("a policy with a zero byte", err)
	_, err = agility.SourceFolder("policies\x00/elsewhere")
	refused("a folder with a zero byte", err)
	_, err = agility.Deprecate(t.TempDir(), "payments\x00-staging", nil)
	refused("a name with a zero byte", err)

	// Every connection is mutual TLS.
	_, err = agility.SourceCentral(agility.Connection{Host: "localhost", CAFile: s.file("ca.pem")})
	refused("a connection without a certificate", err)
	if !strings.Contains(err.Error(), "CertificateFile") {
		t.Fatalf("not said before C: %v", err)
	}
	_, err = agility.SourceKMIP(agility.Connection{Host: "localhost", CertificateFile: s.file("client.pem")},
		[]string{"payments"})
	refused("a connection without a key", err)

	// A negative cap is not a huge one.
	_, err = agility.StartCentral(&agility.CentralOptions{
		Folder: t.TempDir(), CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"), Address: "127.0.0.1:0", MaxConnections: -1,
	})
	refused("a negative MaxConnections", err)
	_, err = agility.StartCentral(&agility.CentralOptions{MaxConnectionsPerClient: -1})
	refused("a negative MaxConnectionsPerClient", err)
	// Nor a negative duration the default.
	_, err = agility.StartCentral(&agility.CentralOptions{Every: -time.Second})
	refused("a negative Every", err)

	// Nil is an error, not a panic.
	_, err = agility.NewGuard(nil, agility.ModeEnforce)
	refused("NewGuard(nil)", err)
	_, err = agility.NewStore(nil, nil)
	refused("NewStore(nil)", err)
	_, err = agility.StartCentral(nil)
	refused("StartCentral(nil)", err)
	_, err = agility.PolicyFromSignedYAML(policyText, []*agility.TrustedKey{nil})
	refused("a nil key", err)
	// A store takes its source also if an option is refused.
	source := must(agility.SourceFolder(t.TempDir()))
	_, err = agility.NewStore(source, &agility.StoreOptions{SignedBy: []*agility.TrustedKey{nil}})
	refused("a nil key of a store", err)
	if _, err = agility.NewStore(source, nil); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("the source was not taken: %v", err)
	}
	policy := must(agility.PolicyFromYAML(policyText))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	defer guard.Close()
	refused("SetPolicy(nil)", guard.SetPolicy(nil))
	_, err = guard.CreateKey(context.Background(), nil, "payments-dek", "k")
	refused("CreateKey with no client", err)
	if guard.Decide(nil) == kmipkit.Send() {
		t.Fatal("a nil message is sent")
	}
}

func TestAnObjectTheProgramMarkedItselfIsFoundNotMarked(t *testing.T) {
	s := needServer(t)
	policy := must(agility.PolicyFromYAML(policyText))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	defer guard.Close()
	var mu sync.Mutex
	var kinds []agility.FindingKind
	check(t, guard.OnFinding(func(finding agility.Finding) {
		mu.Lock()
		defer mu.Unlock()
		kinds = append(kinds, finding.Kind)
	}))
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()
	request := aes(256)
	request.Attributes.Add(kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
		kmipkit.Text(kmipkit.TagApplicationNamespace, "billing"),
		kmipkit.Text(kmipkit.TagApplicationData, "acct-42")))
	check(t, client.Send(context.Background(), request, &kmipkit.CreateResponse{}))
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(kinds, []agility.FindingKind{agility.FindingNotMarked}) {
		t.Fatalf("kinds %v", kinds)
	}
}

func TestAProfileIsLoadedIntoTheAgilityLibrary(t *testing.T) {
	s := needServer(t)
	file := filepath.Join(repository, "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml")
	connection := agility.Connection{
		Host: "localhost", CertificateFile: s.file("client.pem"), KeyFile: s.file("client.key"),
		ProfileProduct: "Example KMS", ProfileVersion: "1.2.0",
	}
	if _, err := agility.SourceCentral(connection); kindOf(err) != agility.StatusConfiguration {
		t.Fatalf("a profile not loaded: %v", err)
	}
	check(t, agility.LoadProfileFile(file))
	check(t, must(agility.SourceCentral(connection)).Close())
	check(t, agility.LoadProfileText(string(must(os.ReadFile(file)))))
	if err := agility.LoadProfileText("format: 1\nnothing: here\n"); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("an invalid profile: %v", err)
	}
	if err := agility.LoadProfileFile(file + "\x00.yaml"); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("a path with a zero byte: %v", err)
	}
}

// One goroutine changes the listener, and waits for it to end; the listener
// asks for a change too.
func TestAListenerThatIsBeingChangedIsStillRefused(t *testing.T) {
	s := needServer(t)
	policy := must(agility.PolicyFromYAML(policyText))
	guard := must(agility.NewGuard(policy, agility.ModeWarn))
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	entered, said := make(chan bool), make(chan error, 1)
	check(t, guard.OnFinding(func(agility.Finding) {
		entered <- true
		time.Sleep(300 * time.Millisecond) // The other gets to wait for this one.
		said <- guard.OnFinding(nil)
	}))
	done := make(chan error, 2)
	go func() { done <- client.Send(context.Background(), aes(128), &kmipkit.CreateResponse{}) }()
	<-entered
	go func() { done <- guard.OnFinding(nil) }()
	select {
	case err := <-said:
		if kindOf(err) != agility.StatusInvalidArgument {
			t.Fatalf("its own listener: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener and the change wait for each other")
	}
	check(t, <-done)
	check(t, <-done)
	check(t, client.Close())
	check(t, guard.Close())
	check(t, policy.Close())
}

func TestAListenerUsesItsOwnGuardOrStoreButDoesNotChangeItself(t *testing.T) {
	s := needServer(t)
	policy := must(agility.PolicyFromYAML(policyText))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeWarn))
	defer guard.Close()
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()
	called := 0
	check(t, guard.OnFinding(func(agility.Finding) {
		called++
		policies, err := guard.Policies()
		if err != nil || len(policies) != 1 {
			t.Errorf("its guard: %v, %v", policies, err)
		}
		if err := guard.OnFinding(nil); kindOf(err) != agility.StatusInvalidArgument {
			t.Errorf("its own listener: %v", err)
		}
		if err := guard.Close(); kindOf(err) != agility.StatusInvalidArgument {
			t.Errorf("closed by its own listener: %v", err)
		}
	}))
	for range 2 {
		check(t, client.Send(context.Background(), aes(128), &kmipkit.CreateResponse{}))
	}
	if called != 2 {
		t.Fatalf("called %d times", called)
	}

	folder := t.TempDir()
	check(t, os.WriteFile(filepath.Join(folder, "payments.yaml"), []byte(policyText), 0o600))
	store := must(agility.NewStore(must(agility.SourceFolder(folder)), nil))
	defer store.Close()
	called = 0
	check(t, store.OnChange(func(agility.Change) {
		called++
		if changes, err := store.Refresh(); err != nil || len(changes) != 0 {
			t.Errorf("its store: %v, %v", changes, err)
		}
		if err := store.OnChange(nil); kindOf(err) != agility.StatusInvalidArgument {
			t.Errorf("its own listener: %v", err)
		}
		check(t, store.Close())
		if _, err := store.Refresh(); !errors.Is(err, agility.ErrClosed) {
			t.Errorf("closed by its own listener: %v", err)
		}
	}))
	check(t, must(store.Guard(agility.ModeEnforce)).Close())
	if called != 1 {
		t.Fatalf("called %d times", called)
	}
}

// On the thread of the store too, where no call of the program is under way.
func TestAStoreIsClosedByItsOwnListener(t *testing.T) {
	folder, closed := t.TempDir(), make(chan error, 1)
	write(t, folder, version(1, "DES"))
	store := must(agility.NewStore(must(agility.SourceFolder(folder)), &agility.StoreOptions{Every: 20 * time.Millisecond}))
	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	check(t, store.OnChange(func(agility.Change) { closed <- store.Close() }))
	write(t, folder, version(2, "DES"))
	select {
	case err := <-closed:
		check(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("it was not closed")
	}
	if policies := must(guard.Policies()); len(policies) != 1 {
		t.Fatalf("%v", policies)
	}
}

func TestAMistakeSaysItsWholePlace(t *testing.T) {
	_, err := agility.PolicyFromYAML(invalid)
	var failure *agility.Error
	if !errors.As(err, &failure) || failure.Line != 6 || failure.Column != 12 || failure.Key != "rules[0].field" ||
		!strings.Contains(failure.Error(), "Nothing") {
		t.Fatalf("an invalid policy: %#v", err)
	}
	_, err = agility.PolicyFromFile(filepath.Join(t.TempDir(), "nothing.yaml"))
	if !errors.As(err, &failure) || failure.Line != 0 || failure.Column != 0 || failure.Key != "" {
		t.Fatalf("a missing file: %#v", err)
	}
}

const each = `format: 1
name: each
rules:
  - {rule: warns, field: Cryptographic Length, warn: 256}
  - {rule: fills, field: Object Group, fill: payments}
`

// keeping is a connection that keeps the message given to it, and goes no
// further.
type keeping struct{ sent string }

func (k *keeping) Exchange(request []byte) ([]byte, error) {
	k.sent = string(request)
	return nil, errors.New("kept")
}

func TestEachPlaceOfTheMarkAndEachFinding(t *testing.T) {
	policy := must(agility.PolicyFromYAML(each))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	defer guard.Close()
	var findings []agility.Finding
	check(t, guard.OnFinding(func(finding agility.Finding) { findings = append(findings, finding) }))
	create := func() string {
		t.Helper()
		wire := &keeping{} // and a client for it: one that failed sends nothing more
		client := must(kmipkit.ClientOver(wire, kmipkit.Version21))
		defer client.Close()
		check(t, client.SetRequestHook(guard.Hook()))
		if err := client.Send(context.Background(), aes(256), &kmipkit.CreateResponse{}); err == nil || wire.sent == "" {
			t.Fatalf("not sent: %v", err)
		}
		return wire.sent
	}
	for _, place := range []struct {
		tag               agility.PolicyTag
		namespace, vendor bool
	}{
		{agility.TagApplicationSpecificInformation, true, false},
		{agility.TagVendorAttribute, false, true},
		{agility.TagDescription, false, false},
	} {
		check(t, guard.SetTag(place.tag))
		written := create()
		if must(guard.Tag()) != place.tag || !strings.Contains(written, `"name":"each"`) || !strings.Contains(written, "payments") ||
			strings.Contains(written, agility.TagNamespace) != place.namespace ||
			strings.Contains(written, agility.TagAttribute) != place.vendor {
			t.Fatalf("the mark in %v: %q", place.tag, written)
		}
	}
	if len(findings) != 6 {
		t.Fatalf("findings %v", findings)
	}
	for index, finding := range findings {
		want := agility.Finding{
			Policy: "each", Rule: "warns", Kind: agility.FindingWarned, Enforced: finding.Enforced,
			Operation: uint32(kmipkit.OperationCreate), Message: "Cryptographic Length 256 is discouraged",
		}
		if index%2 == 0 { // What is filled in comes first.
			want.Rule, want.Kind, want.Message = "fills", agility.FindingFilled, finding.Message
		}
		if finding != want || finding.Message == "" {
			t.Fatalf("finding %d: %+v", index, finding)
		}
	}

	// Off: sent as written, and nothing is told.
	check(t, guard.SetMode(agility.ModeOff))
	findings = nil
	if written := create(); must(guard.Mode()) != agility.ModeOff || strings.Contains(written, "each") || strings.Contains(written, "payments") || findings != nil {
		t.Fatalf("off: %q, %v", written, findings)
	}
}

func TestTheRequestOfEachKindOfKey(t *testing.T) {
	policy := must(agility.PolicyFromYAML(`format: 1
name: kinds
recipes:
  pair:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
  secret:
    object_type: Secret Data
    attributes: {Cryptographic Length: 256}
  rotates:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
`))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeEnforce))
	defer guard.Close()
	pair := must(guard.KeyRequest("pair", "signer", kmipkit.Version21)).CreateKeyPair
	for _, half := range []struct {
		attributes *kmipkit.Attributes
		usage      int32
		name       string
	}{
		{pair.PrivateKeyAttributes, 1, "signer"},
		{pair.PublicKeyAttributes, 2, "signer" + agility.PublicSuffix},
	} {
		usage, _ := half.attributes.Get(kmipkit.TagCryptographicUsageMask).AsInteger()
		if name, _ := half.attributes.Name(); usage != half.usage || name != half.name {
			t.Fatalf("a half of the pair: %v", half.attributes)
		}
	}
	secret := must(guard.KeyRequest("secret", "token", kmipkit.Version21))
	if secret.CreateKeyPair != nil || secret.Create.ObjectType != kmipkit.ObjectTypeSecretData {
		t.Fatalf("secret %+v", secret)
	}
	// Rotate Automatic is not in KMIP 2.0.
	if _, err := guard.KeyRequest("rotates", "k", kmipkit.Version20); kindOf(err) != agility.StatusInvalidRequest ||
		!strings.Contains(err.Error(), "Rotate Automatic") {
		t.Fatalf("not in the version: %v", err)
	}
}

func TestAPolicyKeptInAKMS(t *testing.T) {
	s := needServer(t)
	const name = "kept-in-the-kms"
	kms := s.connection(s.port)
	kms.Version, kms.Timeout = kmipkit.Version21, 10*time.Second
	// Any other connection: here JSON over HTTPS, with the certificate from memory.
	https := &kmipkit.Options{
		Host: "localhost", Port: s.https, HTTPS: true, Encoding: kmipkit.EncodingJSON,
		CAFile:         s.file("ca.pem"),
		CertificatePEM: must(os.ReadFile(s.file("client.pem"))),
		KeyPEM:         must(os.ReadFile(s.file("client.key"))),
		Username:       "alice", Password: "secret",
		Version: kmipkit.Version21,
		Credentials: []*kmipkit.Item{kmipkit.Structure(kmipkit.TagCredential,
			kmipkit.Enumeration(kmipkit.TagCredentialType, uint32(kmipkit.CredentialTypeDevice)),
			kmipkit.Structure(kmipkit.TagCredentialValue,
				kmipkit.Text(kmipkit.TagDeviceSerialNumber, "SN-0042")))},
	}
	for _, test := range []struct {
		admin *kmipkit.Options
		kms   agility.Connection
	}{{s.options(nil), kms}, {https, agility.Connection{Options: https}}} {
		client := must(kmipkit.Connect(test.admin))
		check(t, client.Send(context.Background(), &kmipkit.RegisterRequest{
			ObjectType: kmipkit.ObjectTypeOpaqueObject,
			Attributes: kmipkit.NewAttributes().AddName(name, 0),
			Object: kmipkit.Structure(kmipkit.TagOpaqueObject,
				kmipkit.Enumeration(kmipkit.TagOpaqueDataType, uint32(0x80000001)),
				kmipkit.Bytes(kmipkit.TagOpaqueDataValue,
					[]byte(strings.Replace(version(5, "DES"), "payments", name, 1)))),
		}, &kmipkit.RegisterResponse{}))
		client.Close()
		store := must(agility.NewStore(must(agility.SourceKMIP(test.kms, []string{name})), nil))
		guard := must(store.Guard(agility.ModeEnforce))
		if held := must(guard.Policies()); len(held) != 1 || held[0].Name() != name || held[0].Serial() != 5 {
			t.Fatalf("held %v", held)
		}
		guard.Close()
		store.Close()
	}
	if _, err := agility.SourceCentral(agility.Connection{Options: https, Port: 1}); err == nil {
		t.Fatal("two connections in one")
	}
	traced := *https
	traced.Trace = func(kmipkit.Event) {}
	if _, err := agility.SourceCentral(agility.Connection{Options: &traced}); err == nil {
		t.Fatal("a trace nobody calls")
	}
	wrong := *https
	wrong.Credentials = []*kmipkit.Item{kmipkit.Text(kmipkit.TagUsername, "not a credential")}
	if _, err := agility.SourceCentral(agility.Connection{Options: &wrong}); err == nil ||
		!strings.Contains(err.Error(), "connection.credentials") {
		t.Fatalf("not a credential: %v", err)
	}
}

func TestAFunctionGivesEachConnection(t *testing.T) {
	s := needServer(t)
	const name = "asked-each-time"
	client := must(kmipkit.Connect(s.options(nil)))
	check(t, client.Send(context.Background(), &kmipkit.RegisterRequest{
		ObjectType: kmipkit.ObjectTypeOpaqueObject,
		Attributes: kmipkit.NewAttributes().AddName(name, 0),
		Object: kmipkit.Structure(kmipkit.TagOpaqueObject,
			kmipkit.Enumeration(kmipkit.TagOpaqueDataType, uint32(0x80000001)),
			kmipkit.Bytes(kmipkit.TagOpaqueDataValue,
				[]byte(strings.Replace(version(5, "DES"), "payments", name, 1)))),
	}, &kmipkit.RegisterResponse{}))
	client.Close()
	of := func(passphrase kmipkit.SecretText) agility.Connection {
		return agility.Connection{Options: &kmipkit.Options{
			Host: "localhost", Port: s.port, CAFile: s.file("ca.pem"),
			CertificatePEM: must(os.ReadFile(s.file("client.pem"))),
			KeyPEM:         must(os.ReadFile(s.file("client-encrypted.key"))),
			KeyPassphrase:  passphrase,
		}}
	}
	var store *agility.Store
	// What the program has each time: the password, the host and the certificate change.
	turns := []struct {
		connect func() (agility.Connection, error)
		why     string
	}{
		{func() (agility.Connection, error) {
			return agility.Connection{}, errors.New("the vault\x00is closed")
		}, "the function that gives the connection failed: the vault is closed"},
		{func() (agility.Connection, error) { panic("no vault") },
			"the function that gives the connection panicked: no vault"},
		{func() (agility.Connection, error) { return of("of yesterday"), nil }, "cannot connect"},
		{func() (agility.Connection, error) {
			listed := of("kmipkit test passphrase")
			listed.Options.CRLFile = "no-such.crl"
			return listed, nil
		}, "no-such.crl"},
		{func() (agility.Connection, error) { return s.connection(1), nil }, "cannot connect"},
		{func() (agility.Connection, error) { return agility.Connection{Host: "localhost"}, nil },
			"every connection is mutual TLS"},
		{func() (agility.Connection, error) {
			// It would wait for itself.
			for what, use := range map[string]func() error{
				"Refresh":   func() error { _, err := store.Refresh(); return err },
				"Guard":     func() error { _, err := store.Guard(agility.ModeEnforce); return err },
				"CheckWith": func() error { return store.CheckWith("x", s.connection(1)) },
				"OnChange":  func() error { return store.OnChange(nil) },
				"Close":     store.Close,
			} {
				if err := use(); kindOf(err) != agility.StatusInvalidArgument {
					t.Errorf("%s inside: %v", what, err)
				}
			}
			return of("kmipkit test passphrase"), nil
		}, ""},
	}
	calls := 0
	ofNow := func() (agility.Connection, error) {
		calls++
		return turns[calls-1].connect()
	}
	store = must(agility.NewStore(must(agility.SourceKMIPFunc(ofNow, []string{name})), nil))
	defer store.Close()
	if calls != 0 {
		t.Fatal("asked before the first guard")
	}
	for index, turn := range turns {
		guard, err := store.Guard(agility.ModeEnforce)
		if turn.why != "" {
			if kindOf(err) != agility.StatusUnavailable || !strings.Contains(err.Error(), turn.why) {
				t.Fatalf("turn %d: %v", index, err)
			}
		} else if check(t, err); serial(t, guard) != 5 {
			t.Fatalf("turn %d: serial %d", index, serial(t, guard))
		} else {
			guard.Close()
		}
		if calls != index+1 {
			t.Fatalf("turn %d: %d calls", index, calls)
		}
	}
	// A source no store took asks nothing.
	check(t, must(agility.SourceCentralFunc(ofNow)).Close())
	if calls != len(turns) {
		t.Fatalf("%d calls", calls)
	}
	if _, err := agility.SourceCentralFunc(nil); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("no function: %v", err)
	}
}

func TestAStoreClosedWhileItAsksForAConnection(t *testing.T) {
	s := needServer(t)
	central, first := centralAndStore(t, t.TempDir())
	check(t, first.Close())
	var began, ended atomic.Int32
	second := make(chan struct{})
	store := must(agility.NewStore(must(agility.SourceCentralFunc(func() (agility.Connection, error) {
		// The one on which it listens, on a thread of the library.
		if began.Add(1) == 2 {
			close(second)
			time.Sleep(300 * time.Millisecond)
		}
		ended.Add(1)
		return s.connection(central.Port()), nil
	})), nil))
	must(store.Guard(agility.ModeEnforce)).Close()
	select {
	case <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("not asked again")
	}
	if ended.Load() != 1 {
		t.Fatal("it did not wait")
	}
	check(t, store.Close())
	if ended.Load() != 2 {
		t.Fatal("closed while it runs")
	}
	time.Sleep(100 * time.Millisecond)
	if began.Load() != 2 {
		t.Fatal("asked once closed")
	}
}

func TestEachChangeOfAFolderAndWhatAFloorRefuses(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	floor := must(agility.PolicyFromYAML(
		"format: 1\nname: floor\nrules:\n  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n"))
	defer floor.Close()
	store := must(agility.NewStore(must(agility.SourceFolder(folder)),
		&agility.StoreOptions{Floor: floor, WhenUnavailable: agility.RefuseAll}))
	defer store.Close()
	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	var found []agility.FindingKind
	check(t, guard.OnFinding(func(finding agility.Finding) { found = append(found, finding.Kind) }))
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()
	refreshed := func(kind agility.ChangeKind, says string) {
		t.Helper()
		changes := must(store.Refresh())
		if len(changes) != 1 || changes[0].Kind != kind || !strings.Contains(changes[0].Message, says) {
			t.Fatalf("expected %v: %v", kind, changes)
		}
	}

	write(t, folder, "format: 1\nname: payments\nserial: 2\nrecipes:\n  old:\n    object_type: Symmetric Key\n"+
		"    attributes: {Cryptographic Algorithm: RC4}\n")
	refreshed(agility.ChangeInvalid, "floor/no-rc4")
	write(t, folder, "format: 1\nname: payments\nserial: 3\ndeprecated: true\n")
	refreshed(agility.ChangeDeprecated, "")
	stored := must(store.Policies())
	if len(stored) != 1 || !stored[0].Policy.Deprecated() {
		t.Fatalf("stored %v", stored)
	}
	write(t, folder, version(4, "DES"))
	refreshed(agility.ChangeApplied, "")

	// Without its policy, the guard refuses every request.
	check(t, os.Remove(filepath.Join(folder, "payments.yaml")))
	refreshed(agility.ChangeUnavailable, "refuse every request")
	err := client.Send(context.Background(), aes(256), &kmipkit.CreateResponse{})
	if err == nil || !strings.Contains(err.Error(), "the policies cannot be had") ||
		!reflect.DeepEqual(found, []agility.FindingKind{agility.FindingUnavailable}) {
		t.Fatalf("not refused: %v, %v", err, found)
	}
	write(t, folder, version(4, "DES"))
	refreshed(agility.ChangeAvailable, "")
	check(t, client.Send(context.Background(), aes(256), &kmipkit.CreateResponse{}))
}

func TestSignedPoliciesOfACentralServer(t *testing.T) {
	s := needServer(t)
	private, public := keyPair(t)
	signing := must(agility.SigningKeyFromPEM(private))
	defer signing.Close()
	trusted := []*agility.TrustedKey{must(agility.TrustedKeyFromPEM(public))}
	defer trusted[0].Close()
	folder, elsewhere := t.TempDir(), t.TempDir()
	clients, state := filepath.Join(elsewhere, "who.yaml"), filepath.Join(elsewhere, "state")
	give := func(names string) {
		check(t, os.WriteFile(clients, []byte("format: 1\nclients:\n  - cn: client\n    policies: ["+names+"]\n"), 0o600))
	}
	write(t, folder, must(signing.Sign(version(1, "DES"))))
	other := must(signing.Sign("format: 1\nname: other\n"))
	check(t, os.WriteFile(filepath.Join(folder, "other.yaml"), []byte(other), 0o600))
	unsigned := filepath.Join(folder, "unsigned.yaml")
	check(t, os.WriteFile(unsigned, []byte("format: 1\nname: unsigned\n"), 0o600))
	give("other, payments")
	if mistakes := must(agility.Validate(folder, clients, trusted, "")); len(mistakes) != 1 || !strings.Contains(mistakes[0], "unsigned.yaml") {
		t.Fatalf("mistakes %q", mistakes)
	}

	central := must(agility.StartCentral(&agility.CentralOptions{
		Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"), CAFile: s.file("ca.pem"),
		Address: "127.0.0.1:0", Every: time.Hour, SignedBy: trusted, Clients: clients, State: state,
	}))
	defer central.Close()
	if status := must(central.Status()); !strings.Contains(status, "unsigned.yaml") {
		t.Fatalf("published without a signature: %s", status)
	}
	for _, want := range []struct {
		signedBy []*agility.TrustedKey
		kind     agility.ChangeKind
		left     int
	}{{nil, agility.ChangeWithdrawn, 1}, {trusted, agility.ChangeKept, 2}} {
		give("other, payments")
		must(central.Refresh())
		store := must(agility.NewStore(must(agility.SourceCentral(s.connection(central.Port()))),
			&agility.StoreOptions{SignedBy: want.signedBy}))
		guard := must(store.Guard(agility.ModeEnforce))
		told := make(chan agility.Change, 8)
		check(t, store.OnChange(func(change agility.Change) { told <- change }))
		give("payments")
		must(central.Refresh())
		must(store.Refresh()) // Told by the server, or read now: once either way.
		select {
		case change := <-told:
			if change.Policy != "other" || change.Kind != want.kind {
				t.Fatalf("expected %v: %v", want.kind, change)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("nothing told")
		}
		if held := must(guard.Policies()); len(held) != want.left {
			t.Fatalf("held %v", held)
		}
		check(t, guard.Close())
		check(t, store.Close())
	}

	// A signed file is written again with its key, not without.
	if _, err := agility.Deprecate(folder, "payments", nil); kindOf(err) != agility.StatusFailed {
		t.Fatalf("deprecated without its key: %v", err)
	}
	for _, change := range []func(string, string, *agility.SigningKey) (string, error){agility.Deprecate, agility.Restore} {
		must(change(folder, "payments", signing))
		if pushed := must(central.Refresh()); !reflect.DeepEqual(pushed, []string{"payments"}) {
			t.Fatalf("pushed %v", pushed)
		}
	}

	// The state knows a later serial than the file.
	check(t, central.Close())
	check(t, os.Remove(unsigned))
	write(t, folder, must(signing.Sign(version(1, "DES"))))
	if mistakes := must(agility.Validate(folder, clients, trusted, state)); len(mistakes) != 1 || !strings.Contains(mistakes[0], "serial 1 is not above 3") {
		t.Fatalf("mistakes %q", mistakes)
	}
}

// What a listener panics with is logged, and the request goes on.
func TestCommonAgilityListenerWithTimesOfZero(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	write(t, folder, version(1, "DES"))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"), []byte("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"), 0o600))
	central := must(agility.StartCentral(&agility.CentralOptions{
		Folder: folder, CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"), CAFile: s.file("ca.pem"),
		Address: "127.0.0.1:0", Timeout: 0, MessageTimeout: 0, AcceptTimeout: 0,
	}))
	defer central.Close()
	store := must(agility.NewStore(must(agility.SourceCentral(s.connection(central.Port()))), nil))
	defer store.Close()
	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	if serial(t, guard) != 1 {
		t.Fatal(serial(t, guard))
	}
}

func TestCommonAgilityListenerThatThrows(t *testing.T) {
	s := needServer(t)
	policy := must(agility.PolicyFromYAML(policyText))
	defer policy.Close()
	guard := must(agility.NewGuard(policy, agility.ModeWarn))
	defer guard.Close()
	client := must(kmipkit.Connect(s.options(guard.Hook())))
	defer client.Close()

	var lines bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lines, nil)))
	defer slog.SetDefault(before)
	check(t, guard.OnFinding(func(agility.Finding) { panic("of the listener") }))
	check(t, client.Send(context.Background(), aes(128), &kmipkit.CreateResponse{}))
	for _, text := range []string{"a listener of findings failed; the request goes on", "of the listener", "kmipkit-agility"} {
		if !strings.Contains(lines.String(), text) {
			t.Fatalf("no %q in: %s", text, lines.String())
		}
	}
}
