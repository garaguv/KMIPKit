package main

// Where the policies of the package of crypto-agility are kept: in the KMS, in
// a folder and signed, and in a central server that this program starts on its
// own machine, with a certificate made here, and stops when the check ends.
// What is kept in the KMS has the prefix of the run, and is destroyed.
//
// The counterpart of verifications/runners/rust/src/checks/policy_places.rs.

import (
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// policyWait is how long a check waits for what goes through a connection of
// its own.
const policyWait = 60 * time.Second

func policyPlaces(s *session) {
	// [agility-store/a-policy-kept-in-the-kms-and-its-new]
	// A policy that is kept in the KMS is read from there by its name, and so is the one that takes
	// its place: each makes the keys it says.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="OpaqueObject"/>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <OpaqueObject>
	//       <OpaqueDataType type="Enumeration" value="0x80000001"/>
	//       <OpaqueDataValue type="ByteString" value="(bytes)"/>
	//     </OpaqueObject>
	//   </RequestPayload>
	s.ours(areaStore, "Store: a policy kept in the KMS, and its new version", "an Opaque Object, found by its Name",
		"Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); Destroy; Register "+
			"(the new version); Locate and Get; Create (AES-256)",
		policyInTheKMS)
	// [agility-store/signed-policies-only]
	// Only policies signed by who may are taken: one that was changed without the key is refused,
	// and so is one older than the last.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="128"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaStore, "Store: signed policies only",
		"a folder; one changed without the key, and an older one, are refused",
		"Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
		policySigned)
	// [agility-store/the-policies-of-policy-are-signed]
	// The policies of --policy are signed with a key of --policy-signers.
	// No message here: nothing is sent.
	s.checkIf(areaStore, "Store: the policies of --policy are signed", "with a key of --policy-signers", "nothing",
		[]string{"--policy", "--policy-signers"}, policySignedByTheUser)
	// [agility-central/a-policy-and-its-new-version-reach]
	// A program that takes its policies from a central server makes its keys as they say, and as
	// the new version says when the server sends it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="128"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaCentral, "Central: a policy and its new version reach the program",
		"a central server on this machine, which pushes the version",
		"Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the central server is "+
			"not the KMS",
		centralPushes)
	// [agility-central/what-the-kms-of-a-program-can-make]
	// The central server asks the program what its KMS can make, and has the answer for each
	// recipe.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryOperations"/>
	//     <QueryFunction type="Enumeration" value="QueryObjects"/>
	//     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//   </RequestPayload>
	s.ours(areaCentral, "Central: what the KMS of a program can make",
		"asked by a central server on this machine",
		"Query, sent by the program when the central server asks it", centralAsks)
}

// policyVersion is the policy of the checks, with a name and a number of
// version.
func policyVersion(name string, serial, length int32) string {
	return strings.Replace(policyText(length), "name: interop", fmt.Sprintf("name: %s\nserial: %d", name, serial), 1)
}

func (s *session) write(path, text string) bool {
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return s.failFile(err)
	}
	return true
}

// storeOf is a store and a guard of it, closed when the check ends. Without
// options, a folder and the KMS are read again only when the check says.
func (s *session) storeOf(source *agility.Source, options *agility.StoreOptions) (*agility.Store, *agility.Guard, bool) {
	store, err := agility.NewStore(source, options)
	if !s.settlePolicy("the store", err) {
		return nil, nil, false
	}
	s.keep(func() { store.Close() })
	guard, err := store.Guard(agility.ModeEnforce)
	if !s.settlePolicy("the store", err) {
		return nil, nil, false
	}
	s.keep(func() { guard.Close() })
	return store, guard, true
}

// keyOf makes a key of the recipe dek, which must have length bits.
func (s *session) keyOf(guard *agility.Guard, length int32) bool {
	made, ok := s.makeByRecipe(guard, "dek", s.newName())
	return ok && s.expectLength(made.UniqueIdentifier.Text, length)
}

// refreshed reads the store again: the one policy that changed ends so.
func (s *session) refreshed(store *agility.Store, expected agility.ChangeKind) bool {
	changes, err := store.Refresh()
	return s.settlePolicy("the store", err) && s.expectChange(changes, expected)
}

func (s *session) expectChange(changes []agility.Change, expected agility.ChangeKind) bool {
	return s.ensure(len(changes) == 1 && changes[0].Kind == expected, "the store says %+v, not %v", changes, expected)
}

// ownConnection is what the package connects with by itself, as the check
// does. It has profiles of its own, so that of --profile is loaded there too.
func (s *session) ownConnection() (agility.Connection, bool) {
	if path := option("profile"); path != "" {
		if !s.settlePolicy("the profile", agility.LoadProfileFile(path)) {
			return agility.Connection{}, false
		}
	}
	return agility.Connection{Options: s.options()}, true
}

// ---- In the KMS ---------------------------------------------------------------

func policyInTheKMS(s *session) bool {
	name := s.newName()
	first, ok := s.publishPolicy(name, policyVersion(name, 1, 128))
	if !ok {
		return false
	}
	connection, ok := s.ownConnection()
	if !ok {
		return false
	}
	source, err := agility.SourceKMIP(connection, []string{name})
	if !s.settlePolicy("the store", err) {
		return false
	}
	store, guard, ok := s.storeOf(source, nil)
	if !ok || !s.guarded(guard, func(s *session) bool { return s.keyOf(guard, 128) }) ||
		// A name is of one object: the old one goes before.
		!s.send("Destroy", kmipkit.NewDestroyRequest(kmipkit.TextID(first)), &kmipkit.DestroyResponse{}) {
		return false
	}
	_, ok = s.publishPolicy(name, policyVersion(name, 2, 256))
	return ok && s.refreshed(store, agility.ChangeApplied) &&
		s.guarded(guard, func(s *session) bool { return s.keyOf(guard, 256) })
}

// publishPolicy keeps a policy in the server under exactly this name.
func (s *session) publishPolicy(name, text string) (string, bool) {
	object := kmipkit.Structure(kmipkit.TagOpaqueObject,
		// Of a vendor, since KMIP defines none.
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, attributeOpaqueDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, []byte(text)))
	kept := &kmipkit.RegisterResponse{}
	ok := s.send("Register a policy", kmipkit.NewRegisterRequest(object, kmipkit.WithName(name)), kept)
	s.track(kept.UniqueIdentifier.Text)
	return kept.UniqueIdentifier.Text, ok
}

// ---- Signed ---------------------------------------------------------------------

// pemOf is something in PEM, as the standard library encodes it.
func pemOf(kind string, der []byte, err error) ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), err
}

func privateKeyPEM(key crypto.PrivateKey) ([]byte, error) {
	der, err := stdx509.MarshalPKCS8PrivateKey(key)
	return pemOf("PRIVATE KEY", der, err)
}

func policySigned(s *session) bool {
	folder, ok := s.folder()
	if !ok {
		return false
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if !s.localOK(err == nil) {
		return false
	}
	secret, err := privateKeyPEM(private)
	if !s.localOK(err == nil) {
		return false
	}
	der, err := stdx509.MarshalPKIXPublicKey(public)
	known, err := pemOf("PUBLIC KEY", der, err)
	if !s.localOK(err == nil) {
		return false
	}
	key, err := agility.SigningKeyFromPEM(secret)
	if !s.settlePolicy("the key that signs", err) {
		return false
	}
	defer key.Close()
	trusted, err := agility.TrustedKeyFromPEM(known)
	if !s.settlePolicy("the key trusted", err) {
		return false
	}
	defer trusted.Close()
	first, err := key.Sign(policyVersion("interop", 1, 128))
	if !s.settlePolicy("signing the policy", err) {
		return false
	}
	second, err := key.Sign(policyVersion("interop", 2, 256))
	if !s.settlePolicy("signing the policy", err) {
		return false
	}
	file := filepath.Join(folder, "interop.yaml")
	if !s.write(file, first) {
		return false
	}
	source, err := agility.SourceFolder(folder)
	if !s.settlePolicy("the store", err) {
		return false
	}
	store, guard, ok := s.storeOf(source, &agility.StoreOptions{SignedBy: []*agility.TrustedKey{trusted}})
	return ok && s.guarded(guard, func(s *session) bool {
		return s.keyOf(guard, 128) &&
			// Changed by someone who has not the key.
			s.write(file, strings.Replace(first, "at_least: 128", "at_least: 64", 1)) &&
			s.refreshed(store, agility.ChangeInvalid) &&
			s.write(file, second) && s.refreshed(store, agility.ChangeApplied) && s.keyOf(guard, 256) &&
			// The first one again: well signed, and older.
			s.write(file, first) && s.refreshed(store, agility.ChangeInvalid) && s.keyOf(guard, 256)
	})
}

func policySignedByTheUser(s *session) bool {
	const begin = "-----BEGIN PUBLIC KEY-----"
	text, err := os.ReadFile(option("policy-signers"))
	if err != nil {
		return s.failFile(err)
	}
	var signers []*agility.TrustedKey
	for _, key := range strings.Split(string(text), begin)[1:] {
		signer, err := agility.TrustedKeyFromPEM([]byte(begin + key))
		if !s.settlePolicy("a key of --policy-signers", err) {
			return false
		}
		defer signer.Close()
		signers = append(signers, signer)
	}
	path := option("policy")
	if folder, err := os.Stat(path); err != nil || !folder.IsDir() {
		text, err := os.ReadFile(path)
		if err != nil {
			return s.failFile(err)
		}
		policy, err := agility.PolicyFromSignedYAML(string(text), signers)
		if err == nil {
			policy.Close()
		}
		return s.settlePolicy("the policy", err)
	}
	// None signs nothing: a store that asks for no signature is not this check.
	if !s.ensure(len(signers) > 0, "--policy-signers has no public key") {
		return false
	}
	source, err := agility.SourceFolder(path)
	if !s.settlePolicy("the policies", err) {
		return false
	}
	store, _, ok := s.storeOf(source, &agility.StoreOptions{SignedBy: signers})
	if !ok {
		return false
	}
	policies, err := store.Policies()
	for _, one := range policies {
		one.Policy.Close()
	}
	s.note("%d policies", len(policies))
	return s.settlePolicy("the policies", err)
}

// ---- The central server --------------------------------------------------------------

// centralServer is a central server of this program, on its own machine, and a
// store that listens to it.
type centralServer struct {
	server  *agility.CentralServer
	store   *agility.Store
	guard   *agility.Guard
	changes chan agility.Change
}

// ofThisMachine is a certificate of this machine alone (127.0.0.1) and its
// key, in PEM: its own authority, for a server and a client that this program
// starts.
func ofThisMachine() (certificate, key []byte, err error) {
	pair, err := stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &stdx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, pair.Public(), pair)
	if err != nil {
		return nil, nil, err
	}
	key, err = privateKeyPEM(pair)
	if err != nil {
		return nil, nil, err
	}
	certificate, err = pemOf("CERTIFICATE", der, nil)
	return certificate, key, err
}

func (s *session) startCentral(folder string) (*centralServer, bool) {
	if !s.write(filepath.Join(folder, "clients.yaml"),
		"format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n") {
		return nil, false
	}
	certificate, key, err := ofThisMachine()
	if !s.localOK(err == nil) {
		return nil, false
	}
	server, err := agility.StartCentral(&agility.CentralOptions{
		Folder:         folder,
		CertificatePEM: certificate,
		KeyPEM:         key,
		CAPEM:          certificate,
		Address:        "127.0.0.1:0",
		Every:          200 * time.Millisecond,
	})
	if !s.settlePolicy("the central server", err) {
		return nil, false
	}
	s.keep(func() { server.Close() })
	source, err := agility.SourceCentral(agility.Connection{Options: &kmipkit.Options{
		Host: "127.0.0.1", Port: server.Port(), CAPEM: certificate, CertificatePEM: certificate, KeyPEM: key,
	}})
	if !s.settlePolicy("the store of the central server", err) {
		return nil, false
	}
	store, guard, ok := s.storeOf(source, nil)
	if !ok {
		return nil, false
	}
	// Set after the first version, which is no change.
	changes := make(chan agility.Change, 16)
	if !s.settlePolicy("the listener", store.OnChange(func(change agility.Change) {
		select {
		case changes <- change:
		default: // The check has what it waits for.
		}
	})) {
		return nil, false
	}
	return &centralServer{server, store, guard, changes},
		s.waitForCentral(server, "the program does not listen to the central server",
			func(client agility.ClientReport) bool { return client.Listening })
}

// waitForCentral waits until the server says it of one of its clients.
func (s *session) waitForCentral(server *agility.CentralServer, why string, is func(agility.ClientReport) bool) bool {
	for until := time.Now().Add(policyWait); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		clients, err := server.Clients()
		if !s.settlePolicy("the central server", err) {
			return false
		}
		if slices.ContainsFunc(clients, is) {
			return true
		}
	}
	return s.failWrong("%s", why)
}

func centralPushes(s *session) bool {
	folder, ok := s.folder()
	if !ok {
		return false
	}
	file := filepath.Join(folder, "interop.yaml")
	if !s.write(file, policyVersion("interop", 1, 128)) {
		return false
	}
	central, ok := s.startCentral(folder)
	return ok && s.guarded(central.guard, func(s *session) bool {
		// Whole at once: the server reads the folder by itself.
		next := filepath.Join(folder, ".interop.yaml.new")
		if !s.keyOf(central.guard, 128) || !s.write(next, policyVersion("interop", 2, 256)) {
			return false
		}
		if err := os.Rename(next, file); err != nil {
			return s.failFile(err)
		}
		select {
		case change := <-central.changes:
			return s.expectChange([]agility.Change{change}, agility.ChangeApplied) && s.keyOf(central.guard, 256)
		case <-time.After(policyWait):
			return s.failWrong("the new version did not arrive")
		}
	}) && s.waitForCentral(central.server, "the central server has no answer of the program",
		func(client agility.ClientReport) bool {
			return slices.ContainsFunc(client.Deliveries, func(delivery agility.Delivery) bool {
				return delivery.Answer == agility.DeliveryApplied
			})
		})
}

func centralAsks(s *session) bool {
	folder, ok := s.folder()
	if !ok || !s.write(filepath.Join(folder, "interop.yaml"), policyVersion("interop", 1, 256)) {
		return false
	}
	central, ok := s.startCentral(folder)
	if !ok {
		return false
	}
	connection, ok := s.ownConnection()
	if !ok || !s.settlePolicy("the connection of the program", central.store.CheckWith("this server", connection)) {
		return false
	}
	answers, err := central.server.Check(policyVersion("next", 1, 256), "*", policyWait)
	if !s.settlePolicy("the question", err) || !s.ensure(len(answers) == 1, "%d programs answer", len(answers)) {
		return false
	}
	outcome := answers[0].Outcome
	if !s.ensure(outcome.State == agility.CheckDone, "the program answers %s: %s", outcome.State, outcome.Why) ||
		!s.ensure(len(outcome.Connections) == 1, "%d connections answer", len(outcome.Connections)) {
		return false
	}
	check := outcome.Connections[0]
	if !s.ensure(check.Report != nil, "the Query of the program: %s", check.Failure) {
		return false
	}
	for _, recipe := range check.Report.Recipes {
		s.note("%s: %s (%s)", recipe.Recipe, recipe.Can, recipe.Why)
	}
	// What it says of each is compared with the server in the row "Policy:
	// whether the server can make its keys".
	return s.ensure(len(check.Report.Recipes) == 3, "it answers for %d recipes, not 3", len(check.Report.Recipes))
}
