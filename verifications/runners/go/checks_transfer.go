package main

// Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
// to a second server (docs/transfer.md). What moves is only what the check
// made, and its copies are destroyed in both servers.
//
// The counterpart of verifications/runners/rust/src/checks/transfer.rs.

import (
	"bytes"
	"crypto/rand"
	stdx509 "crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// cloudKEK is a key identifier as those of Azure. It is only written in the
// file.
const cloudKEK = "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef"

func checksTransfer(s *session) {
	clouds(s)
	transferWithin(s)
	transferToAnother(s)
}

// ---- A key for a cloud ------------------------------------------------------------

func clouds(s *session) {
	for _, one := range []struct {
		row   string
		cloud kmipkit.Cloud
	}{
		{"Cloud: an AES key for AWS", kmipkit.CloudAWS},
		{"Cloud: an AES key for Google", kmipkit.CloudGoogle},
	} {
		// [transfer-cloud/aes]
		// The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the cloud,
		// and has the same bytes. No cloud is called.
		// It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
		// It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
		//   <Operation type="Enumeration" value="Get"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyWrappingSpecification>
		//       <WrappingMethod type="Enumeration" value="Encrypt"/>
		//       <EncryptionKeyInformation>
		//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//         <CryptographicParameters>
		//           <PaddingMethod type="Enumeration" value="OAEP"/>
		//           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//           <MaskGenerator type="Enumeration" value="MGF1"/>
		//           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
		//         </CryptographicParameters>
		//       </EncryptionKeyInformation>
		//       <EncodingOption type="Enumeration" value="NoEncoding"/>
		//     </KeyWrappingSpecification>
		//   </RequestPayload>
		s.checkIf(areaCloud, one.row, "AES-256, RSA-OAEP with SHA-256",
			"Register; Activate; Register the key of the cloud; Get (wrapped with it)",
			[]string{"Get", "Register"}, func(s *session) bool {
				key, ok := s.randomKey()
				if !ok {
					return false
				}
				id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, key, cipherUsage)
				if !ok {
					return false
				}
				opened, ok := s.forCloud(id, one.cloud, true)
				return ok && (opened == nil || s.sameKey(opened, key))
			})
	}
	for _, one := range []struct {
		row   string
		cloud kmipkit.Cloud
		how   string
	}{
		{"Cloud: a private key for AWS", kmipkit.CloudAWS, "RSA AES key wrap with SHA-256"},
		{"Cloud: a private key for Azure", kmipkit.CloudAzure, "RSA AES key wrap with SHA-1"},
		{"Cloud: a private key for Google", kmipkit.CloudGoogle, "RSA AES key wrap with SHA-256"},
	} {
		for _, kind := range []struct {
			name      string
			algorithm kmipkit.CryptographicAlgorithm
			bits      int32
		}{
			{"RSA-2048", kmipkit.CryptographicAlgorithmRSA, 2048},
			{"EC P-256", kmipkit.CryptographicAlgorithmEC, 256},
		} {
			// [transfer-cloud/private]
			// The private key goes wrapped by an AES key, and that one by the key of the cloud:
			// OpenSSL opens both, and has the key. No cloud is called.
			// It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
			// SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
			// Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
			// private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
			// It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap
			// with SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
			//   <Operation type="Enumeration" value="Get"/>
			//   <RequestPayload>
			//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
			//     <KeyWrappingSpecification>
			//       <WrappingMethod type="Enumeration" value="Encrypt"/>
			//       <EncryptionKeyInformation>
			//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
			//         <CryptographicParameters>
			//           <PaddingMethod type="Enumeration" value="OAEP"/>
			//           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
			//           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
			//           <MaskGenerator type="Enumeration" value="MGF1"/>
			//           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
			//         </CryptographicParameters>
			//       </EncryptionKeyInformation>
			//       <EncodingOption type="Enumeration" value="NoEncoding"/>
			//     </KeyWrappingSpecification>
			//   </RequestPayload>
			s.checkIf(areaCloud, one.row, kind.name+", "+one.how,
				"Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get "+
					"(the pair's private key wrapped with the AES key, and that one with the cloud's)",
				[]string{"Create Key Pair", "Get", "Register"}, func(s *session) bool {
					key, ok := s.platformSigner(kind.algorithm, kind.bits)
					if !ok {
						return false
					}
					der, err := stdx509.MarshalPKIXPublicKey(key.Public())
					if !s.localOK(err == nil) {
						return false
					}
					opened, ok := s.forCloud(key.PrivateKeyID().Text, one.cloud, false)
					if !ok || opened == nil {
						return ok
					}
					private := s.localPrivateKeyFromDER(opened)
					return s.ensure(private != nil, "what was wrapped is not a key in PKCS#8") &&
						s.ensure(localKeysEqual(private, s.localPublicKeyFromDER(der)),
							"what was wrapped is not the private key of the pair")
				})
		}
	}
}

// forCloud has the server wrap a key for a cloud, and opens it as that cloud
// does; nil with the key of a real one (--cloud-key), that nobody here opens.
func (s *session) forCloud(id string, cloud kmipkit.Cloud, direct bool) ([]byte, bool) {
	public := localCloudKey()
	theirs := option("cloud-key")
	if theirs != "" {
		der, err := os.ReadFile(theirs)
		if err != nil {
			return nil, s.failFile(err)
		}
		if block, _ := pem.Decode(der); block != nil {
			der = block.Bytes
		}
		if public = s.localPublicKeyFromDER(der); !s.localOK(public != nil) {
			return nil, false
		}
		if cloud == kmipkit.CloudGoogle && localKeyBits(public) < 3072 {
			return nil, s.failNotRun("Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key " +
				"has fewer")
		}
	}
	der, ok := localPublicKeyToDER(public)
	if !s.localOK(ok) || s.connection() == nil {
		return nil, false
	}
	kek, hash := "", kmipkit.HashingAlgorithmSHA256
	if cloud == kmipkit.CloudAzure {
		kek, hash = cloudKEK, kmipkit.HashingAlgorithmSHA1
	}
	wrapped, err := kmipkit.BYOKWrap(s.client, kmipkit.TextID(id), cloud, der, kek)
	if !s.settle("Wrap the key for the cloud", err) {
		return nil, false
	}
	if cloud == kmipkit.CloudAzure {
		if wrapped, err = azureCiphertext(wrapped); err != nil {
			return nil, s.failWrong("%v", err)
		}
	}
	first := (localKeyBits(public) + 7) / 8
	if !s.ensure(direct && len(wrapped) == first || !direct && len(wrapped) > first,
		"%d bytes, with a wrapping key of %d: not that form", len(wrapped), first) {
		return nil, false
	}
	if theirs != "" {
		s.note("wrapped with the key of --cloud-key: only its form was looked at")
		return nil, true
	}
	key, ok := localRSADecrypt(public, hash, wrapped[:first])
	if !s.ensure(ok, "the private key of the cloud does not open it") || direct {
		return key, ok
	}
	if !s.ensure(len(key) == 32, "the key in the middle has %d bytes, not 32", len(key)) {
		return nil, false
	}
	opened, ok := localAESUnwrap(key, wrapped[first:], true)
	return opened, s.ensure(ok, "the key in the middle does not open the private key")
}

// azureCiphertext is what the file of Azure has wrapped.
func azureCiphertext(file []byte) ([]byte, error) {
	_, rest, found := strings.Cut(string(file), `"ciphertext": "`)
	text, _, ended := strings.Cut(rest, `"`)
	if !found || !ended {
		return nil, fmt.Errorf("the file for Azure has no ciphertext")
	}
	bytes, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("the ciphertext of the file for Azure is not base64url")
	}
	return bytes, nil
}

func (s *session) randomKey() ([]byte, bool) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	return key, s.localOK(err == nil)
}

func (s *session) sameKey(got, expected []byte) bool {
	return s.ensure(bytes.Equal(got, expected), "it is not the same key")
}

// ---- Moving -------------------------------------------------------------------------

// secondServer is the server the keys go to, and what the check made there.
type secondServer struct {
	client *kmipkit.Client
	made   []string
}

// moved moves ids from the server of the run to target, and notes in it what it
// has of them, whatever happens after.
func (s *session) moved(target *secondServer, folder string, ids []string,
	options kmipkit.TransferOptions) (*kmipkit.TransferReport, bool) {
	if s.connection() == nil {
		return nil, false
	}
	// As docs/transfer.md says: with a Digest that is not of the key, only its
	// use says that it is the same.
	options.CheckUse = encrypts(s.client) && encrypts(target.client)
	options.Only = ids
	// A target may remember what other runs had, by the name of the source.
	report, err := kmipkit.Transfer(s.client, target.client, filepath.Base(folder),
		filepath.Join(folder, "journal"), &options)
	if !s.settle("Move the objects", err) {
		return nil, false
	}
	for _, object := range report.Objects {
		if object.Outcome != kmipkit.TransferAlreadyThere && object.TargetID != "" {
			target.made = append(target.made, object.TargetID)
		}
	}
	for _, object := range report.Objects {
		for _, what := range object.NotCompared {
			if strings.HasPrefix(what, "Digest: it is another") {
				s.note("%s", what)
			}
		}
	}
	if !s.ensure(report.Stopped == "", "the transfer stopped: %s", report.Stopped) {
		return nil, false
	}
	for _, object := range report.Objects {
		if object.Outcome == kmipkit.TransferNotMoved || object.Outcome == kmipkit.TransferDiffers {
			return nil, s.failWrong("the %s is %s: %s", orElse(object.ObjectType, "object"), object.Outcome,
				orElse(object.Reason, "it does not say why"))
		}
	}
	return report, s.ensure(len(report.Objects) == len(ids), "%d objects, of %d", len(report.Objects), len(ids))
}

func orElse(text, other string) string {
	if text == "" {
		return other
	}
	return text
}

// encrypts is whether the server encrypts and decrypts, for its keys to be
// used; if it does not say what it does, it is tried.
func encrypts(client *kmipkit.Client) bool {
	says, err := client.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}})
	return err != nil || slices.Contains(says.Operations, kmipkit.OperationEncrypt) &&
		slices.Contains(says.Operations, kmipkit.OperationDecrypt)
}

// inTarget is the identifier in the target of what was moved, by that of the
// source.
func (s *session) inTarget(report *kmipkit.TransferReport, id string) (string, bool) {
	for _, object := range report.Objects {
		if object.SourceID == id && object.TargetID != "" {
			return object.TargetID, true
		}
	}
	return "", s.failWrong("the report does not say where the key is")
}

// ---- Within the server ------------------------------------------------------------------

func transferWithin(s *session) {
	// [transfer-servers/a-key-within-the-server]
	// A key is copied in the same server, and the copy has the same bytes.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaServers, "Transfer: a key, within the server", "AES-256, in clear, with Register",
		"Create; Activate; Get; Register; Get of the copy", []string{"Get", "Register"}, keyWithin)
	// [transfer-servers/a-rehearsal-writes-nothing]
	// A rehearsal says that the key would be moved, and writes nothing in the server or on the
	// disk.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaServers, "Transfer: a rehearsal writes nothing", "AES-256, within the server",
		"Create; Activate; Locate by its name; the rehearsal; Locate again",
		[]string{"Get", "Locate", "Register"}, rehearsal)
}

// another is another connection to the server of the run, closed when the check
// ends.
func (s *session) another() (*secondServer, bool) {
	client, err := connect(s.config.transport, s.config.version, s.way, reach{})
	if !s.settle("Connect again", err) {
		return nil, false
	}
	s.keep(func() { client.Close() })
	return &secondServer{client: client}, true
}

func (s *session) trackAll(ids []string) {
	for _, id := range ids {
		s.track(id)
	}
}

func keyWithin(s *session) bool {
	// Without a name: the copy would have it too, and in a server no two objects
	// have the same one.
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage)}, created) {
		return false
	}
	key := created.UniqueIdentifier.Text
	s.track(key)
	if !s.activate(key) {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	target, ok := s.another()
	if !ok {
		return false
	}
	report, ok := s.moved(target, folder, []string{key},
		kmipkit.TransferOptions{AllowClearMaterial: true, RegisterOnly: true})
	s.trackAll(target.made)
	if !ok {
		return false
	}
	copied, ok := s.inTarget(report, key)
	if !ok {
		return false
	}
	bytes, ok := s.getBytes(key)
	if !ok {
		return false
	}
	got, ok := s.getBytes(copied)
	return ok && s.sameKey(got, bytes)
}

// objectsNamed are the identifiers of the objects with this Name.
func (s *session) objectsNamed(name string) ([]string, bool) {
	found, ok := s.locate(named(name), nil, nil)
	var ids []string
	for _, id := range found.UniqueIdentifiers {
		ids = append(ids, id.Text)
	}
	return ids, ok
}

func rehearsal(s *session) bool {
	name := s.newName()
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage).AddName(name, 0)},
		created) {
		return false
	}
	key := created.UniqueIdentifier.Text
	s.track(key)
	if !s.activate(key) {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	before, ok := s.objectsNamed(name)
	if !ok {
		return false
	}
	target, ok := s.another()
	if !ok {
		return false
	}
	report, ok := s.moved(target, folder, []string{key},
		kmipkit.TransferOptions{AllowClearMaterial: true, DryRun: true})
	s.trackAll(target.made)
	if !ok || !s.ensure(report.Objects[0].Outcome == kmipkit.TransferWouldMove && len(target.made) == 0,
		"the key is %s", report.Objects[0].Outcome) {
		return false
	}
	if _, err := os.Stat(filepath.Join(folder, "journal")); !s.ensure(os.IsNotExist(err),
		"the rehearsal wrote the journal") {
		return false
	}
	after, ok := s.objectsNamed(name)
	return ok && s.ensure(slices.Equal(before, []string{key}) && slices.Equal(after, before),
		"%d objects with that name before the rehearsal, and %d after it", len(before), len(after))
}

// ---- To another server --------------------------------------------------------------------

// connectSecond connects to the server of --to-host, in the newest version it
// speaks.
func connectSecond(w way) (*kmipkit.Client, error) {
	options := &kmipkit.Options{
		Host:   option("to-host"),
		Port:   portOption("to-port", 5696),
		CAFile: option("to-ca"),
	}
	if option("to-cert") != "" && option("to-key") != "" {
		options.CertificateFile, options.KeyFile = option("to-cert"), option("to-key")
	}
	if profile, _ := secondProfile(); w == wayFlexible {
		options.Profile = profile
	}
	return kmipkit.Connect(options)
}

// withSecond does body with the second server, and destroys there what was
// made, also after a failure.
func withSecond(body func(*session, *secondServer) bool) checkBody {
	return func(s *session) bool {
		client, err := connectSecond(s.way)
		if err != nil {
			return s.failStep("Connect to --to-host", err)
		}
		second := &secondServer{client: client}
		defer func() {
			left, lost := destroyAll(second.client, second.made)
			second.client.Close()
			if lost {
				// Its connection was lost: once more, on a new one.
				if again, err := connectSecond(s.way); err == nil {
					left, _ = destroyAll(again, second.made)
					again.Close()
				}
			}
			for _, id := range left {
				s.leftBehind = append(s.leftBehind, id+" (in the server of --to-host)")
			}
		}()
		return body(s, second)
	}
}

// inClear moves in clear; the flexible way, with Register, for an Import that is
// not that of KMIP.
func (s *session) inClear() kmipkit.TransferOptions {
	return kmipkit.TransferOptions{AllowClearMaterial: true, RegisterOnly: s.way == wayFlexible}
}

func transferToAnother(s *session) {
	toAnother := []string{"--to-host", "Get", "Register"}
	// [transfer-servers/a-key-a-pair-and-a-secret]
	// In the other server the key decrypts what it encrypted here, the pair signs what is verified
	// here, and the secret is the same.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Export"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaServers, "Transfer: a key, a pair and a secret to another server",
		"AES-256, a pair of P-256 and a password, in clear, and used in both",
		"Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; "+
			"here: Decrypt, Signature Verify",
		[]string{"--to-host", "Create Key Pair", "Get", "Register"}, withSecond(severalMoved))
	// [transfer-servers/a-second-run-makes-nothing-again]
	// A second run, with the journal of the first, makes no object again.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Export"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaServers, "Transfer: a second run makes nothing again", "AES-256, in clear, with the same journal",
		"Create; Activate; Get; in the other: Import or Register; and all of it again", toAnother,
		withSecond(movedTwice))
	// [transfer-servers/a-key-that-goes-wrapped]
	// The key leaves this server wrapped with a key that both have, and never in clear.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Export"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyWrappingSpecification>
	//       <WrappingMethod type="Enumeration" value="Encrypt"/>
	//       <EncryptionKeyInformation>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         </CryptographicParameters>
	//       </EncryptionKeyInformation>
	//       <EncodingOption type="Enumeration" value="NoEncoding"/>
	//     </KeyWrappingSpecification>
	//   </RequestPayload>
	s.checkIf(areaServers, "Transfer: a key that goes wrapped",
		"AES-256, with an AES-256 key that both servers have",
		"Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import "+
			"or Register (wrapped)", toAnother, withSecond(movedWrapped))
}

func severalMoved(s *session, second *secondServer) bool {
	key, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	private, public, ok := s.keyPair(kmipkit.CryptographicAlgorithmEC, 256, kmipkit.RecommendedCurveP256,
		signUsage, verifyUsage)
	if !ok {
		return false
	}
	secret, ok := s.register(objPasswordObject(kmipkit.KeyFormatTypeRaw, []byte("a secret that is not a key")),
		kmipkit.NewAttributes().Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskDeriveKey)))
	if !ok {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	report, ok := s.moved(second, folder, []string{key, private, public, secret}, s.inClear())
	if !ok {
		return false
	}
	for _, one := range []struct {
		id   string
		kind kmipkit.ObjectType
	}{{key, kmipkit.ObjectTypeSymmetricKey}, {secret, kmipkit.ObjectTypeSecretData}} {
		bytes, ok := s.bytesOf(one.id, one.kind)
		if !ok {
			return false
		}
		there, ok := s.inTarget(report, one.id)
		if !ok {
			return false
		}
		got, ok := s.bytesThere(second.client, there)
		if !ok || !s.sameKey(got, bytes) {
			return false
		}
	}
	return true
}

func movedTwice(s *session, second *secondServer) bool {
	key, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	first, ok := s.moved(second, folder, []string{key}, s.inClear())
	if !ok {
		return false
	}
	again, ok := s.moved(second, folder, []string{key}, s.inClear())
	if !ok {
		return false
	}
	before, ok := s.inTarget(first, key)
	if !ok {
		return false
	}
	after, ok := s.inTarget(again, key)
	return ok && s.ensure(again.Objects[0].Outcome == kmipkit.TransferAlreadyThere && after == before,
		"the second time the key is %s", again.Objects[0].Outcome)
}

func movedWrapped(s *session, second *secondServer) bool {
	bytes, ok := s.randomKey()
	if !ok {
		return false
	}
	object := kitSymmetricKey(bytes, kmipkit.CryptographicAlgorithmAES, 256)
	attributes := func() *kmipkit.Attributes {
		return kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, wrapUsage).
			Add(kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeAESKeyWrapPadding, 0))
	}
	here, ok := s.register(object, attributes())
	if !ok || !s.activate(here) {
		return false
	}
	registered, err := second.client.Register(ctx, &kmipkit.RegisterRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes().AddName(s.newName(), 0),
		Object:     object,
	})
	if err != nil {
		return s.failStep("Register in --to-host", err)
	}
	there := registered.UniqueIdentifier.Text
	second.made = append(second.made, there)
	if _, err := second.client.Activate(ctx, kmipkit.NewActivateRequest(kmipkit.TextID(there))); err != nil {
		return s.failStep("Activate in --to-host", err)
	}
	key, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	report, ok := s.moved(second, folder, []string{key}, kmipkit.TransferOptions{
		WrappingKeyInSource: kmipkit.TextID(here), WrappingKeyInTarget: kmipkit.TextID(there), RegisterOnly: s.way == wayFlexible})
	if !ok {
		return false
	}
	moved := report.Objects[0]
	how := "not told"
	if moved.Material != 0 {
		how = moved.Material.String()
	}
	return s.ensure(moved.Material == kmipkit.TransferWrapped, "the key went %s, not wrapped", how) &&
		// Not with Get: a server may keep it wrapped, and give it so.
		s.ensure(slices.Contains(moved.Compared, "Digest") || slices.Contains(moved.Compared, "Use"),
			"nothing says that it is the same key")
}

// bytesThere are the bytes of a key of the second server.
func (s *session) bytesThere(client *kmipkit.Client, id string) ([]byte, bool) {
	got, err := client.Get(ctx, kmipkit.NewGetRequest(kmipkit.TextID(id)))
	if err != nil {
		return nil, s.failStep("Get in --to-host", err)
	}
	block := kitKeyBlock(got.Object)
	if !s.ensure(block != nil && block.Child(kmipkit.TagKeyWrappingData) == nil,
		"Get in --to-host returned %s", describe(got.Object)) {
		return nil, false
	}
	return s.blockBytes(block)
}
