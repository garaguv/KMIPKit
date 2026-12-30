package main

// What changing keys and algorithms over time needs of a server: where the
// Name of a key goes when it is re-keyed, whether the old key still opens
// what it encrypted, how the key in use is found again, whether a batch can
// re-encrypt without the plaintext leaving the server, and the attributes
// that say how safe a key must be. Each row measures something a later
// choice of the library depends on
// (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
//
// The counterpart of verifications/rust/src/checks/agility.rs.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// agilityPlaintext is the plaintext the checks encrypt.
var agilityPlaintext = []byte("kmipkit crypto-agility")

func checksAgility(s *session) {
	agilityReKey(s)
	agilityFindingTheKeyInUse(s)
	agilityReEncrypting(s)
	agilityReplacing(s)
	agilityProtection(s)
	agilityPolicyObjects(s)
	agilityEnforcing(s)
	agilityMarks(s)
}

// ---- What the checks of this file share ------------------------------------

// sealed is what Encrypt returns that Decrypt needs back: the ciphertext,
// and the IV and the tag the server chose (the server's default mode may be
// GCM).
type sealed struct {
	data []byte
	iv   []byte
	tag  []byte
}

// sealedOf is what an Encrypt returned; fails the check if it has no data.
func (s *session) sealedOf(encrypted *kmipkit.EncryptResponse) (sealed, bool) {
	if encrypted.Data == nil {
		return sealed{}, s.failWrong("Encrypt returned no data")
	}
	return sealed{data: encrypted.Data, iv: encrypted.IVCounterNonce, tag: encrypted.AuthenticatedEncryptionTag}, true
}

// decryptRequest is a Decrypt of it with id.
func (c sealed) decryptRequest(id string) *kmipkit.DecryptRequest {
	return &kmipkit.DecryptRequest{
		UniqueIdentifier:           kmipkit.TextID(id),
		Data:                       kmipkit.DataBytes(c.data),
		IVCounterNonce:             c.iv,
		AuthenticatedEncryptionTag: c.tag,
		CryptographicParameters:    gcmRandomIV(),
	}
}

func agilityEncrypt(id string) *kmipkit.EncryptRequest {
	request := kmipkit.NewEncryptRequest(kmipkit.TextID(id), agilityPlaintext)
	request.CryptographicParameters = gcmRandomIV()
	return request
}

// agilityKeyWithCiphertext is an Active AES key and what it encrypted.
func (s *session) agilityKeyWithCiphertext(bits int32) (string, sealed, bool) {
	id, ok := s.activeAES(bits, cipherUsage)
	if !ok {
		return "", sealed{}, false
	}
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", agilityEncrypt(id), encrypted) {
		return "", sealed{}, false
	}
	ciphertext, ok := s.sealedOf(encrypted)
	return id, ciphertext, ok
}

// agilityDecrypt is Decrypt of ciphertext with id: the plaintext.
func (s *session) agilityDecrypt(step, id string, ciphertext sealed) ([]byte, bool) {
	decrypted := &kmipkit.DecryptResponse{}
	if !s.send(step, ciphertext.decryptRequest(id), decrypted) {
		return nil, false
	}
	if decrypted.Data == nil {
		return nil, s.failWrong("%s returned no data", step)
	}
	return decrypted.Data, true
}

// agilityNames is the names of an object, as text.
func (s *session) agilityNames(id string) ([]string, bool) {
	found, ok := s.attributes(id, kmipkit.TagName)
	if !ok {
		return nil, false
	}
	names := []string{}
	for _, each := range found {
		if name, ok := nameText(each); ok {
			names = append(names, name)
		}
	}
	return names, true
}

// agilityCreate is Create: an AES key with these attributes besides its
// algorithm, length and usage, and a Name if name is not "".
func (s *session) agilityCreate(bits int32, name string, extra ...*kmipkit.Item) (string, bool) {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits)
	if name != "" {
		attributes.AddName(name, 0)
	}
	attributes.Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	for _, each := range extra {
		attributes.Add(each)
	}
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	}, created) {
		return "", false
	}
	s.track(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// ---- Re-key ------------------------------------------------------------------------

func reKeyMovesTheName(s *session) bool {
	old, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	before, ok := s.agilityNames(old)
	if !ok {
		return false
	}
	if len(before) == 0 {
		return s.failWrong("the key has no Name before Re-key")
	}
	name := before[0]
	replacement, ok := s.reKey(old, nil, nil)
	if !ok {
		return false
	}
	onNew, ok := s.agilityNames(replacement)
	if !ok {
		return false
	}
	onOld, ok := s.agilityNames(old)
	if !ok {
		return false
	}
	s.note("Names of the new key: %s; of the old key: %s", quotedList(onNew), quotedList(onOld))
	// 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of
	// the existing key; all name attributes are removed from the existing
	// key".
	hasName := false
	for _, each := range onNew {
		hasName = hasName || each == name
	}
	return s.ensure(hasName, "the new key does not have the Name %s", name) &&
		s.ensure(len(onOld) == 0, "the old key still has the Name: %s", quotedList(onOld))
}

func reKeyOldKeyDecrypts(s *session) bool {
	old, ciphertext, ok := s.agilityKeyWithCiphertext(256)
	if !ok {
		return false
	}
	if _, ok := s.reKey(old, nil, nil); !ok {
		return false
	}
	state, ok := s.state(old)
	if !ok {
		return false
	}
	s.note("State of the old key after Re-key: %s", enumName(kmipkit.TagState, uint32(state)))
	opened, ok := s.agilityDecrypt("Decrypt with the old key", old, ciphertext)
	return ok && s.ensure(bytesEqual(opened, agilityPlaintext), "the old key decrypted to something else")
}

func reKeyNewLength(s *session) bool {
	old, ok := s.activeAES(128, cipherUsage)
	if !ok {
		return false
	}
	replacement, ok := s.reKey(old, nil, kmipkit.NewAttributes().AddInteger(kmipkit.TagCryptographicLength, 256))
	if !ok {
		return false
	}
	key, ok := s.getBytes(replacement)
	return ok && s.ensure(len(key) == 32, "the new key has %d bits", len(key)*8)
}

func agilityReKey(s *session) {
	// [rotation/re-key-the-name-moves-to-the-new-key]
	// After a Re-key the new key has the Name, and the old one has none.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaRotation, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
		"Create (with a Name); Activate; Re-key; Get Attributes (Name) of both", reKeyMovesTheName)
	// [rotation/re-key-the-old-key-still-decrypts]
	// What the old key encrypted before the Re-key can still be decrypted with it.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
	// 6.1.16 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <RandomIV type="Boolean" value="true"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(22 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	s.check(areaRotation, "Re-key: the old key still decrypts", "what it encrypted before",
		"Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
		reKeyOldKeyDecrypts)
	// [rotation/re-key-a-new-cryptographic-length]
	// A Re-key that asks for another length gives a key of that length: 32 bytes in place of 16.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in 2.0
	// and 2.1, 4.17 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Attributes>
	//       <CryptographicLength type="Integer" value="256"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
		"Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key",
		reKeyNewLength)
}

// ---- Finding the key in use ----------------------------------------------------------

func locateByNameAndState(s *session) bool {
	name := s.newName()
	old, ok := s.agilityCreate(256, name)
	if !ok || !s.activate(old) {
		return false
	}
	replacement, ok := s.reKey(old, nil, nil)
	if !ok {
		return false
	}
	found, ok := s.locate(named(name).Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)), nil, nil)
	return ok && s.ensure(onlyID(found.UniqueIdentifiers, replacement), "Locate found %s; the key in use is %s",
		idsLine(found.UniqueIdentifiers), replacement)
}

func locateByRotateNameAndLatest(s *session) bool {
	// As the test case TC-REKEY-4: Rotate Latest is the server's to keep for
	// a key that rotates (2.1 Table 134), and with no interval the server
	// rotates nothing itself.
	value := s.newName()
	old, ok := s.agilityCreate(256, "", rotateName(s, value), kmipkit.Boolean(kmipkit.TagRotateAutomatic, true))
	if !ok || !s.activate(old) {
		return false
	}
	replacement, ok := s.reKey(old, nil, nil)
	if !ok {
		return false
	}
	found, ok := s.locate(kmipkit.NewAttributes().
		Add(rotateName(s, value)).
		Add(kmipkit.Boolean(kmipkit.TagRotateLatest, true)), nil, nil)
	return ok && s.ensure(onlyID(found.UniqueIdentifiers, replacement), "Locate found %s; the latest key is %s",
		idsLine(found.UniqueIdentifiers), replacement)
}

func agilityFindingTheKeyInUse(s *session) {
	// [rotation/locate-by-name-and-state-the-key-in-use]
	// After a Re-key, the Name and the State Active find the new key and nothing else.
	// KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28 in
	// 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <State type="Enumeration" value="Active"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
		"Create (with a Name); Activate; Re-key; Locate (Name, State Active)", locateByNameAndState)
	// [rotation/locate-by-rotate-name-and-rotate-latest]
	// After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
	// KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0);
	// Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <RotateName>
	//         <RotateNameValue type="TextString" value="$NAME_0"/>
	//         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
	//       </RotateName>
	//       <RotateLatest type="Boolean" value="true"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Locate by Rotate Name and Rotate Latest", "after Re-key",
		"Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate "+
			"Name, Rotate Latest true)",
		locateByRotateNameAndLatest)
}

// ---- Re-encrypting -------------------------------------------------------------------

func batchEphemeralReEncrypt(s *session) bool {
	old, ciphertext, ok := s.agilityKeyWithCiphertext(256)
	if !ok {
		return false
	}
	replacement, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	client := s.connection()
	if client == nil {
		return false
	}
	batch := client.NewBatch()
	decrypted := &kmipkit.DecryptResponse{}
	encrypted := &kmipkit.EncryptResponse{}
	decryptReceipt := s.addTo(batch, ciphertext.decryptRequest(old), decrypted)
	encryptReceipt := s.addTo(batch, &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(replacement),
		CryptographicParameters: gcmRandomIV(),
		Data:                    kmipkit.DataOutputOf(kmipkit.DataDecrypt),
	}, encrypted)
	if err := batch.Ephemeral(decryptReceipt); err != nil {
		return s.failStep("Batch", err)
	}
	// Settled as send settles a request: a failure of the transport makes
	// the next request open another connection.
	results, err := client.SendBatch(ctx, batch)
	if !s.settle("Batch", err) {
		return false
	}
	if answer := results.Err(decryptReceipt); answer != nil {
		return s.failStep("Decrypt (Ephemeral)", answer)
	}
	if answer := results.Err(encryptReceipt); answer != nil {
		return s.failStep("Encrypt (the output of the Decrypt)", answer)
	}
	rewrapped, ok := s.sealedOf(encrypted)
	if !ok || !s.ensure(decrypted.Data == nil, "the server returned the plaintext of the ephemeral Decrypt") {
		return false
	}
	opened, ok := s.agilityDecrypt("Decrypt with the new key", replacement, rewrapped)
	return ok && s.ensure(bytesEqual(opened, agilityPlaintext),
		"the new key decrypted to %d bytes, not the %d of the plaintext: %s",
		len(opened), len(agilityPlaintext), kitHex(opened[:min(len(opened), 32)]))
}

func agilityReEncrypting(s *session) {
	// [rotation/batch-decrypt-with-ephemeral-then]
	// Data go from one key to another without leaving the server: the Decrypt, which is Ephemeral,
	// does not give them, and the Encrypt of the same message takes them.
	// KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23
	// in 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration (11.13).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="2"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Decrypt"/>
	//       <Ephemeral type="Boolean" value="true"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="GCM"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <RandomIV type="Boolean" value="true"/>
	//           <TagLength type="Integer" value="16"/>
	//         </CryptographicParameters>
	//         <Data type="ByteString" value="(22 bytes)"/>
	//         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Encrypt"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="GCM"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <RandomIV type="Boolean" value="true"/>
	//           <TagLength type="Integer" value="16"/>
	//         </CryptographicParameters>
	//         <Data type="Enumeration" value="Decrypt"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaRotation, "Batch: Decrypt with Ephemeral, then Encrypt of its output", "from one AES key to another",
		"Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the "+
			"Decrypt) with another; Decrypt with that one",
		batchEphemeralReEncrypt)
}

// ---- Replacing -----------------------------------------------------------------------

func replacementLinksByTheClient(s *session) bool {
	old, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	replacement, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	for _, link := range []struct {
		from     string
		linkType kmipkit.LinkType
		to       string
	}{
		{old, kmipkit.LinkTypeReplacementObjectLink, replacement},
		{replacement, kmipkit.LinkTypeReplacedObjectLink, old},
	} {
		if !s.send("Add Attribute", &kmipkit.AddAttributeRequest{
			UniqueIdentifier: kmipkit.TextID(link.from),
			NewAttribute:     s.makeLinkAttribute(link.linkType, link.to),
		}, &kmipkit.AddAttributeResponse{}) {
			return false
		}
	}
	return s.expectLink(old, kmipkit.LinkTypeReplacementObjectLink, replacement) &&
		s.expectLink(replacement, kmipkit.LinkTypeReplacedObjectLink, old)
}

// agilityLinks are the objects id links to as its replacement, or as the one it
// replaced.
func (s *session) agilityLinks(id string, kind kmipkit.LinkType) ([]string, bool) {
	found, ok := s.attributes(id, s.linkTag(kind))
	if !ok {
		return nil, false
	}
	replacements := []string{}
	for _, each := range found {
		switch each.Tag {
		case kmipkit.TagLink:
			if childEnumeration(each, kmipkit.TagLinkType) == uint32(kind) {
				if linked, ok := childText(each, kmipkit.TagLinkedObjectIdentifier); ok {
					replacements = append(replacements, linked)
				}
			}
		case kmipkit.TagReplacementObjectLink, kmipkit.TagReplacedObjectLink:
			if linked, ok := itemText(each); ok {
				replacements = append(replacements, linked)
			}
		}
	}
	return replacements, true
}

func rotateAutomaticShortInterval(s *session) bool {
	id, ok := s.agilityCreate(256, "",
		kmipkit.Boolean(kmipkit.TagRotateAutomatic, true),
		kmipkit.Interval(kmipkit.TagRotateInterval, 3))
	if !ok || !s.activate(id) {
		return false
	}
	time.Sleep(4 * time.Second)
	// A key the server rotated links to its replacement (2.1 §4.48: Rotate
	// Automatic). The replacement rotates in turn (Re-key copies Rotate
	// Automatic and Rotate Interval), so every generation is followed and
	// destroyed with the rest; with an interval of 3 seconds the next is not
	// due before the cleanup.
	// A server that has rotated a key links both ways, and only then is it of this check.
	replacements, ok := s.agilityLinks(id, kmipkit.LinkTypeReplacementObjectLink)
	if !ok {
		return false
	}
	type link struct{ before, next string }
	var pending []link
	follow := func(before string, all []string) {
		for _, next := range all {
			pending = append(pending, link{before, next})
		}
	}
	follow(id, replacements)
	seen := []string{id}
	for len(pending) > 0 {
		before, next := pending[len(pending)-1].before, pending[len(pending)-1].next
		pending = pending[:len(pending)-1]
		if slices.Contains(seen, next) {
			continue
		}
		replaced, ok := s.agilityLinks(next, kmipkit.LinkTypeReplacedObjectLink)
		if !ok {
			return false
		}
		if !slices.Contains(replaced, before) {
			s.note("%s has no Link to %s, which it would replace: it is left as it was", next, before)
			continue
		}
		s.track(next)
		more, ok := s.agilityLinks(next, kmipkit.LinkTypeReplacementObjectLink)
		if !ok {
			return false
		}
		follow(next, more)
		seen = append(seen, next)
	}
	generation, ok := s.attribute(id, kmipkit.TagRotateGeneration)
	if !ok {
		return false
	}
	s.note("Rotate Generation of the key: %s; its replacements: %s", optionalLine(generation),
		quotedList(replacements))
	// More than the key itself, which it may link to.
	return s.ensure(len(seen) > 1, "the key has no replacement 4 seconds later")
}

func agilityReplacing(s *session) {
	// [rotation/replacement-links-written-by-the-client]
	// The server keeps the links that a client writes between a key and the one that takes its
	// place.
	// KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="AddAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Link>
	//         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
	//         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//       </Link>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaRotation, "Replacement links written by the client", "Replacement Object and Replaced Object",
		"Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced "+
			"Object) to the second; Get Attributes (Link)",
		replacementLinksByTheClient)
	// [rotation/rotate-automatic-a-short-interval]
	// The server makes a new key by itself when the interval has passed, and links it to the old
	// one.
	// KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in
	// 3.0); Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <RotateAutomatic type="Boolean" value="true"/>
	//       <RotateInterval type="Interval" value="3"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Rotate Automatic: a short interval rotates the key",
		"Rotate Interval of 3 seconds, 4 seconds later",
		"Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: "+
			"Replacement Object, Rotate Generation) of it and of each replacement",
		rotateAutomaticShortInterval)
}

// ---- Protection ----------------------------------------------------------------------

// protectedAES128 is a Create of an AES-128 key that must be protected at
// level High for 13 years (409968000 seconds), with these attributes too.
func protectedAES128(extra ...*kmipkit.Item) *kmipkit.CreateRequest {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 128).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage)).
		Add(kmipkit.Enumeration(kmipkit.TagProtectionLevel, kmipkit.ProtectionLevelHigh)).
		Add(kmipkit.Interval(kmipkit.TagProtectionPeriod, 409_968_000))
	for _, each := range extra {
		attributes.Add(each)
	}
	return &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: attributes}
}

func quantumSafeRefused(s *session) bool {
	// The same request without Quantum Safe first: a refusal of the second
	// is then about Quantum Safe, not about how it was written.
	control := &kmipkit.CreateResponse{}
	if !s.send("Create without Quantum Safe", protectedAES128(), control) {
		return false
	}
	s.track(control.UniqueIdentifier.Text)
	client := s.connection()
	if client == nil {
		return false
	}
	created := &kmipkit.CreateResponse{}
	err := client.Send(ctx, protectedAES128(kmipkit.Boolean(kmipkit.TagQuantumSafe, true)), created)
	if err == nil {
		s.track(created.UniqueIdentifier.Text)
		return s.failWrong("the server created a 128-bit key that must stay safe for 13 years against a " +
			"quantum computer")
	}
	if refused := failure(err); refused.Kind == kmipkit.StatusServer {
		s.note("refused: %s %q", enumName(kmipkit.TagResultReason, uint32(refused.ResultReason)),
			refused.ResultMessage)
		return true
	}
	return s.settle("Create", err)
}

func agilityProtection(s *session) {
	// [rotation/quantum-safe-aes-128-for-13-years]
	// Asked for a key that a quantum computer must not break in 13 years, the server refuses one of
	// 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it makes it.
	// KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and 2.1,
	// 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="128"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ProtectionLevel type="Enumeration" value="High"/>
	//       <ProtectionPeriod type="Interval" value="409968000"/>
	//       <QuantumSafe type="Boolean" value="true"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
		"Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
		"Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same "+
			"with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
		quantumSafeRefused)
}

// ---- Policy objects ------------------------------------------------------------------

// agilityLastChange is the Last Change Date of an object, as Rust prints an
// Option of its seconds: Some(1765555555) or None.
func (s *session) agilityLastChange(id string) (int64, string, bool) {
	found, ok := s.attribute(id, kmipkit.TagLastChangeDate)
	if !ok {
		return 0, "", false
	}
	date, isDate := found.AsDateTime()
	if !isDate {
		return 0, "None", true
	}
	return date.Unix(), fmt.Sprintf("Some(%d)", date.Unix()), true
}

func opaqueLastChangeDate(s *session) bool {
	value := kitBytes(42, 64)
	id, ok := s.register(kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, objVendorOpaqueDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, value)), nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok {
		return false
	}
	if got == nil || got.Tag != kmipkit.TagOpaqueObject {
		return s.failWrong("Get returned %s", describe(got))
	}
	if !s.ensure(bytesEqual(childBytes(got, kmipkit.TagOpaqueDataValue), value), "Get returned other bytes") {
		return false
	}
	digest, ok := s.attribute(id, kmipkit.TagDigest)
	if !ok {
		return false
	}
	if digest != nil {
		s.note("Digest: present")
	} else {
		s.note("Digest: absent")
	}
	// 2.1 Table 87: it "SHALL always have a value", set at Register.
	before, beforeLine, ok := s.agilityLastChange(id)
	if !ok {
		return false
	}
	if beforeLine == "None" {
		return s.failWrong("Register left no Last Change Date")
	}
	time.Sleep(1100 * time.Millisecond)
	if !s.send("Add Attribute", &kmipkit.AddAttributeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		NewAttribute:     makeName(s.newName()),
	}, &kmipkit.AddAttributeResponse{}) {
		return false
	}
	after, afterLine, ok := s.agilityLastChange(id)
	if !ok {
		return false
	}
	s.note("Last Change Date before: %d; after: %s", before, afterLine)
	// Present after the change, and later than before.
	moved := afterLine != "None" && after > before
	return s.ensure(moved, "Last Change Date did not move after the change")
}

func agilityPolicyObjects(s *session) {
	// [rotation/opaque-object-last-change-date-follows]
	// An object has a later Last Change Date after a Name is added to it.
	// KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and 2.1,
	// 2.2.3 in 3.0).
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
	//       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
	//     </OpaqueObject>
	//   </RequestPayload>
	s.check(areaRotation, "Opaque Object: Last Change Date follows a change", "a Name added",
		"Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); "+
			"Get Attributes (Last Change Date)",
		opaqueLastChangeDate)
}

// ---- Enforcing -----------------------------------------------------------------------

// agilityRefused passes the check if the server refused; otherwise it
// records the failure.
func (s *session) agilityRefused(step string, err error) bool {
	if refused := failure(err); refused.Kind == kmipkit.StatusServer {
		s.note("refused: %s %q", enumName(kmipkit.TagResultReason, uint32(refused.ResultReason)),
			refused.ResultMessage)
		return true
	}
	return s.settle(step, err)
}

func protectStopDateRefusesEncrypt(s *session) bool {
	id, ok := s.agilityCreate(256, "",
		kmipkit.DateTime(kmipkit.TagProtectStopDate, time.Now().Add(5*time.Second)))
	if !ok || !s.activate(id) {
		return false
	}
	encrypt := agilityEncrypt(id)
	if !s.send("Encrypt before the date", encrypt, &kmipkit.EncryptResponse{}) {
		return false
	}
	// The margins allow the clocks of the two sides to differ by a second or
	// two.
	time.Sleep(7 * time.Second)
	client := s.connection()
	if client == nil {
		return false
	}
	// 2.1 §4.41: after it the key "SHALL NOT be used for applying
	// cryptographic protection (e.g., encryption or wrapping)".
	err := client.Send(ctx, encrypt, &kmipkit.EncryptResponse{})
	if err == nil {
		return s.failWrong("the server encrypted after the Protect Stop Date")
	}
	return s.agilityRefused("Encrypt after the date", err)
}

// agilitySendCreate sends a Create of an AES key of bits as it is: the
// identifier, or the error; connected is false if there is no connection.
func (s *session) agilitySendCreate(bits int32) (id string, connected bool, err error) {
	client := s.connection()
	if client == nil {
		return "", false, nil
	}
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, bits).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	created := &kmipkit.CreateResponse{}
	err = client.Send(ctx, &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: attributes},
		created)
	if err != nil {
		if isTransportFailure(failure(err).Kind) {
			s.dropClient()
		}
		return "", true, err
	}
	return created.UniqueIdentifier.Text, true, nil
}

func setConstraintsRefusesCreate(s *session) bool {
	// Without the constraints first: the refusal is then theirs.
	if _, ok := s.createAES(128, cipherUsage); !ok {
		return false
	}
	constraints := kmipkit.Structure(kmipkit.TagConstraints, kmipkit.Structure(kmipkit.TagConstraint,
		kmipkit.Structure(kmipkit.TagObjectTypes,
			kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
		kmipkit.Structure(kmipkit.TagAttributes, kmipkit.Integer(kmipkit.TagCryptographicLength, 256))))
	// 2.1 §6.1.52 says what the constraints are, not how a server applies
	// them: this row measures whether it refuses a Create that does not meet
	// them.
	var outsideErr, insideErr error
	if !s.keeping(serverConstraints, func() bool {
		if !s.setConstraints(constraints) {
			return false
		}
		var id string
		var connected bool
		if id, connected, outsideErr = s.agilitySendCreate(128); !connected {
			return false
		}
		s.track(id)
		id, connected, insideErr = s.agilitySendCreate(256)
		s.track(id)
		return connected
	}) {
		return false
	}
	if insideErr != nil {
		return s.failStep("Create (AES-256)", insideErr)
	}
	if outsideErr != nil {
		return s.agilityRefused("Create (AES-128)", outsideErr)
	}
	return s.failWrong("the server created an AES-128 key under a constraint of 256 bits")
}

func agilityEnforcing(s *session) {
	// [rotation/protect-stop-date-past-it-encrypt]
	// A key encrypts before its Protect Stop Date, and is refused after it.
	// KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
	// 6.1.23 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ProtectStopDate type="DateTime" value="$NOW+10"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Protect Stop Date: past it, Encrypt is refused", "5 seconds after Create, 7 seconds later",
		"Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
		protectStopDateRefusesEncrypt)
	// [rotation/set-constraints-a-create-outside-them]
	// With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only with
	// --server-settings: it changes what every client gets.
	// KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0);
	// Create (6.1.8).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SetConstraints"/>
	//   <RequestPayload>
	//     <Constraints>
	//       <Constraint>
	//         <ObjectTypes>
	//           <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         </ObjectTypes>
	//         <Attributes>
	//           <CryptographicLength type="Integer" value="256"/>
	//         </Attributes>
	//       </Constraint>
	//     </Constraints>
	//   </RequestPayload>
	s.checkIf(areaRotation, "Set Constraints: a Create outside them is refused", "symmetric keys of 256 bits only",
		"Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; "+
			"Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints "+
			"(those of before, none or else empty); Get Constraints",
		needsServerSettings, setConstraintsRefusesCreate)
}

// ---- Marks ---------------------------------------------------------------------------

// agilityNamespace is the namespace of the marks the checks write: the one
// of the package kmipkit-agility, which writes in each object the policies it
// was made under (docs/agility.md).
const agilityNamespace = "kmipkit-agility"

// agilityMarkIn is an Application Specific Information of a namespace.
func agilityMarkIn(namespace, data string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
		kmipkit.Text(kmipkit.TagApplicationNamespace, namespace),
		kmipkit.Text(kmipkit.TagApplicationData, data))
}

// agilityMark is an Application Specific Information of agilityNamespace.
func agilityMark(data string) *kmipkit.Item { return agilityMarkIn(agilityNamespace, data) }

// agilityMarksOf is the Application Data of each Application Specific
// Information of the object, of any namespace, as Get Attributes returns
// them: "namespace: data".
func (s *session) agilityMarksOf(id string) ([]string, bool) {
	found, ok := s.attributes(id, kmipkit.TagApplicationSpecificInformation)
	if !ok {
		return nil, false
	}
	marks := []string{}
	for _, each := range found {
		if each.Tag != kmipkit.TagApplicationSpecificInformation {
			continue
		}
		namespace, _ := childText(each, kmipkit.TagApplicationNamespace)
		data, _ := childText(each, kmipkit.TagApplicationData)
		marks = append(marks, namespace+": "+data)
	}
	return marks, true
}

// agilityHasMark checks that the object has the mark of agilityNamespace
// with data; which names the object in the note and the failure.
func (s *session) agilityHasMark(id, data, which string) bool {
	found, ok := s.agilityMarksOf(id)
	if !ok {
		return false
	}
	s.note("%s: %s", which, quotedList(found))
	return s.ensure(slices.Contains(found, agilityNamespace+": "+data),
		"%s does not have the Application Specific Information written", which)
}

func markTwoInstances(s *session) bool {
	id, ok := s.agilityCreate(256, "", agilityMark("one"), agilityMarkIn("kmipkit-verify", "the program's"))
	if !ok {
		return false
	}
	found, ok := s.agilityMarksOf(id)
	if !ok {
		return false
	}
	s.note("%s", quotedList(found))
	return s.ensure(slices.Contains(found, agilityNamespace+": one") &&
		slices.Contains(found, "kmipkit-verify: the program's"), "the key does not have both instances")
}

func markLongData(s *session) bool {
	data := `{"policies":[],"pad":"` + strings.Repeat("x", 1024-24) + `"}`
	id, ok := s.agilityCreate(256, "", agilityMark(data))
	if !ok {
		return false
	}
	found, ok := s.agilityMarksOf(id)
	if !ok {
		return false
	}
	lengths := make([]string, len(found))
	for i, each := range found {
		lengths[i] = strconv.Itoa(len(each))
	}
	return s.ensure(slices.Contains(found, agilityNamespace+": "+data),
		"the Application Data read back is not the one written: [%s]", strings.Join(lengths, ", "))
}

func markKeyPair(s *session) bool {
	name := s.newName()
	pair := &kmipkit.CreateKeyPairResponse{}
	if !s.send("Create Key Pair", &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA)).
			AddInteger(kmipkit.TagCryptographicLength, 2048).
			Add(agilityMark("pair")),
		PrivateKeyAttributes: kmipkit.NewAttributes().
			AddName(name+"-private", 0).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskSign)),
		PublicKeyAttributes: kmipkit.NewAttributes().
			AddName(name+"-public", 0).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskVerify)),
	}, pair) {
		return false
	}
	s.track(pair.PublicKeyUniqueIdentifier.Text)
	s.track(pair.PrivateKeyUniqueIdentifier.Text)
	return s.agilityHasMark(pair.PrivateKeyUniqueIdentifier.Text, "pair", "the private key") &&
		s.agilityHasMark(pair.PublicKeyUniqueIdentifier.Text, "pair", "the public key")
}

func markRegister(s *session) bool {
	id, ok := s.register(kitSymmetricKey(kitBytes(7, 32), kmipkit.CryptographicAlgorithmAES, 256),
		kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage).Add(agilityMark("registered")))
	return ok && s.agilityHasMark(id, "registered", "the key")
}

func markReKey(s *session) bool {
	id, ok := s.agilityCreate(256, "", agilityMark("rotated"))
	if !ok || !s.activate(id) {
		return false
	}
	replacement, ok := s.reKey(id, nil, nil)
	// 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key Pair
	// and Re-certify.
	return ok && s.agilityHasMark(replacement, "rotated", "the new key")
}

// agilityMarks: where the mark of the policies can go, past the one instance
// in a Create the table of attributes measures: what the package
// kmipkit-agility writes, and where a server may lose it.
func agilityMarks(s *session) {
	// [rotation/application-specific-information-two]
	// A key keeps two of them, of two namespaces, given in one Create.
	// KMIP: Application Specific Information (4.4); Create (6.1.8).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString" value="one"/>
	//       </ApplicationSpecificInformation>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
	//         <ApplicationData type="TextString" value="the program's"/>
	//       </ApplicationSpecificInformation>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Application Specific Information: two instances in one Create", "two namespaces",
		"Create (AES-256, two Application Specific Information); Get Attributes", markTwoInstances)
	// [rotation/application-specific-information-1024]
	// The server keeps 1024 characters of Application Data, whole.
	// KMIP: Application Specific Information (4.4); Create (6.1.8).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
	//       </ApplicationSpecificInformation>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Application Specific Information: 1024 characters of Application Data",
		"a JSON text of 1024 characters",
		"Create (AES-256, Application Specific Information); Get Attributes", markLongData)
	// [rotation/application-specific-information]
	// Given in the attributes that both keys share, both keys have it.
	// KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString" value="pair"/>
	//       </ApplicationSpecificInformation>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-private"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-public"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.check(areaRotation, "Application Specific Information: in the common attributes of Create Key Pair", "RSA-2048",
		"Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys",
		markKeyPair)
	// [rotation/application-specific-information-kept]
	// A key that is registered with one keeps it.
	// KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString" value="registered"/>
	//       </ApplicationSpecificInformation>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaRotation, "Application Specific Information: kept by Register", "an AES-256 key",
		"Register (Symmetric Key, Application Specific Information); Get Attributes", markRegister)
	// [rotation/application-specific-information-re-key]
	// The key that takes the place of another has the one of the old key.
	// KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString" value="rotated"/>
	//       </ApplicationSpecificInformation>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaRotation, "Application Specific Information: Re-key gives it to the new key",
		"an Active AES key with one",
		"Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key", markReKey)
}
