package main

// What a program does with the envelope besides sealing: the columns of a
// database, the index to find them by (docs/field-encryption.md,
// docs/blind-index.md), and a secret of its configuration read from the server
// (docs/config-secrets.md).
//
// The counterpart of verifications/runners/rust/src/checks/data.rs.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

func checksData(s *session) {
	// [data-field-encryption/a-value-opens-in-its-column-and-in-no]
	// A value that is encrypted for a column is decrypted for it, and is refused if it is moved to
	// another one.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <IVLength type="Integer" value="96"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionAdditionalData type="ByteString"
	//         value="4B4B45560101000000010000"/>
	//   </RequestPayload>
	s.checkIf(areaFields, "Columns: a value opens in its column and in no other", "a text in users.iban",
		"Create; Activate; Encrypt; Decrypt (twice)", needsEnvelope, columnsOnlyTheirs)
	// [data-field-encryption/values-moved-to-another-kms-key]
	// Values of the old key and of the new one are decrypted after the column moves to another key
	// of the KMS.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <IVLength type="Integer" value="96"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionAdditionalData type="ByteString"
	//         value="4B4B45560101000000010000"/>
	//   </RequestPayload>
	s.checkIf(areaFields, "Columns: values moved to another KMS key", "a value of the old key, and one of the new",
		"Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
		needsEnvelope, columnsMoved)
	// The common case blind_index_with_a_new_key.
	// [data-blind-index/a-new-key-opened-twice]
	// The same value has the same fingerprint when the key of the index is opened again, and
	// another value has another.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <IVLength type="Integer" value="96"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionAdditionalData type="ByteString"
	//         value="4B4B45560101000000010000"/>
	//   </RequestPayload>
	s.checkIf(areaBlindIndex, "Blind index: a new key, opened twice", "the bytes 61 00 ff, and 61",
		"Create; Activate; Encrypt; Decrypt (twice)", needsEnvelope, blindIndexOpenedTwice)
	// [data-blind-index/its-key-moved-to-another-kms-key]
	// The fingerprints do not change when the key of the index is protected by another key of the
	// KMS.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <IVLength type="Integer" value="96"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionAdditionalData type="ByteString"
	//         value="4B4B45560101000000010000"/>
	//   </RequestPayload>
	s.checkIf(areaBlindIndex, "Blind index: its key moved to another KMS key", "the fingerprints do not change",
		"Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt (twice)",
		needsEnvelope, blindIndexMoved)
	// [data-secrets/one-by-its-name]
	// A setting that names a secret by its Name has the value of the KMS.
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
	s.checkIf(areaSecrets, "Secrets: one by its Name", "a password",
		"Register (Secret Data, Name); Locate (Name); Get",
		[]string{"Register", "Locate", "Get"}, secretByName)
	// [data-secrets/one-by-its-identifier]
	// A setting that names a secret by its identifier has the value of the KMS.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaSecrets, "Secrets: one by its identifier", "a password", "Register (Secret Data, Name); Get",
		[]string{"Register", "Get"}, secretByIdentifier)
	// [data-secrets/a-revoked-one-is-refused]
	// A secret that was revoked is not given, and the error says why.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="State"/>
	//   </RequestPayload>
	s.checkIf(areaSecrets, "Secrets: a revoked one is refused", "a password",
		"Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
		[]string{"Register", "Activate", "Revoke", "Locate", "Get Attributes"}, secretRevoked)
}

// ---- Columns ---------------------------------------------------------------------

const iban = "ES9121000418450200051332"

// newPool is a pool of the server as the check reaches it, closed when the
// check ends.
func (s *session) newPool(size int) (*kmipkit.Pool, bool) {
	pool, err := kmipkit.NewPool(s.options(), size)
	if !s.settle("Make a pool", err) {
		return nil, false
	}
	s.keep(func() { pool.Close() })
	return pool, true
}

// options are those of the connection of the check.
func (s *session) options() *kmipkit.Options {
	return connectOptions(s.config.transport, s.config.version, s.way, s.reach)
}

// written is iban as database/sql gives it to the driver.
func (s *session) written(column sqlfield.Column) (any, bool) {
	text := iban
	sealed, err := column.String(&text).Value()
	return sealed, s.settle("Seal", err)
}

// reads fails unless the column, read as database/sql does, has iban.
func (s *session) reads(step string, column sqlfield.Column, stored any, what string) bool {
	var read string
	return s.settle(step, column.String(&read).Scan(stored)) &&
		s.ensure(read == iban, "the value %s is not the one written", what)
}

func columnsOnlyTheirs(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	pool, ok := s.newPool(1)
	if !ok {
		return false
	}
	column := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "users.iban"}
	stored, ok := s.written(column)
	if !ok || !s.reads("Open", column, stored, "read") {
		return false
	}
	column.Context = "users.phone"
	var read string
	err := column.String(&read).Scan(stored)
	if err == nil {
		return s.failWrong("Open in another column was not refused")
	}
	return failure(err).Kind == kmipkit.StatusIntegrity || s.settle("Open in another column", err)
}

func columnsMoved(s *session) bool {
	oldKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	newKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	pool, ok := s.newPool(1)
	if !ok {
		return false
	}
	before, ok := s.envelopeOf(oldKey)
	if !ok {
		return false
	}
	column := sqlfield.Column{Envelope: before, Pool: pool, Context: "users.iban"}
	stored, ok := s.written(column)
	if !ok {
		return false
	}
	// While they are moved, the program reads both and writes the new.
	during, ok := s.envelopeOf(newKey)
	if !ok || !s.settle("Envelope", during.Accept(kmipkit.TextID(oldKey))) {
		return false
	}
	column.Envelope = during
	if !s.reads("Open with either key", column, stored, "read") {
		return false
	}
	// Written again, it is of the new key.
	stored, ok = s.written(column)
	if !ok {
		return false
	}
	after, ok := s.envelopeOf(newKey)
	if !ok {
		return false
	}
	column.Envelope = after
	return s.reads("Open with the new key", column, stored, "moved")
}

// ---- The blind index ---------------------------------------------------------------

func (s *session) newIndexKey(envelope *kmipkit.Envelope) ([]byte, bool) {
	if s.connection() == nil {
		return nil, false
	}
	sealed, err := kmipkit.NewBlindIndexKeyForAnyColumn(envelope, s.client)
	return sealed, s.settle("Make the key of the index", err)
}

func (s *session) openIndex(envelope *kmipkit.Envelope, sealed []byte) (*kmipkit.BlindIndex, bool) {
	if s.connection() == nil {
		return nil, false
	}
	index, err := kmipkit.OpenBlindIndex(envelope, s.client, sealed, []byte("users.iban"))
	if !s.settle("Open the key of the index", err) {
		return nil, false
	}
	s.keep(func() { index.Close() })
	return index, true
}

func (s *session) fingerprint(index *kmipkit.BlindIndex, value []byte) (string, bool) {
	made, err := index.Fingerprint(value)
	return made, s.settle("Make a fingerprint", err)
}

func blindIndexOpenedTwice(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	sealed, ok := s.newIndexKey(envelope)
	if !ok {
		return false
	}
	one, ok := s.openIndex(envelope, sealed)
	if !ok {
		return false
	}
	again, ok := s.openIndex(envelope, sealed)
	if !ok {
		return false
	}
	value, ok := s.fingerprint(one, []byte{0x61, 0, 0xff})
	if !ok || !s.ensure(len(value) == 64, "a fingerprint of %d characters, not 64", len(value)) {
		return false
	}
	same, ok := s.fingerprint(again, []byte{0x61, 0, 0xff})
	if !ok || !s.ensure(same == value, "the same value has two fingerprints") {
		return false
	}
	other, ok := s.fingerprint(one, []byte{0x61})
	return ok && s.ensure(other != value, "two values have the same fingerprint")
}

func blindIndexMoved(s *session) bool {
	old, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	newKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	sealed, ok := s.newIndexKey(old)
	if !ok {
		return false
	}
	before, ok := s.openIndex(old, sealed)
	if !ok {
		return false
	}
	moved, err := old.Rewrap(s.client, sealed, kmipkit.TextID(newKey))
	if !s.settle("Rewrap", err) {
		return false
	}
	envelope, ok := s.envelopeOf(newKey)
	if !ok {
		return false
	}
	after, ok := s.openIndex(envelope, moved)
	if !ok {
		return false
	}
	one, ok := s.fingerprint(before, []byte(iban))
	if !ok {
		return false
	}
	other, ok := s.fingerprint(after, []byte(iban))
	return ok && s.ensure(one == other, "the fingerprint is another with the key moved")
}

// ---- Secrets of the configuration --------------------------------------------------

// A made-up password, kept in the server by the check. SonarCloud S2068.
const configPassword = "contraseña de la base de datos" // NOSONAR

// newSecret is a password in the server, and its name.
func (s *session) newSecret() (id, name string, ok bool) {
	name = s.newName()
	registered := &kmipkit.RegisterResponse{}
	ok = s.send("Register", kmipkit.NewRegisterRequest(
		objPasswordObject(kmipkit.KeyFormatTypeRaw, []byte(configPassword)), kmipkit.WithName(name),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskDeriveKey)), registered)
	s.track(registered.UniqueIdentifier.Text)
	return registered.UniqueIdentifier.Text, name, ok
}

func (s *session) isThePassword(id string) bool {
	read, ok := s.bytesOf(id, kmipkit.ObjectTypeSecretData)
	return ok && s.ensure(bytes.Equal(read, []byte(configPassword)),
		"the secret read is not the one registered")
}

func secretByName(s *session) bool {
	_, name, ok := s.newSecret()
	if !ok {
		return false
	}
	found := &kmipkit.LocateResponse{}
	return s.send("Locate", kmipkit.NewLocateRequest(kmipkit.WithName(name)), found) &&
		s.ensure(len(found.UniqueIdentifiers) == 1, "Locate found %d objects of a name that one has",
			len(found.UniqueIdentifiers)) &&
		s.isThePassword(found.UniqueIdentifiers[0].Text)
}

func secretByIdentifier(s *session) bool {
	id, _, ok := s.newSecret()
	return ok && s.isThePassword(id)
}

func secretRevoked(s *session) bool {
	id, name, ok := s.newSecret()
	if !ok || !s.activate(id) || !s.revoke(id, kmipkit.RevocationReasonCodeCessationOfOperation) {
		return false
	}
	_, err := secret(ctx, s.client, "name="+name)
	if err == nil {
		return s.failWrong("a secret that was revoked was read")
	}
	return errors.Is(err, errSecretRevoked) || s.settle("Read the secret", err)
}

var errSecretRevoked = errors.New("it was revoked or destroyed")

// secret is the function that docs/go/keys.md gives to copy
// (bindings/go/examples/config_secret), with an error of its own for what was
// revoked.
func secret(ctx context.Context, client *kmipkit.Client, reference string) (string, error) {
	id := kmipkit.TextID(reference)
	if name, ok := strings.CutPrefix(reference, "name="); ok {
		found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
		if err != nil {
			return "", fmt.Errorf("%s: %w", reference, err)
		}
		if len(found.UniqueIdentifiers) != 1 {
			return "", fmt.Errorf("%s: the KMS has %d objects with that name", reference, len(found.UniqueIdentifiers))
		}
		id = found.UniqueIdentifiers[0]
	}
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	// Set apart, and not an error, with UnreadableAttributesKeep or a profile that has it.
	for _, item := range read.UnreadAttributes {
		if item.Tag == kmipkit.TagState {
			return "", fmt.Errorf("%s: its state cannot be read", reference)
		}
	}
	if state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok &&
		kmipkit.State(state) != kmipkit.StatePreActive && kmipkit.State(state) != kmipkit.StateActive {
		return "", fmt.Errorf("%s: %w", reference, errSecretRevoked)
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer got.Wipe()
	if got.Object.Tag != kmipkit.TagSecretData {
		return "", fmt.Errorf("%s: it is not a Secret Data", reference)
	}
	value, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer value.Wipe()
	if len(value) == 0 {
		return "", fmt.Errorf("%s: it is empty", reference)
	}
	if !utf8.Valid(value) {
		return "", fmt.Errorf("%s: it is not text in UTF-8", reference)
	}
	return string(value), nil
}
