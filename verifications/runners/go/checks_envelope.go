// Envelope encryption (kmipkit.Envelope, docs/envelope.md) against the
// server: data sealed here with a data key that a KMS key protects with
// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
// moved to another KMS key, one message or a folder of files at once. The
// library does the work: a check that does not pass says what a program that
// seals data cannot do on this server.
//
// The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
// checks, in the same order, with the same rows, variants and texts.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var (
	// envelopePlaintext is the data the checks seal.
	envelopePlaintext = []byte("kmipkit envelope")
	// envelopeContext is the context the data is sealed with.
	envelopeContext = []byte("table=users;column=iban")
)

// needsEnvelope is what the server has to have for any of it.
var needsEnvelope = []string{"Encrypt", "Decrypt"}

func checksEnvelope(s *session) {
	check := func(row, variant, sent string, body checkBody) {
		s.checkIf(areaEnvelope, row, variant, sent, needsEnvelope, body)
	}
	// [data-envelope/seal-and-open]
	// What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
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
	check("Envelope: seal and open", "an Active AES-256 key",
		"Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", envelopeSealAndOpen)
	// [data-envelope/a-changed-byte-or-another-context]
	// Sealed data are refused if one byte changes, or if they are opened for something else than
	// they were sealed for.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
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
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	check("Envelope: a changed byte or another context is refused",
		"an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", envelopeChanged)
	// [data-envelope/rewrap-to-another-key]
	// The data key goes to another key of the KMS, and the data are opened with it without being
	// encrypted again.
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
	check("Envelope: rewrap to another key", "two Active AES-256 keys",
		"Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
		envelopeRewrap)
	// [data-envelope/rewrap-of-files-resumable]
	// Files that are moved to another key of the KMS, and a run that was stopped goes on where it
	// was.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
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
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	check("Envelope: rewrap of files, resumable",
		"three files sealed with one Active AES-256 key, moved to another",
		"Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt",
		envelopeRewrapFiles)
	// [data-envelope/the-two-suites]
	// Both formats of sealed data are opened, and each has the size that is documented.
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
	check("Envelope: the two suites", "an Active AES-256 key",
		"Create; Activate; Encrypt and Decrypt (for each suite)", envelopeSuites)
	// [data-envelope/a-data-key-used-again]
	// Five messages with one data key ask the KMS to encrypt once, and the five are opened.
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
	check("Envelope: a data key used again", "5 messages with one data key",
		"Create; Activate; Encrypt (one data key); Decrypt (5 times)", envelopeDataKeyUsedAgain)
	// [data-envelope/streams-read-in-pieces]
	// A stream of any size, read in pieces of any length, is opened as it was, and is refused in
	// another context.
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
	//         value="4B4B45560101000000000010"/>
	//   </RequestPayload>
	check("Envelope: streams read in pieces", "the 11 sizes of the common test",
		"Create; Activate; Encrypt; Decrypt (for each size)", envelopeStreamsInPieces)
	// [data-envelope/a-writer-that-takes-a-part-each-time]
	// A destination that takes a part of what it is given each time has it all at the end.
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
	check("Envelope: a writer that takes a part each time", "100000 bytes, 1000 at most each time",
		"Create; Activate; Encrypt; Decrypt", envelopeWrittenInParts)
	// [data-envelope/a-writer-that-fails]
	// When the destination fails, the program has its error, and not one of the library.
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
	check("Envelope: a writer that fails", "after 1000 bytes of 100000",
		"Create; Activate; Encrypt", envelopeWriterThatFails)
	// [data-envelope/a-reader-that-fails]
	// When the source fails, the program has its error, and not one of the library.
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
	check("Envelope: a reader that fails", "after 1000 bytes",
		"Create; Activate; Encrypt", envelopeReaderThatFails)
	// [data-envelope/data-keys-forgotten-in-the-middle]
	// A stream that began goes on though the program tells the envelope to forget its data keys.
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
	check("Envelope: data keys forgotten in the middle of a stream", "a writer that forgets them each time",
		"Create; Activate; Encrypt; Decrypt", envelopeClearedFromAStream)
	// [data-envelope/a-large-file]
	// A file of --file-size bytes is sealed and opened in pieces, the same. In another context it
	// is refused, and nothing is left of it.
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
	check("Envelope: a large file", "of --file-size bytes",
		"Create; Activate; Encrypt; Decrypt (twice)", envelopeLargeFile)
	// [data-envelope/the-same-file-twice-in-a-rewrap]
	// A file that is named twice is moved once, and one that is no sealed data is told as a failure
	// each time.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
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
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	check("Envelope: the same file twice in a rewrap", "with a file that is no sealed data, twice",
		"Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)", envelopeSameFileTwice)
}

// envelopeOf is an envelope of key, closed when the check ends.
func (s *session) envelopeOf(key string) (*kmipkit.Envelope, bool) {
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
	if !s.settle("Envelope", err) {
		return nil, false
	}
	s.keep(func() { envelope.Close() })
	return envelope, true
}

// envelopeOfNewKey is an envelope of a key made for the check.
func (s *session) envelopeOfNewKey() (*kmipkit.Envelope, bool) {
	key, ok := s.kmsKey()
	if !ok {
		return nil, false
	}
	return s.envelopeOf(key)
}

// folder is a folder for the files of a check, removed when it ends.
func (s *session) folder() (string, bool) {
	folder, err := os.MkdirTemp("", "kmipkit-interop-")
	if err != nil {
		return "", s.failFile(err)
	}
	s.keep(func() { os.RemoveAll(folder) })
	return folder, true
}

// failFile is a failure of the disk of this side. Always returns false.
func (s *session) failFile(err error) bool { return s.failWrong("a file of this program: %v", err) }

// kmsKey is an Active AES-256 key that may Encrypt and Decrypt, destroyed
// when the check ends.
func (s *session) kmsKey() (string, bool) {
	return s.activeAES(256, cipherUsage)
}

func (s *session) seal(envelope *kmipkit.Envelope) ([]byte, bool) {
	if s.connection() == nil {
		return nil, false
	}
	sealed, err := envelope.Seal(s.client, envelopePlaintext, envelopeContext)
	return sealed, s.settle("Seal", err)
}

// opens opens sealed with the context of the checks and fails unless it is
// the data sealed.
func (s *session) opens(step string, envelope *kmipkit.Envelope, sealed []byte, what string) bool {
	if s.connection() == nil {
		return false
	}
	opened, err := envelope.Open(s.client, sealed, envelopeContext)
	return s.settle(step, err) && s.ensure(bytes.Equal(opened, envelopePlaintext), "%s", what)
}

// refusedOpen is an Open that must be refused as not authentic, and not for
// another reason.
func (s *session) refusedOpen(step string, envelope *kmipkit.Envelope, sealed, context []byte) bool {
	if s.connection() == nil {
		return false
	}
	_, err := envelope.Open(s.client, sealed, context)
	if err == nil {
		return s.failWrong("%s was not refused", step)
	}
	return failure(err).Kind == kmipkit.StatusIntegrity || s.settle(step, err)
}

func envelopeSealAndOpen(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	sealed, ok := s.seal(envelope)
	return ok && s.opens("Open", envelope, sealed, "the data opened is not the data sealed")
}

func envelopeChanged(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	sealed, ok := s.seal(envelope)
	if !ok || !s.refusedOpen("Open with another context", envelope, sealed, []byte("another context")) {
		return false
	}
	sealed[len(sealed)-1] ^= 1
	return s.refusedOpen("Open of a changed byte", envelope, sealed, envelopeContext)
}

func envelopeRewrap(s *session) bool {
	firstKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	secondKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	first, ok := s.envelopeOf(firstKey)
	if !ok {
		return false
	}
	second, ok := s.envelopeOf(secondKey)
	if !ok {
		return false
	}
	sealed, ok := s.seal(first)
	if !ok || s.connection() == nil {
		return false
	}
	rewrapped, err := first.Rewrap(s.client, sealed, kmipkit.TextID(secondKey))
	return s.settle("Rewrap", err) && s.opens("Open with the second key", second, rewrapped,
		"the data opened after the rewrap is not the data sealed")
}

// envelopeRewrapFiles seals three files with one key, rewraps them to
// another, and runs the rewrap again.
func envelopeRewrapFiles(s *session) bool {
	folder, ok := s.folder()
	if !ok {
		return false
	}
	oldKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	newKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	first, ok := s.envelopeOf(oldKey)
	if !ok {
		return false
	}
	moving, ok := s.envelopeOf(newKey)
	if !ok || !s.settle("Envelope", moving.Accept(kmipkit.TextID(oldKey))) {
		return false
	}
	var files []string
	for index := range 3 {
		file := filepath.Join(folder, fmt.Sprintf("%d.sealed", index))
		sealed, ok := s.seal(first)
		if !ok {
			return false
		}
		if err := os.WriteFile(file, sealed, 0o600); err != nil {
			return s.failFile(err)
		}
		files = append(files, file)
	}
	if s.connection() == nil {
		return false
	}
	report, err := moving.RewrapFiles(s.client, files)
	if !s.settle("Rewrap the files", err) {
		return false
	}
	if len(report.Failed) > 0 {
		return s.failWrong("%d of the files failed, %s: %s", len(report.Failed),
			report.Failed[0].File, report.Failed[0].Err.Message)
	}
	if !s.ensure(report.Rewrapped == uint64(len(files)), "%d files rewrapped of %d",
		report.Rewrapped, len(files)) || s.connection() == nil {
		return false
	}
	again, err := moving.RewrapFiles(s.client, files)
	if !s.settle("Rewrap the files again", err) ||
		!s.ensure(again.Rewrapped == 0 && len(again.Failed) == 0,
			"the second run rewrapped %d files and failed %d", again.Rewrapped, len(again.Failed)) {
		return false
	}
	sealed, err := os.ReadFile(files[0])
	if err != nil {
		return s.failFile(err)
	}
	onlyNew, ok := s.envelopeOf(newKey)
	return ok && s.opens("Open with the new key", onlyNew, sealed,
		"a file opened after the rewrap is not the data sealed")
}

func envelopeSuites(s *session) bool {
	key, ok := s.kmsKey()
	if !ok {
		return false
	}
	for suite, takes := range []uint64{16, 28} {
		number := uint32(suite + 1)
		envelope, ok := s.envelopeOf(key)
		if !ok || !s.settle("Envelope", envelope.SetSuite(number)) {
			return false
		}
		sealed, ok := s.seal(envelope)
		if !ok {
			return false
		}
		info, err := kmipkit.EnvelopeInfo(sealed)
		if !s.settle("Read the header", err) {
			return false
		}
		// The tag of its only segment and, in the suite 2, the nonce.
		more := info.SealedSize - info.HeaderSize - info.PlaintextSize
		if !s.ensure(more == takes, "the suite %d takes %d bytes in a segment, not %d", number, more, takes) {
			return false
		}
		// Who opens does not say which: the data does.
		opening, ok := s.envelopeOf(key)
		if !ok || !s.opens("Open", opening, sealed,
			fmt.Sprintf("what was sealed with the suite %d is not what was opened", number)) {
			return false
		}
	}
	return true
}

func envelopeDataKeyUsedAgain(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok || !s.settle("Envelope", envelope.ReuseDataKey(5, time.Minute)) || s.connection() == nil {
		return false
	}
	encrypts := 0
	if !s.settle("Set the request hook", s.client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		for _, item := range message.Children(kmipkit.TagBatchItem) {
			if childEnumeration(item, kmipkit.TagOperation) == uint32(kmipkit.OperationEncrypt) {
				encrypts++
			}
		}
		return kmipkit.Send()
	})) {
		return false
	}
	var messages [][]byte
	for range 5 {
		sealed, ok := s.seal(envelope)
		if !ok {
			s.reconnect()
			return false
		}
		messages = append(messages, sealed)
	}
	// The connection has the hook: nothing else has to inherit it.
	s.reconnect()
	if !s.ensure(encrypts == 1, "5 messages asked the server to encrypt %d data keys, not 1", encrypts) {
		return false
	}
	for _, sealed := range messages {
		if !s.opens("Open", envelope, sealed, "a message is not what was sealed") {
			return false
		}
	}
	return true
}

// envelopeData is size bytes: 0, 1, 2... 255, 0...
func envelopeData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}

// streamCase is a line of the common case envelope_streams_in_pieces
// (tests/common/cases.txt): the size of a segment and of the data, the most
// bytes of a read, and the context.
type streamCase struct {
	segment uint32
	size    int
	most    int
	context string
}

// The file is not beside the program when it runs, and Go embeds nothing from
// out of the module: common_test.go compares them.
var streamCases = []streamCase{
	{16, 0, 1, ""},
	{16, 1, 1, "\x00"},
	{16, 15, 1, ""},
	{16, 16, 5, "\xff\x00\xfe"},
	{16, 17, 16, ""},
	{16, 32, 17, "ñ"},
	{16, 100, 7, "a\x00b"},
	{65536, 65535, 4096, ""},
	{65536, 65536, 1000, ""},
	{65536, 65537, 65537, ""},
	{65536, 200000, 999, "table=users;column=iban"},
}

// pieces gives at most `most` bytes in each read.
type pieces struct {
	from io.Reader
	most int
}

func (p pieces) Read(buffer []byte) (int, error) {
	return p.from.Read(buffer[:min(len(buffer), p.most)])
}

func envelopeStreamsInPieces(s *session) bool {
	key, ok := s.kmsKey()
	if !ok {
		return false
	}
	for _, c := range streamCases {
		envelope, ok := s.envelopeOf(key)
		if !ok || !s.settle("Envelope", envelope.SetSegmentSize(c.segment)) {
			return false
		}
		plain, context := envelopeData(c.size), []byte(c.context)
		var sealed, opened bytes.Buffer
		if !s.stream("Seal", envelope.SealStream, pieces{bytes.NewReader(plain), c.most}, &sealed, context) ||
			!s.stream("Open", envelope.OpenStream, pieces{bytes.NewReader(sealed.Bytes()), c.most}, &opened, context) ||
			!s.ensure(bytes.Equal(opened.Bytes(), plain), "%+v: what was opened is not what was sealed", c) {
			return false
		}
		info, err := kmipkit.EnvelopeInfo(sealed.Bytes())
		if !s.settle("Read the header", err) ||
			!s.ensure(info.SegmentSize == c.segment && info.PlaintextSize == uint64(c.size),
				"%+v: the header says others", c) ||
			!s.refusedOpen("Open with a byte more of context", envelope, sealed.Bytes(), append(context, 0)) {
			return false
		}
	}
	return true
}

// stream seals or opens a stream on the client of the session.
func (s *session) stream(step string, call func(*kmipkit.Client, io.Reader, io.Writer, []byte) error,
	reader io.Reader, writer io.Writer, context []byte) bool {
	return s.connection() != nil && s.settle(step, call(s.client, reader, writer, context))
}

// parts takes at most 1000 bytes of what it is given.
type parts struct{ bytes.Buffer }

func (p *parts) Write(data []byte) (int, error) { return p.Buffer.Write(data[:min(len(data), 1000)]) }

func envelopeWrittenInParts(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	plain := envelopeData(100000)
	var whole bytes.Buffer
	if !s.stream("Seal", envelope.SealStream, bytes.NewReader(plain), &whole, nil) {
		return false
	}
	// An io.Writer that takes less than it is given has failed: what cannot be
	// is that it ends well.
	return s.fails(envelope.SealStream(s.client, bytes.NewReader(plain), &parts{}, nil), io.ErrShortWrite) &&
		s.connection() != nil &&
		s.fails(envelope.OpenStream(s.client, &whole, &parts{}, nil), io.ErrShortWrite)
}

// failsAfter takes, or gives, so many bytes and then fails.
type failsAfter struct {
	left int
	err  error
}

func (f *failsAfter) next(wanted int) (int, error) {
	taken := min(wanted, f.left)
	f.left -= taken
	if taken < wanted && taken == 0 {
		return 0, f.err
	}
	return taken, nil
}

func (f *failsAfter) Read(buffer []byte) (int, error) { return f.next(len(buffer)) }

func (f *failsAfter) Write(data []byte) (int, error) {
	taken, err := f.next(len(data))
	if taken < len(data) {
		err = f.err
	}
	return taken, err
}

// fails: err has to be this failure, or be caused by it.
func (s *session) fails(err, expected error) bool {
	if err == nil {
		return s.failWrong("it did not fail with \"%v\"", expected)
	}
	if isTransportFailure(failure(err).Kind) {
		s.dropClient()
	}
	return s.ensure(errors.Is(err, expected), "the error does not say \"%v\": %v", expected, err)
}

func envelopeWriterThatFails(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok || s.connection() == nil {
		return false
	}
	full := errors.New("the disk is full")
	return s.fails(envelope.SealStream(s.client, bytes.NewReader(envelopeData(100000)),
		&failsAfter{1000, full}, nil), full)
}

func envelopeReaderThatFails(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok || s.connection() == nil {
		return false
	}
	cut := errors.New("the line was cut")
	return s.fails(envelope.SealStream(s.client, &failsAfter{1000, cut}, io.Discard, nil), cut)
}

// clears forgets the data keys of the envelope that writes to it.
type clears struct {
	bytes.Buffer
	envelope *kmipkit.Envelope
}

func (c *clears) Write(data []byte) (int, error) {
	if err := c.envelope.ClearDataKeys(); err != nil {
		return 0, err
	}
	return c.Buffer.Write(data)
}

func envelopeClearedFromAStream(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok || !s.settle("Envelope", envelope.ReuseDataKey(10, time.Minute)) {
		return false
	}
	plain := envelopeData(1000)
	target := &clears{envelope: envelope}
	if !s.stream("Seal", envelope.SealStream, bytes.NewReader(plain), target, nil) || s.connection() == nil {
		return false
	}
	opened, err := envelope.Open(s.client, target.Bytes(), nil)
	return s.settle("Open", err) && s.ensure(bytes.Equal(opened, plain), "what was opened is not what was sealed")
}

func envelopeLargeFile(s *session) bool {
	envelope, ok := s.envelopeOfNewKey()
	if !ok {
		return false
	}
	folder, ok := s.folder()
	if !ok || s.connection() == nil {
		return false
	}
	file := func(name string) string { return filepath.Join(folder, name) }
	size := numberOption("file-size", 5*1024*1024+1, maxFileSize, "a number")
	if err := writeEnvelopeData(file("plain"), size); err != nil {
		return s.failFile(err)
	}
	context := []byte("a file")
	if !s.settle("Seal", envelope.SealFile(s.client, file("plain"), file("sealed"), context)) ||
		s.connection() == nil ||
		!s.settle("Open", envelope.OpenFile(s.client, file("sealed"), file("opened"), context)) {
		return false
	}
	same, err := sameFiles(file("plain"), file("opened"))
	if err != nil {
		return s.failFile(err)
	}
	if !s.ensure(same, "the file that was opened is not the one that was sealed") || s.connection() == nil {
		return false
	}
	err = envelope.OpenFile(s.client, file("sealed"), file("none"), []byte("another"))
	if err == nil {
		return s.failWrong("Open with another context was not refused")
	}
	if failure(err).Kind != kmipkit.StatusIntegrity {
		return s.settle("Open with another context", err)
	}
	_, err = os.Stat(file("none"))
	return s.ensure(os.IsNotExist(err), "a file that does not open was left")
}

// writeEnvelopeData writes size bytes of envelopeData: up to 1 GiB, so not in
// memory.
func writeEnvelopeData(path string, size int64) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	piece := envelopeData(1 << 16)
	for left := size; left > 0 && err == nil; left -= int64(len(piece)) {
		_, err = file.Write(piece[:min(left, int64(len(piece)))])
	}
	return errors.Join(err, file.Close())
}

func sameFiles(one, other string) (bool, error) {
	first, err := os.Open(one)
	if err != nil {
		return false, err
	}
	defer first.Close()
	second, err := os.Open(other)
	if err != nil {
		return false, err
	}
	defer second.Close()
	a, b := make([]byte, 1<<16), make([]byte, 1<<16)
	for {
		readA, errA := io.ReadFull(first, a)
		readB, errB := io.ReadFull(second, b)
		if !bytes.Equal(a[:readA], b[:readB]) {
			return false, nil
		}
		if errA != nil || errB != nil {
			// Both files end here, or one of them cannot be read.
			for _, err := range []error{errA, errB} {
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					return false, err
				}
			}
			return true, nil
		}
	}
}

func envelopeSameFileTwice(s *session) bool {
	oldKey, ok := s.kmsKey()
	if !ok {
		return false
	}
	moving, ok := s.envelopeOfNewKey()
	if !ok || !s.settle("Envelope", moving.Accept(kmipkit.TextID(oldKey))) {
		return false
	}
	folder, ok := s.folder()
	if !ok {
		return false
	}
	old, ok := s.envelopeOf(oldKey)
	if !ok {
		return false
	}
	data, ok := s.seal(old)
	if !ok || s.connection() == nil {
		return false
	}
	sealed, broken := filepath.Join(folder, "sealed"), filepath.Join(folder, "broken")
	if err := errors.Join(os.WriteFile(sealed, data, 0o600),
		os.WriteFile(broken, []byte("no sealed data"), 0o600)); err != nil {
		return s.failFile(err)
	}
	report, err := moving.RewrapFiles(s.client, []string{sealed, broken, sealed, broken})
	return s.settle("Rewrap the files", err) &&
		s.ensure(report.Rewrapped == 1 && report.Already == 0 && len(report.Failed) == 1,
			"rewrapped, already and failed are (%d, %d, %d), not (1, 0, 1)",
			report.Rewrapped, report.Already, len(report.Failed))
}
