// Envelope encryption (kmipkit.Envelope, docs/envelope.md) against the
// server: data sealed here with a data key that a KMS key protects with
// Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
// moved to another KMS key, one message or a folder of files at once. The
// library does the work: a check that does not pass says what a program that
// seals data cannot do on this server.
//
// The counterpart of verifications/rust/src/checks/envelope.rs: the same
// checks, in the same order, with the same rows, variants and texts.

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var (
	// envelopePlaintext is the data the checks seal.
	envelopePlaintext = []byte("kmipkit envelope")
	// envelopeContext is the context the data is sealed with.
	envelopeContext = []byte("table=users;column=iban")
)

func checksEnvelope(s *session) {
	s.check(areaAgility, "Envelope: seal and open", "an Active AES-256 key",
		"Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", envelopeSealAndOpen)
	s.check(areaAgility, "Envelope: a changed byte or another context is refused",
		"an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", envelopeChanged)
	s.check(areaAgility, "Envelope: rewrap to another key", "two Active AES-256 keys",
		"Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
		envelopeRewrap)
	s.check(areaAgility, "Envelope: rewrap of files, resumable with its journal",
		"three files sealed with one Active AES-256 key, moved to another",
		"Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt",
		envelopeRewrapFiles)
}

// envelopeOf is an envelope of key, closed when the check ends.
func (s *session) envelopeOf(key string) (*kmipkit.Envelope, bool) {
	envelope, err := kmipkit.NewEnvelope(key)
	if !s.settle("Envelope", err) {
		return nil, false
	}
	s.keep(func() { envelope.Close() })
	return envelope, true
}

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
	key, ok := s.kmsKey()
	if !ok {
		return false
	}
	envelope, ok := s.envelopeOf(key)
	if !ok {
		return false
	}
	sealed, ok := s.seal(envelope)
	return ok && s.opens("Open", envelope, sealed, "the data opened is not the data sealed")
}

func envelopeChanged(s *session) bool {
	key, ok := s.kmsKey()
	if !ok {
		return false
	}
	envelope, ok := s.envelopeOf(key)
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
	rewrapped, err := first.Rewrap(s.client, sealed, secondKey)
	return s.settle("Rewrap", err) && s.opens("Open with the second key", second, rewrapped,
		"the data opened after the rewrap is not the data sealed")
}

// envelopeRewrapFiles seals three files with one key, rewraps them to
// another, and runs the rewrap again with the same journal.
func envelopeRewrapFiles(s *session) bool {
	folder, err := os.MkdirTemp("", "kmipkit-interop-")
	if err != nil {
		return s.failWrong("the folder of the files: %v", err)
	}
	defer os.RemoveAll(folder)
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
	if !ok || !s.settle("Envelope", moving.Accept(oldKey)) {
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
			return s.failWrong("a sealed file: %v", err)
		}
		files = append(files, file)
	}
	journal := filepath.Join(folder, "journal.txt")
	if s.connection() == nil {
		return false
	}
	report, err := moving.RewrapFiles(s.client, files, journal)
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
	again, err := moving.RewrapFiles(s.client, files, journal)
	if !s.settle("Rewrap the files again", err) ||
		!s.ensure(again.Rewrapped == 0 && len(again.Failed) == 0,
			"the second run rewrapped %d files and failed %d", again.Rewrapped, len(again.Failed)) {
		return false
	}
	sealed, err := os.ReadFile(files[0])
	if err != nil {
		return s.failWrong("a rewrapped file: %v", err)
	}
	return s.opens("Open with the new key", moving, sealed,
		"a file opened after the rewrap is not the data sealed")
}
