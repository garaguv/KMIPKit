package kmipkit

// Envelope encryption: data sealed here with a key of its own, used once,
// that a key of the KMS protects. docs/envelope.md says what it is, when
// to use it and what each setting costs.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"io"
	"runtime"
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"
)

// SealedInfo is what sealed data says of itself, read without the KMS
// (kmip_sealed_info in C). Nothing of it is authenticated until the data
// is opened.
type SealedInfo struct {
	// Key is the Unique Identifier of the KMS key it names.
	Key string
	// SegmentSize is the size of its segments.
	SegmentSize uint32
	// HeaderSize is the size of its header.
	HeaderSize uint64
	// SealedSize is its size, header included.
	SealedSize uint64
	// PlaintextSize is the size of the data once opened.
	PlaintextSize uint64
}

const (
	// EnvelopeSegmentSize is the size of the segments an Envelope seals
	// unless SetSegmentSize says another: 64 KiB.
	EnvelopeSegmentSize = C.KMIP_ENVELOPE_SEGMENT_SIZE
	// EnvelopeMinSegmentSize is the smallest size SetSegmentSize takes: 16
	// bytes.
	EnvelopeMinSegmentSize = C.KMIP_ENVELOPE_MIN_SEGMENT_SIZE
	// EnvelopeMaxSegmentSize is the largest size SetSegmentSize takes: 16
	// MiB.
	EnvelopeMaxSegmentSize = C.KMIP_ENVELOPE_MAX_SEGMENT_SIZE
	// EnvelopeReuseBytes is how many bytes a reused data key seals unless
	// ReuseDataKeyBytes says another number: 1 GiB.
	EnvelopeReuseBytes = C.KMIP_ENVELOPE_REUSE_BYTES
	// EnvelopeMaxReuseMessages is the most messages one data key seals,
	// whatever ReuseDataKey is told: 2^32.
	EnvelopeMaxReuseMessages = C.KMIP_ENVELOPE_MAX_REUSE_MESSAGES
	// EnvelopeMaxReuseBytes is the most bytes one reused data key seals,
	// whatever ReuseDataKeyBytes is told: 1 TiB.
	EnvelopeMaxReuseBytes = C.KMIP_ENVELOPE_MAX_REUSE_BYTES
)

// Envelope seals and opens data with a KMS key (kmip_envelope in C). The
// KMS sees 32 bytes per message, never the data, and its key never leaves
// it.
//
// The context is bytes of the caller's, not stored, that must be the same
// to open. Data that was changed, or a context or KMS key that is another,
// fails with an *Error of kind StatusIntegrity. It opens only with its own
// key and those given to Accept: the identifier in the data is not
// trusted. Synchronous only. One envelope is used by many goroutines at
// once, each with its own client (a Pool gives them); its settings wait for
// the calls running. From 1.1.0 on; with a kmipkit_c older than that,
// NewEnvelope fails.
type Envelope struct {
	// self is the envelope NewEnvelope made: a copy of the struct is the same one.
	self    *Envelope
	key     string
	mu      sync.RWMutex
	handle  *C.kmip_envelope
	cleanup runtime.Cleanup
	// callers are the threads of the calls that have mu shared.
	callers sync.Map
}

// inCall is whether this goroutine is in a call of the envelope: in a function
// that the call calls, where waiting for its end would be for ever.
func (e *Envelope) inCall() bool {
	e = original(e.self, e)
	// Or the goroutine could move, and find the call of another.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, in := e.callers.Load(uintptr(C.kmipkit_go_thread()))
	return in
}

// share has the envelope shared until what it returns is called. A function
// that a call calls has it already: asking again would wait for a Close that
// waits for the call.
func (e *Envelope) share() (leave func()) {
	e = original(e.self, e)
	if e.inCall() {
		return func() {}
	}
	e.mu.RLock()
	return e.mu.RUnlock
}

// alone has the envelope for a change or its end, after the calls running.
func (e *Envelope) alone() error {
	e = original(e.self, e)
	if e.inCall() {
		return argumentError("the envelope is in a call on this goroutine: a function it calls (a stream, a trace, a request hook, a transport) cannot close it or change its settings")
	}
	e.mu.Lock()
	return nil
}

func envelopeMissing() *Error {
	return &Error{
		Kind: StatusConfiguration,
		Message: libraryPrefix + "the C library has no envelope encryption: " +
			"it is older than kmipkit_c 1.1.0",
		NothingWasSent: true,
	}
}

// NewEnvelope is an envelope that seals with the KMS key key (its Unique
// Identifier: an AES key, Active, that may Encrypt and Decrypt) and opens
// only what it sealed. Close frees it.
func NewEnvelope(key string) (*Envelope, error) {
	if C.kmipkit_go_envelope_present() == 0 {
		return nil, envelopeMissing()
	}
	a := newArena()
	defer a.free()
	text := a.cText(key)
	if a.err != nil {
		return nil, a.err
	}
	var handle *C.kmip_envelope
	var failure *C.kmip_error
	if status := C.kmipkit_go_envelope_new(text, &handle, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	e := &Envelope{handle: handle, key: key}
	e.self = e
	e.cleanup = runtime.AddCleanup(e, func(handle *C.kmip_envelope) { C.kmipkit_go_envelope_free(handle) }, handle)
	return e, nil
}

// Key is the Unique Identifier of the KMS key it seals with, as NewEnvelope
// was given it. From 1.4.0 on.
func (e *Envelope) Key() string { return original(e.self, e).key }

// Close frees the envelope and the data keys it kept, after the calls
// running. Closing again does nothing. It fails, and closes nothing, in a
// function that a call of the envelope calls (its reader or writer, the trace
// of the client).
func (e *Envelope) Close() error {
	e = original(e.self, e)
	if err := e.alone(); err != nil {
		return err
	}
	defer e.mu.Unlock()
	if e.handle != nil {
		e.cleanup.Stop()
		C.kmipkit_go_envelope_free(e.handle)
		e.handle = nil
	}
	return nil
}

// Closed is whether it is closed. While it is being closed, or a setting is
// changed, it waits for that. From 1.3.0 on.
func (e *Envelope) Closed() bool {
	e = original(e.self, e)
	defer e.share()()
	return e.handle == nil
}

func (e *Envelope) set(f func(handle *C.kmip_envelope, a *arena, failure **C.kmip_error) C.kmip_status) error {
	e = original(e.self, e)
	if err := e.alone(); err != nil {
		return err
	}
	defer e.mu.Unlock()
	if e.handle == nil {
		return errClosed("envelope")
	}
	a := newArena()
	defer a.free()
	var failure *C.kmip_error
	status := f(e.handle, a, &failure)
	if a.err != nil {
		return a.err
	}
	if status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// Accept also opens (and rewraps) data sealed with the KMS key key: an
// older one, after a rotation.
func (e *Envelope) Accept(key string) error {
	e = original(e.self, e)
	return e.set(func(handle *C.kmip_envelope, a *arena, failure **C.kmip_error) C.kmip_status {
		text := a.cText(key)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmipkit_go_envelope_accept(handle, text, failure)
	})
}

// AcceptAnyKey opens data sealed with any KMS key the client may use. Off
// by default: whoever can write sealed data then chooses the key it is
// opened with.
func (e *Envelope) AcceptAnyKey() error {
	e = original(e.self, e)
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_accept_any_key(handle, failure)
	})
}

// SetSuite is the suite of what it seals: 1, the default, or 2, for a
// program that must use approved cryptography (docs/fips.md). A library
// before 1.5.0 does not open 2. Any other number makes sealing fail. Opening
// reads the suite from the data, and rewrapping keeps it (docs/envelope.md).
// Needs kmipkit_c 1.5.0 or later.
func (e *Envelope) SetSuite(suite uint32) error {
	e = original(e.self, e)
	if C.kmipkit_go_envelope_suite_present() == 0 {
		return olderThan("SetSuite", "1.5.0")
	}
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_set_suite(handle, C.uint32_t(suite), failure)
	})
}

// SetSegmentSize is the size of the segments it seals, 16 bytes to 16
// MiB; 64 KiB by default.
func (e *Envelope) SetSegmentSize(bytes uint32) error {
	e = original(e.self, e)
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_set_segment_size(handle, C.uint32_t(bytes), failure)
	})
}

// ReuseDataKey seals up to messages messages with one data key, within
// time and up to the bytes of ReuseDataKeyBytes. Off by default; zero for
// either turns it off, and more than 2^32 messages count as 2^32. A time
// under a millisecond counts as one, and a negative one is refused. A KMS key
// revoked still seals until the time passes, or ClearDataKeys.
func (e *Envelope) ReuseDataKey(messages uint64, time time.Duration) error {
	e = original(e.self, e)
	ms, err := wholeMilliseconds("time", time)
	if err != nil {
		return err
	}
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_set_reuse_data_key(handle, C.uint64_t(messages), C.uint64_t(ms), failure)
	})
}

// ReuseDataKeyBytes is how many bytes of data a data key reused by
// ReuseDataKey seals: 1 GiB by default, and more than 1 TiB counts as 1 TiB.
// A message that would pass it gets a new data key; the size of a stream
// counts at its end. Zero turns the reuse off. Needs kmipkit_c 1.3.0 or
// later.
func (e *Envelope) ReuseDataKeyBytes(bytes uint64) error {
	e = original(e.self, e)
	if C.kmipkit_go_data_keys_present() == 0 {
		return olderThan("ReuseDataKeyBytes", "1.3.0")
	}
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_set_reuse_data_key_bytes(handle, C.uint64_t(bytes), failure)
	})
}

// CacheDataKeys keeps up to entries data keys the KMS opened, each for at
// most time. Off by default; zero for either turns it off. A time under a
// millisecond counts as one, and a negative one is refused. A KMS key
// revoked, or a permission withdrawn, still opens until the time passes, or
// ClearDataKeys; and the keys kept open for every client the envelope is
// used with.
func (e *Envelope) CacheDataKeys(entries int, time time.Duration) error {
	e = original(e.self, e)
	if entries < 0 {
		return argumentError("entries is negative: %d", entries)
	}
	ms, err := wholeMilliseconds("time", time)
	if err != nil {
		return err
	}
	return e.set(func(handle *C.kmip_envelope, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmipkit_go_envelope_set_cache_data_keys(handle, C.size_t(entries), C.uint64_t(ms), failure)
	})
}

// ClearDataKeys erases the data keys kept to seal and to open with, without
// waiting for the calls running: the next message of each kind asks the KMS.
// For when the KMS key was revoked or a permission withdrawn. Needs kmipkit_c
// 1.3.0 or later.
func (e *Envelope) ClearDataKeys() error {
	e = original(e.self, e)
	if C.kmipkit_go_data_keys_present() == 0 {
		return olderThan("ClearDataKeys", "1.3.0")
	}
	defer e.share()()
	if e.handle == nil {
		return errClosed("envelope")
	}
	var failure *C.kmip_error
	if status := C.kmipkit_go_envelope_clear_data_keys(e.handle, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

func olderThan(what, version string) error {
	return &Error{
		Kind:           StatusConfiguration,
		Message:        libraryPrefix + "the C library has no " + what + ": it is older than kmipkit_c " + version,
		NothingWasSent: true,
	}
}

// call runs f with the envelope shared and the client held.
func (e *Envelope) call(client *Client, f func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status) error {
	e = original(e.self, e)
	if client == nil {
		return argumentError("no client")
	}
	defer e.share()()
	// The functions the call calls run on its thread, which no other goroutine
	// uses meanwhile.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread := uintptr(C.kmipkit_go_thread())
	if _, nested := e.callers.LoadOrStore(thread, nil); !nested {
		defer e.callers.Delete(thread)
	}
	if e.handle == nil {
		return errClosed("envelope")
	}
	return client.with(func(c *C.kmip_client) error {
		a := newArena()
		defer a.free()
		var failure *C.kmip_error
		status := f(e.handle, c, a, &failure)
		if a.err != nil {
			return a.err
		}
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// cBytes is a C copy of data in the arena, erased when it is freed, and
// its length; a valid pointer for empty data.
func (a *arena) cBytes(data []byte) (*C.uint8_t, C.size_t) {
	if data == nil {
		data = []byte{}
	}
	b := a.bytes(data)
	return b.data, b.len
}

// Seal seals data, bound to context, with one Encrypt of client. Nil is
// sealed as empty data: look first at the error of what read it.
func (e *Envelope) Seal(client *Client, data, context []byte) ([]byte, error) {
	e = original(e.self, e)
	var sealed []byte
	err := e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		d, dl := a.cBytes(data)
		x, xl := a.cBytes(context)
		out := newBuffer()
		status := C.kmipkit_go_envelope_seal(handle, c, d, dl, x, xl, &out, failure)
		if status == C.KMIP_STATUS_OK {
			sealed = takeBuffer(&out)
		}
		return status
	})
	return sealed, err
}

// Open opens sealed, which must have been sealed with context, with one
// Decrypt of client (none if its data key is in the cache).
func (e *Envelope) Open(client *Client, sealed, context []byte) (Secret, error) {
	e = original(e.self, e)
	var opened []byte
	err := e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		s, sl := a.cBytes(sealed)
		x, xl := a.cBytes(context)
		out := newBuffer()
		status := C.kmipkit_go_envelope_open(handle, c, s, sl, x, xl, &out, failure)
		if status == C.KMIP_STATUS_OK {
			opened = takeBuffer(&out)
		}
		return status
	})
	if opened == nil && err == nil {
		opened = []byte{}
	}
	return Secret(opened), err
}

// Rewrap is the same sealed data for the KMS key newKey: only its key part
// changes, the data is copied, and the context is not needed. Its key must
// be one this envelope accepts.
func (e *Envelope) Rewrap(client *Client, sealed []byte, newKey string) ([]byte, error) {
	e = original(e.self, e)
	var rewrapped []byte
	err := e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		s, sl := a.cBytes(sealed)
		key := a.cText(newKey)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		out := newBuffer()
		status := C.kmipkit_go_envelope_rewrap(handle, c, s, sl, key, &out, failure)
		if status == C.KMIP_STATUS_OK {
			rewrapped = takeBuffer(&out)
		}
		return status
	})
	return rewrapped, err
}

func (e *Envelope) stream(seal bool, client *Client, reader io.Reader, writer io.Writer, context []byte) error {
	e = original(e.self, e)
	if reader == nil || writer == nil {
		return argumentError("no reader or no writer")
	}
	streams := &envelopeStreams{reader: reader, writer: writer}
	handle := cgo.NewHandle(streams)
	defer handle.Delete()
	sealing := C.int(0)
	if seal {
		sealing = 1
	}
	err := e.call(client, func(envelope *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		x, xl := a.cBytes(context)
		return C.kmipkit_go_envelope_stream(sealing, envelope, c, C.uintptr_t(handle), x, xl, failure)
	})
	if streams.panicked != nil {
		panic(streams.panicked)
	}
	if streams.failure != nil {
		return streams.failure
	}
	return err
}

// SealStream seals what reader gives until its end to writer, a segment at
// a time. What a stream fails with, this fails with; what it panics with,
// this panics with. A writer that takes fewer bytes than it was given, with no
// error, fails with io.ErrShortWrite; a reader ends with io.EOF and nothing
// else.
func (e *Envelope) SealStream(client *Client, reader io.Reader, writer io.Writer, context []byte) error {
	e = original(e.self, e)
	return e.stream(true, client, reader, writer, context)
}

// OpenStream opens what reader gives to writer, a segment at a time.
// Bytes are written to writer before the end is verified: if this fails,
// discard everything it wrote. OpenFile does that for files.
func (e *Envelope) OpenStream(client *Client, reader io.Reader, writer io.Writer, context []byte) error {
	e = original(e.self, e)
	return e.stream(false, client, reader, writer, context)
}

func (e *Envelope) file(seal bool, client *Client, source, target string, context []byte) error {
	e = original(e.self, e)
	sealing := C.int(0)
	if seal {
		sealing = 1
	}
	return e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		s, t := a.cText(source), a.cText(target)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		x, xl := a.cBytes(context)
		return C.kmipkit_go_envelope_file(sealing, handle, c, s, t, x, xl, failure)
	})
}

// SealFile seals the file source into the file target, written beside it
// and renamed at the end: whole or not at all. If all that fails is to write
// that rename to the disk (Unix), the error says that target was replaced.
func (e *Envelope) SealFile(client *Client, source, target string, context []byte) error {
	e = original(e.self, e)
	return e.file(true, client, source, target, context)
}

// OpenFile opens the file source into the file target, written to a new
// file beside it that only its owner may read (on Unix) and renamed only
// once the last segment is verified: a failure leaves target as it was and
// removes what was written, but for the one after the rename, whose error says
// that target was replaced.
func (e *Envelope) OpenFile(client *Client, source, target string, context []byte) error {
	e = original(e.self, e)
	return e.file(false, client, source, target, context)
}

// RewrapFile is Rewrap of the file source into the file target, which may
// be source: whole or not at all. An error after the rename says that target
// was replaced.
func (e *Envelope) RewrapFile(client *Client, source, target, newKey string) error {
	e = original(e.self, e)
	return e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		s, t, key := a.cText(source), a.cText(target), a.cText(newKey)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmipkit_go_envelope_rewrap_file(handle, c, s, t, key, failure)
	})
}

// RewrapReport is what RewrapFiles did (kmip_rewrap_report in C).
type RewrapReport struct {
	// Rewrapped is how many files this run rewrapped.
	Rewrapped uint64
	// Already is how many were already under the envelope's key.
	Already uint64
	// Failed is each file that failed, in order, with its error; it was
	// left as it was, unless the error says that it was replaced.
	Failed []RewrapFailure
}

// RewrapFailure is a file RewrapFiles could not move, and why.
type RewrapFailure struct {
	File string
	Err  *Error
}

// RewrapFiles moves the sealed files to this envelope's key, in place: what
// a rotation of the KMS key needs. A file already under it is left alone;
// any other is rewrapped, so its key must be one the envelope accepts.
// The header of each file is read, every time, so a run that was stopped goes
// on where it was when it is run again. A file that fails is in the report
// with its error, and the others go on. A path given twice is done, and
// counted, once (with a kmipkit_c of 1.4.0). The error returned is for the call
// itself: a closed client or envelope, a path no C text can hold.
// Needs kmipkit_c 1.2.0 or later.
func (e *Envelope) RewrapFiles(client *Client, files []string) (RewrapReport, error) {
	e = original(e.self, e)
	if C.kmipkit_go_rewrap_files_present() == 0 {
		return RewrapReport{}, &Error{
			Kind:           StatusConfiguration,
			Message:        libraryPrefix + "the C library has no RewrapFiles: it is older than kmipkit_c 1.2.0",
			NothingWasSent: true,
		}
	}
	var out RewrapReport
	err := e.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		list := a.texts(files)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		var report *C.kmip_rewrap_report
		status := C.kmipkit_go_envelope_rewrap_files(handle, c, list.items, list.count, &report, failure)
		if status != C.KMIP_STATUS_OK {
			return status
		}
		defer C.kmipkit_go_rewrap_report_free(report)
		out.Rewrapped = uint64(C.kmipkit_go_rewrap_report_rewrapped(report))
		out.Already = uint64(C.kmipkit_go_rewrap_report_already(report))
		for i := C.size_t(0); i < C.kmipkit_go_rewrap_report_failed_count(report); i++ {
			// readError reads the status from the error, never null here.
			lent := C.kmipkit_go_rewrap_report_failed_error(report, i)
			out.Failed = append(out.Failed, RewrapFailure{
				File: goText(C.kmipkit_go_rewrap_report_failed_path(report, i)),
				Err:  readError(C.KMIP_STATUS_INTEGRITY, (*C.kmip_error)(unsafe.Pointer(lent))),
			})
		}
		return status
	})
	return out, err
}

func takeSealedInfo(info *C.kmip_sealed_info) SealedInfo {
	defer C.kmipkit_go_sealed_info_free(info)
	return SealedInfo{
		Key:           goText(info.key),
		SegmentSize:   uint32(info.segment_size),
		HeaderSize:    uint64(info.header_size),
		SealedSize:    uint64(info.sealed_size),
		PlaintextSize: uint64(info.plaintext_size),
	}
}

// EnvelopeInfo is what sealed says of itself, without the KMS.
func EnvelopeInfo(sealed []byte) (SealedInfo, error) {
	if C.kmipkit_go_envelope_present() == 0 {
		return SealedInfo{}, envelopeMissing()
	}
	a := newArena()
	defer a.free()
	s, sl := a.cBytes(sealed)
	var info *C.kmip_sealed_info
	var failure *C.kmip_error
	if status := C.kmipkit_go_envelope_info(s, sl, &info, &failure); status != C.KMIP_STATUS_OK {
		return SealedInfo{}, newError(status, failure)
	}
	return takeSealedInfo(info), nil
}

// EnvelopeInfoFile is what the sealed file path says of itself, without
// the KMS.
func EnvelopeInfoFile(path string) (SealedInfo, error) {
	if C.kmipkit_go_envelope_present() == 0 {
		return SealedInfo{}, envelopeMissing()
	}
	a := newArena()
	defer a.free()
	p := a.cText(path)
	if a.err != nil {
		return SealedInfo{}, a.err
	}
	var info *C.kmip_sealed_info
	var failure *C.kmip_error
	if status := C.kmipkit_go_envelope_info_file(p, &info, &failure); status != C.KMIP_STATUS_OK {
		return SealedInfo{}, newError(status, failure)
	}
	return takeSealedInfo(info), nil
}
