// Package agility is crypto-agility for KMIPKit: policies kept outside the
// program, applied to every request a client sends, and keys made as their
// recipes say (docs/agility.md; the guide: docs/go/agility.md).
//
// It is a module of its own, next to the core's
// (github.com/garaguv/KMIPKit/bindings/go), on the C library
// kmipkit_agility_c, as the core runs on kmipkit_c: the two libraries pass
// each other only messages, in TTLV, and what the policies say of them.
// Everything here may be used from any goroutine: a value's Close waits for
// the calls in progress on it, and a call that starts after fails with
// ErrClosed. A Guard or a Store whose listener uses it has to be closed: the
// garbage collector does not free it.
package agility

// #include <stdlib.h>
// #include <string.h>
// #include "kmipkit_agility.h"
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// abi is the binary interface this package was compiled for, that of the
// kmipkit_agility.h it was built with.
const abi = uint32(C.KMIP_AGILITY_ABI_VERSION)

// As the core's: the library found when the program starts can be another
// than the one it was built with, and one of another ABI would misread what
// this package gives it.
func init() {
	if problem := abiProblem(uint32(C.kmip_agility_abi_version())); problem != "" {
		panic(problem)
	}
	kmipkit.LogsToo(unsafe.Pointer(C.kmip_agility_log_set))
	kmipkit.LoadedToo(unsafe.Pointer(C.kmip_agility_loaded))
}

// abiProblem is why a library of ABI found cannot be used, or "" if it can.
func abiProblem(found uint32) string {
	if found == abi {
		return ""
	}
	return fmt.Sprintf("kmipkit-agility: the C library kmipkit_agility_c has ABI %d, and this "+
		"program was built for ABI %d: run it with a release of kmipkit_agility_c with ABI %d, "+
		"or build it again against the headers of the library it runs with (docs/releases.md)",
		found, abi, abi)
}

// Status is the kind of a failure of the library.
type Status uint32

const (
	// StatusConfiguration: a server profile that does not exist, or a
	// setting that cannot be used.
	StatusConfiguration Status = 1
	// StatusInvalidRequest: a request that cannot be made in the KMIP
	// version asked for, such as a recipe's attribute that version does
	// not have.
	StatusInvalidRequest Status = 5
	// StatusRefused: the guard refused: no policy in force has the recipe,
	// or its policy is deprecated.
	StatusRefused Status = 14
	// StatusInvalidArgument: an argument that cannot be used.
	StatusInvalidArgument Status = 100
	// StatusInternal: what the library, or this package, did not expect,
	// such as an answer of a newer library it does not know.
	StatusInternal Status = 101
	// StatusInvalidPolicy: a policy that cannot be read or is not valid; a
	// signed policy whose signature is missing, of a key not trusted, or
	// wrong.
	StatusInvalidPolicy Status = 120
	// StatusIO: a file that cannot be read.
	StatusIO Status = 121
	// StatusSignature: a key that cannot be read, or a signature that
	// cannot be made.
	StatusSignature Status = 122
	// StatusUnavailable: a store's source could not give its policies the
	// first time.
	StatusUnavailable Status = 123
	// StatusFailed: Deprecate or Restore could not write the new version.
	StatusFailed Status = 124
	// StatusNotFound: no Active key has the name; if a Pre-Active one has,
	// the message has its identifier.
	StatusNotFound Status = 125
	// StatusSeveral: more than one Active key has the name; or, in KeyOrCreate,
	// more than one object and none is Active. Error.Several has them.
	StatusSeveral Status = 126
	// StatusNotAsRecipe: the key is not what the recipe says (from 1.6.0 on,
	// Sensitive and not Extractable too), or its mark names another recipe.
	StatusNotAsRecipe Status = 127
	// StatusNotKnown: the server did not say something that has to be
	// known, or says what cannot be.
	StatusNotKnown Status = 128
	// StatusExpired: the new key could not protect data, for the dates it
	// takes from the old one.
	StatusExpired Status = 129
	// statusSending: the failure of a request, told to the library, ends
	// the task: that failure is returned.
	statusSending Status = 130
	// StatusUnfinished: there are keys of a migration that did not end:
	// Error.Unfinished says which.
	StatusUnfinished Status = 131
	// StatusPlaintextNeeded: the server does not re-encrypt without giving
	// the plaintext to the program, which did not allow it
	// (ReencryptOptions.ThroughTheClient).
	StatusPlaintextNeeded Status = 132
	// StatusWrongData: what the server encrypted again is not the data, or
	// cannot be decrypted: keep the old data.
	StatusWrongData Status = 133
	// StatusNotVerified: the two signatures are not what was asked for:
	// Error.Checks says what each is.
	StatusNotVerified Status = 134
	// StatusInterrupted: KeyOrCreate stopped after its Create, which was done
	// or may have been: Error.Left says what is in the server, Error.During
	// what did not go well, and Error.MayRepeat whether to make the call again;
	// the error of the request that failed, if it is one, is what it wraps. From
	// 2.0.0 on.
	StatusInterrupted Status = 135
)

// Error is what went wrong: its Kind and, for a policy that cannot be read,
// where in its text: Line and Column (from 1; 0 if none) and Key
// ("rules[2].allow", or ""). What the server or the connection says is the
// core's *kmipkit.Error.
type Error struct {
	_ struct{}

	Kind    Status
	Message string
	Line    int
	Column  int
	Key     string
	// Unfinished are the keys, with StatusUnfinished; nil with any other.
	Unfinished *Unfinished
	// Checks is what each signature is, with StatusNotVerified; nil if they
	// were not looked at: one key, or one signature, twice, or two keys of
	// the same algorithm and length.
	Checks *[2]SignatureCheck
	// Several are the objects that have the name, with StatusSeveral. From 2.0.0
	// on.
	Several []kmipkit.ID
	// During is the operation that did not go well, with StatusInterrupted; 0
	// with any other. From 2.0.0 on.
	During kmipkit.Operation
	// MayRepeat is, with StatusInterrupted, whether to make the same call again
	// can make nothing twice. From 2.0.0 on.
	MayRepeat bool
	// Left is what the call made and is in the server, or may be: with
	// StatusInterrupted, and with StatusSeveral if KeyOrCreate made one of the
	// keys. From 2.0.0 on.
	Left []kmipkit.Left

	// cause is the error of the request that failed; back, which of those told
	// to the task it is, 1 being the last.
	cause error
	back  int
}

func (e *Error) Error() string { return e.Message }

// Unwrap gives the error of the request that failed, with StatusInterrupted; nil
// if it is not one, and with any other status. From 2.0.0 on.
func (e *Error) Unwrap() error { return e.cause }

// ErrClosed is the error of an object used after Close.
var ErrClosed = errors.New("kmipkit-agility: used after Close")

// call calls f with a pointer to an error, and gives an *Error if the
// status it returns is not 0.
func call(f func(**C.kmip_agility_error) C.kmip_status) error {
	var failure *C.kmip_agility_error
	status := f(&failure)
	if status == 0 {
		return nil
	}
	if failure == nil {
		return &Error{Kind: Status(status), Message: fmt.Sprintf("kmipkit-agility: status %d", status)}
	}
	defer C.kmip_agility_error_free(failure)
	told := &Error{
		Kind:    Status(status),
		Message: C.GoString(C.kmip_agility_error_message(failure)),
		Line:    int(C.kmip_agility_error_line(failure)),
		Column:  int(C.kmip_agility_error_column(failure)),
		Key:     C.GoString(C.kmip_agility_error_key(failure)),
	}
	told.dataOf(failure)
	return told
}

// argument is the *Error of an argument that cannot be used.
func argument(format string, values ...any) error {
	return &Error{Kind: StatusInvalidArgument, Message: "kmipkit-agility: " + fmt.Sprintf(format, values...)}
}

// cstrings holds the C strings and the other C memory of a call, freed by
// free, and the first text that could not be one.
type cstrings struct {
	list   []*C.char
	blocks [][]byte
	err    error
}

// of is text as a C string; "" is NULL.
func (s *cstrings) of(text string) *C.char {
	if text == "" {
		return nil
	}
	return s.text(text)
}

// text is text as a C string, "" too. A text with a zero byte, which C
// would cut short there, is NULL, and err says so.
func (s *cstrings) text(text string) *C.char {
	if strings.ContainsRune(text, 0) {
		if s.err == nil {
			s.err = argument("a text holds a zero byte, which C cannot carry")
		}
		return nil
	}
	c := C.CString(text)
	s.list = append(s.list, c)
	return c
}

func (s *cstrings) free() {
	for _, c := range s.list {
		clear(unsafe.Slice((*byte)(unsafe.Pointer(c)), C.strlen(c))) // it may be a password
		C.free(unsafe.Pointer(c))
	}
	for _, block := range s.blocks {
		clear(block)
		C.free(unsafe.Pointer(unsafe.SliceData(block)))
	}
}

// taken is the C string the library gave, which is then freed.
func taken(text *C.char) string {
	defer C.kmip_agility_string_free(text)
	return C.GoString(text)
}

// listOf is the texts of a kmip_agility_strings, which is then freed.
func listOf(list *C.kmip_agility_strings) []string {
	defer C.kmip_agility_strings_free(list)
	texts := []string{}
	for index := range C.kmip_agility_strings_count(list) {
		texts = append(texts, C.GoString(C.kmip_agility_strings_at(list, index)))
	}
	return texts
}

// count is a number the library takes as a size_t: a negative one is
// refused instead of becoming a huge one.
func count(name string, n int) (C.size_t, error) {
	if n < 0 {
		return 0, argument("%s is negative (%d)", name, n)
	}
	return C.size_t(n), nil
}

// milliseconds of a duration of the options; a negative one is the caller's
// mistake, and not the library's default, which is 0.
func (t *cstrings) milliseconds(name string, d time.Duration) C.uint64_t {
	if d < 0 && t.err == nil {
		t.err = argument("%s is negative (%v)", name, d)
	}
	return milliseconds(d)
}

// limit is one that may have no limit, any negative one, which is -1 for C.
func limit(d time.Duration) C.int64_t {
	if d < 0 {
		return -1
	}
	return C.int64_t(milliseconds(d))
}

func milliseconds(d time.Duration) C.uint64_t {
	if d <= 0 {
		return 0
	}
	return C.uint64_t(max(d.Milliseconds(), 1))
}

// owned is a pointer P of the library: freed by Close, or once the Go value
// that holds it is no longer reachable. It counts the calls that use it, for
// close to wait for them. Not a sync.RWMutex: a listener uses its guard or
// store inside one of those calls, where a second RLock would wait for a
// Lock that waits for the first.
//
// self is itself: a copy of the holder, which go vet reports, uses the
// pointer, the lock and the count of the original, which frees it once.
type owned[P any] struct {
	self    *owned[P]
	mu      sync.Mutex
	pointer P
	held    bool
	calls   int
	// Closed by the last call, for the close that waits for it.
	idle chan struct{}
	// Closed by the close that frees it, for another at the same time.
	freed chan struct{}
	// Whether leave closed it while a call used it: the last one frees it.
	left    bool
	cleanup runtime.Cleanup
	free    func(P)
}

// own makes holder the owner of pointer, through its field o.
func own[H, P any](holder *H, o *owned[P], pointer P, free func(P)) {
	o.self, o.pointer, o.held, o.free = o, pointer, true, free
	o.cleanup = runtime.AddCleanup(holder, free, pointer)
}

func (o *owned[P]) original() *owned[P] {
	if o.self != nil {
		return o.self
	}
	return o
}

// get is the pointer, not freed until done is called: once, if there is no error.
func (o *owned[P]) get() (P, error) {
	o = o.original()
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.held {
		var none P
		return none, ErrClosed
	}
	o.calls++
	return o.pointer, nil
}

// done ends the use of what get gave. Deferred, it also keeps the holder reachable.
func (o *owned[P]) done() {
	o = o.original()
	o.mu.Lock()
	o.calls--
	if o.calls == 0 && o.idle != nil {
		close(o.idle)
	}
	left, pointer := o.calls == 0 && o.left, o.pointer
	if left {
		var none P
		o.pointer, o.left = none, false
	}
	o.mu.Unlock()
	if left {
		o.free(pointer)
	}
}

// leave closes o without waiting for the calls that use it, which may be
// waiting for this one: the last of them frees it.
func (o *owned[P]) leave() {
	o = o.original()
	o.mu.Lock()
	if !o.held {
		o.mu.Unlock()
		return
	}
	o.held, o.left = false, true
	o.cleanup.Stop()
	// done, of no call but this one.
	o.calls++
	o.mu.Unlock()
	o.done()
}

// take is the pointer, which the caller now owns, once no call uses it;
// freed, if not nil, is closed when the caller has freed it.
func (o *owned[P]) take(freed chan struct{}) (P, error) {
	o = o.original()
	o.mu.Lock()
	var none P
	if !o.held {
		o.mu.Unlock()
		return none, ErrClosed
	}
	pointer := o.pointer
	o.pointer, o.held, o.freed = none, false, freed
	o.cleanup.Stop()
	if o.calls > 0 {
		o.idle = make(chan struct{})
	}
	idle := o.idle
	o.mu.Unlock()
	if idle != nil {
		<-idle
	}
	return pointer, nil
}

// close frees it, once no call uses it; a second close waits for the first.
func (o *owned[P]) close() {
	o = o.original()
	freed := make(chan struct{})
	if pointer, err := o.take(freed); err == nil {
		o.free(pointer)
		close(freed)
		return
	}
	o.mu.Lock()
	freed = o.freed
	o.mu.Unlock()
	if freed != nil {
		<-freed
	}
}

// closeListened closes o, whose listener unset takes away. From inside that
// listener, which runs in a call of o, it is refused, as the library refuses
// unset there: it would wait for itself.
func (o *owned[P]) closeListened(unset error) error {
	if errors.Is(unset, ErrClosed) {
		// Not waiting for the close in progress: it may be waiting for the
		// listener this is called from.
		return nil
	}
	if unset != nil {
		return unset
	}
	o.close()
	return nil
}

// pointers is a C array of keys, allocated with malloc: C may not be given
// Go memory that a C structure points to.
func pointers[P any](keys []P) (*P, func()) {
	if len(keys) == 0 {
		return nil, func() {}
	}
	array := (*P)(C.malloc(C.size_t(len(keys)) * C.size_t(unsafe.Sizeof(uintptr(0)))))
	copy(unsafe.Slice(array, len(keys)), keys)
	return array, func() { C.free(unsafe.Pointer(array)) }
}
