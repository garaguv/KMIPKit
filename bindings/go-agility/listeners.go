package agility

// #include "shim.h"
import "C"

import (
	"fmt"
	"log/slog"
	"runtime/cgo"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"
)

// slot has the handles of the listeners given to the library. It is apart
// from its guard or store so that their cleanup, which may not refer to
// them, deletes them too: one never closed leaks no handle.
type slot struct {
	mu      sync.Mutex
	handles []cgo.Handle
	// The changes begun, and those in progress.
	begun, changing int
}

// change gives handle (0: no listener) to the library with give, which waits
// for the calls of the old listener to end. No lock is held meanwhile: the
// old one may ask for a change too, and be refused by the library. Two
// changes at once leave it unknown which one was last: the old handles then
// stay until the next.
func (s *slot) change(handle cgo.Handle, give func() error) error {
	s.mu.Lock()
	s.begun++
	begun, alone := s.begun, s.changing == 0
	s.changing++
	s.mu.Unlock()

	err := give()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.changing--
	if err != nil {
		if handle != 0 {
			handle.Delete()
		}
		return err
	}
	if alone && s.begun == begun {
		s.drop()
	}
	if handle != 0 {
		s.handles = append(s.handles, handle)
	}
	return nil
}

// forget deletes the handles, once the library calls none of them.
func (s *slot) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop()
}

func (s *slot) drop() {
	for _, handle := range s.handles {
		handle.Delete()
	}
	s.handles = nil
}

//export goAgilityFinding
func goAgilityFinding(user C.uintptr_t, found *C.kmip_agility_finding) {
	defer logPanic("a listener of findings failed; the request goes on")
	listener := cgo.Handle(user).Value().(func(Finding))
	// A field past the size the library gave is not there: an older
	// library's structure is smaller.
	size := uintptr(found.size)
	var finding Finding
	if fits(size, unsafe.Offsetof(found.policy), unsafe.Sizeof(found.policy)) {
		finding.Policy = C.GoString(found.policy)
	}
	if fits(size, unsafe.Offsetof(found.rule), unsafe.Sizeof(found.rule)) {
		finding.Rule = C.GoString(found.rule)
	}
	if fits(size, unsafe.Offsetof(found.kind), unsafe.Sizeof(found.kind)) {
		finding.Kind = FindingKind(found.kind)
	}
	if fits(size, unsafe.Offsetof(found.operation), unsafe.Sizeof(found.operation)) {
		finding.Operation = uint32(found.operation)
	}
	if fits(size, unsafe.Offsetof(found.message), unsafe.Sizeof(found.message)) {
		finding.Message = C.GoString(found.message)
	}
	if fits(size, unsafe.Offsetof(found.enforced), unsafe.Sizeof(found.enforced)) {
		finding.Enforced = bool(found.enforced)
	}
	listener(finding)
}

// logPanic, deferred, ends the panic of a listener, which may not cross into
// the library, and says it in the logs.
func logPanic(message string) {
	if failure := recover(); failure != nil {
		// A logger that panics does not cross either.
		defer func() { _ = recover() }()
		slog.Error(message, "package", "kmipkit-agility", "panic", failure, "stack", string(debug.Stack()))
	}
}

// fits is whether a field at offset, of length bytes, is within size.
func fits(size, offset, length uintptr) bool { return offset+length <= size }

//export goAgilityChange
func goAgilityChange(user C.uintptr_t, changed *C.kmip_agility_change) {
	defer logPanic("a listener of changes failed; the store goes on")
	if listener, is := valueOf(user).(func(Change)); is {
		listener(changeOf(changed))
	}
}

// valueOf is what the handle user has, or nil if it was deleted: a store that
// its own listener closes does not wait for a call on another thread.
func valueOf(user C.uintptr_t) any {
	defer func() { _ = recover() }()
	return cgo.Handle(user).Value()
}

// slots are those of the functions that give the connections of the checks of a
// store, by the name of each; apart from it, as slot.
type slots struct {
	mu    sync.Mutex
	named map[string]*slot
}

func (s *slots) of(name string) *slot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.named[name] == nil {
		if s.named == nil {
			s.named = map[string]*slot{}
		}
		s.named[name] = &slot{}
	}
	return s.named[name]
}

func (s *slots) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, each := range s.named {
		each.forget()
	}
}

// asking is a connection of the library that asks connect each time, and the
// handle of it: whoever gives it to the library deletes it.
func asking(connect func() (Connection, error)) (C.kmip_agility_connection, cgo.Handle, error) {
	connection := C.kmip_agility_connection{size: C.size_t(unsafe.Sizeof(C.kmip_agility_connection{}))}
	if connect == nil {
		return connection, 0, argument("the function that gives the connection is nil")
	}
	if C.kmipkit_agility_go_from_150() == 0 {
		return connection, 0, before150()
	}
	handle := cgo.NewHandle(connect)
	C.kmipkit_agility_go_ask(&connection, C.uintptr_t(handle))
	return connection, handle, nil
}

func before150() error {
	return &Error{Kind: StatusConfiguration, Message: "kmipkit-agility: a function that gives the " +
		"connection needs kmipkit_agility_c 1.5.0 or later, and the library loaded is older"}
}

//export goAgilityConnect
func goAgilityConnect(user C.uintptr_t, connecting *C.kmip_agility_connecting) {
	defer logPanic("a function that gives a connection failed, and so did saying why")
	why := "failed: the store is closed"
	if connect, is := valueOf(user).(func() (Connection, error)); is {
		why = connectWith(connect, connecting)
	}
	if why == "" {
		return
	}
	var texts cstrings
	defer texts.free()
	reason := texts.text(strings.ReplaceAll("the function that gives the connection "+why, "\x00", " "))
	_ = call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmipkit_agility_go_connecting_fail(connecting, reason, e)
	})
}

// connectWith answers connecting with what connect gives, or says why it does not.
func connectWith(connect func() (Connection, error), connecting *C.kmip_agility_connecting) (why string) {
	defer func() {
		if failure := recover(); failure != nil {
			why = fmt.Sprint("panicked: ", failure)
		}
	}()
	connection, err := connect()
	if err == nil {
		var texts cstrings
		defer texts.free()
		err = connection.withC(&texts, func(c *C.kmip_agility_connection) error {
			return call(func(e **C.kmip_agility_error) C.kmip_status {
				return C.kmipkit_agility_go_connecting_use(connecting, c, e)
			})
		})
	}
	if err != nil {
		return "failed: " + err.Error()
	}
	return ""
}

func changeOf(changed *C.kmip_agility_change) Change {
	size := uintptr(changed.size)
	var change Change
	if fits(size, unsafe.Offsetof(changed.policy), unsafe.Sizeof(changed.policy)) {
		change.Policy = C.GoString(changed.policy)
	}
	if fits(size, unsafe.Offsetof(changed.kind), unsafe.Sizeof(changed.kind)) {
		change.Kind = ChangeKind(changed.kind)
	}
	if fits(size, unsafe.Offsetof(changed.message), unsafe.Sizeof(changed.message)) {
		change.Message = C.GoString(changed.message)
	}
	return change
}
