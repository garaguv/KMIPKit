package kmipkit

// The objects of a server moved to another. docs/transfer.md has what is moved,
// what each way loses, how to put the wrapping key in both servers, and what does
// not work.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// TransferOutcome is what happened to an object of a [Transfer].
type TransferOutcome uint32

// The outcomes.
const (
	// TransferMoved: this run put the object in the target, and both servers say
	// the same of it.
	TransferMoved TransferOutcome = C.KMIP_TRANSFER_OUTCOME_MOVED
	// TransferAlreadyThere: it was there already, by an earlier run, and both
	// servers say the same of it.
	TransferAlreadyThere TransferOutcome = C.KMIP_TRANSFER_OUTCOME_ALREADY_THERE
	// TransferWouldMove: only in a rehearsal; it would be moved.
	TransferWouldMove TransferOutcome = C.KMIP_TRANSFER_OUTCOME_WOULD_MOVE
	// TransferDiffers: it is in the target, and the servers do not say the same
	// of it or it could not be compared; the reason says which.
	TransferDiffers TransferOutcome = C.KMIP_TRANSFER_OUTCOME_DIFFERS
	// TransferNotMoved: it is not in the target, or it is not known.
	TransferNotMoved TransferOutcome = C.KMIP_TRANSFER_OUTCOME_NOT_MOVED
)

// String is the outcome in the words of the report.
func (o TransferOutcome) String() string {
	return named(o, map[TransferOutcome]string{
		TransferMoved: "moved", TransferAlreadyThere: "already there", TransferWouldMove: "would move",
		TransferDiffers: "differs", TransferNotMoved: "not moved",
	})
}

// TransferWay is how a [Transfer] makes an object in the target; 0 if it did not
// get there.
type TransferWay uint32

// The ways.
const (
	// TransferImport is with Import, which takes the state, the dates and the
	// identifier.
	TransferImport TransferWay = C.KMIP_TRANSFER_WAY_IMPORT
	// TransferRegister is with Register, and its state rebuilt with other
	// operations.
	TransferRegister TransferWay = C.KMIP_TRANSFER_WAY_REGISTER
)

// String is the operation.
func (w TransferWay) String() string {
	return named(w, map[TransferWay]string{0: "", TransferImport: "Import", TransferRegister: "Register"})
}

// TransferMaterial is how the material of an object travels in a [Transfer]; 0 if
// it did not get there.
type TransferMaterial uint32

// The ways the material travels.
const (
	// TransferWrapped: wrapped by the source with the key both servers have.
	TransferWrapped TransferMaterial = C.KMIP_TRANSFER_MATERIAL_WRAPPED
	// TransferAsStored: wrapped with another key, as the source keeps it.
	TransferAsStored TransferMaterial = C.KMIP_TRANSFER_MATERIAL_AS_STORED
	// TransferPublic: not secret; a certificate, a public key.
	TransferPublic TransferMaterial = C.KMIP_TRANSFER_MATERIAL_PUBLIC
	// TransferClear: in clear through the memory of this process.
	TransferClear TransferMaterial = C.KMIP_TRANSFER_MATERIAL_CLEAR
)

// String is the way in words.
func (m TransferMaterial) String() string {
	return named(m, map[TransferMaterial]string{
		0: "", TransferWrapped: "wrapped", TransferAsStored: "as stored", TransferPublic: "public",
		TransferClear: "in clear",
	})
}

func named[T ~uint32](value T, names map[T]string) string {
	if name, known := names[value]; known {
		return name
	}
	return fmt.Sprintf("%T(%d)", value, uint32(value))
}

// TransferOptions is how a [Transfer] is done (kmip_transfer_options in C). The
// zero value moves all that the client of the source can see, and no secret
// material: say how it may travel with the wrapping key or AllowClearMaterial.
type TransferOptions struct {
	// DryRun is a rehearsal: it asks both servers and says what would happen to
	// each object. Nothing is written in either, nor is the journal written.
	DryRun bool
	// Only these objects, by their Unique Identifier in the source. Nil moves
	// everything the client can see, and a slice nothing was appended to is
	// nil: with a list that is found or filtered, set OnlyThese.
	Only []string
	// OnlyThese says that Only is the whole list, even if it is empty: nil
	// then moves none. From 1.4.0 on.
	OnlyThese bool
	// WrappingKeyInSource is the key that wraps the others on the way: an AES
	// key Active in both servers, by its Unique Identifier in the source. With
	// WrappingKeyInTarget. It is a text (TextID), and an empty one is a key
	// that is not there, not none: only the zero ID of both is no key.
	WrappingKeyInSource ID
	// WrappingKeyInTarget is the same key, by its Unique Identifier in the
	// target.
	WrappingKeyInTarget ID
	// AllowClearMaterial lets secret material pass in clear through the memory
	// of this process, where it cannot go wrapped. Without it, such an object
	// is not moved.
	AllowClearMaterial bool
	// RegisterOnly uses Register also if the target has Import.
	RegisterOnly bool
	// CheckUse uses each key: the target encrypts or signs, and the key
	// of the source decrypts or verifies.
	CheckUse bool
}

// TransferredObject is what became of an object of the source
// (kmip_transferred_object in C). A text that there is not is "".
type TransferredObject struct {
	// SourceID is its Unique Identifier in the source.
	SourceID string
	// TargetID is that in the target; "" if it is not there.
	TargetID string
	// ObjectType is its Object Type, by its name in KMIP; "" if the source did
	// not say.
	ObjectType string
	// Name is its first Name.
	Name string
	// Outcome is what happened to it.
	Outcome TransferOutcome
	// Reason is why it was not moved, or differs; "" otherwise.
	Reason string
	// Way is how it is made in the target.
	Way TransferWay
	// Material is how its material travels.
	Material TransferMaterial
	// Lost is what the target does not have of it, each with its reason.
	Lost []string
	// Compared is what both servers say the same of. Only Digest and Use say that
	// it is the same key.
	Compared []string
	// NotCompared is what could not be compared, and why.
	NotCompared []string
}

// TransferReport is what [Transfer] did (kmip_transfer_report in C).
type TransferReport struct {
	// Complete is whether the run got to its end, every object is in the target
	// (or would be, in a rehearsal) and the servers say nothing different of any.
	// What was lost on the way, and what could not be compared, is in each object.
	Complete bool
	// Stopped is why the run stopped before its end; "" if it did not. A
	// connection that was lost or a journal that could not be written, and then
	// run it again; a source that gave in clear a key it was asked for wrapped, or
	// that does not list all of its objects.
	Stopped string
	// DryRun is whether it was a rehearsal.
	DryRun bool
	// Source is the name the source was given.
	Source string
	// Notes is what there is to say of the run as a whole.
	Notes []string
	// Objects is each object, in the order they were moved.
	Objects []TransferredObject
	// Text is the report for people.
	Text string
	// JSON is the report as one JSON document.
	JSON string
	// CSV is the table of identifiers,
	// source_id,target_id,object_type,name,outcome, with a line for each object
	// that is in the target. A cell that a spreadsheet would run as a formula
	// begins with '.
	CSV string
}

// Transfer moves the keys and other objects of the server of source to that of
// target (kmip_transfer in C), with their attributes, state and links. Nothing is
// written in the source. Neither client answers another goroutine meanwhile. It
// is not the migration of crypto-agility, which moves data to a new key in one
// server.
//
// sourceName is a name for the source, that you choose and keep: 1 to 64 letters,
// digits, "-", "_" or ".". Every object that is made has it in an Alternative
// Name, by which a later run knows it. journal is a file with what was done, by
// identifiers and with no key: the same one to run it again after a stop. It is
// made if it does not exist. options may be nil.
//
// An object that cannot be moved is in the report with its reason, and the others
// go on; so is a connection that is lost once it has begun
// ([TransferReport.Stopped]). It fails if none can be moved: with
// StatusConfiguration for a name, a journal or a wrapping key that cannot be
// used, and for a target that makes no objects; with StatusInvalidArgument if both
// clients are the same one; or with the error of listing the source. From 1.3.0
// on; with a kmipkit_c older than that, it fails with StatusConfiguration.
func Transfer(source, target *Client, sourceName, journal string, options *TransferOptions) (*TransferReport, error) {
	if C.kmipkit_go_transfer_present() == 0 {
		return nil, &Error{
			Kind:           StatusConfiguration,
			Message:        libraryPrefix + "the C library does not move the objects of a server: it is older than kmipkit_c 1.3.0",
			NothingWasSent: true,
		}
	}
	if source == nil || target == nil {
		return nil, argumentError("no client")
	}
	if original(source.self, source) == original(target.self, target) {
		return nil, argumentError("source and target are the same client")
	}
	if options == nil {
		options = &TransferOptions{}
	}
	only := options.Only
	if options.OnlyThese && only == nil {
		only = []string{}
	}
	a := newArena()
	defer a.free()
	name, file := a.cText(sourceName), a.cText(journal)
	given := C.kmip_transfer_options{
		size:                   C.sizeof_kmip_transfer_options,
		dry_run:                C.bool(options.DryRun),
		allow_clear_material:   C.bool(options.AllowClearMaterial),
		register_only:          C.bool(options.RegisterOnly),
		check_use:              C.bool(options.CheckUse),
		wrapping_key_in_source: a.wrappingKey(options.WrappingKeyInSource),
		wrapping_key_in_target: a.wrappingKey(options.WrappingKeyInTarget),
		only:                   a.texts(only),
	}
	if a.err != nil {
		return nil, a.err
	}
	var out *TransferReport
	err := withBoth(source, target, func(from, to *C.kmip_client) error {
		var report *C.kmip_transfer_report
		var failure *C.kmip_error
		if status := C.kmipkit_go_transfer(from, to, name, file, &given, &report, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmipkit_go_transfer_report_free(report)
		out = readTransferReport(report)
		return nil
	})
	return out, err
}

// wrappingKey is the text of id, or nil if it is not given.
func (a *arena) wrappingKey(id ID) *C.char {
	if id == (ID{}) {
		return nil
	}
	if id.Kind != IDText {
		a.fail(argumentError("a wrapping key is named by its Unique Identifier: TextID"))
	}
	return a.cText(id.Text)
}

// withBoth runs f with two clients that are not the same one. It takes them
// always in the same order, that of their addresses: two transfers in opposite
// directions would wait for each other.
//
// Both are calls of one context: that of source, or of target if it has none.
func withBoth(source, target *Client, f func(from, to *C.kmip_client) error) error {
	ctx := source.ctx
	if ctx == nil {
		ctx = target.ctx
	}
	source, target = original(source.self, source), original(target.self, target)
	// Before either is held: waiting for the other here could be waiting for a
	// transfer that waits for the call this one is in.
	if source.turn.here() || target.turn.here() {
		return errInCall("client")
	}
	if uintptr(unsafe.Pointer(source)) < uintptr(unsafe.Pointer(target)) {
		return source.run(ctx, func(from *C.kmip_client) error {
			return target.run(ctx, func(to *C.kmip_client) error { return f(from, to) })
		})
	}
	return target.run(ctx, func(to *C.kmip_client) error {
		return source.run(ctx, func(from *C.kmip_client) error { return f(from, to) })
	})
}

func readTransferReport(report *C.kmip_transfer_report) *TransferReport {
	out := &TransferReport{
		Complete: bool(C.kmipkit_go_transfer_report_complete(report)),
		Stopped:  goText(C.kmipkit_go_transfer_report_stopped(report)),
		DryRun:   bool(C.kmipkit_go_transfer_report_dry_run(report)),
		Source:   goText(C.kmipkit_go_transfer_report_source(report)),
		Text:     goText(C.kmipkit_go_transfer_report_text(report)),
		JSON:     goText(C.kmipkit_go_transfer_report_json(report)),
		CSV:      goText(C.kmipkit_go_transfer_report_csv(report)),
	}
	for i := C.size_t(0); i < C.kmipkit_go_transfer_report_note_count(report); i++ {
		out.Notes = append(out.Notes, goText(C.kmipkit_go_transfer_report_note(report, i)))
	}
	for i := C.size_t(0); i < C.kmipkit_go_transfer_report_object_count(report); i++ {
		lent := C.kmipkit_go_transfer_report_object(report, i)
		out.Objects = append(out.Objects, TransferredObject{
			SourceID:    goText(lent.source_id),
			TargetID:    goText(lent.target_id),
			ObjectType:  goText(lent.object_type),
			Name:        goText(lent.name),
			Outcome:     TransferOutcome(lent.outcome),
			Reason:      goText(lent.reason),
			Way:         TransferWay(lent.way),
			Material:    TransferMaterial(lent.material),
			Lost:        getTexts(lent.lost),
			Compared:    getTexts(lent.compared),
			NotCompared: getTexts(lent.not_compared),
		})
	}
	return out
}
