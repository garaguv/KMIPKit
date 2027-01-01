//go:build !kmipkit_no_probe

package kmipkit

/*
#include <stdint.h>
#include <stdlib.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"fmt"
	"runtime/cgo"
	"unsafe"
)

// ProbeTransport is a way of talking to a server that the probe measures.
type ProbeTransport uint32

// The transports of the probe.
const (
	// ProbeTransportTTLVTLS is KMIP over TLS, in TTLV.
	ProbeTransportTTLVTLS ProbeTransport = C.KMIP_PROBE_TRANSPORT_TTLV_TLS
	// ProbeTransportTTLVHTTPS is KMIP over HTTPS, in TTLV.
	ProbeTransportTTLVHTTPS ProbeTransport = C.KMIP_PROBE_TRANSPORT_TTLV_HTTPS
	// ProbeTransportJSONHTTPS is KMIP over HTTPS, in JSON.
	ProbeTransportJSONHTTPS ProbeTransport = C.KMIP_PROBE_TRANSPORT_JSON_HTTPS
	// ProbeTransportXMLHTTPS is KMIP over HTTPS, in XML.
	ProbeTransportXMLHTTPS ProbeTransport = C.KMIP_PROBE_TRANSPORT_XML_HTTPS
)

// ProbeExit is how a run of the probe ended: the exit code of the command
// kmipkit-probe.
type ProbeExit uint32

// How a run ended.
const (
	// ProbeExitDone: every setting was decided, and nothing of the probe's
	// own that can be used is left on the server.
	ProbeExitDone ProbeExit = C.KMIP_PROBE_EXIT_DONE
	// ProbeExitFailed: the run could not be done or was stopped, or it may
	// have left an object that can still be used. ProbeResult.Problems says
	// which.
	ProbeExitFailed ProbeExit = C.KMIP_PROBE_EXIT_FAILED
	// ProbeExitNeedsPerson: something needs a person. No value of a setting
	// works, two ways of talking to the server need different values, or
	// the profile could not be written.
	ProbeExitNeedsPerson ProbeExit = C.KMIP_PROBE_EXIT_NEEDS_PERSON
)

// ProbeOutcome is what the probe found for a setting.
type ProbeOutcome uint32

// What was found.
const (
	// ProbeOutcomeStandardWorks: the value of the standard worked
	// everywhere it was tried.
	ProbeOutcomeStandardWorks ProbeOutcome = C.KMIP_PROBE_OUTCOME_STANDARD_WORKS
	// ProbeOutcomeNeeds: the server needs ProbeFinding.Value.
	ProbeOutcomeNeeds ProbeOutcome = C.KMIP_PROBE_OUTCOME_NEEDS
	// ProbeOutcomeNoValueWorks: no value worked somewhere, for a person.
	ProbeOutcomeNoValueWorks ProbeOutcome = C.KMIP_PROBE_OUTCOME_NO_VALUE_WORKS
	// ProbeOutcomeNotObserved: no answer needed anything but the standard.
	ProbeOutcomeNotObserved ProbeOutcome = C.KMIP_PROBE_OUTCOME_NOT_OBSERVED
	// ProbeOutcomeNotProbed: not measured; ProbeFinding.Why says the reason.
	ProbeOutcomeNotProbed ProbeOutcome = C.KMIP_PROBE_OUTCOME_NOT_PROBED
	// ProbeOutcomeConflict: one way of talking to the server needs a value
	// that another refuses, as ProbeFinding.Why says, for a person.
	ProbeOutcomeConflict ProbeOutcome = C.KMIP_PROBE_OUTCOME_CONFLICT
)

// ProbeRemains is what remains on the server of an object the probe made.
type ProbeRemains uint32

// What remains.
const (
	// ProbeRemainsNothing: the server knows nothing of the object.
	ProbeRemainsNothing ProbeRemains = C.KMIP_PROBE_REMAINS_NOTHING
	// ProbeRemainsRecord: the server keeps a record of it in the state
	// Destroyed, which KMIP allows, and gives nothing that can be used.
	ProbeRemainsRecord ProbeRemains = C.KMIP_PROBE_REMAINS_RECORD
	// ProbeRemainsUnusable: Get gives nothing, and the server does not say
	// whether it keeps a record.
	ProbeRemainsUnusable ProbeRemains = C.KMIP_PROBE_REMAINS_UNUSABLE
	// ProbeRemainsLeft: the object can still be used, or the server did not
	// say that it cannot. ProbeCleanup tries again.
	ProbeRemainsLeft ProbeRemains = C.KMIP_PROBE_REMAINS_LEFT
)

// ProbeVerdict is what KMIP says of something the probe saw of the server.
type ProbeVerdict uint32

// The verdicts.
const (
	// ProbeVerdictAsStandard: it is as KMIP says.
	ProbeVerdictAsStandard ProbeVerdict = C.KMIP_PROBE_VERDICT_AS_STANDARD
	// ProbeVerdictDeviates: it departs from KMIP, and no setting changes it.
	ProbeVerdictDeviates ProbeVerdict = C.KMIP_PROBE_VERDICT_DEVIATES
	// ProbeVerdictNotSupported: the server does not have it and says so, as
	// KMIP allows.
	ProbeVerdictNotSupported ProbeVerdict = C.KMIP_PROBE_VERDICT_NOT_SUPPORTED
	// ProbeVerdictUnclear: the answer does not tell. A permission that is
	// missing, a connection that failed.
	ProbeVerdictUnclear ProbeVerdict = C.KMIP_PROBE_VERDICT_UNCLEAR
)

// ProbeOptions is what a run of the probe is told. Only Connection is
// required: what is its zero value is the default.
type ProbeOptions struct {
	_ struct{}

	// Connection is the server and how to reach it: Host, the fields of
	// TLS, the waiting (Timeout, ConnectTimeout, ExchangeTimeout), Username
	// Password and Credentials, HTTPSPath, and in Versions the versions of KMIP to
	// measure (none: every one the server answers in). The probe opens
	// every connection and tries every setting itself, so any other field
	// that is set is a StatusInvalidArgument that names it.
	Connection *Options
	// TLSPort is the port of KMIP over TLS. 0: 5696.
	TLSPort uint16
	// HTTPSPort is the port of KMIP over HTTPS. 0: 5696.
	HTTPSPort uint16
	// Transports are the ways of talking to the server to measure. None:
	// the four. One in TTLV says more: JSON and XML are compared with it.
	Transports []ProbeTransport
	// Vendor is the vendor tables of the product ("cosmian"):
	// extension_names is measured with them. "": it is not.
	Vendor string
	// Product is the product's name in the profile. "": what the server
	// says it is. If the server does not say it, the run measures nothing
	// without this: ProbeExitFailed, and Problems says what to give.
	Product string
	// ProductVersion is its version in the profile. "": the server's, and
	// required in the same way if it gives none.
	ProductVersion string
	// ProductVendor is who makes it. "": the Vendor Identification the
	// server gives, and required in the same way if it gives none. It is not
	// Vendor, which names tables of the library.
	ProductVendor string
	// Run is the identifier of the run, in the names of its objects
	// (kmipkit-probe-<run>-<n>): letters and digits, at most 32. "": a new
	// one. ProbeCleanup takes that of the run to clean up.
	Run string
	// Date is the date of the notes of the profile, YYYY-MM-DD. "": today,
	// in UTC.
	Date string
	// Ledger is a file, which must not be there, where the run lists its
	// objects as it goes: the only file it writes. ProbeCleanup reads it.
	// "": none, and then nothing lists what a run that was killed had made.
	Ledger string
	// ReadOnly sends nothing that creates or changes anything: the settings
	// that need an object are not measured.
	ReadOnly bool
	// Record keeps every exchange, without credentials or key material:
	// ProbeResult.Transcript.
	Record bool
	// Replay is a transcript to play back instead of talking to a server,
	// with the Run and the Date of its run.
	Replay string
	// Progress is told each request before it is sent: its number and what
	// it asks, and no more once the context of Probe has ended. It is called
	// by the goroutine that called Probe, must not call it again, and a
	// panic of it is dropped, as that of a trace is.
	Progress func(number uint64, what string)
}

// ProbeFinding is what was found for one setting.
type ProbeFinding struct {
	_ struct{}

	// Setting is the setting, by its name in a profile: "mask_names".
	Setting string
	// Outcome is what was found.
	Outcome ProbeOutcome
	// Value is the value the server needs, by its name in a profile
	// (ProbeOutcomeNeeds); "" otherwise.
	Value string
	// Why is the reason (ProbeOutcomeNotProbed, ProbeOutcomeConflict); ""
	// otherwise.
	Why string
	// Text is the outcome in the words of the report.
	Text string
	// Evidence is the numbers of the requests that show it in the report.
	Evidence []uint32
	// Details is what was found on each transport and version.
	Details []string
}

// ProbeObservation is something seen of the server that no setting changes:
// what it answers to a Query Function, whether it has an operation it lists,
// which attributes it sends otherwise than KMIP defines them.
type ProbeObservation struct {
	_ struct{}

	// Subject is what was looked at, by its name in KMIP: "Query Extension
	// Map".
	Subject string
	// Transport is the way of talking to the server.
	Transport ProbeTransport
	// Version is the version of KMIP of the messages.
	Version Version
	// Verdict is what KMIP says of it.
	Verdict ProbeVerdict
	// Text is what was seen, in one line.
	Text string
	// Evidence is the numbers of the requests that show it in the report.
	Evidence []uint32
}

// ProbeObject is an object the probe made, and what remains of it.
type ProbeObject struct {
	_ struct{}

	// UniqueIdentifier is its Unique Identifier.
	UniqueIdentifier string
	// Name is its name, kmipkit-probe-<run>-<n>.
	Name string
	// Kind is what it is, in a few words.
	Kind string
	// Destroyed is what the server answered to Destroy.
	Destroyed string
	// Remains is what remains of it. Only ProbeRemainsLeft may still be
	// usable: ProbeCleanup tries again.
	Remains ProbeRemains
	// RemainsText is the same in words, with what the server said.
	RemainsText string
}

// ProbeLost is objects that may be on the server although the probe cannot
// say so: the answer to the request that made them was lost, and the server
// does not tell them from others.
type ProbeLost struct {
	_ struct{}

	// Names are the names they would have.
	Names []string
	// Why is why it is not known.
	Why string
}

// ProbeResult is what Probe or ProbeCleanup found and did: a copy, with
// nothing to close. A text the server or the run does not have is "".
type ProbeResult struct {
	_ struct{}

	// Exit is how it ended, the exit code of the command.
	Exit ProbeExit
	// Stopped is whether the end of the context stopped it before it had
	// measured everything.
	Stopped bool
	// Run is the identifier of the run.
	Run string
	// Problems is why it did not end with ProbeExitDone, for people.
	Problems []string
	// VendorIdentification, ServerName, ProductName and ServerVersion are
	// what the server said of itself; "" after a cleanup.
	VendorIdentification string
	ServerName           string
	ProductName          string
	ServerVersion        string
	// Findings is what was found for each setting; none after a cleanup.
	Findings []ProbeFinding
	// Observations is what was seen of the server that no setting changes;
	// none after a cleanup.
	Observations []ProbeObservation
	// Objects is each object of the run, and what remains of it.
	Objects []ProbeObject
	// Lost is where the probe cannot say whether an object is there.
	Lost []ProbeLost
	// Profile is the profile, as text: for a file, or for LoadProfileText.
	// "" if it could not be written.
	Profile string
	// Report is the report, in Markdown: every request and what it showed.
	Report string
	// Transcript is every exchange, if Record asked for them.
	Transcript string
	// ReplayMismatch is where a run played back differed from its
	// transcript; "" if it did not.
	ReplayMismatch string
}

// Probe measures what the server needs beyond the standard, setting by
// setting, and writes it as a profile, leaving nothing of its own on the
// server that can be used (docs/go/probe.md in the repository). It takes
// from some seconds to minutes, and opens its own connections.
//
// Whatever was found is a result, not an error: so is a run that could not
// be done (ProbeResult.Exit, Problems). Options that cannot be are a
// StatusInvalidArgument, before anything is sent.
//
// The end of ctx, at any moment, stops the measuring: what is under way is
// waited for (at most Connection.ExchangeTimeout), the objects of the run are
// destroyed, and Probe returns both the result, with Stopped and what
// remains, and an error that is ctx.Err() to errors.Is. If ctx had ended
// before the call, nothing is sent, and it returns both too. A program that
// a signal can end uses signal.NotifyContext: Go ends a program that catches
// none at once, and the cleanup with it.
func Probe(ctx context.Context, options *ProbeOptions) (*ProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	run := newProbeRun(ctx)
	defer run.free()
	defer run.watch()()
	result, err := run.call(options, func(c *C.kmip_probe_options, out **C.kmip_probe_result,
		failure **C.kmip_error) C.kmip_status {
		return C.kmip_probe_run(c, out, failure)
	})
	if err == nil && result.Stopped {
		err = fmt.Errorf("the probe was stopped, and its cleanup has run: %w", ctx.Err())
	}
	return result, err
}

// ProbeCleanup destroys what a run that was killed left, and nothing else:
// the objects ProbeOptions.Ledger lists, or those with the names of Run. Of
// the other options it reads Connection, the ports and Transports, which are
// those of the run. It can be repeated. Nothing stops it once it has
// started: ctx is only looked at before.
func ProbeCleanup(ctx context.Context, options *ProbeOptions) (*ProbeResult, error) {
	if ctx != nil {
		if err := ended(ctx); err != nil {
			return nil, err
		}
	}
	run := newProbeRun(context.Background())
	defer run.free()
	return run.call(options, func(c *C.kmip_probe_options, out **C.kmip_probe_result,
		failure **C.kmip_error) C.kmip_status {
		return C.kmip_probe_cleanup(c, out, failure)
	})
}

// ProbeCommand is the command kmipkit-probe, whole, with its options
// (docs/probe.md in the repository; without the name of the program) and
// the variables KMIPKIT_PROBE_*, where the passwords go: it writes on the
// standard output and error of the process and the files of the run, and
// gives its exit code. The end of ctx stops it as Ctrl-C does: it cleans up
// first, and its exit code is 1. The program cmd/kmipkit-probe is this and
// the signals.
func ProbeCommand(ctx context.Context, arguments []string) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	run := newProbeRun(ctx)
	defer run.free()
	texts := run.arena.texts(arguments)
	if run.arena.err != nil {
		return 1, run.arena.err
	}
	defer run.watch()()
	code := C.int32_t(1)
	var failure *C.kmip_error
	status := C.kmip_probe_command(texts.items, texts.count, run.stop, &code, &failure)
	if status != C.KMIP_STATUS_OK {
		return 1, newError(status, failure)
	}
	return int(code), nil
}

// A probeRun is one call of the probe: its memory, its stop and what its
// progress function needs.
type probeRun struct {
	arena    *arena
	stop     *C.kmip_probe_stop
	ctx      context.Context
	progress func(uint64, string)
}

func newProbeRun(ctx context.Context) *probeRun {
	stop := C.kmip_probe_stop_new()
	if stop == nil {
		panic("kmipkit: out of C memory")
	}
	return &probeRun{arena: newArena(), stop: stop, ctx: ctx}
}

func (r *probeRun) free() {
	r.arena.free()
	C.kmip_probe_stop_free(r.stop)
}

// watch tells the run to stop when its context ends, or at once if it has.
// What it returns is called once the run is over, before its memory is freed.
func (r *probeRun) watch() func() {
	if r.ctx.Err() != nil {
		C.kmip_probe_stop_now(r.stop)
		return func() {}
	}
	told := make(chan struct{})
	forget := context.AfterFunc(r.ctx, func() {
		defer close(told)
		C.kmip_probe_stop_now(r.stop)
	})
	return func() {
		if !forget() {
			<-told
		}
	}
}

// call writes the options into C, makes the call and copies its result.
func (r *probeRun) call(options *ProbeOptions, f func(*C.kmip_probe_options,
	**C.kmip_probe_result, **C.kmip_error) C.kmip_status) (*ProbeResult, error) {
	if options == nil {
		return nil, argumentError("no options")
	}
	a := r.arena
	c := (*C.kmip_probe_options)(a.alloc(C.sizeof_kmip_probe_options))
	c.size = C.sizeof_kmip_probe_options
	connection, handles := a.options(options.Connection)
	defer handles.delete()
	c.connection = connection
	c.tls_port = C.uint16_t(options.TLSPort)
	c.https_port = C.uint16_t(options.HTTPSPort)
	c.transports = u32List(a, options.Transports)
	c.vendor = a.cTextOrNil(options.Vendor)
	c.product = a.cTextOrNil(options.Product)
	c.product_version = a.cTextOrNil(options.ProductVersion)
	c.product_vendor = a.cTextOrNil(options.ProductVendor)
	c.run = a.cTextOrNil(options.Run)
	c.date = a.cTextOrNil(options.Date)
	c.ledger = a.cTextOrNil(options.Ledger)
	c.read_only = C.bool(options.ReadOnly)
	c.record = C.bool(options.Record)
	c.replay = a.cTextOrNil(options.Replay)
	c.stop = r.stop
	if a.err != nil {
		return nil, a.err
	}
	// Always given: it looks at the context too, which may have ended a
	// moment before its watcher runs.
	r.progress = options.Progress
	handle := cgo.NewHandle(r)
	defer handle.Delete()
	C.kmipkit_go_probe_progress_of(c, C.uintptr_t(handle))
	var found *C.kmip_probe_result
	var failure *C.kmip_error
	if status := f(c, &found, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	defer C.kmip_probe_result_free(found)
	return readProbe(found), nil
}

//export goProbeProgress
func goProbeProgress(user C.uintptr_t, number C.uint64_t, what *C.char) {
	run := cgo.Handle(user).Value().(*probeRun)
	// In this order: a progress function that ends the context stops the
	// request it was told of, even if it panics then.
	defer func() {
		_ = recover()
		if run.ctx.Err() != nil {
			C.kmip_probe_stop_now(run.stop)
		}
	}()
	if run.progress != nil && run.ctx.Err() == nil {
		run.progress(uint64(number), goText(what))
	}
}

// readProbe copies a result of the library into Go.
func readProbe(found *C.kmip_probe_result) *ProbeResult {
	result := &ProbeResult{
		Exit:                 ProbeExit(C.kmip_probe_result_exit(found)),
		Stopped:              bool(C.kmip_probe_result_stopped(found)),
		Run:                  goText(C.kmip_probe_result_run(found)),
		VendorIdentification: goText(C.kmip_probe_result_vendor_identification(found)),
		ServerName:           goText(C.kmip_probe_result_server_name(found)),
		ProductName:          goText(C.kmip_probe_result_product_name(found)),
		ServerVersion:        goText(C.kmip_probe_result_server_version(found)),
		Profile:              goText(C.kmip_probe_result_profile(found)),
		Report:               goText(C.kmip_probe_result_report(found)),
		Transcript:           goText(C.kmip_probe_result_transcript(found)),
		ReplayMismatch:       goText(C.kmip_probe_result_replay_mismatch(found)),
	}
	for index := range C.kmip_probe_result_problem_count(found) {
		result.Problems = append(result.Problems,
			goText(C.kmip_probe_result_problem_at(found, index)))
	}
	for index := range C.kmip_probe_result_finding_count(found) {
		finding := C.kmip_probe_result_finding_at(found, index)
		result.Findings = append(result.Findings, ProbeFinding{
			Setting:  goText(finding.setting),
			Outcome:  ProbeOutcome(finding.outcome),
			Value:    goText(finding.value),
			Why:      goText(finding.why),
			Text:     goText(finding.text),
			Evidence: probeEvidence(finding.evidence),
			Details:  getTexts(finding.details),
		})
	}
	for index := range C.kmip_probe_result_observation_count(found) {
		seen := C.kmip_probe_result_observation_at(found, index)
		result.Observations = append(result.Observations, ProbeObservation{
			Subject:   goText(seen.subject),
			Transport: ProbeTransport(seen.transport),
			Version:   Version(seen.version),
			Verdict:   ProbeVerdict(seen.verdict),
			Text:      goText(seen.text),
			Evidence:  probeEvidence(seen.evidence),
		})
	}
	for index := range C.kmip_probe_result_object_count(found) {
		object := C.kmip_probe_result_object_at(found, index)
		result.Objects = append(result.Objects, ProbeObject{
			UniqueIdentifier: goText(object.unique_identifier),
			Name:             goText(object.name),
			Kind:             goText(object.kind),
			Destroyed:        goText(object.destroyed),
			Remains:          ProbeRemains(object.remains),
			RemainsText:      goText(object.remains_text),
		})
	}
	for index := range C.kmip_probe_result_lost_count(found) {
		lost := C.kmip_probe_result_lost_at(found, index)
		result.Lost = append(result.Lost, ProbeLost{Names: getTexts(lost.names), Why: goText(lost.why)})
	}
	return result
}

func probeEvidence(list C.kmip_u32_list) []uint32 {
	if list.items == nil {
		return nil
	}
	evidence := make([]uint32, 0, int(list.count))
	for _, number := range unsafe.Slice(list.items, int(list.count)) {
		evidence = append(evidence, uint32(number))
	}
	return evidence
}
