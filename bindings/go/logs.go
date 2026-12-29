package kmipkit

/*
#include <stdint.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"log/slog"
	"math"
	"runtime/cgo"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// LevelTrace is the level of the library's most detailed lines, below
// slog.LevelDebug: each message as text without its secrets, and the steps
// of TLS and of the transport.
const LevelTrace = slog.Level(-8)

// logLevels are the levels of the library, the most detailed first, and
// those of log/slog.
var logLevels = []struct {
	library uint32
	level   slog.Level
}{
	{C.KMIP_LOG_TRACE, LevelTrace},
	{C.KMIP_LOG_DEBUG, slog.LevelDebug},
	{C.KMIP_LOG_INFO, slog.LevelInfo},
	{C.KMIP_LOG_WARN, slog.LevelWarn},
	{C.KMIP_LOG_ERROR, slog.LevelError},
}

// A destination is where the lines go since a call of EnableLogging: each
// line comes with the handle of its own, so that a level and a logger given
// together stay together whoever else gives others.
type destination struct {
	// logger is the program's, or nil for the default one.
	logger *slog.Logger
}

// logging is held while the logs are turned on or off, but by a handler
// that does it while it is given a line: whoever holds it may be waiting
// for that line.
var logging sync.Mutex

// destinations has the handles given to the library. Two changes at once
// (one of them of a handler) leave it unknown which one was last: the old
// handles then stay until the next change that is alone and waits for the
// lines in flight, as one of a handler does not.
var destinations struct {
	mu      sync.Mutex
	handles []cgo.Handle
	// The changes begun, and those in progress.
	begun, changing int
}

// otherLogs are the kmip_log_set of the other libraries of KMIPKit in the program,
// and what the program said last, for one that comes later. With destinations.mu.
var otherLogs struct {
	sets   []unsafe.Pointer
	said   bool
	number uint32
	handle cgo.Handle
}

// LogsToo has the logs of another library of KMIPKit go where these do, now and
// whenever EnableLogging or DisableLogging is called: set is its kmip_log_set. It is
// not for programs. From 1.6.0 on.
func LogsToo(set unsafe.Pointer) {
	destinations.mu.Lock()
	otherLogs.sets = append(otherLogs.sets, set)
	last := otherLogs
	destinations.mu.Unlock()
	if last.said {
		C.kmipkit_go_log_set_of(set, C.uint32_t(last.number), C.uintptr_t(last.handle))
	}
}

// LoadedToo gives another library of KMIPKit the server profiles and the vendors
// that the program has loaded into this one, and from now on each that it loads:
// function is its kmip_loaded_function. It is not for programs. From 1.6.0 on.
func LoadedToo(function unsafe.Pointer) {
	C.kmip_loaded_also(C.kmip_loaded_function(function))
}

// EnableLogging turns the library's logs on: each line, from level up, goes
// to logger, or to slog.Default() (the one at the time of the line) if
// logger is nil. The line is the message of the record; its attribute
// "target" is the part of the library that wrote it ("kmipkit::client",
// "kmipkit::transport", "kmipkit::pool"..., and "kmipkit::agility" for the module of
// crypto-agility, from 1.6.0 on).
//
//	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
//	kmipkit.EnableLogging(slog.LevelDebug, logger)
//
// level is slog.LevelError, LevelWarn, LevelInfo, LevelDebug or
// [LevelTrace]. The logger's handler has a level of its own, which the
// lines must pass too: that of slog.Default() is slog.LevelInfo unless the
// program sets another (slog.SetLogLoggerLevel).
//
// The logs are off by default. Without changing the program,
// KMIPKIT_LOG=debug turns them on to the standard error, and
// KMIPKIT_LOG_FILE to a file; what EnableLogging sets wins over both. A
// line never carries a secret (keys, passwords, the data of cryptographic
// operations); it does carry host names and the identifiers and names of
// objects.
//
// The handler is called from any goroutine or thread that is in a call,
// while that call goes on: of this package it may use EnableLogging and
// DisableLogging, which then do not wait for the lines of other goroutines,
// and nothing else. Otherwise, when EnableLogging returns, no line is being
// given to the logger there was before; do not call it holding a lock that a
// handler needs.
func EnableLogging(level slog.Level, to *slog.Logger) {
	number := uint32(C.KMIP_LOG_OFF)
	for _, known := range logLevels {
		if known.level >= level {
			number = known.library
			break
		}
	}
	waits := C.kmipkit_go_in_a_line() == 0
	if waits {
		logging.Lock()
		defer logging.Unlock()
	}
	var handle cgo.Handle
	if number != C.KMIP_LOG_OFF {
		handle = cgo.NewHandle(&destination{logger: to})
	}
	d := &destinations
	d.mu.Lock()
	d.begun++
	begun, alone := d.begun, d.changing == 0
	d.changing++
	otherLogs.said, otherLogs.number, otherLogs.handle = true, number, handle
	others := otherLogs.sets
	d.mu.Unlock()

	C.kmipkit_go_log_set(C.uint32_t(number), C.uintptr_t(handle))
	for _, set := range others {
		C.kmipkit_go_log_set_of(set, C.uint32_t(number), C.uintptr_t(handle))
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.changing--
	if waits && alone && d.begun == begun {
		for _, old := range d.handles {
			old.Delete()
		}
		d.handles = nil
	}
	if handle != 0 {
		d.handles = append(d.handles, handle)
	}
}

// DisableLogging turns the library's logs off, whoever turned them on. When
// it returns, no line is being given to a logger any more (unless a handler
// calls it while it is given a line).
func DisableLogging() { EnableLogging(math.MaxInt, nil) }

// LoggingLevel is the level the library's logs are at now, whoever set it
// (the program, or KMIPKIT_LOG); false if they are off.
func LoggingLevel() (slog.Level, bool) {
	now := uint32(C.kmip_log_level())
	if now == C.KMIP_LOG_OFF {
		return 0, false
	}
	return levelInGo(now), true
}

// levelInGo is the level of a line; what is more detailed than any known is
// LevelTrace.
func levelInGo(number uint32) slog.Level {
	for _, known := range logLevels {
		if known.library == number {
			return known.level
		}
	}
	return LevelTrace
}

// hintInLine is what comes before the hint in the line of a failure.
const hintInLine = "; hint: "

// lineInGo is the line of a failure with its hint, if it has one, in the
// names of Go; the rest as it is: it may be the server's words. The first
// "; hint: " of such a line is the library's: it escapes those of the server.
func lineInGo(level slog.Level, line string) string {
	at := strings.Index(line, hintInLine)
	if level != slog.LevelError || at < 0 {
		return line
	}
	return line[:at] + inGo(line[at:])
}

//export goLog
func goLog(user C.uintptr_t, number C.uint32_t, target, text *C.char) {
	// A handler that panics does not cross into the library.
	defer func() { _ = recover() }()
	to := cgo.Handle(user).Value().(*destination).logger
	writeLine(to, levelInGo(uint32(number)), goText(target), goText(text))
}

// writeLine gives a line to a logger, or to the default one for nil.
func writeLine(to *slog.Logger, level slog.Level, target, text string) {
	if to == nil {
		to = slog.Default()
	}
	ctx := context.Background()
	if !to.Enabled(ctx, level) {
		return
	}
	// No source: the line is the library's, not this function's.
	record := slog.NewRecord(time.Now(), level, lineInGo(level, text), 0)
	record.AddAttrs(slog.String("target", target))
	_ = to.Handler().Handle(ctx, record)
}
