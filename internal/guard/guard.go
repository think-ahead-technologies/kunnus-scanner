// ABOUTME: Turns a panic in an untrusted-input parser into an ordinary error (CRA Annex I (2)(h)).
// ABOUTME: Used by yamlx, the scan-seam plugin decorator and the planning-phase parsers; stdlib only.
package guard

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
)

// ErrPanic marks an error that was converted from a recovered panic, so callers
// can tell "the parser crashed" from "the input was malformed".
var ErrPanic = errors.New("recovered panic")

// maxFrames is how many panicking call frames the error records.
const maxFrames = 3

// Do runs fn and returns its error, or an ErrPanic error (see FromPanic) if fn
// panics. what names the operation for the error message; it must not
// contain file content.
func Do(what string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = FromPanic(what, r)
		}
	}()
	return fn()
}

// FromPanic renders a value obtained from recover() as an error matching
// ErrPanic. For callers that must recover themselves (to also reset other
// named results); call it from the deferred function so the panicking frames
// are still on the stack.
//
// The panic value's message is kept only when the value is one of the Go
// runtime's own error types (nil map write, index out of range, unhashable map
// key, …). Those messages are produced by the runtime and, in practice,
// describe the fault rather than echo the input, though bounds messages do
// carry input-derived numbers. Any other value, including a type from another
// package that merely implements runtime.Error, may be built from the bytes
// being parsed, so only its type is reported. When the value is an error its
// chain stays reachable through errors.Is/As, without its text in Error().
//
// The error records where the panic happened: function names and file:line
// from the kunnus binary, never from the input, so it is triageable in the
// field without leaking content.
func FromPanic(what string, r any) error {
	e := &panicError{what: what, where: panicSite()}
	if isRuntimeError(r) {
		e.msg = r.(error).Error()
	} else {
		e.msg = fmt.Sprintf("panic value of type %T", r)
	}
	if err, ok := r.(error); ok {
		e.cause = err
	}
	return e
}

type panicError struct {
	what, msg, where string
	cause            error
}

func (e *panicError) Error() string {
	s := e.what + ": " + ErrPanic.Error() + ": " + e.msg
	if e.where != "" {
		s += " at " + e.where
	}
	return s
}

func (e *panicError) Unwrap() []error {
	if e.cause != nil {
		return []error{ErrPanic, e.cause}
	}
	return []error{ErrPanic}
}

// isRuntimeError reports whether r is an error type declared in package
// runtime itself, not just any value implementing the runtime.Error interface.
func isRuntimeError(r any) bool {
	if _, ok := r.(runtime.Error); !ok {
		return false
	}
	t := reflect.TypeOf(r)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath() == "runtime"
}

// panicSite returns up to maxFrames non-runtime frames below runtime.gopanic,
// i.e. where the panic was raised, as "pkg.Func (file.go:123)" joined by " < ".
func panicSite() string {
	pcs := make([]uintptr, 64)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	seenPanic := false
	for {
		f, more := frames.Next()
		if !seenPanic {
			seenPanic = f.Function == "runtime.gopanic"
		} else if !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, fmt.Sprintf("%s (%s:%d)", shortFunc(f.Function), filepath.Base(f.File), f.Line))
			if len(out) == maxFrames {
				break
			}
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < ")
}

// shortFunc drops the module path: github.com/x/y/internal/cmsis.parse -> cmsis.parse.
func shortFunc(fn string) string {
	if i := strings.LastIndex(fn, "/"); i >= 0 {
		return fn[i+1:]
	}
	return fn
}
