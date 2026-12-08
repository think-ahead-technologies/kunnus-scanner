// ABOUTME: Turns a panic in an untrusted-input parser into an ordinary error (CRA Annex I (2)(h)).
// ABOUTME: Used by yamlx, the scan-seam plugin decorator and the planning-phase parsers; stdlib only.
package guard

import (
	"errors"
	"fmt"
	"runtime"
)

// ErrPanic marks an error that was converted from a recovered panic, so callers
// can tell "the parser crashed" from "the input was malformed".
var ErrPanic = errors.New("recovered panic")

// Recover converts a panic into an error stored in *errp. It must be deferred
// directly (defer guard.Recover(&err, "parse x")) because recover only stops a
// panic when called by the deferred function itself. what names the operation
// for the error message; it must not contain file content.
//
// The panic value is only echoed when it is a runtime.Error (nil map write,
// index out of range, unhashable map key, …): those messages are produced by
// the runtime and describe the fault, not the input. Any other value may be a
// string built from the bytes being parsed, so only its type is reported.
func Recover(errp *error, what string) {
	r := recover()
	if r == nil {
		return
	}
	*errp = FromPanic(what, r)
}

// Do runs fn and returns its error, or an ErrPanic-wrapped error if fn panics.
func Do(what string, fn func() error) (err error) {
	defer Recover(&err, what)
	return fn()
}

// FromPanic renders a value obtained from recover() as an ErrPanic-wrapped
// error, applying the same rule as Recover: runtime.Error messages are kept,
// any other panic value is reduced to its type. For callers that must recover
// themselves (to also reset other named results).
func FromPanic(what string, r any) error {
	if re, ok := r.(runtime.Error); ok {
		return fmt.Errorf("%s: %w: %s", what, ErrPanic, re.Error())
	}
	return fmt.Errorf("%s: %w (panic value of type %T)", what, ErrPanic, r)
}
