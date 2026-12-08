// ABOUTME: Tests for the panic-to-error guard every untrusted-input parser runs under.
// ABOUTME: Pins that panics become errors with a location, that non-runtime panic values are never echoed, and that error chains survive.
package guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestDo_RuntimePanicBecomesError(t *testing.T) {
	err := Do("parse pnpm-lock.yaml", func() error {
		m := map[any]bool{}
		m[map[string]any{}] = true // runtime panic: hash of unhashable type
		return nil
	})
	if err == nil {
		t.Fatal("want an error from a recovered panic, got nil")
	}
	if !errors.Is(err, ErrPanic) {
		t.Errorf("errors.Is(err, ErrPanic) = false for %v", err)
	}
	if !strings.Contains(err.Error(), "parse pnpm-lock.yaml") {
		t.Errorf("error %q does not name the operation", err)
	}
	// The runtime's own error message is kept: it is what a maintainer needs
	// to triage.
	if !strings.Contains(err.Error(), "unhashable") {
		t.Errorf("error %q lost the runtime panic message", err)
	}
	// And so is where it happened, from our binary's symbols.
	if !strings.Contains(err.Error(), "guard_test.go:") {
		t.Errorf("error %q does not record the panic location", err)
	}
}

func TestDo_NonRuntimePanicValueIsNotEchoed(t *testing.T) {
	const secret = "TOKEN-FROM-INPUT-FILE"
	err := Do("parse", func() error { panic("bad token " + secret) })
	if err == nil {
		t.Fatal("want an error, got nil")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q echoes the panic value, which may carry file content", err)
	}
	if !strings.Contains(err.Error(), "string") {
		t.Errorf("error %q should name the panic value's type", err)
	}
}

// fakeRuntimeError implements runtime.Error but is not declared in package
// runtime; its message may carry input.
type fakeRuntimeError struct{ s string }

func (e fakeRuntimeError) Error() string { return e.s }
func (fakeRuntimeError) RuntimeError()   {}

func TestDo_ForeignRuntimeErrorIsNotEchoed(t *testing.T) {
	const secret = "TOKEN-FROM-INPUT-FILE"
	err := Do("parse", func() error { panic(fakeRuntimeError{secret}) })
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q echoes a non-runtime package's runtime.Error", err)
	}
}

func TestDo_ErrorPanicValueKeepsChainNotText(t *testing.T) {
	cause := fmt.Errorf("input said SECRET: %w", context.Canceled)
	err := Do("parse", func() error { panic(cause) })
	if !errors.Is(err, ErrPanic) || !errors.Is(err, context.Canceled) {
		t.Errorf("chain lost: errors.Is(ErrPanic)=%v errors.Is(context.Canceled)=%v", errors.Is(err, ErrPanic), errors.Is(err, context.Canceled))
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error %q echoes the panic error's text", err)
	}
}

func TestDo_NoPanicKeepsResult(t *testing.T) {
	if err := Do("noop", func() error { return nil }); err != nil {
		t.Errorf("Do(noop) = %v, want nil", err)
	}
	want := errors.New("ordinary failure")
	if err := Do("parse", func() error { return want }); err != want {
		t.Errorf("got %v, want the function's own error untouched", err)
	}
}

func TestFromPanic(t *testing.T) {
	var err error
	func() {
		defer func() { err = FromPanic("enrich", recover()) }()
		var s []int
		_ = s[3]
	}()
	if !errors.Is(err, ErrPanic) || !strings.Contains(err.Error(), "index out of range") {
		t.Errorf("FromPanic = %v, want ErrPanic with the runtime message", err)
	}
	if !strings.Contains(err.Error(), "guard.TestFromPanic") {
		t.Errorf("FromPanic = %v, want the panicking function named", err)
	}
}
