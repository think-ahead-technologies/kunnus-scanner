// ABOUTME: Tests for the request timeout runner.
// ABOUTME: The timeout must end the use case even when the work ignores its context.
package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWithTimeout_AbandonsWorkThatIgnoresItsContext(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	err := withTimeout(context.Background(), 50*time.Millisecond, func(context.Context) error {
		<-release // stands in for a read blocked in the kernel
		return nil
	})
	if !errors.Is(err, errScanTimeout) {
		t.Fatalf("got %v, want errScanTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("withTimeout returned after %s; it must not wait for the abandoned work", elapsed)
	}
}

func TestWithTimeout_CancelsContextAwareWork(t *testing.T) {
	err := withTimeout(context.Background(), 20*time.Millisecond, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, errScanTimeout) {
		t.Fatalf("got %v, want errScanTimeout", err)
	}
}

func TestWithTimeout_PassesThroughResults(t *testing.T) {
	want := errors.New("plan failed")
	if err := withTimeout(context.Background(), time.Minute, func(context.Context) error { return want }); !errors.Is(err, want) {
		t.Errorf("got %v, want the work's own error", err)
	}
	if err := withTimeout(context.Background(), 0, func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); ok {
			t.Error("timeout 0 must not set a deadline")
		}
		return nil
	}); err != nil {
		t.Errorf("got %v, want nil", err)
	}
}
