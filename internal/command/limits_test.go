// ABOUTME: Tests for the scan budget flags: --max-file-size parsing and the --timeout runner.
// ABOUTME: The timeout must end the command even when the work ignores its context (CRA Annex I (2)(h)).
package command

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestParseByteSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{in: "0", want: 0},
		{in: "1048576", want: 1 << 20},
		{in: "512MiB", want: 512 << 20},
		{in: "512mib", want: 512 << 20},
		{in: "1 GiB", want: 1 << 30},
		{in: "64k", want: 64 << 10},
		{in: "2G", want: 2 << 30},
		{in: "100B", want: 100},
		{in: defaultMaxFileSize, want: 512 << 20},
		{in: "", wantErr: true},
		{in: "-1", wantErr: true},
		{in: "1.5GiB", wantErr: true},
		{in: "lots", wantErr: true},
		{in: "99999999999GiB", wantErr: true},
	}
	for _, tc := range tests {
		got, err := parseByteSize(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseByteSize(%q) = %d, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parseByteSize(%q) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
}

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
			t.Error("--timeout 0 must not set a deadline")
		}
		return nil
	}); err != nil {
		t.Errorf("got %v, want nil", err)
	}
}
