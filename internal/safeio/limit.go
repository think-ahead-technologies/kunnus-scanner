// ABOUTME: Size-bounded reads and zstd decoding for untrusted scan input (CRA Annex I (2)(h)).
// ABOUTME: Exceeding a bound is an explicit *TooLargeError — never a silent truncation.
package safeio

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// Shared bounds for kunnus-owned readers. They are generous ceilings against
// crafted input, not targets: real files sit orders of magnitude below them.
const (
	// MaxManifestBytes bounds one lockfile, manifest or small metadata file
	// (os-release, a dpkg .list, a JAR's embedded pom.xml after decompression
	// is bounded separately). The largest real lockfiles (monorepo
	// package-lock.json, Cargo.lock) are tens of MiB at most.
	MaxManifestBytes = 64 << 20 // 64 MiB

	// MaxPackageDBBytes bounds a whole package database read into memory (apk
	// installed, a decompressed chisel manifest, a git index). Full-distro
	// databases are single-digit MiB to low tens of MiB.
	MaxPackageDBBytes = 256 << 20 // 256 MiB
)

// ErrTooLarge is matched (errors.Is) by every *TooLargeError.
var ErrTooLarge = errors.New("input exceeds size limit")

// TooLargeError reports that an input was larger than the bound it was read
// under. The read was abandoned; no partial result should be used.
type TooLargeError struct {
	Limit int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("input exceeds the %d-byte size limit", e.Limit)
}

// Is makes errors.Is(err, ErrTooLarge) hold for any limit.
func (e *TooLargeError) Is(target error) bool { return target == ErrTooLarge }

// ReadAll reads r to EOF, failing with *TooLargeError once more than limit
// bytes are available instead of returning a truncated prefix.
func ReadAll(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(LimitReader(r, limit))
}

// LimitedReader passes through at most Limit bytes of R. Unlike
// io.LimitedReader, reaching the limit with data still left in R is an error
// (*TooLargeError), so a consumer that stops at the first error — a decoder, a
// line scanner, io.ReadAll — cannot mistake a cut-off input for a complete one.
type LimitedReader struct {
	R        io.Reader
	Limit    int64
	read     int64
	exceeded bool
}

// LimitReader returns a LimitedReader over r bounded at limit bytes.
func LimitReader(r io.Reader, limit int64) *LimitedReader {
	return &LimitedReader{R: r, Limit: limit}
}

// Exceeded reports whether the input turned out larger than the limit. Callers
// whose parser may swallow read errors check this after parsing.
func (l *LimitedReader) Exceeded() bool { return l.exceeded }

func (l *LimitedReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, &TooLargeError{Limit: l.Limit}
	}
	remaining := l.Limit - l.read
	if remaining <= 0 {
		// At the limit: probe for one more byte to tell "exactly Limit bytes"
		// (fine) from "more than Limit bytes" (an error).
		var probe [1]byte
		n, err := l.R.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, &TooLargeError{Limit: l.Limit}
		}
		if err == nil {
			// A zero-byte read without EOF: let the caller retry.
			return 0, nil
		}
		return 0, err
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := l.R.Read(p)
	l.read += int64(n)
	return n, err
}

// DecodeZstd decompresses a zstd stream held in data, bounding both the
// decoded size and the decoder's window memory at limit bytes. The klauspost
// default allows a 64 GiB decoded size, so a few KiB of crafted input could
// otherwise exhaust memory. Concurrency is pinned to 1: decoding runs on the
// caller's goroutine, so a decoder fault surfaces here rather than in a
// background goroutine.
func DecodeZstd(data []byte, limit int64) ([]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(data),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(uint64(limit)),
		zstd.WithDecoderMaxWindow(uint64(max(zstd.MinWindowSize, min(limit, zstd.MaxWindowSize)))),
	)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out, err := ReadAll(dec, limit)
	if err != nil {
		if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
			return nil, &TooLargeError{Limit: limit}
		}
		return nil, err
	}
	return out, nil
}
