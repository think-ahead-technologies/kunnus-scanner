// ABOUTME: Line scanning for kunnus's line-based manifest parsers: an explicit token bound instead of bufio's 64 KiB default.
// ABOUTME: EachCompleteLine drops a final fragment that a read error cut short (no newline), so a fragment is never parsed as a whole line.
package safeio

import (
	"bufio"
	"errors"
	"io"
)

// MaxLineBytes bounds one line of a line-scanned manifest (go.sum, a
// Gemfile.lock, a DEP-5 copyright, a chisel jsonwall). Real lines are well
// under a KiB; the bound exists so a crafted line ends the scan with an error
// rather than growing the buffer without limit.
const MaxLineBytes = 1 << 20 // 1 MiB

// lineScannerInitialBytes is the scanner's starting buffer. It grows on demand
// up to the caller's maxLine, so it only sets the allocation for typical files.
const lineScannerInitialBytes = 4 << 10 // 4 KiB

// NewLineScanner returns a bufio.Scanner over r that accepts lines up to
// maxLine bytes. A longer line ends the scan with bufio.ErrTooLong, which the
// caller must check: the scanner's 64 KiB default would otherwise be the bound
// nobody chose.
func NewLineScanner(r io.Reader, maxLine int) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, min(lineScannerInitialBytes, maxLine)), maxLine)
	return sc
}

// EachCompleteLine calls fn for every line sc yields that was read in full,
// and returns the scanner's error. It sets sc's split function, so it must be
// called before sc is scanned.
//
// When a read fails (an I/O error, or a LimitReader past its bound),
// bufio.Scanner still hands over the bytes before the failure as a final
// token. If no newline ended that token, it may be the front of a longer line
// ("version=1.2" of "version=1.2.34"), so it is dropped rather than parsed. A
// final token that a newline ended is complete and kept, also when the read
// fails right after it. An over-long line (bufio.ErrTooLong) is never
// delivered at all, so every line before it is complete and kept.
func EachCompleteLine(sc *bufio.Scanner, fn func(line string)) error {
	terminated := false
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		advance, token, err := bufio.ScanLines(data, atEOF)
		if token != nil {
			terminated = advance > 0 && data[advance-1] == '\n'
		}
		return advance, token, err
	})
	var pending string
	havePending, pendingTerminated := false, false
	for sc.Scan() {
		if havePending {
			fn(pending)
		}
		pending, havePending, pendingTerminated = sc.Text(), true, terminated
	}
	err := sc.Err()
	if havePending && (err == nil || pendingTerminated || errors.Is(err, bufio.ErrTooLong)) {
		fn(pending)
	}
	return err
}
