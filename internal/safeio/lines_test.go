// ABOUTME: Tests for the line scanner helpers: the token bound, and dropping a final line cut short by a read error.
// ABOUTME: Covers a clean read, a failing reader (mid-line and after a newline), a size-bounded reader, and an over-long line.
package safeio

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// failAtEOF passes r through but turns its EOF into a read error, so the
// scanner sees a stream that broke off after the last byte it delivered.
type failAtEOF struct{ r io.Reader }

var errBroken = errors.New("stream broke off")

func (f *failAtEOF) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, errBroken
	}
	return n, err
}

func collectLines(t *testing.T, r io.Reader, maxLine int) ([]string, error) {
	t.Helper()
	var got []string
	err := EachCompleteLine(NewLineScanner(r, maxLine), func(line string) {
		got = append(got, line)
	})
	return got, err
}

func TestEachCompleteLine_CleanReadKeepsEveryLine(t *testing.T) {
	// The last line has no trailing newline; on a clean EOF it is complete.
	got, err := collectLines(t, strings.NewReader("name=Servo\nversion=1.2.34"), 1024)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if want := []string{"name=Servo", "version=1.2.34"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestEachCompleteLine_ReadErrorDropsTheCutLine(t *testing.T) {
	// bufio.Scanner hands over the bytes before a read error as a final token;
	// "version=1.2" may be the front of "version=1.2.34", so it must not be used.
	got, err := collectLines(t, &failAtEOF{strings.NewReader("name=Servo\nversion=1.2")}, 1024)
	if !errors.Is(err, errBroken) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if want := []string{"name=Servo"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q (the cut line dropped)", got, want)
	}
}

func TestEachCompleteLine_SizeBoundDropsTheCutLine(t *testing.T) {
	// The bound falls inside the second line: LimitReader reports TooLarge, and
	// the fragment before it is not passed on as a complete line.
	input := "name=Servo\nversion=1.2.34\n"
	got, err := collectLines(t, LimitReader(strings.NewReader(input), int64(len("name=Servo\nversion=1.2"))), 1024)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if want := []string{"name=Servo"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestEachCompleteLine_ReadErrorAfterNewlineKeepsTheLastLine(t *testing.T) {
	// The stream breaks off right after a newline: the last line was read in
	// full, so it is kept even though the read error is still returned.
	got, err := collectLines(t, &failAtEOF{strings.NewReader("name=Servo\nversion=1.2.34\n")}, 1024)
	if !errors.Is(err, errBroken) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if want := []string{"name=Servo", "version=1.2.34"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestEachCompleteLine_SizeBoundOnLineBoundaryKeepsTheLastLine(t *testing.T) {
	// The bound falls exactly after the second line's newline.
	input := "name=Servo\nversion=1.2.34\nlicense=MIT\n"
	got, err := collectLines(t, LimitReader(strings.NewReader(input), int64(len("name=Servo\nversion=1.2.34\n"))), 1024)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if want := []string{"name=Servo", "version=1.2.34"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestEachCompleteLine_CRLFLineBeforeReadErrorIsKept(t *testing.T) {
	got, err := collectLines(t, &failAtEOF{strings.NewReader("a=1\r\nb=2\r\n")}, 1024)
	if !errors.Is(err, errBroken) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if want := []string{"a=1", "b=2"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestEachCompleteLine_OverLongLineKeepsTheLinesBefore(t *testing.T) {
	// An over-long line is never delivered at all, so the line before it was
	// read in full and is kept.
	input := "a=1\n" + strings.Repeat("x", 100) + "\nb=2\n"
	got, err := collectLines(t, strings.NewReader(input), 32)
	if !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("err = %v, want bufio.ErrTooLong", err)
	}
	if want := []string{"a=1"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

func TestNewLineScanner_ReadsPastTheDefaultTokenSize(t *testing.T) {
	long := strings.Repeat("x", bufio.MaxScanTokenSize+1)
	got, err := collectLines(t, strings.NewReader(long+"\nID=debian\n"), MaxLineBytes)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if len(got) != 2 || got[1] != "ID=debian" {
		t.Errorf("got %d lines (last %q), want the long line and ID=debian", len(got), got[len(got)-1])
	}
}
