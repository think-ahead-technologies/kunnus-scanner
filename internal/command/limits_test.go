// ABOUTME: Tests for the --max-file-size budget flag's parsing.
package command

import (
	"testing"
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
