// ABOUTME: Tests for the panic-safe YAML unmarshal every kunnus yaml.v3 call site goes through.
// ABOUTME: The merge-key reproducer from the nightly fuzz run must yield an error, never a panic.
package yamlx

import (
	"errors"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// mergeKeyCrasher is the minimised FuzzParseSolution input from the nightly
// fuzz run: a "<<" merge whose sibling is a complex mapping key. yaml.v3
// v3.0.1 inserts that key into a map[interface{}]bool and the runtime panics
// with "hash of unhashable type".
const mergeKeyCrasher = "<< :\n <<:\n? </(:on:!  << : 4B\n/< : 4B\n"

func TestUnmarshal_MergeKeyPanicBecomesError(t *testing.T) {
	// Struct and map targets are the shapes kunnus decodes into; yaml.v3
	// v3.0.1 panics on both. An error (not a panic) is the contract.
	targets := map[string]any{
		"struct": &struct {
			Solution struct {
				Packs []struct {
					Pack string `yaml:"pack"`
				} `yaml:"packs"`
			} `yaml:"solution"`
		}{},
		"map": &map[string]any{},
	}
	for name, v := range targets {
		t.Run(name, func(t *testing.T) {
			err := Unmarshal([]byte(mergeKeyCrasher), v)
			if err == nil {
				t.Fatal("want an error for the merge-key reproducer, got nil")
			}
			if !errors.Is(err, guard.ErrPanic) {
				// yaml.v3 rejecting the input cleanly would also be fine; record
				// it so a dependency fix is noticed.
				t.Logf("decoder now rejects the reproducer without panicking (%T)", err)
			}
		})
	}
}

func TestUnmarshal_PassesThroughValidAndInvalidYAML(t *testing.T) {
	var out struct {
		Name string `yaml:"name"`
	}
	if err := Unmarshal([]byte("name: zlib\n"), &out); err != nil {
		t.Fatalf("valid yaml: %v", err)
	}
	if out.Name != "zlib" {
		t.Errorf("Name = %q, want zlib", out.Name)
	}
	err := Unmarshal([]byte("\t{{{"), &out)
	if err == nil {
		t.Fatal("malformed yaml: want an error")
	}
	if errors.Is(err, guard.ErrPanic) {
		t.Errorf("a plain syntax error must not be reported as a panic: %v", err)
	}
}
