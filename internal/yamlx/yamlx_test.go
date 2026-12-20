// ABOUTME: Tests for the panic-safe YAML decoding every kunnus YAML read goes through.
// ABOUTME: The merge-key reproducer from the nightly fuzz run must yield an error, never a panic.
package yamlx

import (
	"errors"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// mergeKeyCrasher is the minimised FuzzParseSolution input from the nightly
// fuzz run: a "<<" merge whose sibling is a complex mapping key. gopkg.in/yaml.v3
// v3.0.1 inserts that key into a map[interface{}]bool and the runtime panics
// with "hash of unhashable type".
const mergeKeyCrasher = "<< :\n <<:\n? </(:on:!  << : 4B\n/< : 4B\n"

func TestUnmarshal_MergeKeyPanicBecomesError(t *testing.T) {
	// Struct and map targets are the shapes kunnus decodes into; gopkg.in/yaml.v3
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

func TestDecodeNode_MergeKeyPanicBecomesError(t *testing.T) {
	// Decoding into a Node defers merge-key resolution to Node.Decode, which
	// carries the same merge-key handling: a caller that decodes a sub-node (one
	// value of a mapping whose entries vary in shape) needs the same guard.
	var doc Node
	if err := Unmarshal([]byte(mergeKeyCrasher), &doc); err != nil {
		t.Fatalf("decoding into a Node must defer the merge: %v", err)
	}
	err := DecodeNode(&doc, &map[string]any{})
	if err == nil {
		t.Fatal("want an error for the merge-key reproducer, got nil")
	}
	if !errors.Is(err, guard.ErrPanic) {
		t.Logf("decoder now rejects the reproducer without panicking (%T)", err)
	}
}

func TestDecodeNode_ScalarAndMappingKinds(t *testing.T) {
	// The node kinds are re-exported so callers can branch on a value's shape
	// without importing the decoder themselves.
	var doc map[string]Node
	if err := Unmarshal([]byte("a: \"^1.0\"\nb:\n  version: 2.0\n"), &doc); err != nil {
		t.Fatal(err)
	}
	if a := doc["a"]; a.Kind != ScalarNode || a.Value != "^1.0" {
		t.Errorf("a = kind %v value %q, want scalar ^1.0", a.Kind, a.Value)
	}
	b := doc["b"]
	if b.Kind != MappingNode {
		t.Fatalf("b kind = %v, want mapping", b.Kind)
	}
	var dep struct {
		Version string `yaml:"version"`
	}
	if err := DecodeNode(&b, &dep); err != nil {
		t.Fatal(err)
	}
	if dep.Version != "2.0" {
		t.Errorf("Version = %q, want 2.0", dep.Version)
	}
}

func TestUnmarshal_MergeKeyRejectedByDecoderItself(t *testing.T) {
	// go.yaml.in/yaml/v3 v3.0.6 recovers the merge-key panic inside the
	// decoder and returns it as an ordinary error, so the guard does not have
	// to fire. The guard stays as the backstop for the next panic of its kind;
	// this pins the dependency that carries the fix.
	err := Unmarshal([]byte(mergeKeyCrasher), &map[string]any{})
	if err == nil {
		t.Fatal("want an error for the merge-key reproducer, got nil")
	}
	if errors.Is(err, guard.ErrPanic) {
		t.Errorf("the decoder panicked and only the guard caught it: %v", err)
	}
}
