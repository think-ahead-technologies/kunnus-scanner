// ABOUTME: Panic-safe wrapper around gopkg.in/yaml.v3 Unmarshal for untrusted YAML (CRA Annex I (2)(a),(h)).
// ABOUTME: yaml.v3 v3.0.1 panics on crafted merge keys; every kunnus YAML call site goes through here instead.
package yamlx

import (
	"gopkg.in/yaml.v3"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// Unmarshal decodes data into v like yaml.Unmarshal, but returns an error
// instead of panicking.
//
// yaml.v3's own handleErr only recovers its internal yamlError and re-panics
// everything else. A "<<" merge whose sibling key is itself a mapping makes the
// decoder insert an unhashable map into a map[interface{}]bool, which is a
// runtime panic that escapes yaml.Unmarshal (found by the nightly
// FuzzParseSolution run). Upstream is archived, so the guard lives here.
func Unmarshal(data []byte, v any) error {
	return guard.Do("yaml decode", func() error { return yaml.Unmarshal(data, v) })
}
