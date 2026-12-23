// ABOUTME: Panic-safe wrapper around go.yaml.in/yaml/v3 for untrusted YAML.
// ABOUTME: Every kunnus YAML read goes through here, so a decoder panic is always an error.
package yamlx

import (
	"go.yaml.in/yaml/v3"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// Unmarshal decodes data into v like yaml.Unmarshal, but returns an error
// instead of panicking.
//
// The decoder is go.yaml.in/yaml/v3, the YAML organization's maintained fork
// of the archived gopkg.in/yaml.v3. That original panics on a "<<" merge whose
// sibling key is itself a mapping (found by the nightly FuzzParseSolution
// run); the fork returns an error there. The guard stays as the backstop for
// any decoder panic not yet found, at no cost on well-formed input.
func Unmarshal(data []byte, v any) error {
	return guard.Do("yaml decode", func() error { return yaml.Unmarshal(data, v) })
}

// Node is the decoder's document node, re-exported so a caller can decode a value
// whose shape varies (a scalar or a mapping) without importing the decoder — the
// import is confined to this package by the depguard rule.
type Node = yaml.Node

// Node kinds a caller branches on before decoding a sub-node.
const (
	ScalarNode  = yaml.ScalarNode
	MappingNode = yaml.MappingNode
)

// DecodeNode decodes n into v like n.Decode, but returns an error instead of
// panicking. Merge keys are resolved at this step, not when the document was
// decoded into a Node, so it needs the same guard as Unmarshal.
func DecodeNode(n *Node, v any) error {
	return guard.Do("yaml decode", func() error { return n.Decode(v) })
}
