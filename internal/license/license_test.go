// ABOUTME: Tests license normalization into SPDX identifiers / expressions and LicenseRef fallbacks.
// ABOUTME: Drives the BSI §6.1 cascade: SPDX id -> SPDX expression -> LicenseRef-<entity>-...
package license

import "testing"

func TestNormalize_SPDXIdentifier(t *testing.T) {
	cases := map[string]string{
		"MIT":              "MIT",
		"Apache-2.0":       "Apache-2.0",
		"GPL-2.0-or-later": "GPL-2.0-or-later",
		// Canonicalized casing — the value the SPDX list defines wins.
		"mit":        "MIT",
		"apache-2.0": "Apache-2.0",
	}
	for in, want := range cases {
		got, ok := Normalize(in)
		if !ok {
			t.Errorf("Normalize(%q): ok=false, want true", in)
			continue
		}
		if got.Kind != KindID {
			t.Errorf("Normalize(%q).Kind = %v, want KindID", in, got.Kind)
		}
		if got.Value != want {
			t.Errorf("Normalize(%q).Value = %q, want %q", in, got.Value, want)
		}
	}
}

func TestNormalize_NonSPDXAlias(t *testing.T) {
	// Common rpm/apk License tags that are not valid SPDX identifiers but map
	// unambiguously to one. These MUST resolve to SPDX, not a LicenseRef.
	cases := map[string]string{
		"GPLv2+":    "GPL-2.0-or-later",
		"GPLv2":     "GPL-2.0-only",
		"GPLv3+":    "GPL-3.0-or-later",
		"LGPLv2.1+": "LGPL-2.1-or-later",
		"ASL 2.0":   "Apache-2.0",
	}
	for in, want := range cases {
		got, ok := Normalize(in)
		if !ok || got.Kind != KindID || got.Value != want {
			t.Errorf("Normalize(%q) = (%+v, %v), want {Value:%q Kind:KindID}, true", in, got, ok, want)
		}
	}
}

// Expressions come back in SPDX-canonical spelling (ids, exceptions and the
// `+` operator resolved; redundant parentheses dropped), with operators and
// precedence untouched — the same canonicalization a single id gets.
func TestNormalize_Expression(t *testing.T) {
	cases := map[string]string{
		"MIT OR Apache-2.0":                         "MIT OR Apache-2.0",
		"(MIT AND BSD-3-Clause)":                    "MIT AND BSD-3-Clause",
		"GPL-2.0-only WITH Classpath-exception-2.0": "GPL-2.0-only WITH Classpath-exception-2.0",
		"libpng OR Apache-2.0 OR BSD-3-clause":      "Libpng OR Apache-2.0 OR BSD-3-Clause",
		"(MIT OR apache-2.0) AND gpl-2.0+":          "(MIT OR Apache-2.0) AND GPL-2.0-or-later",
		"GPL-2.0-only with classpath-exception-2.0": "GPL-2.0-only WITH Classpath-exception-2.0",
		"MIT  OR   Apache-2.0":                      "MIT OR Apache-2.0",
		"MIT AND LicenseRef-kunnus-Foo":             "MIT AND LicenseRef-kunnus-Foo",
	}
	for in, want := range cases {
		got, ok := Normalize(in)
		if !ok {
			t.Errorf("Normalize(%q): ok=false, want true", in)
			continue
		}
		if got.Kind != KindExpression {
			t.Errorf("Normalize(%q).Kind = %v, want KindExpression", in, got.Kind)
		}
		if got.Value != want {
			t.Errorf("Normalize(%q).Value = %q, want %q", in, got.Value, want)
		}
	}
}

// A parenthesized single id is not an expression once its redundant
// parentheses are gone.
func TestNormalize_ParenthesizedIdentifierIsID(t *testing.T) {
	got, ok := Normalize("(mit)")
	if !ok || got.Kind != KindID || got.Value != "MIT" {
		t.Errorf("Normalize(%q) = (%+v, %v), want {Value:MIT Kind:KindID}, true", "(mit)", got, ok)
	}
}

func TestNormalize_NoAssertion(t *testing.T) {
	// "UNKNOWN" is what deps.dev returns when it has no licence on file; treat it
	// like NONE/NOASSERTION rather than minting a LicenseRef-kunnus-UNKNOWN.
	for _, in := range []string{"", "  ", "NONE", "NOASSERTION", "noassertion", "none", "UNKNOWN", "unknown"} {
		if got, ok := Normalize(in); ok {
			t.Errorf("Normalize(%q) = (%+v, true), want ok=false", in, got)
		}
	}
}

func TestNormalize_CustomFallback(t *testing.T) {
	// Anything that is neither valid SPDX nor a known alias becomes a
	// LicenseRef-<entity>-... custom identifier, sanitized to the SPDX idstring
	// grammar ([a-zA-Z0-9.-]).
	got, ok := Normalize("Some Proprietary Thing!")
	if !ok {
		t.Fatal("Normalize of a custom license: ok=false, want true")
	}
	if got.Kind != KindCustomRef {
		t.Errorf("Kind = %v, want KindCustomRef", got.Kind)
	}
	want := "LicenseRef-kunnus-Some-Proprietary-Thing"
	if got.Value != want {
		t.Errorf("Value = %q, want %q", got.Value, want)
	}
}

func TestNormalize_UnbalancedParenthesis(t *testing.T) {
	// go-spdx panics (nil-pointer deref) on a dangling open parenthesis, so a
	// package declaring such a malformed licence would take down the scan. These
	// are not valid SPDX expressions, so they belong in the LicenseRef fallback.
	// (Regression for the crash found by FuzzNormalize on "(".)
	for _, in := range []string{"(", ")", "((", "(MIT", "MIT)", "(MIT OR Apache-2.0"} {
		got, ok := Normalize(in)
		if !ok {
			t.Errorf("Normalize(%q): ok=false, want true", in)
			continue
		}
		if got.Kind != KindCustomRef {
			t.Errorf("Normalize(%q).Kind = %v, want KindCustomRef", in, got.Kind)
		}
	}
}

func TestCombine(t *testing.T) {
	id := func(v string) Normalized { return Normalized{Value: v, Kind: KindID} }
	expr := func(v string) Normalized { return Normalized{Value: v, Kind: KindExpression} }
	ref := func(v string) Normalized { return Normalized{Value: v, Kind: KindCustomRef} }
	cases := []struct {
		name  string
		op    Operator
		parts []Normalized
		want  Normalized
	}{
		{"single part unchanged", Or, []Normalized{id("MIT")}, id("MIT")},
		{"ids joined", And, []Normalized{id("MIT"), id("Unicode-3.0")}, expr("MIT AND Unicode-3.0")},
		{"compound parts parenthesized", Or,
			[]Normalized{id("Apache-2.0"), expr("GPL-2.0-only WITH Classpath-exception-2.0")},
			expr("Apache-2.0 OR (GPL-2.0-only WITH Classpath-exception-2.0)")},
		{"custom ref is an operand", Or, []Normalized{id("MIT"), ref("LicenseRef-kunnus-Foo")},
			expr("MIT OR LicenseRef-kunnus-Foo")},
	}
	for _, c := range cases {
		if got := Combine(c.op, c.parts); got != c.want {
			t.Errorf("%s: Combine = %+v, want %+v", c.name, got, c.want)
		}
	}
}
