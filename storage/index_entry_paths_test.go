package storage

import (
	"slices"
	"testing"
)

// index.Record writes a JSON array; the hosted upload writers one plain
// path. Splitting the array on commas returned `["a"`, so discovery by
// coordinate found no usable path for any proxied artifact.
func TestIndexEntryPathsDecodesBothShapes(t *testing.T) {
	for raw, want := range map[string][]string{
		`["a/b.nupkg","a/b.nupkg.metadata"]`: {"a/b.nupkg", "a/b.nupkg.metadata"},
		`["a/b.nupkg"]`:                      {"a/b.nupkg"},
		`a/b.nupkg`:                          {"a/b.nupkg"},
	} {
		if got := IndexEntryPaths(raw); !slices.Equal(got, want) {
			t.Errorf("IndexEntryPaths(%s) = %q, want %q", raw, got, want)
		}
	}
}
