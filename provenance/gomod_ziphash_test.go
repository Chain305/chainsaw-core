package provenance

import (
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

func signedLookup(t *testing.T, skey, records string) []byte {
	t.Helper()
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := note.Sign(&note.Note{Text: "go.sum database tree\n5\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(records+"\n"), msg...)
}

func TestGoSumDBZipHash(t *testing.T) {
	skey, vkey, err := note.GenerateKey(rand.Reader, "sum.golang.org")
	if err != nil {
		t.Fatal(err)
	}
	records := "4\nexample.com/Mod v1.0.0 h1:zipzipzip=\nexample.com/Mod v1.0.0/go.mod h1:modmodmod=\n"
	body := signedLookup(t, skey, records)

	if h, err := GoSumDBZipHash(body, vkey, "example.com/Mod", "v1.0.0"); err != nil || h != "h1:zipzipzip=" {
		t.Fatalf("zip hash = %q, %v; want h1:zipzipzip=", h, err)
	}
	if _, err := GoSumDBZipHash(body, vkey, "example.com/Mod", "v1.0.1"); err == nil {
		t.Fatal("a record for another version must not answer")
	}
	if _, err := GoSumDBZipHash(body, GoSumDBVerifierKey, "example.com/Mod", "v1.0.0"); err == nil {
		t.Fatal("a note signed by another key must be refused")
	}
	otherKey, _, _ := note.GenerateKey(rand.Reader, "sum.golang.org")
	if _, err := GoSumDBZipHash(signedLookup(t, otherKey, records), vkey, "example.com/Mod", "v1.0.0"); err == nil {
		t.Fatal("a note signed by an impostor key with the right name must be refused")
	}
	if _, err := GoSumDBZipHash([]byte(strings.TrimSpace(records)), vkey, "example.com/Mod", "v1.0.0"); err == nil {
		t.Fatal("a lookup with no signed note must be refused")
	}
}
