package eol

import (
	"os"
	"testing"
	"time"
)

// testdata/products-full.json is endoflife.date /api/v1/products/full
// (schema 1.2.1, generated 2026-12-09T04:01:00Z), cut to 12 products.
func fixtureIndex(t *testing.T) *Index {
	t.Helper()
	ds, err := LoadFile("testdata/products-full.json")
	if err != nil {
		t.Fatal(err)
	}
	return NewIndex(ds)
}

var fixtureNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestLookupRealDataset(t *testing.T) {
	idx := fixtureIndex(t)
	if idx.Len() != 12 {
		t.Fatalf("loaded %d products, want 12", idx.Len())
	}
	cases := []struct {
		eco, name, version string
		product, cycle     string
		eol                bool
	}{
		{"pypi", "django", "4.2.11", "django", "4.2", true},
		{"pypi", "Django", "5.2.1", "django", "5.2", false},
		{"npm", "@angular/core", "17.3.0", "angular", "17", true},
		{"npm", "@angular/core", "21.0.1", "angular", "21", false},
		{"maven", "org.springframework.boot:spring-boot", "3.2.5", "spring-boot", "3.2", true},
		{"maven", "org.springframework.boot:spring-boot-starter-web", "4.1.0", "spring-boot", "4.1", false},
		{"nuget", "Microsoft.NETCore.App", "8.0.1", "dotnet", "8", true},
		{"nuget", "Microsoft.AspNetCore.Authentication.JwtBearer", "10.0.0", "dotnet", "10", false},
		{"docker", "library/node", "18-alpine", "nodejs", "18", true},
		{"docker", "node", "22.11.0-bookworm", "nodejs", "22", false},
		{"docker", "library/ubuntu", "22.04", "ubuntu", "22.04", false},
		{"docker", "debian", "bookworm-slim", "debian", "12", false},
		{"docker", "debian", "buster", "debian", "10", true},
		{"docker", "docker.io/library/python", "3.8-slim", "python", "3.8", true},
		{"apt", "php", "8.2.7-1~deb12u1", "php", "8.2", false}, // EOL 2026-12-31
		{"apt", "php", "7.4.33-1+deb11u5", "php", "7.4", true},
	}
	for _, c := range cases {
		f, ok := idx.Lookup(c.eco, c.name, c.version, fixtureNow)
		if !ok || f.Product != c.product || f.Cycle != c.cycle || f.EndOfLife != c.eol {
			t.Errorf("%s %s %s = %+v ok=%v; want %s %s eol=%v", c.eco, c.name, c.version, f, ok, c.product, c.cycle, c.eol)
		}
	}
	// The date decides, and moves with now.
	f, _ := idx.Lookup("pypi", "django", "5.2.1", fixtureNow)
	if want := time.Date(2028, 4, 30, 0, 0, 0, 0, time.UTC); !f.EOLDate.Equal(want) {
		t.Errorf("django 5.2 EOL date %v, want %v", f.EOLDate, want)
	}
	if f, _ := idx.Lookup("pypi", "django", "5.2.1", time.Date(2028, 5, 1, 0, 0, 0, 0, time.UTC)); !f.EndOfLife {
		t.Error("django 5.2 not EOL after its EOL date")
	}
}

func TestLookupUnknown(t *testing.T) {
	idx := fixtureIndex(t)
	for _, c := range [][3]string{
		{"pypi", "requests", "2.31.0"},       // no product
		{"pypi", "django", "9.9.0"},          // no such cycle
		{"docker", "library/node", "latest"}, // no number, no codename
		{"npm", "angular-core", "17.0.0"},    // near-miss name
		{"helm", "django", "4.2.0"},          // ecosystem with no purl type
	} {
		if f, ok := idx.Lookup(c[0], c[1], c[2], fixtureNow); ok {
			t.Errorf("%v resolved to %+v; want unknown", c, f)
		}
	}
	var empty Index
	if _, ok := empty.Lookup("pypi", "django", "4.2.0", fixtureNow); ok {
		t.Error("empty index answered")
	}
}

func TestMatchCycleBoundaries(t *testing.T) {
	cycles := []Cycle{{Name: "3.2"}, {Name: "3.20"}, {Name: "3"}, {Name: "12", Codename: "Bookworm"}}
	for v, want := range map[string]string{
		"3.20.1": "3.20", "3.2.9": "3.2", "3.20": "3.20", "3.21.0": "3", "v3.2.1": "3.2",
		"1:3.2.0-1": "3.2", "bookworm": "12", "bookworm-20240101": "12", "3.2-alpine": "3.2",
	} {
		c, ok := MatchCycle(cycles, v)
		if !ok || c.Name != want {
			t.Errorf("MatchCycle(%q) = %q, %v; want %q", v, c.Name, ok, want)
		}
	}
	if c, ok := MatchCycle(cycles, "4.0"); ok {
		t.Errorf("4.0 matched %q", c.Name)
	}
}

func TestParseRefusesEmptyAndUnknownSchema(t *testing.T) {
	for _, doc := range []string{`{"schema_version":"1.2.1","result":[]}`, `{"schema_version":"2.0.0","result":[{"name":"x"}]}`, `not json`} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%s) accepted", doc)
		}
	}
	raw, _ := os.ReadFile("testdata/products-full.json")
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
}

// TestReplaceKeepsLastGoodData: a failed or empty refresh never empties
// the index.
func TestReplaceKeepsLastGoodData(t *testing.T) {
	idx := fixtureIndex(t)
	idx.Replace(nil)
	idx.Replace(&Dataset{})
	if idx.Len() != 12 {
		t.Fatalf("index emptied by a nil/empty dataset: %d products", idx.Len())
	}
}
