// Package eol is the end-of-life lane: which release cycle a package
// version belongs to, and whether that cycle is past (or near) its
// end-of-life date.
//
// The dataset is endoflife.date's (https://endoflife.date/api/v1/products/full:
// products, their release cycles with EOL dates, and package identifiers as
// purls), loaded from that API, from an offline bundle file holding the same
// JSON, or from the copy a previous refresh stored in Postgres (PGStore).
//
// A coordinate (ecosystem, package name, version) maps to a product through
// the dataset's purl identifiers (pkg:pypi/django, pkg:npm/%40angular/core,
// pkg:maven/org.springframework.boot/spring-boot, pkg:docker/library/node),
// then a curated override table for packages the dataset names no
// identifier for (docker library/ubuntu, nuget Microsoft.AspNetCore.*). The
// version maps to the cycle whose name is its longest dotted prefix
// ("4.2.11" -> "4.2", "18.19.0" -> "18"), or, for a docker tag naming no
// number, the cycle's codename ("bookworm" -> debian 12).
//
// No mapping, or no cycle, is UNKNOWN: Lookup returns false and the caller
// must not read that as "supported".
package eol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cycle is one release cycle of a product ("4.2" of django).
type Cycle struct {
	Name     string
	Codename string
	// ReleaseDate and EOLDate are zero when not published.
	ReleaseDate time.Time
	EOLDate     time.Time
	// IsEOL is the dataset's own flag. It decides only when no EOL date
	// is published; with a date, the date decides (it moves with now).
	IsEOL  bool
	Latest string
}

// Product is one endoflife.date product.
type Product struct {
	Name, Label string
	// Identifiers are the product's purls, as published.
	Identifiers []string
	Cycles      []Cycle
}

// Dataset is a whole endoflife.date snapshot.
type Dataset struct {
	Products    []Product
	GeneratedAt time.Time
	// Source names where it came from: the feed URL, "file:<path>", "postgres".
	Source string
}

// Facts is the end-of-life answer for one coordinate.
type Facts struct {
	Product, Cycle string
	// EOLDate is zero when the cycle has no announced end.
	EOLDate time.Time
	// EndOfLife: the cycle is past its end of life at the lookup time.
	EndOfLife bool
}

// apiDoc is the endoflife.date API v1 /products/full shape (schema 1.2.x),
// trimmed to what the lane reads.
type apiDoc struct {
	SchemaVersion string `json:"schema_version"`
	GeneratedAt   string `json:"generated_at"`
	Result        []struct {
		Name        string `json:"name"`
		Label       string `json:"label"`
		Identifiers []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"identifiers"`
		Releases []struct {
			Name        string  `json:"name"`
			Codename    *string `json:"codename"`
			ReleaseDate *string `json:"releaseDate"`
			IsEol       *bool   `json:"isEol"`
			EolFrom     *string `json:"eolFrom"`
			Latest      *struct {
				Name string `json:"name"`
			} `json:"latest"`
		} `json:"releases"`
	} `json:"result"`
}

// Parse reads an endoflife.date /api/v1/products/full document (the feed
// and the offline bundle are the same JSON). A document with no products
// is an error: an empty dataset would answer "unknown" for everything and
// look like a successful refresh.
func Parse(data []byte) (*Dataset, error) {
	var doc apiDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("eol: decode: %w", err)
	}
	if !strings.HasPrefix(doc.SchemaVersion, "1.") {
		return nil, fmt.Errorf("eol: unsupported schema_version %q (want 1.x)", doc.SchemaVersion)
	}
	ds := &Dataset{GeneratedAt: parseTime(doc.GeneratedAt)}
	for _, p := range doc.Result {
		if p.Name == "" {
			continue
		}
		prod := Product{Name: p.Name, Label: p.Label}
		for _, id := range p.Identifiers {
			if id.Type == "purl" && id.ID != "" {
				prod.Identifiers = append(prod.Identifiers, id.ID)
			}
		}
		for _, r := range p.Releases {
			if r.Name == "" {
				continue
			}
			c := Cycle{Name: r.Name, ReleaseDate: parseDate(r.ReleaseDate), EOLDate: parseDate(r.EolFrom)}
			if r.Codename != nil {
				c.Codename = *r.Codename
			}
			if r.IsEol != nil {
				c.IsEOL = *r.IsEol
			}
			if r.Latest != nil {
				c.Latest = r.Latest.Name
			}
			prod.Cycles = append(prod.Cycles, c)
		}
		ds.Products = append(ds.Products, prod)
	}
	if len(ds.Products) == 0 {
		return nil, errors.New("eol: document has no products")
	}
	return ds, nil
}

func parseDate(s *string) time.Time {
	if s == nil {
		return time.Time{}
	}
	t, err := time.Parse("2006-01-02", *s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func parseTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	d := s
	return parseDate(&d)
}

// purlTypeByEcosystem maps a core/policy ecosystem to its purl type.
var purlTypeByEcosystem = map[string]string{
	"npm": "npm", "pip": "pypi", "pypi": "pypi", "maven": "maven", "nuget": "nuget",
	"docker": "docker", "cargo": "cargo", "rubygems": "gem", "composer": "composer",
	"go": "golang", "homebrew": "brew", "apt": "deb", "yum": "rpm", "dnf": "rpm", "apk": "apk",
}

// osPurlTypes match by package name alone: their purl namespace is the
// distro (pkg:deb/debian/php, pkg:deb/ubuntu/php), and php is php on both.
var osPurlTypes = map[string]bool{"deb": true, "rpm": true, "apk": true}

// overrides map a coordinate the dataset names no identifier for to its
// product. Key: purl type + ":" + normalised name. A key ending in "*" is a
// prefix. Curated: each entry is a package whose version follows the
// product's release cycles.
var overrides = map[string]string{
	"docker:library/ubuntu":                "ubuntu",
	"docker:library/debian":                "debian",
	"docker:library/alpine":                "alpine-linux",
	"docker:library/centos":                "centos",
	"docker:library/fedora":                "fedora",
	"docker:library/rockylinux":            "rocky-linux",
	"docker:library/almalinux":             "almalinux",
	"docker:library/nginx":                 "nginx",
	"docker:library/php":                   "php",
	"docker:library/mongo":                 "mongodb",
	"docker:library/tomcat":                "tomcat",
	"docker:library/httpd":                 "apache-http-server",
	"docker:library/eclipse-temurin":       "eclipse-temurin",
	"nuget:microsoft.aspnetcore.app":       "dotnet",
	"nuget:microsoft.aspnetcore.*":         "dotnet",
	"npm:electron":                         "electron",
	"npm:@nestjs/core":                     "nestjs",
	"composer:symfony/symfony":             "symfony",
	"composer:symfony/http-kernel":         "symfony",
	"maven:org.apache.struts/struts2-core": "apache-struts",
}

// normaliseName puts a package name in the form its purl uses (type/
// namespace/name, lower case): maven "g:a" -> "g/a", pypi PEP 503,
// docker official images under library/.
func normaliseName(purlType, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch purlType {
	case "maven":
		n = strings.Replace(n, ":", "/", 1)
	case "pypi":
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	case "docker":
		for _, host := range []string{"docker.io/", "registry-1.docker.io/", "index.docker.io/"} {
			n = strings.TrimPrefix(n, host)
		}
		if !strings.Contains(n, "/") {
			n = "library/" + n
		}
	}
	return n
}

// purlKey reduces a purl to "type:namespace/name", lower case, decoded,
// without version, qualifiers or subpath; "" when it is not a purl.
func purlKey(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#@"); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return ""
	}
	if dec, err := url.PathUnescape(path); err == nil {
		path = dec
	}
	typ = strings.ToLower(typ)
	path = strings.ToLower(strings.Trim(path, "/"))
	if typ == "pypi" {
		path = strings.NewReplacer("_", "-", ".", "-").Replace(path)
	}
	if osPurlTypes[typ] {
		path = path[strings.LastIndex(path, "/")+1:]
	}
	return typ + ":" + path
}

// Index answers Lookup from one Dataset. The zero value is empty and safe;
// Replace swaps a new dataset in atomically.
type Index struct {
	mu       sync.RWMutex
	products map[string]*Product
	byKey    map[string]string
	source   string
	loadedAt time.Time
}

// NewIndex builds an index over ds (nil: empty).
func NewIndex(ds *Dataset) *Index {
	i := &Index{}
	i.Replace(ds)
	return i
}

// Replace swaps in a new dataset. nil or empty leaves the index unchanged:
// a failed refresh must not erase the last good data.
func (i *Index) Replace(ds *Dataset) {
	if i == nil || ds == nil || len(ds.Products) == 0 {
		return
	}
	products := make(map[string]*Product, len(ds.Products))
	byKey := map[string]string{}
	for k := range ds.Products {
		p := &ds.Products[k]
		products[p.Name] = p
		for _, id := range p.Identifiers {
			if key := purlKey(id); key != "" {
				if _, taken := byKey[key]; !taken {
					byKey[key] = p.Name
				}
			}
		}
	}
	i.mu.Lock()
	i.products, i.byKey, i.source, i.loadedAt = products, byKey, ds.Source, time.Now().UTC()
	i.mu.Unlock()
}

// Len is the number of products loaded; 0 means no dataset.
func (i *Index) Len() int {
	if i == nil {
		return 0
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return len(i.products)
}

// Source and LoadedAt describe the dataset in use.
func (i *Index) Source() (string, time.Time) {
	if i == nil {
		return "", time.Time{}
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.source, i.loadedAt
}

// ProductFor maps a coordinate to its endoflife.date product: the
// dataset's purls first, then the curated overrides. ecosystem is a
// core/policy ecosystem name ("pypi", "maven", "docker", "apt", ...).
func (i *Index) ProductFor(ecosystem, name string) (string, bool) {
	typ, ok := purlTypeByEcosystem[strings.ToLower(strings.TrimSpace(ecosystem))]
	if !ok || i == nil {
		return "", false
	}
	n := normaliseName(typ, name)
	if osPurlTypes[typ] {
		n = n[strings.LastIndex(n, "/")+1:]
	}
	key := typ + ":" + n
	i.mu.RLock()
	defer i.mu.RUnlock()
	if p, ok := i.byKey[key]; ok {
		return p, true
	}
	if p, ok := overrides[key]; ok && i.products[p] != nil {
		return p, true
	}
	for k, p := range overrides {
		if prefix, isPrefix := strings.CutSuffix(k, "*"); isPrefix && strings.HasPrefix(key, prefix) && i.products[p] != nil {
			return p, true
		}
	}
	return "", false
}

// Lookup returns the end-of-life facts for a coordinate at now, and false
// when the package maps to no product or the version to no cycle (EOL
// unknown).
func (i *Index) Lookup(ecosystem, name, version string, now time.Time) (Facts, bool) {
	product, ok := i.ProductFor(ecosystem, name)
	if !ok {
		return Facts{}, false
	}
	i.mu.RLock()
	p := i.products[product]
	i.mu.RUnlock()
	c, ok := MatchCycle(p.Cycles, version)
	if !ok {
		return Facts{}, false
	}
	f := Facts{Product: p.Name, Cycle: c.Name, EOLDate: c.EOLDate}
	if c.EOLDate.IsZero() {
		f.EndOfLife = c.IsEOL
	} else {
		f.EndOfLife = !now.Before(c.EOLDate)
	}
	return f, true
}

// MatchCycle picks the cycle a version belongs to: the longest cycle name
// that equals the version or is a prefix of it ending at a '.', '-', '+'
// or '_' boundary ("3.12.1" -> "3.12", never "3.1"). A leading "v" and a
// distro epoch ("1:") are ignored, and a docker variant suffix is dropped
// ("18-alpine" -> "18"). A version with no leading number matches a cycle
// by codename ("bookworm", "jammy-20240101").
func MatchCycle(cycles []Cycle, version string) (Cycle, bool) {
	v := strings.ToLower(strings.TrimSpace(version))
	if i := strings.IndexByte(v, ':'); i > 0 && allDigits(v[:i]) {
		v = v[i+1:]
	}
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return Cycle{}, false
	}
	if v[0] < '0' || v[0] > '9' {
		word := v
		if i := strings.IndexAny(word, "-_."); i > 0 {
			word = word[:i]
		}
		for _, c := range cycles {
			if f := strings.Fields(strings.ToLower(c.Codename)); len(f) > 0 && f[0] == word {
				return c, true
			}
		}
		return Cycle{}, false
	}
	byLen := append([]Cycle(nil), cycles...)
	sort.SliceStable(byLen, func(a, b int) bool { return len(byLen[a].Name) > len(byLen[b].Name) })
	for _, c := range byLen {
		n := strings.ToLower(c.Name)
		if v == n {
			return c, true
		}
		if rest, ok := strings.CutPrefix(v, n); ok && rest != "" && strings.ContainsRune(".-+_~", rune(rest[0])) {
			return c, true
		}
	}
	return Cycle{}, false
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// defaultIndex is the process-wide dataset (set by the server's EOL lane),
// read by the policy hydration and the docker image inspector, which are
// wired in different packages.
var defaultIndex atomic.Pointer[Index]

// Default returns the process-wide index, nil when the lane is off.
func Default() *Index { return defaultIndex.Load() }

// SetDefault installs the process-wide index (nil turns the lane off).
func SetDefault(i *Index) { defaultIndex.Store(i) }
