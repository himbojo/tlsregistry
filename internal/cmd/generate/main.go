// Command generate writes zz_generated.go from the files in data/. It does
// no network I/O, so the generated table can be reproduced from the
// committed inputs at any time:
//
//	go generate ./...
package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"go/format"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/himbojo/tlsregistry"
	"github.com/himbojo/tlsregistry/internal/derive"
)

func main() {
	log.SetFlags(0)
	if err := run("data", "zz_generated.go"); err != nil {
		log.Fatal(err)
	}
}

func run(dir, out string) error {
	suites, err := loadSuites(dir)
	if err != nil {
		return err
	}
	groups, err := loadGroups(dir)
	if err != nil {
		return err
	}
	kinds, err := loadSSLv2(dir)
	if err != nil {
		return err
	}
	if err := validate(suites, groups); err != nil {
		return err
	}
	src, err := render(suites, groups, kinds)
	if err != nil {
		return err
	}
	return os.WriteFile(out, src, 0o644)
}

// validNameRE is the character set every name must use; anything else in
// the inputs aborts generation.
var validNameRE = regexp.MustCompile(`^[A-Za-z0-9_\-.]{1,80}$`)

func readCSV(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(recs) < 2 || len(recs[0]) < 4 || recs[0][0] != "Value" || recs[0][1] != "Description" {
		return nil, fmt.Errorf("%s: unexpected header %v", path, recs[0])
	}
	return recs[1:], nil
}

// readTSV returns the tab-separated records of path, skipping comments.
func readTSV(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var recs [][]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		recs = append(recs, strings.Split(line, "\t"))
	}
	return recs, sc.Err()
}

func parseID(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 0, 16)
	return uint16(n), err
}

// suiteCode parses the registry's "0xC0,0x2F" notation; ranges and
// wildcards (unassigned or reserved blocks) are rejected.
func suiteCode(v string) (uint16, bool) {
	hi, lo, ok := strings.Cut(strings.ReplaceAll(v, " ", ""), ",")
	if !ok || strings.ContainsAny(v, "-*") {
		return 0, false
	}
	h, err1 := strconv.ParseUint(hi, 0, 8)
	l, err2 := strconv.ParseUint(lo, 0, 8)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return uint16(h)<<8 | uint16(l), true
}

func recommendation(v string) tlsregistry.Recommendation {
	switch strings.TrimSpace(v) {
	case "Y":
		return tlsregistry.Recommended
	case "N":
		return tlsregistry.NotRecommended
	case "D":
		return tlsregistry.Discouraged
	}
	return ""
}

func unassigned(name string) bool {
	return name == "" || strings.HasPrefix(name, "Unassigned") || strings.HasPrefix(name, "Reserved")
}

func loadSuites(dir string) ([]tlsregistry.Suite, error) {
	recs, err := readCSV(filepath.Join(dir, "iana-cipher-suites.csv"))
	if err != nil {
		return nil, err
	}
	byID := map[uint16]*tlsregistry.Suite{}
	var ids []uint16
	add := func(s tlsregistry.Suite) error {
		id := uint16(s.ID)
		if _, dup := byID[id]; dup {
			return fmt.Errorf("duplicate suite 0x%04X", id)
		}
		byID[id] = &s
		ids = append(ids, id)
		return nil
	}
	for _, r := range recs {
		id, ok := suiteCode(r[0])
		name := strings.TrimSpace(r[1])
		if !ok || unassigned(name) {
			continue
		}
		s, err := derive.Suite(id, name)
		if err != nil {
			return nil, err
		}
		s.DTLS = strings.TrimSpace(r[2]) == "Y"
		s.Recommended = recommendation(r[3])
		if err := add(s); err != nil {
			return nil, err
		}
	}

	unofficial, err := readTSV(filepath.Join(dir, "unofficial.tsv"))
	if err != nil {
		return nil, err
	}
	for _, r := range unofficial {
		if len(r) != 2 {
			return nil, fmt.Errorf("unofficial.tsv: bad record %q", r)
		}
		id, err := parseID(r[0])
		if err != nil {
			return nil, fmt.Errorf("unofficial.tsv: %w", err)
		}
		s, err := derive.Suite(id, r[1])
		if err != nil {
			return nil, err
		}
		s.Unofficial = true
		if err := add(s); err != nil {
			return nil, err
		}
	}

	openssl, err := readTSV(filepath.Join(dir, "openssl-names.tsv"))
	if err != nil {
		return nil, err
	}
	for _, r := range openssl {
		if len(r) != 3 {
			return nil, fmt.Errorf("openssl-names.tsv: bad record %q", r)
		}
		id, err := parseID(r[0])
		if err != nil {
			return nil, fmt.Errorf("openssl-names.tsv: %w", err)
		}
		s, ok := byID[id]
		if !ok {
			continue // e.g. vendor-private 0xFFxx values outside the registry
		}
		cur, legacy := r[1], r[2]
		if cur == "" {
			cur, legacy = legacy, ""
		}
		s.OpenSSL, s.OpenSSLLegacy = cur, legacy
	}

	gnutls, err := readTSV(filepath.Join(dir, "gnutls-names.tsv"))
	if err != nil {
		return nil, err
	}
	for _, r := range gnutls {
		if len(r) != 2 {
			return nil, fmt.Errorf("gnutls-names.tsv: bad record %q", r)
		}
		id, err := parseID(r[0])
		if err != nil {
			return nil, fmt.Errorf("gnutls-names.tsv: %w", err)
		}
		if s, ok := byID[id]; ok {
			s.GnuTLS = r[1]
		}
	}

	slices.Sort(ids)
	out := make([]tlsregistry.Suite, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byID[id])
	}
	return out, nil
}

func loadSSLv2(dir string) ([]tlsregistry.SSLv2Kind, error) {
	recs, err := readTSV(filepath.Join(dir, "sslv2.tsv"))
	if err != nil {
		return nil, err
	}
	names, err := readTSV(filepath.Join(dir, "openssl-sslv2-names.tsv"))
	if err != nil {
		return nil, err
	}
	openssl := map[uint64]string{}
	for _, r := range names {
		id, err := strconv.ParseUint(r[0], 0, 24)
		if err != nil || len(r) != 2 || !validNameRE.MatchString(r[1]) {
			return nil, fmt.Errorf("openssl-sslv2-names.tsv: bad record %q", r)
		}
		openssl[id] = r[1]
	}
	var out []tlsregistry.SSLv2Kind
	for _, r := range recs {
		if len(r) != 2 {
			return nil, fmt.Errorf("sslv2.tsv: bad record %q", r)
		}
		id, err := strconv.ParseUint(r[0], 0, 24)
		if err != nil {
			return nil, fmt.Errorf("sslv2.tsv: %w", err)
		}
		k, err := derive.SSLv2Kind(uint32(id), r[1])
		if err != nil {
			return nil, err
		}
		k.OpenSSL = openssl[id]
		if k.OpenSSL == "" {
			return nil, fmt.Errorf("sslv2.tsv: no OpenSSL name for %s", r[1])
		}
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b tlsregistry.SSLv2Kind) int { return int(a.ID) - int(b.ID) })
	return out, nil
}

func loadGroups(dir string) ([]tlsregistry.Group, error) {
	recs, err := readCSV(filepath.Join(dir, "iana-supported-groups.csv"))
	if err != nil {
		return nil, err
	}
	var out []tlsregistry.Group
	for _, r := range recs {
		name := strings.TrimSpace(r[1])
		id, err := parseID(r[0])
		if err != nil || unassigned(name) {
			continue // ranges such as "508-511" or reserved values
		}
		comment := ""
		if len(r) > 5 {
			comment = r[5]
		}
		g := derive.Group(id, name, comment)
		g.DTLS = strings.TrimSpace(r[2]) == "Y"
		g.Recommended = recommendation(r[3])
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b tlsregistry.Group) int { return int(a.ID) - int(b.ID) })
	return out, nil
}

// validate rejects anything the lookup layer could not serve unambiguously.
func validate(suites []tlsregistry.Suite, groups []tlsregistry.Group) error {
	var errs []error
	seen := map[string]map[string]uint16{}
	unique := func(kind, name string, id uint16) {
		if name == "" {
			return
		}
		if !validNameRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("0x%04X: invalid %s name %q", id, kind, name))
		}
		if seen[kind] == nil {
			seen[kind] = map[string]uint16{}
		}
		key := strings.ToUpper(name)
		if prev, dup := seen[kind][key]; dup && prev != id {
			errs = append(errs, fmt.Errorf("%s name %q used by 0x%04X and 0x%04X", kind, name, prev, id))
		}
		seen[kind][key] = id
	}
	for _, s := range suites {
		id := uint16(s.ID)
		unique("IANA", s.Name, id)
		unique("OpenSSL", s.OpenSSL, id)
		unique("OpenSSL", s.OpenSSLLegacy, id)
		unique("GnuTLS", s.GnuTLS, id)
		if s.Signalling {
			continue
		}
		if s.KeyExchange == "" || s.Auth == "" || s.Cipher == "" || s.Hash == "" || s.MinVersion == 0 || s.MaxVersion < s.MinVersion {
			errs = append(errs, fmt.Errorf("0x%04X %s: incomplete properties %+v", id, s.Name, s))
		}
	}
	for _, g := range groups {
		unique("group", g.Name, uint16(g.ID))
	}
	if len(suites) < 350 || len(groups) < 50 {
		errs = append(errs, fmt.Errorf("suspiciously few entries: %d suites, %d groups", len(suites), len(groups)))
	}
	return errors.Join(errs...)
}

// render emits the tables as Go source, omitting zero-valued fields.
func render(suites []tlsregistry.Suite, groups []tlsregistry.Group, kinds []tlsregistry.SSLv2Kind) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("// Code generated by internal/cmd/generate; DO NOT EDIT.\n\npackage tlsregistry\n\n")
	b.WriteString("// suites is the cipher suite registry, sorted by ID.\nvar suites = [...]Suite{\n")
	for _, s := range suites {
		fmt.Fprintf(&b, "\t{ID: 0x%04X, Name: %s", uint16(s.ID), strconv.Quote(s.Name))
		str := func(field, v string) {
			if v != "" {
				fmt.Fprintf(&b, ", %s: %s", field, strconv.Quote(v))
			}
		}
		flag := func(field string, v bool) {
			if v {
				fmt.Fprintf(&b, ", %s: true", field)
			}
		}
		num := func(field string, v int) {
			if v != 0 {
				fmt.Fprintf(&b, ", %s: %d", field, v)
			}
		}
		ver := func(field string, v tlsregistry.Version) {
			if v != 0 {
				fmt.Fprintf(&b, ", %s: 0x%04X", field, uint16(v))
			}
		}
		str("OpenSSL", s.OpenSSL)
		str("OpenSSLLegacy", s.OpenSSLLegacy)
		str("GnuTLS", s.GnuTLS)
		str("Recommended", string(s.Recommended))
		flag("DTLS", s.DTLS)
		flag("Unofficial", s.Unofficial)
		flag("Signalling", s.Signalling)
		str("KeyExchange", string(s.KeyExchange))
		str("Auth", string(s.Auth))
		str("Cipher", string(s.Cipher))
		num("KeyBits", s.KeyBits)
		str("Mode", string(s.Mode))
		str("Hash", string(s.Hash))
		ver("MinVersion", s.MinVersion)
		ver("MaxVersion", s.MaxVersion)
		flag("AEAD", s.AEAD)
		flag("PSK", s.PSK)
		flag("ForwardSecret", s.ForwardSecret)
		flag("Export", s.Export)
		num("BlockBits", s.BlockBits)
		b.WriteString("},\n")
	}
	b.WriteString("}\n\n// groups is the supported groups registry, sorted by ID.\nvar groups = [...]Group{\n")
	for _, g := range groups {
		fmt.Fprintf(&b, "\t{ID: %d, Name: %s, Kind: %s", uint16(g.ID), strconv.Quote(g.Name), strconv.Quote(string(g.Kind)))
		if g.Recommended != "" {
			fmt.Fprintf(&b, ", Recommended: %s", strconv.Quote(string(g.Recommended)))
		}
		for _, f := range []struct {
			name string
			v    bool
		}{{"DTLS", g.DTLS}, {"PostQuantum", g.PostQuantum}, {"Obsolete", g.Obsolete}, {"TLS13Only", g.TLS13Only}} {
			if f.v {
				fmt.Fprintf(&b, ", %s: true", f.name)
			}
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n\n// sslv2Kinds lists the SSL 2.0 cipher kinds, sorted by ID.\nvar sslv2Kinds = [...]SSLv2Kind{\n")
	for _, k := range kinds {
		fmt.Fprintf(&b, "\t{ID: 0x%06X, Name: %s, OpenSSL: %s, Cipher: %s, KeyBits: %d, Mode: %s",
			uint32(k.ID), strconv.Quote(k.Name), strconv.Quote(k.OpenSSL), strconv.Quote(string(k.Cipher)), k.KeyBits, strconv.Quote(string(k.Mode)))
		if k.BlockBits != 0 {
			fmt.Fprintf(&b, ", BlockBits: %d", k.BlockBits)
		}
		if k.Export {
			b.WriteString(", Export: true")
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}
