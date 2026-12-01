package tlsregistry

import (
	"crypto/tls"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSuitesSortedAndUnique(t *testing.T) {
	all := Suites()
	if len(all) < 350 {
		t.Fatalf("only %d suites", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID >= all[i].ID {
			t.Fatalf("suites not strictly sorted at %s / %s", all[i-1].ID.Hex(), all[i].ID.Hex())
		}
	}
	gs := Groups()
	for i := 1; i < len(gs); i++ {
		if gs[i-1].ID >= gs[i].ID {
			t.Fatalf("groups not strictly sorted at %d / %d", gs[i-1].ID, gs[i].ID)
		}
	}
}

// Every name must resolve back to its own suite, in any case.
func TestNamesRoundTrip(t *testing.T) {
	for _, s := range Suites() {
		check := func(kind, name string, lookup func(string) (Suite, bool)) {
			if name == "" {
				return
			}
			for _, n := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
				got, ok := lookup(n)
				if !ok || got.ID != s.ID {
					t.Errorf("%s name %q -> %v (%v), want %s", kind, n, got.ID.Hex(), ok, s.ID.Hex())
				}
			}
		}
		check("IANA", s.Name, SuiteByName)
		check("OpenSSL", s.OpenSSL, SuiteByOpenSSLName)
		check("OpenSSL legacy", s.OpenSSLLegacy, SuiteByOpenSSLName)
		check("GnuTLS", s.GnuTLS, SuiteByGnuTLSName)
		if got, ok := LookupSuite(s.ID); !ok || got != s {
			t.Errorf("LookupSuite(%s) mismatch", s.ID.Hex())
		}
		if s.ID.String() != s.Name {
			t.Errorf("%s.String() = %q", s.ID.Hex(), s.ID.String())
		}
	}
	for _, g := range Groups() {
		if got, ok := GroupByName(strings.ToUpper(g.Name)); !ok || got != g {
			t.Errorf("GroupByName(%q) mismatch", g.Name)
		}
		if got, ok := LookupGroup(g.ID); !ok || got != g {
			t.Errorf("LookupGroup(%d) mismatch", g.ID)
		}
	}
}

// Returned values are copies: changing them must not change the registry.
func TestReturnedValuesAreCopies(t *testing.T) {
	all := Suites()
	all[0].Name = "tampered"
	all = append(all[:0], Suite{ID: 0xC02F, Name: "tampered"})
	s, _ := LookupSuite(0xC02F)
	s.OpenSSL = "tampered"
	w := s.Weaknesses()
	if len(w) > 0 {
		w[0] = "tampered"
	}
	gs := Groups()
	gs[0].Name = "tampered"

	if got, _ := LookupSuite(0xC02F); got.Name != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" || got.OpenSSL != "ECDHE-RSA-AES128-GCM-SHA256" {
		t.Errorf("registry modified through a returned value: %+v", got)
	}
	if Suites()[0].Name == "tampered" || Groups()[0].Name == "tampered" {
		t.Error("registry modified through Suites() or Groups()")
	}
	_ = all
}

func TestUnknownAndHostileInput(t *testing.T) {
	for _, in := range []string{"", " ", "TLS_NOPE", strings.Repeat("A", maxNameLen+1), "\x00", "ECDHE-RSA-AES128-GCM-SHA256\x00", "ⓉⓁⓈ",
		"TLſ_RSA_WITH_RC4_128_SHA",  // long s upper-cases to S
		"\u212Arb5-des-cbc-sha",     // Kelvin sign folds to k
		" TLS_RSA_WITH_RC4_128_SHA", // surrounding whitespace is not trimmed
		"x25519\t"} {
		if _, ok := SuiteByName(in); ok {
			t.Errorf("SuiteByName(%q) found something", in)
		}
		if _, ok := SuiteByOpenSSLName(in); ok {
			t.Errorf("SuiteByOpenSSLName(%q) found something", in)
		}
		if _, ok := GroupByName(in); ok {
			t.Errorf("GroupByName(%q) found something", in)
		}
	}
	if _, ok := LookupSuite(0xFFFE); ok {
		t.Error("unassigned 0xFFFE found")
	}
	if got := SuiteID(0xFFFE).String(); got != "0xFF,0xFE" {
		t.Errorf("unknown String() = %q", got)
	}
	if got := GroupID(65000).String(); got != "group(65000)" {
		t.Errorf("unknown group String() = %q", got)
	}
}

// Go's crypto/tls is an independent source for the IANA names and the
// protocol versions of the suites it implements.
func TestAgainstCryptoTLS(t *testing.T) {
	gs := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	if len(gs) < 20 {
		t.Fatalf("crypto/tls lists only %d suites", len(gs))
	}
	for _, c := range gs {
		s, ok := LookupSuite(SuiteID(c.ID))
		if !ok {
			t.Errorf("%s (0x%04X) missing", c.Name, c.ID)
			continue
		}
		if s.Name != c.Name {
			t.Errorf("0x%04X: name %q, crypto/tls says %q", c.ID, s.Name, c.Name)
		}
		lo, hi := slices.Min(c.SupportedVersions), slices.Max(c.SupportedVersions)
		if uint16(s.MaxVersion) != hi || uint16(s.MinVersion) > lo {
			t.Errorf("%s: versions %v–%v, crypto/tls supports %#x–%#x", s.Name, s.MinVersion, s.MaxVersion, lo, hi)
		}
	}
	for _, id := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519MLKEM768} {
		if _, ok := LookupGroup(GroupID(id)); !ok {
			t.Errorf("crypto/tls group %v (%d) missing", id, id)
		}
	}
}

// Known values, including two entries that another Go library gets wrong.
func TestKnownSuites(t *testing.T) {
	cases := []struct {
		id                   SuiteID
		openssl, legacy, gnu string
		kx                   KeyExchange
		fs, aead             bool
		minV, maxV           Version
		weak                 []Weakness
	}{
		{0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", "", "TLS_ECDHE_RSA_AES_128_GCM_SHA256", KxECDHE, true, true, TLS12, TLS12, nil},
		{0x1301, "TLS_AES_128_GCM_SHA256", "", "TLS_AES_128_GCM_SHA256", KxAny, true, true, TLS13, TLS13, nil},
		{0x003C, "AES128-SHA256", "", "TLS_RSA_AES_128_CBC_SHA256", KxRSA, false, false, TLS12, TLS12,
			[]Weakness{WeakNoForwardSecrecy, WeakCBC, WeakIETFDiscouraged}},
		{0xC012, "ECDHE-RSA-DES-CBC3-SHA", "", "TLS_ECDHE_RSA_3DES_EDE_CBC_SHA1", KxECDHE, true, false, TLS10, TLS12,
			[]Weakness{WeakBlock64, WeakCBC, WeakSHA1MAC}},
		{0x0016, "DHE-RSA-DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA", "TLS_DHE_RSA_3DES_EDE_CBC_SHA1", KxDHE, true, false, SSL30, TLS12,
			[]Weakness{WeakBlock64, WeakCBC, WeakSHA1MAC, WeakIETFDiscouraged}},
		{0x0003, "EXP-RC4-MD5", "", "", KxRSA, false, false, SSL30, TLS10,
			[]Weakness{WeakExport, WeakRC4, WeakShortKey, WeakMD5, WeakNoForwardSecrecy, WeakIETFDiscouraged}},
	}
	for _, c := range cases {
		s, ok := LookupSuite(c.id)
		if !ok {
			t.Fatalf("%s missing", c.id.Hex())
		}
		if s.OpenSSL != c.openssl || s.OpenSSLLegacy != c.legacy || s.GnuTLS != c.gnu {
			t.Errorf("%s names: %q/%q/%q", s.Name, s.OpenSSL, s.OpenSSLLegacy, s.GnuTLS)
		}
		if s.KeyExchange != c.kx || s.ForwardSecret != c.fs || s.AEAD != c.aead || s.MinVersion != c.minV || s.MaxVersion != c.maxV {
			t.Errorf("%s properties: %+v", s.Name, s)
		}
		if got := s.Weaknesses(); !slices.Equal(got, c.weak) {
			t.Errorf("%s weaknesses: %q, want %q", s.Name, got, c.weak)
		}
	}
	if g, _ := GroupByName("x25519mlkem768"); g.ID != 4588 || g.Kind != GroupHybrid || !g.PostQuantum || g.Recommended != Recommended {
		t.Errorf("X25519MLKEM768: %+v", g)
	}
}

// The library must stay free of I/O, unsafe code and dependencies: only
// these standard library packages may be imported by non-test files.
func TestImports(t *testing.T) {
	allowed := []string{"fmt", "slices", "strings", "sync"}
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ast, err := parser.ParseFile(fset, f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range ast.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %q; the library may only use %v", f, path, allowed)
			}
		}
	}
}

func TestSSLv2Kinds(t *testing.T) {
	ks := SSLv2Kinds()
	if len(ks) != 8 {
		t.Fatalf("got %d SSLv2 kinds", len(ks))
	}
	for _, k := range ks {
		if got, ok := LookupSSLv2Kind(k.ID); !ok || got != k {
			t.Errorf("LookupSSLv2Kind(%s) mismatch", k.ID.Hex())
		}
		if k.ID.String() != k.Name || k.OpenSSL == "" {
			t.Errorf("%s: name %q, OpenSSL %q", k.ID.Hex(), k.ID.String(), k.OpenSSL)
		}
		if w := k.Weaknesses(); len(w) < 3 || w[0] != WeakSSLv2 {
			t.Errorf("%s: weaknesses %q", k.Name, w)
		}
	}
	k, _ := LookupSSLv2Kind(0x0700C0)
	if k.Cipher != Cipher3DES || k.KeyBits != 112 || k.BlockBits != 64 || k.OpenSSL != "DES-CBC3-MD5" || k.Export {
		t.Errorf("DES-CBC3-MD5: %+v", k)
	}
	k, _ = LookupSSLv2Kind(0x040080)
	if !k.Export || k.KeyBits != 40 || k.Cipher != CipherRC2 {
		t.Errorf("EXP-RC2-CBC-MD5: %+v", k)
	}
	ks[0].Name = "tampered"
	if SSLv2Kinds()[0].Name == "tampered" {
		t.Error("registry modified through SSLv2Kinds()")
	}
	if _, ok := LookupSSLv2Kind(0x0080); ok {
		t.Error("TLS suite ID found as an SSLv2 kind")
	}
	if got := SSLv2KindID(0xFFFFFF).String(); got != "0xFF,0xFF,0xFF" {
		t.Errorf("unknown String() = %q", got)
	}
}

func TestGOSTOpenSSLNames(t *testing.T) {
	for id, want := range map[SuiteID]string{
		0x0080: "GOST94-GOST89-GOST89", 0x0081: "GOST2001-GOST89-GOST89",
		0x0082: "GOST94-NULL-GOST94", 0x0083: "GOST2001-NULL-GOST94",
	} {
		if s, _ := LookupSuite(id); s.OpenSSL != want {
			t.Errorf("%s: OpenSSL %q, want %q", id.Hex(), s.OpenSSL, want)
		}
	}
}
