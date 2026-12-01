package tlsregistry

import (
	"strings"
	"testing"
)

// Lookups take untrusted input (names from logs, configs, handshakes): they
// must never panic, must only match a name case-insensitively, and must
// never match non-ASCII input.
func FuzzSuiteLookups(f *testing.F) {
	for _, s := range []string{"TLS_AES_128_GCM_SHA256", "ecdhe-rsa-aes128-gcm-sha256", "EDH-RSA-DES-CBC3-SHA",
		"TLS_ECDHE_RSA_AES_128_GCM_SHA256", "", "\xff\xfe", strings.Repeat("x", 200), "ſ", "K"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		for _, lookup := range []struct {
			fn    func(string) (Suite, bool)
			names func(Suite) []string
		}{
			{SuiteByName, func(s Suite) []string { return []string{s.Name} }},
			{SuiteByOpenSSLName, func(s Suite) []string { return []string{s.OpenSSL, s.OpenSSLLegacy} }},
			{SuiteByGnuTLSName, func(s Suite) []string { return []string{s.GnuTLS} }},
		} {
			s, ok := lookup.fn(name)
			if !ok {
				continue
			}
			for i := range len(name) {
				if name[i] >= 0x80 {
					t.Fatalf("non-ASCII %q matched %s", name, s.Name)
				}
			}
			match := false
			for _, n := range lookup.names(s) {
				match = match || (n != "" && strings.EqualFold(n, name))
			}
			if !match {
				t.Fatalf("%q matched %s", name, s.Name)
			}
		}
	})
}

func FuzzGroupByName(f *testing.F) {
	for _, s := range []string{"x25519", "X25519MLKEM768", "secp256r1", "", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if g, ok := GroupByName(name); ok && !strings.EqualFold(g.Name, name) {
			t.Fatalf("%q matched %s", name, g.Name)
		}
	})
}

func FuzzLookupSuite(f *testing.F) {
	f.Add(uint16(0xC02F))
	f.Add(uint16(0))
	f.Add(uint16(0xFFFF))
	f.Fuzz(func(t *testing.T, id uint16) {
		s, ok := LookupSuite(SuiteID(id))
		if ok && uint16(s.ID) != id {
			t.Fatalf("LookupSuite(0x%04X) returned %s", id, s.ID.Hex())
		}
		_ = SuiteID(id).String()
		_ = s.Weaknesses()
		_ = GroupID(id).String()
		for _, kid := range []SSLv2KindID{SSLv2KindID(id), SSLv2KindID(id) << 8, SSLv2KindID(id)<<8 | 0x80} {
			if k, ok := LookupSSLv2Kind(kid); ok && k.ID != kid {
				t.Fatalf("LookupSSLv2Kind(%s) returned %s", kid.Hex(), k.ID.Hex())
			}
			_ = kid.String()
		}
	})
}
