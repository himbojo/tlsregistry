package derive

import (
	"strings"
	"testing"

	"github.com/himbojo/tlsregistry"
)

func TestSuite(t *testing.T) {
	cases := []struct {
		name string
		want tlsregistry.Suite
	}{
		{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxECDHE, Auth: tlsregistry.AuthECDSA, Cipher: tlsregistry.CipherAES, KeyBits: 256,
			Mode: tlsregistry.ModeGCM, Hash: tlsregistry.HashSHA384, MinVersion: tlsregistry.TLS12, MaxVersion: tlsregistry.TLS12,
			AEAD: true, ForwardSecret: true, BlockBits: 128}},
		{"TLS_DHE_PSK_WITH_AES_128_CCM", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxDHE, Auth: tlsregistry.AuthPSK, Cipher: tlsregistry.CipherAES, KeyBits: 128,
			Mode: tlsregistry.ModeCCM, Hash: tlsregistry.HashSHA256, MinVersion: tlsregistry.TLS12, MaxVersion: tlsregistry.TLS12,
			AEAD: true, PSK: true, ForwardSecret: true, BlockBits: 128}},
		{"TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxRSA, Auth: tlsregistry.AuthRSA, Cipher: tlsregistry.CipherAES, KeyBits: 128,
			Mode: tlsregistry.ModeCBC, Hash: tlsregistry.HashSHA256, MinVersion: tlsregistry.TLS10, MaxVersion: tlsregistry.TLS12,
			PSK: true, BlockBits: 128}},
		{"TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxDH, Auth: tlsregistry.AuthAnon, Cipher: tlsregistry.CipherDES, KeyBits: 40,
			Mode: tlsregistry.ModeCBC, Hash: tlsregistry.HashSHA1, MinVersion: tlsregistry.SSL30, MaxVersion: tlsregistry.TLS10,
			Export: true, BlockBits: 64}},
		{"TLS_RSA_WITH_NULL_SHA256", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxRSA, Auth: tlsregistry.AuthRSA, Cipher: tlsregistry.CipherNull,
			Hash: tlsregistry.HashSHA256, MinVersion: tlsregistry.TLS12, MaxVersion: tlsregistry.TLS12}},
		{"TLS_SHA384_SHA384", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxAny, Auth: tlsregistry.AuthAny, Cipher: tlsregistry.CipherNull,
			Hash: tlsregistry.HashSHA384, MinVersion: tlsregistry.TLS13, MaxVersion: tlsregistry.TLS13, ForwardSecret: true}},
		{"TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxGOST, Auth: tlsregistry.AuthGOST, Cipher: tlsregistry.CipherKuznyechik, KeyBits: 256,
			Mode: tlsregistry.ModeMGM, Hash: tlsregistry.HashGOST, MinVersion: tlsregistry.TLS12, MaxVersion: tlsregistry.TLS12,
			AEAD: true, BlockBits: 128}},
		{"TLS_AEGIS_128L_SHA256", tlsregistry.Suite{
			KeyExchange: tlsregistry.KxAny, Auth: tlsregistry.AuthAny, Cipher: tlsregistry.CipherAEGIS, KeyBits: 128,
			Mode: tlsregistry.ModeAEAD, Hash: tlsregistry.HashSHA256, MinVersion: tlsregistry.TLS13, MaxVersion: tlsregistry.TLS13,
			AEAD: true, ForwardSecret: true}},
	}
	for _, c := range cases {
		got, err := Suite(1, c.name)
		if err != nil {
			t.Fatal(err)
		}
		c.want.ID, c.want.Name = 1, c.name
		if got != c.want {
			t.Errorf("%s:\n got  %+v\n want %+v", c.name, got, c.want)
		}
	}
	if _, err := Suite(1, "TLS_NEWKX_WITH_AES_128_GCM_SHA256"); err == nil {
		t.Error("unknown key exchange accepted")
	}
}

func TestGroup(t *testing.T) {
	for _, c := range []struct {
		name string
		kind tlsregistry.GroupKind
		pq   bool
	}{
		{"x25519", tlsregistry.GroupEC, false},
		{"ffdhe3072", tlsregistry.GroupFFDHE, false},
		{"MLKEM1024", tlsregistry.GroupKEM, true},
		{"SecP384r1MLKEM1024", tlsregistry.GroupHybrid, true},
		{"curveSM2MLKEM768", tlsregistry.GroupHybrid, true},
	} {
		g := Group(1, c.name, "")
		if g.Kind != c.kind || g.PostQuantum != c.pq {
			t.Errorf("%s: %+v", c.name, g)
		}
	}
	if g := Group(1, "X25519Kyber768Draft00 (OBSOLETE)", ""); !g.Obsolete || g.Name != "X25519Kyber768Draft00" {
		t.Errorf("obsolete marker not handled: %+v", g)
	}
}

// Derivation must reject, not panic on, arbitrary names.
func FuzzSuite(f *testing.F) {
	for _, s := range []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_AES_128_GCM_SHA256", "TLS_FALLBACK_SCSV", "TLS__WITH_", "_", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		s, err := Suite(1, name)
		if err == nil && !s.Signalling && !strings.Contains(name, "_") {
			t.Fatalf("accepted %q", name)
		}
	})
}

func TestSSLv2Kind(t *testing.T) {
	k, err := SSLv2Kind(0x020080, "SSL_CK_RC4_128_EXPORT40_WITH_MD5")
	if err != nil || k.Cipher != tlsregistry.CipherRC4 || k.KeyBits != 40 || !k.Export {
		t.Errorf("got %+v, %v", k, err)
	}
	k, err = SSLv2Kind(0x060040, "SSL_CK_DES_64_CBC_WITH_MD5")
	if err != nil || k.Cipher != tlsregistry.CipherDES || k.KeyBits != 56 || k.BlockBits != 64 {
		t.Errorf("got %+v, %v", k, err)
	}
	for _, bad := range []string{"TLS_RSA_WITH_RC4_128_MD5", "SSL_CK_RC4_128_WITH_SHA", "SSL_CK_WITH_MD5"} {
		if _, err := SSLv2Kind(1, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
