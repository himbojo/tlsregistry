// Package derive computes cipher suite and group properties from their IANA
// names. It is used only by the generator, so none of this parsing ships in
// the tlsregistry package itself.
package derive

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/himbojo/tlsregistry"
)

// kx maps the key-exchange part of a suite name (before "_WITH_") to its
// key exchange, authentication and export status.
var kx = map[string]struct {
	kx     tlsregistry.KeyExchange
	auth   tlsregistry.Auth
	export bool
	psk    bool
}{
	"NULL":               {tlsregistry.KxNone, tlsregistry.AuthNone, false, false},
	"RSA":                {tlsregistry.KxRSA, tlsregistry.AuthRSA, false, false},
	"RSA_EXPORT":         {tlsregistry.KxRSA, tlsregistry.AuthRSA, true, false},
	"RSA_EXPORT1024":     {tlsregistry.KxRSA, tlsregistry.AuthRSA, true, false},
	"DH_DSS":             {tlsregistry.KxDH, tlsregistry.AuthDSS, false, false},
	"DH_DSS_EXPORT":      {tlsregistry.KxDH, tlsregistry.AuthDSS, true, false},
	"DH_RSA":             {tlsregistry.KxDH, tlsregistry.AuthRSA, false, false},
	"DH_RSA_EXPORT":      {tlsregistry.KxDH, tlsregistry.AuthRSA, true, false},
	"DHE_DSS":            {tlsregistry.KxDHE, tlsregistry.AuthDSS, false, false},
	"DHE_DSS_EXPORT":     {tlsregistry.KxDHE, tlsregistry.AuthDSS, true, false},
	"DHE_DSS_EXPORT1024": {tlsregistry.KxDHE, tlsregistry.AuthDSS, true, false},
	"DHE_RSA":            {tlsregistry.KxDHE, tlsregistry.AuthRSA, false, false},
	"DHE_RSA_EXPORT":     {tlsregistry.KxDHE, tlsregistry.AuthRSA, true, false},
	"DH_anon":            {tlsregistry.KxDH, tlsregistry.AuthAnon, false, false},
	"DH_anon_EXPORT":     {tlsregistry.KxDH, tlsregistry.AuthAnon, true, false},
	"ECDH_ECDSA":         {tlsregistry.KxECDH, tlsregistry.AuthECDSA, false, false},
	"ECDH_RSA":           {tlsregistry.KxECDH, tlsregistry.AuthRSA, false, false},
	"ECDH_anon":          {tlsregistry.KxECDH, tlsregistry.AuthAnon, false, false},
	"ECDHE_ECDSA":        {tlsregistry.KxECDHE, tlsregistry.AuthECDSA, false, false},
	"ECDHE_RSA":          {tlsregistry.KxECDHE, tlsregistry.AuthRSA, false, false},
	"ECDHE_PSK":          {tlsregistry.KxECDHE, tlsregistry.AuthPSK, false, true},
	"PSK":                {tlsregistry.KxPSK, tlsregistry.AuthPSK, false, true},
	"DHE_PSK":            {tlsregistry.KxDHE, tlsregistry.AuthPSK, false, true},
	"PSK_DHE":            {tlsregistry.KxDHE, tlsregistry.AuthPSK, false, true},
	"RSA_PSK":            {tlsregistry.KxRSA, tlsregistry.AuthRSA, false, true},
	"KRB5":               {tlsregistry.KxKRB5, tlsregistry.AuthKRB5, false, false},
	"KRB5_EXPORT":        {tlsregistry.KxKRB5, tlsregistry.AuthKRB5, true, false},
	"SRP_SHA":            {tlsregistry.KxSRP, tlsregistry.AuthSRP, false, false},
	"SRP_SHA_RSA":        {tlsregistry.KxSRP, tlsregistry.AuthRSA, false, false},
	"SRP_SHA_DSS":        {tlsregistry.KxSRP, tlsregistry.AuthDSS, false, false},
	"ECCPWD":             {tlsregistry.KxECCPWD, tlsregistry.AuthPWD, false, false},
	"GOSTR341094":        {tlsregistry.KxGOST, tlsregistry.AuthGOST, false, false},
	"GOSTR341001":        {tlsregistry.KxGOST, tlsregistry.AuthGOST, false, false},
	"GOSTR341112_256":    {tlsregistry.KxGOST, tlsregistry.AuthGOST, false, false},
	"GOSTR341094_RSA":    {tlsregistry.KxGOST, tlsregistry.AuthRSA, false, false},
	"GOSTR341001_RSA":    {tlsregistry.KxGOST, tlsregistry.AuthRSA, false, false},
	"RSA_FIPS":           {tlsregistry.KxRSA, tlsregistry.AuthRSA, false, false},
}

// hashes maps the trailing hash token of a suite name.
var hashes = map[string]tlsregistry.Hash{
	"NULL":         tlsregistry.HashNone,
	"MD5":          tlsregistry.HashMD5,
	"SHA":          tlsregistry.HashSHA1,
	"SHA256":       tlsregistry.HashSHA256,
	"SHA384":       tlsregistry.HashSHA384,
	"SHA512":       tlsregistry.HashSHA512,
	"SM3":          tlsregistry.HashSM3,
	"GOSTR3411":    tlsregistry.HashGOST,
	"IMIT":         tlsregistry.HashGOST,
	"OMAC":         tlsregistry.HashGOST,
	"ASCONHASH256": tlsregistry.HashAscon,
	"BASH256":      tlsregistry.HashBash,
}

// Suite derives a cipher suite's properties from its IANA name.
func Suite(id uint16, name string) (tlsregistry.Suite, error) {
	s := tlsregistry.Suite{ID: tlsregistry.SuiteID(id), Name: name}
	if strings.HasSuffix(name, "_SCSV") {
		s.Signalling = true
		return s, nil
	}
	body := strings.TrimSuffix(strings.TrimPrefix(name, "TLS_"), "_OLD")
	kxPart, rest, hasWith := strings.Cut(body, "_WITH_")

	if !hasWith {
		// TLS 1.3 style (TLS_AES_128_GCM_SHA256) or integrity-only
		// (TLS_SHA256_SHA256): no key exchange in the name.
		s.KeyExchange, s.Auth = tlsregistry.KxAny, tlsregistry.AuthAny
		s.MinVersion, s.MaxVersion = tlsregistry.TLS13, tlsregistry.TLS13
		s.ForwardSecret = true
		rest = body
	} else {
		k, ok := kx[kxPart]
		if !ok {
			return s, fmt.Errorf("%s: unknown key exchange %q", name, kxPart)
		}
		s.KeyExchange, s.Auth, s.Export, s.PSK = k.kx, k.auth, k.export, k.psk
		s.ForwardSecret = k.kx == tlsregistry.KxDHE || k.kx == tlsregistry.KxECDHE || k.kx == tlsregistry.KxECCPWD
	}

	enc, hash, err := splitHash(rest)
	if err != nil {
		return s, fmt.Errorf("%s: %w", name, err)
	}
	s.Hash = hash
	if err := cipher(&s, enc); err != nil {
		return s, fmt.Errorf("%s: %w", name, err)
	}
	if hasWith {
		versions(&s, kxPart)
	}
	return s, nil
}

// splitHash separates the cipher part of a name from its MAC/PRF hash.
func splitHash(rest string) (string, tlsregistry.Hash, error) {
	switch {
	case strings.HasSuffix(rest, "_CCM") || strings.HasSuffix(rest, "_CCM_8"):
		// RFC 6655 / RFC 7251 CCM suites use the SHA-256 PRF.
		return rest, tlsregistry.HashSHA256, nil
	case strings.HasSuffix(rest, "_BELT_HASH"):
		return strings.TrimSuffix(rest, "_BELT_HASH"), tlsregistry.HashBelt, nil
	case strings.HasSuffix(rest, "_MGM_L"), strings.HasSuffix(rest, "_MGM_S"):
		// GOST MGM suites: AEAD with the Streebog PRF.
		return rest, tlsregistry.HashGOST, nil
	}
	i := strings.LastIndexByte(rest, '_')
	if i < 0 {
		return "", "", fmt.Errorf("no hash in %q", rest)
	}
	h, ok := hashes[rest[i+1:]]
	if !ok {
		return "", "", fmt.Errorf("unknown hash %q", rest[i+1:])
	}
	enc := rest[:i]
	if h == tlsregistry.HashGOST && strings.HasSuffix(enc, "_CNT") {
		enc += "_IMIT"
	}
	return enc, h, nil
}

// cipher sets the bulk cipher properties from the cipher part of a name,
// e.g. "AES_128_GCM", "3DES_EDE_CBC" or "28147_CNT_IMIT".
func cipher(s *tlsregistry.Suite, enc string) error {
	bits := func(def int) int {
		for t := range strings.SplitSeq(enc, "_") {
			if n, err := strconv.Atoi(t); err == nil && n >= 40 && n <= 512 {
				return n
			}
		}
		return def
	}
	mode := func() tlsregistry.Mode {
		switch {
		case strings.HasSuffix(enc, "_CCM_8"):
			return tlsregistry.ModeCCM8
		case strings.Contains(enc, "_CCM"):
			return tlsregistry.ModeCCM
		case strings.Contains(enc, "_GCM"):
			return tlsregistry.ModeGCM
		case strings.Contains(enc, "_CBC"):
			return tlsregistry.ModeCBC
		case strings.Contains(enc, "_MGM"):
			return tlsregistry.ModeMGM
		}
		return tlsregistry.ModeStream
	}
	block := func(n int) { s.BlockBits = n }

	switch {
	case enc == "NULL" || enc == "SHA256" || enc == "SHA384":
		// SHA256/SHA384 here are the TLS 1.3 integrity-only suites.
		s.Cipher, s.Mode = tlsregistry.CipherNull, tlsregistry.ModeNone
	case strings.HasPrefix(enc, "AES_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherAES, bits(0), mode()
		block(128)
	case enc == "CHACHA20_POLY1305":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherChaCha20, 256, tlsregistry.ModePoly1305
	case enc == "3DES_EDE_CBC":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.Cipher3DES, 112, tlsregistry.ModeCBC
		block(64)
	case enc == "DES40_CBC" || enc == "DES_CBC_40":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherDES, 40, tlsregistry.ModeCBC
		block(64)
	case enc == "DES_CBC":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherDES, 56, tlsregistry.ModeCBC
		block(64)
	case strings.HasPrefix(enc, "RC4_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherRC4, bits(0), tlsregistry.ModeStream
	case strings.HasPrefix(enc, "RC2_CBC"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherRC2, bits(128), tlsregistry.ModeCBC
		block(64)
	case enc == "IDEA_CBC":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherIDEA, 128, tlsregistry.ModeCBC
		block(64)
	case enc == "SEED_CBC":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherSEED, 128, tlsregistry.ModeCBC
		block(128)
	case strings.HasPrefix(enc, "CAMELLIA_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherCamellia, bits(0), mode()
		block(128)
	case strings.HasPrefix(enc, "ARIA_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherARIA, bits(0), mode()
		block(128)
	case strings.HasPrefix(enc, "SM4_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherSM4, 128, mode()
		block(128)
	case enc == "28147_CNT_IMIT":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherGOST28147, 256, tlsregistry.ModeStream
		block(64)
	case strings.HasPrefix(enc, "MAGMA_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherMagma, 256, mode()
		block(64)
	case strings.HasPrefix(enc, "KUZNYECHIK_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherKuznyechik, 256, mode()
		block(128)
	case strings.HasPrefix(enc, "AEGIS_"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherAEGIS, bits(0), tlsregistry.ModeAEAD
		if s.KeyBits == 0 { // AEGIS_128L
			s.KeyBits = 128
		}
	case strings.HasPrefix(enc, "ASCONAEAD128"):
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherAscon, 128, tlsregistry.ModeAEAD
	case enc == "BELT_CHE256":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherBelt, 256, tlsregistry.ModeAEAD
	case enc == "BASH_PRG_AE2561":
		s.Cipher, s.KeyBits, s.Mode = tlsregistry.CipherBash, 256, tlsregistry.ModeAEAD
	default:
		return fmt.Errorf("unknown cipher %q", enc)
	}
	// AES suites carrying a non-SHA2 hash token such as ASCONHASH256 keep
	// their AES mode; the hash token is the PRF.
	switch s.Mode {
	case tlsregistry.ModeGCM, tlsregistry.ModeCCM, tlsregistry.ModeCCM8,
		tlsregistry.ModePoly1305, tlsregistry.ModeMGM, tlsregistry.ModeAEAD:
		s.AEAD = true
	}
	if s.Mode == tlsregistry.ModeStream {
		switch s.Cipher {
		case tlsregistry.CipherRC4, tlsregistry.CipherGOST28147, tlsregistry.CipherMagma, tlsregistry.CipherKuznyechik:
			// RC4, or a GOST cipher in counter mode with a MAC.
		default:
			return fmt.Errorf("unrecognised mode in %q", enc)
		}
	}
	if s.KeyBits == 0 && s.Cipher != tlsregistry.CipherNull {
		return fmt.Errorf("no key size in %q", enc)
	}
	return nil
}

// versions sets the protocol range of a pre-TLS 1.3 suite whose name has
// the key-exchange part kxPart.
func versions(s *tlsregistry.Suite, kxPart string) {
	s.MaxVersion = tlsregistry.TLS12
	sha2 := s.Hash == tlsregistry.HashSHA256 || s.Hash == tlsregistry.HashSHA384
	switch {
	case s.PSK && sha2 && !s.AEAD:
		// RFC 5487, 5489 and 6367 allow these on TLS 1.0 and 1.1, using
		// that version's PRF.
		s.MinVersion = tlsregistry.TLS10
	case s.AEAD, sha2, s.Hash == tlsregistry.HashSM3:
		// AEAD and SHA-2 PRF suites need TLS 1.2 (RFC 5246).
		s.MinVersion = tlsregistry.TLS12
	case kxPart == "GOSTR341112_256":
		// GOST R 34.10-2012 suites are defined for TLS 1.2 (RFC 9189).
		s.MinVersion = tlsregistry.TLS12
	case s.PSK, s.KeyExchange == tlsregistry.KxECDH, s.KeyExchange == tlsregistry.KxECDHE,
		s.KeyExchange == tlsregistry.KxSRP, s.KeyExchange == tlsregistry.KxECCPWD:
		// Defined for TLS only (they depend on TLS extensions or TLS PRFs).
		s.MinVersion = tlsregistry.TLS10
	default:
		s.MinVersion = tlsregistry.SSL30
	}
	if s.Export {
		// TLS 1.1 forbids negotiating export suites (RFC 4346 §A.5).
		s.MaxVersion = tlsregistry.TLS10
	}
}

// Group derives a supported group's properties from its IANA entry.
func Group(id uint16, name, comment string) tlsregistry.Group {
	g := tlsregistry.Group{ID: tlsregistry.GroupID(id)}
	if n, ok := strings.CutSuffix(name, "(OBSOLETE)"); ok {
		name, g.Obsolete = strings.TrimSpace(n), true
	}
	g.Name = name
	lower := strings.ToLower(name)
	pq := strings.Contains(lower, "mlkem") || strings.Contains(lower, "kyber")
	classical := strings.Contains(lower, "x25519") || strings.Contains(lower, "x448") ||
		strings.Contains(lower, "secp") || strings.Contains(lower, "sm2")
	switch {
	case pq && classical:
		g.Kind = tlsregistry.GroupHybrid
	case pq:
		g.Kind = tlsregistry.GroupKEM
	case strings.HasPrefix(lower, "ffdhe"):
		g.Kind = tlsregistry.GroupFFDHE
	default:
		g.Kind = tlsregistry.GroupEC
	}
	g.PostQuantum = pq
	g.TLS13Only = pq || strings.HasSuffix(lower, "tls13") || strings.Contains(comment, "TLS 1.3")
	return g
}

// SSLv2Kind derives an SSL 2.0 cipher kind's properties from its name, e.g.
// "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5".
func SSLv2Kind(id uint32, name string) (tlsregistry.SSLv2Kind, error) {
	k := tlsregistry.SSLv2Kind{ID: tlsregistry.SSLv2KindID(id), Name: name}
	enc, ok := strings.CutPrefix(name, "SSL_CK_")
	enc, hashOK := strings.CutSuffix(enc, "_WITH_MD5")
	if !ok || !hashOK {
		return k, fmt.Errorf("%s: not an SSL 2.0 cipher kind name", name)
	}
	if e, ok := strings.CutSuffix(enc, "_EXPORT40"); ok {
		enc, k.Export = e, true
	}
	var s tlsregistry.Suite
	switch enc {
	case "DES_64_CBC":
		enc = "DES_CBC"
	case "DES_192_EDE3_CBC":
		enc = "3DES_EDE_CBC"
	case "IDEA_128_CBC":
		enc = "IDEA_CBC"
	case "RC2_128_CBC":
		enc = "RC2_CBC_128"
	}
	if err := cipher(&s, enc); err != nil {
		return k, fmt.Errorf("%s: %w", name, err)
	}
	k.Cipher, k.KeyBits, k.Mode, k.BlockBits = s.Cipher, s.KeyBits, s.Mode, s.BlockBits
	if k.Export {
		k.KeyBits = 40 // export kinds keep 40 bits of the key secret
	}
	return k, nil
}
