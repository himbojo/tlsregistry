package tlsregistry

import "fmt"

// SuiteID is a TLS cipher suite's two-byte wire value, e.g. 0xC02F.
type SuiteID uint16

// String returns the suite's IANA name, or its hex value if unknown.
func (id SuiteID) String() string {
	if s, ok := LookupSuite(id); ok {
		return s.Name
	}
	return id.Hex()
}

// Hex returns the value in the registry's notation, e.g. "0xC0,0x2F".
func (id SuiteID) Hex() string {
	return fmt.Sprintf("0x%02X,0x%02X", byte(id>>8), byte(id))
}

// GroupID is a TLS supported-group (named group) value, e.g. 29 for x25519.
type GroupID uint16

// String returns the group's IANA name, or its decimal value if unknown.
func (id GroupID) String() string {
	if g, ok := LookupGroup(id); ok {
		return g.Name
	}
	return fmt.Sprintf("group(%d)", uint16(id))
}

// Version is a TLS protocol version as it appears on the wire.
type Version uint16

// Protocol versions.
const (
	SSL30 Version = 0x0300
	TLS10 Version = 0x0301
	TLS11 Version = 0x0302
	TLS12 Version = 0x0303
	TLS13 Version = 0x0304
)

// String returns the version's conventional name.
func (v Version) String() string {
	switch v {
	case SSL30:
		return "SSL 3.0"
	case TLS10:
		return "TLS 1.0"
	case TLS11:
		return "TLS 1.1"
	case TLS12:
		return "TLS 1.2"
	case TLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("Version(0x%04X)", uint16(v))
}

// Recommendation is the value of the IANA registry's "Recommended" column.
type Recommendation string

// Recommendation values, as defined by RFC 8447 and RFC 9847.
const (
	Recommended    Recommendation = "Y" // recommended by the IETF
	NotRecommended Recommendation = "N" // not evaluated, or not recommended
	Discouraged    Recommendation = "D" // discouraged from use
)

// KeyExchange is how a suite establishes its shared secret.
type KeyExchange string

// Key exchange mechanisms.
const (
	KxNone   KeyExchange = "NULL"   // TLS_NULL_WITH_NULL_NULL only
	KxRSA    KeyExchange = "RSA"    // RSA key transport (no forward secrecy)
	KxDH     KeyExchange = "DH"     // static or anonymous finite-field DH
	KxDHE    KeyExchange = "DHE"    // ephemeral finite-field DH
	KxECDH   KeyExchange = "ECDH"   // static or anonymous elliptic-curve DH
	KxECDHE  KeyExchange = "ECDHE"  // ephemeral elliptic-curve DH
	KxPSK    KeyExchange = "PSK"    // pre-shared key only
	KxSRP    KeyExchange = "SRP"    // Secure Remote Password
	KxKRB5   KeyExchange = "KRB5"   // Kerberos 5
	KxECCPWD KeyExchange = "ECCPWD" // password-authenticated ECC (RFC 8492)
	KxGOST   KeyExchange = "GOST"   // Russian GOST key exchange
	KxAny    KeyExchange = "ANY"    // TLS 1.3: negotiated separately
)

// Auth is how the server is authenticated.
type Auth string

// Authentication mechanisms.
const (
	AuthNone  Auth = "NULL"  // TLS_NULL_WITH_NULL_NULL only
	AuthRSA   Auth = "RSA"   // RSA signature or key transport
	AuthDSS   Auth = "DSS"   // DSA signature
	AuthECDSA Auth = "ECDSA" // ECDSA signature
	AuthAnon  Auth = "anon"  // none: anonymous, trivially impersonated
	AuthPSK   Auth = "PSK"   // pre-shared key
	AuthSRP   Auth = "SRP"   // password (SRP)
	AuthKRB5  Auth = "KRB5"  // Kerberos 5
	AuthPWD   Auth = "PWD"   // password (ECCPWD)
	AuthGOST  Auth = "GOST"  // GOST signature
	AuthAny   Auth = "ANY"   // TLS 1.3: negotiated separately
)

// Cipher is the bulk encryption algorithm.
type Cipher string

// Bulk ciphers.
const (
	CipherNull       Cipher = "NULL"
	CipherAES        Cipher = "AES"
	CipherChaCha20   Cipher = "ChaCha20"
	Cipher3DES       Cipher = "3DES"
	CipherDES        Cipher = "DES"
	CipherRC4        Cipher = "RC4"
	CipherRC2        Cipher = "RC2"
	CipherIDEA       Cipher = "IDEA"
	CipherSEED       Cipher = "SEED"
	CipherCamellia   Cipher = "Camellia"
	CipherARIA       Cipher = "ARIA"
	CipherSM4        Cipher = "SM4"
	CipherGOST28147  Cipher = "GOST28147"
	CipherMagma      Cipher = "Magma"
	CipherKuznyechik Cipher = "Kuznyechik"
	CipherAEGIS      Cipher = "AEGIS"
	CipherAscon      Cipher = "Ascon"
	CipherBelt       Cipher = "Belt"
	CipherBash       Cipher = "Bash"
)

// Mode is how the bulk cipher is used.
type Mode string

// Cipher modes.
const (
	ModeNone     Mode = ""         // no encryption
	ModeCBC      Mode = "CBC"      // CBC with a separate MAC (MAC-then-encrypt)
	ModeGCM      Mode = "GCM"      // AEAD
	ModeCCM      Mode = "CCM"      // AEAD, 16-byte tag
	ModeCCM8     Mode = "CCM_8"    // AEAD, truncated 8-byte tag
	ModePoly1305 Mode = "Poly1305" // AEAD (ChaCha20-Poly1305)
	ModeMGM      Mode = "MGM"      // AEAD (GOST multilinear Galois mode)
	ModeAEAD     Mode = "AEAD"     // a dedicated AEAD construction (AEGIS, Ascon, ...)
	ModeStream   Mode = "Stream"   // stream cipher (RC4) or counter mode with a MAC
)

// Hash is the suite's MAC or PRF hash.
type Hash string

// Hash functions.
const (
	HashNone   Hash = "NULL"
	HashMD5    Hash = "MD5"
	HashSHA1   Hash = "SHA1"
	HashSHA256 Hash = "SHA256"
	HashSHA384 Hash = "SHA384"
	HashSHA512 Hash = "SHA512"
	HashSM3    Hash = "SM3"
	HashGOST   Hash = "GOST"
	HashAscon  Hash = "AsconHash256"
	HashBelt   Hash = "BeltHash"
	HashBash   Hash = "Bash256"
)

// Weakness is a well-documented reason not to use a suite. Weaknesses are
// facts about a suite's construction, not a policy: whether one matters
// depends on the deployment.
type Weakness string

// Weaknesses, most severe first.
const (
	WeakNoEncryption       Weakness = "no encryption (NULL cipher)"
	WeakAnonymous          Weakness = "no authentication (anonymous)"
	WeakExport             Weakness = "export-grade key exchange or cipher"
	WeakRC4                Weakness = "RC4 stream cipher (RFC 7465)"
	WeakShortKey           Weakness = "encryption key shorter than 112 bits"
	WeakMD5                Weakness = "MD5 MAC"
	WeakBlock64            Weakness = "64-bit block cipher (SWEET32)"
	WeakNoForwardSecrecy   Weakness = "no forward secrecy"
	WeakCBC                Weakness = "CBC mode with MAC-then-encrypt (padding oracles)"
	WeakSHA1MAC            Weakness = "SHA-1 MAC"
	WeakShortTag           Weakness = "truncated 64-bit authentication tag"
	WeakIntegrityOnly      Weakness = "integrity protection only, no confidentiality"
	WeakNotIANA            Weakness = "not assigned by IANA (pre-standard or vendor suite)"
	WeakIETFDiscouraged    Weakness = "marked discouraged (D) in the IANA registry"
	WeakSignallingOnly     Weakness = "signalling value, not a real cipher suite"
	WeakSSLv2              Weakness = "SSL 2.0 protocol (prohibited by RFC 6176)"
	WeakObsoletedPrimitive Weakness = "uses a primitive removed from modern TLS (DES, IDEA, RC2, SEED, KRB5)"
)

// Suite describes one cipher suite. Suites are plain values: modifying one
// never affects the registry.
type Suite struct {
	ID   SuiteID
	Name string // IANA name, e.g. "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"

	// OpenSSL is the suite's name in the most recent OpenSSL that has it
	// ("" if OpenSSL never implemented it); suites removed from OpenSSL keep
	// their last name, e.g. "EXP-RC4-MD5". OpenSSLLegacy is the OpenSSL
	// 1.0.2 name where it differs from OpenSSL, e.g. "EDH-RSA-DES-CBC3-SHA".
	OpenSSL       string
	OpenSSLLegacy string
	GnuTLS        string // GnuTLS name ("" if GnuTLS never implemented it)

	Recommended Recommendation // IANA "Recommended" column ("" if unassigned)
	DTLS        bool           // IANA "DTLS-OK" column
	Unofficial  bool           // not in the IANA registry (pre-standard or vendor)
	Signalling  bool           // a signalling value (SCSV), not a real suite

	KeyExchange KeyExchange
	Auth        Auth
	Cipher      Cipher
	KeyBits     int // effective encryption key length in bits (3DES: 112)
	Mode        Mode
	Hash        Hash

	MinVersion Version // lowest protocol version that can negotiate it
	MaxVersion Version // highest protocol version that can negotiate it

	AEAD          bool // authenticated encryption
	PSK           bool // uses a pre-shared key (alone or with DHE/ECDHE/RSA)
	ForwardSecret bool // ephemeral key exchange
	Export        bool // export-grade
	BlockBits     int  // cipher block size in bits (0 for stream/AEAD-only)
}

// Weaknesses returns the documented weaknesses of the suite, most severe
// first. The returned slice is newly allocated.
func (s Suite) Weaknesses() []Weakness {
	var w []Weakness
	add := func(cond bool, x Weakness) {
		if cond {
			w = append(w, x)
		}
	}
	add(s.Signalling, WeakSignallingOnly)
	if s.Signalling {
		return w
	}
	integrityOnly := s.Cipher == CipherNull && s.MinVersion == TLS13
	add(s.Cipher == CipherNull && !integrityOnly, WeakNoEncryption)
	add(integrityOnly, WeakIntegrityOnly)
	add(s.Auth == AuthAnon || s.Auth == AuthNone, WeakAnonymous)
	add(s.Export, WeakExport)
	add(s.Cipher == CipherRC4, WeakRC4)
	add(s.KeyBits > 0 && s.KeyBits < 112, WeakShortKey)
	add(s.Hash == HashMD5 && !s.AEAD, WeakMD5)
	add(s.BlockBits == 64, WeakBlock64)
	add(!s.ForwardSecret && s.Auth != AuthAnon && s.Auth != AuthNone, WeakNoForwardSecrecy)
	add(s.Mode == ModeCBC, WeakCBC)
	add(s.Hash == HashSHA1 && !s.AEAD, WeakSHA1MAC)
	add(s.Mode == ModeCCM8, WeakShortTag)
	add(s.Cipher == CipherDES || s.Cipher == CipherIDEA || s.Cipher == CipherRC2 ||
		s.Cipher == CipherSEED || s.KeyExchange == KxKRB5, WeakObsoletedPrimitive)
	add(s.Recommended == Discouraged, WeakIETFDiscouraged)
	add(s.Unofficial, WeakNotIANA)
	return w
}

// GroupKind classifies a supported group.
type GroupKind string

// Group kinds.
const (
	GroupEC     GroupKind = "EC"     // elliptic curve (ECDHE)
	GroupFFDHE  GroupKind = "FFDHE"  // finite-field Diffie-Hellman (RFC 7919)
	GroupKEM    GroupKind = "KEM"    // pure post-quantum KEM (ML-KEM)
	GroupHybrid GroupKind = "Hybrid" // classical ECDH combined with a PQ KEM
)

// Group describes one supported group. Groups are plain values.
type Group struct {
	ID          GroupID
	Name        string // IANA name, e.g. "X25519MLKEM768"
	Kind        GroupKind
	Recommended Recommendation
	DTLS        bool
	PostQuantum bool // resists known quantum attacks (KEM or hybrid)
	Obsolete    bool // marked OBSOLETE in the registry (e.g. Kyber drafts)
	TLS13Only   bool // defined for TLS 1.3 and later only
}
