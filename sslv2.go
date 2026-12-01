package tlsregistry

import (
	"fmt"
	"sync"
)

// SSLv2KindID is an SSL 2.0 cipher kind's three-byte wire value, e.g.
// 0x0700C0 for SSL_CK_DES_192_EDE3_CBC_WITH_MD5.
type SSLv2KindID uint32

// String returns the kind's name, or its hex value if unknown.
func (id SSLv2KindID) String() string {
	if k, ok := LookupSSLv2Kind(id); ok {
		return k.Name
	}
	return id.Hex()
}

// Hex returns the value in the form "0x07,0x00,0xC0".
func (id SSLv2KindID) Hex() string {
	return fmt.Sprintf("0x%02X,0x%02X,0x%02X", byte(id>>16), byte(id>>8), byte(id))
}

// SSLv2Kind describes an SSL 2.0 cipher kind. SSL 2.0 is prohibited by
// RFC 6176; these exist so that scanners can name what a legacy server
// offers. They are kept apart from Suite because their IDs are three bytes
// and their OpenSSL names overlap with TLS suites (e.g. "RC4-MD5").
type SSLv2Kind struct {
	ID        SSLv2KindID
	Name      string // e.g. "SSL_CK_RC4_128_WITH_MD5"
	OpenSSL   string // e.g. "RC4-MD5"
	Cipher    Cipher
	KeyBits   int
	Mode      Mode
	BlockBits int
	Export    bool
}

// Weaknesses returns the documented weaknesses of the kind, starting with
// the protocol itself. The returned slice is newly allocated.
func (k SSLv2Kind) Weaknesses() []Weakness {
	w := []Weakness{WeakSSLv2}
	add := func(cond bool, x Weakness) {
		if cond {
			w = append(w, x)
		}
	}
	add(k.Export, WeakExport)
	add(k.Cipher == CipherRC4, WeakRC4)
	add(k.KeyBits < 112, WeakShortKey)
	add(true, WeakMD5) // every SSL 2.0 kind uses an MD5 MAC
	add(k.BlockBits == 64, WeakBlock64)
	add(true, WeakNoForwardSecrecy) // SSL 2.0 only has RSA key transport
	add(k.Cipher == CipherDES || k.Cipher == CipherIDEA || k.Cipher == CipherRC2, WeakObsoletedPrimitive)
	return w
}

var sslv2Idx = sync.OnceValue(func() map[SSLv2KindID]int {
	m := make(map[SSLv2KindID]int, len(sslv2Kinds))
	for i, k := range sslv2Kinds {
		m[k.ID] = i
	}
	return m
})

// LookupSSLv2Kind returns the SSL 2.0 cipher kind with the given value.
func LookupSSLv2Kind(id SSLv2KindID) (SSLv2Kind, bool) {
	i, ok := sslv2Idx()[id]
	if !ok {
		return SSLv2Kind{}, false
	}
	return sslv2Kinds[i], true
}

// SSLv2Kinds returns every known SSL 2.0 cipher kind, ordered by ID. The
// returned slice is a copy and may be modified freely.
func SSLv2Kinds() []SSLv2Kind {
	return append([]SSLv2Kind(nil), sslv2Kinds[:]...)
}
