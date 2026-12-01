package tlsregistry_test

import (
	"fmt"

	"github.com/himbojo/tlsregistry"
)

func ExampleLookupSuite() {
	s, ok := tlsregistry.LookupSuite(0xC02F)
	if !ok {
		return
	}
	fmt.Println(s.Name)
	fmt.Println(s.OpenSSL)
	fmt.Println(s.KeyExchange, s.Cipher, s.KeyBits, s.Mode, s.ForwardSecret)
	// Output:
	// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	// ECDHE-RSA-AES128-GCM-SHA256
	// ECDHE AES 128 GCM true
}

func ExampleSuiteByOpenSSLName() {
	// Legacy OpenSSL names resolve too.
	s, _ := tlsregistry.SuiteByOpenSSLName("EDH-RSA-DES-CBC3-SHA")
	fmt.Println(s.ID.Hex(), s.Name)
	// Output:
	// 0x00,0x16 TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
}

func ExampleSuite_Weaknesses() {
	s, _ := tlsregistry.SuiteByName("TLS_RSA_WITH_RC4_128_SHA")
	for _, w := range s.Weaknesses() {
		fmt.Println(w)
	}
	// Output:
	// RC4 stream cipher (RFC 7465)
	// no forward secrecy
	// SHA-1 MAC
	// marked discouraged (D) in the IANA registry
}

func ExampleGroupByName() {
	g, _ := tlsregistry.GroupByName("x25519mlkem768")
	fmt.Println(g.Name, uint16(g.ID), g.Kind, g.PostQuantum)
	// Output:
	// X25519MLKEM768 4588 Hybrid true
}
