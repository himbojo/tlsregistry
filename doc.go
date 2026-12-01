// Package tlsregistry describes every TLS cipher suite and supported group
// in the IANA registries, with the names used by OpenSSL and GnuTLS and the
// properties derived from each suite's construction.
//
// Look up a suite by its wire value or by any of its names:
//
//	s, ok := tlsregistry.LookupSuite(0xC02F)
//	s, ok = tlsregistry.SuiteByOpenSSLName("ECDHE-RSA-AES128-GCM-SHA256")
//	fmt.Println(s.Name, s.ForwardSecret, s.AEAD, s.Weaknesses())
//
// The data is generated from the IANA "TLS Cipher Suites" and "TLS
// Supported Groups" registries and from pinned releases of the OpenSSL and
// GnuTLS sources (see the data directory). It is static: the package does
// no I/O, has no dependencies outside the standard library, and every value
// it returns is a copy, so callers cannot alter the registry.
//
// The package reports facts, not policy. Suite.Weaknesses lists documented
// problems with a suite's construction; deciding which ones matter is up to
// the caller.
package tlsregistry

//go:generate go run ./internal/cmd/generate
