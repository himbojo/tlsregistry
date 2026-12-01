# tlsregistry

[![ci](https://github.com/himbojo/tlsregistry/actions/workflows/ci.yml/badge.svg)](https://github.com/himbojo/tlsregistry/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/himbojo/tlsregistry.svg)](https://pkg.go.dev/github.com/himbojo/tlsregistry)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/himbojo/tlsregistry/badge)](https://scorecard.dev/viewer/?uri=github.com/himbojo/tlsregistry)

Every TLS cipher suite and supported group in the IANA registries, in one
small, dependency-free Go package. For each suite you get:

- the **IANA name**, the **OpenSSL name** (current, plus the pre-1.1.0 name
  where it changed, e.g. `EDH-` → `DHE-`) and the **GnuTLS name**;
- IANA's **Recommended** and **DTLS-OK** flags;
- properties derived from the suite's construction: key exchange,
  authentication, cipher, key and block size, mode, MAC/PRF hash, AEAD,
  forward secrecy, PSK, export, and the protocol versions it can be
  negotiated with;
- a list of documented **weaknesses** (RC4, export, 64-bit blocks, no forward
  secrecy, CBC, …): facts about the construction, not a policy.

It covers all 358 assigned IANA suites plus 14 pre-standard suites still seen
in the wild (EXPORT1024, draft ChaCha20, old GOST), all 63 named groups
including the post-quantum ML-KEM and hybrid groups, and the 8 SSL 2.0
cipher kinds. (Go's `crypto/tls` only knows the 25 suites it implements.)

```
go get github.com/himbojo/tlsregistry
```

## Usage

```go
s, ok := tlsregistry.LookupSuite(0xC02F)
// s.Name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
// s.OpenSSL == "ECDHE-RSA-AES128-GCM-SHA256", s.GnuTLS == "TLS_ECDHE_RSA_AES_128_GCM_SHA256"
// s.KeyExchange == tlsregistry.KxECDHE, s.AEAD, s.ForwardSecret, s.MinVersion == tlsregistry.TLS12

// Look up by any name, case-insensitively.
s, _ = tlsregistry.SuiteByOpenSSLName("EDH-RSA-DES-CBC3-SHA") // legacy name
s, _ = tlsregistry.SuiteByName("tls_rsa_with_rc4_128_sha")
for _, w := range s.Weaknesses() {
	fmt.Println(w) // RC4 stream cipher (RFC 7465), no forward secrecy, SHA-1 MAC, …
}

// Name a suite from a handshake.
fmt.Println(tlsregistry.SuiteID(conn.ConnectionState().CipherSuite))

// Groups, including post-quantum.
g, _ := tlsregistry.GroupByName("X25519MLKEM768") // g.Kind == GroupHybrid, g.PostQuantum

// Everything, sorted by ID.
for _, s := range tlsregistry.Suites() { ... }

// SSL 2.0 cipher kinds (3-byte IDs), for naming what a legacy server offers.
k, _ := tlsregistry.LookupSSLv2Kind(0x0700C0) // k.OpenSSL == "DES-CBC3-MD5"
```

## Where the data comes from

| Data | Source |
|------|--------|
| Suite and group IDs, IANA names, Recommended, DTLS-OK | [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/) (`data/iana-*.csv`) |
| OpenSSL names | OpenSSL's `ssl/s3_lib.c` cipher table at a pinned commit of `master`, plus the `OpenSSL_1_0_2-stable` branch for removed suites and old names |
| GnuTLS names | GnuTLS's `lib/algorithms/ciphersuites.c` at a pinned commit |
| Pre-standard suites | `data/unofficial.tsv` |
| SSL 2.0 cipher kinds | the SSL 2.0 specification (`data/sslv2.tsv`); OpenSSL names from 1.0.2's `ssl/ssl2.h` |
| Derived properties | parsed from the IANA name by `internal/derive` |

Every OpenSSL and GnuTLS file is pinned by commit **and SHA-256** in
`data/sources.json`. Only the suite names are extracted from them; no
third-party source code is stored in this repository.

## How it's checked

- **Against OpenSSL:** a test compares names, key exchange,
  authentication, key size, AEAD, PSK and minimum protocol version with
  `openssl ciphers -V` for every suite OpenSSL implements (it runs in CI and
  is skipped where `openssl` isn't installed).
- **Against Go:** names and protocol versions are checked against
  `crypto/tls` for every suite Go implements.
- **Reproducible:** CI regenerates the table from `data/` and fails if it
  differs from the committed `zz_generated.go`, so the table can't be
  hand-edited.
- **Kept current:** a weekly job compares the committed data with the live
  IANA registries and fails when IANA has changed something.

## Security

The package is meant to be safe to use with untrusted input, such as cipher
names from logs or handshakes:

- **No I/O, no `unsafe`, no reflection, no dependencies.** A test fails the
  build if the library imports anything beyond `fmt`, `slices`, `strings`
  and `sync`.
- **Read-only registry.** Every lookup returns a copy; changing a returned
  `Suite`, slice or `Weaknesses()` result can't affect other callers.
- **Bounded input handling.** Name lookups reject anything over 96 bytes
  before allocating, and all lookups are fuzzed in CI.
- **Static data.** The table is plain Go literals generated ahead of time;
  nothing is parsed at run time.
- **Supply chain.** CI actions are pinned to commit SHAs with read-only
  permissions; CodeQL, staticcheck, govulncheck and OpenSSF Scorecard run
  on every change; releases are tags verified by the Go checksum database.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Updating the data

```
go run ./internal/cmd/fetch   # refresh data/ from IANA and the pinned sources
go generate ./...             # rebuild zz_generated.go (offline)
go test ./...
```

To move OpenSSL or GnuTLS to a newer commit, update the commit and SHA-256
in `data/sources.json`.

## Versioning

Semantic versioning. While the version is `v0.x`, the API may still change
between minor versions. New registry entries arrive in patch releases.

## License

[MIT](LICENSE). The IANA registries are published by IANA; OpenSSL and GnuTLS
are only read at build time to extract cipher suite names.
