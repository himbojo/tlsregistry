package tlsregistry

import (
	"os/exec"
	"regexp"
	"strconv"
	"testing"
)

// OpenSSL's own cipher table is an independent source for names and
// properties of the ~150 suites it implements. The test is skipped where no
// openssl binary is installed.
func TestAgainstOpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	out, err := exec.Command(bin, "ciphers", "-V", "ALL:COMPLEMENTOFALL:@SECLEVEL=0").Output()
	if err != nil {
		t.Skipf("openssl ciphers: %v", err)
	}
	line := regexp.MustCompile(`(?m)^\s*0x([0-9A-F]{2}),0x([0-9A-F]{2}) - (\S+)\s+(\S+)\s+Kx=(\S+)\s+Au=(\S+)\s+Enc=(\S+)\s+Mac=(\S+)`)
	kx := map[string][]KeyExchange{
		"RSA": {KxRSA}, "RSAPSK": {KxRSA}, "DH": {KxDH, KxDHE}, "DHEPSK": {KxDHE},
		"ECDH": {KxECDH, KxECDHE}, "ECDHEPSK": {KxECDHE}, "PSK": {KxPSK}, "SRP": {KxSRP}, "any": {KxAny}, "GOST": {KxGOST},
	}
	auth := map[string]Auth{"RSA": AuthRSA, "DSS": AuthDSS, "ECDSA": AuthECDSA, "None": AuthAnon, "PSK": AuthPSK, "SRP": AuthSRP, "any": AuthAny}
	proto := map[string]Version{"SSLv3": SSL30, "TLSv1": TLS10, "TLSv1.2": TLS12, "TLSv1.3": TLS13}
	bitsRE := regexp.MustCompile(`\((\d+)\)`)

	matches := line.FindAllStringSubmatch(string(out), -1)
	if len(matches) < 50 {
		t.Skipf("openssl lists only %d suites", len(matches))
	}
	for _, m := range matches {
		hi, _ := strconv.ParseUint(m[1], 16, 8)
		lo, _ := strconv.ParseUint(m[2], 16, 8)
		id := SuiteID(hi<<8 | lo)
		name, p, k, a, enc, mac := m[3], m[4], m[5], m[6], m[7], m[8]
		s, ok := LookupSuite(id)
		if !ok {
			t.Errorf("%s (%s) missing", name, id.Hex())
			continue
		}
		if s.OpenSSL != name {
			t.Errorf("%s: OpenSSL name %q, openssl says %q", s.Name, s.OpenSSL, name)
		}
		if want, ok := kx[k]; ok {
			found := false
			for _, w := range want {
				found = found || s.KeyExchange == w
			}
			if !found {
				t.Errorf("%s: key exchange %s, openssl says %s", s.Name, s.KeyExchange, k)
			}
		}
		if want, ok := auth[a]; ok && s.Auth != want {
			t.Errorf("%s: auth %s, openssl says %s", s.Name, s.Auth, a)
		}
		if (k == "RSAPSK" || k == "DHEPSK" || k == "ECDHEPSK" || k == "PSK") != s.PSK {
			t.Errorf("%s: PSK %v, openssl Kx=%s", s.Name, s.PSK, k)
		}
		if b := bitsRE.FindStringSubmatch(enc); b != nil {
			n, _ := strconv.Atoi(b[1])
			if n == 168 { // OpenSSL counts 3DES key bits, not effective strength
				n = 112
			}
			if n != s.KeyBits {
				t.Errorf("%s: %d key bits, openssl says %s", s.Name, s.KeyBits, enc)
			}
		}
		if (mac == "AEAD") != s.AEAD {
			t.Errorf("%s: AEAD %v, openssl Mac=%s", s.Name, s.AEAD, mac)
		}
		// OpenSSL reports the oldest protocol it will use the suite with.
		// We may be stricter (e.g. ECC suites, which need TLS extensions),
		// never laxer.
		if v, ok := proto[p]; ok && s.MinVersion < v {
			t.Errorf("%s: min version %v, openssl says %s", s.Name, s.MinVersion, p)
		}
	}
}
