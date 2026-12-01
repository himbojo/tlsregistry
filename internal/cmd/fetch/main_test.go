package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Small synthetic excerpts in the formats of the real sources.
const (
	tls1h = `
# define TLS1_CK_RSA_WITH_AES_128_SHA256      0x0300003C
# define TLS1_RFC_RSA_WITH_AES_128_SHA256     "TLS_RSA_WITH_AES_128_CBC_SHA256"
# define TLS1_TXT_RSA_WITH_AES_128_SHA256     "AES128-SHA256"
# define TLS1_CK_ECDHE_RSA_WITH_DES_192_CBC3_SHA 0x0300C012
# define TLS1_TXT_ECDHE_RSA_WITH_DES_192_CBC3_SHA "ECDHE-RSA-DES-CBC3-SHA"
# define TLS1_TXT_ALIAS TLS1_TXT_ECDHE_RSA_WITH_DES_192_CBC3_SHA
`
	// Current style: name, standard name, id. Legacy style: name, id. And a
	// legacy entry written with literals and a short "0x3000080" id.
	s3lib = `
static SSL_CIPHER ssl3_ciphers[] = {
    {
     1,
     TLS1_TXT_RSA_WITH_AES_128_SHA256,
     TLS1_RFC_RSA_WITH_AES_128_SHA256,
     TLS1_CK_RSA_WITH_AES_128_SHA256,
     SSL_kRSA,
    },
    {
     1,
     TLS1_TXT_ALIAS,
     TLS1_CK_ECDHE_RSA_WITH_DES_192_CBC3_SHA,
     SSL_kECDHE,
    },
    {
     1,
     "GOST94-GOST89-GOST89",
     0x3000080,
     SSL_kGOST,
    },
    {
     1,
     "bad name; rm -rf",
     0x03000099,
    },
};
`
	ssl2h = `
# define SSL2_CK_RC4_128_WITH_MD5                0x02010080
# define SSL2_CK_DES_192_EDE3_CBC_WITH_MD5       0x020700c0
# define SSL2_CK_NO_TXT                          0x02990000
# define SSL2_TXT_RC4_128_WITH_MD5               "RC4-MD5"
# define SSL2_TXT_DES_192_EDE3_CBC_WITH_MD5      "DES-CBC3-MD5"
`
	gnutlsC = `
#define GNUTLS_RSA_AES_128_CBC_SHA256 { 0x00, 0x3C }
#define GNUTLS_ECDHE_RSA_3DES_EDE_CBC_SHA1 { 0xC0, 0x12 }
#define GNUTLS_UNUSED { 0x00, 0x99 }
	ENTRY(GNUTLS_RSA_AES_128_CBC_SHA256, "TLS_RSA_WITH_AES_128_CBC_SHA256",
	      GNUTLS_CIPHER_AES_128_CBC, GNUTLS_KX_RSA, GNUTLS_MAC_SHA256,
	      GNUTLS_TLS1_2, GNUTLS_DTLS1_2),
	ENTRY_PRF(GNUTLS_ECDHE_RSA_3DES_EDE_CBC_SHA1, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", x, y, z),
`
)

func TestOpenSSLNames(t *testing.T) {
	got := opensslNames([][]byte{[]byte(s3lib), []byte(tls1h)})
	want := map[uint16]string{0x003C: "AES128-SHA256", 0xC012: "ECDHE-RSA-DES-CBC3-SHA", 0x0080: "GOST94-GOST89-GOST89"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("0x%04X: got %q, want %q", id, got[id], n)
		}
	}
	if opensslNames(nil) != nil {
		t.Error("no files should give no names")
	}
}

func TestSSLv2Names(t *testing.T) {
	got := sslv2Names([][]byte{[]byte(ssl2h)})
	if len(got) != 2 || got[0x010080] != "RC4-MD5" || got[0x0700C0] != "DES-CBC3-MD5" {
		t.Fatalf("got %v", got)
	}
}

func TestGnuTLSNames(t *testing.T) {
	got := gnutlsNames([]byte(gnutlsC))
	if len(got) != 2 || got[0x003C] != "TLS_RSA_AES_128_CBC_SHA256" || got[0xC012] != "TLS_ECDHE_RSA_3DES_EDE_CBC_SHA1" {
		t.Fatalf("got %v", got)
	}
}

func TestCheckRegistryCSV(t *testing.T) {
	good := "Value,Description,DTLS-OK,Recommended,Reference,Comment\n" + strings.Repeat(`"0x00,0x01",X,Y,N,[RFC],`+"\n", 30)
	if err := checkRegistryCSV([]byte(good)); err != nil {
		t.Errorf("valid registry rejected: %v", err)
	}
	for _, bad := range []string{"<html>error</html>", "Value,Other\n1,2\n", "Value,Description,DTLS-OK,Recommended\n\"0x00,0x01\",X\n"} {
		if checkRegistryCSV([]byte(bad)) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func testFetcher(srv *httptest.Server) *fetcher {
	f := newFetcher()
	f.client.Transport = srv.Client().Transport
	return f
}

func TestDownloadSecurity(t *testing.T) {
	big := strings.Repeat("x", maxDownload+1)
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hello")) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(big)) })
	mux.HandleFunc("/missing", http.NotFound)
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/x", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	f := testFetcher(srv)
	ctx := context.Background()

	if b, err := f.download(ctx, srv.URL+"/ok"); err != nil || string(b) != "hello" {
		t.Fatalf("download: %q, %v", b, err)
	}
	for _, path := range []string{"/big", "/missing", "/downgrade"} {
		if _, err := f.download(ctx, srv.URL+path); err == nil {
			t.Errorf("%s: expected an error", path)
		}
	}
	if _, err := f.download(ctx, "http://example.com/"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Errorf("plain HTTP accepted: %v", err)
	}
	if _, err := f.download(ctx, "file:///etc/passwd"); err == nil {
		t.Error("file URL accepted")
	}
}

func TestFetchPinned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("content")) }))
	defer srv.Close()
	f := testFetcher(srv)
	sum := sha256.Sum256([]byte("content"))

	got, err := f.fetchPinned(context.Background(), []pinnedFile{{URL: srv.URL, SHA256: hex.EncodeToString(sum[:])}})
	if err != nil || string(got[0]) != "content" {
		t.Fatalf("matching hash rejected: %v", err)
	}
	wrong := sha256.Sum256([]byte("other"))
	if _, err := f.fetchPinned(context.Background(), []pinnedFile{{URL: srv.URL, SHA256: hex.EncodeToString(wrong[:])}}); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("hash mismatch accepted: %v", err)
	}
	if _, err := f.fetchPinned(context.Background(), []pinnedFile{{URL: srv.URL, SHA256: "abc"}}); err == nil {
		t.Error("malformed hash accepted")
	}
	if _, err := f.fetchPinned(context.Background(), nil); err == nil {
		t.Error("empty file list accepted")
	}
}
