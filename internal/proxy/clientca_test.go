package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return testCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf makes a certificate for ca; as a server certificate (for 127.0.0.1) or a client one.
func (ca testCA) leaf(t *testing.T, server bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve starts a TLS server whose handler answers how many verified chains the request carried.
func serve(t *testing.T, serverCA testCA, cas *ClientCAs) (*http.Client, func(client *tls.Certificate) (string, error)) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) > 0 {
			_, _ = io.WriteString(w, "verified")
			return
		}
		_, _ = io.WriteString(w, "anonymous")
	}))
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCA.leaf(t, true)}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	srv.TLS = cas.Apply(cfg)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(serverCA.cert)
	get := func(client *tls.Certificate) (string, error) {
		tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		if client != nil {
			// Always offered, whatever the server's list of acceptable CAs says (Go would otherwise hold back a certificate no listed CA signed).
			tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return client, nil }
		}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}}
		defer hc.CloseIdleConnections()
		resp, err := hc.Get(srv.URL)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	return nil, get
}

func writeBundle(t *testing.T, path string, pems ...[]byte) {
	t.Helper()
	var all []byte
	for _, p := range pems {
		all = append(all, p...)
	}
	if err := os.WriteFile(path, all, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A client with a certificate of the bundle is verified, one with none still connects, one with a certificate of another CA is refused.
func TestClientCAs_VerifyIfGiven(t *testing.T) {
	serverCA, origin, other := newTestCA(t, "server"), newTestCA(t, "origin-pull"), newTestCA(t, "other")
	path := filepath.Join(t.TempDir(), "ca.crt")
	writeBundle(t, path, origin.pem)
	cas, err := LoadClientCAs(path)
	if err != nil {
		t.Fatal(err)
	}
	_, get := serve(t, serverCA, cas)

	good := origin.leaf(t, false)
	if got, err := get(&good); err != nil || got != "verified" {
		t.Fatalf("a certificate of the bundle: %q, %v", got, err)
	}
	if got, err := get(nil); err != nil || got != "anonymous" {
		t.Fatalf("no certificate must still be served: %q, %v", got, err)
	}
	bad := other.leaf(t, false)
	if got, err := get(&bad); err == nil {
		t.Fatalf("a certificate of another CA must be refused, got %q", got)
	}
}

// Without a bundle (nil) the server is what it was: no certificate is asked for.
func TestClientCAs_NilLeavesTheConfigAlone(t *testing.T) {
	var cas *ClientCAs
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if got := cas.Apply(cfg); got != cfg || cfg.GetConfigForClient != nil || cfg.ClientAuth != tls.NoClientCert {
		t.Fatal("a nil bundle must not change the config")
	}
}

// A changed file is picked up without a restart; a broken one keeps the old bundle.
func TestClientCAs_Reload(t *testing.T) {
	serverCA, first, second := newTestCA(t, "server"), newTestCA(t, "first"), newTestCA(t, "second")
	path := filepath.Join(t.TempDir(), "ca.crt")
	writeBundle(t, path, first.pem)
	cas, err := LoadClientCAs(path)
	if err != nil {
		t.Fatal(err)
	}
	_, get := serve(t, serverCA, cas)
	c1, c2 := first.leaf(t, false), second.leaf(t, false)

	if _, err := get(&c2); err == nil {
		t.Fatal("the second CA is not in the bundle yet")
	}
	writeBundle(t, path, first.pem, second.pem)
	if changed, err := cas.reload(); err != nil || !changed {
		t.Fatalf("reload: %v, %v", changed, err)
	}
	if got, err := get(&c2); err != nil || got != "verified" {
		t.Fatalf("after the reload: %q, %v", got, err)
	}
	if changed, err := cas.reload(); err != nil || changed {
		t.Fatalf("an unchanged file must not count as a change: %v, %v", changed, err)
	}
	writeBundle(t, path, []byte("not a certificate"))
	if _, err := cas.reload(); err == nil {
		t.Fatal("a broken file must be an error")
	}
	if got, err := get(&c1); err != nil || got != "verified" {
		t.Fatalf("the old bundle must stay after a broken file: %q, %v", got, err)
	}
}

func TestLoadClientCAs_Errors(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadClientCAs(filepath.Join(dir, "missing.crt")); err == nil {
		t.Error("a missing file must be an error")
	}
	empty := filepath.Join(dir, "empty.crt")
	writeBundle(t, empty, []byte("nothing here"))
	if _, err := LoadClientCAs(empty); err == nil {
		t.Error("a file with no certificate must be an error")
	}
}

func TestClientCAs_RunReloadsAndStops(t *testing.T) {
	a, b := newTestCA(t, "a"), newTestCA(t, "b")
	path := filepath.Join(t.TempDir(), "ca.crt")
	writeBundle(t, path, a.pem)
	cas, err := LoadClientCAs(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	changed := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		cas.Run(ctx, 5*time.Millisecond, func(c bool, err error) {
			if c && err == nil {
				select {
				case changed <- struct{}{}:
				default:
				}
			}
		})
		close(done)
	}()
	writeBundle(t, path, a.pem, b.pem)
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("the change was not picked up")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
