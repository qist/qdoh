package qdoh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// testChainHandler returns a simple handler that echoes back a single A record.
type testChainHandler struct{}

func (h *testChainHandler) Name() string { return "test" }
func (h *testChainHandler) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   []byte{127, 0, 0, 1},
	})
	w.WriteMsg(m)
	return dns.RcodeSuccess, nil
}

func TestServerStart_HTTPS(t *testing.T) {
	certFile, keyFile := generateTestCert(t)
	q := &QDOH{
		edns0:   false,
		resolve: true,
		tlsCert: certFile,
		tlsKey:  keyFile,
		Next:    &testChainHandler{},
	}

	addr := listenTLS(t, q)
	defer q.srv.Close()

	t.Run("dns-query", func(t *testing.T) {
		query := new(dns.Msg)
		query.SetQuestion("example.com.", dns.TypeA)
		buf, _ := query.Pack()
		b64 := base64.RawURLEncoding.EncodeToString(buf)

		url := fmt.Sprintf("https://%s/dns-query?dns=%s", addr, b64)
		body := httpsGet(t, url)
		if len(body) == 0 {
			t.Fatal("empty response")
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(body); err != nil {
			t.Fatalf("invalid DNS response: %v", err)
		}
		if len(msg.Answer) == 0 {
			t.Error("expected at least one answer")
		}
	})

	t.Run("resolve", func(t *testing.T) {
		url := fmt.Sprintf("https://%s/resolve?name=example.com&type=A", addr)
		body := httpsGet(t, url)
		if len(body) == 0 {
			t.Fatal("empty response")
		}
		s := string(body)
		if !contains(s, `"Name"`) || !contains(s, `"Answer"`) {
			t.Errorf("unexpected JSON: %s", s)
		}
	})
}

func TestServerStart_ResolveDisabled(t *testing.T) {
	certFile, keyFile := generateTestCert(t)
	q := &QDOH{
		edns0:   false,
		resolve: false,
		tlsCert: certFile,
		tlsKey:  keyFile,
		Next:    &testChainHandler{},
	}

	addr := listenTLS(t, q)
	defer q.srv.Close()

	url := fmt.Sprintf("https://%s/resolve?name=example.com", addr)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestServerStart_WithEDNS0(t *testing.T) {
	certFile, keyFile := generateTestCert(t)

	var received *dns.Msg
	handler := &captureHandler{fn: func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		received = r
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}}

	q := &QDOH{
		edns0:   true,
		resolve: false,
		tlsCert: certFile,
		tlsKey:  keyFile,
		Next:    handler,
	}

	addr := listenTLS(t, q)
	defer q.srv.Close()

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	buf, _ := query.Pack()
	b64 := base64.RawURLEncoding.EncodeToString(buf)

	url := fmt.Sprintf("https://%s/dns-query?dns=%s", addr, b64)
	httpsGet(t, url)

	if received == nil {
		t.Fatal("handler was not called")
	}
	opt := received.IsEdns0()
	if opt == nil {
		t.Fatal("expected EDNS0 to be set")
	}
	found := false
	for _, o := range opt.Option {
		if _, ok := o.(*dns.EDNS0_SUBNET); ok {
			found = true
		}
	}
	if !found {
		t.Error("EDNS0_SUBNET not injected")
	}
}

// --- helpers ---

type captureHandler struct {
	fn func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error)
}

func (h *captureHandler) Name() string { return "capture" }
func (h *captureHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	return h.fn(ctx, w, r)
}

// generateTestCert creates a self-signed certificate in a temp directory.
// Returns paths to the cert and key files. Cleaned up automatically.
func generateTestCert(t *testing.T) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")

	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	keyDER, _ := x509.MarshalECPrivateKey(key)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	return certFile, keyFile
}

// listenTLS starts the qdoh server on a random port and returns the address.
func listenTLS(t *testing.T, q *QDOH) string {
	t.Helper()
	q.addr = "127.0.0.1:0"
	if err := q.start(); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	return q.ln.Addr().String()
}

// httpsGet performs an HTTPS GET request ignoring certificate errors.
func httpsGet(t *testing.T, url string) []byte {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return body
}
