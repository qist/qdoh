package qdoh

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
)

// mockNext is a plugin handler that creates a reply with a single A record answer.
type mockNext struct{}

func (m *mockNext) Name() string { return "mock" }
func (m *mockNext) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	mm := new(dns.Msg)
	mm.SetReply(r)
	mm.Authoritative = true
	mm.Answer = append(mm.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("93.184.216.34"),
	})
	w.WriteMsg(mm)
	return dns.RcodeSuccess, nil
}

func TestHandleDNSQuery_GET(t *testing.T) {
	q := &QDOH{
		Next:    &mockNext{},
		edns0:   false,
		resolve: false,
	}

	// Build a valid DNS query as base64.
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	buf, _ := query.Pack()
	b64 := base64.RawURLEncoding.EncodeToString(buf)

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/dns-query?dns=%s", b64), nil)
	w := httptest.NewRecorder()

	q.handleDNSQuery(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct != mimeType {
		t.Errorf("expected Content-Type %s, got %s", mimeType, ct)
	}

	// Verify response is valid DNS.
	msg := new(dns.Msg)
	if err := msg.Unpack(w.Body.Bytes()); err != nil {
		t.Fatalf("failed to unpack response: %v", err)
	}
	if len(msg.Answer) != 1 {
		t.Errorf("expected 1 answer, got %d", len(msg.Answer))
	}
}

func TestHandleDNSQuery_GET_MissingDNS(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false}
	req := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	w := httptest.NewRecorder()

	q.handleDNSQuery(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestHandleDNSQuery_POST(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false}

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeAAAA)
	buf, _ := query.Pack()

	req := httptest.NewRequest(http.MethodPost, "/dns-query", nil)
	req.Header.Set("Content-Type", mimeType)
	req.Body = io.NopCloser(bytesReader(buf))
	w := httptest.NewRecorder()

	q.handleDNSQuery(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
}

func TestHandleDNSQuery_MethodNotAllowed(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false}
	req := httptest.NewRequest(http.MethodPut, "/dns-query", nil)
	w := httptest.NewRecorder()

	q.handleDNSQuery(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected status 405, got %d", w.Code)
	}
}

func TestHandleDNSQuery_Overloaded(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, inFlight: make(chan struct{}, 1)}
	q.inFlight <- struct{}{}

	req := httptest.NewRequest(http.MethodGet, "/dns-query?dns=x", nil)
	w := httptest.NewRecorder()

	q.handleDNSQuery(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected status 503, got %d", w.Code)
	}
}

func TestHandleResolve_GET(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, resolve: true}

	req := httptest.NewRequest(http.MethodGet, "/resolve?name=example.com", nil)
	w := httptest.NewRecorder()

	q.handleResolve(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", ct)
	}
}

func TestHandleResolve_MissingName(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, resolve: true}
	req := httptest.NewRequest(http.MethodGet, "/resolve", nil)
	w := httptest.NewRecorder()

	q.handleResolve(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestHandleResolve_InvalidType(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, resolve: true}
	req := httptest.NewRequest(http.MethodGet, "/resolve?name=example.com&type=INVALID", nil)
	w := httptest.NewRecorder()

	q.handleResolve(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", w.Code)
	}
}

func TestHandleResolve_MethodNotAllowed(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, resolve: true}
	req := httptest.NewRequest(http.MethodPost, "/resolve", nil)
	w := httptest.NewRecorder()

	q.handleResolve(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected status 405, got %d", w.Code)
	}
}

func TestHandleResolve_Overloaded(t *testing.T) {
	q := &QDOH{Next: &mockNext{}, edns0: false, resolve: true, inFlight: make(chan struct{}, 1)}
	q.inFlight <- struct{}{}

	req := httptest.NewRequest(http.MethodGet, "/resolve?name=example.com", nil)
	w := httptest.NewRecorder()

	q.handleResolve(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected status 503, got %d", w.Code)
	}
}

func BenchmarkHandleDNSQueryGET(b *testing.B) {
	q := &QDOH{Next: &mockNext{}, edns0: false}

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	buf, _ := query.Pack()
	b64 := base64.RawURLEncoding.EncodeToString(buf)
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/dns-query?dns=%s", b64), nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		q.handleDNSQuery(w, req)
		if w.Code != http.StatusOK {
			b.Fatalf("expected status 200, got %d", w.Code)
		}
	}
}

// BenchmarkCacheControl measures the cacheControl hot path.
func BenchmarkCacheControl(b *testing.B) {
	msg := new(dns.Msg)
	msg.SetReply(new(dns.Msg))
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("93.184.216.34"),
	})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cacheControl(msg)
	}
}

// bytesReader wraps a byte slice into an io.Reader.
type bytesReader []byte

func (b bytesReader) Read(p []byte) (int, error) {
	n := copy(p, b)
	return n, io.EOF
}
