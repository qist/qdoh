package qdoh

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewResponseWriter_XForwardedFor(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	req.RemoteAddr = "10.0.0.1:54321"   // nginx proxy address
	req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")

	w := newResponseWriter(req)
	defer releaseResponseWriter(w)

	addr := w.RemoteAddr().(*net.TCPAddr)
	if !addr.IP.Equal(net.ParseIP("203.0.113.5")) {
		t.Errorf("expected client IP 203.0.113.5, got %s", addr.IP)
	}
	// Port should come from the actual TCP connection (nginx), not the XFF header.
	if addr.Port != 54321 {
		t.Errorf("expected port 54321, got %d", addr.Port)
	}
}

func TestNewResponseWriter_XRealIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	req.RemoteAddr = "10.0.0.1:54321"
	req.Header.Set("X-Real-IP", "198.51.100.10")

	w := newResponseWriter(req)
	defer releaseResponseWriter(w)

	addr := w.RemoteAddr().(*net.TCPAddr)
	if !addr.IP.Equal(net.ParseIP("198.51.100.10")) {
		t.Errorf("expected client IP 198.51.100.10, got %s", addr.IP)
	}
}

func TestNewResponseWriter_NoProxyHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	req.RemoteAddr = "192.0.2.1:1234"

	w := newResponseWriter(req)
	defer releaseResponseWriter(w)

	addr := w.RemoteAddr().(*net.TCPAddr)
	if !addr.IP.Equal(net.ParseIP("192.0.2.1")) {
		t.Errorf("expected client IP 192.0.2.1, got %s", addr.IP)
	}
	if addr.Port != 1234 {
		t.Errorf("expected port 1234, got %d", addr.Port)
	}
}
