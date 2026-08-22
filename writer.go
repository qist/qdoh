package qdoh

import (
	"net"
	"net/http"
	"strconv"

	"github.com/miekg/dns"
)

// responseWriter implements dns.ResponseWriter, capturing the DNS response.
// It carries the HTTP client and server addresses for plugin compatibility
// (e.g., dnstap, log).
type responseWriter struct {
	msg    *dns.Msg
	raddr  net.Addr
	laddr  net.Addr
}

// newResponseWriter creates a responseWriter with addresses from the HTTP request.
func newResponseWriter(r *http.Request) *responseWriter {
	h, p, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// RemoteAddr without port (e.g. unix socket); use as-is.
		return &responseWriter{raddr: &net.TCPAddr{IP: net.ParseIP(r.RemoteAddr)}}
	}
	port, _ := strconv.Atoi(p)
	if port < 0 || port > 65535 {
		port = 0
	}
	raddr := &net.TCPAddr{IP: net.ParseIP(h), Port: port}

	var laddr net.Addr
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		laddr = la
	}

	return &responseWriter{raddr: raddr, laddr: laddr}
}

func (w *responseWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

func (w *responseWriter) Write(b []byte) (int, error) {
	w.msg = new(dns.Msg)
	return len(b), w.msg.Unpack(b)
}

func (w *responseWriter) RemoteAddr() net.Addr  { return w.raddr }
func (w *responseWriter) LocalAddr() net.Addr    { return w.laddr }
func (w *responseWriter) Network() string        { return "tcp" }
func (w *responseWriter) Close() error           { return nil }
func (w *responseWriter) TsigStatus() error      { return nil }
func (w *responseWriter) TsigTimersOnly(_ bool)  {}
func (w *responseWriter) Hijack()                {}
