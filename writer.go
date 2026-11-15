package qdoh

import (
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/miekg/dns"
)

// responseWriter implements dns.ResponseWriter, capturing the DNS response.
// It carries the HTTP client and server addresses for plugin compatibility
// (e.g., dnstap, log).
type responseWriter struct {
	msg   *dns.Msg
	raddr net.TCPAddr
	laddr net.Addr
}

// writerPool reuses responseWriter objects to reduce per-request allocations.
var writerPool = sync.Pool{
	New: func() interface{} {
		return &responseWriter{}
	},
}

// newResponseWriter creates a responseWriter with addresses from the HTTP request.
// When behind a reverse proxy (nginx, etc.), the real client IP is extracted
// from X-Forwarded-For / X-Real-IP headers so that log, acl, and other plugins
// see the actual client address instead of the proxy's address.
func newResponseWriter(r *http.Request) *responseWriter {
	return newResponseWriterWithIP(r, clientIPFromRequest(r))
}

// newResponseWriterWithIP is newResponseWriter with the client IP already
// resolved, so callers that also need it for ECS do not parse it twice.
func newResponseWriterWithIP(r *http.Request, clientIP net.IP) *responseWriter {
	w := writerPool.Get().(*responseWriter)
	w.msg = nil
	w.laddr = nil
	w.raddr = net.TCPAddr{}

	// Extract real client IP: X-Forwarded-For > X-Real-IP > RemoteAddr.
	// Port is always taken from RemoteAddr (the TCP connection source).
	var host string
	if clientIP != nil {
		host = clientIP.String()
	}

	h, p, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// RemoteAddr without port (e.g. unix socket).
		if host == "" {
			host = r.RemoteAddr
		}
		w.raddr.IP = parseIP(host)
		w.raddr.Port = 0
	} else {
		if host == "" {
			host = h
		}
		port, _ := strconv.Atoi(p)
		if port < 0 || port > 65535 {
			port = 0
		}
		w.raddr.IP = parseIP(host)
		w.raddr.Port = port
	}

	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		w.laddr = la
	}

	return w
}

// releaseResponseWriter returns the responseWriter to the pool.
// Callers must ensure the responseWriter is no longer referenced after release.
func releaseResponseWriter(w *responseWriter) {
	w.msg = nil
	w.raddr = net.TCPAddr{}
	w.laddr = nil
	writerPool.Put(w)
}

// parseIP parses an IP string, returning net.IPv4zero for invalid/nil IPs
// so RemoteAddr() never returns a zero-value net.Addr.
func parseIP(s string) net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		return net.IPv4zero
	}
	return ip
}

func (w *responseWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

func (w *responseWriter) Write(b []byte) (int, error) {
	w.msg = new(dns.Msg)
	return len(b), w.msg.Unpack(b)
}

func (w *responseWriter) RemoteAddr() net.Addr { return &w.raddr }
func (w *responseWriter) LocalAddr() net.Addr  { return w.laddr }
func (w *responseWriter) Network() string      { return "tcp" }
func (w *responseWriter) Close() error         { return nil }
func (w *responseWriter) TsigStatus() error   { return nil }
func (w *responseWriter) TsigTimersOnly(_ bool) {}
func (w *responseWriter) Hijack()             {}
