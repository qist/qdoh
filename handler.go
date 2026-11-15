package qdoh

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/coredns/coredns/core/dnsserver"

	"github.com/miekg/dns"
)

const (
	maxDNSMessageSize = 65536 // maximum DNS message size (RFC 1035)
	maxBase64Len      = 87382 // base64 expansion of 65536 bytes
)

// packBufPool reuses []byte buffers for dns.Msg.PackBuffer to reduce
// allocations on the hot path. Each buffer is at most 65536 bytes.
var packBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 0, 512)
		return &b
	},
}

const (
	mimeType     = "application/dns-message"
	dnsQueryPath = "/dns-query"
	resolvePath  = "/resolve"
)

// handleDNSQuery handles standard DNS-over-HTTPS requests (RFC 8484).
func (q *QDOH) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	// The in-flight slot is taken before the body is read: the cap protects
	// memory and upstream capacity, and ReadTimeout bounds slow uploads.
	if !q.acquire() {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	defer q.release()

	msg, code, err := decodeRequest(w, r)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}

	clientIP := clientIPFromRequest(r)
	if q.edns0 {
		addECS(msg, clientIP)
	}

	if q.Next == nil {
		http.Error(w, "plugin chain not ready", http.StatusServiceUnavailable)
		return
	}

	ctx := q.buildContext(r)
	dw := newResponseWriterWithIP(r, clientIP)
	defer releaseResponseWriter(dw)
	q.Next.ServeDNS(ctx, dw, msg)

	if dw.msg == nil {
		http.Error(w, "No response", http.StatusInternalServerError)
		return
	}

	bufp := packBufPool.Get().(*[]byte)
	buf, err := dw.msg.PackBuffer(*bufp)
	if err != nil {
		packBufPool.Put(bufp)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// If PackBuffer allocated a new (larger) slice, recycle it instead
	// of the original pool buffer.  When it reuses *bufp, the returned
	// slice shares the same backing array.
	defer func() {
		if cap(buf) > cap(*bufp) {
			*bufp = buf[:0]
		}
		packBufPool.Put(bufp)
	}()

	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Cache-Control", cacheControl(dw.msg))
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
}

func (q *QDOH) acquire() bool {
	if q.inFlight == nil {
		return true
	}
	select {
	case q.inFlight <- struct{}{}:
		return true
	default:
		return false
	}
}

func (q *QDOH) release() {
	if q.inFlight != nil {
		<-q.inFlight
	}
}

// buildContext creates a context with CoreDNS keys for the plugin chain.
// The dnsserver.Server stub is stored under dnsserver.Key{} so that
// metrics.WithServer() returns the correct server_addr label, and
// k8s_external/view can access *dnsserver.Server from context.
func (q *QDOH) buildContext(r *http.Request) context.Context {
	ctx := context.WithValue(r.Context(), dnsserver.Key{}, q.dnssrv)
	ctx = context.WithValue(ctx, dnsserver.LoopKey{}, 0)
	ctx = context.WithValue(ctx, dnsserver.HTTPRequestKey{}, r)
	return ctx
}

// decodeRequest converts an HTTP request to a DNS message (RFC 8484).
// The returned code is the HTTP status to use when err is non-nil.
func decodeRequest(w http.ResponseWriter, r *http.Request) (*dns.Msg, int, error) {
	switch r.Method {
	case http.MethodGet:
		b64 := r.URL.Query().Get("dns")
		if b64 == "" {
			return nil, http.StatusBadRequest, fmt.Errorf("missing 'dns' query parameter")
		}
		if len(b64) > maxBase64Len {
			return nil, http.StatusRequestURITooLong, fmt.Errorf("dns parameter too large")
		}
		buf, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid base64: %v", err)
		}
		msg := new(dns.Msg)
		return msg, http.StatusOK, msg.Unpack(buf)

	case http.MethodPost:
		if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, mimeType) {
			return nil, http.StatusUnsupportedMediaType, fmt.Errorf("unsupported content type %q", ct)
		}
		defer r.Body.Close()
		buf, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDNSMessageSize))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("request body too large")
			}
			return nil, http.StatusBadRequest, fmt.Errorf("read body: %v", err)
		}
		msg := new(dns.Msg)
		return msg, http.StatusOK, msg.Unpack(buf)

	default:
		return nil, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed")
	}
}

// cacheControl builds the Cache-Control header value per RFC 8484 / RFC 2308.
// Successful responses are cached for the minimum TTL across answer records
// (default 300s). Negative responses (NXDOMAIN, SERVFAIL, ...) must not be
// cached with the positive-answer TTL: we use the SOA MINIMUM field as the
// negative caching TTL, falling back to no-store when no SOA is present.
func cacheControl(msg *dns.Msg) string {
	var ttl uint32
	if msg.Rcode == dns.RcodeSuccess {
		ttl = minTTL(msg)
	} else {
		ttl = negativeTTL(msg)
		if ttl == 0 {
			return "no-store"
		}
	}
	// Stack buffer: the only allocation is the resulting string.
	var buf [24]byte
	b := append(buf[:0], "max-age="...)
	b = strconv.AppendUint(b, uint64(ttl), 10)
	return string(b)
}

// minTTL returns the minimum TTL across all answer records, default 300s.
func minTTL(msg *dns.Msg) uint32 {
	if len(msg.Answer) == 0 {
		return 300
	}
	ttl := msg.Answer[0].Header().Ttl
	for _, rr := range msg.Answer[1:] {
		if rr.Header().Ttl < ttl {
			ttl = rr.Header().Ttl
		}
	}
	return ttl
}

// negativeTTL returns the SOA MINIMUM field (RFC 2308 negative caching TTL)
// from the authority section, or 0 if no SOA is present.
func negativeTTL(msg *dns.Msg) uint32 {
	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Minttl
		}
	}
	return 0
}
