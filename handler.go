package qdoh

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin/pkg/dnstest"

	"github.com/miekg/dns"
)

const (
	mimeType     = "application/dns-message"
	dnsQueryPath = "/dns-query"
	resolvePath  = "/resolve"
)

// handleDNSQuery handles standard DNS-over-HTTPS requests (RFC 8484).
func (q *QDOH) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	msg, err := decodeRequest(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if q.edns0 {
		addECSFromHTTP(msg, r)
	}

	ctx := buildContext(r)
	dw := newResponseWriter(r)
	resp, rr := q.serveDNS(ctx, dw, msg)

	if resp == nil {
		http.Error(w, "No response", http.StatusInternalServerError)
		return
	}

	buf, err := resp.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", minTTL(resp)))
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	w.WriteHeader(http.StatusOK)
	w.Write(buf)

	logRequest(ctx, dw, msg, rr, q.logFmt)
}

func (q *QDOH) serveDNS(ctx context.Context, w *responseWriter, msg *dns.Msg) (*dns.Msg, *dnstest.Recorder) {
	if q.logFmt == "" {
		q.Next.ServeDNS(ctx, w, msg)
		return w.msg, nil
	}

	rr := dnstest.NewRecorder(w)
	q.Next.ServeDNS(ctx, rr, msg)
	if rr.Msg == nil {
		rr.Msg = w.msg
	}
	return rr.Msg, rr
}

// buildContext creates a context with CoreDNS keys for the plugin chain.
func buildContext(r *http.Request) context.Context {
	ctx := context.WithValue(r.Context(), dnsserver.Key{}, nil)
	ctx = context.WithValue(ctx, dnsserver.LoopKey{}, 0)
	ctx = context.WithValue(ctx, dnsserver.HTTPRequestKey{}, r)
	return ctx
}

// decodeRequest converts an HTTP request to a DNS message (RFC 8484).
func decodeRequest(r *http.Request) (*dns.Msg, error) {
	switch r.Method {
	case http.MethodGet:
		b64 := r.URL.Query().Get("dns")
		if b64 == "" {
			return nil, fmt.Errorf("missing 'dns' query parameter")
		}
		buf, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64: %v", err)
		}
		msg := new(dns.Msg)
		return msg, msg.Unpack(buf)

	case http.MethodPost:
		defer r.Body.Close()
		buf, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 65536))
		if err != nil {
			return nil, fmt.Errorf("read body: %v", err)
		}
		msg := new(dns.Msg)
		return msg, msg.Unpack(buf)

	default:
		return nil, fmt.Errorf("method not allowed")
	}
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
