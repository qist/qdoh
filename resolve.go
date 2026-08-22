package qdoh

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"strings"

	"github.com/miekg/dns"
)

// resolveResult represents a JSON DNS response for the /resolve endpoint.
type resolveResult struct {
	Name   string          `json:"Name"`
	Type   string          `json:"Type"`
	Status int             `json:"Status"`
	TTL    uint32          `json:"TTL,omitempty"`
	Answer []resolveAnswer `json:"Answer"`
}

type resolveAnswer struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// handleResolve handles /resolve JSON requests.
func (q *QDOH) handleResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"Error": "method not allowed"})
		return
	}
	if !q.acquire() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"Error": "server busy"})
		return
	}
	defer q.release()

	name := r.URL.Query().Get("name")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"Error": "missing required 'name' parameter"})
		return
	}
	if len(name) > 255 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"Error": "name too long"})
		return
	}

	qtypeStr := r.URL.Query().Get("type")
	if qtypeStr == "" {
		qtypeStr = "A"
	}
	qtype, ok := dns.StringToType[strings.ToUpper(qtypeStr)]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"Error": "invalid query type"})
		return
	}

	if !strings.HasSuffix(name, ".") {
		name = name + "."
	}

	// Determine client IP for EDNS0 Client Subnet.
	var clientIP net.IP
	if cip := r.URL.Query().Get("cip"); cip != "" {
		clientIP = net.ParseIP(cip)
	} else if q.edns0 {
		clientIP = clientIPFromRequest(r)
	}

	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	msg.RecursionDesired = true

	if clientIP != nil {
		msg.SetEdns0(4096, false)
		if opt := msg.IsEdns0(); opt != nil {
			family := uint16(1)
			mask := uint8(24)
			if clientIP.To4() == nil {
				family = 2
				mask = 48
			}
			opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				Family:        family,
				SourceNetmask: mask,
				SourceScope:   0,
				Address:       clientIP,
			})
		}
	}

	if q.Next == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"Error": "plugin chain not ready"})
		return
	}

	ctx := q.buildContext(r)
	dw := newResponseWriter(r)
	defer releaseResponseWriter(dw)
	q.Next.ServeDNS(ctx, dw, msg)

	if dw.msg == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"Error": "no response"})
		return
	}

	result := toResolveJSON(dw.msg, qtypeStr)
	writeJSON(w, http.StatusOK, result)
}

// writeJSON writes a JSON HTTP response.
func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// toResolveJSON converts a DNS message to a JSON response.
func toResolveJSON(msg *dns.Msg, qtypeStr string) resolveResult {
	var qname string
	if len(msg.Question) > 0 {
		qname = msg.Question[0].Name
	}
	result := resolveResult{
		Name:   qname,
		Type:   qtypeStr,
		Status: msg.Rcode,
		Answer: make([]resolveAnswer, 0, len(msg.Answer)),
	}
	if msg.Rcode != dns.RcodeSuccess {
		return result
	}
	var minTTL uint32 = math.MaxUint32
	for _, rr := range msg.Answer {
		h := rr.Header()
		result.Answer = append(result.Answer, resolveAnswer{
			Name: h.Name,
			Type: dns.TypeToString[h.Rrtype],
			TTL:  h.Ttl,
			Data: rrData(rr),
		})
		if h.Ttl < minTTL {
			minTTL = h.Ttl
		}
	}
	if len(result.Answer) > 0 {
		result.TTL = minTTL
	}
	return result
}

// rrData extracts the data field from a DNS resource record.
// For common types it avoids string formatting; for unknown types it
// falls back to parsing the rr.String() output.
func rrData(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return v.Target
	case *dns.MX:
		return v.Mx
	case *dns.NS:
		return v.Ns
	case *dns.TXT:
		return strings.Join(v.Txt, " ")
	case *dns.SRV:
		return v.Target
	case *dns.SOA:
		return v.Ns
	case *dns.PTR:
		return v.Ptr
	case *dns.CAA:
		return v.Value
	default:
		s := rr.String()
		if h := rr.Header().String(); len(h) > 0 && strings.HasPrefix(s, h) {
			return strings.TrimSpace(s[len(h):])
		}
		return s
	}
}
