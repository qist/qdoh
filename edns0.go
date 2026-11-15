package qdoh

import (
	"net"
	"net/http"
	"strings"

	"github.com/miekg/dns"
)

// addECSFromHTTP injects EDNS0 Client Subnet into the DNS message.
// It checks X-Forwarded-For, X-Real-IP headers for reverse proxy support.
// If the message already contains an EDNS0 Client Subnet option, it is left unchanged.
func addECSFromHTTP(msg *dns.Msg, r *http.Request) {
	addECS(msg, clientIPFromRequest(r))
}

// addECS injects the given client subnet into msg. A nil clientIP is a no-op
// and an existing ECS option is left untouched.
func addECS(msg *dns.Msg, clientIP net.IP) {
	if clientIP == nil {
		return
	}

	opt := msg.IsEdns0()
	if opt == nil {
		msg.SetEdns0(4096, false)
		opt = msg.IsEdns0()
		if opt == nil {
			return
		}
	}

	// Don't overwrite existing ECS option.
	for _, o := range opt.Option {
		if _, ok := o.(*dns.EDNS0_SUBNET); ok {
			return
		}
	}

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

// clientIPFromRequest extracts the client IP from HTTP headers or RemoteAddr.
// Priority: X-Forwarded-For (first IP) > X-Real-IP > RemoteAddr.
func clientIPFromRequest(r *http.Request) net.IP {
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		first, _, _ := strings.Cut(ip, ",")
		if addr := net.ParseIP(strings.TrimSpace(first)); addr != nil {
			return addr
		}
	}
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		if addr := net.ParseIP(strings.TrimSpace(ip)); addr != nil {
			return addr
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}
