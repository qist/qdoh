package qdoh

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
)

func TestAddECSFromHTTP_XForwardedFor(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.1, 10.0.0.1")

	addECSFromHTTP(msg, req)

	opt := msg.IsEdns0()
	if opt == nil {
		t.Fatal("expected EDNS0 to be set")
	}
	found := false
	for _, o := range opt.Option {
		if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
			found = true
			if ecs.Address.String() != "203.0.113.1" {
				t.Errorf("expected client IP 203.0.113.1, got %s", ecs.Address)
			}
			if ecs.Family != 1 {
				t.Errorf("expected family 1 (IPv4), got %d", ecs.Family)
			}
			if ecs.SourceNetmask != 24 {
				t.Errorf("expected mask 24, got %d", ecs.SourceNetmask)
			}
		}
	}
	if !found {
		t.Error("EDNS0_SUBNET option not found")
	}
}

func TestAddECSFromHTTP_XRealIP(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeAAAA)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Real-IP", "2001:db8::1")

	addECSFromHTTP(msg, req)

	opt := msg.IsEdns0()
	if opt == nil {
		t.Fatal("expected EDNS0 to be set")
	}
	for _, o := range opt.Option {
		if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
			if ecs.Family != 2 {
				t.Errorf("expected family 2 (IPv6), got %d", ecs.Family)
			}
			if ecs.SourceNetmask != 48 {
				t.Errorf("expected mask 48, got %d", ecs.SourceNetmask)
			}
		}
	}
}

func TestAddECSFromHTTP_RemoteAddr(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// RemoteAddr defaults to 192.0.2.1:1234 in httptest

	addECSFromHTTP(msg, req)

	opt := msg.IsEdns0()
	if opt == nil {
		t.Fatal("expected EDNS0 to be set")
	}
	for _, o := range opt.Option {
		if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
			if ecs.Address.String() != "192.0.2.1" {
				t.Errorf("expected client IP 192.0.2.1, got %s", ecs.Address)
			}
		}
	}
}

func TestAddECSFromHTTP_ExistingECS(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.SetEdns0(4096, false)
	opt := msg.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("1.2.3.4"),
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Real-IP", "5.6.7.8")

	addECSFromHTTP(msg, req)

	// Should NOT overwrite existing ECS.
	for _, o := range opt.Option {
		if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
			if ecs.Address.String() != "1.2.3.4" {
				t.Errorf("existing ECS should not be overwritten, got %s", ecs.Address)
			}
		}
	}
}

func TestClientIPFromRequest(t *testing.T) {
	tests := []struct {
		name     string
		xff      string
		xri      string
		remote   string
		expected string
	}{
		{"X-Forwarded-For", "203.0.113.1", "", "", "203.0.113.1"},
		{"X-Forwarded-For multiple", "203.0.113.1, 10.0.0.1", "", "", "203.0.113.1"},
		{"X-Real-IP", "", "198.51.100.1", "", "198.51.100.1"},
		{"RemoteAddr", "", "", "192.0.2.1:1234", "192.0.2.1"},
		{"XFF priority over XRI", "203.0.113.1", "198.51.100.1", "", "203.0.113.1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				req.Header.Set("X-Real-IP", tc.xri)
			}
			if tc.remote != "" {
				req.RemoteAddr = tc.remote
			}

			ip := clientIPFromRequest(req)
			if ip == nil {
				t.Fatal("expected non-nil IP")
			}
			if ip.String() != tc.expected {
				t.Errorf("expected %s, got %s", tc.expected, ip)
			}
		})
	}
}
