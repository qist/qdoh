package qdoh

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestToResolveJSON_Success(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Rcode = dns.RcodeSuccess
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("93.184.216.34"),
	})

	result := toResolveJSON(msg, "A")

	if result.Name != "example.com." {
		t.Errorf("Name = %q, want %q", result.Name, "example.com.")
	}
	if result.Type != "A" {
		t.Errorf("Type = %q, want %q", result.Type, "A")
	}
	if result.Status != dns.RcodeSuccess {
		t.Errorf("Status = %d, want %d", result.Status, dns.RcodeSuccess)
	}
	if result.TTL != 300 {
		t.Errorf("TTL = %d, want 300", result.TTL)
	}
	if len(result.Answer) != 1 {
		t.Fatalf("Answer len = %d, want 1", len(result.Answer))
	}
	if result.Answer[0].Data != "93.184.216.34" {
		t.Errorf("Answer[0].Data = %q, want %q", result.Answer[0].Data, "93.184.216.34")
	}
}

func TestToResolveJSON_NXDOMAIN(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("nonexistent.com.", dns.TypeA)
	msg.Rcode = dns.RcodeNameError

	result := toResolveJSON(msg, "A")

	if result.Status != dns.RcodeNameError {
		t.Errorf("Status = %d, want %d", result.Status, dns.RcodeNameError)
	}
	if len(result.Answer) != 0 {
		t.Errorf("Answer len = %d, want 0", len(result.Answer))
	}
}

func TestToResolveJSON_MultipleAnswers(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Rcode = dns.RcodeSuccess
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("93.184.216.34"),
	})
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("93.184.216.35"),
	})

	result := toResolveJSON(msg, "A")

	if result.TTL != 60 {
		t.Errorf("TTL = %d, want 60 (min)", result.TTL)
	}
	if len(result.Answer) != 2 {
		t.Errorf("Answer len = %d, want 2", len(result.Answer))
	}
}

func TestRRData(t *testing.T) {
	tests := []struct {
		name string
		rr   dns.RR
		want string
	}{
		{"A", &dns.A{Hdr: hdr("a.", dns.TypeA), A: net.ParseIP("1.2.3.4")}, "1.2.3.4"},
		{"AAAA", &dns.AAAA{Hdr: hdr("a.", dns.TypeAAAA), AAAA: net.ParseIP("::1")}, "::1"},
		{"CNAME", &dns.CNAME{Hdr: hdr("a.", dns.TypeCNAME), Target: "b."}, "b."},
		{"MX", &dns.MX{Hdr: hdr("a.", dns.TypeMX), Mx: "mail.", Preference: 10}, "mail."},
		{"NS", &dns.NS{Hdr: hdr("a.", dns.TypeNS), Ns: "ns1."}, "ns1."},
		{"TXT", &dns.TXT{Hdr: hdr("a.", dns.TypeTXT), Txt: []string{"hello", "world"}}, "hello world"},
		{"SRV", &dns.SRV{Hdr: hdr("a.", dns.TypeSRV), Target: "srv.", Port: 80, Priority: 1, Weight: 1}, "srv."},
		{"SOA", &dns.SOA{Hdr: hdr("a.", dns.TypeSOA), Ns: "ns1.", Mbox: "admin.", Serial: 1, Refresh: 3600, Retry: 900, Expire: 604800, Minttl: 86400}, "ns1."},
		{"PTR", &dns.PTR{Hdr: hdr("a.", dns.TypePTR), Ptr: "b."}, "b."},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rrData(tc.rr)
			if got != tc.want {
				t.Errorf("rrData(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestMinTTL(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Ttl: 300},
	})
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Ttl: 60},
	})

	got := minTTL(msg)
	if got != 60 {
		t.Errorf("minTTL = %d, want 60", got)
	}
}

func TestMinTTL_Empty(t *testing.T) {
	msg := new(dns.Msg)
	got := minTTL(msg)
	if got != 300 {
		t.Errorf("minTTL (empty) = %d, want 300", got)
	}
}

func hdr(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 300}
}
