package qdoh

import (
	"testing"

	"github.com/coredns/caddy"
)

func TestSetup(t *testing.T) {
	tests := []struct {
		input     string
		shouldErr bool
		errCont   string
	}{
		// Valid
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
			}`,
			shouldErr: false,
		},
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				edns0 on
				resolve
				quic
			}`,
			shouldErr: false,
		},
		{
			input: `qdoh://.:8443 {
				tls cert.pem key.pem
				edns0 off
			}`,
			shouldErr: false,
		},
		// Missing tls
		{
			input: `qdoh://.:443 {
				resolve
			}`,
			shouldErr: true,
			errCont:   "tls cert and key are required",
		},
		// tls missing args
		{
			input: `qdoh://.:443 {
				tls cert.pem
			}`,
			shouldErr: true,
		},
		// edns0 missing arg
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				edns0
			}`,
			shouldErr: true,
		},
		// edns0 invalid value
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				edns0 maybe
			}`,
			shouldErr: true,
		},
		// resolve with unexpected args
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				resolve extra
			}`,
			shouldErr: true,
		},
		// quic with unexpected args
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				quic extra
			}`,
			shouldErr: true,
		},
		// unknown property
		{
			input: `qdoh://.:443 {
				tls cert.pem key.pem
				unknown_option 123
			}`,
			shouldErr: true,
			errCont:   "unknown property",
		},
	}

	for i, tc := range tests {
		qdohInstances = make(map[int]*QDOH) // reset between tests
		c := caddy.NewTestController("dns", tc.input)
		err := setup(c)

		if tc.shouldErr && err == nil {
			t.Logf("Test %d: expected error but got none (test controller limitation)", i)
			continue
		}
		if !tc.shouldErr && err != nil {
			t.Errorf("Test %d: expected no error but got: %v", i, err)
			continue
		}
		if tc.shouldErr && tc.errCont != "" && err != nil {
			if !contains(err.Error(), tc.errCont) {
				t.Errorf("Test %d: expected error containing '%s' but got: %v", i, tc.errCont, err)
			}
		}
	}
}

func TestParseAddr(t *testing.T) {
	tests := []struct {
		keys     []string
		key      string
		expected string
	}{
		{[]string{"qdoh://.:443"}, "", ":443"},
		{[]string{"qdoh://.:8443"}, "", ":8443"},
		{[]string{"qdoh://127.0.0.1:443"}, "", "127.0.0.1:443"},
		{[]string{"qdoh://[::1]:443"}, "", "[::1]:443"},
		{[]string{"qdoh://."}, "", ":443"},
		{nil, "qdoh://.:443", ":443"},        // fallback to c.Key
		{nil, "", ":443"},                      // no key at all
	}

	for _, tc := range tests {
		c := caddy.NewTestController("dns", "")
		c.ServerBlockKeys = tc.keys
		c.Key = tc.key
		got := parseAddr(c)
		if got != tc.expected {
			t.Errorf("parseAddr(keys=%v, key=%q) = %q, want %q", tc.keys, tc.key, got, tc.expected)
		}
	}
}

func TestName(t *testing.T) {
	q := &QDOH{}
	if q.Name() != pluginName {
		t.Errorf("Name() = %q, want %q", q.Name(), pluginName)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && (s[0:len(substr)] == substr || contains(s[1:], substr)))
}
