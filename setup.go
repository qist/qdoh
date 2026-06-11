// Package qdoh implements a standalone DNS-over-HTTPS server with both
// /dns-query (RFC 8484) and /resolve (JSON) endpoints. It runs its own
// HTTPS server independently of CoreDNS's built-in server, requiring
// zero modifications to upstream code.
package qdoh

import (
	"context"
	"net"
	"net/http"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
)

const pluginName = "qdoh"

func init() {
	caddy.RegisterPlugin(pluginName, caddy.Plugin{
		ServerType: "dns",
		Action:     setup,
	})
}

// QDOH is the plugin configuration.
type QDOH struct {
	Next     plugin.Handler
	addr     string
	edns0    bool
	resolve  bool
	quic     bool
	logFmt   string // log format string, empty = no logging
	tlsCert  string
	tlsKey   string
	ln       net.Listener
	srv      *http.Server
	h3srv    *http3.Server
}

func setup(c *caddy.Controller) error {
	q := &QDOH{edns0: true}

	addr, err := parseKey(c.Key)
	if err != nil {
		return c.Errf("invalid address: %v", err)
	}
	q.addr = addr

	for c.Next() {
		for c.NextBlock() {
			switch c.Val() {
			case "tls":
				args := c.RemainingArgs()
				if len(args) != 2 {
					return c.ArgErr()
				}
				q.tlsCert = args[0]
				q.tlsKey = args[1]
			case "edns0":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return c.ArgErr()
				}
				switch args[0] {
				case "on":
					q.edns0 = true
				case "off":
					q.edns0 = false
				default:
					return c.ArgErr()
				}
			case "resolve":
				args := c.RemainingArgs()
				if len(args) > 0 {
					return c.ArgErr()
				}
				q.resolve = true
			case "log":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return c.ArgErr()
				}
				q.logFmt = args[0]
			case "quic":
				args := c.RemainingArgs()
				if len(args) > 0 {
					return c.ArgErr()
				}
				q.quic = true
			default:
				return c.Errf("unknown property '%s'", c.Val())
			}
		}
	}

	if q.tlsCert == "" || q.tlsKey == "" {
		return c.Errf("tls cert and key are required")
	}

	// Prevent CoreDNS from creating its own DNS server for this config,
	// since qdoh runs its own HTTP server on the same address.
	conf := dnsserver.GetConfig(c)
	conf.ListenHosts = nil

	// Capture the plugin chain.
	conf.AddPlugin(func(next plugin.Handler) plugin.Handler {
		q.Next = next
		return q
	})

	c.OnStartup(func() error { return q.start() })
	c.OnShutdown(func() error {
		if q.h3srv != nil {
			q.h3srv.Close()
		}
		if q.srv != nil {
			q.srv.Shutdown(context.Background())
		}
		return nil
	})

	return nil
}

// Name implements plugin.Handler.
func (q *QDOH) Name() string { return pluginName }

// ServeDNS implements plugin.Handler — passthrough.
func (q *QDOH) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	return plugin.NextOrFailure(q.Name(), q.Next, ctx, w, r)
}

// parseKey extracts the listen address from the server block key.
// "qdoh://.:443" → ":443", "qdoh://127.0.0.1:8443" → "127.0.0.1:8443"
func parseKey(key string) (string, error) {
	hostPort := key
	if idx := len("qdoh://"); len(key) > idx && key[:idx] == "qdoh://" {
		hostPort = key[idx:]
	}
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		if hostPort != "" {
			return hostPort + ":443", nil
		}
		return ":443", nil
	}
	return hostPort, nil
}
