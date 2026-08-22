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
	caddy.RegisterPlugin(pluginName, caddy.Plugin{ServerType: "dns", Action: setup})
}

// QDOH is the plugin configuration.
type QDOH struct {
	Next     plugin.Handler
	addr     string
	edns0    bool
	resolve  bool
	quic     bool
	tlsCert  string
	tlsKey   string
	ln       net.Listener
	udpConn  net.PacketConn
	srv      *http.Server
	h3srv    *http3.Server
	inFlight chan struct{}
	dnssrv   *dnsserver.Server // for metrics WithServer() and k8s_external/view compatibility
}

func setup(c *caddy.Controller) error {
	conf := dnsserver.GetConfig(c)
	q := &QDOH{edns0: true, addr: parseAddr(c)}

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

	// Prevent CoreDNS from creating a DNS server (we run our own HTTP server).
	conf.ListenHosts = nil

	// Create a dnsserver.Server stub for context propagation.
	// metrics.WithServer() does ctx.Value(Key{}).(*Server).Addr,
	// k8s_external/view also read *Server from context.
	// We set it to a stub with the correct Addr so those plugins work.
	q.dnssrv = &dnsserver.Server{Addr: "qdoh://" + q.addr}

	// Compile plugin chain in OnStartup — all directives have been processed
	// by then, so conf.Plugin contains the full chain (forward, log, etc.).
	c.OnStartup(func() error {
		log.Infof("compiling plugin chain: %d plugins", len(conf.Plugin))
		var chain plugin.Handler
		for i := len(conf.Plugin) - 1; i >= 0; i-- {
			chain = conf.Plugin[i](chain)
		}
		q.Next = chain
		log.Infof("chain compiled: Next=%v", q.Next != nil)
		return q.start()
	})
	c.OnShutdown(func() error {
		q.stop()
		return nil
	})

	return nil
}

// parseAddr extracts the listen address from the server block keys.
func parseAddr(c *caddy.Controller) string {
	keys := c.ServerBlockKeys
	if len(keys) == 0 {
		keys = []string{c.Key}
	}
	for _, key := range keys {
		if len(key) > 7 && key[:7] == "qdoh://" {
			hostPort := key[7:]
			if host, port, err := net.SplitHostPort(hostPort); err == nil {
				if host == "." {
					host = ""
				}
				return net.JoinHostPort(host, port)
			}
			if hostPort == "." || hostPort == "" {
				return ":443"
			}
			return hostPort + ":443"
		}
	}
	return ":443"
}

// Name implements plugin.Handler.
func (q *QDOH) Name() string { return pluginName }

// ServeDNS implements plugin.Handler — passthrough.
func (q *QDOH) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	return plugin.NextOrFailure(q.Name(), q.Next, ctx, w, r)
}
