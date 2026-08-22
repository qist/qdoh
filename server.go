package qdoh

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/pkg/reuseport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var log = clog.NewWithPlugin(pluginName)

const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 120 * time.Second
	maxHeaderBytes    = 16 << 10
	maxInFlight       = 8192
)

// start launches the standalone HTTPS (and optionally HTTP/3) server.
func (q *QDOH) start() error {
	cert, err := tls.LoadX509KeyPair(q.tlsCert, q.tlsKey)
	if err != nil {
		return fmt.Errorf("qdoh: failed to load TLS certificate: %v", err)
	}

	nextProtos := []string{"h2", "http/1.1"}
	if q.quic {
		nextProtos = append(nextProtos, "h3")
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := reuseport.Listen("tcp", q.addr)
	if err != nil {
		return fmt.Errorf("qdoh: failed to listen on %s: %v", q.addr, err)
	}

	var udpConn net.PacketConn
	if q.quic {
		udpConn, err = reuseport.ListenPacket("udp", q.addr)
		if err != nil {
			// Degrade gracefully: keep HTTPS/2 running without HTTP/3
			// instead of failing the whole server startup.
			log.Warningf("qdoh: failed to listen UDP on %s, HTTP/3 disabled: %v", q.addr, err)
			q.quic = false
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc(dnsQueryPath, q.handleDNSQuery)
	if q.resolve {
		mux.HandleFunc(resolvePath, q.handleResolve)
	}

	q.ln = ln
	q.udpConn = udpConn
	q.inFlight = make(chan struct{}, maxInFlight)
	q.srv = &http.Server{
		Addr:              q.addr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	go func() {
		// Serve directly on the TCP listener; the http.Server's TLSConfig
		// handles the TLS handshake, avoiding double-wrapping with tls.NewListener.
		if err := q.srv.ServeTLS(q.ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Errorf("HTTPS server stopped: %v", err)
		}
	}()
	log.Infof("listening on %s (HTTPS/2)", q.addr)

	if q.quic && q.udpConn != nil {
		h3TLS := tlsConfig.Clone()
		h3TLS.NextProtos = []string{"h3"}

		q.h3srv = &http3.Server{
			Handler:   mux,
			TLSConfig: h3TLS,
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout:           5 * time.Second,
				MaxIdleTimeout:                 30 * time.Second,
				KeepAlivePeriod:                15 * time.Second,
				MaxIncomingStreams:             128,
				InitialStreamReceiveWindow:     64 << 10,
				MaxStreamReceiveWindow:         256 << 10,
				InitialConnectionReceiveWindow: 128 << 10,
				MaxConnectionReceiveWindow:     1 << 20,
			},
		}
		go func() {
			if err := q.h3srv.Serve(q.udpConn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				log.Errorf("HTTP/3 server stopped: %v", err)
			}
		}()
		log.Infof("listening on %s (HTTP/3 QUIC)", q.addr)
	}

	return nil
}

// stop gracefully closes the HTTP servers and their listeners.
func (q *QDOH) stop() {
	// Close listeners first to stop accepting new connections,
	// then shut down the servers to drain in-flight requests.
	if q.ln != nil {
		q.ln.Close()
		q.ln = nil
	}
	if q.udpConn != nil {
		q.udpConn.Close()
		q.udpConn = nil
	}
	if q.h3srv != nil {
		q.h3srv.Close()
		q.h3srv = nil
	}
	if q.srv != nil {
		q.srv.Close()
		q.srv = nil
	}
}
