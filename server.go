package qdoh

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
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

	mux := http.NewServeMux()
	mux.HandleFunc(dnsQueryPath, q.handleDNSQuery)
	if q.resolve {
		mux.HandleFunc(resolvePath, q.handleResolve)
	}

	// --- HTTPS (TCP) ---
	q.srv = &http.Server{
		Addr:         q.addr,
		Handler:      mux,
		TLSConfig:    tlsConfig,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	ln, err := tls.Listen("tcp", q.addr, tlsConfig)
	if err != nil {
		return fmt.Errorf("qdoh: failed to listen on %s: %v", q.addr, err)
	}
	q.ln = ln
	go q.srv.Serve(ln)

	log.Infof("listening on %s (HTTPS/2)", q.addr)

	// --- HTTP/3 (UDP) ---
	if q.quic {
		udpAddr, err := net.ResolveUDPAddr("udp", q.addr)
		if err != nil {
			return fmt.Errorf("qdoh: invalid UDP address %s: %v", q.addr, err)
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return fmt.Errorf("qdoh: failed to listen UDP on %s: %v", q.addr, err)
		}

		h3TLS := tlsConfig.Clone()
		h3TLS.NextProtos = []string{"h3"}

		q.h3srv = &http3.Server{
			Handler:    mux,
			TLSConfig:  h3TLS,
			QUICConfig: &quic.Config{},
		}
		go q.h3srv.Serve(udpConn)
		log.Infof("listening on %s (HTTP/3 QUIC)", q.addr)
	}

	return nil
}
