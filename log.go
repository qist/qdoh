package qdoh

import (
	"context"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/pkg/replacer"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin(pluginName)

// logRequest logs a DNS request using the CoreDNS replacer format.
// Supported placeholders: {remote}, {port}, {type}, {name}, {class}, {proto},
// {size}, {rcode}, {rsize}, {duration}, {>id}, {>opcode}, {>do}, {>bufsize}, {>rflags}.
func logRequest(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, rr *dnstest.Recorder, format string) {
	if format == "" {
		return
	}
	state := request.Request{W: w, Req: r}
	repl := replacer.New()
	logstr := repl.Replace(ctx, state, rr, format)
	clog.Info(logstr)
}
