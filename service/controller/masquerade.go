package controller

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Check the address selected by the dialer on every new connection, including
// after DNS changes. Never send subscription headers to the cover website.
func publicTarget(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range []string{"100.64.0.0/10", "0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "2001::/32"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}
func masqueradeProxy(raw string, rewrite bool) (http.Handler, *http.Transport, error) {
	target, err := url.Parse(raw)
	invalid := errors.New("use a public HTTP or HTTPS masquerade URL without credentials, query or fragment")
	if err != nil || len(raw) > 2048 || target.Hostname() == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" || target.Scheme != "https" && target.Scheme != "http" || strings.ContainsAny(raw, "<> \r\n\t") {
		return nil, nil, invalid
	}
	if ip, e := netip.ParseAddr(target.Hostname()); e == nil && !publicTarget(ip) {
		return nil, nil, invalid
	}
	dialer := net.Dialer{Timeout: 8 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		a, e := netip.ParseAddrPort(address)
		if e != nil || !publicTarget(a.Addr()) {
			return invalid
		}
		return nil
	}}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second, MaxConnsPerHost: 32}
	proxy := &httputil.ReverseProxy{Transport: tr, ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		if !rewrite {
			p.Out.Host = p.In.Host
		}
		p.Out.Header = make(http.Header)
		for _, key := range []string{"Accept", "Accept-Language", "User-Agent", "If-None-Match", "If-Modified-Since"} {
			if value := p.In.Header.Get(key); value != "" {
				p.Out.Header.Set(key, value)
			}
		}
	}, ModifyResponse: func(resp *http.Response) error { resp.Header.Del("Set-Cookie"); resp.Header.Del("Alt-Svc"); return nil }}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method != "GET" && r.Method != "HEAD") || r.ContentLength != 0 || r.Header.Get("Upgrade") != "" {
			http.NotFound(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		proxy.ServeHTTP(w, r.WithContext(ctx))
	}), tr, nil
}
