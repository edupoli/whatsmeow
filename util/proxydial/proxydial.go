// Package proxydial routes outbound connections through the SOCKS proxy named
// by TOR_PROXY or SOCKS_PROXY, the same environment variables whalibmob uses.
package proxydial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// URL returns the configured proxy URL (TOR_PROXY wins over SOCKS_PROXY).
func URL() string {
	if value := strings.TrimSpace(os.Getenv("TOR_PROXY")); value != "" {
		return value
	}
	return strings.TrimSpace(os.Getenv("SOCKS_PROXY"))
}

func parse(raw string) (address string, auth *proxy.Auth, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, errors.New("proxydial: no proxy configured")
	}

	scheme := "socks5"
	if index := strings.Index(raw, "://"); index >= 0 {
		scheme = strings.ToLower(raw[:index])
		raw = raw[index+3:]
	}
	switch scheme {
	case "socks5", "socks5h":
	case "socks4", "socks4a":
		return "", nil, errors.New("proxydial: SOCKS4 is not supported; use socks5://")
	default:
		return "", nil, fmt.Errorf("proxydial: unsupported proxy scheme %q", scheme)
	}

	// The provider format host:port:user:pass (with or without a scheme) is
	// common for residential proxies and is not a valid URL.
	if !strings.Contains(raw, "@") {
		parts := strings.SplitN(raw, ":", 4)
		if len(parts) >= 2 && isPort(parts[1]) {
			host := parts[0]
			if host == "" {
				return "", nil, errors.New("proxydial: proxy URL has no host")
			}
			if len(parts) >= 4 && parts[2] != "" {
				auth = &proxy.Auth{User: parts[2], Password: strings.Join(parts[3:], ":")}
			}
			return net.JoinHostPort(host, parts[1]), auth, nil
		}
	}

	parsed, err := url.Parse("socks5://" + raw)
	if err != nil {
		return "", nil, fmt.Errorf("proxydial: invalid proxy URL: %w", err)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", nil, errors.New("proxydial: proxy URL has no host")
	}
	port := parsed.Port()
	if port == "" {
		port = "1080"
	}
	if parsed.User != nil {
		password, _ := parsed.User.Password()
		auth = &proxy.Auth{User: parsed.User.Username(), Password: password}
	}
	return net.JoinHostPort(host, port), auth, nil
}

func isPort(value string) bool {
	if value == "" {
		return false
	}
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

// Dialer builds a SOCKS5 dialer for a proxy string in any accepted form.
func Dialer(raw string) (proxy.Dialer, error) {
	address, auth, err := parse(raw)
	if err != nil {
		return nil, err
	}
	return proxy.SOCKS5("tcp", address, auth, &net.Dialer{Timeout: 20 * time.Second})
}

// DialContext connects to address directly, or through the configured SOCKS5
// proxy when one is set.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	raw := URL()
	if raw == "" {
		dialer := &net.Dialer{Timeout: 20 * time.Second}
		return dialer.DialContext(ctx, network, address)
	}
	proxyAddress, auth, err := parse(raw)
	if err != nil {
		return nil, err
	}
	base := &net.Dialer{Timeout: 20 * time.Second}
	dialer, err := proxy.SOCKS5("tcp", proxyAddress, auth, base)
	if err != nil {
		return nil, fmt.Errorf("proxydial: %w", err)
	}
	if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
		return contextDialer.DialContext(ctx, network, address)
	}
	return dialer.Dial(network, address)
}

// HTTPClient clones base (or a default client) and routes its dials through the
// configured SOCKS5 proxy. Without a proxy the original client is returned.
func HTTPClient(base *http.Client) *http.Client {
	if URL() == "" {
		if base != nil {
			return base
		}
		return &http.Client{Timeout: 20 * time.Second}
	}
	if base == nil {
		base = &http.Client{Timeout: 20 * time.Second}
	}
	transport, _ := base.Transport.(*http.Transport)
	if transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		transport = transport.Clone()
	}
	transport.Proxy = nil
	transport.DialContext = DialContext
	// A residential proxy commonly drops an idle pooled tunnel between the
	// registration steps; a fresh one per request matches the reference client.
	transport.DisableKeepAlives = true
	// Residential SOCKS proxies can take a while to establish the tunnel and
	// for WhatsApp to answer the larger registration calls.
	timeout := base.Timeout
	if timeout < 60*time.Second {
		timeout = 60 * time.Second
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: base.CheckRedirect,
		Jar:           base.Jar,
		Timeout:       timeout,
	}
}
