package whatsmeow

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"

	"go.mau.fi/whatsmeow/mobileauth"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/keys"
)

// MobilePrologue is the first four bytes a mobile client writes before the
// Noise handshake (WA magic 5, dictionary version 3).
var MobilePrologue = []byte{'W', 'A', 5, 3}

const (
	// MobileHost is the primary-device endpoint.
	MobileHost = "g.whatsapp.net"
	// MobilePort is the primary-device TLS port.
	MobilePort = "443"
)

// MobileTransport tells Client to use the raw mobile socket instead of the
// WhatsApp Web websocket.
type MobileTransport struct {
	Dial     func(ctx context.Context) (net.Conn, error)
	Prologue []byte
}

// NewDirectMobileTransport dials g.whatsapp.net over TLS. proxyURL, when set,
// is a SOCKS5 URL, optionally with user:pass (the reference's SOCKS_PROXY).
func NewDirectMobileTransport(proxyURL string) *MobileTransport {
	return &MobileTransport{
		Prologue: append([]byte(nil), MobilePrologue...),
		Dial: func(ctx context.Context) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 15 * time.Second}
			var conn net.Conn
			var err error
			target := net.JoinHostPort(MobileHost, MobilePort)
			if proxyURL != "" {
				parsed, parseErr := url.Parse(proxyURL)
				if parseErr != nil {
					return nil, fmt.Errorf("mobileauth: invalid proxy URL: %w", parseErr)
				}
				switch strings.ToLower(parsed.Scheme) {
				case "socks5", "socks5h":
					var auth *xproxy.Auth
					if parsed.User != nil {
						password, _ := parsed.User.Password()
						auth = &xproxy.Auth{User: parsed.User.Username(), Password: password}
					}
					socksDialer, socksErr := xproxy.SOCKS5("tcp", parsed.Host, auth, dialer)
					if socksErr != nil {
						return nil, fmt.Errorf("mobileauth: SOCKS5 dialer: %w", socksErr)
					}
					contextDialer, ok := socksDialer.(xproxy.ContextDialer)
					if !ok {
						return nil, fmt.Errorf("mobileauth: SOCKS5 dialer does not support contexts")
					}
					conn, err = contextDialer.DialContext(ctx, "tcp", target)
				case "http", "https":
					conn, err = dialThroughHTTPProxy(ctx, dialer, parsed, target)
				default:
					return nil, fmt.Errorf("mobileauth: unsupported proxy scheme %q", parsed.Scheme)
				}
			} else {
				conn, err = dialer.DialContext(ctx, "tcp", target)
			}
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(conn, &tls.Config{ServerName: MobileHost, MinVersion: tls.VersionTLS12})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("mobileauth: TLS handshake: %w", err)
			}
			return tlsConn, nil
		},
	}
}

// ApplyMobileState copies a completed registration into a whatsmeow device so
// it can connect as the account's primary device.
func ApplyMobileState(device *store.Device, state *mobileauth.State, jid types.JID) error {
	if err := state.Validate(); err != nil {
		return err
	}
	var noisePriv, identityPriv, preKeyPriv [32]byte
	copy(noisePriv[:], state.NoisePrivate)
	copy(identityPriv[:], state.IdentityPrivate)
	copy(preKeyPriv[:], state.SignedPreKeyPrivate)

	var signature [64]byte
	copy(signature[:], state.SignedPreKeySignature)

	device.ID = &jid
	device.NoiseKey = keys.NewKeyPairFromPrivateKey(noisePriv)
	device.IdentityKey = keys.NewKeyPairFromPrivateKey(identityPriv)
	device.SignedPreKey = &keys.PreKey{
		KeyPair:   *keys.NewKeyPairFromPrivateKey(preKeyPriv),
		KeyID:     state.SignedPreKeyID,
		Signature: &signature,
	}
	device.RegistrationID = state.RegistrationID
	device.Platform = state.Device.OS
	if state.PushName != "" {
		device.PushName = state.PushName
	}
	return nil
}

// JIDForPhone builds the primary-device JID for a registered number.
func JIDForPhone(phone string) (types.JID, error) {
	if phone == "" {
		return types.EmptyJID, fmt.Errorf("mobileauth: empty phone number")
	}
	return types.NewJID(phone, types.DefaultUserServer), nil
}

// dialThroughHTTPProxy opens a CONNECT tunnel so the raw TLS transport can use
// the same HTTP proxy the registration POSTs use.
func dialThroughHTTPProxy(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL, target string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "80")
		}
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("mobileauth: proxy dial: %w", err)
	}
	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: proxyURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("mobileauth: proxy TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	var request strings.Builder
	fmt.Fprintf(&request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		credentials := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + password))
		fmt.Fprintf(&request, "Proxy-Authorization: Basic %s\r\n", credentials)
	}
	request.WriteString("\r\n")
	if _, err := conn.Write([]byte(request.String())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mobileauth: proxy CONNECT write: %w", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mobileauth: proxy CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("mobileauth: proxy CONNECT returned %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
