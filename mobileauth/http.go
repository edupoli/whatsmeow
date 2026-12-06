package mobileauth

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// DefaultTimeout is the reference's 20s POST timeout.
	DefaultTimeout = 20 * time.Second
	// maxResponseBytes caps a reply, as the reference does.
	maxResponseBytes = 4 * 1024 * 1024
)

// ClientConfig carries the transport knobs. Zero values are the reference's
// defaults: no proxy, 20s timeout, pacing and funnel enabled.
type ClientConfig struct {
	ProxyURL string
	Endpoint string
	Timeout  time.Duration
	Pacing   *bool
	Funnel   *bool
	Log      func(format string, args ...any)
}

// Client executes one registration attempt's HTTP calls.
type Client struct {
	State          *State
	http           *http.Client
	pacing         bool
	funnel         bool
	lastRequested  string
	log            func(format string, args ...any)
	endpoint       string
	previousScreen string
}

// NewClient wires a state to an HTTP transport.
func NewClient(state *State, cfg ClientConfig) (*Client, error) {
	if err := state.Validate(); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The native client speaks HTTP/1.1 without advertising gzip on iOS. Keep
	// those two off so Go does not add its own fingerprint (h2 ALPN, gzip).
	transport.ForceAttemptHTTP2 = false
	transport.DisableCompression = true
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	if cfg.ProxyURL != "" {
		proxyURL, err := url.Parse(cfg.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("mobileauth: invalid proxy URL: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	} else {
		// Match the reference: no SOCKS_PROXY means a direct connection, never
		// whatever HTTP_PROXY/HTTPS_PROXY happen to be in the environment.
		transport.Proxy = nil
	}
	logFn := cfg.Log
	if logFn == nil {
		logFn = func(string, ...any) {}
	}
	pacing := true
	if cfg.Pacing != nil {
		pacing = *cfg.Pacing
	}
	funnel := true
	if cfg.Funnel != nil {
		funnel = *cfg.Funnel
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = RegistrationEndpoint
	}
	return &Client{
		State: state,
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		pacing:   pacing,
		funnel:   funnel,
		log:      logFn,
		endpoint: endpoint,
	}, nil
}

func registrationHeaders(device Device, version string) http.Header {
	// Keys are assigned directly so the native casing survives: Go's Set
	// canonicalises them (request_token -> Request_token).
	headers := http.Header{}
	if strings.EqualFold(device.OS, "android") {
		modelID := device.ModelID
		if modelID == "" {
			modelID = device.Model
		}
		platform := "Android"
		if device.Business {
			platform = "SMBA"
		}
		headers["User-Agent"] = []string{fmt.Sprintf("WhatsApp/%s %s/%s Device/%s-%s",
			version, platform, device.OSVersion, device.Manufacturer, modelID)}
		headers["WaMsysRequest"] = []string{"1"}
		headers["request_token"] = []string{strings.ToUpper(uuid.NewString())}
		headers["Content-Type"] = []string{"application/x-www-form-urlencoded"}
		headers["Connection"] = []string{"Keep-Alive"}
		headers["Accept-Encoding"] = []string{"gzip"}
		return headers
	}
	platform := "iOS"
	if device.Business {
		platform = "SMB iOS"
	}
	headers["User-Agent"] = []string{fmt.Sprintf("WhatsApp/%s %s/%s Device/%s",
		version, platform, device.OSVersion, device.Model)}
	headers["Content-Type"] = []string{"application/x-www-form-urlencoded"}
	return headers
}

// post sends an ENC body to /v2<path>. query, when set, mirrors the plaintext
// for the Android /code and /register requests.
func (c *Client) post(ctx context.Context, path, body, query string) (map[string]any, error) {
	target := c.endpoint + path
	if query != "" {
		target += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = registrationHeaders(c.State.Device, c.State.Version)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &APIError{StatusCode: 408, Path: path, Err: err}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, &APIError{StatusCode: 502, Path: path, Err: err}
	}
	if len(raw) > maxResponseBytes {
		return nil, &APIError{StatusCode: 413, Path: path, Body: "response too large"}
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		if reader, gzErr := gzip.NewReader(bytes.NewReader(raw)); gzErr == nil {
			if inflated, readErr := io.ReadAll(io.LimitReader(reader, maxResponseBytes)); readErr == nil {
				raw = inflated
			}
			_ = reader.Close()
		}
	}
	text := string(raw)
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{StatusCode: statusFromHTTP(resp.StatusCode), Path: path, Body: text}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return map[string]any{"raw": text}, nil
	}
	if parsed == nil {
		parsed = map[string]any{"raw": text}
	}
	return parsed, nil
}

func stringField(result map[string]any, key string) string {
	value, ok := result[key]
	if !ok || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func numberField(result map[string]any, key string) float64 {
	switch value := result[key].(type) {
	case float64:
		return value
	case int:
		return float64(value)
	case json.Number:
		f, _ := value.Float64()
		return f
	case string:
		var f float64
		fmt.Sscanf(value, "%f", &f)
		return f
	default:
		return 0
	}
}

func boolField(result map[string]any, key string) bool {
	value, _ := result[key].(bool)
	return value
}
