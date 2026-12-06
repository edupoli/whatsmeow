package mobileauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type recordedRequest struct {
	path    string
	body    string
	query   string
	headers http.Header
}

type mockServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	handler  func(path string, n int) (status int, reply map[string]any)
}

func newMock(t *testing.T, handler func(path string, n int) (int, map[string]any)) *mockServer {
	t.Helper()
	mock := &mockServer{handler: handler}
	mock.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := strings.Builder{}
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				body.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		mock.mu.Lock()
		mock.requests = append(mock.requests, recordedRequest{
			path:    strings.TrimPrefix(r.URL.Path, "/v2"),
			body:    body.String(),
			query:   r.URL.RawQuery,
			headers: r.Header.Clone(),
		})
		count := len(mock.requests)
		mock.mu.Unlock()

		statusCode, reply := mock.handler(strings.TrimPrefix(r.URL.Path, "/v2"), count)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(mock.Close)
	return mock
}

func (m *mockServer) paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.requests))
	for i, req := range m.requests {
		out[i] = req.path
	}
	return out
}

func ptrBool(v bool) *bool { return &v }

func newMockClient(t *testing.T, mock *mockServer, device Device) *Client {
	t.Helper()
	state, err := NewState("5543999557904", device)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(state, ClientConfig{
		Endpoint: mock.URL + "/v2",
		Pacing:   ptrBool(false),
		Funnel:   ptrBool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAssertRegistrationKeysSequence(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		if path == "/exist" {
			return 200, map[string]any{"reason": "incorrect"}
		}
		return 200, map[string]any{"status": "ok"}
	})
	client := newMockClient(t, mock, DefaultDevice())

	fresh, err := client.AssertRegistrationKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !fresh {
		t.Fatal("keys deveriam ser fresh")
	}
	want := []string{"/pre_pn_client_log", "/client_log", "/exist", "/client_log"}
	got := mock.paths()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("sequência = %v, esperado %v", got, want)
	}
}

func TestRequestCodeSavesMethodAndFunnel(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		return 200, map[string]any{"status": "sent"}
	})
	client := newMockClient(t, mock, DefaultDevice())

	if _, err := client.RequestCode(context.Background(), "sms"); err != nil {
		t.Fatal(err)
	}
	if client.State.CodeMethod != "sms" {
		t.Fatalf("CodeMethod = %q", client.State.CodeMethod)
	}
	paths := mock.paths()
	want := []string{"/client_log", "/code", "/client_log"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("sequência = %v, esperado %v", paths, want)
	}
	code := codeRequest(t, mock)
	if code.query != "" {
		t.Fatalf("iOS não deve espelhar query: %q", code.query)
	}
	if !strings.HasPrefix(code.body, "ENC=") {
		t.Fatal("/code sem envelope ENC")
	}
}

func TestRequestCodeFallsBackOnNoRoutes(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		if path == "/code" && n == 2 {
			return 200, map[string]any{"reason": "no_routes"}
		}
		return 200, map[string]any{"status": "sent"}
	})
	client := newMockClient(t, mock, DefaultDevice())

	if _, err := client.RequestCode(context.Background(), "sms"); err != nil {
		t.Fatal(err)
	}
	paths := mock.paths()
	var codes int
	for _, p := range paths {
		if p == "/code" {
			codes++
		}
	}
	if codes != 2 {
		t.Fatalf("sequência = %v", paths)
	}
	if client.State.CodeMethod != "wa_old" {
		t.Fatalf("fallback deveria salvar wa_old, veio %q", client.State.CodeMethod)
	}
}

func TestRequestCodeCooldownIs429(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		return 200, map[string]any{"status": "fail", "reason": "too_recent", "sms_wait": 120}
	})
	client := newMockClient(t, mock, DefaultDevice())

	_, err := client.RequestCode(context.Background(), "sms")
	regErr, ok := err.(*RegistrationError)
	if !ok {
		t.Fatalf("erro = %T %v", err, err)
	}
	if regErr.StatusCode != 429 {
		t.Fatalf("status = %d, esperado 429", regErr.StatusCode)
	}
}

func TestVerifyCodeAdoptsCanonicalNumber(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		return 200, map[string]any{"status": "ok", "login": "5544988557904"}
	})
	client := newMockClient(t, mock, DefaultDevice())
	client.State.CodeMethod = "sms"

	result, err := client.VerifyCode(context.Background(), "123-456", VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if client.State.PhoneNumber != "5544988557904" {
		t.Fatalf("número canônico não adotado: %s", client.State.PhoneNumber)
	}
	if result["canonicalPhoneNumber"] != "5544988557904" {
		t.Fatalf("resultado = %v", result)
	}
	if got := registerRequest(t, mock).body; !strings.HasPrefix(got, "ENC=") {
		t.Fatal("/register sem ENC")
	}
}

func TestCheckNumberStatus(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		if path == "/exist" {
			return 200, map[string]any{"status": "ok"}
		}
		return 200, map[string]any{"status": "sent"}
	})
	client := newMockClient(t, mock, DefaultDevice())

	status, err := client.CheckNumberStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != "registered" || !*status.Usable {
		t.Fatalf("status = %+v", status)
	}
}

func TestAndroidCodeMirrorsQuery(t *testing.T) {
	mock := newMock(t, func(path string, n int) (int, map[string]any) {
		return 200, map[string]any{"status": "sent"}
	})
	client := newMockClient(t, mock, AndroidDevice())
	if _, err := client.RequestCode(context.Background(), "sms"); err != nil {
		t.Fatal(err)
	}
	codeReq := codeRequest(t, mock)
	if codeReq.query == "" {
		t.Fatal("Android /code deve espelhar o plaintext na query")
	}
	if !strings.Contains(codeReq.query, "client_metrics=") {
		t.Fatalf("query sem os campos do /code: %s", codeReq.query)
	}
}

func codeRequest(t *testing.T, mock *mockServer) recordedRequest {
	t.Helper()
	mock.mu.Lock()
	defer mock.mu.Unlock()
	for _, req := range mock.requests {
		if req.path == "/code" {
			return req
		}
	}
	t.Fatal("nenhum /code enviado")
	return recordedRequest{}
}

func registerRequest(t *testing.T, mock *mockServer) recordedRequest {
	t.Helper()
	mock.mu.Lock()
	defer mock.mu.Unlock()
	for _, req := range mock.requests {
		if req.path == "/register" {
			return req
		}
	}
	t.Fatal("nenhum /register enviado")
	return recordedRequest{}
}
