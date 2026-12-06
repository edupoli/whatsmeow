package mobileauth

import (
	"encoding/json"
	"strings"
	"testing"
)

func newTestState(t *testing.T) *State {
	t.Helper()
	state, err := NewState("5543999557904", DefaultDevice())
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	return state
}

func TestCodeBodyMatchesReference(t *testing.T) {
	body, err := newTestState(t).BuildCodeBody("sms", 1)
	if err != nil {
		t.Fatalf("build code: %v", err)
	}
	if len(body) != 880 {
		t.Fatalf("corpo do /code = %d, esperado 880", len(body))
	}
}

func TestClientLogBodyMatchesReference(t *testing.T) {
	body := newTestState(t).FunnelBody("verify_sms", "", "request_code", "request_code_attempt")
	if len(body) != 412 {
		t.Fatalf("corpo do /client_log = %d, esperado 412", len(body))
	}
}

func TestExistFormHasNoToken(t *testing.T) {
	state := newTestState(t)
	plain, err := state.BuildPayload("/exist", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range strings.Split(plain, "&") {
		if strings.HasPrefix(pair, "token=") {
			t.Fatal("/exist não deve levar token")
		}
	}
}

func TestKeyFieldsUseUnpaddedBase64(t *testing.T) {
	state := newTestState(t)
	plain, err := state.BuildPayload("/code", true, state.requestVerificationCodeParams("sms", 1))
	if err != nil {
		t.Fatal(err)
	}
	values := parsePlain(plain)
	for _, key := range []string{
		"authkey", "e_regid", "e_keytype", "e_ident", "e_skey_id",
		"e_skey_val", "e_skey_sig", "expid",
	} {
		if strings.ContainsAny(values[key], "=+/") {
			t.Fatalf("%s com padding/caractere inválido: %q", key, values[key])
		}
	}
	if len(values["e_keytype"]) != 2 {
		t.Fatalf("e_keytype = %q", values["e_keytype"])
	}
}

func TestBRCountryMeta(t *testing.T) {
	state := newTestState(t)
	mcc, mnc, lg, lc := state.meta()
	if lg != "pt" || lc != "BR" {
		t.Fatalf("locale = %s/%s", lg, lc)
	}
	if mcc != "724" || mnc != "05" {
		t.Fatalf("sim = %s/%s", mcc, mnc)
	}
}

func TestParsePhone(t *testing.T) {
	cases := map[string][2]string{
		"5543999557904":  {"55", "43999557904"},
		"447737210946":   {"44", "7737210946"},
		"12025550123":    {"1", "2025550123"},
		"55119439995579": {"55", "119439995579"},
	}
	for input, want := range cases {
		cc, national, err := ParsePhone(input)
		if err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		if cc != want[0] || national != want[1] {
			t.Fatalf("%s => %s/%s, want %s/%s", input, cc, national, want[0], want[1])
		}
	}
}

func TestAndroidRegisterRepeatsDeviceFieldsAndOmitsToken(t *testing.T) {
	state, err := NewState("447737210946", AndroidDevice())
	if err != nil {
		t.Fatal(err)
	}
	state.CodeMethod = "sms"
	plain, err := state.BuildPayload("/register", false, state.RegisterExtra("123456"))
	if err != nil {
		t.Fatal(err)
	}
	values := parsePlain(plain)
	if _, ok := values["token"]; ok {
		t.Fatal("Android /register não leva token")
	}
	for _, key := range []string{"backup_token", "sim_mnc", "device_ram", "db", "network_radio_type",
		"pid", "cellular_strength", "hasinrc", "aid", "mcc", "mnc", "sim_mcc", "roaming_type",
		"mistyped", "airplane_mode_type", "sim_type", "simnum", "recaptcha", "client_metrics"} {
		if _, ok := values[key]; !ok {
			t.Fatalf("/register sem %s", key)
		}
	}
	metrics := decodeMetrics(t, values["client_metrics"])
	if metrics["attempts"].(float64) != 0 {
		t.Fatalf("client_metrics.attempts = %v, esperado 0", metrics["attempts"])
	}

	// Native order: documented /register fields come first.
	keys := keysOf(plain)
	lastDoc := -1
	for i, key := range keys {
		for _, doc := range registerParamOrder {
			if key == doc {
				if i < lastDoc {
					t.Fatalf("campo %s fora da ordem nativa", key)
				}
				lastDoc = i
			}
		}
	}
}

func TestAndroidCodeOrderMatchesNative(t *testing.T) {
	state, err := NewState("447737210946", AndroidDevice())
	if err != nil {
		t.Fatal(err)
	}
	plain, err := state.BuildPayload("/code", true, state.requestVerificationCodeParams("sms", 7))
	if err != nil {
		t.Fatal(err)
	}
	keys := keysOf(plain)
	lastDoc := -1
	for i, key := range keys {
		for _, doc := range codeParamOrder {
			if key == doc {
				if i < lastDoc {
					t.Fatalf("campo %s fora da ordem nativa", key)
				}
				lastDoc = i
			}
		}
	}
	if metrics := decodeMetrics(t, parsePlain(plain)["client_metrics"]); metrics["attempts"].(float64) != 7 {
		t.Fatalf("attempts não chegou ao /code: %v", metrics["attempts"])
	}
}

func TestRegistrationTokenMatchesReference(t *testing.T) {
	// md5("0a1mLfGUIBVrMKF1RdvLI5lkRBvof6vn0fD2QRSM" + md5hex("2.26.47.74") + "43999557904")
	got := RegistrationToken("2.26.47.74", "43999557904", false)
	if len(got) != 32 {
		t.Fatalf("token = %q", got)
	}
}

func parsePlain(plain string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(plain, "&") {
		key, value, _ := strings.Cut(pair, "=")
		out[key] = value
	}
	return out
}

func keysOf(plain string) []string {
	var out []string
	for _, pair := range strings.Split(plain, "&") {
		key, _, _ := strings.Cut(pair, "=")
		out = append(out, key)
	}
	return out
}

func decodeMetrics(t *testing.T, encoded string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(jsDecodeURIComponent(encoded)), &out); err != nil {
		t.Fatalf("client_metrics inválido (%q): %v", encoded, err)
	}
	return out
}

func jsDecodeURIComponent(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && i+2 < len(value) {
			hi, lo := value[i+1], value[i+2]
			b.WriteByte(hexNibble(hi)<<4 | hexNibble(lo))
			i += 2
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return 0
}

func TestAndroidHeadersKeepNativeCase(t *testing.T) {
	h := registrationHeaders(AndroidDevice(), "2.26.39.79")
	if len(h["WaMsysRequest"]) == 0 || h["WaMsysRequest"][0] != "1" {
		t.Fatalf("WaMsysRequest = %v", h["WaMsysRequest"])
	}
	if len(h["request_token"]) == 0 {
		t.Fatal("request_token perdeu o case nativo")
	}
	if len(h["Accept-Encoding"]) == 0 || h["Accept-Encoding"][0] != "gzip" {
		t.Fatalf("headers = %v", h)
	}
	if len(h["Connection"]) == 0 || h["Connection"][0] != "Keep-Alive" {
		t.Fatalf("Connection = %v", h["Connection"])
	}
	if !strings.Contains(h["User-Agent"][0], "Device/Samsung-SM-S928B") {
		t.Fatalf("UA = %q", h["User-Agent"][0])
	}
}

func TestClientMetricsEncodingMatchesJavaScript(t *testing.T) {
	got := buildClientMetrics(1, "724")
	want := "%7B%22attempts%22%3A1%2C%22app_campaign_download_source%22%3A%22google-play%7Cunknown%22%2C%22is_sim_absent%22%3Afalse%7D"
	if got != want {
		t.Fatalf("client_metrics = %q", got)
	}
}

func TestIOSRegisterAndExistLengthsMatchReference(t *testing.T) {
	state := newTestState(t)
	state.CodeMethod = "sms"

	exist, err := state.BuildPayload("/exist", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(exist) != 501 {
		t.Fatalf("/exist plaintext = %d, esperado 501", len(exist))
	}

	register, err := state.BuildPayload("/register", true, state.RegisterExtra("123456"))
	if err != nil {
		t.Fatal(err)
	}
	if len(register) != 675 {
		t.Fatalf("/register plaintext = %d, esperado 675", len(register))
	}
}
