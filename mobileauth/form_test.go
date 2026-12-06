package mobileauth

import (
	"strings"
	"testing"
)

func newTestState(t *testing.T) *State {
	t.Helper()
	state, err := NewState("55", "43999557904", DefaultProfile())
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	return state
}

func TestCodeBodyMatchesReference(t *testing.T) {
	body, err := newTestState(t).BuildCodeBody("sms")
	if err != nil {
		t.Fatalf("build code: %v", err)
	}
	if len(body) != 880 {
		t.Fatalf("corpo do /code = %d, esperado 880", len(body))
	}
}

func TestClientLogBodyMatchesReference(t *testing.T) {
	body, err := newTestState(t).BuildCodeFunnelBody("sms")
	if err != nil {
		t.Fatalf("build client log: %v", err)
	}
	if len(body) != 412 {
		t.Fatalf("corpo do /client_log = %d, esperado 412", len(body))
	}
}

func TestExistFormHasNoToken(t *testing.T) {
	state := newTestState(t)
	fields := state.BuildForm(state.existOrder(), nil, false)
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "token" {
			t.Fatal("/exist não deve levar token")
		}
	}
}

func TestKeyFieldsUseUnpaddedBase64(t *testing.T) {
	state := newTestState(t)
	fields := state.BuildForm(state.codeOrder(), map[string]string{"method": "sms"}, true)
	values := make(map[string]string, len(fields)/2)
	for i := 0; i+1 < len(fields); i += 2 {
		values[fields[i]] = fields[i+1]
	}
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
	if state.LocaleLanguage != "pt" || state.LocaleCountry != "BR" {
		t.Fatalf("locale = %s/%s", state.LocaleLanguage, state.LocaleCountry)
	}
	if state.SIMMCC != "724" || state.SIMMNC != "05" {
		t.Fatalf("sim = %s/%s", state.SIMMCC, state.SIMMNC)
	}
}
