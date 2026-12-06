package whatsmeow

import (
	"strings"
	"testing"
)

func TestMobileCodeFormUsesUnpaddedBase64(t *testing.T) {
	state, err := GenerateMobileRegistrationState(
		"55", "43999557904", "2.26.47.74", "17.4.1", "iPhone 15 Pro", "Apple")
	if err != nil {
		t.Fatalf("generate state: %v", err)
	}

	fields, err := state.BuildForm(state.codeOrder(), map[string]string{"method": "sms"})
	if err != nil {
		t.Fatalf("build form: %v", err)
	}
	values := make(map[string]string, len(fields)/2)
	for i := 0; i+1 < len(fields); i += 2 {
		values[fields[i]] = fields[i+1]
	}

	for _, key := range []string{
		"authkey", "e_regid", "e_keytype", "e_ident", "e_skey_id",
		"e_skey_val", "e_skey_sig", "expid",
	} {
		if strings.ContainsAny(values[key], "=+/") {
			t.Fatalf("%s tem padding/caractere inválido: %q", key, values[key])
		}
	}
	if len(values["e_keytype"]) != 2 {
		t.Fatalf("e_keytype = %q, esperado 2 caracteres", values["e_keytype"])
	}
}
