package mobileauth

import (
	"strings"

	"go.mau.fi/whatsmeow/util/keys"
)

// Field orders are the native iOS order from the reference. The base pair list
// is the same for /exist, /code and /register; /exist omits the token.
var (
	baseOrder = []string{
		"cc", "in", "rc", "lg", "lc",
		"authkey", "e_regid", "e_keytype", "e_ident", "e_skey_id",
		"e_skey_val", "e_skey_sig", "fdid", "expid", "id",
		"access_session_id", "token",
	}
	codeExtraOrder     = []string{"method", "sim_mcc", "sim_mnc", "jailbroken", "cellular_strength"}
	registerExtraOrder = []string{"code"}
)

func (s *State) isAndroid() bool {
	return strings.EqualFold(s.Platform, "android")
}

func (s *State) fdid() string {
	if s.isAndroid() {
		return strings.ToLower(s.PhoneID)
	}
	return strings.ToUpper(s.PhoneID)
}

func (s *State) existOrder() []string {
	out := make([]string, 0, len(baseOrder))
	for _, key := range baseOrder {
		if key != "token" {
			out = append(out, key)
		}
	}
	return out
}

func (s *State) codeOrder() []string {
	out := append([]string{}, baseOrder...)
	return append(out, codeExtraOrder...)
}

func (s *State) registerOrder() []string {
	out := append([]string{}, baseOrder...)
	return append(out, registerExtraOrder...)
}

// BuildForm builds one form in native order. Token is only included for the
// paths the reference sends it on (/code, /register, /consent, /security).
func (s *State) BuildForm(order []string, extra map[string]string, includeToken bool) []string {
	noisePub := keys.NewKeyPairFromPrivateKey(s.NoisePrivate).Pub
	identityPub := keys.NewKeyPairFromPrivateKey(s.IdentityPrivate).Pub
	signedPreKeyPub := keys.NewKeyPairFromPrivateKey(s.SignedPreKeyPrivate).Pub

	values := map[string]string{
		"cc":                s.CountryCode,
		"in":                s.NationalNumber,
		"rc":                ReleaseChannel,
		"lg":                s.LocaleLanguage,
		"lc":                s.LocaleCountry,
		"authkey":           b64NoPad(noisePub[:]),
		"e_regid":           b64NoPad(IntToBytes(s.RegistrationID, 4)),
		"e_keytype":         b64NoPad([]byte{5}),
		"e_ident":           b64NoPad(identityPub[:]),
		"e_skey_id":         b64NoPad(IntToBytes(s.SignedPreKeyID, 3)),
		"e_skey_val":        b64NoPad(signedPreKeyPub[:]),
		"e_skey_sig":        b64NoPad(s.SignedPreKeySignature[:]),
		"fdid":              s.fdid(),
		"expid":             b64NoPad(s.DeviceID[:]),
		"id":                PercentEncode(s.IdentityID[:]),
		"access_session_id": b64NoPad(s.AccessSessionID[:]),
		"sim_mcc":           s.SIMMCC,
		"sim_mnc":           s.SIMMNC,
		"jailbroken":        "0",
		"cellular_strength": "1",
	}
	if includeToken {
		values["token"] = RegistrationToken(s.Version, s.NationalNumber)
	}
	for key, value := range extra {
		values[key] = value
	}

	fields := make([]string, 0, len(order)*2)
	for _, key := range order {
		value, ok := values[key]
		if !ok {
			continue
		}
		fields = append(fields, key, value)
	}
	return fields
}

func encodeBody(fields []string) (string, error) {
	var plain strings.Builder
	for i := 0; i+1 < len(fields); i += 2 {
		if i > 0 {
			plain.WriteByte('&')
		}
		plain.WriteString(fields[i])
		plain.WriteByte('=')
		plain.WriteString(fields[i+1])
	}
	encrypted, err := Encrypt([]byte(plain.String()))
	if err != nil {
		return "", err
	}
	return "ENC=" + encrypted, nil
}

// BuildExistBody is /exist: no token, no push token.
func (s *State) BuildExistBody() (string, error) {
	return encodeBody(s.BuildForm(s.existOrder(), nil, false))
}

// BuildCodeBody is /code with the selected channel.
func (s *State) BuildCodeBody(method string) (string, error) {
	return encodeBody(s.BuildForm(s.codeOrder(), map[string]string{"method": method}, true))
}

// BuildRegisterBody is /register with the OTP/PIN.
func (s *State) BuildRegisterBody(code string) (string, error) {
	return encodeBody(s.BuildForm(s.registerOrder(), map[string]string{"code": code}, true))
}

// BuildBaseBody is the base pair list with extra fields, used by /consent and
// /security (no code).
func (s *State) BuildBaseBody(extra map[string]string) (string, error) {
	return encodeBody(s.BuildForm(baseOrder, extra, true))
}

func funnelFields(s *State, withNumber bool, screen, action, event string) []string {
	fields := make([]string, 0, 24)
	if withNumber {
		fields = append(fields, "cc", s.CountryCode, "in", s.NationalNumber)
	}
	fields = append(fields,
		"lg", "en", "lc", "US",
		"expid", b64NoPad(s.DeviceID[:]),
		"fdid", s.fdid(),
		"id", PercentEncode(s.IdentityID[:]),
		"current_screen", screen,
		"previous_screen", "",
		"action_taken", action,
		"event_name", event,
	)
	return fields
}

// BuildPrePnBody is the pre-number funnel event.
func (s *State) BuildPrePnBody(action, event string) (string, error) {
	return encodeBody(funnelFields(s, false, "enter_number", action, event))
}

// BuildClientLogBody is the number-known funnel event.
func (s *State) BuildClientLogBody(screen, action, event string) (string, error) {
	return encodeBody(funnelFields(s, true, screen, action, event))
}

// BuildCodeFunnelBody is the verify_<method> event immediately before /code.
func (s *State) BuildCodeFunnelBody(method string) (string, error) {
	return s.BuildClientLogBody("verify_"+method, "request_code", "request_code_attempt")
}
