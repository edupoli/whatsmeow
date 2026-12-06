package mobileauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// formPair is one name/value pair in insertion order. Empty strings are kept:
// the native client sends fields like `reason=` and `sim_operator_name=`.
type formPair struct {
	key   string
	value string
}

func pairs(values ...string) []formPair {
	out := make([]formPair, 0, len(values)/2)
	for i := 0; i+1 < len(values); i += 2 {
		out = append(out, formPair{values[i], values[i+1]})
	}
	return out
}

// Android native parameter orders, captured from the live client. They are part
// of the request fingerprint, so they are reproduced verbatim.
var codeParamOrder = []string{
	"method", "backup_token", "_gs", "sim_mnc", "id", "mnc", "_gg",
	"network_radio_type", "lg", "rc", "pid", "_ge", "cellular_strength", "gpia",
	"hasinrc", "aid", "mcc", "_gp", "hasav", "device_ram", "db", "sim_type",
	"prefer_sms_over_flash", "access_session_id", "sim_mcc", "roaming_type",
	"mistyped", "airplane_mode_type", "e_ident", "e_skey_sig", "entrypoint",
	"token", "in", "expid", "simnum", "cc", "education_screen_displayed",
	"e_skey_val", "authkey", "e_keytype", "e_regid", "client_metrics", "_gi",
	"e_skey_id", "first_api_level", "feo2_query_status", "reason", "fdid",
	"recaptcha", "_ga", "lc",
}

var registerParamOrder = []string{
	"code", "backup_token", "sim_mnc", "_gs", "id", "device_ram", "db", "_gg",
	"sim_operator_name", "passkey_login_status", "lg", "rc", "network_radio_type",
	"pid", "_ge", "cellular_strength", "gpia", "hasinrc", "aid",
	"network_operator_name", "mcc", "_gp", "mnc", "entered", "access_session_id",
	"sim_mcc", "roaming_type", "mistyped", "airplane_mode_type", "has_play_store",
	"sim_type", "e_ident", "e_skey_sig", "entrypoint", "in", "expid", "simnum",
	"cc", "e_skey_val", "authkey", "e_keytype", "e_regid", "_gi", "client_metrics",
	"e_skey_id", "fdid", "recaptcha", "_ga", "lc",
}

var registerDeviceFields = makeSet([]string{
	"backup_token", "sim_mnc", "device_ram", "db", "network_radio_type", "pid",
	"cellular_strength", "hasinrc", "aid", "mcc", "mnc", "sim_mcc",
	"roaming_type", "mistyped", "airplane_mode_type", "sim_type", "simnum",
	"recaptcha",
})

func (s *State) android() bool { return strings.EqualFold(s.Device.OS, "android") }

// fdid formatting follows the platform: Android lowercases, iOS uppercases.
func (s *State) fdid() string {
	if s.android() {
		return strings.ToLower(s.FDID)
	}
	return strings.ToUpper(s.FDID)
}

func (s *State) expid() string {
	return b64NoPad(s.DeviceID)
}

func (s *State) meta() (mcc, mnc, lg, lc string) {
	cc, _, err := ParsePhone(s.PhoneNumber)
	if err != nil {
		return CountryMeta("")
	}
	return CountryMeta(cc)
}

// basePairs is the common registration form. vname is Business-only and token
// is omitted on /exist and on the Android /register, exactly as the reference.
func (s *State) basePairs(includeToken bool) ([]formPair, error) {
	mcc, mnc, lg, lc := s.meta()
	_ = mcc
	_ = mnc
	cc, national, err := ParsePhone(s.PhoneNumber)
	if err != nil {
		return nil, err
	}

	vname, err := verifiedNameCertificate(s)
	if err != nil {
		return nil, err
	}

	out := pairs(
		"cc", cc,
		"in", national,
		"rc", ReleaseChannel,
		"lg", lg,
		"lc", lc,
		"authkey", b64NoPad(s.NoisePublic),
	)
	if vname != "" {
		out = append(out, formPair{"vname", vname})
	}
	out = append(out,
		formPair{"e_regid", b64NoPad(IntToBytes(s.RegistrationID, 4))},
		formPair{"e_keytype", b64NoPad([]byte{signalKeyType})},
		formPair{"e_ident", b64NoPad(s.IdentityPublic)},
		formPair{"e_skey_id", b64NoPad(IntToBytes(s.SignedPreKeyID, 3))},
		formPair{"e_skey_val", b64NoPad(s.SignedPreKeyPublic)},
		formPair{"e_skey_sig", b64NoPad(s.SignedPreKeySignature)},
		formPair{"fdid", s.fdid()},
		formPair{"expid", s.expid()},
		formPair{"id", PercentEncode(s.IdentityID)},
		formPair{"access_session_id", b64NoPad(s.AccessSessionID)},
	)
	if includeToken {
		national, err := nationalNumber(s.PhoneNumber)
		if err != nil {
			return nil, err
		}
		out = append(out, formPair{"token", RegistrationToken(s.Version, national, s.Device.Business)})
	}
	return out, nil
}

func nationalNumber(phone string) (string, error) {
	_, national, err := ParsePhone(phone)
	return national, err
}

// requestVerificationCodeParams returns the per-platform /code fields.
func (s *State) requestVerificationCodeParams(method string, attempt int) []formPair {
	mcc, mnc, _, _ := s.meta()

	if s.android() {
		wantsFlash := method == "flash"
		simAbsent := simAbsent(mcc)
		simMCC, simMNC := mcc, mnc
		if simAbsent {
			simMCC, simMNC = "000", "000"
		}
		simType := "1"
		simNum := "1"
		if simAbsent {
			simType, simNum = "0", "0"
		}
		return pairs(
			"method", method,
			"sim_mcc", simMCC,
			"sim_mnc", simMNC,
			"reason", "",
			"mcc", simMCC,
			"mnc", simMNC,
			"feo2_query_status", "success_get_client_capabilities",
			"db", "1",
			"sim_type", simType,
			"recaptcha", "%7B%22stage%22%3A%22ABPROP_DISABLED%22%7D",
			"network_radio_type", "1",
			"prefer_sms_over_flash", boolStr(wantsFlash),
			"simnum", simNum,
			"airplane_mode_type", "0",
			"client_metrics", buildClientMetrics(attempt, mcc),
			"mistyped", "7",
			"advertising_id", s.AdvertisingID,
			"hasinrc", "1",
			"roaming_type", "0",
			"device_ram", deviceRAM(s.Device),
			"first_api_level", firstAPILevel(s.Device),
			"education_screen_displayed", "false",
			"pid", s.appPID(),
			"cellular_strength", "5",
			"backup_token", PercentEncode(s.BackupToken),
			"tos_version", "5",
			"call_log_permission", boolStr(wantsFlash),
			"manage_call_permission", boolStr(wantsFlash),
			"clicked_education_link", "false",
			"aid", s.deviceAID(),
			"hasav", "2",
			"entrypoint", "suma",
		)
	}

	return pairs(
		"method", method,
		"sim_mcc", mcc,
		"sim_mnc", mnc,
		"jailbroken", "0",
		"cellular_strength", "1",
	)
}

// registerDeviceParams repeats the device fields on Android /register with the
// client_metrics attempt counter reset to 0.
func (s *State) registerDeviceParams() []formPair {
	if !s.android() {
		return nil
	}
	method := s.CodeMethod
	if method == "" {
		method = "sms"
	}
	code := s.requestVerificationCodeParams(method, 0)
	out := make([]formPair, 0, 20)
	for _, pair := range code {
		if _, ok := registerDeviceFields[pair.key]; ok {
			out = append(out, pair)
		}
	}
	_, mnc, _, _ := s.meta()
	mcc, _, _, _ := s.meta()
	_ = mnc
	out = append(out, formPair{"client_metrics", buildClientMetrics(0, mcc)})
	return out
}

// BuildPayload assembles the form for a path, applies the native Android order
// for /code and /register, and returns the plaintext (pre-ENC) body.
func (s *State) BuildPayload(path string, includeToken bool, extra []formPair) (string, error) {
	base, err := s.basePairs(includeToken)
	if err != nil {
		return "", err
	}
	all := append(base, extra...)
	all = reorderRegistrationPairs(all, path, s.Device)
	var b strings.Builder
	for i, pair := range all {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(pair.key)
		b.WriteByte('=')
		b.WriteString(pair.value)
	}
	return b.String(), nil
}

func reorderRegistrationPairs(in []formPair, path string, device Device) []formPair {
	var order []string
	switch path {
	case "/code":
		order = codeParamOrder
	case "/register":
		order = registerParamOrder
	default:
		return in
	}
	if !strings.EqualFold(device.OS, "android") {
		return in
	}

	orderSet := makeSet(order)
	seen := make(map[string]string, len(in))
	var extras []string
	for _, pair := range in {
		if _, exists := seen[pair.key]; exists {
			continue
		}
		seen[pair.key] = pair.value
		if _, ok := orderSet[pair.key]; !ok {
			extras = append(extras, pair.key)
		}
	}
	out := make([]formPair, 0, len(seen))
	for _, key := range order {
		if value, ok := seen[key]; ok {
			out = append(out, formPair{key, value})
		}
	}
	for _, key := range extras {
		out = append(out, formPair{key, seen[key]})
	}
	return out
}

// --- public body builders ---

// BuildExistBody is /exist: no token, no push token.
func (s *State) BuildExistBody() (string, error) {
	plain, err := s.BuildPayload("/exist", false, nil)
	if err != nil {
		return "", err
	}
	return "ENC=" + mustEncrypt(plain), nil
}

// BuildCodeBody is /code with the selected channel.
func (s *State) BuildCodeBody(method string, attempt int) (string, error) {
	plain, err := s.BuildPayload("/code", true, s.requestVerificationCodeParams(method, attempt))
	if err != nil {
		return "", err
	}
	return "ENC=" + mustEncrypt(plain), nil
}

// BuildRegisterBody is /register with the OTP/PIN. Android omits the token.
func (s *State) BuildRegisterBody(code string, extra []formPair) (string, error) {
	plain, err := s.BuildPayload("/register", !s.android(), extra)
	if err != nil {
		return "", err
	}
	return "ENC=" + mustEncrypt(plain), nil
}

// RegisterExtra is the non-device part of a /register request.
func (s *State) RegisterExtra(code string) []formPair {
	return append(pairs(
		"code", code,
		"sim_operator_name", "",
		"passkey_login_status", "not_attempted",
		"network_operator_name", "",
		"entered", "1",
		"has_play_store", "true",
		"entrypoint", "suma",
	), s.registerDeviceParams()...)
}

// BuildEncrypted wraps an already-built form in the ENC envelope.
func BuildEncrypted(plain string) (string, error) {
	enc, err := Encrypt([]byte(plain))
	if err != nil {
		return "", err
	}
	return "ENC=" + enc, nil
}

func mustEncrypt(plain string) string {
	enc, err := Encrypt([]byte(plain))
	if err != nil {
		panic("mobileauth: encrypt failed: " + err.Error())
	}
	return enc
}

// --- funnel ---

// BuildPrePnBody is the session-start funnel event, before the number is known.
func (s *State) BuildPrePnBody() string {
	body := funnelFields(s, false, "enter_number", "", "session_start", "registration_session_start")
	return "ENC=" + mustEncrypt(body)
}

// FunnelBody is a number-known funnel event.
func (s *State) FunnelBody(currentScreen, previousScreen, action, event string) string {
	body := funnelFields(s, true, currentScreen, previousScreen, action, event)
	return "ENC=" + mustEncrypt(body)
}

func funnelFields(s *State, withNumber bool, currentScreen, previousScreen, action, event string) string {
	values := []string{
		"lg", "en",
		"lc", "US",
		"expid", s.expid(),
		"fdid", s.fdid(),
		"id", PercentEncode(s.IdentityID),
		"current_screen", currentScreen,
		"previous_screen", previousScreen,
		"action_taken", action,
		"event_name", event,
	}
	if withNumber {
		cc, national, _ := ParsePhone(s.PhoneNumber)
		values = append([]string{"cc", cc, "in", national}, values...)
	}
	return joinPairs(pairs(values...))
}

func joinPairs(in []formPair) string {
	var b strings.Builder
	for i, pair := range in {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(pair.key)
		b.WriteByte('=')
		b.WriteString(pair.value)
	}
	return b.String()
}

// --- field helpers ---

const defaultDeviceRAM = "5.62"

const androidVersionToAPI = `{"10":29,"11":30,"12":31,"13":33,"14":34,"15":35,"16":36}`

func deviceRAM(device Device) string {
	if device.RAM == "" {
		return defaultDeviceRAM
	}
	n, err := strconv.ParseFloat(device.RAM, 64)
	if err != nil || n <= 0 {
		return defaultDeviceRAM
	}
	return strconv.FormatFloat(n, 'f', 2, 64)
}

func firstAPILevel(device Device) string {
	if device.FirstAPILevel > 0 {
		return strconv.Itoa(device.FirstAPILevel)
	}
	major := strings.SplitN(strings.TrimSpace(device.OSVersion), ".", 2)[0]
	var mapping map[string]int
	_ = json.Unmarshal([]byte(androidVersionToAPI), &mapping)
	if api, ok := mapping[major]; ok {
		return strconv.Itoa(api)
	}
	return "34"
}

func simAbsent(mcc string) bool {
	mcc = strings.TrimSpace(mcc)
	if mcc == "" {
		return true
	}
	for _, r := range mcc {
		if r < '0' || r > '9' {
			return true
		}
	}
	return strings.Trim(mcc, "0") == ""
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func (s *State) appPID() string {
	seed := s.IdentityID
	if len(seed) == 0 {
		seed = []byte(s.PhoneNumber)
	}
	h := sha256.New()
	h.Write(seed)
	h.Write([]byte("pid"))
	sum := h.Sum(nil)
	value := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	return strconv.FormatUint(1024+uint64(value%31744), 10)
}

func (s *State) deviceAID() string {
	// The reference seeds from the 33-byte 0x05-prefixed identity public key.
	pub := append([]byte{signalKeyType}, s.IdentityPublic...)
	h := sha256.New()
	h.Write(pub)
	h.Write([]byte("aid"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// buildClientMetrics reproduces JSON + encodeURIComponent byte-for-byte.
func buildClientMetrics(attempt int, mcc string) string {
	// The reference treats only a missing attempt as 1; /register passes 0.
	if attempt < 0 {
		attempt = 1
	}
	absent := "false"
	if simAbsent(mcc) {
		absent = "true"
	}
	json := fmt.Sprintf(`{"attempts":%d,"app_campaign_download_source":"google-play|unknown","is_sim_absent":%s}`,
		attempt, absent)
	return jsEncodeURIComponent(json)
}

// jsEncodeURIComponent matches JavaScript's encodeURIComponent for the
// punctuation that appears in the client_metrics value.
func jsEncodeURIComponent(value string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune("-_.!~*'()", rune(c)) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}
