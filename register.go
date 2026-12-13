package whatsmeow

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow/proto/waAdv"
	"go.mau.fi/whatsmeow/proto/waCompanionReg"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/proxydial"
	"golang.org/x/crypto/curve25519"
)

// CodeMethod is the delivery channel used for the registration code.
type CodeMethod string

const (
	CodeMethodSMS   CodeMethod = "sms"
	CodeMethodVoice CodeMethod = "voice"
	CodeMethodWAOld CodeMethod = "wa_old"
	CodeMethodFlash CodeMethod = "flash"
)

const (
	registrationEndpoint    = "https://v.whatsapp.net/v2"
	registrationStaticToken = "0a1mLfGUIBVrMKF1RdvLI5lkRBvof6vn0fD2QRSM"
	registrationVersion     = "2.26.39.75"
	registrationReleaseChan = "0"
	registrationServerUA    = "iOS"
)

// WhatsApp's static registration key (X25519). The payload is encrypted for it.
var registrationServerPublicKey = [32]byte{
	0x8e, 0x8c, 0x0f, 0x74, 0xc3, 0xeb, 0xc5, 0xd7, 0xa6, 0x86, 0x5c, 0x6c, 0x3c, 0x84, 0x38, 0x56,
	0xb0, 0x61, 0x21, 0xcc, 0xe8, 0xea, 0x77, 0x4d, 0x22, 0xfb, 0x6f, 0x12, 0x25, 0x12, 0x30, 0x2d,
}

// RegistrationOptions controls the Mobile API registration flow.
type RegistrationOptions struct {
	// Name is announced as the account's display name.
	Name string
	// Version overrides the WhatsApp version fetched from the App Store.
	Version string
	// OS is accepted for API parity; only "ios" is implemented for now.
	OS string
	// DeviceModel/DeviceOSVersion shape the User-Agent.
	DeviceModel     string
	DeviceOSVersion string
	// SimMCC/SimMNC override the country table (also WA_SIM_MCC/WA_SIM_MNC).
	SimMCC string
	SimMNC string
	// Method is the code method used by VerifyCode (flash handling).
	Method          CodeMethod
	FlashCodeLength int
	FlashFilter     string
	// SolveCaptcha is called when the server asks for a captcha.
	SolveCaptcha func(ctx context.Context, challenge RegistrationChallenge) (string, error)
	// TwoFactorPin is called when the account has two-step verification on.
	TwoFactorPin func(ctx context.Context) (string, error)
	HTTPClient   *http.Client
	// DisablePacing skips the small human-like delays (WA_REG_PACING=0 does too).
	DisablePacing bool
	// PendingStatePath, when set, persists the pre-registration device keys
	// before /code. A restarted process can then call VerifyCode with the same
	// path and reuse the code instead of losing the keys.
	PendingStatePath string
}

// RegistrationChallenge carries the captcha blobs the server returned.
type RegistrationChallenge struct {
	ImageBlob []byte
	AudioBlob []byte
	Raw       map[string]any
}

// RegistrationResult is the server's answer, normalized.
type RegistrationResult struct {
	Status               string
	Reason               string
	Login                string
	Pending              string
	CanonicalPhoneNumber string
	TypedPhoneNumber     string
	Raw                  map[string]any
}

// RegistrationError carries the HTTP status and the server's raw response.
type RegistrationError struct {
	StatusCode int
	Status     string
	Reason     string
	Message    string
	Raw        map[string]any
}

func (e *RegistrationError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = "registration failed"
	}
	if e.Status != "" || e.Reason != "" {
		return fmt.Sprintf("%s (status=%s reason=%s)", msg, e.Status, e.Reason)
	}
	return msg
}

type registrationContext struct {
	ctx            context.Context
	device         *store.Device
	opts           RegistrationOptions
	client         *http.Client
	phone          string
	meta           countryMeta
	version        string
	simMCC         string
	simMNC         string
	previousScreen string
}

// RequestSmsCode asks WhatsApp to send a code to the number. The same state
// (number + device keys) must be used by VerifyCode.
func RequestSmsCode(
	ctx context.Context,
	device *store.Device,
	phoneNumber string,
	method CodeMethod,
	opts *RegistrationOptions,
) (*RegistrationResult, error) {
	r, err := newRegistrationContext(ctx, device, phoneNumber, opts)
	if err != nil {
		return nil, err
	}
	return r.requestSmsCode(method)
}

// VerifyCode submits the OTP. On success the device is registered and its ID is
// set to the canonical number, ready for Client.Connect().
func VerifyCode(
	ctx context.Context,
	device *store.Device,
	phoneNumber, code string,
	opts *RegistrationOptions,
) (*RegistrationResult, error) {
	r, err := newRegistrationContext(ctx, device, phoneNumber, opts)
	if err != nil {
		return nil, err
	}
	return r.verifyCode(code)
}

// CheckIfRegistered performs the /exist probe (no code is sent).
func CheckIfRegistered(
	ctx context.Context,
	device *store.Device,
	phoneNumber string,
	opts *RegistrationOptions,
) (*RegistrationResult, error) {
	r, err := newRegistrationContext(ctx, device, phoneNumber, opts)
	if err != nil {
		return nil, err
	}
	raw, err := r.send("/exist", false, nil)
	if err != nil {
		return nil, err
	}
	return resultFromRaw(raw), nil
}

func newRegistrationContext(
	ctx context.Context,
	device *store.Device,
	phoneNumber string,
	opts *RegistrationOptions,
) (*registrationContext, error) {
	if device == nil {
		return nil, errors.New("registration: nil device")
	}
	if opts == nil {
		opts = &RegistrationOptions{}
	}
	if opts.PendingStatePath != "" && device.ID == nil {
		if state, err := LoadPendingRegistration(opts.PendingStatePath); err == nil && state != nil {
			typed := digitsOnly(phoneNumber)
			if typed != "" && state.PhoneNumber != "" && typed != state.PhoneNumber {
				return nil, fmt.Errorf("registration: pending keys belong to %s, not %s; remove %s to start over", state.PhoneNumber, typed, opts.PendingStatePath)
			}
			if err := state.Apply(device); err != nil {
				return nil, err
			}
			if strings.TrimSpace(phoneNumber) == "" {
				phoneNumber = state.PhoneNumber
			}
			if opts.Method == "" {
				opts.Method = state.Method
			}
			if opts.Name == "" {
				opts.Name = state.Name
			}
		}
	}
	if device.NoiseKey == nil || device.IdentityKey == nil || device.SignedPreKey == nil {
		return nil, errors.New("registration: device keys are incomplete (NoiseKey, IdentityKey and SignedPreKey are required)")
	}
	if device.NoiseKey.Pub == nil || device.IdentityKey.Pub == nil || device.SignedPreKey.Pub == nil {
		return nil, errors.New("registration: device public keys are incomplete")
	}
	if device.SignedPreKey.Signature == nil {
		return nil, errors.New("registration: signed pre-key has no signature")
	}

	phone := digitsOnly(phoneNumber)
	if len(phone) < 6 {
		return nil, errors.New("registration: invalid phone number")
	}

	if opts.OS != "" && !strings.EqualFold(opts.OS, "ios") {
		return nil, fmt.Errorf("registration: OS %q is not implemented; the Mobile API flow here is iOS-only", opts.OS)
	}

	applyRegistrationName(device, opts.Name)

	cc, _ := parseRegistrationPhone(phone)
	meta := getRegistrationCountryMeta(cc)
	simMCC := firstNonEmpty(opts.SimMCC, os.Getenv("WA_SIM_MCC"), meta.mcc)
	simMNC := firstNonEmpty(opts.SimMNC, os.Getenv("WA_SIM_MNC"), meta.mnc)

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	client = proxydial.HTTPClient(client)
	version, err := registrationVersionFor(ctx, client, opts.Version)
	if err != nil {
		return nil, err
	}
	// The Mobile API registration is the iOS build today; make the following
	// Connect announce the same platform and version.
	store.DeviceProps.PlatformType = waCompanionReg.DeviceProps_IOS_PHONE.Enum()
	if parts := strings.Split(version, "."); len(parts) >= 3 {
		if parsed, parseErr := store.ParseVersion(strings.Join(parts[:3], ".")); parseErr == nil {
			store.SetOSInfo("iOS", parsed)
		}
	}
	return &registrationContext{
		ctx:     ctx,
		device:  device,
		opts:    *opts,
		client:  client,
		phone:   phone,
		meta:    meta,
		version: version,
		simMCC:  simMCC,
		simMNC:  simMNC,
	}, nil
}

func (r *registrationContext) requestSmsCode(method CodeMethod) (*RegistrationResult, error) {
	if method == "" {
		method = CodeMethodSMS
	}
	if method == CodeMethodFlash {
		return nil, errors.New("registration: flash call is Android-only and is not implemented on the iOS flow")
	}

	fallback := CodeMethodSMS
	switch method {
	case CodeMethodSMS:
		fallback = CodeMethodWAOld
	case CodeMethodWAOld:
		fallback = CodeMethodSMS
	}

	if r.opts.PendingStatePath != "" {
		state := NewPendingRegistration(r.device, r.phone, method, r.opts.Name)
		if err := state.Save(r.opts.PendingStatePath); err != nil {
			return nil, fmt.Errorf("registration: saving pending state: %w", err)
		}
	}

	r.assertRegistrationKeys()
	r.pause("confirm_number")
	result, err := r.tryCodeMethod(method)
	if err != nil {
		return nil, err
	}
	if result != nil && result.Reason == "no_routes" {
		r.pause("switch_method")
		result, err = r.tryCodeMethod(fallback)
		if err != nil {
			return nil, err
		}
	}
	if result != nil && result.Reason == "no_routes" {
		return nil, &RegistrationError{
			StatusCode: 403,
			Status:     result.Status,
			Reason:     result.Reason,
			Message:    "registration blocked (no_routes): WhatsApp has no route to deliver the code; try another method or a residential IP",
			Raw:        result.Raw,
		}
	}
	return result, nil
}

func (r *registrationContext) tryCodeMethod(method CodeMethod) (*RegistrationResult, error) {
	var lastReason string
	for attempt := 1; attempt <= 2; attempt++ {
		extra := [][2]string{
			{"method", string(method)},
			{"sim_mcc", r.simMCC},
			{"sim_mnc", r.simMNC},
			{"jailbroken", "0"},
			{"cellular_strength", "1"},
		}
		r.sendFunnelLog("verify_"+string(method), "request_code", "request_code_attempt")
		raw, err := r.send("/code", true, extra)
		if err != nil {
			return nil, err
		}
		result := resultFromRaw(raw)
		reason := strings.ToLower(result.Reason)
		if reason == "" {
			reason = strings.ToLower(result.Status)
		}

		switch {
		case isRegistrationSuccess(result.Status):
			r.sendFunnelLog("verify_"+string(method), "request_code", "request_code_success")
			return result, nil
		case reason == "no_routes":
			return result, nil
		case strings.Contains(reason, "too_recent"), strings.Contains(reason, "too_many"):
			return nil, &RegistrationError{
				StatusCode: 429,
				Status:     result.Status,
				Reason:     result.Reason,
				Message:    "code already sent recently; check the phone or wait a few minutes",
				Raw:        result.Raw,
			}
		case raw["custom_block_screen"] != nil:
			return nil, &RegistrationError{
				StatusCode: 403,
				Status:     result.Status,
				Reason:     result.Reason,
				Message:    "WhatsApp security block on this number/IP",
				Raw:        result.Raw,
			}
		case reason == lastReason:
			return nil, &RegistrationError{
				StatusCode: 502,
				Status:     result.Status,
				Reason:     result.Reason,
				Message:    fmt.Sprintf("registration error (%s): %s", method, reason),
				Raw:        result.Raw,
			}
		}
		lastReason = reason
		r.pause("retry_code")
	}
	return nil, &RegistrationError{StatusCode: 502, Message: "registration: giving up after 2 attempts"}
}

func (r *registrationContext) verifyCode(code string) (*RegistrationResult, error) {
	method := r.opts.Method
	if method == "" {
		method = CodeMethodSMS
	}
	normalized := normalizeCode(code)
	if method == CodeMethodFlash {
		normalized = flashCode(normalized, r.opts)
	}

	extra := [][2]string{
		{"code", normalized},
		{"sim_operator_name", ""},
		{"passkey_login_status", "not_attempted"},
		{"network_operator_name", ""},
		{"entered", "1"},
		{"has_play_store", "true"},
		{"entrypoint", "suma"},
	}

	raw, err := r.send("/register", true, extra)
	if err != nil {
		return nil, err
	}
	result := resultFromRaw(raw)

	if isRegistrationSuccess(result.Status) {
		if err := r.finish(result); err != nil {
			return nil, err
		}
		return result, nil
	}

	if challenge := challengeFromRaw(raw); challenge != nil {
		result, err = r.solveChallenge(challenge)
		if err != nil {
			return nil, err
		}
		if err := r.finish(result); err != nil {
			return nil, err
		}
		return result, nil
	}

	if isTwoFactorRequired(result) {
		result, err = r.submitTwoFactorPin()
		if err != nil {
			return nil, err
		}
		if err := r.finish(result); err != nil {
			return nil, err
		}
		return result, nil
	}

	reason := strings.ToLower(result.Reason)
	switch {
	case reason == "missing":
		return nil, &RegistrationError{StatusCode: 410, Status: result.Status, Reason: result.Reason, Message: "code expired or already used; request a new code", Raw: result.Raw}
	case strings.Contains(reason, "bad_code"), strings.Contains(reason, "code_invalid"), strings.Contains(reason, "wrong"):
		return nil, &RegistrationError{StatusCode: 401, Status: result.Status, Reason: result.Reason, Message: "wrong code entered", Raw: result.Raw}
	case strings.Contains(reason, "too_many"):
		return nil, &RegistrationError{StatusCode: 429, Status: result.Status, Reason: result.Reason, Message: "too many wrong attempts; wait and request a new code", Raw: result.Raw}
	case strings.Contains(reason, "device_confirm"), strings.Contains(reason, "second_code"):
		return nil, &RegistrationError{StatusCode: 409, Status: result.Status, Reason: result.Reason, Message: "WhatsApp wants this account confirmed on the existing device or a second code; wait the sms_wait, request a new code and submit it (the first code is not enough)", Raw: result.Raw}
	}
	return nil, &RegistrationError{
		StatusCode: 400,
		Status:     result.Status,
		Reason:     result.Reason,
		Message:    "verification failed: " + firstNonEmpty(result.Reason, result.Status, "unknown reason"),
		Raw:        result.Raw,
	}
}

func (r *registrationContext) solveChallenge(initial *RegistrationChallenge) (*RegistrationResult, error) {
	challenge := initial
	for {
		if r.opts.SolveCaptcha == nil {
			return nil, &RegistrationError{StatusCode: 403, Message: "registration needs a CAPTCHA, and SolveCaptcha was not provided", Raw: challenge.Raw}
		}
		answer, err := r.opts.SolveCaptcha(r.ctx, *challenge)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(answer) == "" {
			return nil, &RegistrationError{StatusCode: 403, Message: "registration needs a CAPTCHA, and SolveCaptcha returned nothing", Raw: challenge.Raw}
		}

		raw, err := r.send("/challenge", true, [][2]string{{"code", normalizeCode(answer)}})
		if err != nil {
			return nil, err
		}
		result := resultFromRaw(raw)
		if isRegistrationSuccess(result.Status) {
			return result, nil
		}
		if next := challengeFromRaw(raw); next != nil {
			challenge = next
			continue
		}
		if isTwoFactorRequired(result) {
			return r.submitTwoFactorPin()
		}
		return nil, &RegistrationError{StatusCode: 403, Status: result.Status, Reason: result.Reason, Message: "registration CAPTCHA refused", Raw: result.Raw}
	}
}

func (r *registrationContext) submitTwoFactorPin() (*RegistrationResult, error) {
	if r.opts.TwoFactorPin == nil {
		return nil, &RegistrationError{StatusCode: 401, Message: "account has two-step verification on, and TwoFactorPin was not provided"}
	}
	pin, err := r.opts.TwoFactorPin(r.ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pin) == "" {
		return nil, &RegistrationError{StatusCode: 401, Message: "account has two-step verification on, and TwoFactorPin returned nothing"}
	}
	raw, err := r.send("/security", true, [][2]string{{"code", normalizeCode(pin)}})
	if err != nil {
		return nil, err
	}
	result := resultFromRaw(raw)
	if isRegistrationSuccess(result.Status) {
		return result, nil
	}
	return nil, &RegistrationError{StatusCode: 401, Status: result.Status, Reason: result.Reason, Message: "two-step verification PIN refused", Raw: result.Raw}
}

func (r *registrationContext) finish(result *RegistrationResult) error {
	canonical := digitsOnly(result.Login)
	if canonical == "" {
		canonical = r.phone
	}
	if canonical != r.phone {
		result.TypedPhoneNumber = r.phone
		result.CanonicalPhoneNumber = canonical
		r.phone = canonical
	}
	jid := types.NewJID(canonical, types.DefaultUserServer)
	r.device.ID = &jid
	if r.opts.Name != "" {
		applyRegistrationName(r.device, r.opts.Name)
	}
	if r.device.Account == nil {
		// The real identity arrives in the <success> node after connecting.
		r.device.Account = emptyDeviceIdentity()
	}
	if r.device.Container != nil {
		if err := r.device.Save(r.ctx); err != nil {
			return fmt.Errorf("registration: saving device: %w", err)
		}
	}
	if r.opts.PendingStatePath != "" {
		RemovePendingRegistration(r.opts.PendingStatePath)
	}
	return nil
}

// ─── Payload / HTTP ─────────────────────────────────────────────────────────

func (r *registrationContext) send(path string, useToken bool, extra [][2]string) (map[string]any, error) {
	return r.sendRaw(path, r.buildForm(useToken, extra))
}

// assertRegistrationKeys runs the same preflight the native client does before
// /code: the pre-number funnel event, /exist, and the enter-number event. The
// server uses that exchange to file the number (and its canonical form) before
// a code can be routed.
func (r *registrationContext) assertRegistrationKeys() {
	r.sendPrePnFunnelLog("session_start", "registration_session_start")
	r.pause("enter_number")
	r.sendFunnelLog("enter_number", "exist_check", "exist_attempt")

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			r.pause("retry_code")
		}
		raw, err := r.send("/exist", false, nil)
		if err != nil {
			return
		}
		if stringValue(raw["reason"]) == "incorrect" {
			r.sendFunnelLog("enter_number", "exist_check", "exist_success")
			return
		}
		if attempt == 1 {
			r.sendFunnelLog("enter_number", "exist_check", "exist_success")
			return
		}
	}
	r.sendFunnelLog("enter_number", "exist_check", "exist_failure")
}

func (r *registrationContext) funnelEnabled() bool {
	return os.Getenv("WA_FUNNEL_LOG") != "0"
}

func (r *registrationContext) sendPrePnFunnelLog(actionTaken, eventName string) {
	if !r.funnelEnabled() {
		return
	}
	form := r.buildFormFromPairs([][2]string{
		{"lg", "en"},
		{"lc", "US"},
		{"expid", base64URLNoPad(r.derived("deviceId", 16))},
		{"fdid", r.fdid()},
		{"id", urlHex(r.derived("identityId", 16))},
		{"current_screen", "enter_number"},
		{"previous_screen", ""},
		{"action_taken", actionTaken},
		{"event_name", eventName},
	})
	_, _ = r.sendRaw("/pre_pn_client_log", form)
}

func (r *registrationContext) sendFunnelLog(currentScreen, actionTaken, eventName string) {
	if !r.funnelEnabled() {
		return
	}
	cc, national := parseRegistrationPhone(r.phone)
	form := r.buildFormFromPairs([][2]string{
		{"cc", cc},
		{"in", national},
		{"lg", "en"},
		{"lc", "US"},
		{"expid", base64URLNoPad(r.derived("deviceId", 16))},
		{"fdid", r.fdid()},
		{"id", urlHex(r.derived("identityId", 16))},
		{"current_screen", currentScreen},
		{"previous_screen", r.previousScreen},
		{"action_taken", actionTaken},
		{"event_name", eventName},
	})
	_, _ = r.sendRaw("/client_log", form)
	r.previousScreen = currentScreen
}

func (r *registrationContext) buildFormFromPairs(pairs [][2]string) string {
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, pair[0]+"="+pair[1])
	}
	return strings.Join(parts, "&")
}

func (r *registrationContext) sendRaw(path, plaintext string) (map[string]any, error) {
	encoded, err := encryptRegistrationPayload(plaintext)
	if err != nil {
		return nil, err
	}
	body := "ENC=" + encoded

	req, err := http.NewRequestWithContext(r.ctx, http.MethodPost, registrationEndpoint+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", r.userAgent())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registration: %s: %w", path, err)
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("registration: reading %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &RegistrationError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("registration: HTTP %d on %s: %s", resp.StatusCode, path, string(rawBody)),
		}
	}
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("registration: invalid JSON on %s: %w", path, err)
	}
	return raw, nil
}

func (r *registrationContext) buildForm(useToken bool, extra [][2]string) string {
	cc, national := parseRegistrationPhone(r.phone)
	pairs := [][2]string{
		{"cc", cc},
		{"in", national},
		{"rc", registrationReleaseChan},
		{"lg", r.meta.language},
		{"lc", r.meta.country},
		{"authkey", base64URLNoPad(r.device.NoiseKey.Pub[:])},
		{"e_regid", base64URLNoPad(uintBytes(uint64(r.device.RegistrationID), 4))},
		{"e_keytype", base64URLNoPad([]byte{0x05})},
		{"e_ident", base64URLNoPad(r.device.IdentityKey.Pub[:])},
		{"e_skey_id", base64URLNoPad(uintBytes(uint64(r.device.SignedPreKey.KeyID), 3))},
		{"e_skey_val", base64URLNoPad(r.device.SignedPreKey.Pub[:])},
		{"e_skey_sig", base64URLNoPad(r.device.SignedPreKey.Signature[:])},
		{"fdid", r.fdid()},
		{"expid", base64URLNoPad(r.derived("deviceId", 16))},
		{"id", urlHex(r.derived("identityId", 16))},
		{"access_session_id", base64URLNoPad(r.derived("accessSessionId", 16))},
	}
	if useToken {
		pairs = append(pairs, [2]string{"token", r.token(national)})
	}
	pairs = append(pairs, extra...)

	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, pair[0]+"="+pair[1])
	}
	return strings.Join(parts, "&")
}

func registrationDerived(device *store.Device, label string, size int) []byte {
	seed := append([]byte(nil), device.IdentityKey.Pub[:]...)
	sum := sha256.Sum256(append(seed, []byte(label)...))
	return sum[:size]
}

func registrationFDID(device *store.Device) string {
	id := registrationDerived(device, "fdid", 16)
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%X-%X-%X-%X-%X", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]))
}

func (r *registrationContext) derived(label string, size int) []byte {
	return registrationDerived(r.device, label, size)
}

func (r *registrationContext) fdid() string {
	return registrationFDID(r.device)
}

func (r *registrationContext) token(national string) string {
	versionHash := md5.Sum([]byte(r.version))
	return fmt.Sprintf("%x", md5.Sum([]byte(registrationStaticToken+hex.EncodeToString(versionHash[:])+national)))
}

func (r *registrationContext) userAgent() string {
	model := firstNonEmpty(r.opts.DeviceModel, "iPhone 15 Pro")
	osVersion := firstNonEmpty(r.opts.DeviceOSVersion, "17.4.1")
	return fmt.Sprintf("WhatsApp/%s %s/%s Device/%s", r.version, registrationServerUA, osVersion, model)
}

func encryptRegistrationPayload(plaintext string) (string, error) {
	var private [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		return "", err
	}
	var public [32]byte
	curve25519.ScalarBaseMult(&public, &private)
	shared, err := curve25519.X25519(private[:], registrationServerPublicKey[:])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(shared)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	payload := append(public[:], sealed...)
	return base64.URLEncoding.EncodeToString(payload), nil
}

// ─── Version ────────────────────────────────────────────────────────────────

var iosVersionCache struct {
	sync.Mutex
	value string
	at    time.Time
}

// The App Store reports the new "26.47.74" form; the registration protocol
// still uses the "2.26.47.74" string the static token is derived from.
func normalizeIosVersion(version string) string {
	version = strings.TrimSpace(version)
	if version == "" || strings.HasPrefix(version, "2.") {
		return version
	}
	return "2." + version
}

func registrationVersionFor(ctx context.Context, client *http.Client, override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return normalizeIosVersion(override), nil
	}
	iosVersionCache.Lock()
	defer iosVersionCache.Unlock()
	if iosVersionCache.value != "" && time.Since(iosVersionCache.at) < 6*time.Hour {
		return iosVersionCache.value, nil
	}
	version := fetchIosVersion(ctx, client)
	iosVersionCache.value = version
	iosVersionCache.at = time.Now()
	return version, nil
}

// ApplyMobileProfile points the global device props at the iOS app profile used
// by the Mobile API, so a primary device announces the same platform and
// version it registered with. version may be empty to look up the App Store.
func ApplyMobileProfile(ctx context.Context, version string) error {
	client := proxydial.HTTPClient(&http.Client{Timeout: 10 * time.Second})
	resolved, err := registrationVersionFor(ctx, client, version)
	if err != nil {
		return err
	}
	store.DeviceProps.PlatformType = waCompanionReg.DeviceProps_IOS_PHONE.Enum()
	parts := strings.Split(resolved, ".")
	if len(parts) >= 3 {
		if parsed, parseErr := store.ParseVersion(strings.Join(parts[:3], ".")); parseErr == nil {
			store.SetOSInfo("iOS", parsed)
		}
	}
	return nil
}

// emptyDeviceIdentity is the placeholder stored for a primary (SMS-registered)
// device, which never receives an ADVSignedDeviceIdentity. The store schema
// makes the account columns NOT NULL with fixed signature lengths, so the
// placeholder must be non-nil and sized, not a zero-value message.
func emptyDeviceIdentity() *waAdv.ADVSignedDeviceIdentity {
	return &waAdv.ADVSignedDeviceIdentity{
		Details:             []byte{},
		AccountSignature:    make([]byte, 64),
		AccountSignatureKey: make([]byte, 32),
		DeviceSignature:     make([]byte, 64),
	}
}

func fetchIosVersion(ctx context.Context, client *http.Client) string {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		"https://itunes.apple.com/lookup?bundleId=net.whatsapp.WhatsApp&country=us", nil)
	if err != nil {
		return registrationVersion
	}
	resp, err := client.Do(req)
	if err != nil {
		return registrationVersion
	}
	defer resp.Body.Close()
	var data struct {
		Results []struct {
			Version string `json:"version"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data); err != nil {
		return registrationVersion
	}
	if len(data.Results) > 0 && strings.TrimSpace(data.Results[0].Version) != "" {
		return normalizeIosVersion(data.Results[0].Version)
	}
	return registrationVersion
}

// ─── Helpers ────────────────────────────────────────────────────────────────

func resultFromRaw(raw map[string]any) *RegistrationResult {
	return &RegistrationResult{
		Status:  stringValue(raw["status"]),
		Reason:  stringValue(raw["reason"]),
		Login:   stringValue(raw["login"]),
		Pending: stringValue(raw["pending"]),
		Raw:     raw,
	}
}

func challengeFromRaw(raw map[string]any) *RegistrationChallenge {
	image := decodeBase64Loose(stringValue(raw["image_blob"]))
	audio := decodeBase64Loose(stringValue(raw["audio_blob"]))
	if len(image) == 0 && len(audio) == 0 {
		return nil
	}
	return &RegistrationChallenge{ImageBlob: image, AudioBlob: audio, Raw: raw}
}

func isTwoFactorRequired(result *RegistrationResult) bool {
	switch strings.ToLower(result.Reason) {
	case "2fa_required", "security_code", "two_factor_required":
		return true
	}
	return false
}

func isRegistrationSuccess(status string) bool {
	switch strings.ToLower(status) {
	case "ok", "sent", "verified":
		return true
	}
	return false
}

func (r *registrationContext) pause(kind string) {
	if r.opts.DisablePacing || os.Getenv("WA_REG_PACING") == "0" {
		return
	}
	min, max := 1200, 3600
	switch kind {
	case "retry_code":
		min, max = 2800, 7500
	case "switch_method":
		min, max = 2000, 5000
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return
	}
	delay := min + int(binary.BigEndian.Uint16(b[:]))%(max-min)
	select {
	case <-time.After(time.Duration(delay) * time.Millisecond):
	case <-r.ctx.Done():
	}
}

func applyRegistrationName(device *store.Device, name string) {
	name = strings.Join(strings.Fields(name), " ")
	if len(name) > 25 {
		name = strings.TrimSpace(name[:25])
	}
	if name != "" {
		device.PushName = name
	}
}

func normalizeCode(code string) string {
	var out strings.Builder
	for _, char := range code {
		if char >= '0' && char <= '9' {
			out.WriteRune(char)
		}
	}
	return out.String()
}

func flashCode(code string, opts RegistrationOptions) string {
	want := opts.FlashCodeLength
	if want <= 0 {
		want = 6
	}
	if len(code) > want {
		return code[len(code)-want:]
	}
	return code
}

func digitsOnly(value string) string {
	var out strings.Builder
	for _, char := range value {
		if char >= '0' && char <= '9' {
			out.WriteRune(char)
		}
	}
	return out.String()
}

func base64URLNoPad(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func urlHex(value []byte) string {
	var out strings.Builder
	for _, b := range value {
		fmt.Fprintf(&out, "%%%02X", b)
	}
	return out.String()
}

func uintBytes(value uint64, size int) []byte {
	out := make([]byte, size)
	for i := size - 1; i >= 0; i-- {
		out[i] = byte(value)
		value >>= 8
	}
	return out
}

func stringValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprint(typed)
	}
}

func decodeBase64Loose(value string) []byte {
	if value == "" {
		return nil
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
