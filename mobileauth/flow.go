package mobileauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// RegistrationError is a refused or failed registration step, carrying the
// server's reason and any canonical-number hint.
type RegistrationError struct {
	StatusCode           int
	Reason               string
	Pending              string
	CanonicalPhoneNumber string
	Raw                  map[string]any
	Message              string
}

func (e *RegistrationError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("mobileauth: registration failed (%s)", e.Reason)
}

// NumberStatus is the answer to "is this number on WhatsApp?".
type NumberStatus struct {
	Active *bool  `json:"active"`
	Usable *bool  `json:"usable"`
	Status string `json:"status"`
	Note   string `json:"note"`
}

func boolPtr(v bool) *bool { return &v }

// VerifyOptions callbacks mirror the reference's verifyCode opts.
type VerifyOptions struct {
	Method       string
	Name         string
	SolveCaptcha func(ctx context.Context, image, audio []byte, raw map[string]any) (string, error)
	TwoFactorPin func(ctx context.Context) (string, error)
	FlashFilter  string
	FlashCodeLen int
}

// currentScreen is verify_<method> after a request, else enter_number.
func (c *Client) currentScreen() string {
	if c.lastRequested != "" {
		return "verify_" + c.lastRequested
	}
	if c.State.CodeMethod != "" {
		return "verify_" + c.State.CodeMethod
	}
	return "enter_number"
}

func (c *Client) send(ctx context.Context, path, plain string) (map[string]any, error) {
	body, err := BuildEncrypted(plain)
	if err != nil {
		return nil, err
	}
	mirror := ""
	if c.State.android() && (path == "/code" || path == "/register") {
		mirror = plain
	}
	c.log("→ %s (%d bytes)", path, len(body))
	result, err := c.post(ctx, path, body, mirror)
	if err != nil {
		return nil, err
	}
	c.log("← %s status=%s reason=%s", path, stringField(result, "status"), stringField(result, "reason"))
	return result, nil
}

func (c *Client) sendFunnel(ctx context.Context, _previous, screen, action, event string) {
	if !c.funnelEnabled() {
		return
	}
	if _, err := c.send(ctx, "/client_log", c.State.FunnelBody(screen, c.previousScreen, action, event)); err != nil {
		c.log("funnel %s/%s failed: %v", screen, action, err)
	}
	c.previousScreen = screen
}

func (c *Client) sendPrePn(ctx context.Context) {
	if !c.funnelEnabled() {
		return
	}
	if _, err := c.send(ctx, "/pre_pn_client_log", c.State.BuildPrePnBody()); err != nil {
		c.log("pre-pn funnel failed: %v", err)
	}
}

// CheckNumberStatus mirrors the reference probe: /exist, then /code wa_old,
// then /code sms.
func (c *Client) CheckNumberStatus(ctx context.Context) (*NumberStatus, error) {
	tryCode := func(method string) map[string]any {
		plain, err := c.State.BuildPayload("/code", true, c.State.requestVerificationCodeParams(method, 1))
		if err != nil {
			return nil
		}
		result, err := c.send(ctx, "/code", plain)
		if err != nil {
			return nil
		}
		return result
	}
	blocked := &NumberStatus{Active: boolPtr(true), Usable: boolPtr(false), Status: "registered_blocked",
		Note: "Number is active on WhatsApp but blocked from third-party clients."}
	cooldown := &NumberStatus{Active: nil, Usable: nil, Status: "cooldown",
		Note: "A verification code was recently sent. Wait 1-2 minutes and try again."}

	if plain, err := c.State.BuildPayload("/exist", false, nil); err == nil {
		if r, err := c.send(ctx, "/exist", plain); err == nil {
			if stringField(r, "status") == "ok" {
				return &NumberStatus{Active: boolPtr(true), Usable: boolPtr(true), Status: "registered",
					Note: "Number is registered on WhatsApp."}, nil
			}
			if boolField(r, "custom_block_screen") {
				return blocked, nil
			}
		}
	}

	if r := tryCode("wa_old"); r != nil {
		status, reason := stringField(r, "status"), stringField(r, "reason")
		if status == "sent" || status == "ok" {
			return &NumberStatus{Active: boolPtr(true), Usable: boolPtr(true), Status: "registered",
				Note: "Number is active on WhatsApp. Verification code delivered via WhatsApp."}, nil
		}
		if boolField(r, "custom_block_screen") || (status == "fail" && boolField(r, "custom_block_screen")) {
			return blocked, nil
		}
		if isCooldownReason(reason, status) {
			return cooldown, nil
		}
	}

	if r := tryCode("sms"); r != nil {
		status, reason := stringField(r, "status"), stringField(r, "reason")
		if status == "sent" || status == "ok" {
			return &NumberStatus{Active: boolPtr(false), Usable: boolPtr(true), Status: "not_registered",
				Note: "Number is NOT on WhatsApp. It can be registered. Verification SMS was sent."}, nil
		}
		if boolField(r, "custom_block_screen") {
			return blocked, nil
		}
		if isCooldownReason(reason, status) {
			return cooldown, nil
		}
	}

	return &NumberStatus{Active: nil, Usable: nil, Status: "unknown",
		Note: "Could not determine status. Possible datacenter IP restriction. Try a residential proxy."}, nil
}

// AssertRegistrationKeys performs up to two /exist attempts. true means the
// keys are fresh and registration can proceed.
func (c *Client) AssertRegistrationKeys(ctx context.Context) (bool, error) {
	c.sendPrePn(ctx)
	if err := c.humanPause(ctx, "enter_number"); err != nil {
		return false, err
	}
	c.sendFunnel(ctx, "", "enter_number", "exist_check", "exist_attempt")

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if err := c.humanPause(ctx, "retry_code"); err != nil {
				return false, err
			}
		}
		plain, err := c.State.BuildPayload("/exist", false, nil)
		if err != nil {
			return false, err
		}
		result, err := c.send(ctx, "/exist", plain)
		if err != nil {
			// Network error = treat keys as fresh.
			return true, nil
		}
		if stringField(result, "reason") == "incorrect" {
			c.sendFunnel(ctx, "enter_number", "enter_number", "exist_check", "exist_success")
			return true, nil
		}
		status := stringField(result, "status")
		if attempt == 1 && status != "" && status != "ok" {
			c.sendFunnel(ctx, "enter_number", "enter_number", "exist_check", "exist_success")
			return true, nil
		}
	}

	c.sendFunnel(ctx, "enter_number", "enter_number", "exist_check", "exist_failure")
	return false, nil
}

// maxCodeRequestAttempts caps a server that answers a different reason each time.
const maxCodeRequestAttempts = 5

// RequestCode requests a verification code by method, with the reference's
// no_routes fallback and retry cap.
func (c *Client) RequestCode(ctx context.Context, method string) (map[string]any, error) {
	if method == "" {
		method = "sms"
	}
	if method == "flash" && !c.State.android() {
		return nil, &RegistrationError{StatusCode: 405, Reason: "flash_ios",
			Message: "Flash call verification is Android-only."}
	}
	fallbackMethod := "sms"
	if method == "wa_old" {
		fallbackMethod = "sms"
	} else if method == "sms" {
		fallbackMethod = "wa_old"
	}

	run := func(m string) (map[string]any, error) {
		lastReason := "\x00"
		attemptNum := 1
		if err := c.humanPause(ctx, "confirm_number"); err != nil {
			return nil, err
		}
		for {
			extra := c.State.requestVerificationCodeParams(m, attemptNum)
			c.lastRequested = m
			screen := c.currentScreen()
			c.sendFunnel(ctx, "", screen, "request_code", "request_code_attempt")

			plain, err := c.State.BuildPayload("/code", true, extra)
			if err != nil {
				return nil, err
			}
			result, err := c.send(ctx, "/code", plain)
			if err != nil {
				return nil, err
			}

			status, reason := stringField(result, "status"), stringField(result, "reason")
			if status == "ok" || status == "sent" {
				c.State.CodeMethod = m
				c.saveFlashResult(m, result)
				c.sendFunnel(ctx, "", screen, "request_code", "request_code_success")
				return result, nil
			}
			if isCooldownReason(reason, status) {
				wait := waitHint(result, m)
				return nil, &RegistrationError{
					StatusCode: 429,
					Reason:     reason,
					Raw:        result,
					Message:    fmt.Sprintf("code already sent recently (%s)", reason),
					Pending:    fmt.Sprintf("%ds", wait),
				}
			}
			if isNoRoutes(reason, status) {
				return map[string]any{"_noRoutes": true, "method": m}, nil
			}
			if boolField(result, "custom_block_screen") {
				return nil, &RegistrationError{StatusCode: 403, Reason: reason, Raw: result,
					Message: "WhatsApp security block"}
			}
			if reason == lastReason {
				return nil, &RegistrationError{StatusCode: 502, Reason: reason, Raw: result,
					Message: fmt.Sprintf("Registration error (%s): %s", m, reason)}
			}
			lastReason = reason
			attemptNum++
			if attemptNum > maxCodeRequestAttempts {
				return nil, &RegistrationError{StatusCode: 502, Reason: reason, Raw: result,
					Message: fmt.Sprintf("Registration error (%s): giving up after %d attempts", m, maxCodeRequestAttempts)}
			}
			if err := c.humanPause(ctx, "retry_code"); err != nil {
				return nil, err
			}
		}
	}

	result, err := run(method)
	if err != nil {
		return nil, err
	}
	if _, ok := result["_noRoutes"]; ok {
		if err := c.humanPause(ctx, "switch_method"); err != nil {
			return nil, err
		}
		result, err = run(fallbackMethod)
		if err != nil {
			return nil, err
		}
		if _, stillNoRoutes := result["_noRoutes"]; stillNoRoutes {
			return nil, &RegistrationError{StatusCode: 403,
				Reason:  "no_routes",
				Raw:     result,
				Message: fmt.Sprintf("Registration blocked (no_routes) — tried %s, then %s", method, fallbackMethod)}
		}
	}
	return result, nil
}

func (c *Client) saveFlashResult(method string, result map[string]any) {
	if method != "flash" {
		return
	}
	c.State.FlashCLIFilter = stringField(result, "cli_filter")
	c.State.FlashCLIPrefix = stringField(result, "cli_prefix")
	c.State.FlashCLICC = stringField(result, "cli_cc")
	c.State.FlashCodeLen = int(numberField(result, "length"))
	c.State.FlashTimeout = int(numberField(result, "flash_timeout"))
}

// VerifyCode submits the OTP/PIN and follows captcha and two-factor gates.
func (c *Client) VerifyCode(ctx context.Context, code string, opts VerifyOptions) (map[string]any, error) {
	if opts.Name != "" {
		c.applyName(opts.Name)
	}
	pendingMethod := opts.Method
	if pendingMethod == "" {
		pendingMethod = c.State.CodeMethod
	}
	normalized := codeForSubmission(c.State, code, pendingMethod, opts)
	screen := c.currentScreen()
	c.sendFunnel(ctx, "", screen, "submit_code", "submit_code_attempt")

	plain, err := c.State.BuildPayload("/register", !c.State.android(), c.State.RegisterExtra(normalized))
	if err != nil {
		return nil, err
	}
	result, err := c.send(ctx, "/register", plain)
	if err != nil {
		return nil, err
	}

	status, reason := stringField(result, "status"), stringField(result, "reason")
	if isSuccessStatus(status) {
		c.sendFunnel(ctx, screen, "account_verification_complete", "submit_code", "submit_code_success")
		return c.adoptCanonicalNumber(result), nil
	}
	if hasChallenge(result) {
		return c.handleChallenge(ctx, result, opts)
	}
	if is2FARequired(result) {
		return c.handle2FA(ctx, opts)
	}

	switch {
	case reason == "missing":
		return nil, &RegistrationError{StatusCode: 410, Reason: reason, Raw: result,
			Message: "Verification failed: code expired or already used."}
	case strings.Contains(reason, "bad_code") || strings.Contains(reason, "code_invalid") || strings.Contains(reason, "wrong"):
		return nil, &RegistrationError{StatusCode: 401, Reason: reason, Raw: result,
			Message: "Verification failed: wrong code entered."}
	case strings.Contains(reason, "too_many"):
		return nil, &RegistrationError{StatusCode: 429, Reason: reason, Raw: result,
			Message: "Verification failed: too many wrong attempts."}
	}
	canonical := digitsOnly(stringField(result, "login"))
	pending := stringField(result, "pending")
	if pending == "app_store_age" || reason == "consent" {
		return nil, &RegistrationError{StatusCode: 403, Reason: reason, Pending: pending,
			CanonicalPhoneNumber: canonical, Raw: result,
			Message: "Verification failed: WhatsApp wants an age-consent signal."}
	}
	return nil, &RegistrationError{StatusCode: 400, Reason: reason, Raw: result,
		Message: fmt.Sprintf("Verification failed: %s", reason)}
}

// SubmitTwoFactor sends the account's two-step PIN after a separate prompt.
func (c *Client) SubmitTwoFactor(ctx context.Context, pin string) (map[string]any, error) {
	c.sendFunnel(ctx, "verify_twofac", "verify_twofac", "twofac_submitted", "twofac_submitted")
	plain, err := c.State.BuildPayload("/security", true, pairs("code", normalizeCode(pin)))
	if err != nil {
		return nil, err
	}
	response, err := c.send(ctx, "/security", plain)
	if err != nil {
		return nil, err
	}
	if isSuccessStatus(stringField(response, "status")) {
		c.sendFunnel(ctx, "verify_twofac", "account_verification_complete", "twofac_submitted", "twofac_success")
		return c.adoptCanonicalNumber(response), nil
	}
	return nil, &RegistrationError{StatusCode: 401, Reason: stringField(response, "reason"), Raw: response,
		Message: "Two-step verification PIN refused."}
}

func hasChallenge(result map[string]any) bool {
	image := stringField(result, "image_blob")
	audio := stringField(result, "audio_blob")
	return image != "" || audio != ""
}

func is2FARequired(result map[string]any) bool {
	reason := strings.ToLower(stringField(result, "reason"))
	return reason == "2fa_required" || reason == "security_code" || reason == "two_factor_required"
}

func (c *Client) handleChallenge(ctx context.Context, initial map[string]any, opts VerifyOptions) (map[string]any, error) {
	screen := c.currentScreen()
	c.sendFunnel(ctx, screen, screen, "challenge_shown", "captcha_shown")

	response := initial
	for {
		image := decodeOrNil(stringField(response, "image_blob"))
		audio := decodeOrNil(stringField(response, "audio_blob"))
		var answer string
		if opts.SolveCaptcha != nil {
			var err error
			answer, err = opts.SolveCaptcha(ctx, image, audio, response)
			if err != nil {
				return nil, err
			}
		}
		if answer == "" {
			c.sendFunnel(ctx, screen, screen, "challenge_abandoned", "captcha_abandoned")
			return nil, &RegistrationError{StatusCode: 403, Reason: "captcha_required", Raw: response,
				Message: "Registration needs a CAPTCHA solved, and no solveCaptcha handler answered."}
		}
		c.sendFunnel(ctx, screen, screen, "challenge_submitted", "captcha_submitted")
		plain, err := c.State.BuildPayload("/challenge", true, pairs("code", normalizeCode(answer)))
		if err != nil {
			return nil, err
		}
		response, err = c.send(ctx, "/challenge", plain)
		if err != nil {
			return nil, err
		}
		if isSuccessStatus(stringField(response, "status")) {
			c.sendFunnel(ctx, screen, "account_verification_complete", "challenge_submitted", "captcha_success")
			return c.adoptCanonicalNumber(response), nil
		}
		if hasChallenge(response) {
			c.sendFunnel(ctx, screen, screen, "challenge_retry", "captcha_retry")
			continue
		}
		if is2FARequired(response) {
			return c.handle2FA(ctx, opts)
		}
		reason := stringField(response, "reason")
		return nil, &RegistrationError{StatusCode: 403, Reason: reason, Raw: response,
			Message: fmt.Sprintf("Registration CAPTCHA refused: %s", reason)}
	}
}

func (c *Client) handle2FA(ctx context.Context, opts VerifyOptions) (map[string]any, error) {
	c.sendFunnel(ctx, "verify_twofac", "verify_twofac", "twofac_shown", "twofac_prompt_shown")
	var pin string
	if opts.TwoFactorPin != nil {
		var err error
		pin, err = opts.TwoFactorPin(ctx)
		if err != nil {
			return nil, err
		}
	}
	if pin == "" {
		c.sendFunnel(ctx, "verify_twofac", "verify_twofac", "twofac_abandoned", "twofac_abandoned")
		return nil, &RegistrationError{StatusCode: 401, Reason: "two_factor_required",
			Message: "This number has two-step verification switched on and the registration needs its PIN."}
	}
	c.sendFunnel(ctx, "verify_twofac", "verify_twofac", "twofac_submitted", "twofac_submitted")
	plain, err := c.State.BuildPayload("/security", true, pairs("code", normalizeCode(pin)))
	if err != nil {
		return nil, err
	}
	response, err := c.send(ctx, "/security", plain)
	if err != nil {
		return nil, err
	}
	if isSuccessStatus(stringField(response, "status")) {
		c.sendFunnel(ctx, "verify_twofac", "account_verification_complete", "twofac_submitted", "twofac_success")
		return c.adoptCanonicalNumber(response), nil
	}
	return nil, &RegistrationError{StatusCode: 401, Reason: stringField(response, "reason"), Raw: response,
		Message: "Two-step verification PIN refused."}
}

func (c *Client) adoptCanonicalNumber(result map[string]any) map[string]any {
	canonical := digitsOnly(stringField(result, "login"))
	if canonical != "" && canonical != c.State.PhoneNumber {
		result["canonicalPhoneNumber"] = canonical
		result["typedPhoneNumber"] = c.State.PhoneNumber
		c.State.PhoneNumber = canonical
	}
	return result
}

func (c *Client) applyName(name string) {
	clean := normalizePushName(name)
	if clean != "" {
		c.State.PushName = clean
		c.State.PendingPushName = clean
	}
}

func normalizePushName(name string) string {
	clean := strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(name, "\r", " "), "\n", " ")), " ")
	if clean == "" || clean == "User" {
		return ""
	}
	if len(clean) > 25 {
		clean = strings.TrimSpace(clean[:25])
	}
	return clean
}

func normalizeCode(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func codeForSubmission(state *State, code, pendingMethod string, opts VerifyOptions) string {
	if strings.ToLower(pendingMethod) != "flash" {
		return normalizeCode(code)
	}
	length := opts.FlashCodeLen
	if length <= 0 {
		length = state.FlashCodeLen
	}
	if length <= 0 {
		length = 6
	}
	filter := opts.FlashFilter
	if filter == "" {
		filter = state.FlashCLIFilter
	}
	digits := normalizeCode(code)
	if filter != "" {
		// The server sends Java regexes; Go's syntax is compatible for the
		// patterns WhatsApp uses (e.g. "(.*)373(.*)").
		if re, err := compileRegex(filter); err == nil {
			if match := re.FindStringSubmatch(digits); match != nil {
				for i := len(match) - 1; i >= 1; i-- {
					if group := normalizeCode(match[i]); group != "" {
						digits = group
						break
					}
				}
			}
		}
	}
	if len(digits) > length {
		return digits[len(digits)-length:]
	}
	return digits
}

func decodeOrNil(value string) []byte {
	if value == "" {
		return nil
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	return nil
}

// WaitHint selects the server's requested wait in seconds.
func WaitHint(result map[string]any, method string) int { return waitHint(result, method) }

// waitHint selects the server's requested wait in seconds.
func waitHint(result map[string]any, method string) int {
	if result == nil {
		return 0
	}
	if preferred := int(numberField(result, method+"_wait")); preferred > 0 {
		return preferred
	}
	fields := []string{"sms_wait", "voice_wait", "wa_old_wait", "flash_wait",
		"email_otp_wait", "send_sms_wait", "silent_auth_wait"}
	max := 0
	for _, key := range fields {
		if value := int(numberField(result, key)); value > max {
			max = value
		}
	}
	if max > 0 {
		return max
	}
	if retry := int(numberField(result, "retry_after")); retry > 0 {
		return retry
	}
	return 0
}

// JSON re-export so callers can log the raw reply.
func RawJSON(result map[string]any) string {
	raw, _ := json.Marshal(result)
	return string(raw)
}

var regexCache = map[string]*regexp.Regexp{}

func compileRegex(pattern string) (*regexp.Regexp, error) {
	if re, ok := regexCache[pattern]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err == nil {
		regexCache[pattern] = re
	}
	return re, err
}
