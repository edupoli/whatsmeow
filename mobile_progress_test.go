package whatsmeow

import (
	"errors"
	"testing"
	"time"
)

func TestMobileResendCooldownDoesNotBlockDeliveredCode(t *testing.T) {
	progress := &MobileRegistrationStatus{
		Stage:           MobileRegistrationWaitingCode,
		Method:          "sms",
		RetryAtByMethod: map[string]int64{"sms": time.Now().Add(time.Hour).Unix()},
	}

	if err := checkMobileStage(progress, MobileRegistrationWaitingCode); err != nil {
		t.Fatalf("submitting a code already delivered must not be blocked by the resend cooldown: %v", err)
	}

	var cooldown *MobileCooldownError
	if err := checkMobileCooldown(progress, "sms"); !errors.As(err, &cooldown) {
		t.Fatalf("requesting another code must be blocked by the channel cooldown, got %v", err)
	}
	if err := checkMobileCooldown(progress, "wa_old"); err != nil {
		t.Fatalf("a channel without a cooldown must stay available: %v", err)
	}
}

func TestMobileStageRejectsWrongOrUnknownStep(t *testing.T) {
	wrong := &MobileRegistrationStatus{Stage: MobileRegistrationWaitingPIN}
	if err := checkMobileStage(wrong, MobileRegistrationWaitingCode); !errors.Is(err, ErrMobileRegistrationState) {
		t.Fatalf("expected ErrMobileRegistrationState, got %v", err)
	}

	unknown := &MobileRegistrationStatus{Stage: MobileRegistrationUnknown}
	if err := checkMobileStage(unknown, MobileRegistrationWaitingCode); !errors.Is(err, ErrMobileOutcomeUnknown) {
		t.Fatalf("expected ErrMobileOutcomeUnknown, got %v", err)
	}
}
