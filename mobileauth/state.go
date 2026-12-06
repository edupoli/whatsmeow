package mobileauth

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/util/keys"
)

// Device is the handset profile announced on the registration request and on
// the primary-device handshake. It mirrors whalibmob's DeviceConfig profiles.
type Device struct {
	OS                 string `json:"os"`
	Business           bool   `json:"business,omitempty"`
	Model              string `json:"model"`
	Manufacturer       string `json:"manufacturer"`
	OSVersion          string `json:"os_version"`
	OSBuildNumber      string `json:"os_build_number,omitempty"`
	OSBuildIncremental string `json:"os_build_incremental,omitempty"`
	ModelID            string `json:"model_id,omitempty"`
	DeviceModelType    int    `json:"device_model_type,omitempty"`
	RAM                string `json:"ram,omitempty"`
	FirstAPILevel      int    `json:"first_api_level,omitempty"`
	Board              string `json:"board,omitempty"`
}

// State is one registration attempt: the identity that must survive between
// /exist, /code, /register and across a process restart.
type State struct {
	PhoneNumber string `json:"phone_number"`
	Device      Device `json:"device"`
	Version     string `json:"version"`

	NoisePrivate []byte `json:"noise_private"`
	NoisePublic  []byte `json:"noise_public"`

	IdentityPrivate []byte `json:"identity_private"`
	IdentityPublic  []byte `json:"identity_public"`

	SignedPreKeyID        uint32 `json:"signed_pre_key_id"`
	SignedPreKeyPrivate   []byte `json:"signed_pre_key_private"`
	SignedPreKeyPublic    []byte `json:"signed_pre_key_public"`
	SignedPreKeySignature []byte `json:"signed_pre_key_signature"`

	RegistrationID uint32 `json:"registration_id"`

	FDID            string `json:"fdid"`
	DeviceID        []byte `json:"device_id"`
	IdentityID      []byte `json:"identity_id"`
	AdvertisingID   string `json:"advertising_id"`
	BackupToken     []byte `json:"backup_token"`
	AccessSessionID []byte `json:"access_session_id"`

	CodeMethod  string `json:"code_method,omitempty"`
	CodePending bool   `json:"code_pending,omitempty"`

	FlashCLIFilter string `json:"flash_cli_filter,omitempty"`
	FlashCLIPrefix string `json:"flash_cli_prefix,omitempty"`
	FlashCLICC     string `json:"flash_cli_cc,omitempty"`
	FlashCodeLen   int    `json:"flash_code_length,omitempty"`
	FlashTimeout   int    `json:"flash_timeout,omitempty"`

	PushName        string `json:"push_name,omitempty"`
	PendingPushName string `json:"pending_push_name,omitempty"`

	Registered bool `json:"registered,omitempty"`
}

// NewState builds a fresh attempt with the reference's key and ID generation
// (Store.js createNewStore).
func NewState(phoneNumber string, device Device) (*State, error) {
	phone := digitsOnly(phoneNumber)
	if phone == "" {
		return nil, fmt.Errorf("mobileauth: empty phone number")
	}
	if device.OS == "" {
		device = DefaultDevice()
	}

	noise := keys.NewKeyPair()
	identity := keys.NewKeyPair()

	var preKeyRaw [3]byte
	if _, err := rand.Read(preKeyRaw[:]); err != nil {
		return nil, err
	}
	signedPreKeyID := uint32(preKeyRaw[0])<<16 | uint32(preKeyRaw[1])<<8 | uint32(preKeyRaw[2])
	if signedPreKeyID == 0 {
		signedPreKeyID = 1
	}
	signedPreKey := identity.CreateSignedPreKey(signedPreKeyID)

	var regRaw [2]byte
	if _, err := rand.Read(regRaw[:]); err != nil {
		return nil, err
	}
	registrationID := uint32(binary.BigEndian.Uint16(regRaw[:])&0x3fff) + 1

	deviceUUID := uuid.New()
	phoneID := strings.ToLower(uuid.NewString())
	advertisingID := uuid.NewString()

	identityID := randomBytes(16)
	accessSessionID := randomBytes(16)
	backupToken := randomBytes(20)

	return &State{
		PhoneNumber:           phone,
		Device:                device,
		Version:               versionFor(device),
		NoisePrivate:          clone(noise.Priv[:]),
		NoisePublic:           clone(noise.Pub[:]),
		IdentityPrivate:       clone(identity.Priv[:]),
		IdentityPublic:        clone(identity.Pub[:]),
		SignedPreKeyID:        signedPreKeyID,
		SignedPreKeyPrivate:   clone(signedPreKey.Priv[:]),
		SignedPreKeyPublic:    clone(signedPreKey.Pub[:]),
		SignedPreKeySignature: clone(signedPreKey.Signature[:]),
		RegistrationID:        registrationID,
		FDID:                  strings.ToLower(phoneID),
		DeviceID:              deviceUUID[:],
		IdentityID:            identityID,
		AdvertisingID:         advertisingID,
		BackupToken:           backupToken,
		AccessSessionID:       accessSessionID,
		PushName:              "User",
	}, nil
}

func versionFor(device Device) string {
	if device.OS == "android" {
		return AndroidDefaultVersion
	}
	return DefaultVersion
}

// Validate checks the invariants a reloaded state must satisfy before it is
// used to sign or encrypt anything.
func (s *State) Validate() error {
	if s == nil {
		return fmt.Errorf("mobileauth: nil state")
	}
	if digitsOnly(s.PhoneNumber) == "" {
		return fmt.Errorf("mobileauth: state has no phone number")
	}
	for name, pair := range map[string]struct{ priv, pub []byte }{
		"noise":     {s.NoisePrivate, s.NoisePublic},
		"identity":  {s.IdentityPrivate, s.IdentityPublic},
		"signedPre": {s.SignedPreKeyPrivate, s.SignedPreKeyPublic},
	} {
		if len(pair.priv) != 32 || len(pair.pub) != 32 {
			return fmt.Errorf("mobileauth: %s keypair is not 32/32 bytes", name)
		}
	}
	if len(s.SignedPreKeySignature) != 64 {
		return fmt.Errorf("mobileauth: signed pre-key signature is not 64 bytes")
	}
	if len(s.DeviceID) != 16 || len(s.IdentityID) != 16 || len(s.AccessSessionID) != 16 {
		return fmt.Errorf("mobileauth: device/identity/access ids must be 16 bytes")
	}
	if len(s.BackupToken) != 20 {
		return fmt.Errorf("mobileauth: backup token is not 20 bytes")
	}
	return nil
}

func randomBytes(n int) []byte {
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		panic("mobileauth: crypto/rand failed: " + err.Error())
	}
	return out
}

func clone(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func digitsOnly(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
